"""Independently check unused weak literal dependencies from saved native inputs."""
import argparse
from pathlib import Path
import json
import subprocess
import shutil
import sys
import tempfile

from weak_compiler_predicate_workflow import post_link, read_native, v, weak
from weak_package_workflow import refresh, rows
from weak_unit_workflow import inspect, u16, u32

# Independent expectations, not a native success manifest.
CASES = {
    'literal': True, 'user-literal': True, 'literal-only': True, 'literal-owned': True,
    'wrong-value': False, 'unsupported-value': False, 'short-symbol': False,
    'short-owner': False, 'symbolic-value': False, 'rejected-value': True,
    'value-primary': False, 'function-value': False, 'bss-value': False,
    'user-bss': True, 'unrelated-unit': True, 'literal-equal': True,
}


def selected(contracts, sections, image, unit):
    declarations = contracts.unit(unit, unit, 'physical')
    assert len(declarations) == 1, (unit, declarations)
    for declaration in declarations:
        contracts.validate_fallback(declaration, sections, image)


def readiness(operation):
    try:
        operation()
    except (AssertionError, ValueError) as error:
        return False, str(error)
    return True, ''


def verify_package(root, package, unit):
    verifier = Path(__file__).resolve().parents[1] / 'tools' / 'verify_export.py'
    return subprocess.run([sys.executable, '-B', str(verifier), '--project', str(root / 'native'),
                           '--export', str(package), '--image', str(root / 'original.exe'), '--module', unit],
                          capture_output=True, text=True, encoding='utf-8', errors='strict', timeout=90)


def replay(root):
    native = root / 'native'
    before = {p.relative_to(native): p.read_bytes() for p in native.rglob('*') if p.is_file()}
    manifest, tables = read_native(native)
    sections = v.unique(v.fixed_rows(native / 'sections.csv'), 'id', 'sections')
    raw = v.Pe(post_link.read_source(root / 'original.exe'))
    if 'post-link-patches' in manifest.get('required_features', {}):
        capture = json.loads((root / 'capture.json').read_text(encoding='utf-8'))
        image = post_link.compiler_image(v, manifest, capture, tables, raw)
        contracts = weak.compiler_contracts(v, manifest, tables, image)
    else:
        image = raw
        contracts = weak.Contracts(v, manifest, tables)
    unit = 'other' if root.name == 'literal-only' else 'unit'
    ready, problem = readiness(lambda: selected(contracts, sections, image, unit))
    assert ready == CASES[root.name], (root.name, ready, problem)
    if not ready:
        assert 'literal' in problem or 'value-named' in problem, (root.name, problem)
    units = []
    if (root / 'package').exists():
        _, units = rows(root / 'package', 'units')
        assert len(units) == 1
        assert units[0]['status'] == ('exported' if CASES[root.name] else 'blocked'), units
    if CASES[root.name]:
        verified = verify_package(root, root / 'package', unit)
        assert verified.returncode == 0, (root.name, verified.stdout, verified.stderr)
    else:
        assert not any((root / 'package').rglob('*.obj')), 'Invalid literal published an object'
    if root.name == 'literal-owned':
        counterfeit = root / 'counterfeit'
        shutil.copytree(root / 'package', counterfeit)
        path = counterfeit / units[0]['object_path']
        data = bytearray(path.read_bytes())
        _, _, _, fallback, _, _ = inspect(data, 'literal-owned')
        section = u16(data, fallback + 12)
        header = 20 + 40 * (section - 1)
        offset = u32(data, header + 20) + u32(data, fallback + 8)
        data[offset] ^= 1
        path.write_bytes(data)
        refresh(counterfeit, v)
        rejected = verify_package(root, counterfeit, unit)
        assert rejected.returncode != 0, 'Rehashed literal payload counterfeit was accepted'
        assert 'non-relocation bytes preserved' in (rejected.stdout + rejected.stderr).lower(), (rejected.stdout, rejected.stderr)
    if root.name == 'unrelated-unit':
        ready, problem = readiness(lambda: selected(contracts, sections, image, 'other'))
        assert not ready and 'literal' in problem, problem
    if root.name == 'rejected-value':
        assert tables['relocs']['literal-field']['state'] == 'rejected'
    after = {p.relative_to(native): p.read_bytes() for p in native.rglob('*') if p.is_file()}
    assert before == after, 'Verification changed canonical inputs'
    print(root.name + ': independent unused-fallback value contract checked', flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--driver', type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='diffzilla-weak-values-') as temporary:
        root = Path(temporary) / 'cases'
        result = subprocess.run([str(args.driver.resolve(strict=True)), '--emit-fallback-values', str(root)],
                                capture_output=True, text=True, encoding='utf-8', errors='strict', timeout=90)
        assert result.returncode == 0, (result.stdout, result.stderr)
        cases = sorted(root.iterdir())
        assert {case.name for case in cases} == set(CASES)
        for case in cases:
            replay(case)


if __name__ == '__main__':
    main()
