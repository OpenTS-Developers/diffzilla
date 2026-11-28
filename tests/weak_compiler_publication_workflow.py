"""Verify actual compiler weak packages, live CLI inputs and semantic counterfeits."""
import argparse
import copy
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

from weak_compiler_predicate_workflow import post_link, read_native, v, weak
from weak_package_workflow import refresh, rows

CASES = {name: (True, 'unit', 'entry') for name in
         ('dir32', 'rel32', 'ordinary-dir32', 'ordinary-rel32', 'absolute-zero', 'literal', 'unknown-header')}
CASES.update({name: (True, 'unit-a', 'emission:caller-a-copy') for name in ('copied-member', 'copied-emission')})
CASES.update({name: (False, 'unit', 'entry') for name in
              ('wrong-word', 'stale-observation', 'unknown-field', 'literal-wrong', 'literal-unknown')})
TOOLS = Path(__file__).resolve().parents[1] / 'tools'


def run(command, success=True):
    result = subprocess.run(list(map(str, command)), capture_output=True, text=True,
                            encoding='utf-8', errors='strict', timeout=120)
    if success:
        assert result.returncode == 0, (command, result.stdout, result.stderr)
    return result


def verify(root, native, package, unit):
    return run([sys.executable, '-B', TOOLS / 'verify_export.py', '--project', native,
                '--export', package, '--image', root / 'original.exe', '--module', unit], False)


def object_path(package, unit):
    _, units = rows(package, 'units')
    selected = next(row for row in units if row['id'] == unit)
    assert selected['status'] == 'exported', selected
    return package / selected['object_path']


def cli(args, root, native, package, unit, selector, saved=True):
    # Saved sources use native emission IDs; packages use derived object IDs.
    if saved:
        selector = selector.removeprefix('emission:')
    command = [args.cli.resolve(), 'diff', native if saved else '-', '--image', root / 'original.exe',
               '--unit', unit, '--symbol', selector, '--rebuilt-object', object_path(package, unit),
               '--format', 'json', '--fail-under', '100']
    if not saved:
        command += ['--target', 'package:' + str(package)]
    return run(command, False)


def semantic_ready(manifest, tables, sections, image, unit):
    contracts = weak.compiler_contracts(v, manifest, tables, image)
    module = tables['comparison-units'][unit]['module'] if unit in tables['comparison-units'] else unit
    for declaration in contracts.unit(unit, module, 'unfolded'):
        contracts.validate_fallback(declaration, sections, image)


def replay(args, root):
    expected, unit, selector = CASES[root.name]
    native, package = root / 'native', root / 'package'
    before = {p.relative_to(native): p.read_bytes() for p in native.rglob('*') if p.is_file()}
    manifest, tables = read_native(native)
    sections = v.unique(v.fixed_rows(native / 'sections.csv'), 'id', 'sections')
    raw = v.Pe(post_link.read_source(root / 'original.exe'))
    capture = json.loads((root / 'capture.json').read_text(encoding='utf-8'))
    image = post_link.compiler_image(v, manifest, capture, tables, raw)
    ready, problem = True, ''
    try:
        semantic_ready(manifest, tables, sections, image, unit)
    except (AssertionError, ValueError) as error:
        ready, problem = False, str(error)
    assert ready == expected, (root.name, problem)
    if expected:
        verified = verify(root, native, package, unit)
        assert verified.returncode == 0, (root.name, verified.stdout, verified.stderr)
        for saved in (True, False):
            result = cli(args, root, native, package, unit, selector, saved)
            assert result.returncode == 0, (root.name, result.stdout, result.stderr)
            report = json.loads(result.stdout)
            assert report['complete'] and report['strict_percent'] == 100, report
            assert report['byte_basis'] == 'compiler-preimage-v1', report
            if not saved:
                assert report['image_verified'] and not report['target_bytes_verified'], report
            assert report['post_link_patch_set_sha256'] == capture['post_link_patch_set_sha256'], report
            assert not report['weak_reference_rules']['link_resolution'], report
        if root.name in ('dir32', 'copied-member'):
            for name in ('ordinary', 'restored'):
                checked = verify(root, root / (name + '-native'), root / (name + '-package'), unit)
                assert checked.returncode == 0, (root.name, name, checked.stdout, checked.stderr)
                result = cli(args, root, root / (name + '-native'), root / (name + '-package'), unit, selector)
                assert result.returncode == 0, (root.name, name, result.stdout, result.stderr)
        if root.name in ('dir32', 'literal'):
            fake = root / 'counterfeit'
            shutil.copytree(package, fake)
            path = object_path(fake, unit)
            data = bytearray(path.read_bytes())
            if root.name == 'dir32':
                # The first code field is a real weak relocation addend.
                at = struct.unpack_from('<I', data, 20 + 20)[0] + 1
                struct.pack_into('<i', data, at, struct.unpack_from('<i', data, at)[0] + 1)
            else:
                # Find the four-byte constant section, not a source join offset.
                count = struct.unpack_from('<H', data, 2)[0]
                constant = [20 + 40*i for i in range(count) if struct.unpack_from('<I', data, 20+40*i+16)[0] == 4]
                assert len(constant) == 1
                at = struct.unpack_from('<I', data, constant[0]+20)[0]
                data[at] ^= 1
            path.write_bytes(data)
            refresh(fake, v)
            refused = verify(root, native, fake, unit)
            assert refused.returncode != 0
            text = refused.stdout + refused.stderr
            assert ('Raw signed relocation addend' if root.name == 'dir32' else 'non-relocation bytes preserved') in text, text
            refused = cli(args, root, native, fake, unit, selector)
            assert refused.returncode != 0, 'Rehashed compiler counterfeit passed the CLI threshold'
            if root.name == 'dir32':
                report = json.loads(refused.stdout)
                assert report['complete'] and report['strict_percent'] < 100 and report['code_only_percent'] < 100, report
    else:
        assert not package.exists() or not any(package.rglob('*.obj')), 'Invalid compiler input published an object'
        # A valid independent rebuilt object must not give these inputs authority.
        base = root.parent / ('literal' if root.name.startswith('literal-') else 'dir32') / 'package'
        refused = cli(args, root, native, base, unit, selector)
        assert refused.returncode != 0, (root.name, refused.stdout, refused.stderr)
    if root.name == 'dir32':
        for kind in ('weak-reference-v99', 'replicated-definition-v1'):
            bad = copy.deepcopy(tables)
            row = dict(next(iter(bad['evidence'].values())), id='reserved-control', kind=kind)
            bad['evidence'][row['id']] = row
            try:
                post_link.compiler_image(v, manifest, capture, bad, raw)
            except ValueError as error:
                assert 'post-link-proof-basis' in str(error), str(error)
            else:
                raise AssertionError('Unreplayed family gained compiler authority: ' + kind)
    after = {p.relative_to(native): p.read_bytes() for p in native.rglob('*') if p.is_file()}
    assert before == after, 'Comparison changed source mapping files'
    print(root.name + ': actual compiler weak package and source controls checked', flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--driver', type=Path, required=True)
    parser.add_argument('--cli', type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='diffzilla-weak-publication-') as directory:
        root = Path(directory) / 'cases'
        run([args.driver.resolve(), '--emit-fixtures', root])
        assert {p.name for p in root.iterdir()} == set(CASES) | {'member-bootstrap', 'emission-bootstrap'}
        for name in sorted(CASES):
            replay(args, root / name)


if __name__ == '__main__':
    main()
