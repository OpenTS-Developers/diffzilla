"""Publish compiler-backed owned storage and reject rehashed artifact counterfeits.

All PE inputs are generated from source and are never executed.
"""
import argparse
import hashlib
import re
import shutil
import tomllib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import storage_compiler_preview_workflow as inputs
from data_view_compiler_workflow import counterfeit, post_link
from service_rpc_workflow import canonical


def command(arguments):
    return subprocess.run(list(map(str, arguments)), capture_output=True, text=True,
                          encoding='utf-8', errors='strict', timeout=60)


def exercise(args, root, physical, name, exact_allocation=True):
    label = 'comparison' if physical else 'strict'
    native, original, request, _, detail, expected, _, tables, _, changed = inputs.save(
        root, physical, name, direct=name in ('changed-entry', 'restored-opcode', 'unknown-disjoint'), exact_allocation=exact_allocation)
    before = canonical(native)
    package_root = root / 'published'
    spec = json.loads(request.read_text(encoding='utf-8'))
    spec.update(export_output=str(package_root), check_retained=True)
    request.write_text(json.dumps(spec), encoding='utf-8', newline='')
    reply = root / 'publication.json'
    result = command([args.native_test, '--real-preview', native, original, request, reply])
    assert result.returncode == 0, (name, result.stdout, result.stderr)
    report = json.loads(reply.read_text(encoding='utf-8'))
    assert report['ready'] == expected, (physical, name, report)
    assert canonical(native) == before, (physical, name, 'Publication modified its native input')
    if not expected:
        assert not (package_root / 'export/export.toml').exists(), report
        print(f'{label}/{name}: invalid compiler proof refused', flush=True)
        return
    assert changed, (name, 'Missing changed/unknown compiler-byte control')
    assert report.get('exported') == 1 and report.get('blocked') == 0 and report.get('retained_storage'), report
    saved, package = package_root / 'native', package_root / 'export'
    checked, _ = inputs.v.verify(saved, package, original, 'module')
    assert checked['status'] == 'passed' and checked['byte_basis'] == 'compiler-preimage-v1', checked
    unit = next(row for row in inputs.v.fixed_rows(package / 'units.csv') if row['id'] == 'module')
    diff_args = [args.cli, 'diff', saved, '--image', original, '--symbol', 'function', '--module', 'module',
                 '--rebuilt-object', package / unit['object_path'], '--format', 'json', '--fail-under', '100']
    live = command(diff_args)
    assert live.returncode in (0, 3), (physical, name, live.stdout[-1200:], live.stderr)
    compared = json.loads(live.stdout)
    if not exact_allocation:
        # Unowned zero tails need independent evidence.
        # Original-side ranges must not manufacture rebuilt completeness.
        assert live.returncode == 3 and not compared['complete'], compared
        assert any('Storage-range information must come from the code input itself' in text for text in compared['diagnostics']), compared
    else:
        assert live.returncode == 0 and compared['complete'] and compared['extent_confirmed'] and compared['strict_percent'] == 100, (
            physical, name, live.returncode, compared.get('strict_percent'), compared.get('diagnostics'))
    assert compared['byte_basis'] == 'compiler-preimage-v1', compared
    assert compared['post_link_patch_set_sha256'] == report['post_link_patch_set_sha256'], compared
    owner = int(detail['owner_rva'], 0)
    field = None
    if name == 'changed-entry':
        field = int(detail['tables'][0]['rva'], 0)
    elif name == 'seh-restored':
        field = owner + 3
    elif name == 'abs-call-restored':
        field = owner + 2
    elif name == 'known-selector':
        field = int(detail['tables'][0]['selectors'][0]['rva'], 0)
    at = owner if field is None else field
    symbolic = name in ('changed-entry', 'seh-restored', 'abs-call-restored')
    def replace(coff):
        symbol = coff.symbol(tables['symbols']['function']['name'])
        section = coff.sections[symbol['section'] - 1]
        offset = symbol['value'] + at - owner
        width = 4 if symbolic else 1
        assert 0 <= offset and offset + width <= section['size']
        data = bytearray(coff.data)
        source = section['raw'] + offset
        if symbolic:
            value = struct.unpack_from('<I', data, source)[0]
            struct.pack_into('<I', data, source, (value + 1) & 0xffffffff)
        else:
            data[source] ^= 0x10
        return bytes(data)
    fake = root / 'counterfeit-payload'
    counterfeit(package, fake, 'module', replace)
    try:
        inputs.v.verify(saved, fake, original, 'module')
    except (AssertionError, ValueError) as error:
        expected_error = 'Raw signed relocation addend' if symbolic else 'Original non-relocation bytes preserved'
        assert expected_error in str(error), (physical, name, str(error))
    else:
        raise AssertionError((physical, name, 'Rehashed counterfeit passed independent verification'))
    bad_diff = diff_args.copy()
    bad_diff[bad_diff.index('--rebuilt-object') + 1] = fake / unit['object_path']
    rejected = command(bad_diff)
    assert rejected.returncode == 3, (physical, name, rejected.stdout, rejected.stderr)
    rejected_report = json.loads(rejected.stdout)
    assert rejected_report['code_only_percent'] < 100, (physical, name, rejected_report.get('code_only_percent'))
    scope = 'exact live parity' if compared['complete'] else 'explicit incomplete rebuilt geometry'
    print(f'{label}/{name}: compiler package, {scope} and rehashed counterfeit checked', flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--native-test', type=Path, required=True)
    parser.add_argument('--cli', type=Path, required=True)
    parser.add_argument('--case', action='append', dest='cases')
    args = parser.parse_args()
    args.native_test = args.native_test.resolve(strict=True)
    args.cli = args.cli.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix='diffzilla-storage-publication-') as temporary:
        parent = Path(temporary)
        for physical in (False, True):
            for name in (args.cases or ('changed-entry', 'restored-opcode', 'known-selector', 'seh-restored',
                    'unknown-disjoint', 'abs-call-restored', 'unknown-selector', 'bad-padding',
                    'wrong-observation', 'seh-bad-intent', 'seh-unknown')):
                exercise(args, parent / (str(physical) + '-' + name), physical, name)
            if not args.cases:
                exercise(args, parent / (str(physical) + '-unowned-tail'), physical, 'changed-entry', exact_allocation=False)


if __name__ == '__main__':
    main()
