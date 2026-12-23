"""Cross-check compiler-data claims against original PE bytes, without executing them."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "tools"))
import project_format  # noqa: E402  (derived schema and features, as the tool reads them)

TOOLS = Path(__file__).resolve().parents[1] / 'tools'


def load(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


v = load('verify_export')
views = load('verify_data_views')
post_link = load('verify_post_link')


def model(directory):
    project = directory / 'project'
    manifest = project_format.derived_manifest(project)
    tables = {f: v.unique(v.rows_at(project, f, True), 'id', f) for f in
              ('contribs', 'symbols', 'relocs', 'evidence', 'aliases', 'fold-groups')}
    tables['sources'] = v.unique(v.fixed_rows(project / 'sources.csv'), 'id', 'sources')
    tables['modules'] = {}
    for path in (project / 'modules').glob('*.toml'):
        row = tomllib.loads(path.read_text(encoding='utf-8'))
        tables['modules'][row['id']] = {**row, 'file': path.relative_to(project).as_posix()}
    sections = v.unique(v.fixed_rows(project / 'sections.csv'), 'id', 'sections')
    raw = v.Pe(post_link.read_source(directory / 'original.exe'))
    capture = json.loads((directory / 'capture.json').read_text(encoding='utf-8'))
    image = post_link.compiler_image(v, manifest, capture, tables, raw)
    return manifest, tables, sections, image


def detail(tables):
    return json.loads(tables['evidence']['view-proof']['detail'])


def reseal(manifest, tables, sections):
    d = detail(tables)
    d['dependency_digest'] = views.dependency(v, manifest, tables, sections, d)
    tables['evidence']['view-proof']['detail'] = json.dumps(d, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
    return d['dependency_digest']


def refuses(operation, message):
    try:
        operation()
    except ValueError as error:
        assert message in str(error), str(error)
        return
    raise AssertionError('Independent replay accepted invalid compiler-data claims')


def independent(root):
    expected = {'raw', 'equal', 'incoming', 'relative', 'away', 'payload', 'unknown-payload',
                'unknown-header', 'unicode', 'bss', 'fixed-zero', 'fixed-address'}
    assert {path.name for path in root.iterdir() if path.is_dir()} == expected
    cases = {}
    for name in sorted(expected):
        m, t, s, image = model(root / name)
        claims = views.replay(v, m, t, s, image)
        assert len(claims) == 5 and claims['unknown']['extent'] is None
        assert claims['head']['extent'] == 2 and claims['partial']['extent'] == 1
        assert bool(getattr(image, 'post_link_verified', False)) == (name != 'raw')
        assert detail(t)['dependency_digest'] == views.dependency(v, m, t, s, detail(t))
        cases[name] = (m, t, s, image)
    assert detail(cases['raw'][1])['dependency_digest'] != detail(cases['equal'][1])['dependency_digest']
    note = json.loads(cases['unicode'][1]['evidence']['patch-unicode']['detail'])['note']
    assert note == 'Caf' + chr(0xe9)
    raw = cases['raw'][3]
    compiled = cases['payload'][3]
    assert compiled.data == raw.data and compiled.read(0x2100, 4) != raw.read(0x2100, 4)
    refuses(lambda: cases['unknown-payload'][3].read(0x2100, 4), 'unknown preimage')
    refuses(lambda: cases['unknown-header'][3].read(216, 4), 'unknown preimage')
    unnamed = copy.deepcopy(cases['raw'][0])
    unnamed.pop('toolchain', None)
    unnamed['schema_version'] = 3
    unnamed.setdefault('required_features', {})['toolchain'] = 1
    refuses(lambda: views.validate_features(unnamed, {}), 'toolchain feature requires a toolchain table')
    m, t, s, image = cases['incoming']
    bad = copy.deepcopy(t)
    bad['relocs']['incoming']['observed_target'] = '0x2105'
    reseal(m, bad, s)
    refuses(lambda: views.replay(v, m, bad, s, image), 'saved original RVA observation')
    bad = copy.deepcopy(t)
    bad['relocs']['incoming']['addend'] = '2'
    reseal(m, bad, s)
    refuses(lambda: views.replay(v, m, bad, s, image), 'compiler/current encoded destination')
    m, t, s, image = cases['equal']
    bad = copy.deepcopy(t)
    bad['evidence']['view-proof']['detail'] = json.dumps(detail(cases['raw'][1]))
    refuses(lambda: views.replay(v, m, bad, s, image), 'fresh independently replayed dependencies')
    bad = copy.deepcopy(t)
    bad['relocs']['incoming'].update(target='', observed_target='', state='accepted')
    reseal(m, bad, s)
    refuses(lambda: views.replay(v, m, bad, s, image), 'incoming destination has native dependency witness')
    bad = copy.deepcopy(t)
    bad['relocs']['incoming'].update(target='', observed_target='', state='unresolved')
    reseal(m, bad, s)
    refuses(lambda: views.replay(v, m, bad, s, image), 'incoming destination has native dependency witness')
    m, t, s, image = cases['fixed-address']
    bad = copy.deepcopy(t)
    bad['relocs']['incoming']['state'] = 'rejected'
    reseal(m, bad, s)
    refuses(lambda: views.replay(v, m, bad, s, image), 'incoming destination has native dependency witness')
    m, t, s, image = cases['unknown-payload']
    bad = copy.deepcopy(t)
    bad['relocs']['unknown-field'] = dict(id='unknown-field', contribution='owner-allocation', source='0x2100',
        kind='dir32', target='', addend='0', observed_target='', state='rejected', provenance='')
    reseal(m, bad, s)
    refuses(lambda: views.replay(v, m, bad, s, image), 'unknown preimage')
    m, t, s, image = cases['unknown-header']
    bad, sections = copy.deepcopy(t), copy.deepcopy(s)
    old = detail(t)['dependency_digest']
    sections['headers'] = dict(id='headers', name='headers', start='0x0', end='0x200')
    bad['contribs']['header-allocation'] = dict(id='header-allocation', module='caller-module', section='headers',
        rva='0x0', size='0x200', kind='data', alignment='0x1', comdat='false', provenance='')
    bad['relocs']['unknown-unrelated'] = dict(id='unknown-unrelated', contribution='header-allocation', source='0xd8',
        kind='dir32', target='', addend='0', observed_target='', state='rejected', provenance='')
    assert reseal(m, bad, sections) == old
    refuses(lambda: views.replay(v, m, bad, sections, image), 'unknown preimage')
    print('Twelve independently replayed native compiler-data fixtures and closure/observation controls passed')
    return cases


def service_checks(executable, root, cases):
    from service_rpc_workflow import Client, canonical
    before = {name: canonical(root / name / 'project') for name in cases}
    with Client(executable, root) as client:
        for name, (m, t, s, image) in cases.items():
            opened = client.call('project.open', {'path': str(root / name / 'project'), 'image': str(root / name / 'original.exe')})
            handle = client.call('view.open', {'snapshot': opened['snapshot']['snapshot']})['view']
            proposed = detail(t)
            proposed['dependency_digest'] = ''
            result = client.call('inspect.data_view_preview', {'ctx': {'view': handle}, 'owner_id': 'owner', 'detail': json.dumps(proposed)})
            assert result['ready'] and result['dependency_digest'] == detail(t)['dependency_digest'], result
            assert result['byte_basis'] == ('raw-image' if name == 'raw' else 'compiler-preimage-v1')
            expected = None if name == 'raw' else image.post_link_patch_set_sha256
            assert result['post_link_patch_set_sha256'] == expected
            proposed['views'][0]['byte_offset'] = '999999'
            refused = client.call('inspect.data_view_preview', {'ctx': {'view': handle}, 'owner_id': 'owner', 'detail': json.dumps(proposed)})
            assert not refused['ready'] and refused['byte_basis'] == result['byte_basis']
            assert refused['post_link_patch_set_sha256'] == expected
            if name in {'raw', 'incoming', 'unknown-payload'}:
                draft = client.call('draft.begin', {'snapshot': opened['snapshot']['snapshot']})
                ctx = {key: draft[key] for key in ('draft', 'generation')}
                before_info = client.call('draft.info', {'draft': draft['draft']})
                proposed = detail(t)
                proposed['dependency_digest'] = ''
                current = client.call('inspect.data_view_preview', {'ctx': ctx, 'owner_id': 'owner', 'detail': json.dumps(proposed)})
                assert current['ready'] and current['dependency_digest'] == detail(t)['dependency_digest']
                assert current['byte_basis'] == result['byte_basis'] and current['post_link_patch_set_sha256'] == expected
                assert client.call('draft.info', {'draft': draft['draft']}) == before_info
                stale = client.receive(client.send('inspect.data_view_preview', {'ctx': {**ctx, 'generation': '0xffff'},
                    'owner_id': 'owner', 'detail': json.dumps(proposed)}))
                assert 'error' in stale and client.call('draft.info', {'draft': draft['draft']}) == before_info
                client.call('draft.discard', ctx)
    assert all(canonical(root / name / 'project') == value for name, value in before.items())
    print('Raw/compiler preview labels, captured identity and read-only refusal checks passed through RPC')



def run(command, success=True, code=None):
    result = subprocess.run(list(map(str, command)), capture_output=True, text=True, encoding='utf-8', timeout=90)
    passed = result.returncode == code if code is not None else (result.returncode == 0) == success
    assert passed, (command, result.returncode, result.stdout[-1500:], result.stderr[-1500:])
    return result


def rehash(package):
    path = package / 'export.toml'
    data = path.read_bytes()
    lines = data.splitlines(keepends=True)
    assert lines[-1].startswith(b'export_id = ')
    prefix = b''.join(lines[:-1])
    files = {p.relative_to(package).as_posix(): p.read_bytes() for p in package.rglob('*') if p.is_file()}
    files['export.toml'] = prefix + b'export_id = "' + b'0' * 64 + b'"\n'
    digest = v.export_files_digest(files)
    path.write_bytes(prefix + b'export_id = "' + digest.encode('ascii') + b'"\n')


def counterfeit(root, destination, unit, replacement):
    import csv
    import hashlib
    import shutil
    shutil.copytree(root, destination)
    units = v.fixed_rows(destination / 'units.csv')
    selected = next(row for row in units if row['id'] == unit)
    path = destination / selected['object_path']
    data = path.read_bytes()
    old = hashlib.sha256(data).hexdigest()
    changed = replacement(v.Coff(data))
    assert changed != data
    path.write_bytes(changed)
    new = hashlib.sha256(changed).hexdigest()
    for path in destination.glob('*.csv'):
        with path.open(encoding='utf-8', newline='') as stream:
            reader = csv.DictReader(stream)
            fields, rows = reader.fieldnames, list(reader)
        for row in rows:
            for key in ('sha256', 'object_sha256'):
                if row.get(key) == old:
                    row[key] = new
        with path.open('w', encoding='utf-8', newline='') as stream:
            writer = csv.DictWriter(stream, fields, lineterminator='\n')
            writer.writeheader()
            writer.writerows(rows)
    rehash(destination)


def package_checks(cli, root, cases):
    import sys
    import struct
    verifier = TOOLS / 'verify_export.py'
    for name, (_, _, _, image) in cases.items():
        directory = root / name
        package = directory / 'package'
        # Bytes no module claims stay out of every object, so each export exits 3; only unknown-payload blocks a unit.
        exported = run([cli, 'export', directory / 'project', '--image', directory / 'original.exe', '--all', '--out', package],
                       code=3)
        assert 'Not complete:' in exported.stdout, exported.stdout
        blocked = re.search(r'^  .*  blocked  ', exported.stdout, re.M) is not None
        assert blocked == (name == 'unknown-payload'), exported.stdout
        units = v.fixed_rows(package / 'units.csv')
        assert len(units) == 2
        assert sum(u['status'] == 'exported' for u in units) == (1 if name == 'unknown-payload' else 2)
        if name == 'unknown-payload':
            assert next(u for u in units if u['id'] == 'owner-module')['status'] == 'blocked'
        for unit in units:
            if unit['status'] != 'exported':
                continue
            result = run([sys.executable, '-B', verifier, '--project', directory / 'project', '--image', directory / 'original.exe',
                          '--export', package, '--module', unit['id']])
            report = json.loads(result.stdout)
            assert report['status'] == 'passed'
            assert report['byte_basis'] == ('raw-image' if name == 'raw' else 'compiler-preimage-v1')
        if name == 'payload':
            unit = next(u for u in units if u['id'] == 'owner-module')
            result = json.loads(run([cli, 'diff', directory / 'project', '--image', directory / 'original.exe', '--symbol', 'owner',
                '--module', 'owner-module', '--rebuilt-object', package / unit['object_path'], '--format', 'json'], code=3).stdout)
            assert result['complete'] and result['post_link_patch_version'] == 1, result
            assert result['byte_basis'] == 'compiler-preimage-v1'
            assert result['target_bytes'] == 16 and result['base_bytes'] == 1
            assert not result['extent_confirmed'] and result['data_statistics']['state'] == 'extent-unconfirmed'
            assert result['data_statistics']['target_only_bytes'] == 15 and result['strict_percent'] < 100
            assert result['rows'][0]['target'].startswith('000000: 78 56 34 12 '), result
            original = image.raw_image.read(0x2100, 4)
            def raw_payload(coff):
                data = bytearray(coff.data)
                section = coff.sections[0]
                data[section['raw']:section['raw'] + 4] = original
                return bytes(data)
            fake = directory / 'counterfeit-raw-payload'
            counterfeit(package, fake, 'owner-module', raw_payload)
            refused = run([sys.executable, '-B', verifier, '--project', directory / 'project', '--image', directory / 'original.exe',
                          '--export', fake, '--module', 'owner-module'], success=False)
            assert 'Original non-relocation bytes preserved' in refused.stderr, refused.stderr
        if name == 'incoming':
            def raw_addend(coff):
                data = bytearray(coff.data)
                section = coff.sections[0]
                struct.pack_into('<i', data, section['raw'] + 2, 0)
                return bytes(data)
            fake = directory / 'counterfeit-addend'
            counterfeit(package, fake, 'caller-module', raw_addend)
            refused = run([sys.executable, '-B', verifier, '--project', directory / 'project', '--image', directory / 'original.exe',
                          '--export', fake, '--module', 'caller-module'], success=False)
            assert 'Raw signed relocation addend' in refused.stderr, refused.stderr
    print('Compiler-data packages, explicit live extent uncertainty and rehashed counterfeit controls passed')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--driver', type=Path, required=True)
    parser.add_argument('--service', type=Path)
    parser.add_argument('--cli', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='data-compiler-independent-') as temporary:
        root = Path(temporary) / 'fixture'
        result = subprocess.run([str(args.driver), '--work-dir', str(root)], capture_output=True, text=True,
                                encoding='utf-8', timeout=90)
        assert result.returncode == 0, (result.stdout, result.stderr)
        cases = independent(root)
        if args.cli:
            package_checks(args.cli, root, cases)
        if args.service:
            service_checks(args.service, root, cases)


if __name__ == '__main__':
    main()
