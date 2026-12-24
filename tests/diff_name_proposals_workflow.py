"""Round trip name proposals through the public CLI, using inert synthetic inputs."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--exe', type=Path, required=True)
    parser.add_argument('--driver', type=Path, required=True)
    parser.add_argument('--service', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='names-cli-') as temp:
        root = Path(temp)
        subprocess.run([str(args.driver), '--fixture', str(root)], check=True)
        project, image, objects = root/'project', root/'original.exe', root/'objects'

        def run(*arguments, allowed=(0,)):
            result = subprocess.run([str(args.exe), *map(str, arguments)], capture_output=True,
                                    encoding='utf-8', timeout=120)
            assert result.returncode in allowed, (arguments, result.returncode, result.stdout, result.stderr)
            if '--cache' in arguments and '--name-proposals' in arguments:
                assert '--cache is ignored with --name-proposals.' in result.stderr, result.stderr
            return result.stdout

        def mapping():
            return {str(p.relative_to(project)): hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in project.rglob('*') if p.is_file() and '.local' not in p.relative_to(project).parts}

        if args.service:
            from service_rpc_workflow import Client, draft_params
            with Client(args.service, root, ('--object-root', str(objects))) as client:
                opened = client.call('project.open', {'path':str(project), 'image':str(image)})
                draft = client.call('draft.begin', {'snapshot':opened['snapshot']['snapshot']})
                preview = client.call('diff.name_proposals', {**draft_params(draft), 'objects_folder':str(objects)})
                assert preview['counts']['names'] == '0x2' and len(preview['rows']['entries']) == 2
                extra = objects/'added.obj'
                extra.write_bytes((objects/'yours.obj').read_bytes())
                changed = client.call('diff.name_proposals', {**draft_params(draft), 'objects_folder':str(objects)})
                assert changed['digest'] != preview['digest'], 'A new object did not refresh the retained comparison guards'
                extra.unlink()
                preview = client.call('diff.name_proposals', {**draft_params(draft), 'objects_folder':str(objects)})
                assert preview['counts']['names'] == '0x2', preview
                applied = client.call('draft.apply_names', {**draft_params(draft), 'digest':preview['digest'],
                                      'ticked':[0,1], 'description':'Apply names'})
                assert applied['changed'] and len(applied['draft']['undo']) == 1
                undone = client.call('draft.undo', draft_params(applied['draft']))
                assert not undone['undo']

        command = ['diff', project, '--image', image, '--mode', 'image', '--rebuilt-root', objects, '--format', 'json']
        before = mapping()
        names = root/'proposals.csv'
        run(*command, '--cache', root/'cache', allowed=(0, 3))
        proposal_report = json.loads(run(*command, '--cache', root/'cache', '--name-proposals', names, allowed=(0, 3)))
        assert names.exists(), 'A cached report must not bypass writing the requested names list'
        assert {p['proposed'] for row in proposal_report['symbols'] for p in row.get('name_proposals', [])} == {'_new_g', '_new_arr'}
        assert mapping() == before, 'Proposal generation wrote the mapping'
        with names.open(newline='', encoding='utf-8') as stream:
            reader = csv.DictReader(stream)
            columns, records = reader.fieldnames, list(reader)
        rows = [row for row in records if row['proposal_record'] == 'name']
        assert any(row['proposal_record'] == 'comparison-object' for row in records), records
        # A normal CSV editor keeps every guard while changing the name-row ticks.
        with names.open('w', newline='', encoding='utf-8') as stream:
            writer = csv.DictWriter(stream, fieldnames=columns)
            writer.writeheader()
            writer.writerows(records)
        assert {r['name'] for r in rows} == {'_new_g', '_new_arr'}, rows
        # names-list replaces a name only when it is told to, so these rows are not ticked by themselves.
        assert all(r['ticked'] == '0' and r['selectable'] == '1' and r['current'] and r['object'] for r in rows), rows
        assert all('set ticked to 1 here and use names-list with --rename-ticked' in r['reason'] for r in rows), rows
        for row in rows:
            row['ticked'] = '1'
        with names.open('w', newline='', encoding='utf-8') as stream:
            writer = csv.DictWriter(stream, fieldnames=columns)
            writer.writeheader()
            writer.writerows(records)
        run('names-list', project, '--image', image, '--file', names, '--preview', '--rename-ticked')
        assert mapping() == before, 'Preview wrote the mapping'
        run('names-list', project, '--image', image, '--file', names, '--apply', '--rename-ticked')
        after = json.loads(run(*command, allowed=(0, 3)))
        for row in after['symbols']:
            assert row['strict_percent'] == 100 and row['pairing_rule'] == 'exact', row
        run('check', project, '--image', image)

        # An original without names: compare, import, create the module, and compare again until nothing is ticked.
        unnamed = root/'unnamed'
        subprocess.run([str(args.driver), '--unnamed-fixture', str(unnamed)], check=True)
        no_scope = subprocess.run([str(args.exe), 'scan', str(unnamed/'project'), '--image', str(unnamed/'original.exe')],
                                  capture_output=True, encoding='utf-8', timeout=120)
        assert no_scope.returncode and 'Choose what to scan: --module, --contribution, --rva with --end, or --all.' in no_scope.stderr, no_scope
        uproject, uimage, uobjects = unnamed/'project', unnamed/'original.exe', unnamed/'objects'
        def ticked(name, *options):
            run('diff', uproject, '--image', uimage, '--mode', 'image', '--rebuilt-root', uobjects,
                '--name-proposals', unnamed/name, *options, allowed=(0, 3))
            with (unnamed/name).open(newline='', encoding='utf-8') as stream:
                return {r['name']: r for r in csv.DictReader(stream) if r['address'] and r['ticked'] == '1'}
        assert not ticked('without.csv'), 'Names came from code without --locate'
        if args.service:
            with Client(args.service, unnamed, ('--object-root', str(uobjects))) as client:
                opened = client.call('project.open', {'path':str(uproject), 'image':str(uimage)})
                draft = client.call('draft.begin', {'snapshot':opened['snapshot']['snapshot']})
                request = {**draft_params(draft), 'objects_folder':str(uobjects)}
                assert not [r for r in client.call('diff.name_proposals', request)['rows']['entries'] if r.get('ticked')]
                located = client.call('diff.name_proposals', {**request, 'locate':True})
                found = [r for r in located['rows']['entries'] if r.get('ticked')]
                assert [(r['proposed'], r['binding'], r['source']) for r in found] == [('_big', 'local', 'code')], located
        first = ticked('first.csv', '--locate')
        assert set(first) == {'_big'} and first['_big']['binding'] == 'local', first
        assert first['_big']['proposal_record'] == 'name-2', 'An older build would add the static as an external symbol'
        listed = json.loads(run('names-list', uproject, '--image', uimage, '--file', unnamed/'first.csv', '--apply', '--format', 'json'))
        assert listed['schema_version'] == 4 and listed['counts']['added'] == 1, listed
        # An edit in a section with a claim needs the original. Each command that has it passes it on.
        claimed = unnamed/'claimed'
        shutil.copytree(uproject, claimed, ignore=shutil.ignore_patterns('.local'))
        def edit(*operations):
            digest = re.search(r'Mapping snapshot ([a-f0-9]+)', run('inspect', claimed))[1]
            lines = ['schema_version = 1', 'description = "Edit"', f'base_digest = "{digest}"']
            for operation in operations:
                lines += ['', '[[edit]]', *(f'{key} = {json.dumps(value)}' for key, value in operation.items())]
            (unnamed/'edit.toml').write_text('\n'.join(lines) + '\n', encoding='utf-8', newline='\n')
            run('edit', claimed, '--changes', unnamed/'edit.toml', '--image', uimage)
        with (claimed/'sections.csv').open(encoding='utf-8', newline='') as stream:
            code = next(row['id'] for row in csv.DictReader(stream) if row['name'] == '.text')
        edit(dict(op='claim', id='open', add=True, section=code, start=0x11f0, end=0x11f8, content='nonzero-initialized', reason='Unknown bytes'))
        module = ['create-module', claimed, '--image', uimage, '--rebuilt-root', uobjects, '--all']
        run(*module, '--preview')
        run(*module, '--apply')
        for scope in (['--all'], ['--rva', '0x1100', '--end', '0x1200'], ['--module', None]):
            records = {}
            for path in claimed.glob('relocs/*.csv'):
                with path.open(encoding='utf-8', newline='') as stream:
                    records.update({row['id']: row for row in csv.DictReader(stream)})
            assert records, 'Create module stored no relocation'
            edit(*(dict(op='relocation', id=name, remove=True) for name in records))
            if scope[-1] is None:
                scope = ['--module', tomllib.loads(next(claimed.glob('modules/*.toml')).read_text(encoding='utf-8'))['id']]
            run('scan', claimed, '--image', uimage, *scope)
            assert list(claimed.glob('relocs/*.csv')), (scope, 'The scan stored nothing')
        run('create-module', uproject, '--image', uimage, '--rebuilt-root', uobjects, '--all', '--preview')
        run('create-module', uproject, '--image', uimage, '--rebuilt-root', uobjects, '--all', '--apply')
        second = ticked('second.csv', '--locate')
        assert '_unknown' in second and '_count' in second, 'The new module gave no names for what its code refers to'
        run('names-list', uproject, '--image', uimage, '--file', unnamed/'second.csv', '--apply')
        assert not ticked('third.csv', '--locate'), 'The rounds do not end'
        run('check', uproject, '--image', uimage)
        withheld = root/'withheld'
        subprocess.run([str(args.driver), '--withheld-fixture', str(withheld)], check=True)
        wproject, wimage, wobjects = withheld/'project', withheld/'original.exe', withheld/'objects'
        refusal = subprocess.run([str(args.exe), 'diff', str(wproject), '--image', str(wimage), '--mode', 'image',
            '--rebuilt-root', str(wobjects), '--name-proposals', str(withheld/'names.csv')],
            capture_output=True, encoding='utf-8', timeout=120)
        assert refusal.returncode in (0, 3), refusal.stderr
        assert 'Names left alone: yours.obj:' in refusal.stderr and 'storage' in refusal.stderr, refusal.stderr
        if args.service:
            with Client(args.service, withheld, ('--object-root', str(wobjects))) as client:
                opened = client.call('project.open', {'path':str(wproject), 'image':str(wimage)})
                draft = client.call('draft.begin', {'snapshot':opened['snapshot']['snapshot']})
                preview = client.call('diff.name_proposals', {**draft_params(draft), 'objects_folder':str(wobjects)})
                refused = [row for row in preview['rows']['entries'] if row.get('kind') == 'left-alone']
                assert refused and all(not row['selectable'] and 'yours.obj' in row['reason'] and 'storage' in row['reason'] for row in refused), preview
        print('Name proposals CLI: read-only preview, CSV, explicit rename and check passed')


if __name__ == '__main__':
    main()
