"""Exercise review and adoption of strict v2 switch storage through the CLI."""

import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from service_rpc_workflow import Client, apply, commit, draft_params
from switch_storage_v2_workflow import f, save_case


KIND = 'function-owned-switch-storage-v2'


def fixture(root, count=2, wrong_target=False):
    case = f.direct(count)
    if wrong_target:
        manifest, tables, sections, image, detail = case
        entry = next(iter(tables['relocs'].values()))
        at = int(entry['source'], 0)
        target = int(detail['tables'][0]['rva'], 0)
        entry.update(target='table', addend='0', observed_target=hex(target))
        data = bytearray(image.data)
        struct.pack_into('<I', data, 0x200 + at - 0x1000, image.base + target)
        case = manifest, tables, sections, f.v.Pe(bytes(data)), detail
    project, image = save_case(root, case)
    shutil.rmtree(project / 'evidence')
    (project / 'sources.csv').unlink()
    detail = dict(case[-1], dependency_digest='')
    source = {'op': 'metadata', 'family': 'sources', 'add': True, 'id': 'source',
              'fields': {'label': 'Reviewed test fixture', 'sha256': f.v.sha256(b'switch fixture'), 'records': '1'}}
    return project, image, {'detail': json.dumps(detail), 'prerequisite_operations': [source]}


def files(project, include_internal=False):
    # Opening a project creates the shared transaction lock, including for reads.
    lock = project / '.local' / 'diffzilla' / 'lock'
    return {path.relative_to(project): path.read_bytes() for path in project.rglob('*')
            if path.is_file() and path != lock and (include_internal
                or not any(part.startswith('.') for part in path.relative_to(project).parts))}


def cli_run(cli, project, image, document, *options, owner='function'):
    file_path = project.parent / 'review.json'
    file_path.write_text(json.dumps(document), encoding='utf-8')
    return subprocess.run([str(cli), 'switch-storage', str(project), '--image', str(image), '--owner', owner,
                           '--file', str(file_path), *options], capture_output=True, text=True, encoding='utf-8', timeout=30)


def expect_exit(result, code):
    assert result.returncode == code, (result.returncode, result.stdout, result.stderr)


def adoption(document, prerequisites):
    return [*prerequisites, {'op': 'metadata', 'family': 'evidence', 'add': True, 'id': 'proof',
                            'fields': {'kind': KIND, 'entity': 'function', 'source': 'source', 'record': '1',
                                       'detail': document['detail']}}]


def service_draft(client, project, image):
    opened = client.call('project.open', {'path': str(project), 'image': str(image)})
    return opened['project'], client.call('draft.begin', {'snapshot': opened['snapshot']['snapshot']})


def service_preview(client, draft, document, owner):
    return client.call('inspect.switch_storage_preview', {'ctx': draft_params(draft), 'owner_id': owner, **document})


def exercise(cli, service, root, count):
    project, image, input_document = fixture(root / 'cli', count)
    initial = files(project, include_internal=True)
    rpc_fixture = root / 'rpc'
    if service:
        shutil.copytree(project, rpc_fixture)
    preview = cli_run(cli, project, image, input_document, '--preview', '--json')
    expect_exit(preview, 0)
    review = json.loads(preview.stdout)
    prerequisites = input_document['prerequisite_operations']
    assert review['ready'] and review['prerequisite_operations'] == prerequisites, review
    assert files(project, include_internal=True) == initial
    if count == 145:
        detail = json.loads(review['detail'])
        assert int(detail['tables'][0]['size'], 0) == 145 * 4
        assert 'entries' not in detail['tables'][0]
        # Enumerating the UUIDs in the detail would exceed the RPC text limit.
        assert len(json.dumps(list(f.direct(count)[1]['relocs']))) > 4096
    else:
        text = cli_run(cli, project, image, input_document, '--preview')
        expect_exit(text, 0)
        assert 'Switch storage for function' in text.stdout and review['dependency_digest'] in text.stdout
        assert files(project, include_internal=True) == initial

    apply_options = ('--apply', '--evidence', 'proof', '--source', 'source', '--record', '1', '--json')
    stale = dict(review, detail=json.dumps(dict(json.loads(review['detail']), dependency_digest='0' * 64)))
    refused = cli_run(cli, project, image, stale, *apply_options)
    expect_exit(refused, 1)
    reason = 'function-owned-switch-storage-v2: stale project dependency digest'
    assert reason in refused.stderr, refused.stderr
    assert files(project, include_internal=True) == initial
    saved = cli_run(cli, project, image, review, *apply_options)
    expect_exit(saved, 0)
    change = json.loads(saved.stdout)
    assert change['change_id'] and change['before_digest'] != change['after_digest']
    after = files(project)
    assert any(path.parts[0] == 'evidence' for path in after), after.keys()
    assert Path('sources.csv') in after

    if service:
        with Client(service, root) as client:
            handle, draft = service_draft(client, rpc_fixture, image)
            rpc_review = service_preview(client, draft, input_document, 'function')
            assert rpc_review['ready'] and rpc_review['detail'] == review['detail'], rpc_review
            bad = client.receive(client.send('draft.apply', {**draft_params(draft),
                'operations': adoption(stale, prerequisites), 'description': 'Try a stale storage proof'}))
            assert reason in bad['error']['message'], bad
            draft, _ = apply(client, draft, adoption(rpc_review, prerequisites))
            commit(client, handle, draft, 'switch-storage-cli-parity')
        assert after == files(rpc_fixture), (after.keys(), files(rpc_fixture).keys())

    undone = subprocess.run([str(cli), 'undo', str(project), '--change', change['change_id']],
                            capture_output=True, text=True, encoding='utf-8', timeout=30)
    expect_exit(undone, 0)
    assert files(project) == initial


def refusals(cli, service, root):
    for owner, wrong_target in (('table', False), ('function', True)):
        folder = root / owner
        project, image, document = fixture(folder, wrong_target=wrong_target)
        initial = files(project, include_internal=True)
        output = cli_run(cli, project, image, document, '--preview', '--json', owner=owner)
        expect_exit(output, 1)
        preview = json.loads(output.stdout)
        assert not preview['ready'] and len(preview['refusals']) == 1, preview
        reason = ('pointer destination outside executable spans' if wrong_target
                  else 'owner needs reviewed external function size')
        assert preview['refusals'] == [f'{KIND}: {reason}'], preview
        assert files(project, include_internal=True) == initial
        if service:
            with Client(service, folder) as client:
                _, draft = service_draft(client, project, image)
                rpc_preview = service_preview(client, draft, document, owner)
                assert rpc_preview['refusals'] == preview['refusals'], (rpc_preview, preview)


def prerequisite_limit(cli, service, root):
    # A preview takes one fewer prerequisite than a draft group, because the adoption is the last
    # operation in the same group. 33 is the count a real production switch needed.
    for count, accepted in ((33, True), (1023, True), (1024, False)):
        folder = root / str(count)
        project, image, document = fixture(folder)
        source = document['prerequisite_operations'][0]
        labels = [{'op': 'metadata', 'family': 'sources', 'id': 'source',
                   'fields': {'label': f'Reviewed test fixture {index}'}} for index in range(count - 1)]
        document = dict(document, prerequisite_operations=[source, *labels])
        initial = files(project, include_internal=True)
        output = cli_run(cli, project, image, document, '--preview', '--json')
        if not accepted:
            expect_exit(output, 1)
            assert 'at most 1023 operations' in output.stderr, output.stderr
            assert files(project, include_internal=True) == initial
            if service:
                with Client(service, folder) as client:
                    _, draft = service_draft(client, project, image)
                    refused = client.receive(client.send('inspect.switch_storage_preview', {
                        'ctx': draft_params(draft), 'owner_id': 'function', **document}))
                    assert 'at most 1023 operations' in refused['error']['message'], refused
            continue
        expect_exit(output, 0)
        review = json.loads(output.stdout)
        assert review['ready'] and len(review['prerequisite_operations']) == count, review
        if service:
            with Client(service, folder) as client:
                _, draft = service_draft(client, project, image)
                rpc_review = service_preview(client, draft, document, 'function')
                assert rpc_review['ready'] and rpc_review['detail'] == review['detail'], rpc_review
        saved = cli_run(cli, project, image, review, '--apply', '--evidence', 'proof', '--source', 'source',
                        '--record', '1', '--json')
        expect_exit(saved, 0)
        assert any(path.parts[0] == 'evidence' for path in files(project))


def size_edits(cli, service, root):
    """Every way to size data that an owner refers to renews the owner's proof the same way."""
    far = 0x1200
    root.mkdir(parents=True, exist_ok=True)
    # mov eax,[esp+4]; mov edx,offset far
    case = f.direct(2, b'\x8b\x44\x24\x04\xba' + struct.pack('<I', 0x400000 + far))
    tables = case[1]
    tables['symbols']['far'] = dict(tables['symbols']['table'], id='far', name='far', rva=hex(far), size='')
    tables['relocs']['far-use'] = dict(tables['relocs']['dispatch'], id='far-use', source='0x1005', target='far',
                                       observed_target=hex(far))
    project, image = save_case(root / 'base', case)
    shutil.rmtree(project / 'evidence')
    (project / 'sources.csv').unlink()
    source = {'op': 'metadata', 'family': 'sources', 'add': True, 'id': 'source',
              'fields': {'label': 'Reviewed test fixture', 'sha256': f.v.sha256(b'switch fixture'), 'records': '1'}}
    document = {'detail': json.dumps(dict(case[-1], dependency_digest='')), 'prerequisite_operations': [source]}
    review = cli_run(cli, project, image, document, '--preview', '--json')
    expect_exit(review, 0)
    expect_exit(cli_run(cli, project, image, json.loads(review.stdout), '--apply', '--evidence', 'proof',
                        '--source', 'source', '--record', '1', '--json'), 0)

    def run(*arguments):
        return subprocess.run([str(cli), *map(str, arguments)], capture_output=True, text=True, encoding='utf-8', timeout=30)

    initial = files(project)
    inspected = run('inspect', project)
    expect_exit(inspected, 0)
    digest = next(line.split()[-1] for line in inspected.stdout.splitlines() if line.startswith('Mapping snapshot'))
    request, names = root / 'size.toml', root / 'names.csv'
    request.write_text(f'schema_version = 1\ndescription = "Size far"\nbase_digest = "{digest}"\n\n'
                       '[[edit]]\nop = "symbol"\nid = "far"\nsize = 8\n', encoding='utf-8', newline='\n')
    names.write_text(f'address,name,size,kind\n{0x400000 + far:#x},far,8,data\n', encoding='utf-8', newline='\n')
    projects = {way: root / way / 'project' for way in ('edit', 'names', 'draft', 'draft-names')}
    for folder in projects.values():
        shutil.copytree(project, folder, ignore=shutil.ignore_patterns('.local'))

    refused = run('edit', projects['edit'], '--changes', request)
    expect_exit(refused, 1)
    assert 'with the original image attached this edit can also prove the owner again' in refused.stderr, refused.stderr
    assert files(projects['edit']) == initial
    expect_exit(run('edit', projects['edit'], '--changes', request, '--image', image), 0)
    after = files(projects['edit'])
    changed = {path.parts[0] for path in after if after[path] != initial.get(path)}
    assert changed == {'evidence', 'symbols'}, changed
    expect_exit(run('check', projects['edit'], '--image', image), 0)

    expect_exit(run('names-list', projects['names'], '--image', image, '--file', names, '--apply'), 0)
    assert files(projects['names']) == after

    if service:
        with Client(service, root, ('--import-root', str(root))) as client:
            handle, draft = service_draft(client, projects['draft'], image)
            draft, _ = apply(client, draft, [{'op': 'symbol', 'id': 'far', 'size': 8}])
            commit(client, handle, draft, 'size-far')
            assert files(projects['draft']) == after
            handle, draft = service_draft(client, projects['draft-names'], image)
            plan = client.call('names.plan', {**draft_params(draft), 'path': str(names)})
            draft = client.call('draft.apply_names_list', {
                **draft_params(draft), 'path': str(names), 'expected_digest': plan['digest'],
                'description': 'Size far', 'confirm_uncalled_functions': False})['draft']
            commit(client, handle, draft, 'names-far')
            assert files(projects['draft-names']) == after


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--cli', type=Path, required=True)
    parser.add_argument('--service', type=Path)
    parser.add_argument('--case', choices=('review', 'large', 'refuse', 'prerequisites', 'sizes'), required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='switch-storage-cli-') as folder:
        root = Path(folder)
        if args.case == 'refuse':
            refusals(args.cli, args.service, root)
        elif args.case == 'prerequisites':
            prerequisite_limit(args.cli, args.service, root)
        elif args.case == 'sizes':
            size_edits(args.cli, args.service, root)
        else:
            exercise(args.cli, args.service, root, 145 if args.case == 'large' else 2)


if __name__ == '__main__':
    main()
