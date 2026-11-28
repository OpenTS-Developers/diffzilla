"""Native storage proof and RPC byte-basis controls; generated PEs are never run.

Checks include independent semantic replay and published equal-byte controls.
Changed/unknown publication and counterfeits have a separate package workflow.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from switch_storage_v2_workflow import f, HEADERS, write_rows, ROOT, v
from comparison_storage_workflow import comparison
from service_rpc_workflow import Client, canonical, draft_params


def save(root, physical, name, direct=False, exact_allocation=False):
    absolute_case = name.startswith('seh-') or name.startswith('abs-call')
    call_case = name.startswith('abs-call')
    if absolute_case:
        prefix = bytes.fromhex('ff1500000000' if call_case else '648b3500000000') + bytes.fromhex('8b442404')
        case = f.direct(count=4, prefix=prefix)
    else:
        case = f.direct(count=4) if direct else f.compressed(count=4, selector_count=6)
    if physical:
        case = comparison(case, [0x1000] if call_case else [])
    manifest, tables, sections, image, detail = copy.deepcopy(case)
    raw = bytearray(image.data)
    owner, entry = int(detail['owner_rva'], 0), int(detail['tables'][0]['rva'], 0)
    selector = int(detail['tables'][0]['selectors'][0]['rva'], 0) if detail['tables'][0]['selectors'] else None
    if exact_allocation:
        tables['contribs'][tables['symbols']['function']['contribution']]['size'] = hex(int(detail['storage_end'], 0) - owner)
    patches = []
    expected = name not in ('unknown-selector', 'bad-padding', 'wrong-observation', 'rejected-wrap',
        'seh-bad-observation', 'seh-bad-intent', 'seh-unknown', 'seh-crossing-field', 'seh-duplicate', 'seh-image-interior')
    if call_case:
        expected = physical
    tables['evidence'].clear()
    tables['modules']['module']['name'] = 'Module'
    detail['dependency_digest'] = ''
    if absolute_case:
        manifest['required_features']['absolute-references'] = 1
        source = owner + (2 if call_case else 3)
        value, delta, observed = 0, 0, 0
        if name == 'seh-addend':
            value, delta = 8, -8
        elif name == 'seh-rva-shaped':
            value = observed = owner + 1
        elif name == 'seh-image-interior':
            value = observed = image.base + owner + 1
        elif name in ('seh-restored', 'seh-bad-observation', 'abs-call-restored'):
            observed = 4
        struct.pack_into('<I', raw, image.file_offset(source, 4), observed)
        if name == 'seh-crossing-field':
            source += 1
            value = observed = struct.unpack_from('<I', raw, image.file_offset(source, 4))[0]
        tables['symbols']['absolute'] = dict(id='absolute', name='__except_list' if value == 0 and not call_case else '__fixed_offset',
            display_name='', contribution='', rva='', binding='external', kind='data', size='', type='', catalog='',
            provenance='', absolute_value=str(value))
        reference = dict(id='absolute-field', contribution=tables['symbols']['function']['contribution'], source=hex(source),
            kind='dir32', target='absolute', addend=str(delta), observed_target='', state='accepted', provenance='',
            observed_absolute_value=str(0 if name == 'seh-bad-observation' else observed))
        tables['relocs']['absolute-field'] = reference
        if name == 'seh-duplicate':
            tables['relocs']['absolute-duplicate'] = dict(reference, id='absolute-duplicate')
        if name in ('seh-same', 'seh-restored', 'seh-bad-observation', 'seh-bad-intent', 'abs-call-same', 'abs-call-restored'):
            patches.append((source, struct.pack('<I', 4 if name == 'seh-bad-intent' else value + delta), 4))
        elif name == 'seh-unknown':
            patches.append((source, None, 4))
    elif name == 'same-entry':
        at = image.file_offset(entry, 4)
        patches.append((entry, bytes(raw[at:at + 4]), 4))
    elif name in ('changed-entry', 'wrong-observation'):

        reference = next(r for r in tables['relocs'].values() if int(r['source'], 0) == entry)
        reference['target'] = 'function'
        reference['addend'] = str(int(detail['owner_size'], 0) - 2) if direct else '0'
        if name == 'wrong-observation':
            reference['observed_target'] = hex(owner)
        patches.append((entry, struct.pack('<I', image.base + owner + int(reference['addend'])), 4))
    elif name == 'rejected-wrap':
        at = image.file_offset(0x1100, 4)
        assert at is not None
        raw[at:at + 4] = b'\0' * 4
        tables['relocs']['rejected-wrap'] = dict(id='rejected-wrap', contribution=tables['symbols']['function']['contribution'],
            source='0x1100', kind='dir32', target='function', addend='0', observed_target=hex((-image.base) & 0xffffffff),
            state='rejected', provenance='')
        patches.append((0x1100, struct.pack('<I', image.base + owner), 4))
    elif name == 'restored-opcode':
        at = image.file_offset(owner, 1)
        patches.append((owner, bytes(raw[at:at + 1]), 1))
        raw[at] = 0xcc
    elif name == 'known-selector':
        patches.append((selector, b'\x03', 1))
    elif name == 'unknown-selector':
        patches.append((selector, None, 1))
    elif name == 'unknown-disjoint':
        patches.append((0, None, 1))
    elif name == 'bad-padding':
        padding = owner + int(detail['code'][0]['size'], 0)
        assert padding < entry
        patches.append((padding, b'\xcc', 1))
    else:
        assert name == 'raw'
    manifest['image']['sha256'] = hashlib.sha256(raw).hexdigest()
    detail['image_sha256'] = manifest['image']['sha256']
    tables['sources']['source'] = dict(id='source', label='Synthetic native storage input',
        sha256=hashlib.sha256(b'storage input').hexdigest(), records='1')
    if patches:
        manifest['required_features']['post-link-patches'] = 1
        tables['sources']['compiler'] = dict(id='compiler', label='Synthetic compiler-byte evidence',
            sha256=hashlib.sha256(b'compiler storage input').hexdigest(), records=str(2 * len(patches)))
        for i, (at, payload, size) in enumerate(patches):
            identity = 'patch-' + str(i)
            d = dict(version=1, location='rva', offset=at, size=size,
                preimage_sha256=None if payload is None else hashlib.sha256(payload).hexdigest(), note='Caf' + chr(0xe9))
            tables['evidence'][identity] = dict(id=identity, kind='post-link-patch-v1', entity='image',
                source='compiler', record=str(2 * i + 1), detail=json.dumps(d, ensure_ascii=False, separators=(',', ':')))
            if payload is not None:
                tables['evidence']['bytes-' + str(i)] = dict(id='bytes-' + str(i), kind='post-link-preimage-v1',
                    entity=identity, source='compiler', record=str(2 * i + 2),
                    detail=json.dumps(dict(version=1, offset=0, bytes=payload.hex()), separators=(',', ':')))
    native = root / 'native'
    (native / 'modules').mkdir(parents=True)
    (native / 'types').mkdir()
    lines = ['format = "diffzilla-project"', 'revision = 2', 'files = []', 'id = "project"', 'name = "Synthetic compiler storage preview"']
    lines += ['[image]', 'id = "image"', 'name = "synthetic.exe"', 'format = "pe32"', 'machine = "i386"',
        'sha256 = ' + json.dumps(manifest['image']['sha256']), 'image_base = ' + str(image.base), 'image_size = ' + str(image.size)]
    (native / 'project.toml').write_text('\n'.join(lines) + '\n', encoding='utf-8', newline='')
    (native / 'modules/module.toml').write_text('id="module"\nname="Module"\nobject_path="module.obj"\n', encoding='utf-8', newline='')
    write_rows(native / 'sections.csv', HEADERS['sections'], sections.values())
    write_rows(native / 'sources.csv', HEADERS['sources'], tables['sources'].values())
    for family in ('contribs', 'symbols', 'relocs', 'evidence'):
        partition = 'idrange-00000000-100000000.csv' if family == 'evidence' else '00001000-00002000.csv'
        rows = sorted(tables[family].values(), key=lambda r: (
            int(r['source'], 0) if family == 'relocs' else int(r['rva'] or '0', 0) if family in ('contribs', 'symbols') else 0, r['id']))
        header = list(HEADERS[family])
        if absolute_case and family in ('symbols', 'relocs'):
            column = 'absolute_value' if family == 'symbols' else 'observed_absolute_value'
            header.append(column)
            for row in rows:
                row.setdefault(column, '')
        if family == 'symbols' and absolute_case:
            write_rows(native / family / partition, header, [r for r in rows if r['rva']])
            write_rows(native / family / 'idrange-00000000-100000000.csv', header, [r for r in rows if not r['rva']])
        else:
            write_rows(native / family / partition, header, rows)
    original = root / 'original.exe'
    original.write_bytes(raw)
    request = root / 'request.json'
    request.write_text(json.dumps(dict(owner_id='function', detail=detail, symbols=[], references=[])), encoding='utf-8', newline='')
    descriptor = root / 'descriptor.json'
    descriptor.write_text(json.dumps(detail), encoding='utf-8', newline='')
    changed = any(payload is None or bytes(raw[image.file_offset(at, size):image.file_offset(at, size) + size]) != payload
                  for at, payload, size in patches)
    return native, original, request, descriptor, detail, expected, manifest, tables, sections, changed


def independent(root, manifest, tables, sections, detail, reply, expected):
    spec = importlib.util.spec_from_file_location('storage_compiler_post_link', ROOT / 'tools/verify_post_link.py')
    post_link = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(post_link)
    package = dict(schema_version=3)
    if reply['byte_basis'] == 'compiler-preimage-v1':
        package.update(post_link_patch_set_sha256=reply['post_link_patch_set_sha256'])
    # This isolates independently bounded semantic replay. Actual publication,
    # capture gates and artifact counterfeits have a separate package workflow.
    image = post_link.compiler_image(v, manifest, package, tables, v.Pe((root / 'original.exe').read_bytes()))
    tables = copy.deepcopy(tables)
    d = json.loads(reply['detail']) if expected else copy.deepcopy(detail)
    if not expected:
        d['dependency_digest'] = f.v2.canonical_digest(v, manifest, tables, sections, tables['symbols']['function'], d)
    row = dict(id='proof', kind=f.v2.COMPARISON_KIND if 'contract' in d else f.v2.FAMILY + '-v2',
               entity='function', source='source', record='1', detail=json.dumps(d, separators=(',', ':')))
    tables['evidence']['proof'] = row
    meta = f.v2.Replay(v, manifest, tables, sections, None, f.v2.Budget(v))
    meta.owner(row, semantic=False)
    replay = f.v2.Replay(v, manifest, tables, sections, image, f.v2.Budget(v))
    try:
        replay.owner(row)
    except ValueError:
        assert not expected, (root.name, reply)
    else:
        assert expected, (root.name, 'Independent replay accepted invalid compiler proof')


def run(arguments, root, physical, name):
    native, original, request, descriptor, detail, expected, manifest, tables, sections, _changed = save(root, physical, name)
    before = canonical(native)
    reply_path = root / 'native-result.json'
    subprocess.run([str(arguments.native_test), '--real-preview', str(native), str(original), str(request), str(reply_path)],
                   check=True, timeout=60)
    reply = json.loads(reply_path.read_text(encoding='utf-8'))
    assert reply['ready'] == expected, (physical, name, reply)
    if arguments.independent:
        independent(root, manifest, tables, sections, detail, reply, expected)
    basis = 'compiler-preimage-v1' if 'post-link-patches' in manifest['required_features'] else 'raw-image'
    assert reply['byte_basis'] == basis and ((reply['post_link_patch_set_sha256'] is None) == (basis == 'raw-image')), reply
    with Client(arguments.service, root, ('--workers', '1', '--job-workers', '1')) as client:
        opened = client.call('project.open', dict(path=str(native), image=str(original)))
        snapshot = client.call('project.pin', dict(project=opened['project']))['snapshot']
        view = client.call('view.open', dict(snapshot=snapshot))['view']
        draft = client.call('draft.begin', dict(snapshot=snapshot))
        state = client.call('draft.info', dict(draft=draft['draft']))
        for ctx in ({'view': view}, draft_params(draft)):
            preview = client.call('inspect.switch_storage_preview', dict(ctx=ctx, owner_id='function', detail=json.dumps(detail)))
            assert preview['ready'] == expected, (physical, name, preview)
            assert preview['byte_basis'] == basis and preview['post_link_patch_set_sha256'] == reply['post_link_patch_set_sha256'], preview
            if expected:
                assert preview['detail'] == reply['detail'], (physical, name, preview, reply)
        early = client.call('inspect.switch_storage_preview', dict(ctx=draft_params(draft), owner_id='function',
            detail=json.dumps(detail), prerequisite_operations=[dict(op='symbol', id='missing-symbol', name='_missing')]))
        assert not early['ready'] and early['byte_basis'] == basis and early['post_link_patch_set_sha256'] is None, early
        assert client.call('draft.info', dict(draft=draft['draft'])) == state
        stale = client.receive(client.send('inspect.switch_storage_preview', dict(
            ctx={**draft_params(draft), 'generation': '0xffff'}, owner_id='function', detail=json.dumps(detail))))
        assert 'error' in stale and client.call('draft.info', dict(draft=draft['draft'])) == state
        if expected:
            rid = next(r['id'] for r in tables['relocs'].values() if int(r['source'], 0) == int(detail['tables'][0]['rva'], 0))
            facts = client.call('inspect.reference', dict(ctx=draft_params(draft), id=rid))['facts']['reference']
            fixed_facts = (client.call('inspect.reference', dict(ctx=draft_params(draft), id='absolute-field'))['facts']['reference']
                           if 'absolute-field' in tables['relocs'] else None)
            proof = dict(op='metadata', family='evidence', id='storage-proof', add=True,
                fields=dict(kind=f.v2.COMPARISON_KIND if physical else f.v2.FAMILY + '-v2', entity='function',
                            source='source', record='1', detail=reply['detail']))
            draft = client.call('draft.apply', dict(**draft_params(draft), description='Reviewed compiler storage proof',
                operations=[proof]))['draft']
            proposal = json.loads(reply['detail']); proposal['dependency_digest'] = ''
            rename = dict(op='symbol', id='table', name='_reviewed_storage_table')
            state = client.call('draft.info', dict(draft=draft['draft']))
            refreshed = client.call('inspect.switch_storage_reproof_preview', dict(ctx=draft_params(draft),
                roots=[dict(owner_id='function', evidence_id='storage-proof', detail=json.dumps(proposal))],
                prerequisite_operations=[rename]))
            assert refreshed['ready'] and len(refreshed['updates']) == 1, (physical, name, refreshed)
            update = refreshed['updates'][0]
            assert update['byte_basis'] == basis and update['post_link_patch_set_sha256'] == reply['post_link_patch_set_sha256'], update
            assert json.loads(update['detail'])['dependency_digest'] != json.loads(reply['detail'])['dependency_digest']
            assert client.call('draft.info', dict(draft=draft['draft'])) == state
            replacement = dict(op='metadata', family='evidence', id='storage-proof', fields=dict(detail=update['detail']))
            draft = client.call('draft.apply', dict(**draft_params(draft), description='Reviewed same-claim storage refresh',
                operations=[rename, replacement]))['draft']
            checked = client.call('draft.check', draft_params(draft))
            errors = [d for d in checked['diagnostics'] if d.get('severity') == 'error']
            assert not errors, (physical, name, checked)
            draft = client.call('draft.undo', draft_params(draft))
            draft = client.call('draft.redo', draft_params(draft))
            assert client.call('inspect.reference', dict(ctx=draft_params(draft), id=rid))['facts']['reference'] == facts
            if fixed_facts is not None:
                assert client.call('inspect.reference', dict(ctx=draft_params(draft), id='absolute-field'))['facts']['reference'] == fixed_facts
        client.call('draft.discard', draft_params(draft))
    if expected and basis == 'compiler-preimage-v1':
        subprocess.run([str(arguments.service_driver), '--storage-preview-owned', str(native), str(original), str(descriptor)],
                       check=True, timeout=60)
    if arguments.independent and name in ('same-entry', 'seh-raw', 'seh-same', 'seh-addend', 'seh-rva-shaped', 'abs-call') and expected:
        package_root = root / 'equal-byte-package'
        exported_request = json.loads(request.read_text(encoding='utf-8'))
        exported_request['export_output'] = str(package_root)
        exported_request['check_retained'] = True
        exported_request_path = root / 'export-request.json'
        exported_request_path.write_text(json.dumps(exported_request), encoding='utf-8', newline='')
        exported_reply = root / 'export-result.json'
        subprocess.run([str(arguments.native_test), '--real-preview', str(native), str(original),
                        str(exported_request_path), str(exported_reply)], check=True, timeout=60)
        result = json.loads(exported_reply.read_text(encoding='utf-8'))
        assert result['ready'] and result.get('exported') == 1 and result.get('blocked') == 0 and result.get('retained_storage'), result
        v.verify(package_root / 'native', package_root / 'export', original, 'module')
    assert canonical(native) == before, (physical, name, 'Preview modified canonical metadata')
    print(('comparison' if physical else 'strict') + '/' + name + ': native and RPC basis/readiness checked', flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--native-test', type=Path, required=True)
    parser.add_argument('--service', type=Path, required=True)
    parser.add_argument('--service-driver', type=Path, required=True)
    parser.add_argument('--independent', action='store_true')
    parser.add_argument('--case', action='append', dest='cases')
    args = parser.parse_args()
    for key in ('native_test', 'service', 'service_driver'):
        setattr(args, key, getattr(args, key).resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix='diffzilla-storage-compiler-preview-') as temporary:
        parent = Path(temporary)
        for physical in (False, True):
            for name in (args.cases or ('raw', 'same-entry', 'changed-entry', 'restored-opcode', 'known-selector',
                    'unknown-selector', 'bad-padding', 'wrong-observation', 'rejected-wrap',
                    'seh-raw', 'seh-same', 'seh-addend', 'seh-restored', 'seh-rva-shaped', 'seh-bad-observation',
                    'seh-bad-intent', 'seh-unknown', 'seh-crossing-field', 'seh-duplicate', 'seh-image-interior',
                    'abs-call', 'abs-call-same')):
                run(args, parent / (('comparison-' if physical else 'strict-') + name), physical, name)


if __name__ == '__main__':
    main()
