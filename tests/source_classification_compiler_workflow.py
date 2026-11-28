"""Synthetic native compiler-view source classifications; never execute a fixture PE."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from source_classification_workflow import fixture, save, evidence, load, ROOT, v, sc

post_link = load("classification_post_link", ROOT / "tools/verify_post_link.py")
INDEPENDENT = False
SERVICE = None
SERVICE_DRIVER = None
CLI = None

def canonical(project):
    return {p.relative_to(project): p.read_bytes() for p in project.rglob("*") if p.is_file()
            and not any(part.startswith(".") for part in p.relative_to(project).parts)}

def independent(manifest, tables, sections, raw, descriptor, reply, expected):
    manifest = copy.deepcopy(manifest)
    manifest["schema_version"] = 3
    manifest.setdefault("required_features", {})[sc.FAMILY] = 1
    image = post_link.compiler_image(v, manifest, reply["capture"], tables, v.Pe(bytes(raw)))
    tables = copy.deepcopy(tables)
    detail = json.loads(reply["detail"]) if expected else {**descriptor, "dependency_digest": "0" * 64}
    row = evidence(detail)
    tables["evidence"][row["id"]] = row
    if not expected:
        replay = sc.Replay(v, manifest, tables, sections, image)
        original = replay.dependency
        captured = {}
        def dependency(*args):
            captured["digest"] = original(*args)
            return captured["digest"]
        replay.dependency = dependency
        try:
            replay.claim(row, semantic=False)
        except ValueError:
            pass
        assert "digest" in captured, (descriptor, captured)
        detail["dependency_digest"] = captured["digest"]
        row["detail"] = json.dumps(detail, sort_keys=True, separators=(",", ":"))
    try:
        claims = sc.classifications(v, manifest, tables, sections, image)
    except ValueError as error:
        assert not expected, (descriptor, reply)
        if 'IAT overlaps source view' in reply.get('error', ''):
            assert 'IAT source-view overlap' in str(error), str(error)
    else:
        assert expected and len(claims) == 1, (descriptor, reply)
    if expected and 'post-link-patches' in manifest.get('required_features', {}):
        for version, schema in [(True, 3), (0, 3), (2, 3), ('1', 3), (1, 2)]:
            invalid = copy.deepcopy(manifest)
            invalid['schema_version'] = schema
            invalid['required_features']['post-link-patches'] = version
            try:
                sc.classifications(v, invalid, tables, sections, image=None)
            except ValueError as error:
                assert 'compiler feature/schema' in str(error), str(error)
            else:
                raise AssertionError('Metadata-only replay accepted invalid compiler feature/schema')


def service_case(directory, descriptor, reply, expected, changed):
    from service_rpc_workflow import Client, draft_params
    project=directory/'native'
    with Client(SERVICE, directory, ('--workers','1','--job-workers','1')) as client:
        opened=client.call('project.open',dict(path=str(project),image=str(directory/'original.exe')))
        snapshot=client.call('project.pin',dict(project=opened['project']))['snapshot']
        view=client.call('view.open',dict(snapshot=snapshot))['view']
        draft=client.call('draft.begin',dict(snapshot=snapshot))
        before=client.call('draft.info',dict(draft=draft['draft']))
        basis='compiler-preimage-v1' if 'post_link_patch_version' in reply['capture'] else 'raw-image'
        capture=reply['capture'].get('post_link_patch_set_sha256')
        for ctx in ({'view':view},draft_params(draft)):
            preview=client.call('inspect.switch_storage_preview',dict(ctx=ctx,owner_id='hint',detail=json.dumps(descriptor)))
            assert preview['ready']==expected, (directory.name, preview)
            assert preview['byte_basis']==basis and preview['post_link_patch_set_sha256']==capture, preview
            if expected:
                assert preview['detail']==reply['detail'], (directory.name, preview, reply)
        assert client.call('draft.info',dict(draft=draft['draft']))==before
        early=client.call('inspect.switch_storage_preview',dict(ctx=draft_params(draft),owner_id='hint',detail=json.dumps(descriptor),
            prerequisite_operations=[dict(op='symbol',id='missing-symbol',name='_missing')]))
        assert not early['ready'] and early['byte_basis']==basis and early['post_link_patch_set_sha256'] is None,early
        assert client.call('draft.info',dict(draft=draft['draft']))==before
        stale=client.receive(client.send('inspect.switch_storage_preview',dict(ctx={**draft_params(draft),'generation':'0xffff'},
            owner_id='hint',detail=json.dumps(descriptor))))
        assert 'error' in stale and client.call('draft.info',dict(draft=draft['draft']))==before
        if expected:
            original=client.call('inspect.reference',dict(ctx=draft_params(draft),id='hint'))['facts']['reference']
            operation=dict(op='metadata',family='evidence',id='classification',add=True,
                fields=dict(kind=sc.KIND,entity='hint',source='source',record='1',detail=reply['detail']))
            draft=client.call('draft.apply',dict(**draft_params(draft),description='Reviewed compiler classification',operations=[operation]))['draft']
            root=json.loads(reply['detail']);root['dependency_digest']=''
            rename=dict(op='symbol',id='view',name='_reviewed_event_names')
            before_refresh=client.call('draft.info',dict(draft=draft['draft']))
            refreshed=client.call('inspect.switch_storage_reproof_preview',dict(ctx=draft_params(draft),
                roots=[dict(owner_id='hint',evidence_id='classification',detail=json.dumps(root))],prerequisite_operations=[rename]))
            assert refreshed['ready'] and len(refreshed['updates'])==1, (directory.name,refreshed)
            update=refreshed['updates'][0]
            assert update['byte_basis']==basis and update['post_link_patch_set_sha256']==capture, update
            assert json.loads(update['detail'])['dependency_digest']!=json.loads(reply['detail'])['dependency_digest']
            assert before_refresh==client.call('draft.info',dict(draft=draft['draft']))
            replacement=dict(op='metadata',family='evidence',id='classification',fields=dict(detail=update['detail']))
            draft=client.call('draft.apply',dict(**draft_params(draft),description='Reviewed same-claim refresh',operations=[rename,replacement]))['draft']
            checked=client.call('draft.check',draft_params(draft))
            errors=[d for d in checked['diagnostics'] if d.get('severity')=='error']
            assert not errors,checked
            draft=client.call('draft.undo',draft_params(draft));draft=client.call('draft.redo',draft_params(draft))
            assert client.call('inspect.reference',dict(ctx=draft_params(draft),id='hint'))['facts']['reference']==original
        client.call('draft.discard',draft_params(draft))
    if SERVICE_DRIVER and expected and directory.name in ('raw','restored-base'):
        result=subprocess.run([str(SERVICE_DRIVER),'--source-preview-owned',str(project),str(directory/'original.exe'),str(directory/'request.json')],
            capture_output=True,text=True,encoding='utf-8',timeout=90)
        assert result.returncode==0,(directory.name,result.stdout,result.stderr)


def package_case(driver,directory,manifest,tables,sections,descriptor,reply,expected):
    import shutil
    native=directory/'publication'/'native'
    shutil.copytree(directory/'native',native,ignore=shutil.ignore_patterns('.*'))
    manifest=copy.deepcopy(manifest);manifest['schema_version']=3
    manifest.setdefault('required_features',{})[sc.FAMILY]=1
    tables=copy.deepcopy(tables)
    detail=json.loads(reply['detail']) if expected else {**descriptor,'dependency_digest':'0'*64}
    row=evidence(detail);tables['evidence'][row['id']]=row
    if not expected:
        replay=sc.Replay(v,manifest,tables,sections,image=None);original=replay.dependency;captured={}
        def dependency(*args):
            captured['digest']=original(*args);return captured['digest']
        replay.dependency=dependency
        try:replay.claim(row,semantic=False)
        except ValueError:pass
        assert 'digest' in captured,(directory.name,captured)
        detail['dependency_digest']=captured['digest'];row['detail']=json.dumps(detail,sort_keys=True,separators=(',',':'))
    save(native,sections.values(),tables)
    image=directory/'original.exe'
    # A negative row carries a matching digest, so plain check and export reuse it; check --full proves it.
    checked=subprocess.run([str(CLI),'check',str(native),'--module','module','--image',str(image),'--full'],capture_output=True,text=True,encoding='utf-8',timeout=90)
    assert (checked.returncode==0)==expected,(directory.name,checked.stdout,checked.stderr)
    if not expected:return
    package=directory/'publication'/'package'
    exported=subprocess.run([str(CLI),'export',str(native),'--module','module','--image',str(image),'--out',str(package)],capture_output=True,text=True,encoding='utf-8',timeout=90)
    assert exported.returncode==0,(directory.name,exported.stdout,exported.stderr)
    if expected:
        v.verify(native,package,image,'module')
        compared=subprocess.run([str(driver),'--source-package',str(native),str(image),str(package)],capture_output=True,text=True,encoding='utf-8',timeout=90)
        assert compared.returncode==0,(directory.name,compared.stdout,compared.stderr)
        if directory.name=='changed-token':
            helpers=load('source_counterfeits',ROOT/'tests/data_view_compiler_workflow.py')
            original=v.Pe(post_link.read_source(image)).read(0x3082,4)
            def raw_payload(coff):
                data=bytearray(coff.data);symbol=coff.symbol('_event_names')
                section=coff.sections[symbol['section']-1]
                start=section['raw']+symbol['value']+0x12
                assert data[start:start+4]!=original
                data[start:start+4]=original
                return bytes(data)
            fake=directory/'publication'/'counterfeit-raw-payload'
            helpers.counterfeit(package,fake,'module',raw_payload)
            try:v.verify(native,fake,image,'module')
            except ValueError:pass
            else:raise AssertionError('Rehashed raw source payload was accepted')
            import csv
            fake=directory/'publication'/'counterfeit-source-annotation';shutil.copytree(package,fake)
            rows=v.rows_at(fake,'reference-source-classification-v1');assert len(rows)==1
            rows[0]['element_size']='4'
            path=next(fake.glob('reference-source-classification-v1*.csv'))
            with path.open('w',encoding='utf-8',newline='') as stream:
                writer=csv.DictWriter(stream,fieldnames=sc.COLUMNS,lineterminator='\n');writer.writeheader();writer.writerows(rows)
            helpers.rehash(fake)
            try:v.verify(native,fake,image,'module')
            except ValueError:pass
            else:raise AssertionError('Rehashed source annotation was accepted')

    else:
        assert not list(package.glob('**/*.obj')),'Invalid classification published a comparison object'


def run_case(driver, root, name, patches=(), change_raw=None, adjust=None, expected=True, reason=None, extend=0):
    directory = root / name
    manifest, tables, sections, image, descriptor = fixture(directory)
    raw = bytearray(image.data)
    if extend:
        raw.extend(bytes(extend - len(raw)))
    if change_raw:
        change_raw(raw, tables)
    old_hash = manifest['image']['sha256']
    manifest['image']['sha256'] = hashlib.sha256(raw).hexdigest()
    descriptor['image_sha256'] = manifest['image']['sha256']
    descriptor['reference'] = copy.deepcopy(tables['relocs']['hint'])
    image_path = directory / 'original.exe'
    image_path.write_bytes(raw)
    project = directory / 'native'
    path = project / 'project.toml'
    data = path.read_bytes().decode('utf-8').replace(old_hash, manifest['image']['sha256'])
    overlays = []
    if patches:
        manifest['schema_version'] = 3
        manifest['required_features'] = {'post-link-patches': 1}
        tables['sources']['compiler'] = dict(id='compiler', label='Synthetic compiler-byte facts',
            sha256=hashlib.sha256(b'compiler bytes').hexdigest(), records=str(2 * len(patches)))
        for index, (location, start, payload, size) in enumerate(patches):
            identity = 'patch-' + str(index)
            physical = start if location == 'file' else image.file_offset(start, size)
            assert physical is not None
            detail = dict(version=1, location=location, offset=start, size=size,
                preimage_sha256=None if payload is None else hashlib.sha256(payload).hexdigest(), note=('Caf' + chr(0xe9)) if name == 'changed-token' else 'Compiler classification fixture')
            tables['evidence'][identity] = dict(id=identity, kind='post-link-patch-v1', entity='image', source='compiler',
                record=str(index * 2 + 1), detail=json.dumps(detail, ensure_ascii=False, separators=(',', ':')))
            if payload is not None:
                assert len(payload) == size
                tables['evidence']['bytes-' + str(index)] = dict(id='bytes-' + str(index), kind='post-link-preimage-v1',
                    entity=identity, source='compiler', record=str(index * 2 + 2),
                    detail=json.dumps(dict(version=1, offset=0, bytes=payload.hex()), separators=(',', ':')))
                overlays.append((physical, payload))
    path.write_text(data, encoding='utf-8', newline='')
    def read(rva, size):
        start = image.file_offset(rva, size)
        assert start is not None
        value = bytearray(raw[start:start + size])
        for begin, payload in overlays:
            lower, upper = max(start, begin), min(start + size, begin + len(payload))
            if lower < upper:
                value[lower - start:upper - start] = payload[lower - begin:upper - begin]
        return bytes(value)
    for key in ('caller_window', 'reader_window', 'byte_comparator_window', 'scalar_converter_window'):
        window = descriptor['consumer'][key]
        window['sha256'] = hashlib.sha256(read(int(window['rva'], 0), int(window['size'], 0))).hexdigest()
    view = descriptor['view']
    start, rows, stride, index = (int(view[key], 0) for key in ('rva', 'row_count', 'row_stride', 'row_index'))
    view['view_sha256'] = hashlib.sha256(read(start, rows * stride)).hexdigest()
    row = read(start + index * stride, stride)
    view['row_sha256'] = hashlib.sha256(row).hexdigest()
    view['token'] = row.split(b'\0')[0].decode('ascii')
    descriptor['source']['bytes'] = read(int(tables['relocs']['hint']['source'], 0), 4).hex()
    if adjust:
        adjust(tables, descriptor)
    save(project, sections.values(), tables)
    request = directory / 'request.json'
    request.write_text(json.dumps(descriptor, separators=(',', ':')), encoding='utf-8', newline='')
    before = canonical(project)
    output = directory / 'reply.json'
    result = subprocess.run([str(driver), '--source-preview', str(project), str(image_path), 'hint', str(request), str(output)],
        capture_output=True, text=True, encoding='utf-8', timeout=90)
    assert result.returncode == 0, (name, result.stdout, result.stderr)
    reply = json.loads(output.read_text(encoding='utf-8'))
    assert reply['ready'] == expected, (name, reply)
    if reason:
        assert reason in reply.get('error', ''), (name, reply)
    if expected:
        claimed = json.loads(reply['detail'])
        assert claimed['reference'] == tables['relocs']['hint']
        assert claimed['reference']['state'] == 'rejected'
        assert claimed['source']['bytes'] == descriptor['source']['bytes']
        assert len(claimed['dependency_digest']) == 64
    assert before == canonical(project)
    if SERVICE:
        changed=any(bytes(raw[at:at+len(payload)])!=payload for at,payload in overlays)
        service_case(directory, descriptor, reply, expected, changed)
        assert before == canonical(project)
    if INDEPENDENT:
        independent(manifest, tables, sections, raw, descriptor, reply, expected)
    if CLI:
        package_case(driver,directory,manifest,tables,sections,descriptor,reply,expected)
    assert hashlib.sha256(image_path.read_bytes()).hexdigest() == manifest['image']['sha256']
    return reply


def main():
    global INDEPENDENT, SERVICE, SERVICE_DRIVER, CLI
    parser = argparse.ArgumentParser()
    parser.add_argument('--native-test', type=Path, required=True)
    parser.add_argument('--independent', action='store_true')
    parser.add_argument('--service',type=Path)
    parser.add_argument('--service-driver',type=Path)
    parser.add_argument('--cli',type=Path)
    args = parser.parse_args()
    INDEPENDENT = args.independent
    SERVICE = args.service
    SERVICE_DRIVER = args.service_driver
    CLI = args.cli
    with tempfile.TemporaryDirectory(prefix='classification-compiler-native-') as temporary:
        root = Path(temporary)
        raw = run_case(args.native_test, root, 'raw')
        equal = run_case(args.native_test, root, 'equal', [('rva', 0x3082, b'LLO\0', 4)])
        assert json.loads(raw['detail'])['dependency_digest'] != json.loads(equal['detail'])['dependency_digest']
        run_case(args.native_test, root, 'changed-token', [('rva', 0x3082, b'YYO\0', 4)])
        def raw_opcode(data, tables):
            data[0x200] = 0x90
        run_case(args.native_test, root, 'restored-opcode', [('rva', 0x1000, b'\x8d', 1)], raw_opcode)
        def raw_base(data, tables):
            struct.pack_into('<I', data, 0x209, 0x405000)
            tables['relocs']['caller-9']['observed_target'] = '0x5000'
        run_case(args.native_test, root, 'restored-base', [('rva', 0x1009, struct.pack('<I', 0x403070), 4)], raw_base)
        def bad_observation(tables, descriptor):
            tables['relocs']['caller-9']['observed_target'] = '0x3070'
        run_case(args.native_test, root, 'bad-base-observation', [('rva', 0x1009, struct.pack('<I', 0x403070), 4)],
            raw_base, bad_observation, False, 'saved original consumer observation')
        run_case(args.native_test, root, 'bad-grammar', [('rva', 0x1000, b'\x90', 1)], expected=False, reason='opcode/ABI grammar')
        run_case(args.native_test, root, 'extra-consumer', [('file', 0x1f0, struct.pack('<I', 0x403070), 4)],
            expected=False, reason='source-view address consumer')
        def extra_raw(data, tables):
            struct.pack_into('<I', data, 0x1f0, 0x403070)
        run_case(args.native_test, root, 'removed-extra', [('file', 0x1f0, bytes(4), 4)], extra_raw)
        run_case(args.native_test, root, 'unknown-header', [('file', 216, None, 4)], expected=False, reason='unknown preimage')
        run_case(args.native_test, root, 'unknown-window', [('rva', 0x1100, None, 4)], expected=False, reason='unknown preimage')
        run_case(args.native_test, root, 'boundary-consumer', [('file', 65534, struct.pack('<I', 0x403070), 4)],
            expected=False, reason='source-view address consumer', extend=65552)
        run_case(args.native_test, root, 'unknown-last-byte', [('file', 65551, None, 1)],
            expected=False, reason='unknown preimage', extend=65552)
        def imported_view(data, tables):
            struct.pack_into('<I', data, 0xf4, 16)
            struct.pack_into('<II', data, 0x100, 0x4000, 40)
            struct.pack_into('<IIIII', data, 0x2200, 0x4040, 0, 0, 0x4080, 0x3070)
            struct.pack_into('<III', data, 0x2240, 0x80000001, 0x80000002, 0)
            data[0x2280:0x228c] = b'fixture.dll' + bytes(1)
        run_case(args.native_test, root, 'imported-view', [('rva', 0x3082, b'LLO\0', 4)], imported_view,
            expected=False, reason='IAT overlaps source view')
        run_case(args.native_test, root, 'large-image', [('rva', 0x3082, b'LLO\0', 4)], extend=16 * 1024 * 1024)
    print('Native compiler classification grammar, historical tuples, closure and chunk-boundary controls passed')


if __name__ == '__main__':
    main()
