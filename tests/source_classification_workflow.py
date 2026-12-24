"""Source-generated bounded consumer fixtures; generated PEs are never executed."""
import copy
import csv
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tomllib
import unittest

ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

v=load('source_test_common',ROOT/'tools/verify_export.py')
sc=load('source_test_replay',ROOT/'tools/verify_source_classification.py')


def fixture(root):
    root.mkdir(parents=True);native=root/'native';native.mkdir();(native/'modules').mkdir();(native/'types').mkdir()
    data=bytearray(0x5200);data[:2]=b'MZ';struct.pack_into('<I',data,0x3c,0x80);data[0x80:0x84]=b'PE\0\0'
    struct.pack_into('<HHIIIHH',data,0x84,0x14c,2,0,0,0,0xe0,0x102)
    struct.pack_into('<H',data,0x98,0x10b);struct.pack_into('<I',data,0xb4,0x400000)
    struct.pack_into('<II',data,0xb8,0x1000,0x200);struct.pack_into('<II',data,0xd0,0x120000,0x200)
    struct.pack_into('<8sIIIIIIHHI',data,0x178,b'.text',0x1000,0x1000,0x1000,0x200,0,0,0,0,0x60000020)
    struct.pack_into('<8sIIIIIIHHI',data,0x1a0,b'.data',0x4000,0x3000,0x4000,0x1200,0,0,0,0,0xc0000040)
    windows={'caller':(0x1000,22),'reader':(0x1100,71),'comparator':(0x1200,140),'converter':(0x1300,252)}
    refs=[];symbols=[];globals={};helper_count=0
    def symbol(sid,name,rva,size,contribution,kind='data'):
        return dict(id=sid,name=name,display_name='',contribution=contribution,rva=hex(rva),binding='external',kind=kind,
                    size=str(size),type='',catalog='',provenance='')
    for name,(at,size) in windows.items():symbols.append(symbol(name,'_'+name,at,size,'text-code','function'))
    symbols.append(symbol('view','_event_names',0x3070,48,'ordinary-data'))
    for name,(at,size) in windows.items():
        pattern,fields=sc.PATTERNS[name];code=bytearray.fromhex(pattern)
        if name=='caller':code[3]=0x20;code[5]=16;code[7]=3
        for offset,kind in fields:
            if name=='caller' and kind=='dir32':tid,target='view',0x3070
            elif name=='caller':tid,target='reader',0x1100
            elif name=='reader':tid,target='comparator',0x1200
            elif name=='comparator' and kind=='rel32':tid,target='converter',0x1300
            elif kind=='dir32':
                target=0x5000+len(globals)*4;tid='global-'+str(len(globals));globals[tid]=target
                symbols.append(symbol(tid,'_'+tid,target,4,'ordinary-data'))
            else:
                tid='helper-'+str(helper_count);target=0x1600+helper_count*16;helper_count+=1
                symbols.append(symbol(tid,'_'+tid,target,1,'text-code','function'));data[0x200+target-0x1000]=0xc3
            encoded=0x400000+target if kind=='dir32' else target-(at+offset+4)
            struct.pack_into('<I',code,offset,encoded&0xffffffff)
            refs.append(dict(id=name+'-'+str(offset),contribution='text-code',source=hex(at+offset),kind=kind,target=tid,
                             addend='0',observed_target=hex(target),state='accepted',provenance=''))
        data[0x200+at-0x1000:0x200+at-0x1000+size]=code
    rows=(b'ALPHA',b'HELLO',b'')
    for i,row in enumerate(rows):data[0x1270+i*16:0x1270+i*16+len(row)]=row
    source=0x3070+16+2;encoded=struct.unpack_from('<I',data,0x1270+18)[0];observed=encoded-0x400000
    subject=dict(id='hint',contribution='ordinary-data',source=hex(source),kind='dir32',target='caller',addend=hex(observed-0x1000),
                 observed_target=hex(observed),state='rejected',provenance='')
    refs.append(subject);image=v.Pe(bytes(data));digest=v.sha256(image.data)
    view=image.read(0x3070,48);row=image.read(0x3080,16)
    descriptor=dict(contract=sc.KIND,version=1,classification='nul-terminated-ascii-row-byte-span',image_sha256=digest,reference=subject.copy(),
        source=dict(rva=hex(source),candidate_size='4',bytes=image.read(source,4).hex(),semantic_element_size='1'),
        view=dict(symbol='view',rva='0x3070',row_count='3',row_stride='16',view_sha256=v.sha256(view),row_index='1',row_rva='0x3080',
                  row_sha256=v.sha256(row),token='HELLO',offset='2',extent_claim='accessed-view-only-not-native-object-capacity-or-backing'),
        consumer=dict(base_reference='caller-9',base_field='0x1009',callsite='0x100e',call_target='0x1100'),dependency_digest='')
    for key,name in [('caller_window','caller'),('reader_window','reader'),('byte_comparator_window','comparator'),('scalar_converter_window','converter')]:
        at,size=windows[name];descriptor['consumer'][key]=dict(rva=hex(at),size=str(size),sha256=v.sha256(image.read(at,size)))
    (root/'original.exe').write_bytes(image.data)
    manifest=dict(schema_version=1,id='project',name='Synthetic BYTE consumer',image=dict(id='image',name='original.exe',sha256=digest,
        image_base=image.base,image_size=image.size,format='pe32',machine='i386'))
    (native/'project.toml').write_text('format = "diffzilla-project"\nrevision = 2\nfiles = []\nid = "project"\nname = "Synthetic BYTE consumer"\n[image]\n'
        'id = "image"\nname = "original.exe"\nsha256 = '+json.dumps(digest)+'\nimage_base = 0x400000\nimage_size = 0x120000\n'
        'format = "pe32"\nmachine = "i386"\n',encoding='utf-8',newline='\n')
    (native/'modules/module.toml').write_text('id = "module"\nname = "Module"\nobject_path = "module.obj"\n',encoding='utf-8',newline='\n')
    sections=[dict(id='text',name='.text',start='0x1000',end='0x2000'),dict(id='data',name='.data',start='0x3000',end='0x7000')]
    contribs=[dict(id='text-code',module='module',section='text',rva='0x1000',size='0x1000',kind='code',alignment='1',comdat='false',provenance=''),
              dict(id='ordinary-data',module='module',section='data',rva='0x3000',size='0x4000',kind='data',alignment='1',comdat='false',provenance='')]
    tables=dict(symbols={s['id']:s for s in symbols},relocs={r['id']:r for r in refs},contribs={c['id']:c for c in contribs},evidence={},aliases={},
                sources={'source':dict(id='source',label='Synthetic BYTE consumer facts',sha256=v.sha256(b'facts'),records='1')},
                modules={'module':dict(id='module',name='Module',object_path='module.obj')},**{'fold-groups':{}})
    save(native,sections,tables)
    (root/'request.json').write_text(json.dumps(descriptor,separators=(',',':')))
    return manifest,tables,{s['id']:s for s in sections},image,descriptor


HEADERS={'sections':['id','name','start','end'], 'sources':['id','label','sha256','records'],
 'symbols':['id','name','display_name','contribution','rva','binding','kind','size','type','catalog','provenance'],
 'relocs':['id','contribution','source','kind','target','addend','observed_target','state','provenance'],
 'contribs':['id','module','section','rva','size','kind','alignment','comdat','provenance'],
 'evidence':['id','kind','entity','source','record','detail'],
 'aliases':['id','symbol','name','source','record'],
 'fold-groups':['id','body','contribution','start','size','evidence','provenance','verification_digest']}


def save(native,sections,tables):
    for family in HEADERS:
        rows=list(sections if family=='sections' else tables[family].values());groups={}
        if family in ('sections','sources'):groups[family+'.csv']=rows
        elif family in ('evidence','aliases','fold-groups'):groups[family+'/idrange-00000000-100000000.csv']=rows
        else:
            for row in rows:
                at=int(row['source'] if family=='relocs' else row['rva'],0);start=at&~0xfff
                name=family+'/'+format(start,'08x')+'-'+format(start+0x1000,'08x')+'.csv';groups.setdefault(name,[]).append(row)
        for name,part in groups.items():
            path=native/name;path.parent.mkdir(parents=True,exist_ok=True)
            with path.open('w',encoding='utf-8',newline='') as stream:
                writer=csv.DictWriter(stream,fieldnames=HEADERS[family],lineterminator=chr(10));writer.writeheader();writer.writerows(part)


def native_preview(binary,root,descriptor):
    path=root/'request.json';path.write_text(json.dumps(descriptor,separators=(',',':')))
    output=root/'reply.json'
    result=subprocess.run([str(binary),'--source-preview',str(root/'native'),str(root/'original.exe'),descriptor['reference']['id'],str(path),str(output)],
                          capture_output=True,text=True,timeout=45)
    assert result.returncode==0,result.stdout+result.stderr
    return json.loads(output.read_text())


def evidence(descriptor):
    return dict(id='classification',kind=sc.KIND,entity=descriptor['reference']['id'],source='source',record='1',
                detail=json.dumps(descriptor,sort_keys=True,separators=(',',':')))


def refresh_independent(case,descriptor):
    manifest,tables,sections,image,_=case;manifest=copy.deepcopy(manifest);manifest['schema_version']=3;manifest['required_features']={sc.FAMILY:1}
    e=evidence(descriptor);e['detail']=json.dumps({**descriptor,'dependency_digest':'0'*64},sort_keys=True,separators=(',',':'))
    tables=copy.deepcopy(tables);tables['evidence'][e['id']]=e
    # Recover the relevant closure from a deliberately stale digest refusal. The
    # production replay remains the authority; tests only replace its final hash
    # cell to exercise rehashed semantic corruption beyond freshness checking.
    captured={}
    replay=sc.Replay(v,manifest,tables,sections,image);original=replay.dependency
    def dependency(d,refs,symbols,contribs):
        result=original(d,refs,symbols,contribs);captured['digest']=result;return result
    replay.dependency=dependency
    try:replay.claim(e)
    except ValueError:pass
    if 'digest' in captured:
        descriptor={**descriptor,'dependency_digest':captured['digest']};e=evidence(descriptor);tables['evidence'][e['id']]=e
    return sc.Replay(v,manifest,tables,sections,image),e


def completion_controls(args):
    """Only the remaining closure/refusal controls; no real fixture replay."""
    import shutil
    import tempfile
    sys.path.insert(0,str(ROOT/'tests'))
    from service_rpc_workflow import Client,draft_params
    from comparison_storage_workflow import refresh_export
    receipts=[]

    def reject_independent(case,descriptor,reason=None,rehashed=True):
        replay,e=refresh_independent(case,descriptor) if rehashed else (sc.Replay(v,*case[:4]),evidence(descriptor))
        try:replay.claim(e)
        except (ValueError,KeyError) as failure:
            if reason:assert reason in str(failure),str(failure)
        else:raise AssertionError('independent accepted refusal control')

    def install(root,case,descriptor):
        case[1]['evidence']['classification']=evidence(descriptor)
        save(root/'native',case[2].values(),case[1])
        case[0]['schema_version']=3;case[0]['required_features']={sc.FAMILY:1}

    def check(root,passed,reason=None):
        result=subprocess.run([str(args.cli),'check',str(root/'native'),'--image',str(root/'original.exe')],
                              capture_output=True,text=True,timeout=45)
        assert (result.returncode==0)==passed,result.stdout+result.stderr
        if reason:assert reason in result.stdout+result.stderr,result.stdout+result.stderr

    with tempfile.TemporaryDirectory(prefix='source-classifier-completion-') as temp:
        base=Path(temp)
        for name,change,reason in [
            ('fold',lambda t:t['fold-groups'].update(fold=dict(id='fold',body='caller',contribution='text-code',start='0x3080',size='16',
                evidence='',provenance='',verification_digest='')),'fold'),
            ('allocation-overlap',lambda t:t['contribs'].update(foreign={**t['contribs']['ordinary-data'],'id':'foreign','rva':'0x3080','size':'16'}),'allocation'),
            ('all-state-unresolved-consumer',lambda t:t['relocs'].update(escape={**t['relocs']['caller-9'],'id':'escape','source':'0x1601','state':'accepted'}),'consumer')]:
            root=base/name;case=fixture(root);change(case[1]);save(root/'native',case[2].values(),case[1])
            if name=='fold':
                # A native fold must be code-owned; the loader rejects this
                # conflicting data-view fold even before classification replay.
                try:native_preview(args.native_test,root,case[4])
                except AssertionError as failure:assert 'body must identify its original code allocation and entry' in str(failure),str(failure)
                else:raise AssertionError('native loader accepted data-view fold')
            else:
                result=native_preview(args.native_test,root,case[4]);assert not result['ready'] and reason in result['error'],result
            reject_independent(case,case[4],reason)
        root=base/'iat';case=list(fixture(root));data=bytearray(case[3].data)
        struct.pack_into('<I',data,0xf4,16);struct.pack_into('<II',data,0x158,0x3070,48)
        old=case[0]['image']['sha256'];case[3]=v.Pe(bytes(data));digest=v.sha256(data)
        case[0]['image']['sha256']=digest;case[4]['image_sha256']=digest;(root/'original.exe').write_bytes(data)
        manifest=root/'native/project.toml';manifest.write_text(manifest.read_text().replace(old,digest),newline=chr(10))
        result=native_preview(args.native_test,root,case[4]);assert not result['ready'] and 'IAT' in result['error'],result
        reject_independent(case,case[4],'IAT')
        receipts.append('4 native/independent refusal pairs: IAT, fold, foreign allocation, unresolved competing consumer')

        # A proof reads the source record of the scan. A scan that finds one more relocation would put it out of date, so
        # its code is left out and the project is saved without it.
        root=base/'scan';case=list(fixture(root));data=bytearray(case[3].data)
        data[0x900:0x906]=b'\xa1'+struct.pack('<I',0x405800)+b'\xc3'  # At 0x1700.
        old=case[0]['image']['sha256'];case[3]=v.Pe(bytes(data));digest=v.sha256(data)
        case[0]['image']['sha256']=digest;case[4]['image_sha256']=digest;(root/'original.exe').write_bytes(data)
        manifest=root/'native/project.toml';manifest.write_text(manifest.read_text().replace(old,digest),newline=chr(10))
        case[1]['symbols']['extra']={**case[1]['symbols']['reader'],'id':'extra','name':'_extra','rva':'0x1700','size':'6'}
        save(root/'native',case[2].values(),case[1])
        def scan(project):
            return subprocess.run([str(args.cli),'scan',str(project),'--image',str(root/'original.exe'),'--all'],capture_output=True,text=True,timeout=45)
        before=root/'before';shutil.copytree(root/'native',before)
        result=scan(before);assert result.returncode==0 and '1 new relocations' in result.stdout,result.stdout+result.stderr
        source=next(row for row in v.rows_at(before,'sources') if row['label'].endswith('#scan'))
        case[1]['sources'][source['id']]=source;case[1]['relocs']['reader-34']['provenance']=source['id']+':1'
        save(root/'native',case[2].values(),case[1])
        result=native_preview(args.native_test,root,case[4]);assert result['ready'],result
        install(root,case,json.loads(result['detail']));check(root,True)
        result=scan(root/'native')
        assert result.returncode==3 and 'left out: allocation text-code of Module' in result.stdout and 'a stored proof out of date' in result.stdout,(result.returncode,result.stdout,result.stderr)
        check(root,True);receipts.append('scan leaves out the code of a proof')

        root=base/'closure';case=fixture(root);tables=case[1];frozen_hash=v.sha256(case[3].data)
        tables['sources']['support']=dict(id='support',label='Consumer provenance',sha256=v.sha256(b'original-support'),records='2')
        tables['relocs']['reader-34']['provenance']='support:1'
        tables['evidence']['support-fact']=dict(id='support-fact',kind='consumer-fact',entity='reader-34',source='support',record='1',detail='BYTE reads')
        tables['aliases']['view-alias']=dict(id='view-alias',symbol='view',name='original-row-name',source='support',record='2')
        save(root/'native',case[2].values(),tables)
        result=native_preview(args.native_test,root,case[4]);assert result['ready'],result
        sealed=json.loads(result['detail']);install(root,case,sealed);check(root,True)
        sc.Replay(v,*case[:4]).claim(evidence(sealed))
        for family,key,field,value in [('sources','support','sha256',v.sha256(b'changed-support')),
                                       ('evidence','support-fact','detail','Clarified BYTE reads'),
                                       ('aliases','view-alias','name','clarified-row-name')]:
            proposal=copy.deepcopy(sealed);proposal['dependency_digest']=''
            prerequisite=dict(op='metadata',family=family,id=key,fields={field:value})
            with Client(args.service,base) as client:
                p=client.call('project.open',dict(path=str(root/'native'),image=str(root/'original.exe')))['project']
                snapshot=client.call('project.pin',dict(project=p))['snapshot'];draft=client.call('draft.begin',dict(snapshot=snapshot))
                before=client.call('draft.info',dict(draft=draft['draft']))
                refreshed=client.call('inspect.switch_storage_preview',dict(ctx=draft_params(draft),owner_id='hint',detail=json.dumps(proposal),
                    prerequisite_operations=[prerequisite]));assert refreshed['ready'],refreshed
                assert before==client.call('draft.info',dict(draft=draft['draft']))
                combined=client.call('inspect.switch_storage_reproof_preview',dict(ctx=draft_params(draft),
                    roots=[dict(owner_id='hint',evidence_id='classification',detail=json.dumps(proposal))],
                    prerequisite_operations=[prerequisite]))
                assert combined['ready'] and combined['affected_evidence_ids']==['classification'],combined
                assert combined['updates'][0]['detail']==refreshed['detail'],combined
                assert before==client.call('draft.info',dict(draft=draft['draft']))
                changed=copy.deepcopy(proposal);changed['view']['token']='OTHER'
                refused=client.call('inspect.switch_storage_reproof_preview',dict(ctx=draft_params(draft),
                    roots=[dict(owner_id='hint',evidence_id='classification',detail=json.dumps(changed))],
                    prerequisite_operations=[prerequisite]))
                assert not refused['ready'] and not refused['updates'],refused
                new=json.loads(refreshed['detail']);assert new['dependency_digest']!=sealed['dependency_digest']
                proof=dict(op='metadata',family='evidence',id='classification',fields=dict(detail=refreshed['detail']))
                draft=client.call('draft.apply',dict(**draft_params(draft),description='Atomic dependency refresh',operations=[prerequisite,proof]))['draft']
                checked=client.call('draft.check',draft_params(draft));assert not checked.get('errors'),checked
                client.call('draft.discard',draft_params(draft))
            tables[family][key][field]=value;save(root/'native',case[2].values(),tables)
            check(root,False,'stale source classification dependency digest: evidence classification, reference hint. '
                'To renew the proof in the same edit as the change it depends on, use inspect.switch_storage_reproof_preview.')
            reject_independent(case,sealed,'fresh classification dependencies',False)
            # Same frozen image and original consumer proof; only the reviewed
            # metadata dependency closure changes, with atomic proof replacement.
            replay,e=refresh_independent(case,new);assert replay.claim(e)['dependency_digest']==new['dependency_digest']
            install(root,case,new);check(root,True);sealed=new
            assert v.sha256(case[3].data)==frozen_hash
        # CRT-like ownership transfer changes supporting allocation/module facts,
        # not the historical rejected DWORD or its byte-row claim.
        with Client(args.service,base) as client:
            p=client.call('project.open',dict(path=str(root/'native'),image=str(root/'original.exe')))['project']
            snapshot=client.call('project.pin',dict(project=p))['snapshot'];draft=client.call('draft.begin',dict(snapshot=snapshot))
            before=client.call('draft.info',dict(draft=draft['draft']))
            proposal=copy.deepcopy(sealed);proposal['dependency_digest']=''
            roots=[dict(owner_id='hint',evidence_id='classification',detail=json.dumps(proposal))]
            ownership=[dict(op='module',add=True,id='recovered-owner',name='Recovered owner',object_path='recovered.obj'),
                       dict(op='contribution',id='ordinary-data',module='recovered-owner')]
            refreshed=client.call('inspect.switch_storage_reproof_preview',dict(ctx=draft_params(draft),roots=roots,
                prerequisite_operations=ownership))
            assert refreshed['ready'] and refreshed['affected_evidence_ids']==['classification'],refreshed
            assert before==client.call('draft.info',dict(draft=draft['draft']))
            canonical=json.loads(refreshed['updates'][0]['detail']);old=copy.deepcopy(sealed)
            canonical.pop('dependency_digest');old.pop('dependency_digest');assert canonical==old
            # Changing the saved reference decision is not a refresh.
            for reference,state in [('hint','accepted'),('caller-9','rejected')]:
                refusal=client.call('inspect.switch_storage_reproof_preview',dict(ctx=draft_params(draft),roots=roots,
                    prerequisite_operations=ownership+[dict(op='relocation',id=reference,state=state)]))
                assert not refusal['ready'] and not refusal['updates'],refusal
            proof=dict(op='metadata',family='evidence',id='classification',fields=dict(detail=refreshed['updates'][0]['detail']))
            draft=client.call('draft.apply',dict(**draft_params(draft),description='Private classification ownership refresh',operations=ownership+[proof]))['draft']
            checked=client.call('draft.check',draft_params(draft))
            assert not any(r.get('severity')=='error' for r in checked['diagnostics']),checked
            draft=client.call('draft.undo',draft_params(draft));draft=client.call('draft.redo',draft_params(draft))
            client.call('draft.discard',draft_params(draft))
        receipts.append('existing-classification reproof: metadata closure + CRT-like owner transfer, immutable claim/decision, undo/redo')
        support=tables['sources'].pop('support');save(root/'native',case[2].values(),tables)
        check(root,False,'missing provenance source ID')
        reject_independent(case,sealed,'supporting Source')
        tables['sources']['support']=support;save(root/'native',case[2].values(),tables)
        receipts.append('3 stale dependency refusal pairs + 3 native/independent full-proof refresh positives on unchanged image; missing Source pair')

        # Test adoption rejection atomically before any commit; this private
        # service sees only generated project/image/output roots.
        with Client(args.service,base) as client:
            p=client.call('project.open',dict(path=str(root/'native'),image=str(root/'original.exe')))['project']
            snapshot=client.call('project.pin',dict(project=p))['snapshot'];draft=client.call('draft.begin',dict(snapshot=snapshot))
            before=client.call('draft.info',dict(draft=draft['draft']))
            bad=dict(op='metadata',family='sources',id='support',fields=dict(sha256=v.sha256(b'stale-after-adoption')))
            reply=client.receive(client.send('draft.apply',dict(**draft_params(draft),description='Stale dependency refusal',operations=[bad])))
            assert 'error' in reply and 'stale' in json.dumps(reply),reply
            after=client.call('draft.info',dict(draft=draft['draft']));assert before==after,(before,after)
            client.call('draft.discard',draft_params(draft))
        receipts.append('stale Source edit rejected atomically with exact unchanged draft.info')

        export=base/'export';subprocess.run([str(args.cli),'export',str(root/'native'),'--module','module','--image',str(root/'original.exe'),'--out',str(export)],
                                         check=True,capture_output=True,timeout=45)
        v.verify(root/'native',export,root/'original.exe','module')
        def table(p):return next(p.glob('reference-source-classification-v1*.csv'))
        for name,mutate in [('missing-table',lambda p:table(p).unlink()),
                            ('header-only-table',lambda p:table(p).write_text(','.join(sc.COLUMNS)+chr(10),encoding='utf-8',newline=chr(10))),
                            ('rehashed-annotation',None)]:
            corrupt=base/name;shutil.copytree(export,corrupt)
            if mutate:mutate(corrupt)
            else:
                path=next(corrupt.glob('reference-source-classification-v1*.csv'));rows=v.rows_at(corrupt,'reference-source-classification-v1')
                rows[0]['element_size']='4'
                with path.open('w',encoding='utf-8',newline='') as stream:
                    writer=csv.DictWriter(stream,fieldnames=sc.COLUMNS,lineterminator=chr(10));writer.writeheader();writer.writerows(rows)
            refresh_export(corrupt)
            try:v.verify(root/'native',corrupt,root/'original.exe','module')
            except ValueError:pass
            else:raise AssertionError('accepted '+name)
        receipts.append('independent positive + 3 rehashed annotation/table refusals')
    print(json.dumps(dict(status='passed',scope='remaining-focused-controls',native_independent_refusal_pairs=8,
                         dependency_refresh_positive_pairs=3,atomic_refusals=1,export_refusals=3,checks=receipts),indent=2))


def exercise(args):
    import tempfile
    sys.path.insert(0,str(ROOT/'tests'))
    from service_rpc_workflow import Client,draft_params
    from comparison_storage_workflow import refresh_export
    receipts=[]
    with tempfile.TemporaryDirectory(prefix='source-classifier-tests-') as temp:
        base=Path(temp);case=fixture(base/'positive');m,t,s,image,descriptor=case
        reply=native_preview(args.native_test,base/'positive',descriptor);assert reply['ready'],reply
        ready=json.loads(reply['detail']);replay,e=refresh_independent(case,ready);assert replay.claim(e)['view_size']==48
        receipts.append('generic synthetic HELLO/3x16 native + independent positive')
        # Fresh native candidates and independently rehashed descriptors must
        # reject source/ABI/consumer facts, not just stale digest strings.
        edits=[('candidate-width',lambda d:d['source'].update(candidate_size='3')),
               ('element-width',lambda d:d['source'].update(semantic_element_size='4')),
               ('stride',lambda d:d['view'].update(row_stride='17')),
               ('count',lambda d:d['view'].update(row_count='2')),
               ('token',lambda d:d['view'].update(token='OTHER')),
               ('offset',lambda d:d['view'].update(offset='3')),
               ('observation',lambda d:d['reference'].update(observed_target='0x1000')),
               ('state',lambda d:d['reference'].update(state='accepted')),
               ('provenance',lambda d:d['reference'].update(provenance='changed')),
               ('consumer-base',lambda d:d['consumer'].update(base_field='0x100a')),
               ('consumer-target',lambda d:d['consumer'].update(call_target='0x1101')),
               ('converter-size',lambda d:d['consumer']['scalar_converter_window'].update(size='251'))]
        for name,edit in edits:
            root=base/name;modified=fixture(root);d=copy.deepcopy(modified[4]);edit(d)
            result=native_preview(args.native_test,root,d);assert not result['ready'],name
            replay,e=refresh_independent(modified,d)
            try:replay.claim(e)
            except (ValueError,KeyError):pass
            else:raise AssertionError('independent accepted '+name)
        for name,change in [('duplicate-pointer',lambda t:t['relocs'].update(duplicate={**t['relocs']['hint'],'id':'duplicate','state':'accepted'})),
                            ('competing-consumer',lambda t:t['relocs'].update(escape={**t['relocs']['caller-9'],'id':'escape','source':'0x1601','state':'rejected'})),
                            ('overlap',lambda t:t['symbols'].update(overlap={**t['symbols']['view'],'id':'overlap','rva':'0x3080','size':'4'}))]:
            root=base/name;modified=fixture(root);change(modified[1]);save(root/'native',modified[2].values(),modified[1])
            result=native_preview(args.native_test,root,modified[4]);assert not result['ready'],name
            replay,e=refresh_independent(modified,modified[4])
            try:replay.claim(e)
            except (ValueError,KeyError):pass
            else:raise AssertionError('independent accepted '+name)
        for name,at,value in [('word-consumer',0x1220,0x8b),('count-opcode',0x1006,0x68),('converter-mask',0x13d5,0x0d),
                              ('extra-address-consumer',0x1700,None)]:
            root=base/name;modified=list(fixture(root));data=bytearray(modified[3].data)
            if value is None:struct.pack_into('<I',data,modified[3].file_offset(at,4),0x403070)
            else:data[modified[3].file_offset(at,1)]=value
            modified[3]=v.Pe(bytes(data));modified[0]['image']['sha256']=v.sha256(data);modified[4]['image_sha256']=v.sha256(data)
            for key in ('caller_window','reader_window','byte_comparator_window','scalar_converter_window'):
                window=modified[4]['consumer'][key];window['sha256']=v.sha256(modified[3].read(int(window['rva'],0),int(window['size'])))
            (root/'original.exe').write_bytes(data)
            manifest=root/'native/project.toml';text=manifest.read_text();old=tomllib.loads(text)['image']['sha256']
            manifest.write_text(text.replace(old,v.sha256(data)),newline=chr(10))
            result=native_preview(args.native_test,root,modified[4]);assert not result['ready'],name
            replay,e=refresh_independent(modified,modified[4])
            try:replay.claim(e)
            except (ValueError,KeyError):pass
            else:raise AssertionError('rehashed independent accepted '+name)
        receipts.append('19 native/independent negative pairs including rehashed opcode/consumer corruption')
        root=base/'positive';native=root/'native';original={p.relative_to(native).as_posix():p.read_bytes() for p in native.rglob('*') if p.is_file()}
        with Client(args.service,base) as client:
            p=client.call('project.open',dict(path=str(native),image=str(root/'original.exe')))['project']
            snapshot=client.call('project.pin',dict(project=p))['snapshot'];draft=client.call('draft.begin',dict(snapshot=snapshot))
            preview=client.call('inspect.switch_storage_preview',dict(ctx=draft_params(draft),owner_id='hint',detail=json.dumps(descriptor)))
            assert preview['ready']
            op=dict(op='metadata',family='evidence',id='classification',add=True,fields=dict(kind=sc.KIND,entity='hint',source='source',record='1',detail=preview['detail']))
            draft=client.call('draft.apply',dict(**draft_params(draft),description='Synthetic character-source classification',operations=[op]))['draft']
            checked=client.call('draft.check',draft_params(draft));assert not checked.get('errors'),checked
            draft=client.call('draft.undo',draft_params(draft));draft=client.call('draft.redo',draft_params(draft))
            committed=client.call('draft.commit',dict(project=p,**draft_params(draft),description='Synthetic classification commit',operation_id='source-classifier-fixture'))
            assert committed
        assert v.rows_at(native,'relocs',True)[-1] or original
        export=base/'export';subprocess.run([str(args.cli),'export',str(native),'--module','module','--image',str(root/'original.exe'),'--out',str(export)],
                                         check=True,capture_output=True,timeout=45)
        v.verify(native,export,root/'original.exe','module')
        annotation=v.rows_at(export,'reference-source-classification-v1');assert len(annotation)==1 and annotation[0]['reference']=='hint'
        assert not any(row['reference']=='hint' for row in v.rows_at(export,'relocations'))
        assert next(row for row in v.rows_at(native,'relocs',True) if row['id']=='hint')==t['relocs']['hint']
        receipts.append('guarded preview/adopt/check/undo/redo/commit/export, exact tuple, no hint relocation/object')
    print(json.dumps(dict(status='passed',checks=receipts),indent=2))


if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser();parser.add_argument('--native-test',type=Path,required=True)
    parser.add_argument('--cli',type=Path,required=True);parser.add_argument('--service',type=Path,required=True)
    parser.add_argument('--completion-only',action='store_true',help='Run remaining focused guards without replaying the original batch')
    args=parser.parse_args()
    completion_controls(args) if args.completion_only else exercise(args)
