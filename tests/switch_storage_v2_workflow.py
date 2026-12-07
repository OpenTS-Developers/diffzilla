"""CLI writer5 integration against independently generated synthetic v2 inputs.

Inputs are generated from source, never executed. Tampered copies are rehashed so
failure must come from independent semantic/COFF checks, not the package hash.
"""
import argparse
import copy
import csv
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import tomllib
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "tools"))
import project_format  # noqa: E402  (derived schema and features, as the tool reads them)

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('switch_v2_fixtures',Path(__file__).with_name('switch_storage_verifier_tests.py'))
f=importlib.util.module_from_spec(spec);spec.loader.exec_module(f)
v=f.v
HEADERS={
    'sections':['id','name','start','end'],
    'contribs':['id','module','section','rva','size','kind','alignment','comdat','provenance'],
    'symbols':['id','name','display_name','contribution','rva','binding','kind','size','type','catalog','provenance'],
    'relocs':['id','contribution','source','kind','target','addend','observed_target','state','provenance'],
    'evidence':['id','kind','entity','source','record','detail'],
    'sources':['id','label','sha256','records']}


def write_rows(path,header,rows):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('w',encoding='utf-8',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=header,lineterminator='\n');writer.writeheader()
        writer.writerows({k:r[k] for k in header} for r in rows)


def save_case(root,case):
    root.mkdir(parents=True);native=root/'native';native.mkdir();(native/'types').mkdir();(native/'modules').mkdir()
    manifest,tables,sections,image,detail=case
    tables['sources']['source']=dict(id='source',label='Synthetic reviewed switch fixture',sha256=v.sha256(b'switch fixture'),records='1')
    tables['evidence']['proof'].update(source='source',record='1')
    f.refresh(case)
    (root/'original.exe').write_bytes(image.data)
    (native/'project.toml').write_text('format = "diffzilla-project"\nrevision = 2\nfiles = []\nid = "project"\nname = "Synthetic switch v2"\n'
            '[image]\nid = "image"\nname = "Synthetic PE32"\n'
            'sha256 = '+json.dumps(manifest['image']['sha256'])+'\nimage_base = 0x400000\nimage_size = 0x2000\n'
            'format = "pe32"\nmachine = "i386"\n',encoding='utf-8',newline='\n')
    (native/'modules/module.toml').write_text('id = "module"\nname = "Synthetic/module"\nobject_path = "module.obj"\n',encoding='utf-8',newline='\n')
    write_rows(native/'sections.csv',HEADERS['sections'],sections.values())
    write_rows(native/'sources.csv',HEADERS['sources'],tables['sources'].values())
    for family in ('contribs','symbols','relocs','evidence'):
        name='00001000-00002000.csv' if family!='evidence' else 'idrange-00000000-100000000.csv'
        write_rows(native/family/name,HEADERS[family],sorted(tables[family].values(),key=lambda r:(
            int(r['source'],0) if family=='relocs' else int(r['rva'],0) if family in ('contribs','symbols') else 0,r['id'])))
    return native,root/'original.exe'


def invoke(cli,native,image,out):
    result=subprocess.run([str(cli),'export',str(native),'--module','module','--image',str(image),'--out',str(out)],
                          capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=90)
    if result.returncode:raise AssertionError('Synthetic native v2 export failed: '+result.stdout+'\n'+result.stderr)


def refresh_export(root):
    path=root/'export.toml';text=path.read_text(encoding='utf-8').rsplit('export_id = ',1)[0]
    path.write_text(text+'export_id = "pending"\n',encoding='utf-8',newline='\n')
    path.write_text(text+'export_id = '+json.dumps(v.export_digest(root))+'\n',encoding='utf-8',newline='\n')


def refresh_object(export,object_path):
    rows=v.rows_at(export,'units')
    for row in rows:
        if row['object_path']==object_path.relative_to(export).as_posix():row['sha256']=v.sha256(object_path.read_bytes())
    # Object hash columns in joins must also be made coherent; raw semantics still must fail.
    object_hash=v.sha256(object_path.read_bytes())
    for family in ('object-symbols','relocations'):
        for path in export.glob(family+'*.csv'):
            with path.open(encoding='utf-8',newline='') as stream:
                reader=csv.DictReader(stream);header=reader.fieldnames;part=list(reader)
            for row in part:
                if row['unit']=='module':row['object_sha256']=object_hash
            write_rows(path,header,part)
    write_rows(export/'units.csv',list(rows[0]),rows);refresh_export(export)


def refresh_native_proof(native):
    manifest=project_format.derived_manifest(native)
    tables={family:v.unique(v.rows_at(native,family,True),'id',family)
            for family in ('symbols','contribs','relocs','evidence','aliases','fold-groups')}
    tables['sources']=v.unique(v.fixed_rows(native/'sources.csv'),'id','sources')
    tables['modules']={m['id']:m for m in (tomllib.loads(path.read_text(encoding='utf-8')) for path in (native/'modules').glob('*.toml'))}
    sections=v.unique(v.fixed_rows(native/'sections.csv'),'id','sections')
    for path in (native/'evidence').glob('*.csv'):
        rows=v.fixed_rows(path)
        for row in rows:
            if row['kind']!=f.v2.FAMILY+'-v2':continue
            detail=json.loads(row['detail'])
            detail['dependency_digest']=f.v2.canonical_digest(v,manifest,tables,sections,tables['symbols'][row['entity']],detail)
            row['detail']=json.dumps(detail,separators=(',',':'))
        write_rows(path,HEADERS['evidence'],rows)


def expect_reject(native,export,image,name):
    try:v.verify(native,export,image,'module')
    except (ValueError,AssertionError,KeyError,struct.error):return
    raise AssertionError('Independent verifier accepted rehashed '+name)


def exercise(cli,root):
    cases={'direct':f.direct(),'compound42':f.compressed(),'low-byte':f.compressed(True),'uuid117':f.direct(117),
           'compressed117':f.compressed(count=117,selector_count=229),
           'nonadjacent':f.direct(middle=b'\x90\x8b\xff'),'islands':f.islands(),
           'and3':f.masked(3),'and7-nonzero':f.masked(7,True),'shared-ja':f.shared_ja(),'shared-compound':f.shared_compound(),
           'interior-anchors':f.interior_anchors(),'map-alias':f.interior_anchors(True),
           'suffix-cycle':f.cone_fixture('suffix-cycle'),'safe-backedge':f.cone_fixture('safe-backedge'),
           'prefix-cycle':f.cone_fixture('prefix-cycle'),'prefix-descend':f.cone_fixture('prefix-descend'),
           'irreducible':f.cone_fixture('irreducible')}
    for opcode,bound,taken in ((0x72,0,False),(0x73,0,True),(0x76,0xffffffff,True),(0x77,0xffffffff,False)):
        cases['unsigned-boundary-'+hex(opcode)]=f.unsigned_fixture(opcode,bound,None,0 if taken else 255,255 if taken else 0)
    prefix=bytes.fromhex('ba00000000 83c201 803f00 75f8')
    cases['widened-byte-zero']=f.prepend(f.compressed(True),prefix)
    # Explicitly preserve a native case-label target identity and a reviewed internal alias.
    label=f.direct();symbol=label[1]['symbols']['function'];at=0x1000+int(symbol['size'],0)-1
    label[1]['symbols']['case-label']={**symbol,'id':'case-label','name':'case-label','kind':'data','binding':'local','rva':hex(at),'size':'0'}
    entry=next(r for r in label[1]['relocs'].values() if r['id']!='dispatch');entry.update(target='case-label',addend='0')
    cases['case-label']=label
    alias=f.compressed();table=alias[1]['symbols']['table'];alias[1]['symbols']['storage-alias']={**table,'id':'storage-alias','name':'storage-alias','size':'4'}
    alias[4]['aliases']=['storage-alias'];alias[1]['relocs']['dispatch']['target']='storage-alias';cases['alias']=alias
    for name,case in cases.items():
        native,image=save_case(root/name,case);out=root/name/'reference';repeat=root/name/'repeat'
        invoke(cli,native,image,out);report,_=v.verify(native,out,image,'module')
        assert report['status']=='passed'
        package=v.package_manifest(out);assert package['revision']==2 and v.package_has(out,'function-storage-v2')
        assert not list(out.glob('function-storage.csv'))
        rows=v.rows_at(out,'function-storage-v2');assert rows and all(list(r)==f.v2.V2_COLUMNS for r in rows)
        assert sum(int(r['size'],0) for r in rows if r['role']=='executable')==int(case[4]['executable_size'],0)
        exported_ids={r['id'] for r in v.rows_at(out,'symbols')}
        assert 'table' not in exported_ids and 'storage-alias' not in exported_ids
        if name in ('interior-anchors','map-alias'):assert not exported_ids & {'map','map-alias'}
        if name=='case-label':assert 'case-label' in exported_ids
        invoke(cli,native,image,repeat)
        a={p.relative_to(out).as_posix():p.read_bytes() for p in out.rglob('*') if p.is_file()}
        b={p.relative_to(repeat).as_posix():p.read_bytes() for p in repeat.rglob('*') if p.is_file()}
        assert a==b,'Writer5 exports must be deterministic'
    for name in ('index-cycle','bypass-backedge','suffix-call','suffix-sibling','suffix-segment','suffix-interrupt'):
        native,image=save_case(root/('negative-'+name),f.cone_fixture(name))
        # The fixture's rows carry matching digests, so plain check and export reuse them; check --full proves them.
        result=subprocess.run([str(cli),'check',str(native),'--module','module','--image',str(image),'--full'],
                              capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=90)
        assert result.returncode,'Native check --full accepted negative reverse-cone fixture '+name
        if name=='index-cycle':assert 'unsigned pointer bounds' in result.stdout+result.stderr
        try:f.run(f.refresh(f.cone_fixture(name)))
        except ValueError:pass
        else:raise AssertionError('Independent replay accepted negative reverse-cone fixture '+name)
    bad_byte=list(f.compressed(True));data=bytearray(bad_byte[3].data);data[0x209:0x20b]=b'\x90\x90'
    bad_byte[3]=v.Pe(bytes(data));native,image=save_case(root/'negative-widened-byte',f.prepend(bad_byte,prefix))
    result=subprocess.run([str(cli),'check',str(native),'--module','module','--image',str(image),'--full'],
                          capture_output=True,text=True,timeout=90)
    assert result.returncode and 'high bits' in result.stdout+result.stderr,'Native high-bit refusal was not preserved'
    native=root/'compound42/native';original=root/'compound42/reference';image=root/'compound42/original.exe'
    unit=v.rows_at(original,'units')[0];coff=v.Coff((original/unit['object_path']).read_bytes());owner=coff.symbol('function')
    annotations=v.rows_at(original,'function-storage-v2')
    coverage = subprocess.run([str(cli), 'coverage', str(native), '--image', str(image), '--json'],
                              capture_output=True, text=True, encoding='utf-8', timeout=90)
    assert coverage.returncode == 0, coverage.stderr
    section = next(s for s in json.loads(coverage.stdout)['sections'] if s['section'] == '.text')
    assert section['bytes']['switch-storage'] == sum(int(r['size'], 0) for r in annotations if r['role'] != 'executable')
    tampering=0
    for name in ('missing-range','role','symbol','range-size','executable-size','owner-size','comparison-size','dependency-digest'):
        bad=root/('corrupt-annotation-'+name);shutil.copytree(original,bad);rows=copy.deepcopy(annotations)
        if name=='missing-range':rows.pop()
        elif name=='role':rows[0]['role']='pointer'
        elif name=='symbol':rows[0]['symbol']='table'
        else:rows[0][{'range-size':'size','executable-size':'executable_size','owner-size':'owner_size',
                      'comparison-size':'comparison_size','dependency-digest':'dependency_digest'}[name]]='0' if name!='dependency-digest' else '0'*64
        write_rows(bad/'function-storage-v2.csv',f.v2.V2_COLUMNS,rows);refresh_export(bad)
        expect_reject(native,bad,image,name);tampering+=1
    for name in ('map-byte','pointer-addend','function-aux','raw-relocation-index'):
        bad=root/('corrupt-object-'+name);shutil.copytree(original,bad);object_path=bad/unit['object_path'];data=bytearray(object_path.read_bytes())
        sec=coff.sections[0]
        if name=='map-byte':
            row=next(r for r in annotations if r['role']=='selector');data[sec['raw']+int(row['rva'],0)-0x1000]^=1
        elif name=='pointer-addend':
            row=next(r for r in annotations if r['role']=='pointer');offset=sec['raw']+int(row['rva'],0)-0x1000
            struct.pack_into('<i',data,offset,struct.unpack_from('<i',data,offset)[0]+1)
        elif name=='function-aux':struct.pack_into('<I',data,coff.symbol_pointer+(owner['index']+1)*18+4,1)
        else:struct.pack_into('<I',data,sec['relocs']+4,owner['index']+1)
        object_path.write_bytes(data);refresh_object(bad,object_path);expect_reject(native,bad,image,name);tampering+=1
    # Alter canonical IDs/intent while recomputing both mapping and package digests.
    for name in ('entry-target','entry-id','entry-state','extra-slot'):
        bad_native=root/('corrupt-native-'+name);shutil.copytree(native,bad_native)
        path=next((bad_native/'relocs').glob('*.csv'));rows=v.fixed_rows(path)
        entry=next(r for r in rows if int(r['source'],0)>=int(next(r for r in annotations if r['role']=='pointer')['rva'],0))
        if name=='entry-target':entry.update(target='table',addend='0')
        elif name=='entry-id':entry['id']='changed-canonical-entry-id'
        elif name=='entry-state':entry['state']='rejected'
        else:rows.append({**entry,'id':'extra-slot'})
        write_rows(path,HEADERS['relocs'],rows)
        refresh_native_proof(bad_native)
        bad=root/('corrupt-package-'+name);shutil.copytree(original,bad)
        text=(bad/'export.toml').read_text();text=text.replace('mapping_digest = '+json.dumps(v.project_digest(native)),
                                                            'mapping_digest = '+json.dumps(v.project_digest(bad_native)))
        (bad/'export.toml').write_text(text,encoding='utf-8',newline='\n');refresh_export(bad)
        expect_reject(bad_native,bad,image,name);tampering+=1
    return {'status':'passed','synthetic_v2_exports':len(cases),'deterministic_pairs':len(cases),'rehashed_corruptions_rejected':tampering}


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--cli',type=Path,required=True)
    parser.add_argument('--work-dir',type=Path);args=parser.parse_args()
    if args.work_dir:
        args.work_dir.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='switch-v2-verifier-',dir=args.work_dir) as temp:result=exercise(args.cli,Path(temp))
    else:
        with tempfile.TemporaryDirectory(prefix='switch-v2-verifier-') as temp:result=exercise(args.cli,Path(temp))
    print(json.dumps(result))


if __name__=='__main__':main()
