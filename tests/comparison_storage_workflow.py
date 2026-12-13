"""Independent physical-ownership controls and isolated writer7/RPC integration."""
import argparse
import copy
import csv
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import tomllib
import unittest

from switch_storage_verifier_tests import direct, compressed, islands, v, v2, run
from switch_storage_v2_workflow import refresh_export, write_rows


def refresh(case):
    manifest,tables,sections,image,detail=case
    manifest['image']['sha256']=v.sha256(image.data);detail['image_sha256']=manifest['image']['sha256']
    evidence=tables['evidence']['proof']
    detail['dependency_digest']=v2.canonical_digest(v,manifest,tables,sections,tables['symbols'][evidence['entity']],detail)
    evidence['detail']=json.dumps(detail,separators=(',',':'))
    return case


def comparison(case,calls=()):
    manifest,tables,_,_,detail=case
    manifest['required_features']={v2.COMPARISON_FAMILY:1}
    tables['evidence']['proof']['kind']=v2.COMPARISON_KIND
    detail.update(contract=v2.COMPARISON_KIND,version=1,
                  uncertainties=dict(index_domains='unproved',indirect_calls=[hex(at) for at in calls]))
    detail['owner_size']=detail['executable_size'];tables['symbols']['function']['size']=detail['executable_size']
    return refresh(case)


def callback_case(field=True,state='accepted'):
    from switch_storage_verifier_tests import fixture
    code=bytes.fromhex('ff15002040008b442404ff248514104000c3')
    case=comparison(fixture(code,0x1014,dispatch=0x100d),[0x1000])
    f=copy.deepcopy(case[1]['symbols']['function']);f.update(id='callback',name='_callback_cell',kind='data',rva='0x2000',size='4',contribution='')
    case[1]['symbols']['callback']=f
    if field:case[1]['relocs']['callback-address']=dict(id='callback-address',contribution='contribution',source='0x1002',kind='dir32',
        target='callback',addend='0',observed_target='0x2000',state=state,provenance='')
    return refresh(case)


def cross_table_case(reverse=False):
    from switch_storage_verifier_tests import fixture
    code=bytes.fromhex('ffd38b442404ff248518104000ff248520104000c3')
    case=comparison(fixture(code,0x1018,dispatch=0x1009),[0x1000]);manifest,tables,_,image,d=case
    data=bytearray(image.data)
    for at in (0x1020,0x1024):struct.pack_into('<I',data,image.file_offset(at,4),image.base+0x1014)
    table=copy.deepcopy(tables['symbols']['table']);table.update(id='table2',name='second-table',rva='0x1020',size='8')
    tables['symbols']['table2']=table
    tables['relocs']['dispatch'].update(target='table2',addend='-8')
    for rid,at,target,addend,observed in [('dispatch2',0x1010,'table2',0,0x1020),('entry2',0x1020,'function',20,0x1014),
                                       ('entry3',0x1024,'function',20,0x1014)]:
        tables['relocs'][rid]=dict(id=rid,contribution='contribution',source=hex(at),kind='dir32',state='accepted',target=target,
                                  addend=str(addend),observed_target=hex(observed),provenance='')
    d['storage_end']='0x1028';d['tables'].append(dict(symbol='table2',rva='0x1020',size='8',dispatches=['dispatch2'],selectors=[]))
    if reverse:d['tables'].reverse()
    case=list(case);case[3]=v.Pe(bytes(data));return refresh(case)


def duplicate_lookup_case():
    case=comparison(compressed(True));ref=copy.deepcopy(case[1]['relocs']['lookup']);ref['id']='lookup2';case[1]['relocs']['lookup2']=ref
    case[4]['tables'][0]['selectors'][0]['lookups'].append('lookup2');return refresh(case)


def ebp_case():
    case=comparison(compressed(True));ref=case[1]['relocs']['lookup'];data=bytearray(case[3].data)
    at=case[3].file_offset(int(ref['source'],0)-1,1);assert data[at]==0x90;data[at]=0x95
    case=list(case);case[3]=v.Pe(bytes(data));return refresh(case)


class ComparisonTests(unittest.TestCase):
    def reject(self,case):
        with self.assertRaises((ValueError,AssertionError)):run(case)

    def test_absolute_callback_address_requires_real_accepted_field(self):
        self.reject(callback_case(False));self.reject(callback_case(True,'rejected'));run(callback_case())

    def test_duplicate_selector_field_is_refused(self):
        self.reject(duplicate_lookup_case())

    def test_lea_alignment_fill_only_for_comparison(self):
        # A three-byte gap between the code and its table filled with LEA ECX,[ECX+0], as MSVC aligns.
        def gap(case):
            case=list(case);code_end=0x1000+int(case[4]['executable_size'],0)
            self.assertEqual(int(case[4]['tables'][0]['rva'],0)-code_end,3)
            data=bytearray(case[3].data);at=case[3].file_offset(code_end,3);data[at:at+3]=b'\x8d\x49\x00'
            case[3]=v.Pe(bytes(data));return case
        run(refresh(gap(comparison(direct(prefix=b'\x0f\xb6\xc1')))))
        with self.assertRaisesRegex(ValueError,'gap'):run(refresh(gap(direct(prefix=b'\x0f\xb6\xc1'))))

    def test_static_owner_only_for_comparison(self):
        # Comparison storage changes no export, so a static function may own it; a strict v2 proof may not.
        case=comparison(direct());case[1]['symbols']['function']['binding']='local';run(refresh(case))
        strict=direct();strict[1]['symbols']['function']['binding']='local';self.reject(refresh(strict))

    def test_cross_table_anchor_order_and_default_ss(self):
        for reverse in (False,True):run(cross_table_case(reverse))
        run(ebp_case())

    def test_separate_unproved_calls_and_index_contract(self):
        case=comparison(direct(prefix=b'\xff\xd3\x8b\x44\x24\x04'),[0x1000])
        owner=run(case)[0]['function']
        self.assertTrue(owner['comparison_only']);self.assertEqual(owner['indirect_calls'],[0x1000])
        bad=copy.deepcopy(case);bad[4]['uncertainties']['indirect_calls']=[];self.reject(refresh(bad))
        bad=copy.deepcopy(case);bad[4]['uncertainties']['index_domains']='proved';self.reject(refresh(bad))
        # The same original CALL is still inadmissible under the unchanged strict contract.
        self.reject(__import__('switch_storage_verifier_tests').refresh(direct(prefix=b'\xff\xd3\x8b\x44\x24\x04')))

    def test_before_one_past_and_interior_literal_anchors(self):
        for offset in (-4,0,4,8):
            case=comparison(direct());manifest,tables,_,image,detail=case
            ref=tables['relocs']['dispatch'];ref['addend']=str(offset);base=int(detail['tables'][0]['rva'],0)+offset
            ref['observed_target']=hex(base);data=bytearray(image.data)
            struct.pack_into('<I',data,image.file_offset(int(ref['source'],0),4),image.base+base)
            case=list(case);case[3]=v.Pe(bytes(data));run(refresh(case))

    def test_distant_table_association_refused(self):
        case=comparison(direct());ref=case[1]['relocs']['dispatch'];table=int(case[4]['tables'][0]['rva'],0)
        ref['addend']='-8';ref['observed_target']=hex(table-8);data=bytearray(case[3].data)
        struct.pack_into('<I',data,case[3].file_offset(int(ref['source'],0),4),case[3].base+table-8)
        case=list(case);case[3]=v.Pe(bytes(data));self.reject(refresh(case))

    def test_compound_and_code_islands(self):
        for case in (compressed(),islands()):
            owner=run(comparison(case))[0]['function']
            self.assertEqual(sum(size for role,_,size,_ in owner['ranges'] if role=='executable'),owner['executable'])
            self.assertGreater(owner['size'],owner['executable'])

    def test_selector_store_is_not_a_lookup(self):
        case=comparison(compressed(True));ref=case[1]['relocs']['lookup'];data=bytearray(case[3].data)
        at=case[3].file_offset(int(ref['source'],0)-2,1);self.assertEqual(data[at],0x8a);data[at]=0x88
        case=list(case);case[3]=v.Pe(bytes(data));self.reject(refresh(case))

    def test_missing_rejected_crossing_wrong_fields(self):
        base=comparison(direct())
        for change in ('missing','rejected','crossing','target','operand'):
            case=copy.deepcopy(base);refs=case[1]['relocs'];entry=next(r for r in refs.values() if r['id']!='dispatch')
            if change=='missing':del refs[entry['id']]
            elif change=='rejected':entry['state']='rejected'
            elif change=='crossing':entry['source']=hex(int(entry['source'],0)-1)
            elif change=='target':entry['addend']='1'
            else:refs['dispatch']['source']=hex(int(refs['dispatch']['source'],0)-1)
            self.reject(refresh(case))

    def test_foreign_neighbor_stale_and_unknown_feature(self):
        base=comparison(direct())
        bad=copy.deepcopy(base);bad[1]['symbols']['table']['binding']='external';self.reject(refresh(bad))
        bad=copy.deepcopy(base);neighbor=copy.deepcopy(bad[1]['symbols']['function']);neighbor.update(id='neighbor',rva=bad[4]['tables'][0]['rva'],size='1')
        bad[1]['symbols']['neighbor']=neighbor;self.reject(refresh(bad))
        bad=copy.deepcopy(base);bad[1]['relocs']['dispatch']['provenance']='changed';self.reject(bad)
        bad=copy.deepcopy(base);bad[0]['required_features'][v2.COMPARISON_FAMILY]=2;self.reject(bad)
        bad=copy.deepcopy(base);bad[1]['evidence']['proof']['kind']=v2.COMPARISON_FAMILY+'-v2';self.reject(bad)

    def test_rejected_pointer_looking_data_is_not_filtered(self):
        case=comparison(direct());ref=copy.deepcopy(case[1]['relocs']['dispatch'])
        ref.update(id='historical-data-hint',source='0x1300',state='rejected',target='function',addend='1',observed_target='0x1001')
        case[1]['relocs'][ref['id']]=ref;self.reject(refresh(case))

    def test_owner_extent_inflation_refused(self):
        case=comparison(direct());case[4]['owner_size']=str(int(case[4]['storage_end'],0)-0x1000)
        case[1]['symbols']['function']['size']=case[4]['owner_size'];self.reject(refresh(case))


def many_calls(native_test,cli,root):
    """An owner with 81 indirect calls, more than older builds allowed, exports and passes the independent verifier."""
    subprocess.run([str(native_test),'--many-calls-fixture',str(root/'calls'),'81'],check=True)
    native,image=root/'calls/native',root/'calls/original.exe';export=root/'calls-export'
    assert tomllib.loads((native/'project.toml').read_text(encoding='utf-8')).get('comparison_storage_calls_version')==1
    subprocess.run([str(cli),'check',str(native),'--image',str(image)],check=True,capture_output=True)
    subprocess.run([str(cli),'export',str(native),'--module','module','--image',str(image),'--out',str(export)],check=True,capture_output=True)
    v.verify(native,export,image,'module')
    rows=v.rows_at(export,'function-comparison-storage-v1')
    assert rows and all(len(r['indirect_calls'].split(';'))==81 for r in rows), rows


def exercise(native_test,cli,service):
    from service_rpc_workflow import Client,draft_params
    with tempfile.TemporaryDirectory(prefix='diffzilla-comparison-workflow-') as temp:
        root=Path(temp);subprocess.run([str(native_test),'--fixture',str(root/'case')],check=True)
        native,image=root/'case/native',root/'case/original.exe';export=root/'export'
        subprocess.run([str(cli),'export',str(native),'--module','module','--image',str(image),'--out',str(export)],check=True,capture_output=True)
        v.verify(native,export,image,'module')
        repeat=root/'export-repeat'
        subprocess.run([str(cli),'export',str(native),'--module','module','--image',str(image),'--out',str(repeat)],check=True,capture_output=True)
        assert v.export_digest(repeat)==v.export_digest(export)
        assert (repeat/'objects/module.obj').read_bytes()==(export/'objects/module.obj').read_bytes()
        package=v.package_manifest(export)
        assert package['format']=='diffzilla-package' and package['revision']==2, package
        assert v.package_has(export,'function-comparison-storage-v1') and not v.package_has(export,'function-storage-v2')
        rows=v.rows_at(export,'function-comparison-storage-v1');assert len(rows)==3 and all(r['indirect_calls']=='0x1000' for r in rows)
        for field,value in [('index_domains','proved'),('indirect_calls',''),('executable_size','0x18'),('dependency_digest','0'*64)]:
            corrupt=root/('corrupt-'+field);shutil.copytree(export,corrupt)
            path=next(corrupt.glob('function-comparison-storage-v1*.csv'))
            with path.open(newline='',encoding='utf-8') as stream:reader=csv.DictReader(stream);header=reader.fieldnames;part=list(reader)
            part[0][field]=value;write_rows(path,header,part);refresh_export(corrupt)
            try:v.verify(native,corrupt,image,'module')
            except (ValueError,AssertionError):pass
            else:raise AssertionError('rehashed annotation accepted: '+field)
        # This fixture uses comparison storage, not the ordinary Data-view transport.
        assert not list(export.glob('ordinary-data-views-v1*.csv'))
        # A rehashed package whose comparison table is header-only or missing is refused.
        for name in ('empty','missing'):
            changed=root/('comparison-table-'+name);shutil.copytree(export,changed)
            path=next(changed.glob('function-comparison-storage-v1*.csv'))
            if name=='empty':path.write_text(path.read_text(encoding='utf-8').splitlines()[0]+'\n',encoding='utf-8',newline='\n')
            else:path.unlink()
            refresh_export(changed)
            try:v.verify(native,changed,image,'module')
            except (ValueError,AssertionError):pass
            else:raise AssertionError('comparison table accepted while '+name)
        with Client(service,root) as client:
            caps=client.call('service.capabilities');assert caps['supported_required_features'][v2.COMPARISON_FAMILY]==1
            assert caps['package_format']==package['format'] and caps['package_revision']==package['revision'], caps
            handle=client.call('project.open',{'path':str(native),'image':str(image)})['project']
            snapshot=client.call('project.pin',{'project':handle})['snapshot'];draft=client.call('draft.begin',{'snapshot':snapshot})
            malformed=client.call('inspect.switch_storage_preview',{'ctx':draft_params(draft),'owner_id':'function','detail':'{'})
            assert not malformed['ready'] and malformed['refusals']
            descriptor=json.loads(v.rows_at(native,'evidence',True)[0]['detail']);descriptor['dependency_digest']=''
            preview=client.call('inspect.switch_storage_preview',{'ctx':draft_params(draft),'owner_id':'function','detail':json.dumps(descriptor)})
            assert preview['ready'] and len(preview['dependency_digest'])==64
            info=client.call('draft.info',{'draft':draft['draft']});assert info['generation']==draft['generation']
            operations=[dict(op='metadata',family='sources',id='review-source',add=True,
                             fields=dict(label='Private reviewed comparison',sha256=v.sha256(b'review'),records='1')),
                        dict(op='metadata',family='evidence',id='proof',fields={'detail':preview['detail'],'source':'review-source'})]
            changed=client.call('draft.apply',{**draft_params(draft),'description':'Private comparison refresh','operations':operations})
            assert changed['draft']['generation']!=draft['generation']
            assert 'error' in client.receive(client.send('draft.apply',{**draft_params(draft),'description':'Stale private replay','operations':operations}))
        many_calls(native_test,cli,root)
        print('writer7 export, writer6 compatibility, writer2-5/8 and marker refusals, independent tamper negatives and isolated RPC generation controls passed')


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--native-test',type=Path);parser.add_argument('--cli',type=Path)
    parser.add_argument('--service',type=Path)
    args=parser.parse_args();suite=unittest.defaultTestLoader.loadTestsFromTestCase(ComparisonTests)
    result=unittest.TextTestRunner().run(suite)
    if not result.wasSuccessful():raise SystemExit(1)
    if args.native_test:exercise(args.native_test,args.cli,args.service)
