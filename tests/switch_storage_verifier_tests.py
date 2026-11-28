"""Source-generated independent v1/v2 verifier controls; no image is executed."""
import builtins
import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest
from unittest import mock
import uuid

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


v=load('switch_test_common',ROOT/'tools/verify_export.py')
switch=load('switch_test_v1',ROOT/'tools/verify_switch_storage.py')
v2=load('switch_test_v2',ROOT/'tools/verify_switch_storage_v2.py')


def image(code, pointer_start, count=2, selectors=b''):
    data=bytearray(0x600)
    data[:2]=b'MZ';struct.pack_into('<I',data,0x3c,0x80);data[0x80:0x84]=b'PE\0\0'
    struct.pack_into('<HHIIIHH',data,0x84,0x14c,1,0,0,0,0xe0,0x102)
    struct.pack_into('<H',data,0x98,0x10b);struct.pack_into('<I',data,0xb4,0x400000)
    struct.pack_into('<II',data,0xb8,0x1000,0x200)
    struct.pack_into('<II',data,0xd0,0x2000,0x200)
    struct.pack_into('<8sIIIIIIHHI',data,0x178,b'.text',0x400,0x1000,0x400,0x200,0,0,0,0,0x60000020)
    data[0x200:0x200+len(code)]=code
    data[0x200+len(code):0x200+pointer_start-0x1000]=b'\x90'*(pointer_start-0x1000-len(code))
    for i in range(count):struct.pack_into('<I',data,0x200+pointer_start-0x1000+4*i,0x400000+0x1000+len(code)-1)
    sa=0x200+pointer_start-0x1000+count*4;data[sa:sa+len(selectors)]=selectors
    return v.Pe(bytes(data))


def fixture(code, pointer_start, count=2, selector=b'', lookup=None, dispatch=None, version=2):
    im=image(code,pointer_start,count,selector)
    c=dict(id='contribution',module='module',section='text',rva='0x1000',size='0x400',kind='code',alignment='4',comdat='false',provenance='')
    def symbol(sid,kind,binding,rva,size):
        return dict(id=sid,name=sid,display_name='',kind=kind,binding=binding,rva=hex(rva),size=hex(size),
                    contribution=c['id'],type='',catalog='',provenance='')
    f=symbol('function','function','external',0x1000,len(code))
    t=symbol('table','data','local',pointer_start,count*4+len(selector))
    refs={}
    def reference(rid,at,target,addend,observed):
        refs[rid]=dict(id=rid,contribution=c['id'],source=hex(at),kind='dir32',state='accepted',target=target,
                       addend=str(addend),observed_target=hex(observed),provenance='')
    for i in range(count):
        rid=str(uuid.UUID(int=i+1));reference(rid,pointer_start+4*i,'function',len(code)-1,0x1000+len(code)-1)
    reference('dispatch',dispatch,'table',0,pointer_start)
    selector_start=pointer_start+count*4
    if selector:reference('lookup',lookup,'table',count*4,selector_start)
    sections={'text':dict(id='text',name='.text',start='0x1000',end='0x1400')}
    modules={'module':dict(id='module',name='Synthetic/module',object_path='module.obj',file='modules/module.toml')}
    manifest=dict(schema_version=3 if version==2 else 2,id='project',required_features={v2.FAMILY:2} if version==2 else {},
                  image=dict(id='image',sha256=v.sha256(im.data),image_base=im.base,image_size=im.size,format='pe32',machine='i386'))
    tables={'symbols':{'function':f,'table':t},'contribs':{c['id']:c},'relocs':refs,'evidence':{},'fold-groups':{},
            'fold-members':{},'fold-choices':{},'fold-emissions':{},'comparison-units':{},'sources':{},'types':{},'modules':modules}
    table=dict(symbol='table',rva=hex(pointer_start),size=hex(count*4),dispatches=['dispatch'])
    detail=dict(version=version,image_sha256=manifest['image']['sha256'],owner_rva='0x1000',executable_size=hex(len(code)),
                storage_end=hex(selector_start+len(selector)),tables=[table])
    if version==2:
        table['selectors']=[dict(symbol='table',rva=hex(selector_start),size=hex(len(selector)),lookups=['lookup'])] if selector else []
        detail.update(owner_size=hex(len(code)),code=[dict(rva='0x1000',size=hex(len(code)))],aliases=[],dependency_digest='0'*64)
    else:table['entries']=list(refs)[:count]
    e=dict(id='proof',kind=v2.FAMILY+'-v'+str(version),entity='function',source='',record='',detail=json.dumps(detail,separators=(',',':')))
    tables['evidence']['proof']=e
    return manifest,tables,sections,im,detail


def direct(count=2, prefix=b'\x8b\x44\x24\x04', middle=b'', version=2):
    start=0x1000
    # Immediate bound remains adjacent only in v1; v2 admits flag-preserving middle instructions.
    cmp=b'\x83\xf8'+bytes([count-1]) if count<=128 else b'\x81\xf8'+struct.pack('<I',count-1)
    code=prefix+cmp+middle+b'\x77\x07'+b'\xff\x24\x85'+b'\0'*4+b'\xc3\xc3'
    pointer=(start+len(code)+3)&~3;field=start+len(code)-6
    code=bytearray(code);struct.pack_into('<I',code,field-start,0x400000+pointer)
    return fixture(bytes(code),pointer,count,dispatch=field,version=version)


def compressed(low_byte=False,count=8,selector_count=10):
    maximum=selector_count-1
    compare=b'\x83\xf8'+bytes([maximum]) if maximum<=127 else b'\x81\xf8'+struct.pack('<I',maximum)
    prefix=b'\x8b\x44\x24\x04'+compare
    lookup=(b'\x31\xd2\x8a\x90' if low_byte else b'\x0f\xb6\x90')+b'\0'*4
    code=prefix+b'\x77'+bytes([len(lookup)+7])+lookup+b'\xff\x24\x95'+b'\0'*4+b'\xc3\xc3'
    pointer=(0x1000+len(code)+3)&~3;selector=pointer+count*4;guard_end=len(prefix)+2
    lookup_field=0x1000+guard_end+len(lookup)-4;dispatch_field=0x1000+guard_end+len(lookup)+3
    code=bytearray(code);struct.pack_into('<I',code,lookup_field-0x1000,0x400000+selector)
    struct.pack_into('<I',code,dispatch_field-0x1000,0x400000+pointer)
    return fixture(bytes(code),pointer,count,bytes(index%count for index in range(selector_count)),lookup_field,dispatch_field)


def cone_fixture(variant):
    code=bytearray()
    if variant=='prefix-cycle':code.extend(bytes.fromhex('be01000000 b908000000 83c601 49 75fa'))
    elif variant=='prefix-descend':code.extend(bytes.fromhex('beffffffff 83ee01 803f00 75f8'))
    elif variant=='irreducible':code.extend(bytes.fromhex('be01000000 85ff 7505 83c601 eb03 83c602 803b00 7406 85ff 75ef ebf2'))
    elif variant=='index-cycle':code.extend(bytes.fromhex('31c0 83c001 803f00 75f8'))
    if variant!='index-cycle':code.extend(bytes.fromhex('8b442404'))
    guard=len(code)
    if variant!='index-cycle':code.extend(bytes.fromhex('83f801 7700'))
    dispatch=len(code)
    code.extend(bytes.fromhex('ff2485 00000000'));case_at=len(code)
    if variant=='suffix-cycle':code.extend(bytes.fromhex('be01000000 b908000000 83c601 49 75fa'))
    elif variant in ('safe-backedge','bypass-backedge'):
        if variant=='bypass-backedge':code.extend(bytes.fromhex('b8ff000000'))
        target=guard if variant=='safe-backedge' else dispatch
        code.extend(bytes([0xeb,(target-len(code)-2)&255]))
    elif variant=='suffix-call':code.extend(bytes.fromhex('ffd7'))
    elif variant=='suffix-sibling':code.extend(bytes.fromhex('ffe2'))
    elif variant=='suffix-segment':code.extend(bytes.fromhex('8ed8'))
    elif variant=='suffix-interrupt':code.extend(bytes.fromhex('cc'))
    code.append(0xc3);default_at=len(code);code.append(0xc3)
    if variant!='index-cycle':code[guard+4]=(default_at-guard-5)&255
    pointer=(0x1000+len(code)+3)&~3
    struct.pack_into('<I',code,dispatch+3,0x400000+pointer)
    case=list(fixture(bytes(code),pointer,dispatch=0x1000+dispatch+3))
    data=bytearray(case[3].data)
    for r in case[1]['relocs'].values():
        if r['id']=='dispatch':continue
        r.update(addend=str(case_at),observed_target=hex(0x1000+case_at))
        struct.pack_into('<I',data,0x200+int(r['source'],0)-0x1000,0x401000+case_at)
    case[3]=v.Pe(bytes(data));return case


def unsigned_fixture(opcode,bound,input_value,taken,fallthrough):
    code=bytearray(b'\x8b\x44\x24\x04' if input_value is None else b'\xb8'+struct.pack('<I',input_value))
    code.extend(b'\x3d'+struct.pack('<I',bound));branch=len(code);code.extend(bytes([opcode,0]))
    code.extend(b'\xb8'+struct.pack('<I',fallthrough));jump=len(code);code.extend(b'\xeb\0')
    taken_at=len(code);code.extend(b'\xb8'+struct.pack('<I',taken));dispatch=len(code)
    code.extend(bytes.fromhex('ff2485 00000000'));code.append(0xc3)
    code[branch+1]=taken_at-branch-2;code[jump+1]=dispatch-jump-2
    pointer=(0x1000+len(code)+3)&~3;struct.pack_into('<I',code,dispatch+3,0x400000+pointer)
    return fixture(bytes(code),pointer,dispatch=0x1000+dispatch+3)


def prepend(case,prefix):
    case=list(copy.deepcopy(case));manifest,tables,sections,im,detail=case;delta=len(prefix)
    start=0x1000;end=int(detail['storage_end'],0);data=bytearray(im.data)
    data[0x200+delta:0x200+delta+end-start]=im.data[0x200:0x200+end-start]
    data[0x200:0x200+delta]=prefix
    for r in tables['relocs'].values():
        source=int(r['source'],0);r['source']=hex(source+delta)
        encoded=struct.unpack_from('<I',im.data,0x200+source-start)[0]+delta
        struct.pack_into('<I',data,0x200+source+delta-start,encoded)
        if r['target']=='function':r['addend']=str(int(r['addend'],0)+delta)
        r['observed_target']=hex(int(r['observed_target'],0)+delta)
    tables['symbols']['function']['size']=hex(int(tables['symbols']['function']['size'],0)+delta)
    tables['symbols']['table']['rva']=hex(int(tables['symbols']['table']['rva'],0)+delta)
    for key in ('owner_size','executable_size'):detail[key]=hex(int(detail[key],0)+delta)
    detail['code'][0]['size']=detail['executable_size'];detail['storage_end']=hex(end+delta)
    for table in detail['tables']:
        table['rva']=hex(int(table['rva'],0)+delta)
        for selector in table['selectors']:selector['rva']=hex(int(selector['rva'],0)+delta)
    case[3]=v.Pe(bytes(data));return case


def interior_anchors(alias=False):
    case=compressed();table=case[4]['tables'][0];pointer=int(table['rva'],0);selector=int(table['selectors'][0]['rva'],0)
    native=case[1]['symbols']['table'];native.update(rva=hex(pointer+28),size='4')
    case[1]['relocs']['dispatch']['addend']='-28'
    case[1]['symbols']['map']={**native,'id':'map','name':'map','rva':hex(selector+1),'size':'9'}
    table['selectors'][0]['symbol']='map';case[1]['relocs']['lookup'].update(target='map',addend='-1')
    if alias:
        case[1]['symbols']['map-alias']={**native,'id':'map-alias','name':'map-alias','rva':hex(selector),'size':'10'}
        case[4]['aliases']=['map-alias'];case[1]['relocs']['lookup'].update(target='map-alias',addend='0')
    return case


def shared_ja(remote_cmp=b'\x83\xf8\x07',remote_middle=b'',unguarded=False):
    # Synthetic equivalent of the two CMP EAX,7 producers, shared JA and its
    # flag-clobbering special-case path. Both eight/four-entry siblings are owned.
    code=bytearray(b'\x8b\x44\x24\x04\x8b\x4c\x24\x08');patches={}
    if unguarded:
        patches['root']=len(code);code.extend(b'\x75\0')
    code.extend(remote_cmp);code.extend(remote_middle)
    patches['remote']=len(code);code.extend(b'\x75\0')
    code.extend(b'\x39\x05\0\x20\x40\0');patches['middle']=len(code);code.extend(b'\x75\0')
    code.extend(b'\x85\xc9');patches['special']=len(code);code.extend(b'\x74\0')
    second=len(code);code.extend(b'\x83\xf8\x07');shared=len(code);code.extend(b'\x0f\x87'+b'\0'*4)
    first_dispatch=len(code);code.extend(b'\xff\x24\x85'+b'\0'*4)
    special=len(code);code.extend(b'\xc3');sibling=len(code);code.extend(b'\x83\xf9\x03')
    patches['sibling-default']=len(code);code.extend(b'\x77\0');second_dispatch=len(code);code.extend(b'\xff\x24\x8d'+b'\0'*4)
    code.extend(b'\xc3');default=len(code);code.extend(b'\xc3')
    for key,target in [('remote',shared),('middle',second),('special',special),('sibling-default',default)]+([('root',shared)] if unguarded else []):
        code[patches[key]+1]=(target-patches[key]-2)&255
    struct.pack_into('<i',code,shared+2,default-shared-6)
    pointer=(0x1000+len(code)+3)&~3;pointer2=pointer+32
    struct.pack_into('<I',code,first_dispatch+3,0x400000+pointer)
    struct.pack_into('<I',code,second_dispatch+3,0x400000+pointer2)
    case=list(fixture(bytes(code),pointer,8,dispatch=0x1000+first_dispatch+3))
    manifest,tables,sections,im,detail=case;data=bytearray(im.data)
    for index,r in enumerate(r for r in tables['relocs'].values() if r['id']!='dispatch'):
        destination=0x1000+(sibling if index==7 else special)
        r.update(addend=str(destination-0x1000),observed_target=hex(destination))
        struct.pack_into('<I',data,0x200+int(r['source'],0)-0x1000,0x400000+destination)
    tables['symbols']['table2']={**tables['symbols']['table'],'id':'table2','name':'table2','rva':hex(pointer2),'size':'0x10'}
    tables['relocs']['dispatch2']={**tables['relocs']['dispatch'],'id':'dispatch2','source':hex(0x1000+second_dispatch+3),
                                  'target':'table2','observed_target':hex(pointer2)}
    for index in range(4):
        rid=str(uuid.UUID(int=1000+index));source=pointer2+index*4;destination=0x1000+default
        tables['relocs'][rid]=dict(id=rid,contribution='contribution',source=hex(source),kind='dir32',state='accepted',target='function',
                                  addend=str(default),observed_target=hex(destination),provenance='')
        struct.pack_into('<I',data,0x200+source-0x1000,0x400000+destination)
    case[3]=v.Pe(bytes(data));detail['storage_end']=hex(pointer2+16)
    detail['tables'].append(dict(symbol='table2',rva=hex(pointer2),size='0x10',dispatches=['dispatch2'],selectors=[]))
    return case


def shared_compound():
    case=shared_ja();tables=case[1];detail=case[4]
    tables['symbols']['table']['size']='0x30';del tables['symbols']['table2']
    tables['relocs']['dispatch2'].update(target='table',addend='32');detail['tables'][1]['symbol']='table'
    return case


def islands():
    code=b'\x8b\x44\x24\x04\x83\xf8\x01\x77\x1c\xff\x24\x85'+struct.pack('<I',0x40101c)
    case=list(fixture(code,0x101c,dispatch=0x100c));manifest,tables,sections,im,detail=case
    data=bytearray(im.data);data[0x224:0x226]=b'\xc3\xc3'
    for index,r in enumerate(r for r in tables['relocs'].values() if r['id']!='dispatch'):
        destination=0x1024+index;r.update(addend=str(destination-0x1000),observed_target=hex(destination))
        struct.pack_into('<I',data,0x200+int(r['source'],0)-0x1000,0x400000+destination)
    case[3]=v.Pe(bytes(data));detail.update(code=[dict(rva='0x1000',size='0x10'),dict(rva='0x1024',size='2')],
                                         executable_size='0x12',storage_end='0x1026')
    return case


def masked(mask=3,nonzero=False):
    if nonzero:
        case=list(direct(mask+1));data=bytearray(case[3].data);data[0x205]=0xe0;data[0x207]=0x74
        case[3]=v.Pe(bytes(data));return case
    code=b'\x8b\x44\x24\x04\x83\xe0'+bytes([mask])+b'\xff\x24\x85'+struct.pack('<I',0x401010)+b'\xc3\xc3'
    return fixture(code,0x1010,mask+1,dispatch=0x100a)


def refresh(case):
    manifest,tables,sections,im,detail=case
    manifest['image']['sha256']=v.sha256(im.data);detail['image_sha256']=manifest['image']['sha256']
    evidence=next(r for r in tables['evidence'].values() if r['kind']==v2.FAMILY+'-v'+str(detail['version']))
    if detail['version']==2:
        detail['dependency_digest']=v2.canonical_digest(v,manifest,tables,sections,tables['symbols'][evidence['entity']],detail)
    evidence['detail']=json.dumps(detail,separators=(',',':'))
    return case


def realistic_ids(case):
    mapping={name:str(uuid.UUID(int=100000+index)) for index,name in enumerate(('function','table','dispatch','proof','source','contribution','module','text','image','lookup'))}
    manifest,tables,sections,_,detail=case;manifest['image']['id']=mapping['image']
    for family in ('symbols','contribs','relocs','evidence','modules'):
        rows={}
        for row in tables[family].values():
            for field in ('id','contribution','target','entity','source','module','section'):
                if row.get(field) in mapping:row[field]=mapping[row[field]]
            rows[row['id']]=row
        tables[family]=rows
    for row in sections.values():row['id']=mapping.get(row['id'],row['id'])
    sections_copy={row['id']:row for row in sections.values()};sections.clear();sections.update(sections_copy)
    for table in detail['tables']:
        table['symbol']=mapping[table['symbol']];table['dispatches']=[mapping[rid] for rid in table['dispatches']]
        for selector in table['selectors']:
            selector['symbol']=mapping[selector['symbol']];selector['lookups']=[mapping[rid] for rid in selector['lookups']]
    source=dict(id=mapping['source'],label='Synthetic source',sha256=v.sha256(b'synthetic source'),records='1')
    tables['sources'][source['id']]=source
    evidence=next(iter(tables['evidence'].values()));evidence.update(source=source['id'],record='1')
    return case,mapping


def run(case):
    manifest,tables,sections,im,_=case
    return switch.reviewed_switch_storage(v,manifest,tables,sections,im,'module')


class IndependentSwitchVerifierTests(unittest.TestCase):
    def test_widening_lattice_flags_and_alias_loss(self):
        replay=object.__new__(v2.Replay);replay.step=lambda:None
        identity=tuple(1<<i for i in range(8));relations=(3,3)+identity[2:]
        for changed in ((4,5),(5,6),(4,6)):
            values=((5,5),(5,5),(0,0))+tuple(v2.UNKNOWN for _ in range(5))
            incoming=(changed,)+values[1:];old=(values,('cmp','eax',7),relations)
            joined=(incoming,old[1],relations);counts=[2]*8
            result=replay._widen_state(old,joined,counts)
            self.assertLessEqual(result[0][0][0],min(5,changed[0]))
            self.assertGreaterEqual(result[0][0][1],max(5,changed[1]))
            self.assertIsNone(result[1]);self.assertEqual(result[2],identity)
            self.assertEqual(result[0][2],(0,0))
        counts=[0]*8;state=(((5,5),)+tuple(v2.UNKNOWN for _ in range(7)),None,identity)
        for high in (6,7):
            joined=(((5,high),)+state[0][1:],None,identity)
            state=replay._widen_state(state,joined,counts);self.assertEqual(state[0][0],(5,high))
        joined=(((5,8),)+state[0][1:],None,identity)
        self.assertEqual(replay._widen_state(state,joined,counts)[0][0],(5,v2.U32))

    def test_widened_low_byte_requires_fresh_zero(self):
        prefix=bytes.fromhex('ba00000000 83c201 803f00 75f8')
        run(refresh(prepend(compressed(True),prefix)))
        bad=list(compressed(True));data=bytearray(bad[3].data)
        self.assertEqual(data[0x209:0x20b],b'\x31\xd2');data[0x209:0x20b]=b'\x90\x90'
        bad[3]=v.Pe(bytes(data));self.reject(prepend(bad,prefix))

    def test_unsigned_zero_U32_and_singleton_edges(self):
        predicates={0x72:lambda a,b:a<b,0x73:lambda a,b:a>=b,0x76:lambda a,b:a<=b,0x77:lambda a,b:a>b}
        for opcode,predicate in predicates.items():
            for bound in (0,1,2,0xfffffffe,0xffffffff):
                for value in (0,1,2,0xfffffffe,0xffffffff):
                    for bad_taken in (False,True):
                        case=refresh(unsigned_fixture(opcode,bound,value,255 if bad_taken else 0,0 if bad_taken else 255))
                        if predicate(value,bound)==bad_taken:
                            with self.assertRaises(ValueError):run(case)
                        else:run(case)
            bound=0 if opcode<=0x73 else 0xffffffff
            taken=opcode in (0x73,0x76)
            run(refresh(unsigned_fixture(opcode,bound,None,0 if taken else 255,255 if taken else 0)))

    def test_reverse_cone_suffix_and_reentry(self):
        for variant in ('suffix-cycle','safe-backedge','prefix-cycle','prefix-descend','irreducible'):
            with self.subTest(variant=variant):run(refresh(cone_fixture(variant)))
        for variant in ('index-cycle','bypass-backedge','suffix-call','suffix-sibling','suffix-segment','suffix-interrupt'):
            with self.subTest(variant=variant):
                case=refresh(cone_fixture(variant))
                with self.assertRaises(ValueError):run(case)

    def test_reverse_cone_interrupt_propagates(self):
        import sys
        class Interrupted(Exception):pass
        original=v2.Replay.step
        def step(replay):
            if sys._getframe(1).f_code.co_name=='mark':raise Interrupted('reverse cone interrupted')
            original(replay)
        case=refresh(cone_fixture('suffix-cycle'))
        with mock.patch.object(v2.Replay,'step',step):
            with self.assertRaises(Interrupted):v2.reviewed_switch_storage_v2(v,*case[:4],'module')

    def reject(self,case):
        with self.assertRaises((ValueError,AssertionError,KeyError)):run(refresh(case))

    def test_assumed_rejected_interior_candidates(self):
        # A reference outside the owner whose four bytes read as an address inside it. The image has no
        # base relocations, so only a review decision (assumed_rejected) can say it is not a pointer.
        def stray(state='rejected', assumed=('stray',), inside=True):
            case=list(direct());_,tables,_,im,detail=case
            value=0x1001 if inside else 0x1100
            data=bytearray(im.data);struct.pack_into('<I',data,0x200+0x1300-0x1000,0x400000+value);case[3]=v.Pe(bytes(data))
            tables['relocs']['stray']=dict(id='stray',contribution='contribution',source='0x1300',kind='dir32',state=state,
                                           target='function',addend=str(value-0x1000),observed_target=hex(value),provenance='')
            if assumed is not None:detail['assumed_rejected']=list(assumed)
            return case
        run(refresh(stray()))
        self.reject(stray(assumed=None))                 # an interior entry with no decision
        self.reject(stray(state='accepted'))             # only a rejected reference can be assumed
        self.reject(stray(inside=False))                 # an unused assumption refuses
        self.reject(stray(assumed=('stray','stray')))    # no duplicates
        self.reject(stray(assumed=('missing',)))         # names an existing reference
        # The decision is part of the dependency digest.
        manifest,tables,sections,_,detail=stray()
        without={k:value for k,value in detail.items() if k!='assumed_rejected'}
        digest=lambda d:v2.canonical_digest(v,manifest,tables,sections,tables['symbols']['function'],d)
        self.assertNotEqual(digest(detail),digest(without))

    def test_features_are_global_and_strict(self):
        manifest,tables,_,_,_=direct()
        self.assertTrue(v2.validate_features(v,manifest,tables['evidence']))
        for schema,features,kind in [(2,{v2.FAMILY:2},v2.FAMILY+'-v2'),(3,{},v2.FAMILY+'-v2'),
                    (3,{v2.FAMILY:True},v2.FAMILY+'-v2'),(3,{v2.FAMILY:3},v2.FAMILY+'-v2'),
                    (3,{'unknown':1},'unrelated'),(3,{v2.FAMILY:2},v2.FAMILY+'-v9')]:
            bad=copy.deepcopy(manifest);bad.update(schema_version=schema,required_features=features)
            e=copy.deepcopy(tables['evidence']);e['proof']['kind']=kind
            with self.assertRaises(ValueError):v2.validate_features(v,bad,e)

    def test_segment_writes_are_refused_but_fs_reads_are_not(self):
        normal=b'\x8b\x44\x24\x04'
        for prefix in (b'\x66\x8c\xe0\x8e\xd8',b'\x1f',b'\xc5\x3b',b'\xc4\x3b',
                       b'\x0f\xb4\x3b',b'\x0f\xb5\x3b',b'\x0f\xb2\x3b'):
            self.reject(direct(prefix=prefix+normal))
        run(refresh(direct(prefix=b'\x64\x8b\x35\0\0\0\0'+normal)))

    def test_direct_and_compound_compressed(self):
        for case in (direct(),compressed(),compressed(True),direct(middle=b'\x90\x8b\xff')):
            owners,internal=run(refresh(case));self.assertEqual(set(owners),{'function'});self.assertEqual(internal,{'table':'function'})
        case=refresh(compressed());storage=run(case)[0]['function']
        self.assertEqual(sum(size for role,_,size,_ in storage['ranges'] if role in ('pointer','selector')),42)

    def test_117_uuid_entries_fit_compact_complete_row(self):
        for original in (direct(count=117),compressed(count=117,selector_count=229)):
            case,mapping=realistic_ids(original);refresh(case)
            storage=switch.reviewed_switch_storage(v,*case[:4],mapping['module'])[0][mapping['function']]
            self.assertEqual(len(storage['entry_ids'][mapping['table']]),117)
            self.assertNotIn('entries',case[4]['tables'][0])
            replay=v2.Replay(v,*case[:4],v2.Budget(v));replay.parse(case[1]['evidence'][mapping['proof']])

    def test_nonadjacent_register_bound(self):
        code=b'\x8b\x44\x24\x04\xb9\x01\0\0\0\x90\x3b\xc1\x8b\xff\x77\x07\xff\x24\x85'+struct.pack('<I',0x40101c)+b'\xc3\xc3'
        case=fixture(code,0x101c,dispatch=0x1013)
        self.assertEqual(set(run(refresh(case))[0]),{'function'})

    def test_masks_retain_every_physical_slot(self):
        for mask in (3,7):
            for nonzero in (False,True):
                case=masked(mask,nonzero);owner=run(refresh(case))[0]['function']
                self.assertEqual(len(owner['entry_ids']['table']),mask+1)

    def test_code_islands_and_value_transfers(self):
        case=islands();owner=run(refresh(case))[0]['function']
        self.assertEqual((owner['owner_size'],owner['executable'],owner['size']),(16,18,38))
        case=list(direct(middle=b'\x8b\xc8'));data=bytearray(case[3].data)
        field=int(case[1]['relocs']['dispatch']['source'],0);data[0x200+field-0x1000-1]=0x8d
        case[3]=v.Pe(bytes(data));run(refresh(case))
        # Redefining the copied source invalidates equality before the guard.
        bad=list(direct(middle=b'\x8b\xc8\x8b\x44\x24\x08'));data=bytearray(bad[3].data)
        field=int(bad[1]['relocs']['dispatch']['source'],0);data[0x200+field-0x1000-1]=0x8d
        bad[3]=v.Pe(bytes(data));self.reject(bad)

    def test_equivalent_comparisons_merge_at_shared_ja(self):
        case=shared_ja();owner=run(refresh(case))[0]['function']
        self.assertEqual([len(owner['entry_ids'][s]) for s in ('table','table2')],[8,4])
        compound=shared_compound();owners,internal=run(refresh(compound))
        self.assertEqual(internal,{'table':'function'})
        self.assertEqual(len(owners['function']['entry_ids']['table']),12)
        self.assertEqual([size for role,_,size,_ in owners['function']['ranges'] if role=='pointer'],[32,16])
        for comparator in (b'\x83\xf8\x08',b'\x83\xf9\x07',b'\x39\xc2'):
            self.reject(shared_ja(remote_cmp=comparator))
        for middle in (b'\x8b\x44\x24\x0c',b'\xb0\xff',b'\xb4\xff',b'\x85\xdb',b'\xe8\0\0\0\x10'):
            self.reject(shared_ja(remote_middle=middle))
        self.reject(shared_ja(unguarded=True))
        bad=shared_ja();del bad[1]['relocs']['dispatch2'];self.reject(bad)

    def test_guard_register_flags_and_call_clobbers(self):
        for middle in (b'\x40',b'\x31\xc9',b'\x83\xc1\x01',b'\xb0\xff'):
            self.reject(direct(middle=middle))
        # REP MOVSB writes ECX/ESI/EDI even though it preserves arithmetic flags.
        bad=list(direct(middle=b'\xf3\xa4'));data=bytearray(bad[3].data)
        data[0x201]=0x4c;data[0x205]=0xf9
        field=int(bad[1]['relocs']['dispatch']['source'],0);data[0x200+field-0x1000-1]=0x8d
        bad[3]=v.Pe(bytes(data));self.reject(bad)
        # A call may preserve image bytes but invalidates proof register and flags facts.
        self.reject(direct(middle=b'\xe8\0\x10\0\0'))
        # Jcc to its own fallthrough admits BOTH paths, not only the constrained path.
        bad=list(direct());data=bytearray(bad[3].data);data[0x208]=0;bad[3]=v.Pe(bytes(data));self.reject(bad)

    def test_indirect_call_interrupt_and_interior_call_refusals(self):
        for middle in (b'\xff\xd2\x83\xe0\x01',b'\xff\x12\x83\xe0\x01',b'\xce',b'\xcd\x80',
                       b'\x0f\x34',b'\xc7\xf8\0\0\0\0',b'\xc6\xf8\x01',b'\x0f\x01\xd5',b'\x0f\x01\xd6'):
            self.reject(direct(middle=middle))
        case=list(direct(middle=b'\xe8\0\0\0\0\x83\xf8\x01'));data=bytearray(case[3].data)
        pointer=int(case[4]['tables'][0]['rva'],0);struct.pack_into('<i',data,0x208,pointer-0x100c);case[3]=v.Pe(bytes(data))
        self.reject(case)
        # Entry calls remain unsupported until recursion/call-context proof exists.
        self.reject(direct(middle=b'\xe8\xf4\xff\xff\xff\x83\xf8\x01'))

    def test_selector_map_and_high_bits(self):
        bad=list(compressed());data=bytearray(bad[3].data);sa=int(bad[4]['tables'][0]['selectors'][0]['rva'],0)
        data[0x200+sa-0x1000]=8;bad[3]=v.Pe(bytes(data));self.reject(bad)
        bad=compressed();bad[4]['tables'][0]['selectors'][0]['size']='0x9';self.reject(bad)
        bad=list(compressed(True));data=bytearray(bad[3].data);data[0x209:0x20b]=b'\x90\x90';bad[3]=v.Pe(bytes(data));self.reject(bad)
        bad=list(compressed());data=bytearray(bad[3].data);data[0x20a]=0xbe;bad[3]=v.Pe(bytes(data));self.reject(bad)

    def test_canonical_enumeration_states_and_crossing(self):
        base=direct()
        for kind in ('missing','duplicate','crossing','unresolved','unbound','rejected','wrong-target','observed'):
            bad=copy.deepcopy(base);refs=bad[1]['relocs'];rid=next(rid for rid in refs if rid!='dispatch');r=refs[rid]
            if kind=='missing':del refs[rid]
            elif kind=='duplicate':refs['extra']={**r,'id':'extra'}
            elif kind=='crossing':r['source']=hex(int(r['source'],0)-1)
            elif kind in ('unresolved','rejected'):r['state']=kind
            elif kind=='unbound':r.update(state='accepted',target='')
            elif kind=='wrong-target':r['target']='table'
            elif kind=='observed':r['observed_target']='0x1000'
            self.reject(bad)

    def test_global_structural_freshness_before_module_filter(self):
        case=refresh(direct());manifest,tables,sections,im,_=case
        self.assertEqual(v2.reviewed_switch_storage_v2(v,manifest,tables,sections,im,'other-module'),({},{}))
        tables['relocs']['dispatch']['provenance']='changed:1'
        with self.assertRaises(ValueError):v2.reviewed_switch_storage_v2(v,manifest,tables,sections,im,'other-module')
        case=direct();rid=next(rid for rid in case[1]['relocs'] if rid!='dispatch');case[1]['relocs'][rid]['state']='rejected';refresh(case)
        with self.assertRaises(ValueError):v2.reviewed_switch_storage_v2(v,*case[:4],'other-module')

    def test_limits_closed_fields_and_terminal_padding(self):
        # Limits are per owner; how many owners a project has, and their totals, are not limited.
        budget=v2.Budget(v)
        for _ in range(65):budget.admit(65536)
        budget.admit(4*1024*1024)
        with self.assertRaises(ValueError):budget.admit(4*1024*1024+1)
        with self.assertRaises(ValueError):v2.Budget(v).step(262145)
        budget=v2.Budget(v);budget.steps=16777216;budget.step(1)
        case=direct();case[4]['unexpected']='field';self.reject(case)
        case=direct();case[1]['evidence']['proof']['id']='x'*4096;self.reject(case)
        case=list(direct());data=bytearray(case[3].data);end=int(case[4]['storage_end'],0)
        data[0x200+end-0x1000:0x200+end-0x1000+3]=b'\x90\x8b\xff';case[3]=v.Pe(bytes(data));case[4]['storage_end']=hex(end+3)
        owner=run(refresh(case))[0]['function'];self.assertEqual(owner['ranges'][-1],('padding',end,3,''))
        bad=copy.deepcopy(case);data=bytearray(bad[3].data);data[0x200+end-0x1000]=0xcc;bad[3]=v.Pe(bytes(data));self.reject(bad)

    def test_foreign_overlap_and_hidden_original_incoming(self):
        case=direct();case[1]['symbols']['foreign']={**case[1]['symbols']['table'],'id':'foreign','name':'foreign','rva':'0x1000','size':'4'}
        self.reject(case)
        case=list(direct());data=bytearray(case[3].data);struct.pack_into('<I',data,0x300,0x401007);case[3]=v.Pe(bytes(data))
        case[1]['symbols']['outside']={**case[1]['symbols']['table'],'id':'outside','name':'outside','binding':'external','rva':'0x1300','size':'4'}
        case[1]['relocs']['hidden']={**case[1]['relocs']['dispatch'],'id':'hidden','source':'0x1100','target':'outside','observed_target':'0x1300'}
        self.reject(case)

    def test_root_sources_excluded_supporting_alias_sources_included(self):
        case=refresh(direct());original=case[4]['dependency_digest']
        source=dict(id='root-source',label='Chosen after preview',sha256=v.sha256(b'root source'),records='1')
        case[1]['sources'][source['id']]=source;case[1]['evidence']['proof'].update(source=source['id'],record='1')
        self.assertEqual(v2.canonical_digest(v,*case[:3],case[1]['symbols']['function'],case[4]),original)
        run(case)
        case[1]['sources']['support']=dict(id='support',label='Supporting alias review',sha256=v.sha256(b'alias source'),records='1')
        case[1]['aliases']={'alias-fact':dict(id='alias-fact',symbol='function',name='Reviewed alias',source='support',record='1')}
        refresh(case);self.assertNotEqual(case[4]['dependency_digest'],original);run(case)
        case[1]['aliases']['alias-fact']['name']='Changed alias'
        with self.assertRaises(ValueError):run(case)
        case=list(direct());data=bytearray(case[3].data);struct.pack_into('<I',data,0x19c,0xe0000020);case[3]=v.Pe(bytes(data));self.reject(case)

    def test_current_digest_is_not_semantic_certificate(self):
        bad=direct();bad[4]['executable_size']='0x100';self.reject(bad)
        case=direct();case[1]['sources']['support']=dict(id='support',label='Reference review',sha256=v.sha256(b'references'),records='2')
        case[1]['relocs']['dispatch']['provenance']='support:1';refresh(case)
        case[1]['relocs']['dispatch']['provenance']='support:2'
        with self.assertRaises(ValueError):run(case)

    def test_interior_native_pointer_and_map_anchors(self):
        for alias in (False,True):
            case=interior_anchors(alias);owner,internal=run(refresh(case))
            self.assertEqual(set(internal),{'table','map'}|({'map-alias'} if alias else set()))
            self.assertEqual(case[1]['symbols']['table']['size'],'4')
            self.assertEqual(case[1]['relocs']['dispatch']['addend'],'-28')
        case=interior_anchors();case[1]['relocs']['lookup']['addend']='0';self.reject(case)
        case=interior_anchors();case[1]['symbols']['map']['size']='10';self.reject(case)

    def test_alias_and_case_label_identity_preservation(self):
        case=compressed();table=case[1]['symbols']['table']
        case[1]['symbols']['alias']={**table,'id':'alias','name':'alias','size':'0x4'}
        case[4]['aliases']=['alias'];case[1]['relocs']['dispatch']['target']='alias'
        owner=run(refresh(case))[0]['function'];self.assertEqual(owner['internal'],{'table','alias'})
        case=direct();f=case[1]['symbols']['function'];case[1]['symbols']['case']={**f,'id':'case','name':'case','binding':'local','kind':'data',
                    'rva':hex(0x1000+int(f['size'],0)-1),'size':'0x0'}
        rid=next(rid for rid in case[1]['relocs'] if rid!='dispatch');case[1]['relocs'][rid].update(target='case',addend='0')
        run(refresh(case));self.assertEqual(case[1]['relocs'][rid]['target'],'case')
        self.assertEqual(case[1]['relocs'][rid]['state'],'accepted')


if __name__=='__main__':unittest.main()
