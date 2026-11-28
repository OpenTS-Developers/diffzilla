"""Independent bounded original BYTE-row consumer/source classification.

A classification keeps the historical rejected relocation tuple and arithmetic.
Only the original consumer role changes; no runtime bounds or writable-data
immutability is inferred. Capstone, native records and original PE bytes are inputs.
"""
import bisect
import csv
import hashlib
import io
import json
import re
import struct

FAMILY='reference-source-classification'
KIND=FAMILY+'-v1'
COLUMNS=['evidence','reference','classification','source','candidate_size','element_size','view_symbol','view_rva','view_size','dependency_digest']


def strict_json(value):
    def unique(pairs):
        result={}
        for key,cell in pairs:
            if key in result:raise ValueError('Duplicate classification JSON key')
            result[key]=cell
        return result
    return json.loads(value,object_pairs_hook=unique)


class Replay:
    def __init__(self,v,manifest,tables,sections,image=None):
        self.v,self.manifest,self.tables,self.sections,self.image=v,manifest,tables,sections,image
        self.symbols,self.refs,self.contribs=tables['symbols'],tables['relocs'],tables['contribs']
        self.ordered=sorted(self.refs.values(),key=lambda r:(self.n(r['source']),r['id']))
        self.sources=[self.n(r['source']) for r in self.ordered]
        self.steps=0
        self.compiler_basis = 'post-link-patches' in manifest.get('required_features', {})
        if self.compiler_basis:
            version=manifest['required_features']['post-link-patches']
            self.need(type(version) is int and version == 1 and manifest.get('schema_version') == 3,
                      'supported compiler feature/schema')
        self.need(image is None or bool(getattr(image, 'post_link_verified', False)) == self.compiler_basis,
                  'compiler byte source matches required feature')

    def need(self,value,message):self.v.require(value,'Independent source classification: '+message)
    def equal(self,value,expected,message):self.v.equal(value,expected,'Independent source classification: '+message)
    def n(self,value):
        if type(value) is str and re.fullmatch(r'-?[0-9]+',value):return int(value,10)
        return self.v.integer(value)
    def number(self,value):
        self.need(type(value) is str and re.fullmatch(r'(?:0x[0-9a-fA-F]+|[0-9]+)',value),'unsigned coordinate string')
        result=int(value,16 if value.startswith('0x') else 10);self.need(result<=0xffffffffffffffff,'bounded coordinate');return result
    def keys(self,value,fields):self.need(type(value) is dict and set(value)==set(fields),'closed descriptor fields')
    def step(self):
        self.steps+=1;self.need(self.steps<=262144,'classification proof-step bound')
    def target(self,r):
        tid=r['target'];t=self.contribs.get(tid[7:]) if tid.startswith('anchor:') else self.symbols.get(tid)
        return self.n(t['rva'])+self.n(r['addend']) if t and t['rva'] else None
    def parse(self,e):
        output=io.StringIO(newline='');csv.writer(output,lineterminator=chr(10)).writerow([e[k] for k in ('id','kind','entity','source','record','detail')])
        self.need(len(output.getvalue().encode('utf-8'))<=4096,'complete classification CSV row bound')
        d=strict_json(e['detail'])
        def depth(value,level=0):
            self.need(level<=8,'classification JSON depth')
            if type(value) is dict:
                for child in value.values():depth(child,level+1)
            if type(value) is list:
                for child in value:depth(child,level+1)
        depth(d)
        self.keys(d,('contract','version','classification','image_sha256','reference','source','view','consumer','dependency_digest'))
        self.need(d['contract']==KIND and type(d['version']) is int and d['version']==1
                  and d['classification']=='nul-terminated-ascii-row-byte-span','supported classification version/grammar')
        self.equal(d['image_sha256'],self.manifest['image']['sha256'],'classification image identity')
        self.need(type(d['dependency_digest']) is str and re.fullmatch('[0-9a-f]{64}',d['dependency_digest']),'classification digest')
        return d
    def window(self,value):
        self.keys(value,('rva','size','sha256'));at,size=self.number(value['rva']),self.number(value['size'])
        self.need(0<size<=256 and at+size<=0xffffffff,'bounded consumer window');return at,size,value['sha256']
    def claim(self,e,semantic=True):
        self.steps=0;d=self.parse(e);r=self.refs[e['entity']];self.subject=r
        self.keys(d['reference'],('id','contribution','source','kind','target','addend','observed_target','state','provenance'))
        saved=d['reference']
        for key in ('id','contribution','kind','target','state','provenance'):self.equal(saved[key],r[key],'historical reference '+key)
        self.need(r['state']=='rejected' and r['kind']=='dir32' and r['observed_target'],'only rejected observed DIR32 numeric hints')
        for key in ('source','addend','observed_target'):self.equal(self.n(saved[key]),self.n(r[key]),'historical reference '+key)
        target=self.target(r);self.need(target is not None and 0<=target<=0xffffffff,'defined checked numeric anchor')
        self.equal(target,self.n(r['observed_target']),'historical target/addend/observation')
        self.keys(d['source'],('rva','candidate_size','bytes','semantic_element_size'))
        source=self.n(r['source']);self.equal(self.number(d['source']['rva']),source,'candidate source')
        self.need(self.number(d['source']['candidate_size'])==4 and self.number(d['source']['semantic_element_size'])==1
                  and len(bytes.fromhex(d['source']['bytes']))==4,'exact candidate/element width')
        view=d['view'];self.keys(view,('symbol','rva','row_count','row_stride','view_sha256','row_index','row_rva','row_sha256','token','offset','extent_claim'))
        start,rows,stride,index,offset=(self.number(view[k]) for k in ('rva','row_count','row_stride','row_index','offset'))
        size=rows*stride;end=start+size;symbol=self.symbols[view['symbol']];allocation=self.contribs[r['contribution']]
        self.need(0<rows<=127 and 0<stride<=64 and index<rows and offset+4<=stride and end<=0xffffffff,'bounded accessed byte-row view')
        self.need(symbol['kind']=='data' and symbol['rva'] and self.n(symbol['rva'])==start and symbol['contribution']==allocation['id']
                  and allocation['kind'] not in ('code','bss') and self.n(allocation['rva'])<=start
                  and end<=self.n(allocation['rva'])+self.n(allocation['size']),'ordinary allocated source view')
        self.equal((self.number(view['row_rva']),source),(start+index*stride,start+index*stride+offset),'row/source geometry')
        self.equal(view['extent_claim'],'accessed-view-only-not-native-object-capacity-or-backing','view-only extent claim')
        consumer=d['consumer'];self.keys(consumer,('base_reference','base_field','callsite','call_target','caller_window','reader_window',
                                                'byte_comparator_window','scalar_converter_window'))
        windows=[self.window(consumer[k]) for k in ('caller_window','reader_window','byte_comparator_window','scalar_converter_window')]
        self.equal([w[1] for w in windows],[22,71,140,252],'complete consumer grammar extents')
        for i,a in enumerate(windows):
            for b in windows[i+1:]:self.need(not (a[0]<b[0]+b[1] and b[0]<a[0]+a[1]),'consumer windows do not overlap')
        base=self.refs[consumer['base_reference']]
        self.equal((base['kind'],base['state'],self.n(base['source']),base['target'],self.n(base['addend'])),
                   ('dir32','accepted',windows[0][0]+9,symbol['id'],0),'real accepted base operand')
        self.equal(self.target(base),start,'exact view anchor');self.need(self.compiler_basis or not base['observed_target'] or self.n(base['observed_target'])==start,'base observation')
        self.equal((self.number(consumer['base_field']),self.number(consumer['callsite']),self.number(consumer['call_target'])),
                   (self.n(base['source']),windows[0][0]+14,windows[1][0]),'caller/reader operand and target')
        relevant_refs={r['id'],base['id']};relevant_symbols={symbol['id']};relevant_contribs={allocation['id']}
        for ref in self.refs.values():
            self.step();at=self.n(ref['source']);dest=self.target(ref)
            if at<source+4 and at+4>source:self.equal(ref['id'],r['id'],'no competing/crossing candidate field')
            observed=self.n(ref['observed_target']) if ref['observed_target'] else None
            incoming=(dest is not None and start<=dest<end or observed is not None and start<=observed<end or ref['target']==symbol['id'])
            if incoming:self.equal(ref['id'],base['id'],'no unknown/contradictory view consumer')
            relevant=ref['id']==r['id'] or incoming or at<end and at+4>start or any(at<a+sz and at+4>a for a,sz,_ in windows)
            if relevant:
                relevant_refs.add(ref['id']);relevant_contribs.add(ref['contribution'])
                if ref['target'] in self.symbols:relevant_symbols.add(ref['target'])
        for other in self.contribs.values():
            self.step();a,sz=self.n(other['rva']),self.n(other['size'])
            self.need(other['id']==allocation['id'] or not (a<end and a+sz>start),'no foreign view allocation')
        for other in self.symbols.values():
            self.step()
            if not other['rva']:continue
            a,sz=self.n(other['rva']),self.n(other['size']) if other['size'] else 1
            if a<end and a+sz>start:self.equal(other['id'],symbol['id'],'no overlapping code/pointer/data identity')
        for fold in self.tables.get('fold-groups',{}).values():
            self.need(not (self.n(fold['start'])<end and self.n(fold['start'])+self.n(fold['size'])>start),'no view fold overlap')
        if r['target'] in self.symbols:relevant_symbols.add(r['target'])
        elif r['target'].startswith('anchor:'):relevant_contribs.add(r['target'][7:])
        for sid in relevant_symbols:
            if self.symbols[sid]['contribution']:relevant_contribs.add(self.symbols[sid]['contribution'])
        info=dict(evidence=e['id'],reference=r['id'],source=source,view_symbol=symbol['id'],view_rva=start,view_size=size,
                  dependency_digest=d['dependency_digest'])
        self.equal(d['dependency_digest'],self.dependency(d,relevant_refs,relevant_symbols,relevant_contribs),'fresh classification dependencies')
        if semantic:self.semantic(d,windows,base,info)
        return info
    def dependency(self,d,refs,symbols,contribs):
        data=hashlib.sha256()
        total=0
        def cell(value):
            nonlocal total
            encoded=str(value).encode('utf-8');self.need(len(encoded)<=4096,'dependency field bound')
            total+=len(encoded)+24
            self.need(total<=128*1024*1024,'dependency workspace bound')
            data.update(str(len(encoded)).encode());data.update(b':');data.update(encoded)
        def optional(value):return str(self.n(value)) if value not in ('',None) else 'absent'
        image=self.manifest['image'];cell('diffzilla/reference-source-classification/dependencies/v1')
        for value in (image['id'],image['sha256']):cell(value)
        if self.compiler_basis:
            basis=hashlib.sha256();admitted=0
            declarations=[]
            for row in self.tables['evidence'].values():
                if row['kind']=='post-link-patch-v1':
                    self.need(len(declarations)<65536,'compiler declaration count bound')
                    declarations.append(row)
            declarations.sort(key=lambda r:r['id'])
            for row in declarations:
                basis.update(b'6;')
                for key in ('id','kind','entity','source','record','detail'):
                    self.need(type(row[key]) is str and len(row[key])<=4096,'compiler declaration string')
                    value=row[key].encode('utf-8');admitted+=len(value)+24
                    self.need(len(value)<=4096 and admitted<=128*1024*1024,'compiler declaration admission')
                    basis.update(str(len(value)).encode()+b':');basis.update(value)
            cell('reference-source-classification-compiler-byte-basis-v1');cell(basis.hexdigest())
        for value in (image['image_base'],image['image_size']):cell(value)
        descriptor=dict(d);descriptor['dependency_digest']='';cell(json.dumps(descriptor,sort_keys=True,separators=(',',':'),ensure_ascii=False))
        provenance=set()
        for rid in sorted(refs):
            r=self.refs[rid]
            for value in ('reference',r['id'],r['contribution'],self.n(r['source']),{'dir32':0,'rel32':1}[r['kind']],r['target'],self.n(r['addend']),
                          optional(r['observed_target']),{'accepted':0,'unresolved':1,'rejected':2}[r['state']],r['provenance']):cell(value)
            provenance.add(r['provenance'])
        for sid in sorted(symbols):
            s=self.symbols[sid]
            for value in ('symbol',s['id'],s['name'],s.get('display_name',''),s['contribution'],optional(s['rva']),{'local':0,'external':1}[s['binding']],
                          {'data':0,'function':1}[s['kind']],optional(s['size']),s.get('type',''),s.get('catalog',''),s['provenance']):cell(value)
            provenance.add(s['provenance'])
        for cid in sorted(contribs):
            if not cid:continue
            c=self.contribs[cid];section=self.sections[c['section']];module=self.tables['modules'][c['module']]
            for value in ('contribution',c['id'],c['module'],c['section'],self.n(c['rva']),self.n(c['size']),
                          {'code':0,'rodata':1,'data':2,'bss':3}[c['kind']],optional(c['alignment']),int(c['comdat']=='true'),c['provenance'],
                          section['id'],section['name'],self.n(section['start']),self.n(section['end']),module['id'],module['name'],module['object_path']):cell(value)
            provenance.add(c['provenance'])
        evidence=sorted([e[k] for k in ('id','kind','entity','source','record','detail')] for e in self.tables['evidence'].values()
                        if not e['kind'].startswith((FAMILY+'-v','function-owned-switch-storage-v','function-owned-comparison-storage-v'))
                        and e['entity'] in symbols|refs)
        aliases=sorted([a[k] for k in ('id','symbol','name','source','record')] for a in self.tables.get('aliases',{}).values() if a['symbol'] in symbols)
        sources={p.rsplit(':',1)[0] for p in provenance if ':' in p};sources.update(row[3] for row in evidence+aliases if row[3])
        rows=sorted([s[k] for k in ('id','label','sha256','records')] for s in self.tables.get('sources',{}).values() if s['id'] in sources)
        self.equal({row[0] for row in rows},sources,'complete supporting Source closure')
        for collection in (evidence,aliases,rows):
            cell(len(collection))
            for row in collection:
                cell(len(row))
                for value in row:cell(value)
        return data.hexdigest()
    def arithmetic(self,ref):
        self.need(ref['state']=='accepted','consumer operand is accepted')
        target=self.target(ref);self.need(target is not None and 0<=target<=0xffffffff,'checked consumer target')
        value=struct.unpack('<I',self.image.read(self.n(ref['source']),4))[0]
        actual=value-self.image.base if ref['kind']=='dir32' else self.n(ref['source'])+4+struct.unpack('<i',struct.pack('<I',value))[0]
        if self.compiler_basis:
            delta=self.n(ref['addend'])
            self.need(-(1<<31)<=delta<(1<<31) and not ref.get('observed_absolute_value'), 'checked RVA consumer intent/domain')
            self.need(ref['kind']!='dir32' or self.image.base+target<=0xffffffff,'encoded VA does not overflow')
            expected=(self.image.base+target if ref['kind']=='dir32' else target-self.n(ref['source'])-4)&0xffffffff
            self.equal(value,expected,'compiler/current consumer encoded arithmetic')
            original=struct.unpack('<I',self.image.raw_image.read(self.n(ref['source']),4))[0]
            observed=(original-self.image.base if ref['kind']=='dir32' else self.n(ref['source'])+4+original)&0xffffffff
            if ref['observed_target']:self.equal(observed,self.n(ref['observed_target']),'saved original consumer observation')
            return target
        self.equal(actual,target,'original/current consumer arithmetic')
        if ref['observed_target']:self.equal(actual,self.n(ref['observed_target']),'saved consumer observation')
        return actual
    def grammar(self,window,pattern,fields,caller=False):
        import capstone
        at,size,digest=window;data=self.image.read(at,size);self.equal(hashlib.sha256(data).hexdigest(),digest,'consumer original hash')
        mask={offset+i for offset,_ in fields for i in range(4)}
        if caller:mask.update((3,5,7))
        template=bytes.fromhex(pattern);self.equal(len(template),size,'complete consumer grammar size')
        self.need(all(a==b for i,(a,b) in enumerate(zip(data,template)) if i not in mask),'original opcode/ABI grammar')
        decoder=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);decoder.detail=True;decoder.skipdata=False
        instructions={};position=at;operands={}
        for ins in decoder.disasm(data,at):
            self.step();self.need(ins.address==position and ins.addr_size==4,'complete independent consumer instruction stream')
            instructions[ins.address]=ins;position+=ins.size
            if ins.disp_size==4:operands[ins.address-at+ins.disp_offset]='dir32'
            if ins.imm_size==4:
                relative=ins.group(capstone.CS_GRP_BRANCH_RELATIVE)
                operands[ins.address-at+ins.imm_offset]='rel32' if relative else 'dir32'
        self.equal(position,at+size,'complete consumer window decode')
        for pos,ins in instructions.items():
            if ins.group(capstone.CS_GRP_JUMP):
                self.need(ins.operands[0].type==capstone.x86_const.X86_OP_IMM and ins.operands[0].imm in instructions,
                          'consumer internal branch reaches independently decoded head')
        refs=[]
        for offset,kind in fields:
            self.equal(operands.get(offset),kind,'real typed consumer operand')
            source=at+offset;lower=bisect.bisect_left(self.sources,max(0,source-3));upper=bisect.bisect_left(self.sources,source+4)
            matching=self.ordered[lower:upper]
            self.need(len(matching)==1 and self.n(matching[0]['source'])==source and matching[0]['kind']==kind,
                      'exact unique original consumer field')
            ref=matching[0];allocation=self.contribs[ref['contribution']]
            self.need(allocation['kind']=='code' and self.n(allocation['rva'])<=at and at+size<=self.n(allocation['rva'])+self.n(allocation['size']),
                      'consumer code allocation')
            self.arithmetic(ref);refs.append(ref)
        # The matched comparator uses ESI only as the row pointer and EDI only as
        # the other string. Both source reads are BYTE and no row pointer is pushed
        # to the converter. Its downstream calls receive scalars or local buffers;
        # every return is the input scalar or a byte/word-masked local result.
        return refs
    def semantic(self,d,windows,base,info):
        image=self.image;start,end=info['view_rva'],info['view_rva']+info['view_size']
        self.equal(hashlib.sha256(image.data).hexdigest(),self.manifest['image']['sha256'],'original image bytes')
        self.equal((image.base,image.size),(self.manifest['image']['image_base'],self.manifest['image']['image_size']),'original image geometry')
        pe=image.unpack('<I',0x3c)[0];count,optional=image.unpack('<H',pe+6)[0],image.unpack('<H',pe+20)[0]
        sections=[image.unpack('<8sIIIIIIHHI',pe+24+optional+40*i) for i in range(count)]
        def backing(at,size,code):
            return any((bool(flags&0x20000000)==code and rva<=at and at+size<=rva+raw_size)
                       for _,_,rva,raw_size,_,_,_,_,_,flags in sections)
        self.need(backing(start,end-start,False),'ordinary nonexecutable view backing')
        for at,size,_ in windows:self.need(backing(at,size,True),'original executable consumer backing')
        # Independent PE IAT directory/thunk geometry; no imported pointer cell
        # may be classified by a character-looking initial value.
        directory=pe+24
        iat_rva,iat_size=image.unpack('<II',directory+96+12*8)
        self.need(not iat_rva or not iat_size or iat_rva+iat_size<=image.size,'declared IAT bounds')
        iat=(iat_rva,iat_rva+iat_size) if iat_rva and iat_size else None
        if iat is None:
            import importlib.util
            from pathlib import Path
            spec=importlib.util.spec_from_file_location('classification_iat',Path(__file__).with_name('verify_data_views.py'))
            helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
            iat=helper.iat_range(image.raw_image if self.compiler_basis else image,directory)
        self.need(iat is None or not (iat[0]<end and iat[1]>start),'no IAT source-view overlap')
        view=d['view'];rows,stride,index,offset=(self.number(view[k]) for k in ('row_count','row_stride','row_index','offset'))
        data=image.read(start,end-start);self.equal(hashlib.sha256(data).hexdigest(),view['view_sha256'],'view hash')
        for row in range(rows):
            self.step();value=data[row*stride:(row+1)*stride]
            self.need(0 in value,'row NUL within stride');nul=value.index(0)
            self.need(all(32<=b<=126 for b in value[:nul]) and not any(value[nul:]),'ASCII token rows with zero padding')
        row=data[index*stride:(index+1)*stride];nul=row.index(0)
        self.equal(row[:nul].decode('ascii'),view['token'],'exact token')
        self.equal(hashlib.sha256(row).hexdigest(),view['row_sha256'],'row hash')
        self.need(offset+4<=nul+1,'candidate wholly in token/NUL')
        candidate=image.read(info['source'],4);self.equal(candidate,bytes.fromhex(d['source']['bytes']),'candidate bytes')
        original=image.raw_image.read(info['source'],4) if self.compiler_basis else candidate
        self.equal(struct.unpack('<I',original)[0]-image.base,self.target(self.subject),'historical numeric raw arithmetic retained')
        references=[]
        for name,window in zip(('caller','reader','comparator','converter'),windows):
            pattern,fields=PATTERNS[name];references.append(self.grammar(window,pattern,fields,name=='caller'))
        caller,reader,comparator,converter=references
        code=image.read(windows[0][0],windows[0][1]);self.equal((code[5],code[7]),(stride,rows),'actual caller stride/count')
        self.equal((self.target(caller[0]),self.target(caller[1]),self.target(reader[0]),self.target(comparator[1]),self.target(comparator[2])),
                   (start,windows[1][0],windows[2][0],windows[3][0],windows[3][0]),'actual consumer chain')
        self.need(len(image.data)<=64*1024*1024,'bounded original image scan');hits=0
        for file in range(0,max(0,len(image.data)-3),65536):
            count=min(65536,len(image.data)-file-3)
            chunk=image.read_file(file,count+3) if self.compiler_basis else memoryview(image.data)[file:file+count+3]
            for offset in range(count):
                if offset%4096==0:self.step()
                word=struct.unpack_from('<I',chunk,offset)[0];pos=file+offset
                if start<=word<end or image.base+start<=word<image.base+end:
                    self.need(hits<4096,'static address hit bound');hits+=1
                    self.equal((pos,word),(image.file_offset(self.n(base['source']),4),image.base+start),'no unknown selected view-address consumer')
        self.equal(hits,1,'unique selected source-view address consumer')


def classifications(v,manifest,tables,sections,image=None):
    records=[e for e in tables['evidence'].values() if e['kind']==KIND]
    v.require(len(records)<=64,'Reference classification count bound')
    replay=Replay(v,manifest,tables,sections,image);result={}
    for e in records:
        v.require(e['entity'] not in result,'One classification per reference')
        result[e['entity']]=replay.claim(e,semantic=image is not None)
    return result


PATTERNS = {
    'caller': (
        '8d5424006a006a00680000000052e80000000083c410'
        ,[[9, 'dir32'], [15, 'rel32']]),
    'reader': (
        '518a4424105332db568b7424148844240b84c0762a578b7c2420558b6c24185655e80000000083c40885c07504885c24138a44242003f7fec33ad872'
        'e25d5f8a44240b5e5b59c3'
        ,[[34, 'rel32']]),
    'comparator': (
        '558bec5756538b750c8b7d088d050000000083780800753bb0ff8bc00ac0742e8a06468a274738c474f22c413c1a1ac980e12002c1044186e02c413c'
        '1a1ac980e12002c1044138e074d21ac01cff0fbec0eb34b8ff00000033db8bc00ac074278a06468a1f4738d874f25053e8000000008bd883c404e800'
        '00000083c40438c374da1bc083d8ff5b5e5fc9c3'
        ,[[14, 'dir32'], [109, 'rel32'], [119, 'rel32']]),
    'converter': (
        'a10000000083ec0885c053751e8b44241083f8410f8cdd00000083f85a0f8fd400000083c0205b83c408c38b5c241081fb000100007d2c833d000000'
        '00017e0d6a0153e80000000083c408eb0ba1000000008a045883e00185c075078bc35b83c408c38b15000000008bc3c1f8088bc881e1ff000000f644'
        '4a0180741488442410885c2411c644241200b802000000eb0e885c2410c644241100b8010000006a008d4c24086a03518d54241c50a1000000005268'
        '0001000050e80000000083c41c85c075078bc35b83c408c383f801750e8b44240425ff0000005b83c408c38b4424058b4c240425ff00000081e1ff00'
        '0000c1e0080bc15b83c408c3'
        ,[[1, 'dir32'], [57, 'dir32'], [68, 'rel32'], [78, 'dir32'], [101, 'dir32'], [174, 'dir32'], [186, 'rel32']]),
}
