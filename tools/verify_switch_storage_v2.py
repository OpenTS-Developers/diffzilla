"""Independent, bounded x86-32 replay of function-owned switch storage v2.

Saved native facts, original bytes and declared compiler preimages are inputs. Export annotations,
assembler output, native proof verdicts and uploaded CFGs are not certificates.
Capstone is mandatory for v2; unsupported instructions lose facts, not safety.
"""
import bisect
import collections
import csv
import hashlib
import importlib.util
import io
import json
import re
import struct
from pathlib import Path

U32 = 0xffffffff
UNKNOWN = (0, U32)
REGISTERS = ('eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi')
REG_PARENT = {name: parent for parent, names in {
    'eax': ('eax','ax','al','ah'), 'ecx': ('ecx','cx','cl','ch'),
    'edx': ('edx','dx','dl','dh'), 'ebx': ('ebx','bx','bl','bh'),
    'esp': ('esp','sp','spl'), 'ebp': ('ebp','bp','bpl'),
    'esi': ('esi','si','sil'), 'edi': ('edi','di','dil')}.items() for name in names}
FAMILY = 'function-owned-switch-storage'
COMPARISON_FAMILY = 'function-owned-comparison-storage'
COMPARISON_KIND = COMPARISON_FAMILY + '-v1'
SOURCE_FAMILY = 'reference-source-classification'
SOURCE_KIND = SOURCE_FAMILY + '-v1'
KINDS = {FAMILY + '-v1', FAMILY + '-v2', COMPARISON_KIND}
V2_COLUMNS = ['unit','evidence','function','role','symbol','rva','size',
              'executable_size','owner_size','comparison_size','dependency_digest']


def _integer(v,value):
    return int(value,10) if type(value) is str and re.fullmatch(r'-?[0-9]+',value) else v.integer(value)


def toolchain_version(compiler):
    spec = importlib.util.spec_from_file_location('project_format', Path(__file__).with_name('project_format.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.toolchain_version(compiler)


def validate_features(v, manifest, evidence, post_link=False):
    """Validate the entire native feature family before choosing a module."""
    v.require(type(manifest.get('schema_version')) is int and manifest['schema_version'] in (1,2,3),
              'Supported native schema')
    features = manifest.get('required_features', {})
    v.require(type(features) is dict, 'Native required-feature table')
    for key, value in features.items():
        v.require(type(value) is int and (key == FAMILY and value == 2 or key == COMPARISON_FAMILY and value == 1 or key == SOURCE_FAMILY and value == 1 or key == "post-link-patches" and value == 1 and post_link or key == "ordinary-data-view" and value == 1 or key == "toolchain" and value in (1, 2) or key == "absolute-references" and value == 1 or key == "grouped-section-names" and value == 1 or key == "generated-symbol-roles" and value == 1 or key == "library-modules" and value == 1 or key == "weak-externals" and value == 1
                  or key == "comparison-storage-calls" and value == 1
                  # Exportable reviewed replicas; their package checks run in verify_fold_export.
                  or key == "replicated-definitions" and value == 1),
                  'Unsupported native required feature/version')
    v.require(not features or manifest['schema_version'] == 3, 'Required features require native schema 3')
    if 'toolchain' in manifest:
        compiler = manifest['toolchain']
        v.require(type(compiler) is dict and set(compiler) == {'compiler'} and type(compiler['compiler']) is str
                  and re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', compiler['compiler']) is not None
                  and manifest['schema_version'] == 3 and features.get('toolchain') == toolchain_version(compiler['compiler']),
                  'Toolchain profile requires native schema3 and the exact required feature version of its compiler')
    has_v2 = has_comparison = has_source = has_views = False
    owners = set()
    for row in evidence.values():
        kind = row['kind']
        if kind.startswith('ordinary-data-view-v'):
            v.require(kind=='ordinary-data-view-v1','Unknown ordinary Data view evidence version');has_views=True
        if kind.startswith(SOURCE_FAMILY+'-v'):
            v.require(kind==SOURCE_KIND,'Unknown source-classification evidence version');has_source=True
        if kind.startswith((FAMILY+'-v', COMPARISON_FAMILY+'-v')):
            v.require(kind in KINDS, 'Unknown reserved switch-storage evidence kind')
            v.require(row['entity'] not in owners, 'One ownership evidence relation per function globally')
            owners.add(row['entity'])
        if kind == FAMILY + '-v2': has_v2 = True
        if kind == COMPARISON_KIND: has_comparison = True
    v.require(not has_v2 or manifest['schema_version'] == 3 and features.get(FAMILY) == 2,
              'V2 switch storage requires schema 3 and its exact required feature')
    v.require(not has_comparison or manifest['schema_version'] == 3 and features.get(COMPARISON_FAMILY) == 1,
              'Comparison storage requires schema 3 and exact required feature 1')
    v.require(not has_source or manifest['schema_version']==3 and features.get(SOURCE_FAMILY)==1,
              'Source classification requires native schema3 and exact required feature1')
    v.require(not has_views or manifest['schema_version']==3 and features.get('ordinary-data-view')==1,
              'Ordinary Data views require schema3 and exact required feature1')
    return has_v2 or has_comparison


def compiler_declaration_digest(v, manifest, tables):
    features = manifest.get('required_features', {})
    if 'post-link-patches' not in features:
        return None
    v.require(type(manifest.get('schema_version')) is int and manifest['schema_version'] == 3
              and type(features['post-link-patches']) is int and features['post-link-patches'] == 1,
              'Storage compiler feature/schema')
    declarations = []
    for row in tables['evidence'].values():
        if row['kind'] == 'post-link-patch-v1':
            v.require(len(declarations) < 65536, 'Storage compiler declaration count bound')
            declarations.append(row)
    declarations.sort(key=lambda row: row['id'])
    basis = hashlib.sha256()
    admitted = 0
    for row in declarations:
        basis.update(b'6;')
        for key in ('id', 'kind', 'entity', 'source', 'record', 'detail'):
            v.require(type(row[key]) is str and len(row[key]) <= 4096, 'Storage compiler declaration string')
            value = row[key].encode('utf-8')
            admitted += len(value) + 24
            v.require(len(value) <= 4096 and admitted <= 128 * 1024 * 1024, 'Storage compiler declaration admission')
            basis.update(str(len(value)).encode('ascii') + b':')
            basis.update(value)
    return basis.hexdigest()


def canonical_digest(v, manifest, tables, sections, owner, detail, budget=None):
    """Rebuild native length-framed dependencies from canonical records, not exports."""
    n=lambda value:_integer(v,value)
    start,end=n(detail['owner_rva']),n(detail['storage_end'])
    symbols,refs,contribs=tables['symbols'],tables['relocs'],tables['contribs']
    internal={sid for table in detail['tables'] for sid in [table['symbol']]+[s['symbol'] for s in table['selectors']]}
    internal.update(detail['aliases'])
    frame=bytearray()
    def cell(value):
        data=str(value).encode('utf-8')
        v.require(len(data)<=4096,'Independent native dependency field byte limit')
        v.require(len(frame)+len(data)+len(str(len(data)))+1<=128*1024*1024,'Independent dependency-framing staging memory limit')
        frame.extend(str(len(data)).encode('ascii'));frame.extend(b':');frame.extend(data)
    def number(value):cell(n(value))
    def optional(value):return str(n(value)) if value not in ('',None) else 'absent'
    def overlap(at,size):return at<end and (at>=start or size>start-at)
    def destination(r):
        tid=r['target'];target=contribs.get(tid[7:]) if tid.startswith('anchor:') else symbols.get(tid)
        if not target or not target['rva']:return None
        result=n(target['rva'])+n(r['addend'])
        v.require(0<=result<=U32,'Canonical dependency target arithmetic without wrapping')
        return result
    image=manifest['image']
    comparison=detail.get('contract') == COMPARISON_KIND
    cell('diffzilla/function-owned-comparison-storage/dependencies/v1' if comparison else 'diffzilla/function-owned-switch-storage/dependencies/v2')
    if comparison:
        cell('unproved'); calls=sorted(n(at) for at in detail['uncertainties']['indirect_calls']);cell(len(calls))
        for at in calls:cell(at)
    for value in (image['id'],image['sha256']):cell(value)
    basis = compiler_declaration_digest(v, manifest, tables)
    if basis is not None:
        cell('function-storage-compiler-byte-basis-v1');cell(basis)
    number(image['image_base']);number(image['image_size']);cell(owner['id'])
    for key in ('owner_rva','owner_size','executable_size','storage_end'):number(detail[key])
    assumed=sorted(detail.get('assumed_rejected', []))
    if assumed:
        cell('assumed-rejected-v1');cell(len(assumed))
        for rid in assumed:cell(rid)
    cell(len(detail['tables']))
    ranges=[]
    for span in detail['code']:ranges.append((0,n(span['rva']),n(span['size']),owner['id'],[]))
    for table in detail['tables']:
        cell(table['symbol']);number(table['rva']);number(table['size']);cell(len(table['dispatches']))
        for rid in table['dispatches']:cell(rid)
        at,size=n(table['rva']),n(table['size'])
        entries=sorted((r for r in refs.values() if n(r['source'])<at+size and n(r['source'])+4>at),
                       key=lambda r:(n(r['source']),r['id']))
        ranges.append((1,at,size,table['symbol'],[r['id'] for r in entries]))
        for selector in table['selectors']:
            ranges.append((2,n(selector['rva']),n(selector['size']),selector['symbol'],selector['lookups']))
    for table in detail['tables']:
        cell(len(table['selectors']))
        for selector in table['selectors']:
            cell(selector['symbol']);number(selector['rva']);number(selector['size']);cell(len(selector['lookups']))
            for rid in selector['lookups']:cell(rid)
    complete=[];cursor=start
    for role,at,size,symbol,ids in sorted(ranges,key=lambda r:r[1]):
        v.require(cursor<=at and at+size<=end,'Canonical dependency typed-range geometry')
        if at>cursor:complete.append((3,cursor,at-cursor,'',[]))
        complete.append((role,at,size,symbol,ids));cursor=at+size
    if cursor<end:complete.append((3,cursor,end-cursor,'',[]))
    for role,at,size,symbol,ids in complete:
        cell(role);cell(at);cell(size);cell(symbol);cell(len(ids))
        for rid in ids:cell(rid)
    incoming=set(internal)|{owner['id']};relevant=set(incoming);relevant_refs=[]
    for rid in sorted(refs):
        if budget:budget.step()
        r=refs[rid];at=destination(r)
        observed=n(r['observed_target']) if r['observed_target'] else None
        if (overlap(n(r['source']),4) or r['target'] in incoming or observed is not None and start<=observed<end
                or at is not None and start<=at<end):
            relevant_refs.append(r)
            if r['target'] in symbols:relevant.add(r['target'])
    cell(len(relevant_refs))
    provenance=set()
    for r in relevant_refs:
        for value in ('reference',r['id'],r['contribution'],n(r['source']),{'dir32':0,'rel32':1}[r['kind']],
                      r['target'],n(r['addend']),{'accepted':0,'unresolved':1,'rejected':2}[r['state']],
                      optional(r['observed_target']),r['provenance']):cell(value)
        provenance.add(r['provenance'])
        if r.get('observed_absolute_value'): cell('absolute-observation-v1'); cell(n(r['observed_absolute_value']))
    for sid in sorted(symbols):
        if budget:budget.step()
        s=symbols[sid]
        if sid not in relevant and (not s['rva'] or not overlap(n(s['rva']),n(s['size']) if s['size'] else 1)):continue
        for value in ('symbol',sid,s['name'],s.get('display_name',''),s['contribution'],optional(s['rva']),
                      {'data':0,'function':1}[s['kind']],{'local':0,'external':1}[s['binding']],optional(s['size']),
                      s.get('type',''),s.get('catalog',''),s['provenance']):cell(value)
        provenance.add(s['provenance']);relevant.add(sid)
        if s.get('absolute_value'): cell('absolute-symbol-v1'); cell(n(s['absolute_value']))
    for cid in sorted(contribs):
        if budget:budget.step()
        c=contribs[cid]
        if cid!=owner['contribution'] and not overlap(n(c['rva']),n(c['size'])):continue
        for value in ('contribution',cid,c['module'],c['section'],n(c['rva']),n(c['size']),
                      {'code':0,'rodata':1,'data':2,'bss':3}[c['kind']],optional(c['alignment']),int(c['comdat']=='true'),c['provenance']):cell(value)
        provenance.add(c['provenance']);section=sections[c['section']]
        for value in (section['id'],section['name'],n(section['start']),n(section['end'])):cell(value)
        module=tables.get('modules',{}).get(c['module'])
        v.require(module is not None,'Canonical dependency native module identity')
        for key in ('id','name','object_path'):cell(module[key])
    supporting=sorted([r[k] for k in ('id','kind','entity','source','record','detail')]
                      for r in tables['evidence'].values() if not r['kind'].startswith((FAMILY+'-v',COMPARISON_FAMILY+'-v')) and (r['entity'] in relevant
                          or r['kind']==SOURCE_KIND and r['entity'] in {ref['id'] for ref in relevant_refs}))
    aliases=sorted([r[k] for k in ('id','symbol','name','source','record')]
                   for r in tables.get('aliases',{}).values() if r['symbol'] in relevant)
    source_ids={p.rsplit(':',1)[0] for p in provenance if ':' in p}
    source_ids.update(row[3] for row in supporting+aliases if row[3])
    sources=sorted([r[k] for k in ('id','label','sha256','records')]
                   for r in tables.get('sources',{}).values() if r['id'] in source_ids)
    v.equal({row[0] for row in sources},source_ids,'Complete relevant supporting provenance/source facts')
    for tag,rows in (('supporting-evidence',supporting),('supporting-aliases',aliases)):
        cell(tag);cell(len(rows))
        for row in rows:
            cell(len(row))
            for value in row:cell(value)
    # Structural replay must establish this empty fold closure before hashing.
    cell('fold-overlaps');cell(0)
    cell('sources');cell(len(sources))
    for row in sources:
        cell(len(row))
        for value in row:cell(value)
    return hashlib.sha256(frame).hexdigest()


def _padding(data):
    at = 0
    while at < len(data):
        if data[at] == 0x90: at += 1
        elif data[at:at+2] == b'\x8b\xff': at += 2
        else: return False
    return True


class Budget:
    def __init__(self, v):
        self.v = v
        self.owners = self.envelopes = self.steps = self.retained = 0

    # Limits are per owner, as damage guards. The project's owner count and their totals are not limited,
    # so a project with more switch proofs still verifies.
    def admit(self, envelope):
        self.owners += 1; self.envelopes += envelope
        self.v.require(envelope <= 4 * 1024 * 1024, 'Independent switch owner envelope resource limit')

    def retain(self,result):
        ids=[rid for entries in result['entry_ids'].values() for rid in entries]
        self.retained+=8192+sum(2*(32+len(rid.encode('utf-8'))) for rid in ids)+8*len(result.get('indirect_calls',()))

    def step(self, owner_steps):
        self.steps += 1
        self.v.require(owner_steps <= 262144, 'Independent switch proof-step resource limit')


class Replay:
    def __init__(self, v, manifest, tables, sections, image, budget):
        self.v, self.manifest, self.tables, self.sections, self.image, self.budget = v,manifest,tables,sections,image,budget
        self.symbols, self.refs, self.contribs = tables['symbols'],tables['relocs'],tables['contribs']
        self.ordered_refs=sorted(self.refs.values(),key=lambda r:(self.n(r['source']),r['id']))
        self.ref_sources=[self.n(r['source']) for r in self.ordered_refs]
        self.owner_steps=0
        self.compiler_basis = compiler_declaration_digest(v, manifest, tables) is not None
        self.require(image is None or bool(getattr(image, 'post_link_verified', False)) == self.compiler_basis,
                     'compiler byte source matches required feature')
        self.classified={}
        if any(e['kind']==SOURCE_KIND for e in tables['evidence'].values()):
            import importlib.util
            from pathlib import Path
            spec=importlib.util.spec_from_file_location('verify_source_classification',Path(__file__).with_name('verify_source_classification.py'))
            module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
            self.classified=module.classifications(v,manifest,tables,sections,image)

    def step(self):
        self.owner_steps+=1;self.budget.step(self.owner_steps)

    def require(self, value, message): self.v.require(value, 'Independent v2 switch storage: ' + message)
    def equal(self, actual, expected, message): self.v.equal(actual, expected, 'Independent v2 switch storage: ' + message)
    def n(self, value): return _integer(self.v,value)

    def number(self, value):
        self.require(type(value) is str and re.fullmatch(r'(?:0x[0-9a-fA-F]+|[0-9]+)', value),
                     'unsigned decimal/hex coordinate string')
        result = int(value, 16 if value.startswith('0x') else 10)
        self.require(result <= 0xffffffffffffffff, 'bounded coordinate')
        return result

    def keys(self, value, fields):
        self.require(type(value) is dict and set(value) == set(fields), 'closed typed proof fields')

    def ids(self, value, cap, empty=False):
        self.require(type(value) is list and (empty or bool(value)) and len(value) <= cap and
                     all(type(i) is str and 0 < len(i.encode('utf-8')) <= 4096 for i in value), 'bounded exact IDs')
        self.equal(len(value), len(set(value)), 'unique exact IDs')
        return value

    def parse(self, evidence):
        def strict(pairs):
            out = {}
            for key, value in pairs:
                self.require(key not in out, 'duplicate JSON key'); out[key] = value
            return out
        # Check the complete escaped native CSV row, including all metadata cells.
        output = io.StringIO(newline='')
        csv.writer(output, lineterminator='\n').writerow([evidence[k] for k in ('id','kind','entity','source','record','detail')])
        self.require(len(output.getvalue().encode('utf-8')) <= 4096, 'complete escaped evidence row limit')
        detail = json.loads(evidence['detail'], object_pairs_hook=strict)
        def depth(value, level=0):
            self.require(level <= 8, 'typed proof depth limit')
            if type(value) is dict:
                for child in value.values(): depth(child, level+1)
            elif type(value) is list:
                for child in value: depth(child, level+1)
        depth(detail)
        comparison=evidence['kind']==COMPARISON_KIND
        fields=('version','image_sha256','owner_rva','owner_size','executable_size','storage_end','code','tables','aliases','dependency_digest')
        self.keys({k: value for k, value in detail.items() if k != 'assumed_rejected'},
                  fields+('contract','uncertainties') if comparison else fields)
        # Optional review decision: rejected references that read as interior addresses but are not pointers
        # (an image without base relocations cannot prove it). At most 64, unique, each one rejected.
        assumed = detail.get('assumed_rejected', [])
        self.require(type(assumed) is list and len(assumed) <= 64 and all(type(rid) is str and rid for rid in assumed)
                     and len(set(assumed)) == len(assumed), 'assumed rejected reference list')
        for rid in assumed:
            self.require(rid in self.refs and self.refs[rid]['state'] == 'rejected', 'assumed reference is rejected')
        self.require(type(detail['version']) is int and detail['version'] == (1 if comparison else 2), 'exact proof version')
        if comparison:
            self.equal(detail['contract'],COMPARISON_KIND,'explicit comparison contract')
            self.keys(detail['uncertainties'],('index_domains','indirect_calls'))
            self.equal(detail['uncertainties']['index_domains'],'unproved','comparison cannot certify runtime indices')
            calls=detail['uncertainties']['indirect_calls']
            self.require(type(calls) is list and len(calls)<=256,'bounded unproved call site list')
            values=[self.number(at) for at in calls]
            self.equal(len(values),len(set(values)),'unique unproved call sites')
        self.equal(detail['image_sha256'], self.manifest['image']['sha256'], 'pinned proof image')
        self.require(type(detail['dependency_digest']) is str and re.fullmatch('[0-9a-f]{64}', detail['dependency_digest']),
                     'canonical SHA256 dependency digest')
        return detail

    def target(self, reference):
        tid = reference['target']
        target = self.contribs.get(tid[7:]) if tid.startswith('anchor:') else self.symbols.get(tid)
        return self.n(target['rva']) + self.n(reference['addend']) if target and target['rva'] else None

    def fixed_target(self, r):
        symbol = self.symbols.get(r['target'])
        if symbol is None or symbol.get('absolute_value') in ('', None):
            return None
        feature = self.manifest.get('required_features', {}).get('absolute-references')
        self.require(self.manifest.get('schema_version') == 3 and type(feature) is int and feature == 1,
                     'absolute code target schema/feature')
        self.require(not symbol['rva'] and not symbol['contribution'] and not symbol['size']
                     and symbol['binding'] == 'external' and symbol['kind'] == 'data', 'fixed target has no image storage')
        delta = self.n(r['addend'])
        value = self.n(symbol['absolute_value']) + delta
        self.require(-(1 << 31) <= delta < (1 << 31) and 0 <= value <= U32, 'checked fixed target/addend')
        return value

    def fixed_arithmetic(self, r):
        target = self.fixed_target(r)
        self.require(target is not None and r['state'] == 'accepted' and r['kind'] == 'dir32'
                     and not r['observed_target'], 'accepted fixed DIR32 field/domain')
        source = self.n(r['source'])
        index = bisect.bisect_left(self.ref_sources, max(0, source - 3))
        self.require(index < len(self.ordered_refs) and self.ordered_refs[index]['id'] == r['id']
                     and (index + 1 == len(self.ordered_refs) or self.ref_sources[index + 1] >= source + 4),
                     'fixed code field has no crossing/competing reference')
        encoded = struct.unpack('<I', self.image.read(source, 4))[0]
        if self.compiler_basis:
            self.compiler_arithmetic(r)
        else:
            self.equal(encoded, target, 'original/current fixed code arithmetic')
            self.original_observation(r)
        lower, upper = self.owner_bounds
        self.require(not lower < encoded - self.image.base < upper, 'fixed code field does not hide an interior entry')
        return target

    def original_observation(self, r):
        raw = struct.unpack('<I', getattr(self.image, 'raw_image', self.image).read(self.n(r['source']), 4))[0]
        if r.get('observed_absolute_value') not in ('', None):
            self.require(r['kind'] == 'dir32' and not r['observed_target'], 'original fixed observation/domain')
            self.equal(raw, self.n(r['observed_absolute_value']), 'saved original absolute observation')
            return
        if r['state'] == 'accepted':
            actual = (raw - self.image.base if r['kind'] == 'dir32' else self.n(r['source']) + 4 + raw) & U32
        else:
            # Rejected/unresolved fields keep the existing numeric closure rules;
            # accepted symbolic arithmetic must not grant them wrapping authority.
            actual = (raw - self.image.base if r['kind'] == 'dir32' else
                      self.n(r['source']) + 4 + struct.unpack('<i', struct.pack('<I', raw))[0])
        if r['observed_target']:
            self.equal(actual, self.n(r['observed_target']), 'saved original field observation')

    def compiler_arithmetic(self, r):
        self.equal(r['state'], 'accepted', 'compiler symbolic field is accepted')
        self.require(r['kind'] in ('dir32', 'rel32'), 'supported compiler field type')
        fixed = self.fixed_target(r)
        target, delta = self.target(r) if fixed is None else fixed, self.n(r['addend'])
        self.require(target is not None and 0 <= target <= U32 and -(1 << 31) <= delta < (1 << 31), 'checked compiler intent')
        if fixed is not None:
            self.require(r['kind'] == 'dir32' and not r['observed_target'], 'compiler fixed field/domain')
        else:
            self.require(not r.get('observed_absolute_value'), 'compiler RVA observation/domain')
            self.require(r['kind'] != 'dir32' or self.image.base + target <= U32, 'compiler encoded VA does not overflow')
        value = struct.unpack('<I', self.image.read(self.n(r['source']), 4))[0]
        expected = fixed if fixed is not None else ((self.image.base + target if r['kind'] == 'dir32' else target - self.n(r['source']) - 4) & U32)
        self.equal(value, expected, 'compiler/current encoded field arithmetic')
        self.original_observation(r)
        return target

    def arithmetic(self, r):
        self.equal((r['kind'],r['state']), ('dir32','accepted'), 'accepted DIR32 proof field')
        actual = self.target(r)
        self.require(actual is not None and 0 <= actual <= U32, 'canonical DIR32 target without wrapping')
        if self.semantic:
            if self.compiler_basis:
                return self.compiler_arithmetic(r)
            original = struct.unpack('<I', self.image.read(self.n(r['source']),4))[0] - self.image.base
            self.equal(original, actual, 'original/intended canonical target and addend')
        if r['observed_target'] and not self.compiler_basis:
            self.equal(actual, self.n(r['observed_target']), 'immutable original observation')
        return actual

    def owner(self, evidence, semantic=True):
        self.semantic = semantic
        self.owner_steps=0
        d = self.parse(evidence)
        self.comparison=evidence['kind']==COMPARISON_KIND
        self.current_detail=d
        self.current_aliases=d['aliases']
        f = self.symbols[evidence['entity']]; c = self.contribs[f['contribution']]
        self.current_owner_id=f['id']
        # Comparison storage changes no export, so a static function may own it; a strict proof needs an external one.
        self.require(f['kind'] == 'function' and (self.comparison or f['binding'] == 'external') and f['rva'] and f['size'],
                     'reviewed defined external function extent')
        self.require(c['kind'] == 'code' and self.sections[c['section']]['name'] == '.text', 'native .text code allocation')
        start, owner_size, executable, end = (self.number(d[k]) for k in ('owner_rva','owner_size','executable_size','storage_end'))
        self.equal((start,owner_size), (self.n(f['rva']),self.n(f['size'])), 'native legacy owner geometry')
        self.require(0 < owner_size <= end-start <= 65536 and 0 < executable <= 65536 and start < end <= U32 and
                     end-start <= 65536 and self.n(c['rva']) <= start and end <= self.n(c['rva'])+self.n(c['size']),
                     'bounded owner comparison envelope')
        self.owner_bounds=(start,end)
        self.budget.admit(end-start)
        self.require(type(d['code']) is list and 0 < len(d['code']) <= 16, 'bounded explicit executable spans')
        ranges, codes, pointers, selectors, internal = [], [], [], [], set()
        for item in d['code']:
            self.keys(item, ('rva','size')); at,size = self.number(item['rva']),self.number(item['size'])
            self.require(size > 0, 'positive executable span')
            codes.append((at,size)); ranges.append(('executable',at,size,''))
        self.equal(sum(size for _,size in codes), executable, 'independent executable byte weight')
        if self.comparison:
            self.equal(owner_size,executable,'comparison owner extent is code-only')
            self.require(all(any(a<=self.number(at)<a+size for a,size in codes) for at in d['uncertainties']['indirect_calls']),
                         'unproved call sites inside executable spans')
        codes.sort()
        self.require(codes[0][0] == start, 'executable owner entry')
        self.require(type(d['tables']) is list and 0 < len(d['tables']) <= 8, 'bounded pointer table list')
        if self.comparison:
            for table in d['tables']:
                self.keys(table,('symbol','rva','size','dispatches','selectors'))
                self.require(type(table['selectors']) is list and len(table['selectors'])<=8,'bounded selector list')
                internal.add(table['symbol'])
                for selector in table['selectors']:
                    self.keys(selector,('symbol','rva','size','lookups'));internal.add(selector['symbol'])
        fields, dispatch_fields, lookup_fields, table_entries, entries_by_range = set(), {}, {}, {}, {}
        selector_bytes = 0
        for table in d['tables']:
            self.keys(table, ('symbol','rva','size','dispatches','selectors'))
            tid = table['symbol']; self.require(type(tid) is str and tid in self.symbols, 'native table identity')
            internal.add(tid)
            at,size = self.number(table['rva']),self.number(table['size'])
            self.require(0 < size <= 1024 and size % 4 == 0, 'physical pointer byte count')
            pointers.append((at,size,tid)); ranges.append(('pointer',at,size,tid))
            lower=bisect.bisect_left(self.ref_sources,max(0,at-3));upper=bisect.bisect_left(self.ref_sources,at+size)
            overlapping=self.ordered_refs[lower:upper]
            self.equal(len(overlapping),size//4,'complete canonical slot enumeration, including all states')
            entries=[]
            for i,r in enumerate(overlapping):
                self.step()
                self.equal((r['contribution'],self.n(r['source']),r['kind'],r['state']),
                           (c['id'],at+4*i,'dir32','accepted'), 'exact one accepted native DIR32 per physical slot')
                self.require(r['id'] not in fields, 'unique field role'); fields.add(r['id'])
                destination=self.arithmetic(r)
                self.require(any(a<=destination<a+sz for a,sz in codes),'canonical entry destination inside explicit executable span')
                entries.append(r['id'])
            table_entries.setdefault(tid,[]).extend(entries)
            entries_by_range[at]=entries
            dispatches = self.ids(table['dispatches'],8)
            for rid in dispatches:
                self.require(rid in self.refs,'missing canonical dispatch dependency')
                r=self.refs[rid]
                self.equal((r['contribution'],r['kind'],r['state']), (c['id'],'dir32','accepted'), 'exact native dispatch field')
                self.require(r['id'] not in fields, 'unique dispatch role'); fields.add(rid)
                source=self.n(r['source'])
                self.require(any(a<=source and source+4<=a+sz for a,sz in codes),'dispatch operand inside explicit executable span')
                self.require(source not in dispatch_fields, 'one canonical dispatch ID per exact physical operand')
                dispatch_fields[source]=(r,table)
                base=self.arithmetic(r)
                if self.comparison:
                    self.require(start<=base<=end and at-4<=base<=at+size and (base-at)%4==0,'bounded aligned literal-base relationship, without runtime index claim')
                    self.require(r['target'] in {tid,f['id']}|set(d['aliases'])|internal,'reviewed storage/owner literal anchor')
                else:self.equal(base, at, 'physical pointer dispatch address, preserving native anchors')
            self.require(type(table['selectors']) is list and len(table['selectors']) <= 8, 'bounded selector list')
            lookup_count=0
            for selector in table['selectors']:
                self.keys(selector, ('symbol','rva','size','lookups'))
                sid=selector['symbol']; self.require(type(sid) is str and sid in self.symbols, 'native selector identity')
                internal.add(sid)
                sa,ss=self.number(selector['rva']),self.number(selector['size'])
                self.require(0 < ss <= 1024, 'bounded selector byte count'); selector_bytes+=ss
                selectors.append((sa,ss,sid,table)); ranges.append(('selector',sa,ss,sid))
                lookup_ids=self.ids(selector['lookups'],8);lookup_count+=len(lookup_ids)
                self.require(lookup_count<=8,'aggregate table lookup-ID limit')
                for rid in lookup_ids:
                    self.require(rid in self.refs,'missing canonical selector dependency')
                    r=self.refs[rid]
                    self.equal((r['contribution'],r['kind'],r['state']), (c['id'],'dir32','accepted'), 'exact native selector lookup field')
                    self.require(rid not in fields, 'unique selector lookup role'); fields.add(rid)
                    source=self.n(r['source'])
                    self.require(any(a<=source and source+4<=a+sz for a,sz in codes),'lookup operand inside explicit executable span')
                    self.require(source not in lookup_fields and source not in dispatch_fields,'one canonical lookup ID per exact physical operand')
                    lookup_fields[source]=(r,selector,table)
                    self.equal(self.arithmetic(r), sa, 'physical selector lookup address, preserving native anchors')
                if semantic:
                    self.require(all(value < size//4 for value in self.image.read(sa,ss)), 'every physical selector byte selects a physical pointer slot')
        self.require(selector_bytes <= 8192, 'aggregate selector byte limit')
        aliases=self.ids(d['aliases'],16,empty=True)
        self.require(not (set(aliases)&internal), 'aliases distinct from explicit storage identities')
        internal.update(aliases)
        ranges.sort(key=lambda r:(r[1],r[0],r[3]))
        exact=[]; cursor=start
        for role,at,size,sid in ranges:
            self.require(cursor <= at and start <= at and at+size <= end, 'nonoverlapping explicit owner range')
            if cursor < at:
                self.require(at-cursor <= 15 and (not semantic or self.padding(self.image.read(cursor,at-cursor))), 'exact bounded NOP/MOV EDI,EDI gap')
                exact.append(('padding',cursor,at-cursor,''))
            exact.append((role,at,size,sid)); cursor=at+size
        if cursor < end:
            self.require(end-cursor<=15 and (not semantic or self.padding(self.image.read(cursor,end-cursor))), 'exact bounded terminal padding')
            exact.append(('padding',cursor,end-cursor,''));cursor=end
        self.equal(cursor,end,'complete owner envelope')
        self.require(len(exact) <= 32, 'typed owner range limit')
        for sid in internal:
            s=self.symbols[sid]
            self.require(s['kind']=='data' and s['binding']=='local' and s['contribution']==c['id'] and s['rva'] and s['size'] and self.n(s['size'])>0,
                         'internal storage is retained reviewed local data')
            a,b=self.n(s['rva']),self.n(s['rva'])+self.n(s['size']); pos=a
            for role,at,size,_ in exact:
                if role in ('pointer','selector') and at <= pos < at+size: pos=min(b,at+size)
            self.equal(pos,b,'full retained native symbol extent accounted by proved storage')
            self.require(start <= a < b <= end, 'internal symbol inside comparison envelope')
        for other in self.contribs.values():
            self.step()
            if other['id'] != c['id']:
                self.require(not (self.n(other['rva']) < self.n(c['rva'])+self.n(c['size']) and self.n(c['rva']) < self.n(other['rva'])+self.n(other['size'])),
                             'nonoverlapping owner native allocation')
        for s in self.symbols.values():
            self.step()
            if not s['rva'] or s['id']==f['id'] or s['id'] in internal: continue
            at=self.n(s['rva']); size=self.n(s['size']) if s['size'] else 0
            overlap=at < end and (start <= at or size and start < at+size)
            if overlap:
                self.require(s['kind']=='data' and s['contribution']==c['id'] and s['binding']=='local' and size==0 and
                             any(a<=at<a+sz for a,sz in codes), 'only preserved zero-size local case labels may overlap code')
        for g in self.tables.get('fold-groups',{}).values():
            self.require(not (self.n(g['start'])<end and start<self.n(g['start'])+self.n(g['size'])), 'no folded/EH owner overlap')
        # All states are examined: a rejected/unresolved crossing field is not harmless storage.
        for r in self.refs.values():
            self.step()
            source=self.n(r['source']); destination=self.target(r)
            if source < end and source+4 > start:
                self.require(any(a<=source and source+4<=a+size for _,a,size,_ in exact), 'no crossing field between typed ranges')
                role=next(role for role,a,size,_ in exact if a<=source and source+4<=a+size)
                if role!='executable': self.require(role=='pointer' and r['id'] in fields,'no field in selector/padding storage')
            if r['target'] in internal:
                self.require(r['id'] in fields and (self.comparison or source in dispatch_fields.keys()|lookup_fields.keys()),
                             'complete all-state internal-storage incoming closure')
            if source in dispatch_fields or source in lookup_fields:
                expected=dispatch_fields[source][0] if source in dispatch_fields else lookup_fields[source][0]
                self.equal(r['id'],expected['id'],'no duplicate canonical physical proof operand')
        result = dict(version=1 if self.comparison else 2,comparison_only=self.comparison,evidence=evidence['id'],start=start,owner_size=owner_size,executable=executable,
                      size=end-start,tables=d['tables'],ranges=exact,internal=internal,dependency_digest=d['dependency_digest'],
                      entry_ids=table_entries)
        if self.comparison:result['indirect_calls']=sorted(self.number(at) for at in d['uncertainties']['indirect_calls'])
        self.equal(d['dependency_digest'],canonical_digest(self.v,self.manifest,self.tables,self.sections,f,d,self),
                   'fresh canonical native dependency digest')
        if not semantic:return result
        self._text_backing(start,end)
        self.current_internal=internal
        instructions,edges,dispatches,lookups=(self.decode_comparison if self.comparison else self.decode)(codes,dispatch_fields,lookup_fields,entries_by_range)
        self._code_fields(instructions,codes)
        heads=set(instructions)
        for sid in internal:
            self.require(sid!=f['id'],'owner is not internal storage')
        for s in self.symbols.values():
            self.step()
            if s['id'] not in internal and s['id']!=f['id'] and s['rva'] and start<=self.n(s['rva'])<end:
                self.require(self.n(s['rva']) in heads,'retained case identity at independent instruction head')
        for tid,entries in table_entries.items():
            for rid in entries: self.require(self.arithmetic(self.refs[rid]) in heads,'every physical pointer destination is proved code head')
        entry_ids={rid for entries in table_entries.values() for rid in entries}
        control_fields=self._control_fields(instructions)
        assumed,assumed_used=set(d.get('assumed_rejected',[])),set()
        for r in self.refs.values():
            self.step()
            destination=self.target(r)
            source=self.n(r['source']);observed=[];actual=None
            if r['observed_target']:observed.append(self.n(r['observed_target']))
            target_inside=destination is not None and start<=destination<end
            observed_inside=any(start<=at<end for at in observed)
            source_code=any(a<=source and source+4<=a+size for a,size in codes)
            if source_code and r['state'] == 'accepted' and self.fixed_target(r) is not None:
                self.fixed_arithmetic(r)
                continue
            if self.image.file_offset(source,4) is not None:
                encoded=struct.unpack('<I',self.image.read(source,4))[0]
                actual=(encoded-self.image.base if r['kind']=='dir32' else
                        source+4+struct.unpack('<i',struct.pack('<I',encoded))[0])
                observed.append(actual)
                if start<=actual<end or target_inside or observed_inside or source_code and r['state']=='accepted':
                    self.equal(actual,destination,'fresh original source/incoming target equals canonical intent')
                    if self.compiler_basis:
                        if r['state'] == 'accepted':self.compiler_arithmetic(r)
                        else:self.original_observation(r)
                    elif r['observed_target']:self.equal(actual,self.n(r['observed_target']),'fresh incoming observation')
            else:
                self.require(not target_inside and not observed_inside and not source_code,'relevant source/incoming reference has original backing')
            for at in ([destination,actual] if self.compiler_basis else [destination]+observed):
                if at is None or not start<=at<end: continue
                if r['id'] in self.classified:continue
                if r['id'] in fields and (self.comparison or r['target'] in internal): continue
                if r['id'] in assumed:
                    # Only a reference from outside the owner's code that reads as an interior address counts.
                    if start<at<end and not source_code:assumed_used.add(r['id'])
                    continue
                self.require(at in heads,'no incoming control/reference into storage or instruction interior')
                source=self.n(r['source'])
                direct=source in control_fields and r['kind']=='rel32' and r['state']=='accepted'
                self.require(at==start or r['id'] in entry_ids or direct,'no alternate entry bypasses whole-owner proof')
                if at!=start and r['id'] not in entry_ids:
                    actual=self.v.observed_target('rel32',self.image.base,struct.unpack('<I',self.image.read(source,4))[0],source)
                    self.equal(actual,destination,'canonical direct-branch reference equals independently decoded original target')
        self.equal(assumed_used,assumed,'every assumed rejected reference is an interior entry candidate')
        if not self.comparison:self.dataflow(instructions,edges,dispatches,lookups,start)
        return result

    def _text_backing(self,start,end):
        image=self.image; pe=image.unpack('<I',0x3c)[0]
        count,optional_size=image.unpack('<H',pe+6)[0],image.unpack('<H',pe+20)[0]
        matches=[]
        for i in range(count):
            name,_,rva,raw_size,_,_,_,_,_,flags=image.unpack('<8sIIIIIIHHI',pe+24+optional_size+i*40)
            if (name.rstrip(b'\0')==b'.text' and flags&0x20000020==0x20000020 and not flags&0x80000000
                    and rva<=start and end<=rva+raw_size):matches.append(i)
        self.equal(len(matches),1,'unique original read-only executable .text backing')

    def _code_fields(self,instructions,codes):
        import capstone
        heads=sorted(instructions)
        for r in self.refs.values():
            self.step();source=self.n(r['source'])
            if r['state']!='accepted' or not any(a<=source<a+size for a,size in codes):continue
            index=bisect.bisect_right(heads,source)-1;at=heads[index];i=instructions[at]
            self.require(at<=source and source+4<=at+i.size,'accepted code field belongs to one complete instruction')
            direct=(i.group(capstone.CS_GRP_JUMP) or i.group(capstone.CS_GRP_CALL)) and bool(i.operands) and i.operands[0].type==capstone.x86_const.X86_OP_IMM
            if r['kind']=='rel32':
                self.require(direct and i.imm_size==4 and source==at+i.imm_offset,'exact relative control operand, never relocated guard/count bytes')
            else:
                self.require(r['kind']=='dir32' and (i.disp_size==4 and source==at+i.disp_offset or
                             not direct and i.imm_size==4 and source==at+i.imm_offset),'exact absolute code operand, never instruction opcodes')
            if self.fixed_target(r) is not None:
                self.fixed_arithmetic(r)
                continue
            if self.compiler_basis:
                self.compiler_arithmetic(r)
                continue
            encoded=struct.unpack('<I',self.image.read(source,4))[0]
            if r['kind']=='dir32':actual=encoded-self.image.base
            else:
                relative=struct.unpack('<i',struct.pack('<I',encoded))[0]
                actual=source+4+relative
            self.require(0<=actual<=U32,'accepted code operand in checked RVA domain')
            self.equal(actual,self.target(r),'accepted owner code operand original/current canonical arithmetic')
            if r['observed_target']:self.equal(actual,self.n(r['observed_target']),'accepted owner code operand saved observation')

    def _control_fields(self,instructions):
        import capstone
        return {at+i.imm_offset for at,i in instructions.items() if i.group(capstone.CS_GRP_JUMP) and i.imm_size==4}

    def decode(self,codes,dispatch_fields,lookup_fields,entries_by_range):
        try: import capstone
        except ImportError as error: raise ValueError('Capstone is required for independent v2 replay') from error
        x=capstone.x86_const
        decoder=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);decoder.detail=True;decoder.skipdata=False
        instructions={}; dispatches={}; lookups={}; edges={}; used_dispatch=set(); used_lookup=set()
        for start,size in codes:
            pos=start
            for i in decoder.disasm(self.image.read(start,size),start):
                self.step()
                self.require(i.address==pos and i.size>0,'complete independent instruction stream')
                self.require(len(instructions)<16384,'instruction resource limit')
                instructions[pos]=i; pos+=i.size
            self.equal(pos,start+size,'no unknown/truncated executable span')
        edge_count=0
        segment_loads={x.X86_INS_LDS,x.X86_INS_LES,x.X86_INS_LFS,x.X86_INS_LGS,x.X86_INS_LSS}
        for at,i in instructions.items():
            self.step()
            _,written=i.regs_access()
            segment_writes={i.reg_name(r) for r in written}&{'cs','ds','es','fs','gs','ss'}
            self.require(not segment_writes and i.id not in segment_loads,
                         'unsupported segment-selector write changes checked flat addressing')
            self.require(not i.group(x.X86_GRP_RTM) and i.id not in
                         (x.X86_INS_SYSCALL,x.X86_INS_SYSENTER,x.X86_INS_SYSEXIT,x.X86_INS_SYSRET),
                         'unsupported system/transactional control effects')
            operands=i.operands; fallthrough=at+i.size
            is_jump=i.group(capstone.CS_GRP_JUMP); is_call=i.group(capstone.CS_GRP_CALL)
            if is_jump:
                self.require(len(operands)==1,'supported control encoding')
                if operands[0].type==x.X86_OP_IMM:
                    self.require(i.imm_size in (1,4),'unsupported 16-bit relative branch effects')
                    target=operands[0].imm & U32
                    self.require(target in instructions,'direct branch reaches code head, not storage/outside owner')
                    successors=[target] if i.id==x.X86_INS_JMP else [target,fallthrough]
                else:
                    self.require(i.id==x.X86_INS_JMP and operands[0].type==x.X86_OP_MEM,'unsupported indirect sibling dispatch')
                    field=at+i.disp_offset
                    self.require(i.disp_size==4 and field in dispatch_fields,'every whole-owner indirect sibling has an exact reviewed dispatch')
                    r,table=dispatch_fields[field]; mem=operands[0].mem
                    self.require(operands[0].size==4 and not mem.base and mem.index and mem.scale==4 and not mem.segment,
                                 'absolute indexed DWORD pointer dispatch')
                    self.equal(mem.disp & U32, self.image.base+self.number(table['rva']),'decoded physical pointer address')
                    self.require(r['target'] in {table['symbol']}|{s['symbol'] for s in table['selectors']}|set(self.current_aliases),
                                 'dispatch targets proved internal identity')
                    register=i.reg_name(mem.index)
                    self.require(register in REGISTERS and register!='esp','full-width dispatch index')
                    dispatches[at]=(register,self.number(table['size'])//4)
                    used_dispatch.add(field)
                    successors=[self.arithmetic(self.refs[rid]) for rid in entries_by_range[self.number(table['rva'])]]
            elif i.group(capstone.CS_GRP_RET): successors=[]
            elif i.group(capstone.CS_GRP_INT) or i.group(capstone.CS_GRP_IRET):
                raise ValueError('Independent v2 switch storage: unsupported control instruction')
            else:
                if is_call:
                    self.require(i.id==x.X86_INS_CALL and len(operands)==1 and operands[0].type==x.X86_OP_IMM and
                                 i.imm_size==4 and i.group(capstone.CS_GRP_BRANCH_RELATIVE),'unsupported indirect/nonrelative/16-bit call in owner proof')
                    target=operands[0].imm & U32;lower,upper=self.owner_bounds
                    self.require(self.image.base+target<=U32,'unsupported CALL target outside checked RVA domain')
                    self.require(target<lower or target>=upper,'unsupported call into owner envelope, including entry and storage')
                successors=[fallthrough]
            for target in successors: self.require(target in instructions,'no fallthrough/branch into storage or unknown gap')
            edges[at]=tuple(dict.fromkeys(successors));edge_count+=len(edges[at])
            self.require(edge_count<=32768,'CFG edge resource limit')
            field=at+i.disp_offset
            if i.disp_size==4 and field in lookup_fields:
                r,selector,table=lookup_fields[field]
                self.require(i.id in (x.X86_INS_MOVZX,x.X86_INS_MOV) and len(operands)==2 and operands[0].type==x.X86_OP_REG and
                             operands[1].type==x.X86_OP_MEM and operands[1].size==1,'unsigned byte selector encoding')
                mem=operands[1].mem
                self.require(not mem.segment and (not mem.base and mem.index and mem.scale==1 or mem.base and not mem.index),
                             'absolute byte selector plus one full-width index')
                self.equal(mem.disp & U32,self.image.base+self.number(selector['rva']),'decoded physical selector address')
                index=i.reg_name(mem.index or mem.base); dest=i.reg_name(operands[0].reg)
                self.require(index in REGISTERS and index!='esp','full-width selector index')
                self.require(i.id==x.X86_INS_MOVZX and operands[0].size==4 or i.id==x.X86_INS_MOV and dest in ('al','cl','dl','bl'),
                             'MOVZX r32 or proven zero-high-register MOV low byte')
                self.require(r['target'] in {table['symbol'],selector['symbol']}|set(self.current_aliases),
                             'lookup targets proved internal identity')
                lookups[at]=(index,dest,self.number(selector['rva']),self.number(selector['size']),table)
                used_lookup.add(field)
        self.equal(used_dispatch,set(dispatch_fields),'every exact dispatch ID decodes uniquely')
        self.equal(used_lookup,set(lookup_fields),'every exact selector lookup ID decodes uniquely')
        return instructions,edges,dispatches,lookups

    def padding(self,data):
        if not self.comparison:return _padding(data)
        # The documented comparison fills: NOP, MOV EDI,EDI, MOV EAX,EAX (with or without CS), and the
        # zero-displacement LEAs MSVC uses for alignment. No encoding starts another, so the first match is the reading.
        fills=(b'\x90',b'\x8b\xff',b'\x8b\xc0',b'\x2e\x8b\xc0',b'\x8d\x49\x00',b'\x8d\x64\x24\x00',
               b'\x8d\x9b\x00\x00\x00\x00',b'\x8d\xa4\x24\x00\x00\x00\x00')
        at=0
        while at<len(data):
            fill=next((f for f in fills if data[at:at+len(f)]==f),None)
            if fill is None:return False
            at+=len(fill)
        return True

    def decode_comparison(self,codes,dispatch_fields,lookup_fields,entries_by_range):
        try: import capstone
        except ImportError as error: raise ValueError('Capstone is required for independent v2 replay') from error
        x=capstone.x86_const
        decoder=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);decoder.detail=True;decoder.skipdata=False
        instructions={}; dispatches={}; lookups={}; edges={}; used_dispatch=set(); used_lookup=set(); indirect_calls=set()
        for start,size in codes:
            pos=start
            for i in decoder.disasm(self.image.read(start,size),start):
                self.step()
                self.require(i.address==pos and i.size>0 and i.addr_size==4 and 0xf0 not in i.prefix,
                             'complete independent instruction stream/addressing/effects')
                self.require(len(instructions)<16384,'instruction resource limit')
                instructions[pos]=i; pos+=i.size
            self.equal(pos,start+size,'no unknown/truncated executable span')
        edge_count=0
        segment_loads={x.X86_INS_LDS,x.X86_INS_LES,x.X86_INS_LFS,x.X86_INS_LGS,x.X86_INS_LSS}
        for at,i in instructions.items():
            self.step()
            _,written=i.regs_access()
            segment_writes={i.reg_name(r) for r in written}&{'cs','ds','es','fs','gs','ss'}
            self.require(not segment_writes and i.id not in segment_loads,
                         'unsupported segment-selector write changes checked flat addressing')
            self.require(not i.group(x.X86_GRP_RTM) and i.id not in
                         (x.X86_INS_SYSCALL,x.X86_INS_SYSENTER,x.X86_INS_SYSEXIT,x.X86_INS_SYSRET),
                         'unsupported system/transactional control effects')
            operands=i.operands; fallthrough=at+i.size
            is_jump=i.group(capstone.CS_GRP_JUMP); is_call=i.group(capstone.CS_GRP_CALL)
            if is_jump:
                self.require(len(operands)==1,'supported control encoding')
                if operands[0].type==x.X86_OP_IMM:
                    self.require(i.imm_size in (1,4),'unsupported 16-bit relative branch effects')
                    target=operands[0].imm & U32
                    self.require(target in instructions,'direct branch reaches code head, not storage/outside owner')
                    successors=[target] if i.id==x.X86_INS_JMP else [target,fallthrough]
                else:
                    self.require(i.id==x.X86_INS_JMP and operands[0].type==x.X86_OP_MEM,'unsupported indirect sibling dispatch')
                    field=at+i.disp_offset
                    self.require(i.disp_size==4 and field in dispatch_fields,'every whole-owner indirect sibling has an exact reviewed dispatch')
                    r,table=dispatch_fields[field]; mem=operands[0].mem
                    self.require(operands[0].size==4 and not mem.base and mem.index and mem.scale==4 and not mem.segment,
                                 'absolute indexed DWORD pointer dispatch')
                    self.equal(mem.disp & U32,self.image.base+self.target(r),'decoded original canonical literal base')
                    self.require(r['target'] in self.current_internal|{self.current_owner_id},
                                 'dispatch targets proved internal identity')
                    register=i.reg_name(mem.index)
                    self.require(register in REGISTERS and register!='esp','full-width dispatch index')
                    dispatches[at]=(register,self.number(table['size'])//4)
                    used_dispatch.add(field)
                    successors=[self.arithmetic(self.refs[rid]) for rid in entries_by_range[self.number(table['rva'])]]
            elif i.group(capstone.CS_GRP_RET): successors=[]
            elif i.group(capstone.CS_GRP_INT) or i.group(capstone.CS_GRP_IRET):
                raise ValueError('Independent v2 switch storage: unsupported control instruction')
            else:
                if is_call:
                    self.require(i.id==x.X86_INS_CALL and len(operands)==1,'ordinary CALL encoding')
                    if operands[0].type==x.X86_OP_IMM:
                        self.require(i.imm_size==4 and i.group(capstone.CS_GRP_BRANCH_RELATIVE),'unsupported 16-bit/far CALL')
                        target=operands[0].imm & U32;lower,upper=self.owner_bounds
                        self.require(self.image.base+target<=U32,'checked direct CALL target')
                        self.require(target<lower or target>=upper,'CALL into owner envelope')
                    else:
                        self.require(operands[0].type in (x.X86_OP_MEM,x.X86_OP_REG) and operands[0].size==4,'ordinary indirect CALL r/m32')
                        if operands[0].type==x.X86_OP_MEM and not operands[0].mem.base and i.disp_size==4:
                            self.require(not operands[0].mem.segment,'absolute CALL address needs default flat DS')
                            field=at+i.disp_offset
                            lower=bisect.bisect_left(self.ref_sources,max(0,field-3));upper=bisect.bisect_left(self.ref_sources,field+4)
                            matching=self.ordered_refs[lower:upper]
                            self.require(len(matching)==1 and self.n(matching[0]['source'])==field,'missing/duplicate/crossing absolute CALL address field')
                            self.equal((matching[0]['contribution'],matching[0]['kind'],matching[0]['state']),
                                       (self.symbols[self.current_owner_id]['contribution'],'dir32','accepted'),'accepted ordinary CALL address dependency')
                            if self.fixed_target(matching[0]) is not None:self.fixed_arithmetic(matching[0])
                            else:self.arithmetic(matching[0])
                        indirect_calls.add(at)
                successors=[fallthrough]
            for target in successors: self.require(target in instructions,'no fallthrough/branch into storage or unknown gap')
            edges[at]=tuple(dict.fromkeys(successors));edge_count+=len(edges[at])
            self.require(edge_count<=32768,'CFG edge resource limit')
            field=at+i.disp_offset
            if i.disp_size==4 and field in lookup_fields:
                r,selector,table=lookup_fields[field]
                self.require(i.id in (x.X86_INS_MOVZX,x.X86_INS_MOV) and len(operands)==2 and operands[0].type==x.X86_OP_REG and
                             operands[1].type==x.X86_OP_MEM and operands[1].size==1,'unsigned byte selector encoding')
                mem=operands[1].mem
                self.require(not mem.segment and (not mem.base and mem.index and mem.scale==1 or mem.base and not mem.index),
                             'absolute byte selector plus one full-width index')
                self.equal(mem.disp & U32,self.image.base+self.number(selector['rva']),'decoded physical selector address')
                index=i.reg_name(mem.index or mem.base); dest=i.reg_name(operands[0].reg)
                self.require(index in REGISTERS and index!='esp','full-width selector index')
                self.require(i.id==x.X86_INS_MOVZX and operands[0].size==4 or i.id==x.X86_INS_MOV and dest in ('al','cl','dl','bl'),
                             'MOVZX r32 or proven zero-high-register MOV low byte')
                self.require(r['target'] in {table['symbol'],selector['symbol']}|set(self.current_aliases),
                             'lookup targets proved internal identity')
                lookups[at]=(index,dest,self.number(selector['rva']),self.number(selector['size']),table)
                used_lookup.add(field)
        self.equal(used_dispatch,set(dispatch_fields),'every exact dispatch ID decodes uniquely')
        self.equal(used_lookup,set(lookup_fields),'every exact selector lookup ID decodes uniquely')
        self.equal(indirect_calls,{self.number(at) for at in self.current_detail['uncertainties']['indirect_calls']},
                   'complete independently decoded unproved indirect CALL site set')
        return instructions,edges,dispatches,lookups

    def _widen_state(self,old,joined,counts):
        identity=tuple(1<<i for i in range(len(REGISTERS)))
        values=list(joined[0]);widened=0
        for position,(prior,current) in enumerate(zip(old[0],values)):
            self.step();low_grew=current[0]<prior[0];high_grew=current[1]>prior[1]
            if not low_grew and not high_grew:continue
            if counts[position]<2:counts[position]+=1
            else:
                values[position]=(0 if low_grew else current[0],U32 if high_grew else current[1])
                widened|=identity[position]
        if widened:
            # TOP must not regain bounds through stale copies or compare flags.
            relations=tuple(identity[position] if widened & identity[position] else mask & ~widened
                            for position,mask in enumerate(joined[2]))
            return tuple(values),None,relations
        return joined

    def dataflow(self,instructions,edges,dispatches,lookups,start):
        import capstone
        x=capstone.x86_const
        # Derive this cone independently from the complete byte-decoded CFG.
        # Decode/control/sibling/incoming checks are never restricted to the cone.
        predecessors=collections.defaultdict(list)
        for at,targets in edges.items():
            self.step()
            for target in targets:
                self.step();predecessors[target].append(at)
        proof_cone=set();pending=collections.deque()
        def mark(at):
            self.step()
            if at not in proof_cone:
                self.require(len(pending)<8192,'proof relevance worklist resource limit')
                proof_cone.add(at);pending.append(at)
        for at in sorted(set(dispatches)|set(lookups)):mark(at)
        while pending:
            self.step();at=pending.popleft()
            for predecessor in predecessors.get(at,()):mark(predecessor)
        # Independently derive feedback targets from our complete Capstone cone.
        # Iterative DFS avoids an unbounded Python/C++ recursion depth.
        color={};widening_points=set();walk=[]
        def visit(at):
            self.step();self.require(len(walk)<8192,'widening traversal resource limit')
            color[at]=1;walk.append((at,0))
        for root in sorted(proof_cone):
            self.step()
            if root in color:continue
            visit(root)
            while walk:
                self.step();at,index=walk[-1];targets=edges.get(at,())
                if index==len(targets):
                    color[at]=2;walk.pop();continue
                target=targets[index];walk[-1]=(at,index+1)
                if target not in proof_cone:continue
                if target not in color:visit(target)
                elif color[target]==1:widening_points.add(target)
        growth={}
        identity=tuple(1<<i for i in range(len(REGISTERS)))
        states={start:(tuple(UNKNOWN for _ in REGISTERS),None,identity)} if start in proof_cone else {}
        queue=collections.deque(states);queued=set(states)
        positions={r:i for i,r in enumerate(REGISTERS)}
        def value(reg,regs): return regs[positions[reg]] if reg in positions else UNKNOWN
        def narrowed(regs,reg,lo,hi,relations):
            new=list(regs);mask=relations[positions[reg]]
            for position in range(len(REGISTERS)):
                if not mask & (1<<position):continue
                a,b=regs[position];a,b=max(a,lo),min(b,hi)
                if a>b:return None
                new[position]=(a,b)
            return tuple(new)
        def merge(old,new):
            return (tuple((min(a[0],b[0]),max(a[1],b[1])) for a,b in zip(old[0],new[0])),
                    old[1] if old[1]==new[1] else None,tuple(a&b for a,b in zip(old[2],new[2])))
        flag_modifiers=0
        for name in dir(x):
            if name.startswith(('X86_EFLAGS_MODIFY_','X86_EFLAGS_RESET_','X86_EFLAGS_SET_','X86_EFLAGS_UNDEFINED_')):
                flag_modifiers |= getattr(x,name)
        while queue:
            at=queue.popleft();queued.remove(at);self.step()
            i=instructions[at];regs,flags,relations=states[at];new=list(regs);ops=i.operands
            _,writes=i.regs_access(); written={REG_PARENT.get(i.reg_name(r)) for r in writes};written.discard(None)
            if (i.id==x.X86_INS_MOV and len(ops)==2 and ops[0].type==ops[1].type==x.X86_OP_REG
                    and ops[0].size==ops[1].size==4):
                dest,source=i.reg_name(ops[0].reg),i.reg_name(ops[1].reg)
                if dest in positions and source in positions and relations[positions[dest]] & (1<<positions[source]):written.discard(dest)
            killed=sum(1<<positions[reg] for reg in written)
            new_relations=[(1<<position) if killed & (1<<position) else mask & ~killed for position,mask in enumerate(relations)]
            for reg in written:new[positions[reg]]=UNKNOWN
            if flags and flags[1] in written: flags=None
            if i.eflags & flag_modifiers:flags=None
            if i.group(capstone.CS_GRP_CALL):new=[UNKNOWN for _ in REGISTERS];flags=None;new_relations=list(identity)
            if at in lookups:
                index,dest,sa,ss,_=lookups[at];lo,hi=value(index,regs)
                self.require(0<=lo<=hi<ss,'all-path selector index bound')
                selected=self.image.read(sa+lo,hi-lo+1); lower,upper=min(selected),max(selected)
                parent=REG_PARENT[dest]
                if len(dest)==2:
                    self.equal(value(parent,regs),(0,0),'high register bits are actually zero before MOV low byte')
                new[positions[parent]]=(lower,upper)
            elif i.id==x.X86_INS_MOV and len(ops)==2 and ops[0].type==x.X86_OP_REG and ops[0].size==4:
                dest=i.reg_name(ops[0].reg)
                if dest in positions:
                    if ops[1].type==x.X86_OP_IMM:
                        immediate=ops[1].imm & U32;new[positions[dest]]=(immediate,immediate)
                    elif ops[1].type==x.X86_OP_REG and ops[1].size==4:
                        source=i.reg_name(ops[1].reg);new[positions[dest]]=value(source,regs)
                        if source in positions:
                            mask=relations[positions[source]] | (1<<positions[dest])
                            for position in range(len(REGISTERS)):
                                if mask & (1<<position):new_relations[position]=mask
            elif i.id==x.X86_INS_XOR and len(ops)==2 and ops[0].type==ops[1].type==x.X86_OP_REG and ops[0].reg==ops[1].reg and ops[0].size==4:
                dest=i.reg_name(ops[0].reg)
                if dest in positions:new[positions[dest]]=(0,0)
            elif i.id==x.X86_INS_AND and len(ops)==2 and ops[0].type==x.X86_OP_REG and ops[0].size==4 and ops[1].type==x.X86_OP_IMM:
                dest=i.reg_name(ops[0].reg);mask=ops[1].imm & U32
                if dest in positions:
                    new[positions[dest]]=(0,mask);flags=('zero',dest,0)
            elif i.id in (x.X86_INS_ADD,x.X86_INS_SUB) and len(ops)==2 and ops[0].type==x.X86_OP_REG and ops[0].size==4 and ops[1].type==x.X86_OP_IMM:
                dest=i.reg_name(ops[0].reg);delta=ops[1].imm if i.id==x.X86_INS_ADD else -ops[1].imm
                lo,hi=value(dest,regs)
                if dest in positions and 0<=lo+delta<=hi+delta<=U32:new[positions[dest]]=(lo+delta,hi+delta)
            elif i.id==x.X86_INS_CMP and len(ops)==2 and ops[0].type==x.X86_OP_REG and ops[0].size==4:
                left=i.reg_name(ops[0].reg);bound=None
                if ops[1].type==x.X86_OP_IMM:bound=ops[1].imm & U32
                elif ops[1].type==x.X86_OP_REG and ops[1].size==4:
                    lo,hi=value(i.reg_name(ops[1].reg),regs)
                    if lo==hi:bound=lo
                if left in positions and bound is not None:flags=('cmp',left,bound)
            elif i.id==x.X86_INS_TEST and len(ops)==2 and ops[0].type==ops[1].type==x.X86_OP_REG and ops[0].reg==ops[1].reg and ops[0].size==4:
                left=i.reg_name(ops[0].reg)
                if left in positions:flags=('zero',left,0)
            new=tuple(new);new_relations=tuple(new_relations)
            if at in dispatches:
                reg,count=dispatches[at];lo,hi=value(reg,regs)
                self.require(0<=lo<=hi<count,'all-path bounded pointer-dispatch index; unsupported arithmetic/CRT remains refused')
            targets=edges[at]
            for target in targets:
                if target not in proof_cone:continue
                outgoing=new
                if (flags and i.group(capstone.CS_GRP_JUMP) and i.id!=x.X86_INS_JMP and ops[0].type==x.X86_OP_IMM
                        and (ops[0].imm & U32)!=at+i.size):
                    taken=target==(ops[0].imm & U32);kind,reg,bound=flags
                    lo,hi=0,U32
                    if kind=='cmp':
                        if i.id==x.X86_INS_JA:lo,hi=(bound+1,U32) if taken else (0,bound)
                        elif i.id==x.X86_INS_JAE:lo,hi=(bound,U32) if taken else (0,bound-1)
                        elif i.id==x.X86_INS_JB:lo,hi=(0,bound-1) if taken else (bound,U32)
                        elif i.id==x.X86_INS_JBE:lo,hi=(0,bound) if taken else (bound+1,U32)
                        elif i.id==x.X86_INS_JE and taken or i.id==x.X86_INS_JNE and not taken:lo=hi=bound
                    elif kind=='zero':
                        if i.id==x.X86_INS_JE:lo,hi=(0,0) if taken else (1,U32)
                        elif i.id==x.X86_INS_JNE:lo,hi=(1,U32) if taken else (0,0)
                    outgoing=narrowed(outgoing,reg,lo,hi,new_relations)
                    if outgoing is None:continue
                state=(outgoing,flags,new_relations);old=states.get(target);joined=state if old is None else merge(old,state)
                if old is not None and old!=joined and target in widening_points:
                    joined=self._widen_state(old,joined,growth.setdefault(target,[0]*len(REGISTERS)))
                if old!=joined:
                    states[target]=joined
                    if target not in queued:
                        self.require(len(queue)<8192,'proof worklist resource limit');queue.append(target);queued.add(target)
        self.require(set(dispatches)<=set(states) and set(lookups)<=set(states),'all reviewed dispatch/lookup siblings reached from owner entry')


def reviewed_switch_storage_v2(v, manifest, tables, sections, image, module):
    if not validate_features(v,manifest,tables['evidence'],post_link=bool(getattr(image,'post_link_verified',False))): return {},{}
    owners,internal={},{};budget=Budget(v)
    replay=Replay(v,manifest,tables,sections,image,budget)
    v.equal(v.sha256(image.data),manifest['image']['sha256'],'V2 original image digest')
    v.equal((image.base,image.size),(manifest['image']['image_base'],manifest['image']['image_size']),'V2 original image geometry')
    v.require(0<image.size and image.base+image.size<=0x100000000,'V2 checked 32-bit original image address geometry')
    v.require(all(rva+max(size,raw_size)<=image.size for rva,size,_,raw_size in image.sections),
              'V2 original section geometry lies within the image')
    envelopes=[]; all_internal=set()
    for evidence in tables['evidence'].values():
        if evidence['kind'] not in (FAMILY+'-v2',COMPARISON_KIND):continue
        f=tables['symbols'][evidence['entity']]
        selected=tables['contribs'][f['contribution']]['module']==module or not module
        v.require(f['id'] not in owners,'One v2 owner relation per function')
        # Structural enumeration and freshness are global; byte proof follows selection.
        replay.current_aliases=replay.parse(evidence)['aliases']
        result=replay.owner(evidence,semantic=selected)
        budget.retain(result)
        lower,upper=result['start'],result['start']+result['size']
        v.require(not any(a<upper and lower<b for a,b in envelopes),'V2 owner envelopes do not overlap globally')
        envelopes.append((lower,upper))
        v.require(not (all_internal & result['internal']),'V2 storage identity has one owner globally')
        all_internal.update(result['internal'])
        if selected:
            owners[f['id']]=result
            for sid in result['internal']:internal[sid]=f['id']
    return owners,internal
