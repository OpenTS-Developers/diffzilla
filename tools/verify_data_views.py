"""Independent ordinary-data-view-v1 native replay and package transport checks.

No native verifier verdict, exported descriptor or symbol-name lookup is a proof.
The caller supplies saved native records and original PE bytes; all inputs are read-only.
"""
import csv
import hashlib
import importlib.util
import io
import json
import re
import struct
from pathlib import Path

FAMILY = 'ordinary-data-view'
KIND = FAMILY + '-v1'
COLUMNS = ['unit', 'evidence', 'owner', 'view', 'owner_rva', 'view_rva', 'owner_size', 'byte_offset', 'extent', 'dependency_digest']
MAX_PAYLOAD = 1024 * 1024
MAX_RELATIONS = 4096
U64 = 0xffffffffffffffff


def need(value, context):
    if not value:
        raise ValueError('Independent ordinary data views: ' + context)


def strict_json(text):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result, 'duplicate JSON key')
            result[key] = value
        return result
    need(isinstance(text, (str, bytes)) and len(text) <= MAX_PAYLOAD, 'JSON input bound')
    try:
        value = json.loads(text, object_pairs_hook=unique, parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Nonfinite JSON')))
    except (RecursionError, UnicodeError) as error:
        raise ValueError('Invalid data-view JSON') from error
    def depth(node, level=0):
        need(level <= 8, 'JSON depth bound')
        if type(node) is dict:
            for child in node.values():
                depth(child, level + 1)
        elif type(node) is list:
            for child in node:
                depth(child, level + 1)
    depth(value)
    return value


def keys(value, expected):
    need(type(value) is dict and set(value) == set(expected), 'closed JSON object fields')


def number(value):
    need(type(value) is str and len(value) <= 32 and re.fullmatch(r'(?:0x[0-9a-fA-F]+|[0-9]+)', value), 'unsigned coordinate string')
    result = int(value, 16 if value.startswith('0x') else 10)
    need(result <= U64, 'bounded unsigned coordinate')
    return result


def digest(value):
    need(type(value) is str and re.fullmatch('[0-9a-f]{64}', value), 'lowercase SHA256 digest')
    return value


def native_guards(project):
    """Reject oversized native input before the common verifier materializes catalogs."""
    files = [p for p in project.rglob('*') if p.is_file() and p.suffix in ('.csv', '.toml')
             and p.relative_to(project).parts[0] not in {'.git', 'out', '.local', 'diff'}
             and p.relative_to(project).as_posix() != 'diff.toml']
    need(len(files) <= 65536, 'native file-count bound')
    need(sum(p.stat().st_size for p in files) <= 128 * 1024 * 1024, 'native input byte bound')
    count = 0
    for path in files:
        if path.suffix != '.csv':
            continue
        with path.open(encoding='utf-8', newline='') as stream:
            for line in stream:
                need(len(line.encode('utf-8')) <= 4096, 'native CSV physical line bound')
                count += 1
                need(count <= 1048576, 'native metadata-record bound')


def toolchain_version(compiler):
    spec = importlib.util.spec_from_file_location('project_format', Path(__file__).with_name('project_format.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.toolchain_version(compiler)


def validate_features(manifest, evidence, post_link=False):
    need(type(manifest.get('schema_version')) is int and manifest['schema_version'] in (1, 2, 3), 'native schema')
    features = manifest.get('required_features', {})
    need(type(features) is dict, 'required feature table')
    supported = {FAMILY: 1, 'function-owned-switch-storage': 2, 'function-owned-comparison-storage': 1, 'reference-source-classification': 1, 'absolute-references': 1, 'grouped-section-names': 1, 'generated-symbol-roles': 1, 'library-modules': 1, 'weak-externals': 1, 'replicated-definitions': 1, 'comparison-storage-calls': 1}
    if post_link:
        supported["post-link-patches"] = 1
    need(all(type(value) is int and (value in (1, 2) if k == 'toolchain' else value == supported.get(k)) for k, value in features.items()),
         'closed globally supported required-feature versions')
    need(not features or manifest['schema_version'] == 3, 'required features need schema3')
    need('toolchain' in manifest or 'toolchain' not in features, 'toolchain feature requires a toolchain table')
    if 'toolchain' in manifest:
        compiler = manifest['toolchain']
        need(type(compiler) is dict and set(compiler) == {'compiler'} and type(compiler['compiler']) is str
             and re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', compiler['compiler']) is not None
             and manifest['schema_version'] == 3 and features.get('toolchain') == toolchain_version(compiler['compiler']),
             'toolchain profile requires native schema3 and the exact required feature version of its compiler')
    if FAMILY in features:
        need(type(features[FAMILY]) is int and features[FAMILY] == 1 and manifest['schema_version'] == 3, 'required ordinary feature version/schema')
    records = [e for e in evidence.values() if e['kind'].startswith(FAMILY + '-v')]
    need(all(e['kind'] == KIND for e in records), 'unknown reserved ordinary evidence version')
    need(not records or features.get(FAMILY) == 1 and manifest['schema_version'] == 3, 'ordinary evidence requires feature/schema')
    need(len(records) <= 64, 'owner evidence count bound')
    return records


def descriptor(e, manifest):
    output = io.StringIO(newline='')
    csv.writer(output, lineterminator='\n').writerow([e[k] for k in ('id', 'kind', 'entity', 'source', 'record', 'detail')])
    need(len(output.getvalue().encode('utf-8')) <= 4096, 'complete native Evidence row byte bound')
    d = strict_json(e['detail'])
    keys(d, ('contract', 'version', 'image_sha256', 'provenance', 'owner', 'views', 'dependency_digest'))
    keys(d['provenance'], ('source', 'record'))
    need(d['provenance'] == {'source':e['source'], 'record':e['record']}, 'descriptor/native Evidence proof Source witness')
    need(d['contract'] == KIND and type(d['version']) is int and d['version'] == 1, 'descriptor contract/version')
    need(d['image_sha256'] == manifest['image']['sha256'], 'original image hash witness')
    digest(d['dependency_digest'])
    keys(d['owner'], ('symbol', 'contribution', 'rva', 'logical_size'))
    need(d['owner']['symbol'] == e['entity'], 'Evidence entity is owner ID')
    need(type(d['views']) is list and 0 < len(d['views']) <= 64, 'bounded nonempty view list')
    for view in d['views']:
        keys(view, ('symbol', 'byte_offset', 'extent'))
        need(type(view['symbol']) is str and view['symbol'], 'view native identity')
        number(view['byte_offset'])
        if view['extent'] is not None:
            number(view['extent'])
    return d


def iat_range(image, optional):
    """Declared IAT, or the independently walked imported thunk-table hull."""
    at, size = image.unpack('<II', optional + 96 + 12 * 8)
    if at and size:
        need(at + size <= image.size, 'declared IAT bounds')
        return at, at + size
    directory, size = image.unpack('<II', optional + 96 + 8)
    if not directory or not size:
        return None
    ranges, steps = [], 0
    for index in range(65536):
        fields = struct.unpack('<IIIII', image.read(directory + index * 20, 20))
        if not any(fields):
            return (min(a for a, _ in ranges), max(b for _, b in ranges)) if ranges else None
        lookup = fields[0] or fields[4]
        need(fields[3] and fields[4] and lookup, 'complete import descriptor')
        for slot in range(65536):
            steps += 1; need(steps <= 262144, 'import-walk proof-step bound')
            entry = struct.unpack('<I', image.read(lookup + slot * 4, 4))[0]
            need(fields[4] + (slot + 1) * 4 <= image.size, 'original IAT thunk bounds')
            if not entry:
                ranges.append((fields[4], fields[4] + (slot + 1) * 4))
                break
        else:
            raise ValueError('Unterminated original import thunk table')
    raise ValueError('Unterminated original import descriptor table')


def compiler_expected_word(v, tables, ref, image):
    """Keep fixed values and image-relative anchors in distinct arithmetic domains."""
    identity = ref['target']
    target = tables['contribs'].get(identity[7:]) if identity.startswith('anchor:') else tables['symbols'].get(identity)
    if target is None:
        return None
    fixed = bool(target.get('absolute_value', ''))
    anchor = target.get('absolute_value') if fixed else target.get('rva')
    if not anchor or ref['kind'] not in ('dir32', 'rel32'):
        return None
    addend = v.integer(ref['addend'])
    destination = v.integer(anchor) + addend
    if not (-0x80000000 <= addend <= 0x7fffffff and 0 <= destination <= 0xffffffff):
        return None
    if fixed and (ref['kind'] != 'dir32' or ref['observed_target']):
        return None
    if not fixed and ref.get('observed_absolute_value', ''):
        return None
    if ref['kind'] == 'rel32':
        return (destination - v.integer(ref['source']) - 4) & 0xffffffff
    value = destination + (0 if fixed else image.base)
    return value if value <= 0xffffffff else None


def compiler_decoded_destination(v, tables, ref, image, word):
    target = tables['symbols'].get(ref['target'])
    if (ref['state'] == 'accepted' and target is not None and target.get('absolute_value', '')
            and compiler_expected_word(v, tables, ref, image) == word):
        return None
    source = v.integer(ref['source'])
    return ((word - image.base) if ref['kind'] == 'dir32' else (source + 4 + word)) & 0xffffffff


def replay(v, manifest, tables, sections, image=None):
    compiler_basis = bool(getattr(image, 'post_link_verified', False))
    raw_image = getattr(image, 'raw_image', image)
    records = validate_features(manifest, tables['evidence'], post_link=compiler_basis)
    symbols, contribs = tables['symbols'], tables['contribs']
    result, owners = {}, set()
    for e in records:
        d = descriptor(e, manifest)
        provenance(tables, e['source'], e['record'], set())
        o = d['owner']; oid = o['symbol']
        need(oid in symbols and oid not in owners, 'unique existing owner')
        owners.add(oid)
        s = symbols[oid]
        need(s['contribution'] in contribs and o['contribution'] == s['contribution'], 'owner physical allocation identity')
        c = contribs[s['contribution']]
        start, size = number(o['rva']), number(o['logical_size'])
        end = start + size
        need(end <= 0x100000000 and end <= manifest['image']['image_size'] and size > 0 and s['kind'] == 'data' and s['rva'] and s['size']
             and v.integer(s['rva']) == start and v.integer(s['size']) == size, 'known positive logical owner extent')
        need(c['kind'] in ('rodata', 'data', 'bss') and v.integer(c['rva']) <= start
             and end <= v.integer(c['rva']) + v.integer(c['size']), 'ordinary owner allocation bounds/kind')
        need(c['module'] in tables['modules'] and c['section'] in sections, 'owner module/section exist')
        section = sections[c['section']]
        need(v.integer(section['start']) <= v.integer(c['rva']) and v.integer(c['rva']) + v.integer(c['size']) <= v.integer(section['end'])
             and v.integer(section['end']) <= 0x100000000, 'complete allocation logical section bounds')
        local = set()
        for view in d['views']:
            vid = view['symbol']; offset = number(view['byte_offset']); extent = None if view['extent'] is None else number(view['extent'])
            need(vid in symbols and vid != oid and vid not in result and vid not in local, 'unique existing nonself view')
            local.add(vid); vs = symbols[vid]
            need(vs['kind'] == 'data' and vs['contribution'] == c['id'] and vs['rva']
                 and v.integer(vs['rva']) == start + offset and offset < size, 'same-allocation interior view anchor')
            known = v.integer(vs['size']) if vs['size'] else None
            need(known == extent and (extent is None or extent > 0 and extent <= size - offset), 'native optional extent agrees and fits logical object')
            result[vid] = dict(evidence=e['id'], owner=oid, view=vid, owner_rva=start, view_rva=start + offset,
                               owner_size=size, byte_offset=offset, extent=extent, dependency_digest=d['dependency_digest'])
        for other in symbols.values():
            if not other['rva']:
                continue
            at = v.integer(other['rva']); length = max(1, v.integer(other['size'])) if other['size'] else 1
            if at < end and (at >= start or length > start - at):
                need(other['id'] in local | {oid}, 'no unclassified intersecting native identity')
        for other in contribs.values():
            at, length = v.integer(other['rva']), v.integer(other['size'])
            need(other['id'] == c['id'] or not (at < end and at + length > start), 'no competing physical allocation')
        for group in tables.get('fold-groups', {}).values():
            at, length = v.integer(group['start']), v.integer(group['size'])
            need(not (at < end and at + length > start), 'no fold ownership overlap')
        for proof in tables['evidence'].values():
            if proof['kind'].startswith(('function-owned-switch-storage-v', 'function-owned-comparison-storage-v')):
                storage = strict_json(proof['detail'])
                need(type(storage) is dict and 'owner_rva' in storage and 'storage_end' in storage, 'competing storage geometry')
                a, b = number(storage['owner_rva']), number(storage['storage_end'])
                need(a <= b <= 0x100000000 and not (a < end and b > start), 'no competing function storage ownership')
        need(d['dependency_digest'] == dependency(v, manifest, tables, sections, d), 'fresh independently replayed dependencies')
        if image is not None:
            need((image.base, image.size) == (manifest['image']['image_base'], manifest['image']['image_size'])
                 and hashlib.sha256(image.data).hexdigest() == manifest['image']['sha256'], 'verified original PE identity')
            pe = image.unpack('<I', 0x3c)[0]; optional = pe + 24
            iat = iat_range(raw_image, optional)
            need(iat is None or not (iat[0] < end and iat[1] > start), 'no IAT logical owner')
            optional_size = image.unpack('<H', pe + 20)[0]
            backed = False
            for index, (at, virtual, _, raw_size) in enumerate(raw_image.sections):
                flags = image.unpack('<I', pe + 24 + optional_size + 40 * index + 36)[0]
                if not flags & 0x20000000 and at <= start and end <= at + max(virtual, raw_size):
                    backed |= start >= at + raw_size if c['kind'] == 'bss' else end <= at + raw_size
            need(backed, 'nonexecutable original initialized/BSS virtual backing')
            if c['kind'] != 'bss':
                need(len(raw_image.read(start, size)) == size, 'original initialized owner backing')
            _, selected_refs, _, destination = dependencies(v, tables, d)
            for ref in tables['relocs'].values():
                source = v.integer(ref['source'])
                backed = raw_image.file_offset(source, 4) is not None
                actual, current = None, None
                if backed or compiler_basis and raw_image.file_offset(source, 1) is not None:
                    # Every recorded initialized field participates in absence checks.
                    # Unknown fields, including rejected ones, must refuse this read.
                    current = struct.unpack('<I', image.read(source, 4))[0]
                    if compiler_basis:
                        actual = compiler_decoded_destination(v, tables, ref, image, current)
                    else:
                        actual = (current - image.base if ref['kind'] == 'dir32'
                                  else source + 4 + struct.unpack('<i', struct.pack('<I', current))[0])
                    need(actual is None or not start <= actual < end or ref['id'] in selected_refs,
                         'decoded incoming destination has native dependency witness')
                if ref['id'] in selected_refs and ref['state'] == 'accepted':
                    need(tables['contribs'][ref['contribution']]['kind'] != 'bss'
                         and current is not None, 'accepted dependency has original initialized source field')
                    if compiler_basis:
                        expected = compiler_expected_word(v, tables, ref, image)
                        need(expected is not None and current == expected,
                             'accepted dependency compiler/current encoded destination')
                        original = bytearray(4)
                        for file, offset, count in image.backing(source, 4):
                            original[offset:offset + count] = memoryview(raw_image.data)[file:file + count]
                        raw = struct.unpack('<I', original)[0]
                        observed = ((raw - image.base) if ref['kind'] == 'dir32' else source + 4 + raw) & 0xffffffff
                        need(not ref['observed_target'] or v.integer(ref['observed_target']) == observed,
                             'accepted dependency saved original RVA observation')
                        absolute = ref.get('observed_absolute_value', '')
                        need(not absolute or v.integer(absolute) == raw,
                             'accepted dependency saved original absolute observation')
                    else:
                        target = destination(ref)
                        need(target is not None and actual == target
                             and (not ref['observed_target'] or v.integer(ref['observed_target']) == actual)
                             and not ref.get('observed_absolute_value', ''),
                             'accepted dependency original/current/observed decoded destination')
    need(not owners.intersection(result), 'no owner/view chains or cycles')
    need(len(result) <= MAX_RELATIONS, 'total relation bound')
    return result


def verify_transport(v, export, package, units, uid, coff, claims, rawjoins):
    need(hashlib.sha256(coff.data).hexdigest() == units[uid]['sha256'], 'complete object hash')
    reserved = list(export.glob('ordinary-data-views-v*.csv'))
    need(all(re.fullmatch(r'ordinary-data-views-v1(?:-[0-9]+)?\.csv', p.name) for p in reserved), 'unknown/malformed reserved annotation table')
    parts = list(export.glob('ordinary-data-views-v1*.csv'))
    allrows = []
    for path in sorted(parts):
        need(path.stat().st_size <= 16 * 1024 * 1024, 'annotation partition byte bound')
        with path.open(encoding='utf-8', newline='') as stream:
            reader = csv.DictReader(stream)
            need(reader.fieldnames == COLUMNS, 'exact annotation header')
            for row in reader:
                need(set(row) == set(COLUMNS) and all(type(x) is str for x in row.values()), 'closed annotation row')
                need(row['unit'] in units, 'annotation unit exists')
                digest(row['dependency_digest'])
                need(row['view'] in claims, 'annotation view has independently replayed native relation')
                normalized = {key: value for key, value in row.items() if key != 'unit'}
                for key in ('owner_rva', 'view_rva', 'owner_size', 'byte_offset', 'extent'):
                    if key == 'extent' and row[key] == '':
                        normalized[key] = None
                    else:
                        need(re.fullmatch(r'0x[0-9a-f]+', row[key]), 'annotation numeric hex strings')
                        normalized[key] = number(row[key])
                need(normalized == claims[row['view']], 'every annotation row equals native relation, before unit selection')
                need(len(allrows) < 1048576, 'annotation row-count bound')
                allrows.append(row)
    need(bool(allrows) == bool(parts), 'no empty annotation table')
    need(len({(r['unit'], r['view']) for r in allrows}) == len(allrows), 'unique per-unit annotation view')
    expected = {vid: c for vid, c in claims.items() if vid in rawjoins}
    observed = {}
    for row in allrows:
        if row['unit'] != uid:
            continue
        normalized = dict(row); normalized.pop('unit')
        for key in ('owner_rva', 'view_rva', 'owner_size', 'byte_offset'):
            normalized[key] = number(row[key])
        normalized['extent'] = None if row['extent'] == '' else number(row['extent'])
        digest(row['dependency_digest']); observed[row['view']] = normalized
    need(observed == expected, 'exact independently derived native/table relations')
    return len(observed)


def dependencies(v, tables, detail):
    """Recompute membership from native identity, signed destination and field ranges."""
    symbols, contribs, refs = tables['symbols'], tables['contribs'], tables['relocs']
    start = number(detail['owner']['rva']); end = start + number(detail['owner']['logical_size'])
    identities = {detail['owner']['symbol']} | {view['symbol'] for view in detail['views']}
    selected_symbols = set(identities); selected_refs = set(); selected_contribs = {detail['owner']['contribution']}
    def destination(ref):
        tid = ref['target']; target = contribs.get(tid[7:]) if tid.startswith('anchor:') else symbols.get(tid)
        if not target or not target['rva']:
            return None
        result = v.integer(target['rva']) + v.integer(ref['addend'])
        return result if 0 <= result <= 0xffffffff else None
    for ref in refs.values():
        source = v.integer(ref['source']); dest = destination(ref)
        observed = v.integer(ref['observed_target']) if ref['observed_target'] else None
        if (ref['target'] in identities or dest is not None and start <= dest < end or observed is not None and start <= observed < end
                or source < end and source + 4 > start):
            selected_refs.add(ref['id'])
            need(ref['contribution'] in contribs, 'reference source contribution exists')
            c = contribs[ref['contribution']]
            need(v.integer(c['rva']) <= source and source + 4 <= v.integer(c['rva']) + v.integer(c['size']), 'reference source allocation bounds')
            selected_contribs.add(c['id'])
            if ref['target'] in symbols:
                s = symbols[ref['target']]; selected_symbols.add(s['id'])
                if s['contribution']:
                    selected_contribs.add(s['contribution'])
                if ref['target'] in identities - {detail['owner']['symbol']} and c['module'] != contribs[detail['owner']['contribution']]['module']:
                    need(s['binding'] == symbols[detail['owner']['symbol']]['binding'] == 'external', 'no foreign local view/owner dependencies')
            elif ref['target'].startswith('anchor:'):
                selected_contribs.add(ref['target'][7:])
    return selected_symbols, selected_refs, selected_contribs, destination


def provenance(tables, source, record, selected):
    need(source in tables.get('sources', {}), 'complete supporting Source closure')
    row = tables['sources'][source]
    need(0 < number(record) <= number(row['records']), 'one-based provenance record within Source')
    digest(row['sha256']); selected.add(source)


def compiler_declaration_digest(tables):
    """Native family framing binds declarations; payloads are checked separately."""
    rows = []
    for row in tables['evidence'].values():
        if row['kind'] == 'post-link-patch-v1':
            need(len(rows) < 65536, 'compiler declaration count bound')
            rows.append(row)
    rows.sort(key=lambda row: row['id'])
    result = hashlib.sha256()
    total = 0
    for row in rows:
        result.update(b'6;')
        for key in ('id', 'kind', 'entity', 'source', 'record', 'detail'):
            need(type(row[key]) is str, 'compiler declaration string fields')
            data = row[key].encode('utf-8')
            need(len(data) <= 4096, 'compiler declaration field bound')
            total += len(data) + 24
            need(total <= 128 * 1024 * 1024, 'compiler declaration byte bound')
            result.update((str(len(data)) + ':').encode('ascii')); result.update(data)
    return result.hexdigest()


def dependency(v, manifest, tables, sections, detail):
    """Replay native decimal-length UTF-8 framing independently of exported claims."""
    ids, refs, contribs, _ = dependencies(v, tables, detail)
    frame = hashlib.sha256()
    framed_size = 0
    def cell(value):
        nonlocal framed_size
        data = str(value).encode('utf-8')
        need(len(data) <= 4096 and framed_size + len(data) + 24 <= 128 * 1024 * 1024, 'bounded dependency field/workspace')
        prefix = (str(len(data)) + ':').encode('ascii')
        frame.update(prefix); frame.update(data)
        framed_size += len(prefix) + len(data)
    def optional(value):
        return str(v.integer(value)) if value not in ('', None) else 'absent'
    source_ids = set()
    def native_provenance(value):
        if value:
            need(':' in value, 'native provenance grammar')
            source, record = value.rsplit(':', 1)
            provenance(tables, source, record, source_ids)
    provenance(tables, detail['provenance']['source'], detail['provenance']['record'], source_ids)
    image = manifest['image']
    cell('diffzilla/ordinary-data-view/dependencies/v1')
    for value in (image['id'], image['sha256']):
        cell(value)
    if 'post-link-patches' in manifest.get('required_features', {}):
        cell('ordinary-data-view-compiler-byte-basis-v1')
        cell(compiler_declaration_digest(tables))
    for value in (image['image_base'], image['image_size']):
        cell(value)
    canonical = dict(detail); canonical['dependency_digest'] = ''
    canonical['owner'] = {**detail['owner'], 'rva':str(number(detail['owner']['rva'])),
                          'logical_size':str(number(detail['owner']['logical_size']))}
    canonical['views'] = sorted([dict(symbol=r['symbol'], byte_offset=str(number(r['byte_offset'])),
                                    extent=None if r['extent'] is None else str(number(r['extent']))) for r in detail['views']], key=lambda r:r['symbol'])
    cell(json.dumps(canonical, sort_keys=True, separators=(',', ':'), ensure_ascii=False))
    for sid in sorted(ids):
        s = tables['symbols'][sid]
        for value in ('symbol', s['id'], s['name'], s.get('display_name', ''), s['contribution'], optional(s['rva']),
                      {'local':0, 'external':1}[s['binding']], {'data':0, 'function':1}[s['kind']], optional(s['size']),
                      s.get('type', ''), s.get('catalog', ''), s['provenance']):
            cell(value)
        native_provenance(s['provenance'])
        if s.get('absolute_value'): cell('absolute-symbol-v1'); cell(v.integer(s['absolute_value']))
    for rid in sorted(refs):
        r = tables['relocs'][rid]
        for value in ('reference', r['id'], r['contribution'], v.integer(r['source']), {'dir32':0, 'rel32':1}[r['kind']], r['target'],
                      v.integer(r['addend']), optional(r['observed_target']), {'accepted':0, 'unresolved':1, 'rejected':2}[r['state']], r['provenance']):
            cell(value)
        native_provenance(r['provenance'])
        if r.get('observed_absolute_value'): cell('absolute-observation-v1'); cell(v.integer(r['observed_absolute_value']))
    module_ids, section_ids = set(), set()
    for cid in sorted(contribs):
        c = tables['contribs'][cid]
        for value in ('contribution', c['id'], c['module'], c['section'], v.integer(c['rva']), v.integer(c['size']),
                      {'code':0, 'rodata':1, 'data':2, 'bss':3}[c['kind']], optional(c['alignment']), int(c['comdat'] == 'true'), c['provenance']):
            cell(value)
        native_provenance(c['provenance']); module_ids.add(c['module']); section_ids.add(c['section'])
    for mid in sorted(module_ids):
        m = tables['modules'][mid]
        for value in ('module', m['id'], m['name'], m['object_path'], m.get('file', '')):
            cell(value)
    for sid in sorted(section_ids):
        s = sections[sid]
        for value in ('section', s['id'], s['name'], v.integer(s['start']), v.integer(s['end'])):
            cell(value)
    entities = ids | refs | contribs | module_ids | section_ids
    evidence = [[r[k] for k in ('id', 'kind', 'entity', 'source', 'record', 'detail')] for r in tables['evidence'].values()
                if r['entity'] in entities and not r['kind'].startswith(('ordinary-data-view-v', 'function-owned-switch-storage-v',
                                                                       'function-owned-comparison-storage-v'))]
    aliases = [[r[k] for k in ('id', 'symbol', 'name', 'source', 'record')] for r in tables.get('aliases', {}).values() if r['symbol'] in entities]
    for row in evidence + aliases:
        provenance(tables, row[3], row[4], source_ids)
    sources = [[tables['sources'][sid][k] for k in ('id', 'label', 'sha256', 'records')] for sid in source_ids]
    for collection in (evidence, aliases, sources):
        cell(len(collection))
        for row in sorted(collection):
            cell(len(row))
            for value in row:
                cell(value)
    return frame.hexdigest()


def main():
    import argparse
    import importlib.util
    from pathlib import Path
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('project', 'export', 'image', 'unit'):
        parser.add_argument('--' + name, required=True, type=str if name == 'unit' else Path)
    args = parser.parse_args()
    def load(name):
        spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        return module
    common, fold = load('verify_export'), load('verify_fold_export')
    report, _ = fold.verify(common, args.project, args.export, args.image, args.unit)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
