"""Independent schema-2 comparison-object checks. No native exporter is invoked.

Expected sections, definitions and reference instances come from saved native
records. Package joins are checked against those expectations and raw COFF.
verify_export.py supplies the common PE/COFF readers and digest helpers.
"""

import collections
import math
import csv
import hashlib
import importlib.util
from pathlib import Path
import struct
import tomllib


def proof_digest(v, manifest, tables, group_id):
    g = tables['fold-groups'][group_id]
    members = {r['id'] for r in tables['fold-members'].values() if r['group'] == group_id}
    emissions = {r['id'] for r in tables['fold-emissions'].values() if r['member'] in members}
    choices = [r for r in tables['fold-choices'].values()
               if r['target_member'] in members or r['source'] in members | emissions]
    units = {tables['fold-emissions'][i]['unit'] for i in emissions} | {r['unit'] for r in choices}
    image = manifest['image']
    facts = [('fold-proof-v1', image['id'], image['sha256'], str(image['image_base']), str(image['image_size']))]
    if 'post-link-patches' in manifest.get('required_features', {}):
        basis = hashlib.sha256()
        declarations = sorted((row for row in tables['evidence'].values() if row['kind'] == 'post-link-patch-v1'),
                              key=lambda row: row['id'])
        if len(declarations) > 65536:
            raise ValueError('Fold compiler-patch digest limit exceeded')
        for row in declarations:
            cells = [row[field] for field in ('id', 'kind', 'entity', 'source', 'record', 'detail')]
            basis.update((str(len(cells)) + ';').encode('ascii'))
            for cell in cells:
                data = cell.encode('utf-8')
                basis.update((str(len(data)) + ':').encode('ascii')); basis.update(data)
        facts.append(('fold-compiler-byte-basis-v1', basis.hexdigest()))
    proofs, provenance = {g['evidence']}, {g['provenance']}

    def record(family, row):
        r = dict(row)
        for key in ('start', 'size'):
            if key in r:
                r[key] = str(v.integer(r[key]))
        if family == 'fold-groups':
            r['verification_digest'] = ''
        if family == 'fold-members' and r['declaration'] == 'verified':
            r['declaration'] = 'reviewed'
        facts.append(tuple(r.values()))

    record('fold-groups', g)
    for i in members:
        r = tables['fold-members'][i]
        record('fold-members', r)
        proofs.add(r['evidence']); provenance.add(r['provenance'])
    for i in emissions:
        r = tables['fold-emissions'][i]
        record('fold-emissions', r); provenance.add(r['provenance'])
    for i in units:
        r = tables['comparison-units'][i]
        record('comparison-units', r); provenance.add(r['provenance'])

    def number(value):
        return str(v.integer(value)) if value else ''

    def symbol(s):
        facts.append(('symbol', s['id'], s['name'], s['contribution'], number(s['rva']),
                      s['binding'], s['kind'], number(s['size']), s['type'], s['provenance']))
        if s.get('absolute_value'): facts.append(('absolute-symbol-v1', s['id'], str(v.integer(s['absolute_value']))))
        provenance.add(s['provenance'])
        if s['type']:
            t=tables['types'][s['type']]
            facts.append(('type',s['type'],'opaque',t.get('name',''),
                          str(t['size']) if 'size' in t else '',str(t['alignment']) if 'alignment' in t else '',t['bundle']))

    start, end = v.integer(g['start']), v.integer(g['start']) + v.integer(g['size'])
    symbol(tables['symbols'][g['body']])
    for s in tables['symbols'].values():
        if s['rva'] and v.integer(s['rva']) < end and (v.integer(s['rva']) >= start or s['size'] and v.integer(s['size']) > start - v.integer(s['rva'])):
            symbol(s)
    c = tables['contribs'][g['contribution']]
    facts.append(('allocation', c['id'], c['module'], c['section'], number(c['rva']), number(c['size']),
                  number(c['alignment']), c['comdat'], c['provenance']))
    provenance.add(c['provenance'])
    for other in tables['contribs'].values():
        if other['id'] != c['id'] and v.integer(other['rva']) < v.integer(c['rva']) + v.integer(c['size']) and v.integer(c['rva']) < v.integer(other['rva']) + v.integer(other['size']):
            facts.append(('allocation',other['id'],other['module'],other['section'],number(other['rva']),number(other['size']),
                          number(other['alignment']),other['comdat'],other['provenance']))
            provenance.add(other['provenance'])

    def address(target):
        s = tables['contribs'][target[7:]] if target.startswith('anchor:') else tables['symbols'].get(target)
        return v.integer(s['rva']) if s and s['rva'] else None

    for r in tables['relocs'].values():
        at = address(r['target'])
        destination = at + v.integer(r['addend']) if at is not None else None
        if (start <= v.integer(r['source']) < end or at is not None and start <= at < end
                or destination is not None and start <= destination < end):
            if r.get('observed_absolute_value'): facts.append(('absolute-observation-v1', r['id'], str(v.integer(r['observed_absolute_value']))))
            facts.append(('reference', r['id'], r['contribution'], number(r['source']), r['kind'],
                          r['target'], number(r['addend']), number(r['observed_target']),
                          str({'accepted': 0, 'unresolved': 1, 'rejected': 2}[r['state']]), r['provenance']))
            provenance.add(r['provenance'])
            if r['target'] and not r['target'].startswith('anchor:'):
                symbol(tables['symbols'][r['target']])
    for r in choices:
        record('fold-choices', r); proofs.add(r['evidence']); provenance.add(r['provenance'])
        m = tables['fold-members'][r['target_member']]; t = tables['fold-groups'][m['group']]
        facts.append(('logical-target', m['id'], m['group'], m['name'], m['binding'], m['scope'],
                      number(m['size']), number(t['start']), number(t['size'])))
    for r in tables['evidence'].values():
        if r['id'] in proofs:
            facts.append(tuple(r.values())); provenance.add(r['source'] + ':' + r['record'])
    sources = {p.rsplit(':', 1)[0] for p in provenance if ':' in p}
    for r in tables['sources'].values():
        if r['id'] in sources:
            facts.append(tuple(r.values()))
    frame = bytearray()
    for row in sorted(set(facts)):
        frame.extend((str(len(row)) + ';').encode())
        for cell in row:
            data = cell.encode('utf-8')
            frame.extend((str(len(data)) + ':').encode()); frame.extend(data)
    return v.sha256(frame)


def verify(v, project, export, image_path, selector):
    eq, require, n = v.equal, v.require, v.integer
    spec = importlib.util.spec_from_file_location("fold_x86", Path(__file__).with_name("fold_x86.py"))
    decoder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(decoder)
    spec = importlib.util.spec_from_file_location('verify_data_views', Path(__file__).with_name('verify_data_views.py'))
    data_views = importlib.util.module_from_spec(spec); spec.loader.exec_module(data_views)
    manifest = v.native_manifest(project)
    if set(manifest.get('required_features', {})) & {'ordinary-data-view','weak-externals','post-link-patches'}:
        data_views.native_guards(project)
    package = v.package_manifest(export)
    compiler = manifest.get('toolchain', {}).get('compiler')
    eq(package.get('compiler'), compiler if compiler in v.WATCOM_COMPILERS else None, 'Package compiler')
    require(manifest['schema_version'] in (1, 2, 3), 'Supported native schema')
    absolute_feature = manifest.get('required_features', {}).get('absolute-references')
    require(absolute_feature is None or type(absolute_feature) is int and absolute_feature == 1 and manifest['schema_version'] == 3, 'Supported absolute feature')
    # The optional parts a package uses follow from the tables it holds.
    replica_package = any(export.glob('replicated-*.csv'))
    # A package carries an adopted replicated policy only for a project with replicated definitions.
    require(not replica_package or 'replicated-definitions' in manifest.get('required_features', {}),
            'Replica tables only when native replicated definitions exist')
    spec=importlib.util.spec_from_file_location('verify_weak_externals',Path(__file__).with_name('verify_weak_externals.py'))
    weak_verifier=importlib.util.module_from_spec(spec);spec.loader.exec_module(weak_verifier)
    weak_rows,weak_projection_rows,ordinary_rows=weak_verifier.package_rows(v,export,package)
    weak_package = v.package_has(export, 'weak-externals-v1')
    classification_parts=list(export.glob('reference-source-classification-v1*.csv'))
    comparison_parts=list(export.glob('function-comparison-storage-v1*.csv'))
    require(package['export_mode'] in ('physical', 'unfolded'), 'Explicit export mode')
    eq(package['export_id'], v.export_digest(export), 'Complete package digest')
    spec = importlib.util.spec_from_file_location('verify_post_link', Path(__file__).with_name('verify_post_link.py'))
    post_link = importlib.util.module_from_spec(spec); spec.loader.exec_module(post_link)
    image_data = post_link.read_source(image_path) if 'post-link-patches' in manifest.get('required_features', {}) else image_path.read_bytes()
    image = v.Pe(image_data)
    for source, key, kind in ((manifest['image'], 'sha256', 'format'), (package, 'image_sha256', 'image_format')):
        eq(source[key], v.sha256(image_data), 'Pinned original image')
        eq(source['image_base'], image.base, 'Original image base')
        eq((source[kind], source['machine']), ('pe32', 'i386'), 'Image architecture')
    eq(manifest['image']['image_size'], image.size, 'Image extent')
    mapping_digest = v.project_digest(project, True)
    eq((package['project_id'], package['image_id'], package['mapping_digest']),
       (manifest['id'], manifest['image']['id'], mapping_digest), 'Native mapping/snapshot identity')
    tables = {f: v.unique(v.rows_at(project, f, True), 'id', f) for f in
              ('contribs', 'symbols', 'relocs', 'fold-groups', 'fold-members', 'comparison-units',
               'fold-emissions', 'fold-choices', 'evidence', 'aliases')}
    tables['types'] = {}
    for path in (project/'types').glob('*.toml'):
        for key,row in tomllib.loads(path.read_text(encoding='utf-8'))['types'].items():
            tables['types'][key]={**row,'bundle':path.relative_to(project).as_posix()}
    tables['sources'] = v.unique(v.fixed_rows(project / 'sources.csv'), 'id', 'sources') if (project / 'sources.csv').exists() else {}
    sections = v.unique(v.fixed_rows(project / 'sections.csv'), 'id', 'sections')
    image = post_link.compiler_image(v, manifest, package, tables, image)
    compiler_basis = bool(getattr(image, 'post_link_verified', False))
    spec = importlib.util.spec_from_file_location('verify_grouped_sections', Path(__file__).with_name('verify_grouped_sections.py'))
    grouped_sections = importlib.util.module_from_spec(spec); spec.loader.exec_module(grouped_sections)
    grouped_sections.check_marker(manifest, package)
    grouped = grouped_sections.grouped_names(manifest, tables['evidence'], tables['contribs'], sections)
    spec = importlib.util.spec_from_file_location('verify_switch_storage', Path(__file__).with_name('verify_switch_storage.py'))
    switch_verifier = importlib.util.module_from_spec(spec); spec.loader.exec_module(switch_verifier)
    v2 = switch_verifier.v2_verifier()
    data_views.validate_features(manifest, tables['evidence'], post_link=compiler_basis)
    has_v2 = v2.validate_features(v, manifest, tables['evidence'], post_link=compiler_basis)
    modules = {}
    for path in (project / 'modules').glob('*.toml'):
        row = tomllib.loads(path.read_text(encoding='utf-8'))
        modules[row['id']] = {**row, 'file':path.relative_to(project).as_posix()}
    tables['modules'] = modules
    weak_contracts=(weak_verifier.compiler_contracts(v,manifest,tables,image) if compiler_basis
                    else weak_verifier.Contracts(v,manifest,tables))
    require(weak_package==weak_contracts.enabled,'Weak tables exactly when native weak records exist')
    if weak_package:
        symbol_columns=['unit','id','name','display_name','kind','binding','rva','file_offset','size','module',
            'contribution','type','catalog','provenance','canonical_symbol','group','member','emission',
            'definition_section','definition_offset','absolute_value','weak_declaration']
        relocation_columns=['unit','id','reference','section','offset','kind','target_symbol','target_section','addend',
            'original_source','original_destination','original_addend','source_member','source_emission','choice','target_member',
            'object_path','object_sha256','target_symbol_index','provenance','original_absolute_destination','observed_absolute_value',
            'weak_declaration','weak_projection']
        relocation_columns.append('ordinary_override')
        for family,columns in (('symbols',symbol_columns),('relocations',relocation_columns)):
            for path in export.glob(family+'*.csv'):
                with path.open(encoding='utf-8',newline='') as stream:
                    eq(next(csv.reader(stream),None),columns,'Closed weak '+family+' header')
    view_claims = data_views.replay(v, manifest, tables, sections, image)
    spec=importlib.util.spec_from_file_location('verify_source_classification',Path(__file__).with_name('verify_source_classification.py'))
    source_verifier=importlib.util.module_from_spec(spec);spec.loader.exec_module(source_verifier)
    source_claims=source_verifier.classifications(v,manifest,tables,sections,image)
    source_rows=v.rows_at(export,'reference-source-classification-v1')
    for path in classification_parts:
        with path.open(encoding='utf-8',newline='') as stream:
            eq(next(csv.reader(stream),None),source_verifier.COLUMNS,'Exact source classification metadata header')
    require(bool(source_rows)==bool(classification_parts),'No empty source-classification table')
    expected_source=[]
    source_units={u['module'] for u in v.rows_at(export,'units')}
    for rid,claim in source_claims.items():
        ref=tables['relocs'][rid];source_contribution=tables['contribs'][ref['contribution']]
        target=tables['symbols'].get(ref['target']);target_contribution=tables['contribs'].get(target['contribution']) if target else None
        if source_contribution['module'] in source_units or target_contribution and target_contribution['module'] in source_units:
            expected_source.append((claim['evidence'],rid,'nul-terminated-ascii-row-byte-span',claim['source'],4,1,claim['view_symbol'],
                                    claim['view_rva'],claim['view_size'],claim['dependency_digest']))
    observed_source=[]
    for row in source_rows:
        eq(list(row),source_verifier.COLUMNS,'Closed source classification annotation schema')
        observed_source.append((row['evidence'],row['reference'],row['classification'],n(row['source']),n(row['candidate_size']),n(row['element_size']),
                                row['view_symbol'],n(row['view_rva']),n(row['view_size']),row['dependency_digest']))
    eq(sorted(observed_source),sorted(expected_source),'Exact independently replayed classification metadata; no emitted relocation/object')

    ctab, stab, rtab = tables['contribs'], tables['symbols'], tables['relocs']
    places = []
    if package.get('compiler'):
        at = lambda row: n(row['rva']) if row['rva'] else -1  # -1: no address.
        placed = sorted(stab.values(), key=lambda row: (not row['rva'], at(row), row['id']))
        places = [(at(row), row['name'], row['binding'], ctab[row['contribution']]['module'] if row['contribution'] else '') for row in placed]
        places += [(at(stab[row['symbol']]), row['name'], 'alias', '') for row in tables['aliases'].values()
                   if row['symbol'] in stab and stab[row['symbol']]['name'] != row['name']]
    # The order says which name comes first at an address. The order of the aliases says nothing.
    named = [(n(row['rva']) if row['rva'] else -1, row['name'], row['binding'], row['module']) for row in v.symbol_places(export)]
    eq(named[:len(named) - len([row for row in named if row[2] == 'alias'])], [row for row in places if row[2] != 'alias'], 'Symbol places')
    eq(sorted(named), sorted(places), 'Symbol places and observed names')
    leads = sorted((row['unit'], row['id'], n(stab[row['canonical_symbol']]['lead'])) for row in v.rows_at(export, 'symbols')
                   if n(row['definition_section']) and stab.get(row['canonical_symbol'], {}).get('lead'))
    eq(sorted((row['unit'], row['symbol'], n(row['lead'])) for row in v.symbol_leads(export)), leads, 'Symbol leads')
    replica_report = None
    if replica_package:
        # Objects keep every copy in its real module (D25); the policy tables are checked on their own.
        import verify_replicated_data as replicated_data
        from verify_replicated_package import ReplicaDeclarations, check_package_declarations
        native = replicated_data.Native(project)
        replica_report = check_package_declarations(
            ReplicaDeclarations(native, replicated_data.load_image(image_path, v.Pe, native.budget), package['export_mode']),
            export)
    groups, members, emissions = tables['fold-groups'], tables['fold-members'], tables['fold-emissions']
    expected_units = dict(tables['comparison-units']) if package['export_mode'] == 'unfolded' else {}
    for m in modules.values():
        if not any(u['module'] == m['id'] for u in expected_units.values()):
            expected_units[m['id']] = {**m, 'module': m['id'], 'translation_unit': '', 'source_view': ''}
    units = v.unique(v.rows_at(export, 'units'), 'id', 'package units')
    v.verify_units(export, units)
    require(set(units) <= set(expected_units), 'Every package unit has a native identity')
    eq(package['selected_unit_digest'], v.sha256(''.join(i + '\n' for i in sorted(units)).encode()), 'Unit selection digest')
    if package['export_scope'] == 'project' and package['comparison_unit_selection'] == 'all':
        # --all leaves out the module of a library alias: a library module with no allocations whose module-wide
        # weak declarations the link sees. A library module that defines an absolute symbol still exports.
        aliases = set()
        if weak_contracts.enabled:
            library = {i for i, m in modules.items() if m.get('origin') == 'library'}
            library -= {s['module'] for s in stab.values() if s.get('absolute_value') and s.get('module')}
            owners = {c['module'] for c in ctab.values()}
            aliases = {d['unit'] for d in weak_contracts.declarations.values()
                       if d['unit_kind'] == 'module' and d['unit'] not in owners and d['unit'] in library}
        eq(set(units), {i for i, u in expected_units.items() if u['module'] not in aliases}, 'Complete configured unit set')
    selected = v.unique(v.rows_at(export, 'selected-emissions'), 'id', 'selected emissions')
    eq(package['selected_emissions'], len(selected), 'Emission selection count')
    eq(package['selected_emission_digest'], v.sha256(''.join(i + '\n' for i in sorted(selected)).encode()), 'Emission selection digest')
    if package.get('emission_selection') == 'all':
        eq(set(selected), {i for i, e in emissions.items() if package['export_mode'] == 'unfolded'
                          and e['enabled'] == 'true' and e['unit'] in units}, 'Complete configured emission set')
    for i, row in selected.items():
        require(package['export_mode'] == 'unfolded' and i in emissions, 'Selected emission exists')
        e = emissions[i]
        require(e['enabled'] == 'true' and e['unit'] in units, 'Selected emission is enabled in a selected unit')
        eq(row, {key: e[key] for key in row}, 'Emission selection native metadata')
    for i, row in units.items():
        u = expected_units[i]
        for key in ('name', 'module', 'translation_unit', 'source_view'):
            eq(row[key], u[key], 'Unit identity ' + key)
        if row['status'] == 'exported':
            eq(row['object_path'], 'objects/' + u['object_path'], 'Native object path')
    matches = [i for i in units if i == selector]
    if not matches:
        matches = [i for i in units if units[i]['name'] == selector]
    if not matches:
        mids = [i for i in modules if i == selector or modules[i]['name'] == selector]
        matches = [i for i in units if units[i]['module'] in mids]
    eq(len(matches), 1, 'Select one comparison unit')
    uid = matches[0]; unit = units[uid]; u = expected_units[uid]
    eq(unit['status'], 'exported', 'Selected unit exported')
    for row in weak_rows+weak_projection_rows:
        require(row['unit'] in units and units[row['unit']]['status']=='exported','Weak provenance belongs to an exported selected unit')
    unit_weak=weak_contracts.unit(uid,u['module'],package['export_mode'])
    object_path = export / unit['object_path']; data = object_path.read_bytes(); coff = v.Coff(data); coff.check_layout({int(row['lead'], 0) for row in v.rows_at(export, 'symbol-lead-v1') if row['unit'] == uid})
    require(len(data) <= 64 * 1024 * 1024, 'Object size ceiling')

    def target_address(target):
        s = ctab[target[7:]] if target.startswith('anchor:') else stab[target]
        if s.get('absolute_value'): return n(s['absolute_value'])
        require(s['rva'] != '', 'Established canonical target RVA')
        return n(s['rva'])

    verified = set()
    def check_group(gid):
        if gid in verified:
            return
        g = groups[gid]; body = stab[g['body']]; c = ctab[g['contribution']]
        start, size = n(g['start']), n(g['size'])
        require(0 < size <= 65536 and n(body['size']) == size and n(body['rva']) == start, 'Positive established full-body extent')
        require(n(c['rva']) <= start and start + size <= n(c['rva']) + n(c['size']) and c['kind'] == 'code', 'Canonical fold allocation bounds')
        require(not any(o['id'] != c['id'] and n(o['rva']) < n(c['rva']) + n(c['size'])
                        and n(c['rva']) < n(o['rva']) + n(o['size']) for o in ctab.values()), 'Nonoverlapping canonical allocation')
        require(not any(s['id'] != g['body'] and s['rva'] and n(s['rva']) < start + size
                        and (n(s['rva']) >= start or s['size'] and n(s['size']) > start - n(s['rva']))
                        for s in stab.values()), 'No intersecting symbol dependency')
        eq(g['verification_digest'], proof_digest(v, manifest, tables, gid), 'Current independent fold dependency proof')
        evidence = tables['evidence'][g['evidence']]
        require(evidence['kind'] in ('fold-extent', 'fold-correspondence') and evidence['detail'], 'Explicit group correspondence review')
        for m in members.values():
            if m['group'] == gid and m['declaration'] != 'provisional':
                proof = tables['evidence'][m['evidence']]
                require(proof['kind'] == 'fold-correspondence' and proof['detail'], 'Distinct declaration correspondence review')
                require(n(m['size']) == size and m['name_evidence'] != 'unknown', 'Independent member extent/linkage')
        for r in rtab.values():
            if r['state'] != 'rejected' and n(r['source']) + 4 > start and n(r['source']) < start + size:
                require(r['state'] == 'accepted' and r['contribution'] == c['id'], 'Unresolved/unowned copied field')
                source = n(r['source'])
                require(start <= source and source + 4 <= start + size, 'Complete copied reference field')
                fixed = bool(stab.get(r['target'], {}).get('absolute_value'))
                original = struct.unpack('<I', getattr(image, 'raw_image', image).read(source, 4))[0]
                observed = original if fixed else v.observed_target(r['kind'], image.base, original, source)
                if fixed:
                    require(r['kind'] == 'dir32' and not r['observed_target'], 'Fixed copied reference contract')
                if r['observed_target']:
                    eq(observed, n(r['observed_target']), 'Independent copied raw observation')
                if r.get('observed_absolute_value'):
                    eq(original, n(r['observed_absolute_value']), 'Independent copied fixed raw observation')
                encoded = v.relocation_value(r['kind'], 0 if fixed else image.base,
                                             target_address(r['target']), n(r['addend']), source)
                eq(struct.unpack('<I', image.read(source, 4))[0], encoded, 'Independent copied compiler intent')
        decoder.check_body(image, start, size, list(rtab.values()),
                           {n(s['rva']) for s in stab.values() if s['kind'] == 'function' and s['rva']},
                           {s['id'] for s in stab.values() if s.get('absolute_value')})
        verified.add(gid)

    associated = [cu for cu in tables['comparison-units'].values() if cu['module'] == u['module']]
    owns_layout = package['export_mode'] == 'physical' or len(associated) <= 1
    if package['export_mode'] == 'unfolded' and len(associated) > 1:
        require(any(cu['object_path'] == modules[u['module']]['object_path'] for cu in associated), 'Canonical comparison TU exists')
        owns_layout = u['object_path'] == modules[u['module']]['object_path']
    switch_owners, internal_switch_tables = switch_verifier.reviewed_switch_storage(v, manifest, tables, sections, image, u['module'])
    expected_v2, expected_comparison = [], []
    if owns_layout:
        for fid, storage in switch_owners.items():
            for role, rva, size, symbol in storage['ranges']:
                row=(uid, storage['evidence'], fid, role, fid if role == 'executable' else symbol,
                     rva, size, storage['executable'], storage['owner_size'], storage['size'], storage['dependency_digest'])
                if storage.get('comparison_only'):
                    expected_comparison.append(row+('unproved',tuple(storage['indirect_calls'])))
                else:expected_v2.append(row)
    v2_rows = v.rows_at(export, 'function-storage-v2')
    for path in export.glob('function-storage-v2*.csv'):
        with path.open(encoding='utf-8', newline='') as stream:
            eq(next(csv.reader(stream), None), v2.V2_COLUMNS, 'Exact writer5 typed-range annotation header')
    require(bool(v2_rows)==v.package_has(export,'function-storage-v2'),'No empty typed storage table')
    for row in v2_rows:
        eq(list(row), v2.V2_COLUMNS, 'Exact writer5 typed-range annotation columns')
        require(row['unit'] in units, 'V2 annotation names a declared comparison unit')
    observed_v2 = [(r['unit'],r['evidence'],r['function'],r['role'],r['symbol'],n(r['rva']),n(r['size']),
                    n(r['executable_size']),n(r['owner_size']),n(r['comparison_size']),r['dependency_digest'])
                   for r in v2_rows if r['unit'] == uid]
    eq(sorted(observed_v2),sorted(expected_v2),'Exact independently derived writer5 typed-range annotations')
    comparison_rows=v.rows_at(export,'function-comparison-storage-v1')
    columns=v2.V2_COLUMNS+['index_domains','indirect_calls']
    for path in export.glob('function-comparison-storage-v1*.csv'):
        with path.open(encoding='utf-8',newline='') as stream:
            eq(next(csv.reader(stream),None),columns,'Exact writer6 comparison ownership columns')
    require(bool(comparison_rows)==bool(comparison_parts),'No empty comparison ownership table')
    observed_comparison=[]
    for row in comparison_rows:
        eq(list(row),columns,'Exact comparison ownership row schema')
        require(row['unit'] in units,'Comparison ownership annotation declares known unit')
        if row['unit']!=uid:continue
        calls=tuple(n(at) for at in row['indirect_calls'].split(';')) if row['indirect_calls'] else ()
        observed_comparison.append((row['unit'],row['evidence'],row['function'],row['role'],row['symbol'],n(row['rva']),n(row['size']),
            n(row['executable_size']),n(row['owner_size']),n(row['comparison_size']),row['dependency_digest'],row['index_domains'],calls))
    eq(sorted(observed_comparison),sorted(expected_comparison),'Exact independently derived comparison ownership and unproved sites')
    copies = {i: emissions[i] for i in selected if emissions[i]['unit'] == uid}
    cut = collections.defaultdict(dict)
    for e in copies.values():
        m = members[e['member']]; g = groups[m['group']]; check_group(g['id'])
        require(m['declaration'] == 'verified', 'Emission declaration verified')
        if m['binding'] == 'local':
            eq(m['scope'], u['translation_unit'], 'Local declaration scope')
    if owns_layout and package['export_mode'] == 'unfolded':
        active = {members[e['member']]['group'] for e in emissions.values() if e['enabled'] == 'true'
                  and (package['emission_selection'] == 'all' or e['id'] in selected)}
        for gid in active:
            g = groups[gid]
            if ctab[g['contribution']]['module'] == u['module']:
                check_group(gid)
                cut[g['contribution']][gid] = g
    layout, commons = {}, set()
    for c in ctab.values():
        if not owns_layout or c['module'] != u['module']:
            continue
        # The linker allocates COMMON storage, so the object has its symbols and no section.
        if c.get('common') == 'true':
            require(c['kind'] == 'bss' and c['comdat'] != 'true' and not cut[c['id']], 'COMMON allocation is plain BSS')
            commons.add(c['id'])
            continue
        at, end = n(c['rva']), n(c['rva']) + n(c['size'])
        def slice_to(stop):
            if stop > at:
                sid = c['id'] if at == n(c['rva']) and stop == end else f"slice:{c['id']}:{at}:{stop}"
                layout[sid] = (c, at, stop - at, None, None)
        spans = sorted((n(g['start']), n(g['size'])) for g in cut[c['id']].values())
        for span_start, span_size in spans:
            require(at <= span_start, 'Nonoverlapping fold spans')
            slice_to(span_start); at = span_start + span_size
        slice_to(end)
    for i, e in copies.items():
        m = members[e['member']]; g = groups[m['group']]
        layout['emission:' + i] = (ctab[g['contribution']], n(g['start']), n(g['size']), g, e)
    section_order = sorted(layout, key=lambda i: (layout[i][1], i))
    indices = {i: k for k, i in enumerate(section_order, 1)}
    eq([(s['index'], s['section'], s['type'], s['storage'], len(s['aux']))
        for s in coff.symbols[:len(layout)]],
       [(2 * k, k + 1, 0, 3, 1) for k in range(len(layout))],
       'Generated section slots precede explicit symbols')
    joins = v.unique([r for r in v.rows_at(export, 'contributions') if r['unit'] == uid], 'id', 'section origins')
    eq(set(joins), set(layout), 'Exact native-derived section origins')
    eq(len(coff.sections), len(layout), 'No unexplained sections or copies')
    flags = {'code': 0x60000020, 'rodata': 0x40000040, 'data': 0xc0000040, 'bss': 0xc0000080}
    for sid, (c, start, size, g, e) in layout.items():
        index = indices[sid]; sec = coff.sections[index - 1]; row = joins[sid]
        alignment = 1 if g or start != n(c['rva']) else n(c['alignment']) if c['alignment'] else 1
        # A reviewed grouped name replaces the logical section name.
        # A COMDAT contribution keeps its COMDAT flag, as in the plain export path.
        eq((sec['name'], sec['size'], sec['flags']), (grouped.get(c['id'], sections[c['section']]['name']), size,
           flags[c['kind']] | alignment.bit_length() << 20 | (0x1000 if c['comdat'] == 'true' else 0)),
           'Raw section storage/extent/alignment')
        expected = {'unit': uid, 'id': sid, 'module': c['module'], 'section': c['section'], 'kind': c['kind'],
                    'alignment': c['alignment'], 'object_path': unit['object_path'], 'canonical_contribution': c['id'],
                    'group': g['id'] if g else '', 'member': e['member'] if e else '',
                    'emission': e['id'] if e else '', 'verification_digest': g['verification_digest'] if g else ''}
        for key, value in expected.items():
            if key == 'alignment':
                eq(n(row[key]) if row[key] else None, n(value) if value else None, 'Numeric section origin alignment')
            else:
                eq(row[key], value, 'Section origin ' + key)
        for key, value in {'rva': start, 'size': size, 'emitted_alignment': alignment, 'object_section': index, 'raw_offset': sec['raw']}.items():
            eq(n(row[key]), value, 'Numeric section origin ' + key)

    def physical_slice(contribution, at, one_past=False):
        return next((sid for sid, (c, start, size, g, _) in layout.items() if not g and c['id'] == contribution
                     and start <= at and (at < start + size or one_past and at == start + size)), None)

    expected_symbols = {}
    def physical_symbol(i):
        if i in expected_symbols:
            return i
        if i.startswith('anchor:'):
            c = ctab[i[7:]]
            s = {'name': '__diffzilla_anchor_' + c['id'], 'kind': 'data', 'binding': 'external', 'rva': c['rva'], 'contribution': c['id']}
        else:
            s = stab[i]
        if s.get('absolute_value'):
            require(0 <= n(s['absolute_value']) <= 0xffffffff, 'Fixed symbol requires a 32-bit value')
        at = n(s['rva']) if s['rva'] else None
        sid = physical_slice(s['contribution'], at, not i.startswith('anchor:')) if at is not None else None
        require(sid is not None or s['binding'] != 'local', 'Local physical target is defined in the unit')
        if s['contribution'] in commons:
            c = ctab[s['contribution']]
            require(not i.startswith('anchor:') and s['kind'] == 'data' and s['size'] and not s.get('lead')
                    and n(c['rva']) <= at and at + n(s['size']) <= n(c['rva']) + n(c['size']), 'COMMON symbol is sized external data in its allocation')
        expected_symbols[i] = (s, sid, at, i, None, None)
        return i

    allocating = {c['module'] for c in ctab.values()}
    # Name of each library alias, and the lowest ID of its records: a weak declaration of a module with no allocations.
    alias_records = {}
    for d in weak_contracts.declarations.values():
        if d['unit_kind'] == 'module' and d['unit'] not in allocating:
            alias_records[d['name']] = min(alias_records.get(d['name'], d['id']), d['id'], key=lambda i: i.encode('utf-8'))
    expected_aliases = []
    def alias_symbol(r, rid):
        """The undefined external that a relocation with a library alias refers to, worked out from the project alone."""
        d = weak_contracts.declarations.get(r['alias'])
        require(d is not None and d['unit_kind'] == 'module' and d['unit'] not in allocating and d['fallback_kind'] == 'symbol'
                and d['fallback_id'] == r['target'], 'Relocation alias is a library alias of its target')
        i = 'alias:' + alias_records[d['name']]
        require(i not in stab, 'Generated alias identity collision')
        # It has the default's mapping facts, but its own name, and no definition even beside the default's.
        default = stab[r['target']]
        expected_symbols[i] = ({**default, 'name': d['name'], 'display_name': '', '_alias': d}, None, n(default['rva']),
                               r['target'], None, None)
        expected_aliases.append((uid, rid, r['id'], i, d['id'], d['name'], r['target'], default['name']))
        return i

    def logical_symbol(mid):
        m = members[mid]; g = groups[m['group']]; check_group(g['id'])
        require(m['declaration'] == 'verified', 'Routed declaration verified')
        matches = [e for e in copies.values() if e['member'] == mid]
        require(len(matches) <= 1, 'Unique local emitted target')
        if matches:
            return 'emission:' + matches[0]['id']
        require(m['binding'] == 'external', 'Local target has an emission in this TU')
        i = 'logical:' + mid
        expected_symbols[i] = ({**m, 'kind': 'function', 'display_name': m['declaration_key'], 'contribution': g['contribution']},
                               None, n(g['start']), g['body'], g, None)
        return i

    for i, e in copies.items():
        m = members[e['member']]; g = groups[m['group']]; sid = 'emission:' + i
        expected_symbols[sid] = ({**m, 'kind': 'function', 'display_name': m['declaration_key'], 'contribution': g['contribution']},
                                 sid, n(g['start']), g['body'], g, e)
    for i, s in stab.items():
        if owns_layout and s['contribution'] and ctab[s['contribution']]['module'] == u['module']:
            hidden = next((g for spans in cut.values() for g in spans.values()
                           if s['rva'] and n(g['start']) <= n(s['rva']) < n(g['start']) + n(g['size'])), None)
            if hidden:
                eq(i, hidden['body'], 'No unsupported symbol inside a removed physical span')
            elif i not in internal_switch_tables:
                physical_symbol(i)
    def defines_absolute(s):
        """Whether this object defines the absolute symbol s: s records the module of this unit."""
        return bool(owns_layout and s.get('absolute_value') and s.get('module') == u['module'])
    def defines_common(s):
        """Whether this object defines s as a COMMON symbol."""
        return bool(s['contribution'] in commons and not s.get('_alias'))
    for i, s in stab.items():
        if defines_absolute(s):
            physical_symbol(i)
    for r in rtab.values():
        if r['state'] == 'accepted' and r['target'].startswith('anchor:'):
            c = ctab[r['target'][7:]]
            if physical_slice(c['id'], n(c['rva'])):
                physical_symbol(r['target'])
    storage_cache={u['module']:(switch_owners,internal_switch_tables)}
    def weak_storage(module):
        if module not in storage_cache:
            storage_cache[module]=switch_verifier.reviewed_switch_storage(v,manifest,tables,sections,image,module)
        owners,internal=storage_cache[module]
        fields=set()
        for storage in owners.values():
            for table in storage['tables']:
                fields.update(table.get('dispatches',[]));fields.update(table.get('entries',[]))
            for entries in storage.get('entry_ids',{}).values():
                fields.update(entries)
            for role,start,size,_ in storage.get('ranges',[]):
                if role!='executable':
                    fields.update(r['id'] for r in rtab.values() if start<=n(r['source'])<start+size)
        return internal,fields
    active_groups = {members[e['member']]['group'] for e in emissions.values() if e['enabled'] == 'true' and (package['emission_selection'] == 'all' or e['id'] in selected)} if package['export_mode'] == 'unfolded' else set()
    expected_weak_rows=[];expected_weak_projections=[];applied_weak={}
    expected_ordinary=[];applied_ordinary={}
    weak_fallbacks={}
    for d in unit_weak:
        weak_contracts.validate_fallback(d,sections,image)
        if d['fallback_kind']=='member':
            fallback=logical_symbol(d['fallback_id'])
        else:
            original=stab[d['fallback_id']]
            if original['contribution']:
                internal,_=weak_storage(ctab[original['contribution']]['module'])
                require(d['fallback_id'] not in internal,'Weak fallback is not function-owned internal storage')
            require(not any(n(groups[gid]['start'])<=d['fallback_rva']<n(groups[gid]['start'])+n(groups[gid]['size']) for gid in active_groups),
                    'Folded weak fallback needs exact member identity')
            fallback=physical_symbol(d['fallback_id'])
        wid='weak:'+d['id']
        require(wid not in stab and wid not in expected_symbols,'Weak derived identity collision')
        expected_symbols[wid]=({'id':wid,'name':d['name'],'kind':d['kind'],'binding':'external','contribution':'',
                               'provenance':d['provenance'],'_weak':d},None,None,'',None,None)
        weak_fallbacks[d['id']]=fallback
        expected_weak_rows.append(dict(zip(weak_verifier.DECL_COLUMNS,
            (uid,d['id'],wid,d['name'],fallback,str(d['search']),d['unit_kind'],d['unit'],
             d['fallback_kind'],d['fallback_id'],d['provenance']))))
    eq(sorted(tuple(row[k] for k in weak_verifier.DECL_COLUMNS) for row in weak_rows if row['unit']==uid),
       sorted(tuple(row[k] for k in weak_verifier.DECL_COLUMNS) for row in expected_weak_rows),
       'Complete source-derived weak declaration set and fallback joins (including unused)')
    refs = collections.defaultdict(list)
    for sid, (c, start, size, g, e) in layout.items():
        for r in rtab.values():
            if r['state'] != 'accepted' or not start <= n(r['source']) < start + size:
                continue
            require(n(r['source']) + 4 <= start + size, 'Field does not cross a section boundary')
            choices = []
            if package['export_mode'] == 'unfolded':
                for ch in tables['fold-choices'].values():
                    if ch['unit'] != uid or ch['reference'] != r['id']:
                        continue
                    rank = 2 if e and ch['context'] == 'emission' and ch['source'] == e['id'] else (
                        1 if e and ch['context'] == 'member' and ch['source'] == e['member'] else (
                        0 if not e and ch['context'] == 'canonical' else -1))
                    if rank >= 0:
                        choices.append((rank, ch))
            require(len({(rank, ch['source']) for rank, ch in choices}) == len(choices), 'No contradictory same-scope choice')
            ch = max(choices, key=lambda item: item[0])[1] if choices else None
            destination = target_address(r['target']) + n(r['addend'])
            require(0 <= destination <= 0xffffffff, 'Canonical intended RVA range')
            tid, tsid, addend = '', '', n(r['addend'])
            rid = 'copy:' + e['id'] + ':' + r['id'] if e else r['id']
            fixed = bool(stab.get(r["target"], {}).get("absolute_value"))
            projection=weak_contracts.projection(uid,r['id'],e)
            ordinary=weak_contracts.ordinary_override(uid,r['id'],e)
            if r.get('alias'):
                require(not projection and not ch and r['target'] not in internal_switch_tables,
                        'No other record decides the symbol of a relocation with an alias')
            if projection:
                d=weak_contracts.declarations[projection['declaration']]
                _,protected=weak_storage(ctab[r['contribution']]['module'])
                require(r['id'] not in protected,'Weak projection cannot replace a closed storage field')
                require(not fixed and (not ch or d['fallback_kind']=='member' and d['fallback_id']==ch['target_member']),
                        'Weak fallback agrees with effective logical choice')
                if ch:
                    target_group=groups[members[ch['target_member']]['group']]
                    lower,upper=n(target_group['start']),n(target_group['start'])+n(target_group['size'])
                    require(lower<=target_address(r['target'])<upper or lower<=destination<upper,
                            'Logical weak choice still describes the original target group')
                require(not (e and r['kind']=='rel32' and start<=destination<start+size and image.read(n(r['source'])-1,1)!=b'\xe8'),
                        'Internal copied branch retains section target')
                tid='weak:'+d['id'];addend=projection['addend']
            elif ch:
                require(not fixed, "Fixed reference cannot select a folded image target")
                m = members[ch['target_member']]; tg = groups[m['group']]
                anchor = target_address(r['target'])
                require(n(tg['start']) <= anchor < n(tg['start']) + n(tg['size']) or
                        n(tg['start']) <= destination < n(tg['start']) + n(tg['size']), 'Choice describes original target group')
                tid = logical_symbol(m['id']); addend = destination - n(tg['start'])
            elif e and r['kind'] == 'rel32' and start <= destination < start + size and image.read(n(r['source']) - 1, 1) != b'\xe8':
                tsid, addend = sid, destination - start
            else:
                require(fixed or not any(r['target'] == groups[i]['body'] or n(groups[i]['start']) <= destination < n(groups[i]['start']) + n(groups[i]['size']) for i in active_groups), 'Folded target has a source-context choice')
                if r['target'] in internal_switch_tables:
                    owner = internal_switch_tables[r['target']]
                    tid = physical_symbol(owner); addend = destination - n(stab[owner]['rva'])
                else:
                    tid = alias_symbol(r, rid) if r.get('alias') else physical_symbol(r['target'])
            original = struct.unpack('<I', getattr(image, 'raw_image', image).read(n(r['source']), 4))[0]
            compiler = struct.unpack('<I', image.read(n(r['source']), 4))[0]
            fixed = bool(stab.get(r['target'], {}).get('absolute_value'))
            observed = original if fixed else v.observed_target(r['kind'], image.base, original, n(r['source']))
            if fixed:
                require(r['kind'] == 'dir32' and not r['observed_target'], 'Fixed references require DIR32 and fixed observations')
                if r.get('observed_absolute_value'): eq(n(r['observed_absolute_value']), original, 'Immutable fixed observation')
                eq(compiler, destination, 'Fixed compiler field matches intended destination')
            if r['observed_target']:
                eq(n(r['observed_target']), observed, 'Immutable observed target matches input bytes')
            if e or ch or projection or ordinary:
                if not compiler_basis:
                    eq(observed, destination, 'Independent original relocation arithmetic before cloning/routing')
                else:
                    encoded = v.relocation_value(r['kind'], 0 if fixed else image.base, target_address(r['target']), n(r['addend']), n(r['source']))
                    eq(compiler, encoded, 'Independent compiler relocation arithmetic before cloning/routing')
            elif compiler_basis and image.patched(n(r['source']), 4):
                encoded = v.relocation_value(r['kind'], 0 if fixed else image.base, target_address(r['target']), n(r['addend']), n(r['source']))
                eq(compiler, encoded, 'Patched ordinary field preserves canonical compiler intent')
            require(-0x80000000 <= addend <= 0x7fffffff, 'Signed emitted addend')
            refs[sid].append((rid, r, e, ch, tid, tsid, addend, destination))
            if projection:
                applied_weak[rid]=projection
                expected_weak_projections.append(dict(zip(weak_verifier.PROJECTION_COLUMNS,
                    (uid,projection['id'],rid,r['id'],projection['declaration'],projection['context'],
                     projection['source'],str(projection['addend']),projection['provenance']))))
            if ordinary:
                applied_ordinary[rid]=ordinary
                expected_ordinary.append(dict(zip(weak_verifier.ORDINARY_COLUMNS,
                    (uid,ordinary['id'],rid,r['id'],ordinary['unit_kind'],ordinary['unit'],
                     ordinary['context'],ordinary['source'],ordinary['provenance']))))

    for vid, claim in view_claims.items():
        if vid in expected_symbols:
            physical_symbol(claim['owner'])

    eq(sorted(tuple(row[k] for k in weak_verifier.PROJECTION_COLUMNS) for row in weak_projection_rows if row['unit']==uid),
       sorted(tuple(row[k] for k in weak_verifier.PROJECTION_COLUMNS) for row in expected_weak_projections),
       'Exact effective source-context weak projections')
    eq(sorted(tuple(row[k] for k in weak_verifier.ORDINARY_COLUMNS) for row in ordinary_rows if row['unit']==uid),
       sorted(tuple(row[k] for k in weak_verifier.ORDINARY_COLUMNS) for row in expected_ordinary),
       'Exact effective source-context ordinary overrides')
    if unit_weak:
        counts=collections.Counter(s[0]['name'] for s in expected_symbols.values())
        require(all(counts[d['name']]==1 for d in unit_weak),'Weak raw names do not collide with ordinary declarations')
    alias_columns = v.ALIAS_HEADER
    eq(sorted(tuple(row[k] for k in alias_columns) for row in v.reference_aliases(export) if row['unit'] == uid),
       sorted(expected_aliases), 'Exact relocation aliases')
    alias_names = {row[5] for row in expected_aliases}
    if alias_names:
        counts = collections.Counter(s[0]['name'] for s in expected_symbols.values())
        require(all(counts[name] == 1 for name in alias_names), 'Alias names do not collide in the object')
        common_rows = {(row['unit'], row['symbol']) for row in v.common_symbols(export)}
        require(not any(row['name'] in alias_names and row['binding'] == 'external'
                        and (n(row['definition_section']) or (row['unit'], row['id']) in common_rows or row['absolute_value'] and row['module'])
                        for row in v.rows_at(export, 'symbols')), 'No object of the package defines an alias name')
    details = v.unique([r for r in v.rows_at(export, 'symbols') if r['unit'] == uid], 'id', 'definition origins')
    rawjoins = v.unique([r for r in v.rows_at(export, 'object-symbols') if r['unit'] == uid], 'symbol', 'symbol indices')
    eq(set(details), set(expected_symbols), 'Complete expected definitions/dependencies')
    eq(set(rawjoins), set(expected_symbols), 'Complete raw primary joins')
    data_views.verify_transport(v, export, package, units, uid, coff, view_claims, rawjoins)
    # The source-derived address also orders undefined dependencies; their raw
    # COFF value is zero and must not be used as an original address.
    # COMMON definitions go last, by descending address: LINK allocates them from the last to the first.
    symbol_order = sorted((i for i in expected_symbols if not defines_common(expected_symbols[i][0])),
                          key=lambda i: (expected_symbols[i][2] is None,
                          expected_symbols[i][2] if expected_symbols[i][2] is not None else 0, i))
    symbol_order += sorted((i for i in expected_symbols if defines_common(expected_symbols[i][0])),
                           key=lambda i: -expected_symbols[i][2])
    expected_common = [(uid, i, c['section'], grouped.get(c['id'], sections[c['section']]['name']), n(c['rva']), n(c['size']))
                       for i, s in expected_symbols.items() if defines_common(s[0]) for c in [ctab[s[0]['contribution']]]]
    common_rows = v.common_symbols(export)
    eq(sorted((row['unit'], row['symbol'], row['section'], row['section_name'], n(row['allocation_rva']), n(row['allocation_size']))
              for row in common_rows if row['unit'] == uid), sorted(expected_common), 'Exact COMMON allocations')
    raw_indices = {}; cursor = 2 * len(layout)
    for i in symbol_order:
        s, sid, at, canonical, g, e = expected_symbols[i]
        size = n(s['size']) if s.get('size') else None
        auxiliary = bool(sid and s['kind'] == 'function' and s['binding'] == 'external' and size)
        raw_indices[i] = cursor; cursor += 1 + auxiliary + bool(s.get('_weak'))
    eq(coff.symbol_count, cursor, 'Exact auxiliary slot count')
    eq(len(coff.symbols), len(layout) + len(expected_symbols), 'Exact primary count')
    next_functions = {}; following = 0
    for i in reversed(symbol_order):
        s, sid, at, canonical, g, e = expected_symbols[i]
        if sid and s['kind'] == 'function' and s['binding'] == 'external':
            next_functions[i] = following
            following = raw_indices[i]
    for i in symbol_order:
        s, sid, at, canonical, g, e = expected_symbols[i]
        index = indices[sid] if sid else 0; offset = at - layout[sid][1] if sid else 0
        # An absolute definition has COFF section -1 and its value; the package lists it with section 0.
        defined_absolute = defines_absolute(s)
        if defined_absolute:
            offset = n(s['absolute_value'])
        # A COMMON definition has section 0 and its size as the value.
        if defines_common(s):
            offset = n(s['size'])
        raw = coff.by_index[raw_indices[i]]; detail, join = details[i], rawjoins[i]
        size = n(s['size']) if s.get('size') else None
        auxiliary = bool(sid and s['kind'] == 'function' and s['binding'] == 'external' and size)
        eq((raw['name'], raw['section'], raw['value'], raw['type'], raw['storage'], len(raw['aux'])),
           (s['name'], -1 if defined_absolute else index, offset, 0x20 if s['kind'] == 'function' else 0, 105 if s.get('_weak') else 3 if s['binding'] == 'local' else 2, int(auxiliary or bool(s.get('_weak')))), 'Raw definition linkage/extent slots')
        if s.get('_weak'):
            d=s['_weak']
            eq(struct.unpack('<II10s',raw['aux'][0]),(raw_indices[weak_fallbacks[d['id']]],d['search'],b'\0'*10),
               'Exact weak fallback raw primary index/search/reserved auxiliary')
        if auxiliary:
            comparison_size = switch_owners[i]['size'] if i in switch_owners else size
            require(0 < comparison_size <= layout[sid][2] - offset, 'Established function comparison extent fits section')
            eq(struct.unpack('<IIIIH', raw['aux'][0]), (0, comparison_size, 0, next_functions[i], 0), 'Function auxiliary size/next primary index')
        eq((join['role'], join['object_sha256'], n(join['symbol_index']), n(join['section_index']), n(join['offset'])),
           ('reference', unit['sha256'], raw_indices[i], index, offset), 'Exact raw symbol join')
        expected = {'unit': uid, 'id': i, 'name': s['name'], 'display_name': s.get('display_name', ''),
                    'kind': s['kind'], 'binding': s['binding'], 'contribution': s['contribution'],
                    'module': ctab[s['contribution']]['module'] if s['contribution'] else s['module'] if defined_absolute else '',
                    'type': s.get('type', ''), 'catalog': s.get('catalog', ''), 'provenance': s.get('provenance', ''),
                    'canonical_symbol': canonical, 'group': g['id'] if g else '', 'member': s['id'] if g else '', 'emission': e['id'] if e else ''}
        for key, value in expected.items():
            eq(detail[key], value, 'Export symbol ' + key)
        fixed = s.get('absolute_value', '')
        eq(n(detail['absolute_value']) if detail['absolute_value'] else None, n(fixed) if fixed else None, 'Fixed symbol provenance')
        if fixed:
            require(not s['rva'] and not s['contribution'] and not s.get('size') and s['binding'] == 'external' and s['kind'] == 'data', 'Fixed symbol owns no storage')
        if weak_package: eq(detail['weak_declaration'],s['_weak']['id'] if s.get('_weak') else '', 'Weak symbol declaration identity')
        for key, value in {'rva': at, 'file_offset': image.file_offset(at) if at is not None else None, 'size': size,
                           'definition_section': index, 'definition_offset': offset}.items():
            eq(n(detail[key]) if detail[key] else None, value, 'Export symbol ' + key)

    relocation_joins = v.unique([r for r in v.rows_at(export, 'relocations') if r['unit'] == uid], 'id', 'reference origins')
    eq(set(relocation_joins), {r[0] for local in refs.values() for r in local}, 'Complete source-context reference set')
    initialized = relocations = matching = bss_size = bss_sections = reproduced = differing = 0
    kinds = collections.Counter(); differences = []
    for sid, (c, start, size, g, e) in layout.items():
        sec = coff.sections[indices[sid] - 1]; local = sorted(refs[sid], key=lambda r: n(r[1]['source']))
        eq(sec['nreloc'], len(local), 'Exact per-copy relocation coverage')
        if c['kind'] == 'bss':
            bss_size += size; bss_sections += 1
            for rva, _, raw, rawsize in [(0, image.header_size, 0, image.header_size), *image.sections]:
                lower, upper = max(start, rva), min(start + size, rva + rawsize)
                if lower < upper:
                    for begin in range(lower, upper, 65536):
                        require(not any(image.read(begin, min(65536, upper - begin))), 'Compiler BSS backing is zero')
            continue
        payload, original = coff.payload(sec), image.read(start, size); cursor = 0; changed = False
        for k, (rid, r, source, ch, tid, tsid, addend, destination) in enumerate(local):
            offset = n(r['source']) - start; row = relocation_joins[rid]
            require(cursor <= offset, 'Nonoverlapping fields')
            eq(payload[cursor:offset], original[cursor:offset], 'Original non-relocation bytes preserved')
            target_index = (indices[tsid] - 1) * 2 if tsid else raw_indices[tid]
            eq(coff.unpack('<IIH', sec['relocs'] + k * 10), (offset, target_index, {'dir32': 6, 'rel32': 0x14}[r['kind']]), 'Raw relocation source/type/target index')
            require(target_index in coff.by_index, 'Relocation references a primary symbol')
            eq(struct.unpack_from('<i', payload, offset)[0], addend, 'Raw signed relocation addend')
            fixed = bool(stab.get(r['target'], {}).get('absolute_value'))
            target_rva = (n(expected_symbols[tid][0]['absolute_value']) if fixed else layout[tsid][1] if tsid else expected_symbols[tid][2])
            if rid in applied_weak: target_rva=weak_contracts.declarations[applied_weak[rid]['declaration']]['fallback_rva']
            eq(target_rva + addend, destination, 'Emitted target reconstitutes canonical intent')
            value = v.relocation_value(r['kind'], 0 if fixed else image.base, target_rva, addend, n(r['source']))
            matches_image = value == struct.unpack_from('<I', original, offset)[0]
            changed |= not matches_image; matching += matches_image
            if not matches_image:
                differences.append({'reference_id': r['id'], 'kind': r['kind'], 'source_rva': hex(n(r['source'])),
                                    'target_symbol_id': r['target'], 'target_name': stab[r['target']]['name'] if not r['target'].startswith('anchor:') else '',
                                    'addend': n(r['addend']), 'intended_target_rva': hex(destination),
                                    'observed_target_rva': hex(v.observed_target(r['kind'],image.base,struct.unpack_from('<I',original,offset)[0],n(r['source'])))})
            expected = {'unit': uid, 'id': rid, 'reference': r['id'], 'section': sid, 'kind': r['kind'],
                        'target_symbol': tid, 'target_section': tsid, 'source_member': source['member'] if source else '',
                        'source_emission': source['id'] if source else '', 'choice': ch['id'] if ch else '',
                        'target_member': ch['target_member'] if ch else '', 'object_path': unit['object_path'],
                        'object_sha256': unit['sha256'], 'provenance': r['provenance']}
            for key, value in expected.items():
                eq(row[key], value, 'Reference origin ' + key)
            if weak_package:
                p=applied_weak.get(rid)
                eq((row['weak_declaration'],row['weak_projection']),(p['declaration'],p['id']) if p else ('',''),
                   'Projected/native reference joins')
                ordinary=applied_ordinary.get(rid)
                eq(row['ordinary_override'],ordinary['id'] if ordinary else '', 'Ordinary/native reference join')
            eq(row['original_destination'] == '', fixed, 'Destination address domain')
            eq(n(row['original_absolute_destination']) if row['original_absolute_destination'] else None, destination if fixed else None, 'Fixed destination provenance')
            observed_fixed = r.get('observed_absolute_value', '')
            eq(n(row['observed_absolute_value']) if row['observed_absolute_value'] else None, n(observed_fixed) if observed_fixed else None, 'Fixed observation provenance')
            for key, value in {'offset': offset, 'addend': addend, 'original_source': n(r['source']), **({} if fixed else {'original_destination': destination}),
                               'original_addend': n(r['addend']), 'target_symbol_index': target_index}.items():
                eq(n(row[key]), value, 'Numeric reference origin ' + key)
            cursor = offset + 4; relocations += 1; kinds[r['kind']] += 1
        eq(payload[cursor:], original[cursor:], 'Original non-relocation bytes preserved (trailing)')
        initialized += size; reproduced += not changed; differing += changed
    differences.sort(key=lambda r: (n(r['source_rva']), r['reference_id']))
    return {'verification_version': 5 if weak_package else 4, 'verification_scope': 'native', 'status': 'passed',
            'byte_basis': 'compiler-preimage-v1' if getattr(image, 'post_link_verified', False) else 'raw-image',
            **({'post_link_patch_set_sha256': image.post_link_patch_set_sha256} if getattr(image, 'post_link_verified', False) else {}),
            'module': u['name'], 'module_id': u['module'], 'comparison_unit': uid,
            'project_id': manifest['id'], 'mapping_digest': package['mapping_digest'], 'image_sha256': package['image_sha256'],
            'export_id': package['export_id'], 'object_sha256': unit['sha256'],
            'checks': ['raw_coff_layout', 'all_relocation_types_targets_addends', 'native_derived_copy_completeness', 'independent_dependency_proofs', 'original_image_bytes',
                       'function_auxiliary_sizes_primary_indices', 'contextual_routing', 'original_arithmetic', 'emitted_addends', 'bounded_origins'] + (['ordinary_data_view_native_dependencies_table'] if view_claims else []),
            'counts': {'sections': len(layout),
                       'ordinary_data_views': sum(vid in expected_symbols for vid in view_claims),
                       'defined_nonowning_views': sum(vid in expected_symbols and expected_symbols[vid][1] is not None for vid in view_claims),
                       # An absolute definition has no section but is a definition of this object.
                       'owned_definitions': sum((s[1] is not None or defines_absolute(s[0]) or defines_common(s[0])) and sid not in view_claims
                                                for sid, s in expected_symbols.items()),
                       'undefined_symbols': sum(s[1] is None and not defines_absolute(s[0]) and not defines_common(s[0])
                                                for s in expected_symbols.values()),
                       'raw_symbol_records': coff.symbol_count,
                       **({'relocation_aliases': len(expected_aliases)} if expected_aliases else {}),
                       'emissions': len(copies), 'relocations': relocations, 'relocation_kinds': dict(kinds), 'initialized_bytes': initialized,
                       'bss_sections': bss_sections, 'bss_size': bss_size, 'bindings_matching_image': matching,
                       'bindings_differing_from_image': len(differences), 'observed_targets_verified': relocations,
                       'initialized_sections_reproducing_image': reproduced, 'initialized_sections_with_intentional_differences': differing},
            **({'replicated_definitions': replica_report} if replica_report else {}),
            **({'weak_contracts':{'declarations':len(expected_weak_rows),'projected_references':len(expected_weak_projections),
                                 'ordinary_overrides':len(expected_ordinary),
                                 'link_resolution':'not_run'}} if weak_package else {}),
            'binding_differences': {'total': len(differences), 'sample_limit': 20, 'sample': differences[:20]}}, object_path
