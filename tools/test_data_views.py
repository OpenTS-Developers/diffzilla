"""Focused offline tests; run with python -I tools/test_data_views.py.

Synthetic PE/native fixtures are authored here, never imported from data inputs.
Optional fixtures come from the environment, and their tests skip when it doesn't name them:
  DIFFZILLA_DATA_VIEW_FIXTURES  folder holding synthetic-fixtures/
"""
import copy
import csv
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest

HERE = Path(__file__).resolve().parent

def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + '.py'))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module

views = load('verify_data_views')
v = load('verify_export')


def fixture(offset=4, extent=None, storage='data'):
    manifest = {'schema_version': 3, 'required_features': {'ordinary-data-view': 1},
                'image': {'id': 'image', 'sha256': 'a' * 64, 'image_base': 0x400000, 'image_size': 0x3000}}
    def symbol(sid, rva, size):
        return dict(id=sid, name='_' + sid, display_name='', contribution='allocation', rva=hex(rva), size='' if size is None else hex(size),
                    kind='data', binding='external', type='', catalog='', provenance='')
    tables = dict(symbols={'owner': symbol('owner', 0x1000, 16), 'view': symbol('view', 0x1000 + offset, extent)}, relocs={}, aliases={}, sources={},
                  evidence={}, modules={'module': dict(id='module', name='module', object_path='module.obj')}, **{'fold-groups': {}})
    tables['contribs'] = {'allocation': dict(id='allocation', module='module', section='section', kind=storage, rva='0x1000', size='0x10',
                                           alignment='0x4', comdat='false', provenance='')}
    sections = {'section': dict(id='section', name='.data' if storage != 'bss' else '.bss', start='0x1000', end='0x2000')}
    detail = dict(contract=views.KIND, version=1, image_sha256=manifest['image']['sha256'], provenance=dict(source='review',record='1'),
                  owner=dict(symbol='owner', contribution='allocation', rva='0x1000', logical_size='0x10'),
                  views=[dict(symbol='view', byte_offset=hex(offset), extent=None if extent is None else hex(extent))], dependency_digest='0' * 64)
    tables['sources']['review'] = dict(id='review',label='self-authored-fixture',sha256='c'*64,records='1')
    evidence = dict(id='proof', kind=views.KIND, entity='owner', source='review', record='1', detail='')
    tables['evidence']['proof'] = evidence
    return manifest, tables, sections, detail


def seal(manifest, tables, sections, detail):
    detail['dependency_digest'] = views.dependency(v, manifest, tables, sections, detail)
    tables['evidence']['proof']['detail'] = json.dumps(detail, separators=(',', ':'))
    return views.replay(v, manifest, tables, sections)


def relation():
    return dict(evidence='proof', owner='owner', view='view', owner_rva='0x1000', view_rva='0x1004',
                owner_size='0x10', byte_offset='0x4', extent=None, dependency_digest='a' * 64)


def coff_bytes():
    raw = 20 + 40
    data = bytearray(b'\0' * raw)
    data.extend(bytes(range(16)))
    pointer = v.align4(len(data)); data.extend(bytes(pointer - len(data)))
    def primary(name, value, section, storage, aux=0):
        return name.encode().ljust(8, b'\0') + struct.pack('<IhHBB', value, section, 0, storage, aux)
    data.extend(primary('.data', 0, 1, 3, 1))
    data.extend(struct.pack('<IHHIhBBH', 16, 0, 0, 0, 0, 0, 0, 0))
    data.extend(primary('_owner', 0, 1, 2))
    data.extend(primary('_view', 4, 1, 2))
    data.extend(struct.pack('<I', 4))
    struct.pack_into('<HHIIIHH', data, 0, 0x14c, 1, 0, pointer, 4, 0, 0)
    struct.pack_into('<8sIIIIIIHHI', data, 20, b'.data', 0, 0, 16, raw, 0, 0, 0, 0, 0xc0000040)
    return bytes(data)


class NativeTests(unittest.TestCase):
    def test_known_unknown_same_address_bss(self):
        for offset, extent, storage in [(4, None, 'data'), (0, 4, 'rodata'), (4, 4, 'bss')]:
            with self.subTest(offset=offset, extent=extent, storage=storage):
                m, t, s, d = fixture(offset, extent, storage)
                claims = seal(m, t, s, d)
                self.assertEqual(claims['view']['extent'], extent)
                self.assertEqual(len(t['contribs']), 1)

    def test_geometry_failures(self):
        for mutate in [lambda m,t,s,d: d['views'][0].update(byte_offset='0x10'),
                       lambda m,t,s,d: d['views'][0].update(extent='0x1'),
                       lambda m,t,s,d: t['symbols']['view'].update(kind='function'),
                       lambda m,t,s,d: t['contribs']['allocation'].update(kind='code'),
                       lambda m,t,s,d: t['symbols']['owner'].update(size=''),
                       lambda m,t,s,d: d['views'].append(dict(d['views'][0])),
                       lambda m,t,s,d: t['symbols'].update(extra={**t['symbols']['view'], 'id':'extra'}),
                       lambda m,t,s,d: d['views'][0].update(symbol='owner')]:
            with self.subTest(mutate=mutate):
                m,t,s,d = fixture(); mutate(m,t,s,d)
                with self.assertRaises((ValueError, KeyError)):
                    seal(m,t,s,d)

    def test_dependency_freshness_and_unrelated_compatibility(self):
        m,t,s,d = fixture(); seal(m,t,s,d)
        original = d['dependency_digest']
        t['sources']['new-proof'] = dict(id='new-proof',label='fixture',sha256='b'*64,records='1')
        t['modules']['unrelated'] = dict(id='unrelated', name='other', object_path='other.obj')
        self.assertEqual(views.dependency(v,m,t,s,d), original)
        for key,value in [('name','renamed'), ('binding','local'), ('provenance','new-proof:1'), ('size','0x3')]:
            saved = t['symbols']['view'][key]; t['symbols']['view'][key] = value
            self.assertNotEqual(views.dependency(v,m,t,s,d), original)
            t['symbols']['view'][key] = saved
        t['relocs']['new'] = dict(id='new', contribution='allocation', source='0x1008', kind='dir32', target='view', addend='0',
                                 observed_target='', state='unresolved', provenance='')
        self.assertNotEqual(views.dependency(v,m,t,s,d), original)
        with self.assertRaises(ValueError):
            views.replay(v,m,t,s)

    def test_own_review_source_is_freshness_dependency(self):
        m,t,s,d = fixture(); seal(m,t,s,d)
        for key,value in [('sha256','d'*64), ('label','changed-review-input'), ('records','2')]:
            with self.subTest(key=key):
                previous=t['sources']['review'][key];t['sources']['review'][key]=value
                with self.assertRaises(ValueError):views.replay(v,m,t,s)
                t['sources']['review'][key]=previous
        t['evidence']['proof']['record']='2'
        with self.assertRaises(ValueError):views.replay(v,m,t,s)

    def test_descriptor_closed_and_duplicate_json(self):
        m,t,s,d = fixture(); seal(m,t,s,d)
        t['evidence']['proof']['detail'] = t['evidence']['proof']['detail'].replace('"version":1', '"version":1,"version":1')
        with self.assertRaises(ValueError): views.replay(v,m,t,s)
        d['extra'] = 1
        with self.assertRaises(ValueError): seal(m,t,s,d)

    def test_features_globally_fail_closed(self):
        m,t,s,d = fixture(); seal(m,t,s,d)
        for feature in (2, True, '1'):
            m['required_features'][views.FAMILY] = feature
            with self.assertRaises(ValueError): views.validate_features(m,t['evidence'])
        m['required_features'][views.FAMILY] = 1
        t['evidence']['proof']['kind'] = 'ordinary-data-view-v2'
        with self.assertRaises(ValueError): views.validate_features(m,t['evidence'])

    def test_toolchain_feature_version_of_each_compiler(self):
        m,t,s,d = fixture(); seal(m,t,s,d)
        for compiler, version in (('msvc6', 1), ('watcom10.5', 2), ('watcom10.6', 2)):
            m['toolchain'] = {'compiler': compiler}
            m['required_features']['toolchain'] = version
            views.validate_features(m, t['evidence'])
            for wrong in (3 - version, 3, True):
                m['required_features']['toolchain'] = wrong
                with self.assertRaises(ValueError): views.validate_features(m, t['evidence'])

    def test_original_image_arithmetic_and_backing(self):
        # Watcom's linker writes a .bss with a raw size, no file offset and a virtual size of 0.
        for bss, virtual, raw_size in ((False, 0x1000, 0x200), (True, 0x1000, 0), (True, 0, 0x1000)):
            m,t,s,d = fixture(storage='bss' if bss else 'data')
            data = bytearray(0x400)
            data[:2] = b'MZ'; struct.pack_into('<I',data,0x3c,0x80); data[0x80:0x84]=b'PE\0\0'
            struct.pack_into('<HHIIIHH',data,0x84,0x14c,1,0,0,0,224,0)
            struct.pack_into('<H',data,0x98,0x10b); struct.pack_into('<I',data,0x98+28,0x400000)
            struct.pack_into('<II',data,0x98+32,0x1000,0x200)
            struct.pack_into('<II',data,0x98+56,0x3000,0x200)
            struct.pack_into('<8sIIIIIIHHI',data,0x98+224,b'.bss' if bss else b'.data',virtual,0x1000,
                             raw_size,0 if bss else 0x200,0,0,0,0,0xc0000080 if bss else 0xc0000040)
            if not bss:
                struct.pack_into('<I',data,0x208,0x401004)
                t['relocs']['incoming']=dict(id='incoming',contribution='allocation',source='0x1008',kind='dir32',target='view',
                                             addend='0',observed_target='0x1004',state='accepted',provenance='')
            m['image']['sha256']=hashlib.sha256(data).hexdigest();d['image_sha256']=m['image']['sha256']
            seal(m,t,s,d)
            self.assertEqual(len(views.replay(v,m,t,s,v.Pe(bytes(data)))),1)
            if not bss:
                t['relocs']['incoming'].update(addend='1',observed_target='0x1005')
                seal(m,t,s,d)
                with self.assertRaises(ValueError):views.replay(v,m,t,s,v.Pe(bytes(data)))

    def test_reserved_competing_ownership(self):
        m,t,s,d = fixture(); seal(m,t,s,d)
        t['fold-groups']['fold'] = dict(id='fold', start='0x1000', size='0x10')
        with self.assertRaises(ValueError): views.replay(v,m,t,s)


class TransportTests(unittest.TestCase):
    def test_input_guards_and_reserved_tables(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'evidence.csv').write_text('a' * 4097)
            with self.assertRaises(ValueError): views.native_guards(root)
            (root/'evidence.csv').unlink()
            p,u,j,c,coff=self.package(root)
            (root/'ordinary-data-views-v2.csv').write_text('unknown')
            with self.assertRaises(ValueError): views.verify_transport(v,root,p,u,'unit',coff,c,j)

    def package(self, root, row=None):
        row = relation() if row is None else row
        with (root / 'ordinary-data-views-v1.csv').open('w',newline='',encoding='utf-8') as stream:
            writer = csv.DictWriter(stream,fieldnames=views.COLUMNS);writer.writeheader()
            writer.writerow({'unit':'unit', **{k: '' if row[k] is None else row[k] for k in views.COLUMNS if k != 'unit'}})
        raw = coff_bytes(); sha = hashlib.sha256(raw).hexdigest()
        units = {'unit':dict(sha256=sha)}
        joins = {identity:dict(symbol_index=hex(index),object_sha256=sha) for identity,index in [('owner',2),('view',3)]}
        claim = {k:row[k] for k in views.COLUMNS if k != 'unit'}
        for key in ('owner_rva','view_rva','owner_size','byte_offset'): claim[key]=views.number(claim[key])
        return dict(format='diffzilla-package',revision=2), units, joins, {'view':claim}, v.Coff(raw)

    def test_exact_table_transport_and_tampering(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); p,u,j,c,coff = self.package(root)
            self.assertEqual(views.verify_transport(v,root,p,u,'unit',coff,c,j),1)
            for mutate in [lambda: c['view'].update(owner='wrong'), lambda: u['unit'].update(sha256='b'*64)]:
                p,u,j,c,coff = self.package(root); mutate()
                with self.assertRaises(ValueError): views.verify_transport(v,root,p,u,'unit',coff,c,j)
            p,u,j,c,coff = self.package(root)
            (root/'ordinary-data-views-v1.csv').unlink()
            with self.assertRaises(ValueError): views.verify_transport(v,root,p,u,'unit',coff,c,j)

    def test_bad_header_duplicate_table_and_missing_join(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); p,u,j,c,coff=self.package(root)
            path=root/'ordinary-data-views-v1.csv'; original=path.read_text()
            for text in (original.replace('unit,evidence','evidence,unit',1), original + original.splitlines()[1] + '\n'):
                path.write_text(text)
                with self.assertRaises(ValueError): views.verify_transport(v,root,p,u,'unit',coff,c,j)
            path.write_text(original); j.pop('view')
            with self.assertRaises(ValueError): views.verify_transport(v,root,p,u,'unit',coff,c,j)


class NativePackageTests(unittest.TestCase):
    ROOT = Path(os.environ.get('DIFFZILLA_DATA_VIEW_FIXTURES', '') or '/nonexistent')

    def test_native_generated_synthetic_packages(self):
        fold = load('verify_fold_export')
        if not (self.ROOT/'synthetic-fixtures').exists():
            self.skipTest('Optional native-generated fixtures unavailable')
        for family in ('initialized','bss'):
            root = self.ROOT/'synthetic-fixtures'/family
            for native, export in [('native','annotated-export'),('owner-only-native','owner-only-export')]:
                with (root/export/'units.csv').open(newline='',encoding='utf-8') as stream:
                    units=list(csv.DictReader(stream))
                for unit in units:
                    with self.subTest(family=family,export=export,unit=unit['id']):
                        report,_=fold.verify(v,root/native,root/export,root/'original.exe',unit['id'])
                        self.assertEqual(report['status'],'passed')
                        self.assertEqual(report['counts']['bindings_differing_from_image'],0)
                        self.assertEqual(report['counts']['owned_definitions'], int(unit['id']=='owner-module'))
                        self.assertEqual(report['counts']['defined_nonowning_views'],3 if export=='annotated-export' and unit['id']=='owner-module' else 0)


if __name__ == '__main__':
    unittest.main(verbosity=2)
