"""Create modules through the real CLI. All images and objects are inert synthetic bytes."""
import argparse
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from support.synthetic_fixture import image_bytes


def object_bytes(name, payload, code=False):
    name = name.encode('ascii')
    strings = struct.pack('<I', 4)
    if len(name) > 8:
        record_name = struct.pack('<II', 0, 4)
        strings = struct.pack('<I', 5 + len(name)) + name + b'\0'
    else:
        record_name = name.ljust(8, b'\0')
    header = struct.pack('<HHIIIHH', 0x14c, 1, 0, 60 + len(payload), 1, 0, 0)
    section = struct.pack('<8sIIIIIIHHI', b'.text' if code else b'.data', 0, 0, len(payload), 60,
                          0, 0, 0, 0, 0x60300020 if code else 0xc0300040)
    symbol = record_name + struct.pack('<IhHBB', 0, 1, 0x20 if code else 0, 2, 0)
    return header + section + payload + symbol + strings


def data_object(data, symbols, relocations):
    """One .data section with DIR32 relocations. symbols: (name, value, section); relocations: (offset, symbol index)."""
    strings = b''
    records = b''
    for name, value, section in symbols:
        raw = name.encode('ascii')
        if len(raw) > 8:
            records += struct.pack('<II', 0, 4 + len(strings))
            strings += raw + b'\0'
        else:
            records += raw.ljust(8, b'\0')
        records += struct.pack('<IhHBB', value, section, 0, 2, 0)
    fields = b''.join(struct.pack('<IIH', offset, symbol, 6) for offset, symbol in relocations)
    data_at = 20 + 40
    fields_at = data_at + len(data)
    symbols_at = fields_at + len(fields)
    header = struct.pack('<HHIIIHH', 0x14c, 1, 0, symbols_at, len(symbols), 0, 0)
    section = struct.pack('<8sIIIIIIHHI', b'.data', 0, 0, len(data), data_at, fields_at, 0, len(relocations), 0,
                          0xc0300040)
    return header + section + data + fields + records + struct.pack('<I', 4 + len(strings)) + strings


def pointer_left_as_number(cli):
    """Two tables of two pointers; the original's second pointer in _tableB is another function, so Create module
    leaves it as a number and Export module warns about it."""
    with tempfile.TemporaryDirectory(prefix='create-module-pointers-') as scratch:
        root = Path(scratch)
        project, image = root / 'project', root / 'original.exe'
        original = bytearray(image_bytes())
        for rva, value in ((0x4100, 0x401000), (0x4104, 0x401040), (0x4110, 0x401000), (0x4114, 0x401100)):
            struct.pack_into('<I', original, 0xc00 + rva - 0x4000, value)
        image.write_bytes(original)
        objects = root / 'objects'
        objects.mkdir()
        (objects / 'tables.obj').write_bytes(data_object(
            bytes(16), (('_tableA', 0, 1), ('_tableB', 8, 1), ('_demo_main', 0, 0), ('_demo_helper', 0, 0)),
            ((0, 2), (4, 3), (8, 2), (12, 3))))

        def run(*arguments):
            result = subprocess.run([str(cli), *map(str, arguments)], capture_output=True, encoding='utf-8', timeout=120)
            assert result.returncode == 0, (arguments, result.returncode, result.stdout[-2500:], result.stderr[-2500:])
            return result.stdout

        run('new', project, '--image', image)
        names = root / 'names.csv'
        names.write_text('address,name,size,kind\n0x401000,_demo_main,23,function\n0x401040,_demo_helper,12,function\n'
                         '0x401100,_demo_switch,40,function\n0x404100,_tableA,8,data\n0x404110,_tableB,8,data\n',
                         encoding='utf-8')
        run('names-list', project, '--image', image, '--file', names, '--apply')
        command = ('create-module', project, '--image', image, '--rebuilt-root', objects, '--object', 'tables.obj')
        preview = json.loads(run(*command, '--preview'))
        assert preview['counts'] == {'modules': 1, 'allocations': 2, 'symbols': 2, 'relocations': 3,
                                     'left_as_numbers': 1}, preview['counts']
        run(*command, '--apply')
        run('check', project, '--image', image)
        exported = run('export', project, '--image', image, '--module', 'tables', '--out', root / 'package')
        expected = ('      warning [possible-pointers-without-relocation] 1 possible pointer in _tableB exports as a '
                    "number. Review it in the mapper's Possible pointers panel.")
        assert expected in exported.splitlines(), exported


def proven_relocations(cli):
    """Module tables first owns two tables with no pointers. Then your object points their words at functions: three
    pointers agree with the original and are proven relocations; one is left as a number. One proven row is unticked
    in the preview file before it is applied."""
    with tempfile.TemporaryDirectory(prefix='create-module-proofs-') as scratch:
        root = Path(scratch)
        project, image = root / 'project', root / 'original.exe'
        original = bytearray(image_bytes())
        for rva, value in ((0x4100, 0x401000), (0x4104, 0x401040), (0x4110, 0x401000), (0x4114, 0x401100)):
            struct.pack_into('<I', original, 0xc00 + rva - 0x4000, value)
        image.write_bytes(original)
        objects = root / 'objects'
        objects.mkdir()
        tables = objects / 'tables.obj'
        tables.write_bytes(data_object(bytes(16), (('_tableA', 0, 1), ('_tableB', 8, 1)), ()))

        def run(*arguments):
            result = subprocess.run([str(cli), *map(str, arguments)], capture_output=True, encoding='utf-8', timeout=120)
            assert result.returncode == 0, (arguments, result.returncode, result.stdout[-2500:], result.stderr[-2500:])
            return result.stdout

        run('new', project, '--image', image)
        names = root / 'names.csv'
        names.write_text('address,name,size,kind\n0x401000,_demo_main,23,function\n0x401040,_demo_helper,12,function\n'
                         '0x401100,_demo_switch,40,function\n0x404100,_tableA,8,data\n0x404110,_tableB,8,data\n',
                         encoding='utf-8')
        run('names-list', project, '--image', image, '--file', names, '--apply')
        command = ('create-module', project, '--image', image, '--rebuilt-root', objects, '--object', 'tables.obj')
        run(*command, '--preview')
        run(*command, '--apply')
        tables.write_bytes(data_object(
            bytes(16), (('_tableA', 0, 1), ('_tableB', 8, 1), ('_demo_main', 0, 0), ('_demo_helper', 0, 0)),
            ((0, 2), (4, 3), (8, 2), (12, 3))))
        review = root / 'review.json'
        run(*command, '--preview', '--preview-file', review)
        document = json.loads(review.read_text(encoding='utf-8'))
        assert document['counts'] == {'modules': 0, 'allocations': 0, 'symbols': 0, 'relocations': 3,
                                      'left_as_numbers': 1}, document['counts']
        rows = {row['mapping_name']: row for row in document['objects'][0]['review_rows']}
        proofs = rows['_tableA']['relocations']
        assert [(p['offset'], p['change'], p['ticked']) for p in proofs] == [(0, 'add', True), (4, 'add', True)], proofs
        assert len(rows['_tableB']['relocations']) == 1, rows['_tableB']
        proofs[1]['ticked'] = False
        review.write_text(json.dumps(document), encoding='utf-8')
        before = mapping(project)
        applied = run(*command, '--apply', '--include-ticked', review)
        change = next(line.removeprefix('Saved change ') for line in applied.splitlines() if line.startswith('Saved change '))
        run('check', project, '--image', image)
        again = json.loads(run(*command, '--preview'))
        assert again['counts'] == {'modules': 0, 'allocations': 0, 'symbols': 0, 'relocations': 1,
                                   'left_as_numbers': 1, 'relocations_in_mapping': 2}, again['counts']
        run('undo', project, '--change', change)
        assert mapping(project) == before, 'Undo did not restore the mapping'

        # A file in the shape older previews had: its rows have no relocations, notes or pointers left as numbers.
        # The command line reads relocation rows only where a row has them, so this file ticks no relocation. Its
        # digest must name the current preview, so the file is today's preview with those keys removed.
        old_shape = root / 'old-shape.json'
        run(*command, '--preview', '--preview-file', old_shape)
        document = json.loads(old_shape.read_text(encoding='utf-8'))
        for row in document['objects'][0]['review_rows']:
            for key in ('relocations', 'note', 'left_as_numbers'):
                row.pop(key, None)
        assert all('relocations' not in row for row in document['objects'][0]['review_rows']), document
        old_shape.write_text(json.dumps(document), encoding='utf-8')
        assert 'No changes' in run(*command, '--apply', '--include-ticked', old_shape)
        assert mapping(project) == before, 'A preview file in the older shape changed the mapping'


def mapping(project):
    return {p.relative_to(project).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in project.rglob('*') if p.is_file() and not any(x.startswith('.') for x in p.relative_to(project).parts)}


def scores(report):
    fields = ('state', 'effective_state', 'strict_percent', 'code_only_percent', 'effective_strict_percent',
              'effective_code_only_percent', 'target_bytes', 'base_bytes', 'extent_confirmed', 'analysis_complete')
    result = {(row['input'], row['name']): {k: row[k] for k in fields if k in row} for row in report['symbols']}
    for key in ('overview', 'effective_overview', 'settled_overview', 'settled_effective_overview'):
        result[key] = report[key]
    for key in ("measured", "data", "overview_bytes", "effective_overview_bytes"):
        result["summary." + key] = report["summary"][key]
    return result


def edited_preview(cli):
    with tempfile.TemporaryDirectory(prefix='create-module-review-') as scratch:
        root = Path(scratch)
        project, image = root / 'project', root / 'original.exe'
        objects = root / 'objects'
        objects.mkdir()
        payload = bytes.fromhex('33 c0 c3')
        original = bytearray(image_bytes())
        original[0x440:0x44c] = payload + b'\xcc' * 9
        image.write_bytes(original)
        obj = objects / 'sample.obj'
        obj.write_bytes(object_bytes('BeforeRename', payload, code=True))

        def call(*arguments):
            return subprocess.run([str(cli), *map(str, arguments)], capture_output=True, encoding='utf-8', timeout=30)

        def run(*arguments):
            result = call(*arguments)
            assert result.returncode == 0, (arguments, result.returncode, result.stderr)
            return result.stdout

        run('new', project, '--image', image)
        names = root / 'names.csv'
        names.write_text('address,name,kind\n0x401040,BeforeRename,function\n', encoding='utf-8')
        run('names-list', project, '--image', image, '--file', names, '--apply')
        before = mapping(project)
        command = ('create-module', project, '--image', image, '--rebuilt-root', objects, '--object', 'sample.obj')
        missing = call(*command, '--apply')
        assert missing.returncode and 'The last comparison is no longer available. Preview Create module again.' in missing.stderr, missing
        assert mapping(project) == before, 'Applying without a comparison wrote the mapping'
        review = root / 'review.json'
        run(*command, '--preview', '--preview-file', review)
        document = json.loads(review.read_text(encoding='utf-8'))
        row, = document['objects'][0]['review_rows']
        assert row['mapping_name'] == row['object_name'] == 'BeforeRename', row
        assert row['before'] == row['after'] == 100.0 and row['ticked'], row
        row['ticked'] = False
        review.write_text(json.dumps(document), encoding='utf-8')
        obj.write_bytes(object_bytes('AfterTheFunctionWasRenamed', payload, code=True))
        # The object changed after the preview, so it is left alone, as the service does.
        result = call(*command, '--apply', '--include-ticked', review)
        assert result.returncode == 0 and 'No changes' in result.stdout, result
        assert mapping(project) == before, 'Applying a stale preview wrote the mapping'

        obj.write_bytes(object_bytes('BeforeRename', payload, code=True))
        refreshed = root / 'refreshed.json'
        run(*command, '--preview', '--preview-file', refreshed)
        run(*command, '--apply', '--include-ticked', refreshed)
        run('check', project, '--image', image)
        assert len(list(project.glob('modules/*.toml'))) == 1, 'An unchanged preview did not create the module'


def changed_object_left_alone(cli, with_file=True):
    """Two objects are previewed, into a file or not; one changes before the preview is applied. That object is left
    alone, the other gets its module, and what apply prints says so in both forms."""
    with tempfile.TemporaryDirectory(prefix='create-module-changed-') as scratch:
        root = Path(scratch)
        image = root / 'original.exe'
        image.write_bytes(image_bytes())
        objects = root / 'objects'
        for n, folder in enumerate(('a', 'b')):
            (objects / folder).mkdir(parents=True)
            (objects / folder / 'unit.obj').write_bytes(object_bytes(f'_value{n}', image.read_bytes()[0xc00 + 4*n:0xc04 + 4*n]))
        project = root / 'project'

        def run(*arguments):
            result = subprocess.run([str(cli), *map(str, arguments)], capture_output=True, encoding='utf-8', timeout=120)
            assert result.returncode == 0, (arguments, result.returncode, result.stdout[-2500:], result.stderr[-2500:])
            return result.stdout

        run('new', project, '--image', image)
        names = root / 'names.csv'
        names.write_text('address,name,size,kind\n0x404000,_value0,4,data\n0x404004,_value1,4,data\n', encoding='utf-8')
        run('names-list', project, '--image', image, '--file', names, '--apply')
        command = ('create-module', project, '--image', image, '--rebuilt-root', objects, '--all')
        review = root / 'review.json'
        run(*command, '--preview', '--preview-file', review)
        changed = objects / 'b' / 'unit.obj'
        later = changed.stat().st_mtime + 5
        os.utime(changed, (later, later))
        apply = (*command, '--apply', '--include-ticked', review) if with_file else (*command, '--apply')
        applied = json.JSONDecoder().raw_decode(run(*apply).lstrip())[0]
        left = [row['message'] for item in applied['objects'] for row in item['left_alone'] if 'message' in row]
        assert any('b/unit.obj' in message and 'changed or moved' in message for message in left), applied
        printed = [item['module']['object_path'] for item in applied['objects'] if item['module']['object_path']]
        assert printed == ['a/unit.obj'] and applied['counts']['modules'] == 1, applied
        modules = [p.read_text(encoding='utf-8') for p in project.glob('modules/*.toml')]
        assert len(modules) == 1 and 'a/unit.obj' in modules[0], modules
        run('check', project, '--image', image)


def unreadable_input_left_out(cli):
    """An object that can't be read is left out of the preview and of its apply, and both say so."""
    with tempfile.TemporaryDirectory(prefix='create-module-unreadable-') as scratch:
        root = Path(scratch)
        image = root / 'original.exe'
        image.write_bytes(image_bytes())
        objects = root / 'objects'
        objects.mkdir()
        payload = image.read_bytes()[0xc00:0xc04]
        good = object_bytes('_value0', payload)
        (objects / 'good.obj').write_bytes(good)
        bad = objects / 'bad.obj'
        bad.write_bytes(good[:-20])
        project = root / 'project'

        def run(*arguments):
            result = subprocess.run([str(cli), *map(str, arguments)], capture_output=True, encoding='utf-8', timeout=120)
            assert result.returncode == 0, (arguments, result.returncode, result.stdout[-2500:], result.stderr[-2500:])
            return result

        run('new', project, '--image', image)
        names = root / 'names.csv'
        names.write_text('address,name,size,kind\n0x404000,_value0,4,data\n', encoding='utf-8')
        run('names-list', project, '--image', image, '--file', names, '--apply')
        command = ('create-module', project, '--image', image, '--rebuilt-root', objects, '--all')
        for step in ('--preview', '--apply'):
            result = run(*command, step)
            said = result.stderr
            assert said.count('bad.obj could not be read and is left out: ') == 1 and 'good.obj' not in said, (step, said)
        # bad.obj can define _value0 too, so nothing is written until you decide.
        assert not list(project.glob('contribs/*.csv')) and not list(project.glob('modules/*.toml')), 'Apply wrote an empty module'
        applied, _ = json.JSONDecoder().raw_decode(result.stdout)
        left, = (row for entry in applied['objects'] if entry['object'].endswith('good.obj')
                 for row in entry['left_alone'])
        assert applied['counts']['modules'] == 0 and left['code'] == 'nothing-ticked', applied
        assert left['message'] == 'good.obj: No row of this object is ticked, so it gets no module. Tick the rows to add.', left
        review = root / 'review.json'
        run(*command, '--preview', '--preview-file', review)
        document = json.loads(review.read_text(encoding='utf-8'))
        row, = (row for entry in document['objects'] for row in entry['review_rows'])
        assert row['selectable'] and not row['ticked'] and row['code'] == 'owner-not-certain', row
        assert 'bad.obj, which could not be read' in row['reason'], row
        row['ticked'] = True
        review.write_text(json.dumps(document), encoding='utf-8')
        run(*command, '--apply', '--include-ticked', review)
        modules = [p.read_text(encoding='utf-8') for p in project.glob('modules/*.toml')]
        assert len(modules) == 1 and 'good.obj' in modules[0], modules
        run('check', project, '--image', image)


def apply_refuses_what_the_preview_did_not_see(cli):
    """Apply refuses an object, a project path spelling or settings the last preview did not see, and says which."""
    with tempfile.TemporaryDirectory(prefix='create-module-scope-') as scratch:
        root = Path(scratch)
        image = root / 'original.exe'
        image.write_bytes(image_bytes())
        objects = root / 'objects'
        for n, folder in enumerate(('a', 'b')):
            (objects / folder).mkdir(parents=True)
            (objects / folder / 'unit.obj').write_bytes(object_bytes(f'_value{n}', image.read_bytes()[0xc00 + 4*n:0xc04 + 4*n]))
        project = root / 'project'

        def call(*arguments):
            return subprocess.run([str(cli), *map(str, arguments)], capture_output=True, encoding='utf-8', timeout=120)

        def run(*arguments):
            result = call(*arguments)
            assert result.returncode == 0, (arguments, result.returncode, result.stdout[-2500:], result.stderr[-2500:])
            return result.stdout

        def refused(expected, *arguments):
            before = mapping(project)
            result = call(*arguments)
            assert result.returncode and expected in result.stderr, (expected, result.returncode, result.stderr)
            assert mapping(project) == before, ('A refused apply wrote the mapping', arguments)

        run('new', project, '--image', image)
        names = root / 'names.csv'
        names.write_text('address,name,size,kind\n0x404000,_value0,4,data\n0x404004,_value1,4,data\n', encoding='utf-8')
        run('names-list', project, '--image', image, '--file', names, '--apply')

        def command(where=project):
            return ('create-module', where, '--image', image, '--rebuilt-root', objects)

        run(*command(), '--object', 'a/unit.obj', '--preview')
        refused('The preview was for a/unit.obj, not b/unit.obj. Preview Create module again for b/unit.obj.',
                *command(), '--object', 'b/unit.obj', '--apply')
        run(*command(), '--all', '--preview')
        if os.name == 'nt':
            # The same folder, spelled another way.
            refused('The project path is written differently than at the preview: ',
                    *command(root / 'PROJECT'), '--all', '--apply')
        run('mark-not-in-original', project, '--object', 'a/unit.obj', '--symbol', '_value0')
        refused('The settings in diff.toml or .local/diff.toml changed. Preview Create module again.',
                *command(), '--all', '--apply')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--exe', type=Path, required=True)
    parser.add_argument('--edited-preview', action='store_true')
    args = parser.parse_args()
    cli = args.exe.resolve()
    if args.edited_preview:
        edited_preview(cli)
        return
    with tempfile.TemporaryDirectory(prefix='create-module-cli-') as scratch:
        root = Path(scratch)
        image = root / 'original.exe'
        image.write_bytes(image_bytes())
        objects = root / 'objects'
        for n, folder in enumerate(('a', 'b')):
            (objects / folder).mkdir(parents=True)
            (objects / folder / 'unit.obj').write_bytes(object_bytes(f'_value{n}', image.read_bytes()[0xc00 + 4*n:0xc04 + 4*n]))
        project = root / 'project'
        def run(*arguments, allowed=(0,)):
            p = subprocess.run([str(cli), *map(str, arguments)], capture_output=True, encoding='utf-8', timeout=120)
            assert p.returncode in allowed, (arguments, p.returncode, p.stdout[-2500:], p.stderr[-2500:])
            return p.stdout
        assert 'create-module PROJECT' in run('--help')
        run('new', project, '--image', image)
        names = root / 'names.csv'
        names.write_text('address,name,size,kind\n0x404000,_value0,4,data\n0x404004,_value1,4,data\n', encoding='utf-8')
        run('names-list', project, '--image', image, '--file', names, '--apply')
        command = ['create-module', project, '--image', image, '--rebuilt-root', objects, '--all']
        diff = ['diff', project, '--image', image, '--mode', 'image', '--rebuilt-root', objects, '--format', 'json']
        before = scores(json.loads(run(*diff, allowed=(0, 3))))
        files = mapping(project)
        preview = json.loads(run(*command, '--preview'))
        assert mapping(project) == files, 'Preview wrote the mapping'
        assert preview['counts'] == {'modules': 2, 'allocations': 2, 'symbols': 2, 'relocations': 0}, preview
        one = json.loads(run('create-module', project, '--image', image, '--rebuilt-root', objects, '--object', r'a\unit.obj', '--preview'))
        assert one['counts']['modules'] == 1 and one['objects'][0]['module']['object_path'] == 'a/unit.obj'
        # Apply writes only what the last preview showed: one object was previewed, so --all is refused.
        wider = subprocess.run([str(cli), *map(str, (*command, '--apply'))], capture_output=True, encoding='utf-8',
                               timeout=120)
        assert wider.returncode and ('The preview was for a\\unit.obj, not every object. Preview Create module again '
                                     'for every object.') in wider.stderr, wider
        assert mapping(project) == files, 'Applying objects nobody previewed wrote the mapping'
        run(*command, '--preview')
        run(*command, '--apply')
        assert scores(json.loads(run(*diff, allowed=(0, 3)))) == before, 'Create module changed scores or coverage'
        run('check', project, '--image', image)
        assert 'create_module_version = 1' in (project / 'project.toml').read_text(encoding='utf-8')
        saved = mapping(project)
        # The apply changed the mapping, so the preview it used no longer matches it.
        stale = subprocess.run([str(cli), *map(str, (*command, '--apply'))], capture_output=True, encoding='utf-8',
                               timeout=120)
        assert stale.returncode and 'The mapping changed. Preview Create module again.' in stale.stderr, stale
        assert mapping(project) == saved, 'Applying a preview of another mapping wrote the mapping'
        run(*command, '--preview')
        assert 'No changes' in run(*command, '--apply')
        assert mapping(project) == saved, 'Repeated Create module changed the mapping'
        modules = [p.read_text(encoding='utf-8') for p in project.glob('modules/*.toml')]
        assert len(modules) == 2 and any('a/unit.obj' in p for p in modules) and any('b/unit.obj' in p for p in modules)
        manifest = project / 'project.toml'
        original = manifest.read_text(encoding='utf-8')
        manifest.write_bytes(original.replace('create_module_version = 1', 'create_module_version = 2').encode('utf-8'))
        refused = subprocess.run([str(cli), 'inspect', str(project)], capture_output=True, encoding='utf-8')
        assert refused.returncode != 0 and 'newer diffzilla' in refused.stderr, (refused.returncode, refused.stdout, refused.stderr)
        manifest.write_bytes(original.encode('utf-8'))
    pointer_left_as_number(cli)
    proven_relocations(cli)
    changed_object_left_alone(cli)
    changed_object_left_alone(cli, with_file=False)
    unreadable_input_left_out(cli)
    apply_refuses_what_the_preview_did_not_see(cli)
    print('Create module CLI: preview, oracle, check, paths, no-op, changed mapping, format refusal, pointers left as '
          'numbers, proven relocations, a changed object left alone and refusals of what the preview did not see '
          'passed')


if __name__ == '__main__':
    main()
