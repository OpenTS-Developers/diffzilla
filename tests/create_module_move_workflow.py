"""Exercise the explicit owner move with synthetic renamed, repeated original names."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--kind', choices=('cli', 'rpc', 'schema'), required=True)
    parser.add_argument('--driver', type=Path, required=True)
    parser.add_argument('--exe', type=Path)
    parser.add_argument('--service', type=Path)
    args = parser.parse_args()
    if args.kind == 'schema':
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'mcp'))
        from diffzilla_mcp.schemas import MUTATING, validate_arguments
        assert 'draft.move_symbol_owner' in MUTATING
        validate_arguments('diffzilla_draft_move_symbol_owner', {
            'draft':'draft', 'generation':1, 'digest':'a'*64,
            'object':'object:yours.obj', 'symbol':'chosen', 'description':'Move symbol owner', 'preview': True})
        return
    with tempfile.TemporaryDirectory(prefix='move-owner-') as temp:
        root = Path(temp)
        subprocess.run([str(args.driver), '--fixture', str(root)], check=True)
        project, image, objects = root/'project', root/'original.exe', root/'objects'

        def mapping():
            return {str(p.relative_to(project)):hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in project.rglob('*') if p.is_file() and '.local' not in p.relative_to(project).parts}

        before = mapping()
        if args.kind == 'cli':
            def run(*arguments, allowed=(0,)):
                result = subprocess.run([str(args.exe), *map(str, arguments)], capture_output=True,
                                        encoding='utf-8', timeout=120)
                assert result.returncode in allowed, (arguments, result.returncode, result.stdout, result.stderr)
                return result.stdout
            command = ['move-symbol-owner', project, '--image', image, '--rebuilt-root', objects,
                       '--object', 'object:yours.obj', '--symbol', 'chosen']
            # Apply uses the comparison a preview stored and compares no object itself.
            cold = subprocess.run([str(args.exe), *map(str, command), '--apply'], capture_output=True,
                                  encoding='utf-8', timeout=120)
            assert cold.returncode and 'The last comparison is no longer available. Preview Move symbol owner again.' \
                in cold.stderr, (cold.returncode, cold.stdout, cold.stderr)
            assert mapping() == before, 'Apply without a preview wrote the mapping'
            def refused(*arguments):
                result = subprocess.run([str(args.exe), *map(str, arguments)], capture_output=True,
                                        encoding='utf-8', timeout=120)
                assert result.returncode, (arguments, result.stdout, result.stderr)
                return result.stderr
            # An edit in a section with a claim needs the original, and the command has it.
            claimed = root/'claimed'
            shutil.copytree(project, claimed, ignore=shutil.ignore_patterns('.local'))
            digest = re.search(r'Mapping snapshot ([a-f0-9]+)', run('inspect', claimed))[1]
            with (claimed/'sections.csv').open(encoding='utf-8', newline='') as stream:
                section = next(row['id'] for row in csv.DictReader(stream) if row['name'] == '.text')
            (root/'claim.toml').write_text(f"""schema_version = 1
description = "Claim"
base_digest = "{digest}"

[[edit]]
op = "claim"
id = "open"
add = true
section = "{section}"
start = 0x1050
end = 0x1054
content = "nonzero-initialized"
reason = "Unknown bytes"
""", encoding='utf-8', newline='\n')
            run('edit', claimed, '--changes', root/'claim.toml', '--image', image)
            on_claimed = [command[0], claimed, *command[2:]]
            run(*on_claimed, '--preview')
            run(*on_claimed, '--apply')
            preview = json.loads(run(*command, '--preview'))
            assert preview['changed'] and mapping() == before, 'Preview wrote the mapping or missed the move'
            assert any('reviewed-byte' in message for message in preview['warnings']), preview
            # Apply moves only the symbol the preview showed.
            other = [*command[:-1], 'neighbor', '--apply']
            message = refused(*other)
            assert ('The preview was for symbol chosen of object:yours.obj, not symbol neighbor of object:yours.obj. '
                    'Preview Move symbol owner again.') in message, message
            assert mapping() == before, 'Applying a symbol nobody previewed wrote the mapping'
            # An object rebuilt after the preview: the step that works is a new preview.
            rebuilt = objects/'yours.obj'
            stamp = rebuilt.stat()
            os.utime(rebuilt, ns=(stamp.st_atime_ns, stamp.st_mtime_ns + 2_000_000_000))
            message = refused(*command, '--apply')
            assert 'yours.obj changed or moved after the preview. Preview Move symbol owner again.' in message, message
            assert mapping() == before, 'Applying after the object changed wrote the mapping'
            os.utime(rebuilt, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
            applied = json.JSONDecoder().raw_decode(run(*command, '--apply').lstrip())[0]
            assert applied['changed'] and mapping() != before, 'Explicit apply did not save ownership'
            assert applied['warnings'] == preview['warnings']
            # The apply changed the mapping, so the preview it used no longer matches it.
            moved = mapping()
            message = refused(*command, '--apply')
            assert 'The mapping changed. Preview Move symbol owner again.' in message, message
            assert mapping() == moved, 'Applying a preview of another mapping wrote the mapping'
            report = json.loads(run('diff', project, '--image', image, '--mode', 'image',
                                    '--rebuilt-root', objects, '--format', 'json', allowed=(0,3)))
            chosen = next(row for row in report['symbols'] if row['name']=='Renamed')
            assert chosen['symbol_id']=='chosen' and report['summary']['defined_elsewhere']==0, chosen
            run('check', project, '--image', image)
        else:
            from service_rpc_workflow import Client, draft_params
            with Client(args.service, root, ('--object-root', str(objects))) as client:
                opened = client.call('project.open', {'path':str(project), 'image':str(image)})
                draft = client.call('draft.begin', {'snapshot':opened['snapshot']['snapshot']})
                plan = client.call('module.plan_from_objects', {**draft_params(draft), 'objects_folder':str(objects)})
                assert any(row.get('kind')=='in-another-module' and row.get('symbol')=='chosen'
                           for row in plan['rows']['entries']), plan
                move = {**draft_params(draft), 'digest':plan['digest'],
                        'object':'object:yours.obj', 'symbol':'chosen', 'description':'Move symbol owner'}
                preview = client.call('draft.move_symbol_owner', {**move, 'preview': True})
                assert not preview['changed'] and not preview['draft']['undo']
                assert any('reviewed-byte' in message for message in preview['warnings']), preview
                applied = client.call('draft.move_symbol_owner', move)
                assert applied['changed'] and len(applied['draft']['undo'])==1
                assert applied['warnings'] == preview['warnings']
                def owner(draft, identity):
                    return client.call('inspect.symbol', {'ctx':draft_params(draft), 'id':identity})['owner']['module']['id']
                changed = applied['draft']
                assert owner(changed,'chosen')=='new' and owner(changed,'neighbor')=='old' and owner(changed,'duplicate')=='other-module'
                checked=client.call('draft.check', draft_params(changed))['diagnostics']
                assert not checked, checked
                assert mapping()==before, 'A draft action saved mapping files'
                undone = client.call('draft.undo', draft_params(changed))
                assert not undone['undo'] and owner(undone,'chosen')=='old'
                redone = client.call('draft.redo', draft_params(undone))
                assert owner(redone,'chosen')=='new' and owner(redone,'duplicate')=='other-module'
    print(f'{args.kind}: explicit move, renamed identity, safe split and undo passed')


if __name__ == '__main__':
    main()
