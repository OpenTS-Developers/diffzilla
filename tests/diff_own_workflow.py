"""Own marks change settings only, through an explicit CLI command."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from create_module_workflow import object_bytes, mapping
from support.synthetic_fixture import image_bytes


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--exe', type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='diff-own-') as scratch:
        root = Path(scratch)
        image = root / 'original.exe'
        image.write_bytes(image_bytes())
        obj = root / 'own.obj'
        obj.write_bytes(object_bytes('_extra', b'\x01\x02\x03\x04'))
        project = root / 'project'

        def run(*arguments, allowed=(0,)):
            result = subprocess.run([str(args.exe), *map(str, arguments)], capture_output=True,
                                    encoding='utf-8', timeout=60)
            assert result.returncode in allowed, (arguments, result.stdout, result.stderr)
            return result.stdout

        run('new', project, '--image', image)
        before = mapping(project)
        diff = ['diff', project, '--image', image, '--mode', 'image', '--rebuilt-object', obj, '--format', 'json']
        assert json.loads(run(*diff, allowed=(3,)))['summary']['unpaired'] == 1
        key = 'object:' + obj.as_posix()
        run('mark-not-in-original', project, '--object', key, '--symbol', '_extra', '--note', 'New helper')
        marked = json.loads(run(*diff))
        assert marked['symbols'][0]['own'] and marked['summary']['unpaired'] == 0
        assert marked['summary']['marked_not_in_original'] == 1
        assert {p: h for p, h in mapping(project).items() if not p.startswith('diff/')} == before
        assert 'object,symbol,note' in (project / 'diff/own.csv').read_text(encoding='utf-8')
        run('unmark-not-in-original', project, '--object', key, '--symbol', '_extra')
        assert json.loads(run(*diff, allowed=(3,)))['summary']['unpaired'] == 1
        assert mapping(project) == before
        print('Own marks: explicit commands, settings-only Save, recount and removal passed')


if __name__ == '__main__':
    main()
