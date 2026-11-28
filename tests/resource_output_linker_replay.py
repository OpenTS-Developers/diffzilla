"""Link emitted synthetic RES files; never execute or load the generated DLLs."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from probe_diff_toolchain import environment
from probe_resource_toolchain import pe_resources
from resource_output_toolchain_tests import records_from_compiler, run

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', choices=('msvc5', 'msvc6', 'msvc2022'), required=True)
    for name in ('writer', 'checker', 'linker', 'out'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--bin-dir', type=Path, action='append', default=[])
    args = parser.parse_args()
    for tool in (args.writer, args.checker, args.linker):
        if not tool.is_absolute() or not tool.is_file():
            raise ValueError('Select explicit absolute tool files')
    if not args.out.is_absolute():
        raise ValueError('Select a new absolute output directory')
    source = ROOT / 'tests/fixtures/diff-toolchain' / (args.profile + '-resources.json')
    original = json.loads(source.read_bytes())
    recorded = ROOT / 'tests/fixtures/diff-toolchain/resource-files.json'
    profile = next(p for p in json.loads(recorded.read_bytes())['profiles'] if p['profile'] == args.profile)
    assert sha(source) == profile['observations_sha256']
    assert sha(args.linker) == original['tools']['linker']['sha256'], 'Linker differs from the pinned control'
    assert sha(ROOT / 'tools/probe_resource_toolchain.py') == original['collector_sha256']
    assert sha(ROOT / 'tools/probe_diff_toolchain.py') == original['environment_helper_sha256']
    assert [c['label'] for c in profile['cases']] == [c['label'] for c in original['cases']] == ['forward', 'reverse']
    args.out.mkdir()
    env = environment([args.linker.parent, *args.bin_dir])
    receipt = dict(schema='diffzilla.resource-output-linker-probe', schema_version=1, profile=args.profile,
                   writer_sha256=sha(args.writer), checker_sha256=sha(args.checker), linker_sha256=sha(args.linker),
                   observations_sha256=sha(source), recorded_inputs_sha256=sha(recorded),
                   collector_sha256=sha(Path(__file__)),
                   image_decoder_sha256=sha(ROOT / 'tools/probe_resource_toolchain.py'),
                   environment_helper_sha256=sha(ROOT / 'tools/probe_diff_toolchain.py'),
                   record_helper_sha256=sha(ROOT / 'tests/resource_output_toolchain_tests.py'),
                   record_decoder_sha256=sha(ROOT / 'tests/resource_file_toolchain_tests.py'), cases=[])
    for case, expected in zip(profile['cases'], original['cases'], strict=True):
        directory = args.out / case['label']
        directory.mkdir()
        data = bytes.fromhex(case['bytes_hex'])
        assert hashlib.sha256(data).hexdigest() == case['res_sha256'] == expected['res_sha256']
        run(args.writer, directory, 'probe', records_from_compiler(data), data)
        command = [str(args.linker), '/nologo', '/dll', '/noentry', '/nodefaultlib', '/machine:ix86',
                   '/out:probe.dll', 'probe.res']
        process = subprocess.run(command, cwd=directory, env=env, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, timeout=30)
        (directory / 'link.txt').write_bytes(process.stdout)
        assert process.returncode == 0, (case['label'], process.returncode, process.stdout)
        image = directory / 'probe.dll'
        assert image.stat().st_size <= 8 * 1024 * 1024
        decoded = pe_resources(image.read_bytes())
        assert decoded == expected['resources'], 'Emitted input changed resource keys, values, tree or placement'
        checked = subprocess.run([str(args.checker), '--compare', str(directory / 'probe.res'), str(image)],
                                 cwd=directory, capture_output=True, timeout=30)
        (directory / 'native.txt').write_bytes(checked.stdout + checked.stderr)
        assert checked.returncode == 0, checked.stderr
        verdicts = dict(line.split('=', 1) for line in checked.stdout.decode('ascii').splitlines() if '=' in line)
        assert verdicts == dict(keys='true', content='true', order='true'), verdicts
        receipt['cases'].append(dict(label=case['label'], command=command, input_sha256=sha(directory / 'probe.res'),
                                     image_sha256=sha(image), resources=decoded, native=verdicts))
    (args.out / 'observations.json').write_bytes((json.dumps(receipt, indent=2) + '\n').encode('utf-8'))
    print(args.profile + ': two emitted inputs linked; original resource geometry/content and native findings agree')


if __name__ == '__main__':
    main()
