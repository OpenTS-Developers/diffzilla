"""Independent file-offset oracle for opt-in PE rules. Images are never run."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--driver', type=Path, required=True)
    parser.add_argument('--cli', type=Path, required=True)
    args = parser.parse_args()
    cli = str(args.cli.resolve())
    with tempfile.TemporaryDirectory(prefix='diffzilla-pe-rules-') as temporary:
        root = Path(temporary) / 'case'
        subprocess.run([str(args.driver.resolve()), '--emit', str(root)], check=True, timeout=30)
        target, base = root/'original.exe', root/'linked.exe'

        def run(extra=(), expected=0, project='-'):
            command = [cli, 'diff', str(project), '--mode', 'linked', '--image', str(target),
                       '--rebuilt-exe', str(base), *extra]
            result = subprocess.run(command, capture_output=True, encoding='utf-8', timeout=30)
            assert result.returncode == expected, (command, result.returncode, result.stdout, result.stderr)
            return result

        def report(extra=(), expected=0, project='-'):
            value = json.loads(run(['--format','json',*extra], expected, project).stdout)
            assert value['capabilities']['rule_masks']
            a,b = target.read_bytes(), base.read_bytes()
            assert value['target']['sha256'] == hashlib.sha256(a).hexdigest()
            assert value['base']['sha256'] == hashlib.sha256(b).hexdigest()
            spans = set()
            for side,data in [('target',a),('base',b)]:
                for span in value['masking'][side]['file_spans']:
                    assert span['offset'] + span['size'] <= len(data)
                    spans.update(range(span['offset'],span['offset']+span['size']))
            active = set(range(max(len(a),len(b)))) - spans
            equal = sum(i<len(a) and i<len(b) and a[i]==b[i] for i in active)
            masked = value['results']['masked_file']
            assert masked['compared_bytes'] == len(active)
            assert masked['equal_bytes'] == equal and masked['excluded_bytes'] == len(spans)
            assert masked['identical'] == (equal == len(active))
            assert value['results']['raw_file']['different_bytes'] == 3
            assert not value['results']['raw_file']['identical']
            return value

        first = report(expected=3)
        assert not first['masking']['rules']['coff_timestamp']
        assert {r['state'] for r in first['masking']['target']['rules']} == {'disabled'}
        names = ['coff_timestamp','checksum','resource_timestamps','debug_timestamps','debug_data',
                 'coff_symbols','rich_header','header_slack','section_padding','overlay','certificates']
        expected_ranges = [ [(0x88,4)],[(0xd8,4)],[(0x504,4),(0x524,4),(0x544,4)],
                            [(0x684,4),(0x6a0,4)],
                            [(0x128,8),(0x680,4),(0x688,20),(0x69c,4),(0x6a4,20),(0x700,16),(0xa00,32)],
                            [(0x8c,8),(0xa20,40)],[(0x40,32)],[(0x1f0,16)],[(0x230,0x1d0)],
                            [(0xa00,96)],[(0x118,8),(0xa48,24)] ]
        for name,ranges in zip(names,expected_ranges):
            value = report(['--mask-rules',name],3)
            f = next(r for r in value['masking']['target']['rules'] if r['rule']==name)
            expected = {i for at,size in ranges for i in range(at,at+size)}
            actual = {i for span in f['file_spans'] for i in range(span['offset'],span['offset']+span['size'])}
            assert f['state']=='applied' and actual==expected, (name,f,ranges)
            assert f['detected_bytes']==len(expected) and f['applied_bytes']==len(expected)
        flags = ['--mask-rules','coff_timestamp,debug_timestamps,debug_data']
        value = report([*flags,'--require','masked-file'])
        assert value['gate']['passed'] and value['masking']['binding_version']==3
        assert value['results']['masked_file']['excluded_bytes']==116
        assert value['results']['raw_file']==first['results']['raw_file']
        assert value['results']['raw_image']==first['results']['raw_image']
        assert value['headers']==first['headers']
        assert value['masking']['rule_source']=='command-line'
        assert 'rule target debug_data: applied' in run(flags).stdout
        off = report([*flags,'--masks','off','--require','masked-file'],3)
        assert off['results']==first['results']
        for field in ['--mask-rules','--confirm-large-rules']:
            for bad in ['unknown','coff_timestamp,','coff_timestamp,coff_timestamp','coff_timestamp,,checksum','', 'all']:
                run([field,bad],1)
        run(['--confirm-large-rules','debug_data'],1)
        assert report(['--mask-rules','none'],3)['results']==first['results']
        assert report([*flags,'--confirm-large-rules','none'])['results']==value['results']
        project = root/'project'
        subprocess.run([cli,'new',str(project),'--image',str(target),'--name','Rules fixture'],check=True,
                       capture_output=True,encoding='utf-8',timeout=30)
        (project/'diff.toml').write_bytes(b'schema_version=1\n[masks]\nconfirmation_bytes=8\n[masks.rules]\n'
                                        b'coff_timestamp=true\ndebug_timestamps=true\ndebug_data=true\n')
        before = {p.relative_to(root).as_posix():p.read_bytes() for p in root.rglob('*') if p.is_file()}
        limited = report(['--require','masked-file'],3,project)
        f=next(r for r in limited['masking']['target']['rules'] if r['rule']=='debug_data')
        assert f['state']=='confirmation-required' and f['detected_bytes']==104 and f['applied_bytes']==0
        accepted = report(['--confirm-large-rules','debug_data','--require','masked-file'],0,project)
        assert accepted['gate']['passed']
        assert report(['--mask-rules','none'],3,project)['results']==first['results']
        after={p.relative_to(root).as_posix():p.read_bytes() for p in root.rglob('*') if p.is_file()}
        # Existing transaction admission may create this one empty operational
        # lock on first open. No canonical input or other file may change.
        lock='project/.local/diffzilla/lock'
        if lock not in before:
            assert after.pop(lock, None)==b''
        assert before==after, {'added': sorted(after.keys()-before.keys()),
                               'removed': sorted(before.keys()-after.keys()),
                               'changed': sorted(k for k in before.keys() & after.keys() if before[k]!=after[k])}
        output=root/'rules.json'
        rendered=run([*flags,'--format','json','--report',str(output)])
        assert output.read_bytes()==rendered.stdout.encode('utf-8')
        run([*flags,'--report',str(output)],1)
        invalid = subprocess.run([cli,'diff','-','--mode','image','--mask-rules','coff_timestamp'],
                                 capture_output=True,encoding='utf-8',timeout=30)
        assert invalid.returncode==2 and 'linked' in invalid.stderr
    print('diff_pe_rules_cli_workflow: passed')


if __name__ == '__main__':
    main()
