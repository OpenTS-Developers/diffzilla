"""Fixed COFF values and profile-scoped SEH comparisons; no generated image is run."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--driver',type=Path,required=True);parser.add_argument('--cli',type=Path,required=True)
    args=parser.parse_args()
    def run(command,expected=0):
        result=subprocess.run(command,capture_output=True,text=True,encoding='utf-8',timeout=60)
        assert result.returncode==expected,(result.returncode,result.stdout,result.stderr)
        return result.stdout
    with tempfile.TemporaryDirectory(prefix='diffzilla-absolute-') as temporary:
        root=Path(temporary);run([str(args.driver.resolve()),'--emit-fixture',str(root)])
        def hashes():
            return {p.relative_to(root).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file() and '.local' not in p.parts}
        before=hashes()
        for package in (False,True):
            for defined in (False,True):
                command=[str(args.cli.resolve()),'diff',str(root/'absolute-project'),'--image',str(root/'original.exe'),
                         '--rebuilt-object',str(root/('defined-absolute.obj' if defined else 'absolute.obj')),'--format','json','--unit','unit']
                if package:command+=['--target','package:'+str(root/'absolute-package')]
                single=json.loads(run(command+['--symbol','entry'],3))
                expected=defined or not package
                assert single['complete'] and single['extent_confirmed'] and single['strict_percent']<100
                assert (single['code_only_percent']==100)==expected
                assert single['mapping_causes']==int(expected)
                assert single['absolute_reference_rules']=={'version':1,'seh_fs_zero':True,'toolchain':None if package else 'msvc6'}
                if expected:assert any('Missing absolute reference' in cause for row in single['rows'] for cause in row['causes'])
                report=json.loads(run(command,3))
                assert report['settings']['absolute_reference_rules']==single['absolute_reference_rules']
                assert report['summary']['strict_percent']<100 and (report['summary']['code_only_percent']==100)==expected
                limited=json.loads(run(command+['--symbol','entry','--row-limit','0'],3))
                assert not limited['rows'] and limited['mapping_causes']==single['mapping_causes']
        assert hashes()==before,'Absolute recognition changed canonical inputs'
    print('diff_absolute_workflow: passed')
if __name__=='__main__':main()
