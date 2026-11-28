"""Exercise original-value naming checks through the real saved/package CLIs."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--native',required=True);parser.add_argument('--cli',required=True);args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='diffzilla-literal-cli-') as temporary:
        root=Path(temporary)/'case'
        subprocess.run([args.native,'--emit-fixture',str(root)],check=True,capture_output=True,text=True)
        before={str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file()}
        def run(arguments,expected):
            result=subprocess.run([args.cli,*arguments,'--format','json','--fail-under','100'],capture_output=True,text=True,encoding='utf-8')
            assert result.returncode==expected,(arguments,result.returncode,result.stdout,result.stderr)
            return json.loads(result.stdout)
        for correct in (False,True):
            work=root/('matching' if correct else 'mismatch');image=work/'original.exe';base=work/'full/objects/unit.obj';expected=0 if correct else 3
            saved=run(['diff',str(work/'literal-project'),'--image',str(image),'--rebuilt-object',str(base),'--symbol','entry'],expected)
            assert saved['strict_percent']==100 and saved['complete']==correct,saved
            for package in ('full','partial'):
                arguments=['diff','-','--target','package:'+str(work/package),'--unit','unit','--symbol','entry','--rebuilt-object',str(base)]
                result=run(arguments,expected if package=='full' else 3)
                assert result['strict_percent']==100 and result['complete']==(correct and package=='full'),result
                result=run([*arguments,'--image',str(image)],expected)
                assert result['image_verified'] and result['complete']==correct,result
                report=run(['diff','-','--target','package:'+str(work/package),'--all','--rebuilt-root',str(work/'full'),'--image',str(image)],expected)
                assert report['source']=='package',report
        after={str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file()}
        assert before==after,'Comparison changed captured source files'
    print('Literal saved/package CLI checks passed')
if __name__=='__main__':main()
