"""Generated name hints remain observations in saved and package workflows."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--driver',type=Path,required=True);parser.add_argument('--cli',type=Path,required=True)
    args=parser.parse_args()
    def run(command):
        result=subprocess.run(command,capture_output=True,text=True,encoding='utf-8',timeout=60)
        assert result.returncode==0,(result.returncode,result.stdout,result.stderr)
        return result.stdout
    with tempfile.TemporaryDirectory(prefix='diffzilla-generated-') as temporary:
        root=Path(temporary);run([str(args.driver.resolve()),'--emit-fixture',str(root)])
        def inputs():
            return {p.relative_to(root).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file() and '.local' not in p.parts}
        legacy=root/'legacy';run([str(args.driver.resolve()),'--emit-fixture',str(legacy),'--legacy'])
        before=inputs();cli=str(args.cli.resolve());obj=str(root/'generated.obj');image=str(root/'original.exe')
        name='??__Eglobal@@YAXXZ'
        for package in (False,True):
            command=[cli,'diff',str(root/'generated-project') if not package else '-','--image',image,
                     '--rebuilt-object',obj,'--format','json','--fail-under','100']
            if package:command+=['--target','package:'+str(root/'generated-package')]
            value=json.loads(run(command+['--unit','unit','--symbol','entry']))
            assert value['target_name']==value['base_name']==name and value['code_statistics']['target_bytes']==value['code_statistics']['base_bytes']==6
            assert value['strict_percent']==100 and value['complete'] and value['extent_confirmed']
            assert value['generated_name_hint_version']==1
            for hint in value['generated_name_hints'].values():
                assert hint['kind']=='initializer' and hint['basis']=='raw-name-pattern'
                assert hint['profile'] is None and hint['record_size_hint'] is None
                assert not any(hint[key] for key in ('owner_resolved','affects_pairing','affects_extent','affects_scores'))
            assert sum('Dynamic initializer' in text for text in value['annotations'])==2
            limited=json.loads(run(command+['--unit','unit','--symbol','entry','--row-limit','0']))
            assert limited['annotations']==value['annotations'] and not limited['rows']
            report=json.loads(run(command+['--unit','unit']))
            assert report['threshold_ready'] and report['summary']['strict_percent']==100
            assert report['capabilities']['generated_name_hints'] and report['capabilities']['generated_roles']==(not package)
            assert report['settings']['generated_name_hint_version']==1
            record=next(x for x in report['symbols'] if x.get('symbol_id')=='entry')
            assert sum('Dynamic initializer' in text for text in record['annotations'])==2
            assert record['generated_name_hints']==value['generated_name_hints']
        command=[cli,'diff',str(legacy/'generated-project'),'--image',str(legacy/'original.exe'),
                 '--rebuilt-object',str(legacy/'generated.obj'),'--unit','unit','--symbol','entry','--format','json','--fail-under','100']
        known=json.loads(run(command))
        for hint in known['generated_name_hints'].values():
            assert hint['kind']=='lifetime-helper' and hint['profile']=='msvc6' and not hint['owner_resolved']
        unknown=json.loads(run(command+['--target','package:'+str(legacy/'generated-package')]))
        assert unknown['generated_name_hints']=={'target':None,'base':None},'Package inherited current-project compiler knowledge'
        assert inputs()==before,'Recognition changed canonical inputs or captured output'
    print('diff_generated_workflow: passed')
if __name__=='__main__':main()
