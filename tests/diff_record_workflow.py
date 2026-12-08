"""RTTI record scope and retained allocations through the real CLI; no fixture is executed."""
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
        assert result.returncode==expected,(command,result.returncode,result.stdout,result.stderr)
        return result
    with tempfile.TemporaryDirectory(prefix='diffzilla-record-scope-') as temporary:
        root=Path(temporary);run([str(args.driver.resolve()),'--emit-fixture',str(root)])
        def hashes():
            return {p.relative_to(root).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file() and '.local' not in p.parts}
        before=hashes();command=[str(args.cli.resolve()),'diff',str(root/'project'),'--image',str(root/'original.exe'),
            '--rebuilt-object',str(root/'rebuilt.obj'),'--unit','unit','--symbol','record','--format','json']
        record=json.loads(run(command+['--fail-under','100']).stdout)
        assert record['data_scope']=='record' and record['strict_percent']==100 and record['extent_confirmed']
        assert record['target_bytes']==record['base_bytes']==16 and record['data_statistics']['fields']==1
        assert record['data_statistics']['equal_fields']==1 and record['data_statistics']['equal_value_bytes']==12
        scope=record['data_record_scope'];assert scope['version']==2 and scope['record_view_available'] and scope['selected_scope']=='record'
        assert scope['target']['profile']=='msvc6' and scope['target']['profile_record_bytes']==16
        assert scope['target']['allocation_bytes']==32 and scope['target']['unclassified_trailing_bytes']==16
        assert scope['base']['profile'] is None and scope['base']['kind'] is None and scope['base']['profile_record_bytes'] is None
        assert scope['base']['allocation_bytes']==16 and scope['base']['comparison_bytes']==16
        assert scope['allocation_comparison']['strict_percent']==50 and scope['record_comparison']['strict_percent']==100
        assert scope['unclassified_comparison']['target_bytes']==16 and scope['unclassified_comparison']['base_bytes']==0
        assert scope['unclassified_comparison']['strict_percent']==0 and not scope['unclassified_comparison']['extent_confirmed']
        assert not scope['allocation_padding_inference'] and not scope['trailing_padding_inference']
        allocation=json.loads(run(command+['--data-scope','allocation'],3).stdout)
        assert allocation['data_scope']=='allocation' and allocation['strict_percent']==50 and allocation['target_bytes']==32
        assert not allocation['data_padding_analysis'] and allocation['padding_analysis'] is None
        assert any(row['target_offset'] is not None and row['target_offset']>=16 for row in allocation['rows'])
        run(command+['--data-scope','allocation','--fail-under','100'],3)
        limited=json.loads(run(command+['--row-limit','0']).stdout)
        assert not limited['rows'] and limited['strict_percent']==100
        assert limited['data_record_scope']['allocation_comparison']['strict_percent']==50
        assert limited['data_record_scope']['unclassified_comparison']['target_bytes']==16
        wider=command.copy();wider[wider.index('--rebuilt-object')+1]=str(root/'wide.obj')
        wrong=json.loads(run(wider,3).stdout)
        assert wrong['strict_percent']<100 and wrong['base_bytes']==24
        assert wrong['data_record_scope']['base']['comparison_bytes']==24
        assert wrong['data_record_scope']['base']['profile_record_bytes'] is None
        assert wrong['data_record_scope']['base']['unclassified_trailing_bytes']==0,'Original ABI trimmed an unknown rebuilt layout'
        run(wider+['--fail-under','100'],3)
        text_command=command.copy();text_command[text_command.index('--format')+1]='text'
        text=run(text_command).stdout
        assert 'Data scope record' in text and 'unclassified tails 16 / 0' in text and 'all bytes retained' in text
        package=json.loads(run(command+['--target','package:'+str(root/'package')]).stdout)
        assert package['source']=='package' and package['data_record_scope'] is None and package['data_scope']=='object'
        run(command+['--target','package:'+str(root/'package'),'--data-scope','record'],1)
        raw_package=json.loads(run(command+['--target','package:'+str(root/'package'),'--data-scope','allocation'],3).stdout)
        assert raw_package['strict_percent']==50 and not raw_package['data_padding_analysis']
        run(command+['--data-scope','bogus'],1)
        aggregate=command.copy();i=aggregate.index('--symbol');del aggregate[i:i+2]
        run(aggregate+['--data-scope','record'],2)
        batch=json.loads(run(aggregate+['--row-limit','0'],3).stdout)
        assert batch['settings']['data_record_scope_version']==2 and batch['settings']['rebuilt_record_profile'] is None
        assert batch['summary']['logical_symbols']==batch['summary']['fully_matched_logical_symbols']==1
        assert batch['summary']['denominator']==batch['summary']['data']['target_bytes']==32
        assert batch['summary']['data']['fully_matched_bytes']==16 and batch['summary']['strict_percent']==50
        assert not batch['threshold_ready'] and not batch['summary']['extent_confirmed'] and len(batch['symbols'])==2
        context,definition=batch['symbols']
        assert definition['state']=='exact' and definition['data_scope']=='record' and definition['target_bytes']==definition['base_bytes']==16
        assert context['definition_id']==definition['id'] and context['unclassified'] and not context['count_symbol']
        assert context['state']=='extent-unconfirmed' and context['target_bytes']==16 and context['base_bytes']==0
        assert all('rows' not in scope for scope in batch['symbols'])
        run(aggregate+['--fail-under','100'],3)
        batch_text=aggregate.copy();batch_text[batch_text.index('--format')+1]='text'
        assert 'Unclassified allocation context still counts toward data coverage' in run(batch_text,3).stdout
        wide_batch=aggregate.copy();wide_batch[wide_batch.index('--rebuilt-object')+1]=str(root/'wide.obj')
        wide_report=json.loads(run(wide_batch,3).stdout)
        assert wide_report['summary']['denominator']==40 and wide_report['summary']['data']['base_only_bytes']==8
        assert wide_report['symbols'][1]['base_only_coordinates']['ranges']==[{'offset':16,'size':8}]
        package_batch=json.loads(run(aggregate+['--target','package:'+str(root/'package')]).stdout)
        assert package_batch['source']=='package' and package_batch['capabilities']['data_record_scopes']
        assert package_batch['settings']['data_record_scope_version']==2
        assert all('data_record_scope' not in scope and not scope.get('unclassified',False) for scope in package_batch['symbols'])
        assert hashes()==before,'Record comparison changed canonical inputs or object bytes'
    print('diff_record_workflow: passed')
if __name__=='__main__':main()
