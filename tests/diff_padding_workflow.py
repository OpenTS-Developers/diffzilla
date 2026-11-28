"""Padding evidence from a real saved mapping and independent synthetic COFF."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import struct
import tempfile


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--driver',type=Path,required=True);parser.add_argument('--cli',type=Path,required=True)
    args=parser.parse_args()
    def run(command,code=0):
        result=subprocess.run(command,capture_output=True,text=True,encoding='utf-8',timeout=60)
        assert result.returncode==code,(result.returncode,result.stdout,result.stderr)
        return result
    with tempfile.TemporaryDirectory(prefix='diffzilla-padding-') as temporary:
        root=Path(temporary);run([str(args.driver.resolve()),'--emit-fixture',str(root)])
        def inputs():
            return {p.relative_to(root).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file() and '.local' not in p.parts}
        before=inputs()
        coff=(root/'rebuilt.obj').read_bytes()
        assert struct.unpack_from('<I',coff,56)[0]&0x1000 and struct.unpack_from('<I',coff,36)[0]==13

        command=[str(args.cli.resolve()),'diff',str(root/'project'),'--image',str(root/'original.exe'),
                 '--rebuilt-object',str(root/'rebuilt.obj')]
        single=command+['--symbol','chars']
        observed=json.loads(run(single+['--format','json']).stdout)
        padding=observed['padding_analysis'];tail=padding['target']
        assert padding['paired_data_scope'] and padding['affects_scores']
        assert tail['unconfirmed_tail']==tail['probable_zero_tail']=={'offset':13,'size':3}
        assert tail['unconfirmed_tail_backed'] and not tail['unconfirmed_tail_has_fields'] and not tail['unconfirmed_tail_fields_uncertain']
        assert observed['strict_percent']==100 and observed['physical_comparison']['strict_percent']==81.25 and not observed['extent_confirmed'] and observed['data_statistics']['state']=='extent-unconfirmed'
        assert observed['target_bytes']==16 and observed['base_bytes']==13 and observed['base_name']=='_chars'
        assert 'probable zero tail at offset 13' in run(single).stdout
        prefix=json.loads(run(single+['--format','json','--row-limit','0']).stdout)
        assert prefix['padding_analysis']==padding and prefix['strict_percent']==observed['strict_percent'] and not prefix['rows']
        run(single+['--fail-under','0'],3)
        report=json.loads(run(command+['--unit','unit','--format','json']).stdout)
        assert report['capabilities']['padding_evidence'] and report['capabilities']['padding_policy']
        record=next(x for x in report['symbols'] if x.get('symbol_id')=='chars')
        assert record['padding_analysis']==padding and not record['extent_confirmed']
        assert report['summary']['data']['target_bytes']==13 and report['summary']['probable_padding_bytes']==3 and not report['threshold_ready']
        physical=json.loads(run(single+['--format','json','--padding','objdiff'],3).stdout)
        assert physical['strict_percent']==81.25 and not physical['padding_analysis']['affects_scores']
        shown=json.loads(run(single+['--format','json','--show-padding']).stdout)
        assert shown['strict_percent']==100 and shown['rows'][0]['target_length']==16 and observed['rows'][0]['target_length']==13
        layout=json.loads(run(command+['--unit','unit','--format','json','--padding','report']).stdout)
        assert layout['summary']['strict_percent']==100 and not layout['threshold_ready']
        included=json.loads(run(command+['--unit','unit','--format','json','--padding','objdiff'],3).stdout)
        assert included['summary']['data']['target_bytes']==16 and included['summary']['probable_padding_bytes']==3
        assert included['summary']['strict_percent']==81.25 and included['settings_sha256']!=report['settings_sha256']
        run(single+['--padding','bad'],1)
        assert inputs()==before,'Padding observation changed canonical inputs'
        # A real content mismatch and a probable tail exercise separate coverage.
        changed=bytearray(coff);raw_offset=struct.unpack_from('<I',coff,40)[0]
        assert changed[raw_offset]==ord('a');changed[raw_offset]=ord('x')
        (root/'rebuilt.obj').write_bytes(changed)
        mask_file=root/'project/diff/masks.csv';mask_file.parent.mkdir(exist_ok=True)
        def save_mask(offset,size):
            mask_file.write_text(
                'id,image_sha256,unit,location,symbol,offset,size,side,kind,note,patch,confirmed_large\n'
                f'review,{observed["image_sha256"]},unit,symbol,chars,{offset},{size},target,unsolved,Reviewed synthetic bytes,,false\n',
                encoding='utf-8',newline='\n')
        def masked_report(*extra,code=0):
            before=inputs()
            result=json.loads(run(command+['--unit','unit','--format','json']+list(extra),code).stdout)
            assert inputs()==before,'Padding/mask composition changed inputs'
            return result
        save_mask(0,1);masked=masked_report()
        assert abs(masked['summary']['strict_percent']-1200/13)<1e-8
        assert masked['effective_summary']['strict_percent']==100 and masked['effective_summary']['denominator']==12
        assert masked['mask_coverage']['target_excluded_bytes']==1 and masked['summary']['probable_padding_bytes']==3
        assert not masked['threshold_ready'] and masked['score_basis']=='masked-and-padding'
        save_mask(13,3);omitted=masked_report(code=3)
        assert omitted['summary']['denominator']==omitted['effective_summary']['denominator']==13
        assert omitted['mask_coverage']['target_excluded_bytes']==0
        assert abs(omitted['effective_summary']['strict_percent']-1200/13)<1e-8
        included=masked_report('--padding','objdiff',code=3)
        assert included['summary']['denominator']==16 and included['effective_summary']['denominator']==13
        assert included['mask_coverage']['target_excluded_bytes']==3
        assert included['summary']['probable_padding_bytes']==included['effective_summary']['probable_padding_bytes']==3
        assert abs(included['effective_summary']['strict_percent']-1200/13)<1e-8 and not included['threshold_ready']

    print('diff_padding_workflow: passed')

if __name__=='__main__':main()
