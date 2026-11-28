"""Aggregate package CLI, independent of project files and original image access."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--cli',type=Path,required=True);parser.add_argument('--driver',type=Path,required=True);args=parser.parse_args()
    cli=str(args.cli.resolve());driver=str(args.driver.resolve())
    def run(command,extra=(),code=0):
        result=subprocess.run(command+list(extra),capture_output=True,text=True,encoding='utf-8',timeout=60)
        assert result.returncode==code,(result.returncode,result.stdout,result.stderr)
        return result
    with tempfile.TemporaryDirectory(prefix='diffzilla-package-report-cli-') as temporary:
        root=Path(temporary);run([driver,'--emit-fixture',str(root)])
        project=root/'project';image=root/'original.exe';packet=root/'packet'
        exported=run([cli,'export',str(project),'--image',str(image),'--out',str(packet),'--all'],code=3)
        # Every module is written; only bytes no module claims stay out of the package.
        assert 'Not complete:' in exported.stdout and 'Exported 1 of 1 modules' in exported.stdout,exported.stdout
        before={str(p.relative_to(packet)):hashlib.sha256(p.read_bytes()).hexdigest() for p in packet.rglob('*') if p.is_file()}
        command=[cli,'diff','-','--target','package:'+str(packet),'--all','--rebuilt-root',str(packet)]
        extra=['--format','json','--fail-under','100']
        report=json.loads(run(command,extra).stdout)
        assert report['source']=='package' and report['schema']=='diffzilla.diff-report' and report['schema_version']==5
        assert report['project']['project_digest'] is None and report['project']['toolchain'] is None
        assert report['summary']['code']['target_bytes']==report['summary']['code']['fully_matched_bytes']==6 and report['gate']['passed']
        assert report['image']['size'] is None and not report['image']['identity_verified'] and report['scope']['all_units']
        assert report['settings']['configuration_sha256'] is None and not report['capabilities']['project_settings']
        assert not report['symbols'][0]['target_bytes_verified'] and report['symbols'][0]['file_offset'] is None
        assert report['package']['package_format']=='diffzilla-package' and report['package']['package_revision']==2
        assert report['package']['byte_basis']=='raw-image' and report['project']['mapping_identity_version']==2
        verified=json.loads(run(command,extra+['--image',str(image)]).stdout)
        assert verified['summary']==report['summary'] and verified['image']['identity_verified']
        assert verified['symbols'][0]['target_bytes_verified'] and verified['symbols'][0]['target_geometry_verified'] and verified['symbols'][0]['file_offset']==512
        rows=json.loads(run(command,extra+['--row-limit','1']).stdout)
        assert rows['summary']==report['summary'] and len(rows['symbols'][0]['rows'])==1
        destination=root/'native-package-report.json';published=run(command,extra+['--report',str(destination)])
        assert destination.read_bytes()==published.stdout.encode('utf-8') and json.loads(published.stdout)==report
        run(command,extra+['--report',str(destination)],1)
        refused=run(command,extra+['--report',str(packet/'report.json')],1)
        assert not refused.stdout and not (packet/'report.json').exists()
        selected=[cli,'diff','-','--target','package:'+str(packet),'--unit','unit','--rebuilt-object',str(root/'rebuilt.obj')]
        assert json.loads(run(selected,extra).stdout)['summary']==report['summary']
        for tail in (['--unit','unit'],['--module','unit'],['--base-symbol','Entry'],['--rebuilt-object',str(root/'rebuilt.obj')]):run(command,tail,2)
        run([cli,'diff','-','--target','package:'+str(packet),'--all'],extra,1)
        invalid=selected.copy();invalid[invalid.index('unit')]='absent';run(invalid,extra,1)
        run(command,['--format','invalid'],1)
        for policy in ('on','off'):
            denied=run(command,extra+['--masks',policy],1)
            assert not denied.stdout and 'do not accept project mask overrides' in denied.stderr
        wrong=root/'wrong.exe';data=bytearray(image.read_bytes());data[0x201]^=1;wrong.write_bytes(data)
        run(command,extra+['--image',str(wrong)],1)
        # A package report neither reopens its source project nor needs the image.
        shutil.rmtree(project);image.rename(root/'image-away.exe')
        assert json.loads(run(command,extra).stdout)==report
        data=bytearray((root/'rebuilt.obj').read_bytes());raw=struct.unpack_from('<I',data,40)[0];data[raw+1]=2;(root/'rebuilt.obj').write_bytes(data)
        failed=root/'failed-package-gate.json';changed=json.loads(run(selected,extra+['--report',str(failed)],3).stdout)
        assert changed['summary']['strict_percent']<100 and not changed['gate']['passed'] and json.loads(failed.read_bytes())==changed
        mask_file=root/'reviewed-masks.csv'
        import csv
        with mask_file.open('w',encoding='utf-8',newline='') as output:
            writer=csv.writer(output)
            writer.writerow(['id','image_sha256','unit','location','symbol','offset','size','side','kind','note','patch','confirmed_large'])
            writer.writerow(['review',report['image']['sha256'],'unit','symbol','entry',1,1,'target','unsolved','Synthetic reviewed immediate','','false'])
        masked=json.loads(run(selected,extra+['--mask-file',str(mask_file)]).stdout)
        assert masked['summary']==changed['summary'] and masked['effective_summary']['strict_percent']==100 and masked['gate']['passed']
        assert masked['summary']['fully_matched_logical_symbols']==0 and masked['effective_summary']['fully_matched_logical_symbols']==0
        assert masked['score_basis']=='masked' and masked['mask_coverage']['target_excluded_bytes']==1 and masked['capabilities']['masks']
        assert masked['settings']['configuration_sha256'] is None and masked['settings']['mask_configuration_sha256']
        lf_masks=root/'lf-masks.csv';lf_masks.write_bytes(mask_file.read_bytes().replace(b'\r\n',b'\n'))
        assert json.loads(run(selected,extra+['--mask-file',str(lf_masks)]).stdout)==masked
        lone_cr=root/'lone-cr.csv';lone_cr.write_bytes(mask_file.read_bytes().replace(b'\r\n',b'\r'))
        run(selected,extra+['--mask-file',str(lone_cr)],1)
        inactive=json.loads(run(selected,extra+['--mask-file',str(mask_file),'--masks','off'],3).stdout)
        assert inactive['summary']==changed['summary'] and inactive['score_basis']=='raw'
        assert inactive['settings_sha256']!=masked['settings_sha256']
        assert 'Effective:' in run(selected,['--mask-file',str(mask_file)]).stdout
        masked_file=root/'masked-report.json'
        published=run(selected,extra+['--mask-file',str(mask_file),'--report',str(masked_file)])
        assert masked_file.read_bytes()==published.stdout.encode('utf-8')
        run(selected,extra+['--mask-file',str(root/'no-masks.csv')],1)
        invalid_masks=root/'invalid-masks.csv';invalid_masks.write_text('id,invalid\n',encoding='utf-8')
        run(selected,extra+['--mask-file',str(invalid_masks)],1)
        run(selected+['--symbol','entry'],['--mask-file',str(mask_file)],2)
        missing=selected[:-1]+[str(root/'missing.obj')];unavailable=json.loads(run(missing,['--format','json','--fail-under','0'],3).stdout)
        assert not unavailable['threshold_ready'] and unavailable['summary']['code']['target_bytes']==6 and unavailable['units'][0]['object_sha256'] is None
        after={str(p.relative_to(packet)):hashlib.sha256(p.read_bytes()).hexdigest() for p in packet.rglob('*') if p.is_file()}
        assert before==after,'Aggregate report changed its package inputs'
        assert not list(root.glob('.diffzilla-report-*.tmp'))
    print('diff_package_report_workflow: passed')
if __name__=='__main__':main()
