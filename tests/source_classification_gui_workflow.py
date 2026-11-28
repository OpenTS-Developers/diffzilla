"""Generate source-role fixtures and inspect their live diff; never execute a fixture PE."""
import argparse
import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from source_classification_compiler_workflow import run_case
from source_classification_workflow import ROOT, HEADERS, evidence, v


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--native-test',type=Path,required=True)
    parser.add_argument('--cli',type=Path,required=True)
    parser.add_argument('--gui-test',type=Path,required=True)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='source-classification-gui-') as temporary:
        root=Path(temporary)
        for name in ('raw','changed-token','restored-base'):
            def raw_base(data,tables):
                import struct
                struct.pack_into('<I',data,0x209,0x405000)
                tables['relocs']['caller-9']['observed_target']='0x5000'
            import struct
            patches=[] if name=='raw' else ([('rva',0x3082,bytes.fromhex('59594f00'),4)] if name=='changed-token'
                                           else [('rva',0x1009,struct.pack('<I',0x403070),4)])
            reply=run_case(args.native_test,root,name,patches,raw_base if name=='restored-base' else None)
            directory=root/name;native=directory/'native'
            rows=v.rows_at(native,'evidence',True);rows.append(evidence(json.loads(reply['detail'])))
            path=next((native/'evidence').glob('*.csv'))
            with path.open('w',encoding='utf-8',newline='') as stream:
                writer=csv.DictWriter(stream,fieldnames=HEADERS['evidence'],lineterminator='\n');writer.writeheader();writer.writerows(rows)
            packet=directory/'package'
            exported=subprocess.run([str(args.cli),'export',str(native),'--image',str(directory/'original.exe'),
                '--module','module','--out',str(packet)],capture_output=True,text=True,encoding='utf-8',timeout=90)
            assert exported.returncode==0,(name,exported.stdout,exported.stderr)
            env=os.environ.copy();env['DIFFZILLA_SOURCE_GUI_FIXTURE']=str(directory)
            env['DIFFZILLA_SOURCE_GUI_HEX']='48 45 59 59 4f 00' if name=='changed-token' else '48 45 4c 4c 4f 00'
            env['DIFFZILLA_SOURCE_GUI_COMPILER']='0' if name=='raw' else '1'
            result=subprocess.run([sys.executable,'-B',str(ROOT/'tests/run_qt_test.py'),'--test',str(args.gui_test),
                '--case','live_source_classification','--log',str(directory/'gui.txt')],env=env,capture_output=True,
                text=True,encoding='utf-8',timeout=90)
            assert result.returncode==0,(name,result.stdout,result.stderr)
    print('Raw/compiler source-role GUI bytes, labels and settings history passed')


if __name__=='__main__':main()
