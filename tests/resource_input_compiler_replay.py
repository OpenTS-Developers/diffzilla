"""Replay private synthetic RES/PE controls as data; never run linked images."""
import argparse
from pathlib import Path
import subprocess


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--driver',required=True,type=Path);parser.add_argument('--root',required=True,type=Path)
    args=parser.parse_args();count=0
    for compiler in ('vc5','vc6','current'):
        base=args.root/('resource-probe-'+compiler+'-final')
        for source in ('forward','reverse'):
            for image in ('forward','reverse'):
                result=subprocess.run([str(args.driver),'--compare',str(base/source/'probe.res'),str(base/image/'probe.dll')],capture_output=True,text=True,encoding='utf-8',timeout=30)
                assert result.returncode==0,(result.stdout,result.stderr)
                values=dict(line.split('=',1) for line in result.stdout.splitlines() if '=' in line)
                assert values==dict(keys='true',content='true',order=str(source==image).lower()),(compiler,source,image,values)
                count+=1
    print(f'Compiled RES-to-PE controls: {count} comparisons; keys/content retained, opposite packing order detected')


if __name__=='__main__':main()
