"""Observe source-generated literal records with an explicit trusted compiler.
No link or generated-image execution. All outputs stay in a new private directory.
"""
import argparse
import hashlib
import json
from pathlib import Path
from coff_reader import CoffObject
from probe_diff_toolchain import environment, run

ROOT=Path(__file__).resolve().parents[1]
def sha(data):return hashlib.sha256(data).hexdigest()
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler',type=Path,required=True)
    parser.add_argument('--bin-dir',type=Path,action='append',default=[])
    parser.add_argument('--profile',required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    source=ROOT/'tests/fixtures/diff-literals/probe.cpp';(output/'probe.cpp').write_bytes(source.read_bytes())
    env=environment([args.compiler.parent,*args.bin_dir]);env['TMP']=env['TEMP']=str(output)
    receipt={'schema':1,'profile':args.profile,'source_sha256':sha(source.read_bytes()),
        'collector_sha256':sha(Path(__file__).read_bytes()),'reader_sha256':sha((ROOT/'tools/coff_reader.py').read_bytes()),
        'compiler_sha256':sha(args.compiler.read_bytes()),'commands':[],'variants':{}}
    receipt['commands'].append(run([args.compiler,'/?'],output,env,output/'compiler-version.txt'))
    receipt['compiler_banner']=(output/'compiler-version.txt').read_text(encoding='utf-8',errors='replace').splitlines()[:3]
    receipt['compiler_tools']={p.name:sha(p.read_bytes()) for p in args.compiler.parent.iterdir()
        if p.name.upper() in {'CL.EXE','C1.DLL','C1XX.DLL','C2.EXE','C2.DLL'}}
    for name,flags in [('od',['/Od']),('o2',['/O2'])]:
        command=[args.compiler,'/nologo','/c','/W3','/Gy','/Zl',*flags,'/Fo'+name+'.obj','/Fd'+name+'.pdb','probe.cpp']
        receipt['commands'].append(run(command,output,env,output/(name+'-compile.txt')))
        raw=(output/(name+'.obj')).read_bytes();obj=CoffObject(raw)
        records=[]
        for symbol in obj.symbols:
            if symbol.section<=0 or symbol.storage not in (2,3) or symbol.type&0x30==0x20:continue
            section=obj.sections[symbol.section-1]
            if section.ignored or symbol.name==section.name:continue
            if not symbol.name.startswith(('__real@','??_C@','$T','$SG','?named_','_named_')):continue
            records.append({'name':symbol.name,'offset':symbol.value,'size':section.size,
                'selection':obj.selection(section),'storage':symbol.storage,'kind':section.kind,
                'bytes':obj.payload(section)[symbol.value:].hex()})
        receipt['variants'][name]={'object_sha256':sha(raw),'records':records}
    (output/'observations.json').write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf-8',newline='\n')
    print(args.profile,[(name,len(value['records'])) for name,value in receipt['variants'].items()])
if __name__=='__main__':main()
