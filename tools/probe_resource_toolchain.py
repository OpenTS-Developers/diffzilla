"""Compile/link private synthetic resources; generated PE images are data only."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from probe_diff_toolchain import environment

def sha(data): return hashlib.sha256(data).hexdigest()
def encoded(named,value):
    return b'N'+struct.pack('<I',len(value)//2)+value if named else b'I'+struct.pack('<I',value)
def pe_resources(data):
    pe=struct.unpack_from('<I',data,0x3c)[0];optional=pe+24
    count=struct.unpack_from('<H',data,pe+6)[0];table=optional+struct.unpack_from('<H',data,pe+20)[0]
    root,size=struct.unpack_from('<II',data,optional+96+16)
    headers=struct.unpack_from('<I',data,optional+60)[0]
    def raw(rva,length):
        if rva<headers and length<=headers-rva:return rva
        for n in range(count):
            start,raw_size,file=struct.unpack_from('<III',data,table+n*40+12)
            if start<=rva and rva-start<raw_size and length<=raw_size-(rva-start):return file+rva-start
        raise ValueError('Probe data has no complete file backing')
    def metadata(offset,length):
        if offset>size or length>size-offset:raise ValueError('Probe metadata exceeds declared directory')
        return raw(root+offset,length)
    dirs=set();leaves=set();active=set();events=[];rows=[]
    def visit(offset,key,depth):
        if depth>16 or len(events)>256:raise ValueError('Unexpected probe graph scale')
        if offset in active:raise ValueError('Cyclic probe graph')
        active.add(offset);dirs.add(offset);at=metadata(offset,16)
        named,ids=struct.unpack_from('<HH',data,at+12);metadata(offset,16+8*(named+ids))
        events.append([key.hex(),True])
        for n in range(named+ids):
            name,target=struct.unpack_from('<II',data,at+16+n*8)
            is_name=bool(name&0x80000000)
            if is_name!=(n<named):raise ValueError('Unexpected probe name partition')
            if is_name:
                off=name&0x7fffffff;units=struct.unpack_from('<H',data,metadata(off,2))[0]
                if units>128:raise ValueError('Unexpected probe name scale')
                start=metadata(off,2+units*2)+2;part=encoded(True,data[start:start+units*2])
            else:part=encoded(False,name)
            path=key+part
            if target&0x80000000:visit(target&0x7fffffff,path,depth+1)
            else:
                leaves.add(target);record=metadata(target,16);rva,length,page,reserved=struct.unpack_from('<IIII',data,record)
                start=raw(rva,length);payload=data[start:start+length]
                rows.append(dict(key=path.hex(),rva=rva,size=length,codepage=page,reserved=reserved,sha256=sha(payload)))
                events.append([path.hex(),False])
        active.remove(offset)
    visit(0,b'',1)
    return dict(root=root,directory_bytes=size,directories=len(dirs),data_entries=len(leaves),events=events,rows=sorted(rows,key=lambda row:row['key']))
def res_order(data):
    result=[];at=0
    def identifier(pos,end):
        first=struct.unpack_from('<H',data,pos)[0];pos+=2
        if first==0xffff:return encoded(False,struct.unpack_from('<H',data,pos)[0]),pos+2
        text=bytearray()
        while first:
            text.extend(struct.pack('<H',first));first=struct.unpack_from('<H',data,pos)[0];pos+=2
            if pos>end:raise ValueError('Unterminated probe RES identifier')
        return encoded(True,bytes(text)),pos
    while at<len(data):
        length,header=struct.unpack_from('<II',data,at)
        if header<8 or header>4096 or length>4096 or at+header+length>len(data):raise ValueError('Unexpected probe RES record')
        type_key,cursor=identifier(at+8,at+header);name_key,cursor=identifier(cursor,at+header);cursor=(cursor+3)&~3
        language=struct.unpack_from('<H',data,cursor+6)[0]
        if length:result.append((type_key+name_key+encoded(False,language)).hex())
        at=(at+header+length+3)&~3
    return result

def run(command,cwd,env,log):
    result=subprocess.run([str(x) for x in command],cwd=cwd,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=30)
    log.write_bytes(result.stdout)
    if result.returncode:raise RuntimeError(f'Tool exit {result.returncode}: inspect {log}')
    return result.stdout.decode('ascii',errors='replace')
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for flag in ('rc','linker','native-checker','out'):parser.add_argument('--'+flag,type=Path,required=True)
    parser.add_argument('--profile',required=True);parser.add_argument('--bin-dir',type=Path,action='append',default=[])
    args=parser.parse_args()
    for tool in (args.rc,args.linker,args.native_checker):
        if not tool.is_absolute() or not tool.is_file():raise ValueError('Choose explicit absolute tool paths')
    if not args.out.is_absolute():raise ValueError('Choose a new absolute output directory')
    args.out.mkdir();env=environment([args.rc.parent,args.linker.parent,*args.bin_dir])
    versions={}
    for name,tool in (('rc',args.rc),('linker',args.linker)):
        process=subprocess.run([str(tool),'/?'],cwd=args.out,env=env,capture_output=True,timeout=30)
        raw=process.stdout+process.stderr;(args.out/(name+'-version.txt')).write_bytes(raw)
        versions[name]=dict(sha256=sha(tool.read_bytes()),banner=raw.decode('ascii',errors='replace').splitlines()[:4])
    definitions=[('302','0x3020, 0x3021'),('101','0x1010, 0x1011'),('Alpha','0x4141, 0x4142')]
    observations=dict(schema_version=1,profile=args.profile,collector_sha256=sha(Path(__file__).read_bytes()),tools=versions,native_checker_sha256=sha(args.native_checker.read_bytes()),environment_helper_sha256=sha(Path(__file__).with_name('probe_diff_toolchain.py').read_bytes()),cases=[])
    for label,entries in (('forward',definitions),('reverse',list(reversed(definitions)))):
        root=args.out/label;root.mkdir();source='LANGUAGE 9, 1\r\n'+''.join(f'{name} 10\r\nBEGIN\r\n {payload}\r\nEND\r\n' for name,payload in entries)
        (root/'probe.rc').write_bytes(source.encode('ascii'))
        run([args.rc,'/r','/fo','probe.res','probe.rc'],root,env,root/'rc.txt')
        run([args.linker,'/nologo','/dll','/noentry','/nodefaultlib','/machine:ix86','/out:probe.dll','probe.res'],root,env,root/'link.txt')
        image=(root/'probe.dll').read_bytes();resource=(root/'probe.res').read_bytes()
        if len(image)>8*1024*1024 or len(resource)>1024*1024:raise ValueError('Unexpected synthetic output size')
        decoded=pe_resources(image);facts=['diffzilla.resources.probe.v1',sha(image),str(decoded['root']),str(decoded['directories']),str(decoded['data_entries']),str(len(decoded['rows']))]
        lines=['\t'.join(facts)]+['\t'.join(str(row[key]) for key in ('key','rva','size','codepage','reserved','sha256')) for row in decoded['rows']]
        expected=root/'expected.tsv';expected.write_bytes(('\n'.join(lines)+'\n').encode('utf-8'))
        run([args.native_checker,'--check',root/'probe.dll',expected],root,env,root/'native.txt')
        observations['cases'].append(dict(label=label,source_order=[name for name,_ in entries],source_sha256=sha(source.encode('ascii')),image_sha256=sha(image),res_sha256=sha(resource),res_order=res_order(resource),resources=decoded))
    output=run([args.native_checker,'--compare',args.out/'forward/probe.dll',args.out/'reverse/probe.dll'],args.out,env,args.out/'native-comparison.txt')
    comparison=dict(line.split('=',1) for line in output.splitlines() if '=' in line)
    left,right=(case['resources'] for case in observations['cases'])
    def ordered(value):return [row['key'] for row in sorted(value['rows'],key=lambda row:(row['rva'],row['key']))]
    expected=dict(resource_set=sorted(row['key'] for row in left['rows'])==sorted(row['key'] for row in right['rows']),tree_order=left['events']==right['events'],content={row['key']:(row['size'],row['sha256']) for row in left['rows']}=={row['key']:(row['size'],row['sha256']) for row in right['rows']},start_order=ordered(left)==ordered(right),layout={row['key']:(row['rva'],row['size']) for row in left['rows']}=={row['key']:(row['rva'],row['size']) for row in right['rows']})
    assert comparison=={key:str(value).lower() for key,value in expected.items()},(comparison,expected)
    observations['comparison']=comparison
    (args.out/'observations.json').write_bytes(json.dumps(observations,indent=2).encode('utf-8')+b'\n')
    print(args.profile,comparison)
if __name__=='__main__':main()
