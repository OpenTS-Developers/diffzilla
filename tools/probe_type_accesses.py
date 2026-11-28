"""Observe legacy compiler file accesses with an explicitly selected tracking SDK.

Only source-generated fixtures in a new output directory are compiled. Neither
objects nor images produced by a fixture compiler are ever executed. This is an
observation probe, not a complete dependency or freshness certificate.
"""
import argparse
import ctypes
import hashlib
import json
import ntpath
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess

REPOSITORY=Path(__file__).resolve().parents[1]
FIXTURES=REPOSITORY/"tests/fixtures/type-access-tracing"
HOST=Path(__file__).with_name("type_access_probe_host.cs")
SOURCES=("unit.cpp","selected.h","nested.h","shadow.h","missing.cpp","unused.h")
SDK_FILES=("BuildXL.Processes.dll","BuildXL.Utilities.Core.dll","BuildXL.Native.dll",
           "x64/BuildXLNatives.dll","x64/DetoursServices.dll","x86/DetoursServices.dll")

def digest(path):
    if path.stat().st_size>128*1024*1024:raise ValueError("Probe input file exceeds 128 MiB")
    return hashlib.sha256(path.read_bytes()).hexdigest()

def execute(command,cwd,env,log,timeout=45):
    result=subprocess.run(list(map(str,command)),cwd=cwd,env=env,stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    (log.parent/(log.name+"-stdout.bin")).write_bytes(result.stdout)
    (log.parent/(log.name+"-stderr.bin")).write_bytes(result.stderr)
    return result

def windows_directory():
    buffer=ctypes.create_unicode_buffer(32768)
    length=ctypes.windll.kernel32.GetWindowsDirectoryW(buffer,len(buffer))
    if not length or length>=len(buffer):raise OSError("Cannot locate the Windows directory")
    return Path(buffer.value)


def clean_environment(bins,temporary):
    env=os.environ.copy()
    for key in list(env):
        if key.upper() in {"CL","_CL_","LINK","_LINK_","INCLUDE","LIB","LIBPATH"}:del env[key]
    system=windows_directory()
    env["SystemRoot"]=str(system);env["WINDIR"]=str(system)
    env["PATH"]=os.pathsep.join(map(str,[*bins,system/"System32"]))
    env["TEMP"]=str(temporary);env["TMP"]=str(temporary)
    return env

def compiler_imports(path):
    if path.stat().st_size>128*1024*1024:raise ValueError("Compiler PE exceeds 128 MiB")
    data=path.read_bytes()
    def u16(at):return struct.unpack_from("<H",data,at)[0]
    def u32(at):return struct.unpack_from("<I",data,at)[0]
    pe=u32(0x3c)
    if data[:2]!=b"MZ" or data[pe:pe+4]!=b"PE\0\0" or u16(pe+4)!=0x14c:raise ValueError("Choose an i386 compiler PE")
    count=u16(pe+6);optional=pe+24;optional_size=u16(pe+20)
    if count>96 or optional_size<112 or u16(optional)!=0x10b:raise ValueError("Unsupported compiler PE headers")
    table=optional+optional_size
    def offset(rva):
        for n in range(count):
            at=table+n*40;size=u32(at+16);start=u32(at+12);raw=u32(at+20)
            if start<=rva<start+size:
                result=raw+rva-start
                if result>=len(data):break
                return result
        raise ValueError("Unbacked compiler import RVA")
    imported=[];rva=u32(optional+104)
    for n in range(4096):
        at=offset(rva+n*20)
        if data[at:at+20]==bytes(20):return sorted(set(imported))
        name=offset(u32(at+12));end=data.find(b"\0",name,name+256)
        if end<0:raise ValueError("Invalid compiler import name")
        imported.append(data[name:end].decode("ascii").lower())
    raise ValueError("Compiler import limit exceeded")

def coff_extent(path):
    data=path.read_bytes()
    machine,count,_,symbols,num_symbols,optional,_=struct.unpack_from("<HHIIIHH",data)
    if machine!=0x14c or optional:raise ValueError("Expected ordinary i386 fixture COFF")
    strings=symbols+18*num_symbols
    index=0
    while index<num_symbols:
        at=symbols+18*index;raw=data[at:at+8]
        if raw[:4]==bytes(4):
            name=strings+struct.unpack_from("<I",raw,4)[0];end=data.index(0,name);name=data[name:end]
        else:name=raw.split(b"\0")[0]
        value,section=struct.unpack_from("<Ih",data,at+8)
        if name==b"_probe":
            if section==0:return value
            if not 0<section<=count:raise ValueError("Invalid probe storage")
            return struct.unpack_from("<I",data,20+(section-1)*40+16)[0]-value
        index+=1+data[at+17]
    raise ValueError("Probe definition is absent")

def normalized_coff(path):
    data=bytearray(path.read_bytes());data[4:8]=bytes(4)
    return bytes(data)

def canonical(path):
    if path.startswith("\\??\\"):path=path[4:]
    if path.startswith("\\\\?\\"):path=path[4:]
    return ntpath.normcase(ntpath.normpath(path))

def relative_access(path,root):
    value=canonical(path);prefix=canonical(str(root))
    if value==prefix:return "@WORK"
    if value.startswith(prefix+"\\"):return "@WORK/"+value[len(prefix)+1:].replace("\\","/")
    return None

def prepare(root):
    root.mkdir()
    for name in ("search-first","search-second","out","temp"):(root/name).mkdir()
    for name in ("unit.cpp","missing.cpp"):shutil.copyfile(FIXTURES/name,root/name)
    for name in ("selected.h","nested.h"):shutil.copyfile(FIXTURES/name,root/"search-second"/name)
    shutil.copyfile(FIXTURES/"unused.h",root/"search-first/unused.h")
    (root/".diffzilla-type-access-probe").write_text("source-generated only\n",encoding="utf-8",newline="\n")

def arguments(source="unit.cpp"):
    return ["/nologo","/c","/Z7","/Zl","/Isearch-first","/Isearch-second","/Foout/unit.obj","/Fdout/private.pdb","/Fpout/private.pch",source]

def trace(host,sdk,compiler,bins,root,name,args=None,control="normal"):
    output=root/(name+".json")
    request=dict(sdk=str(sdk),compiler=str(compiler),bin_dirs=list(map(str,bins)),cwd=str(root),
                 arguments=subprocess.list2cmdline(arguments() if args is None else args),out=str(root/"out"),temp=str(root/"temp"),
                 result=str(output),counter_control=control)
    file=root/(name+"-request.json");file.write_text(json.dumps(request),encoding="utf-8",newline="\n")
    result=execute([host,file],host.parent,None,root/(name+"-host"))
    if result.returncode:raise RuntimeError("Observation host refused; inspect "+str(root/(name+"-host-stderr.bin")))
    observed=json.loads(output.read_text(encoding="utf-8"))
    reads=[];failed=[];enumerations=[];read_names=[]
    for access in observed["accesses"]:
        path=relative_access(access["path"],root)
        if "Read" in access["requested"] and access["error"]==0:
            if not path or not path.startswith("@WORK/temp/"):
                read_names.append(ntpath.basename(canonical(access["path"])))
            if path and not path.startswith("@WORK/temp/"):reads.append(path)
        if access["error"] in (2,3) and path:failed.append(path)
        if "enumerat" in access["requested"].lower() or "findfirst" in access["operation"].lower():
            if path:enumerations.append(path)
    fact={key:observed[key] for key in ("exit","timed_out","killed","injection_failed","message_failure","messages","confirmed","semaphore","surviving_children","transport_confirmed","counter_control")}
    fact.update(reads=sorted(set(reads)),failed=sorted(set(failed)),enumerations=sorted(set(enumerations)),
                successful_read_names=sorted(set(read_names)),
                process_names=sorted({ntpath.basename(p["path"]).lower() for p in observed["processes"]}),
                spoofed_line_name_observed=any(ntpath.basename(a["path"]).lower()=="pretend-only.h" for a in observed["accesses"]))
    if observed["dependency_coverage_established"] or observed["compiler_support_coverage_established"]:raise ValueError("An observation probe claimed complete coverage")
    return fact

def observe(compiler,bins,profile,sdk,csc,out):
    for file in [compiler,csc,*[sdk/name for name in SDK_FILES]]:
        if not file.is_absolute() or not file.is_file():raise ValueError("Select explicit absolute tool files")
    imports=compiler_imports(compiler)
    out.mkdir();hostdir=out/"host";hostdir.mkdir();temporary=out/"host-temp";temporary.mkdir()
    before={str(file):digest(file) for file in [compiler,csc,*[sdk/name for name in SDK_FILES]]}
    refs=["System.dll","System.Core.dll","System.Web.Extensions.dll",*[str(sdk/name) for name in SDK_FILES[:3]]]
    host=hostdir/"probe.exe"
    command=[csc,"/nologo","/noconfig","/target:exe","/platform:x64","/out:"+str(host),*["/reference:"+name for name in refs],HOST]
    built=execute(command,hostdir,clean_environment(bins,temporary),hostdir/"compile")
    if built.returncode:raise RuntimeError("Probe host build failed; inspect "+str(hostdir))
    help_result=execute([compiler,"/?"],hostdir,clean_environment(bins,temporary),hostdir/"compiler-help")
    version=re.search(rb"Version\s+([0-9.]+)",help_result.stdout+help_result.stderr)
    if not version or not version.group(1).startswith(b"11." if profile=="msvc5" else b"12."):raise ValueError("Compiler help does not match the requested observed profile")
    root=out/"baseline";prepare(root)
    baseline=trace(host,sdk,compiler,bins,root,"baseline")
    baseline["object_extent"]=coff_extent(root/"out/unit.obj")
    traced=normalized_coff(root/"out/unit.obj")
    plain=execute([compiler,*arguments()],root,clean_environment(bins,root/"temp"),root/"untraced")
    if plain.returncode:raise RuntimeError("Untraced control compile failed")
    neutral=traced==normalized_coff(root/"out/unit.obj")
    positive_hashes={name:digest(root/name) for name in ("unit.cpp","search-second/selected.h","search-second/nested.h")}
    shutil.copyfile(FIXTURES/"shadow.h",root/"search-first/selected.h")
    shadow=trace(host,sdk,compiler,bins,root,"shadow")
    shadow["object_extent"]=coff_extent(root/"out/unit.obj")
    unchanged=positive_hashes=={name:digest(root/name) for name in positive_hashes}
    root=out/"missing";prepare(root)
    missing=trace(host,sdk,compiler,bins,root,"missing",arguments("missing.cpp"))
    root=out/"no-counter";prepare(root)
    no_counter=trace(host,sdk,compiler,bins,root,"no-counter",control="none")
    root=out/"lost-message";prepare(root)
    lost=trace(host,sdk,compiler,bins,root,"lost-message",control="lost-message")
    root=out/"enumeration";prepare(root)
    enum=trace(host,sdk,windows_directory()/"System32/cmd.exe",[],root,"enumeration",["/d","/c","dir /b search-first"])
    for fact in (baseline,shadow,no_counter,lost,enum):
        if fact["exit"] or fact["timed_out"] or fact["killed"] or fact["injection_failed"] or fact["message_failure"] or fact["surviving_children"]:raise ValueError("Unexpected observation failure")
    required={"@WORK/unit.cpp","@WORK/search-second/selected.h","@WORK/search-second/nested.h"}
    if not required.issubset(baseline["reads"]) or baseline["spoofed_line_name_observed"]:raise ValueError("Header/spoof control failed")
    if baseline["object_extent"]!=4 or shadow["object_extent"]!=8 or not unchanged:raise ValueError("Shadow-header invalidation control failed")
    if "@WORK/search-first/selected.h" not in baseline["failed"] or "@WORK/search-first/selected.h" not in shadow["reads"]:raise ValueError("Earlier-candidate lookup was not observed")
    if not missing["exit"] or not any(name.endswith("definitely-missing.h") for name in missing["failed"]):raise ValueError("Missing-include control failed")
    if no_counter["transport_confirmed"] or no_counter["semaphore"] or lost["transport_confirmed"] or lost["confirmed"]<=0:raise ValueError("Incomplete-counter control acquired authority")
    if "@WORK/search-first" not in enum["enumerations"]:raise ValueError("Directory enumeration was not observed")
    if not neutral:raise ValueError("Tracing changed fixture COFF beyond the timestamp control")
    if before!={str(file):digest(file) for file in [compiler,csc,*[sdk/name for name in SDK_FILES]]}:raise ValueError("A selected tool changed during observation")
    startup=[name for name in imports if name.startswith("mspdb")]
    return dict(schema=1,profile=profile,compiler_version=version.group(1).decode("ascii"),
                compiler_sha256=before[str(compiler)],host_compiler_sha256=before[str(csc)],collector_sha256=digest(Path(__file__)),host_source_sha256=digest(HOST),
                source_hashes={name:digest(FIXTURES/name) for name in SOURCES},sdk_hashes={name:before[str(sdk/name)] for name in SDK_FILES},
                compiler_imports=imports,startup_support_reads={name:name in baseline["successful_read_names"] for name in startup},
                traces=dict(baseline=baseline,shadow=shadow,missing=missing,no_counter=no_counter,lost_message=lost,enumeration=enum),
                normalized_coff_unchanged=neutral,unchanged_positive_inputs_before_shadow=unchanged,
                dependency_coverage_established=False,compiler_support_coverage_established=False,current_type_provenance_established=False)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler",type=Path,required=True)
    parser.add_argument("--bin-dir",type=Path,action="append",default=[])
    parser.add_argument("--profile",choices=("msvc5","msvc6"),required=True)
    parser.add_argument("--sdk",type=Path,required=True)
    parser.add_argument("--host-compiler",type=Path,required=True)
    parser.add_argument("--out",type=Path,required=True)
    args=parser.parse_args()
    if os.name!="nt":raise SystemExit(77)
    out=args.out.resolve()
    if out.exists():raise ValueError("Probe output directory must be new")
    facts=observe(args.compiler.resolve(),[args.compiler.resolve().parent,*[p.resolve() for p in args.bin_dir]],args.profile,args.sdk.resolve(),args.host_compiler.resolve(),out)
    (out/"observed.json").write_text(json.dumps(facts,indent=2)+"\n",encoding="utf-8",newline="\n")
    print(json.dumps({"profile":facts["profile"],"trials":len(facts["traces"]),"transport_confirmed":facts["traces"]["baseline"]["transport_confirmed"],"complete_coverage":False}))

if __name__=="__main__":main()
