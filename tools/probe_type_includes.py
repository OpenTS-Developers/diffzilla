"""Observe dependency-reporting capabilities of selected VC5/VC6 builds.

Uses only repository synthetic inputs in a new output directory. Generated
objects are data and never execute. Full raw logs remain in the private output;
portable facts contain no installation/workspace paths.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
from probe_diff_toolchain import environment

SOURCE=Path(__file__).resolve().parents[1]/"tests/fixtures/type-build-includes"
FILES=("unit.cpp","first.h","second.h","line_override.cpp")

def observe(compiler,bins,profile,out):
    compiler=Path(compiler)
    if not compiler.is_absolute() or not compiler.is_file():
        raise ValueError("Choose an absolute compiler executable")
    out.mkdir()
    for name in FILES:(out/name).write_bytes((SOURCE/name).read_bytes())
    env=environment([compiler.parent,*map(Path,bins)])
    trials={}
    for name,args in (
        ("show-includes",["/nologo","/c","/Z7","/showIncludes","/Founit.obj","/Fdprivate.pdb","unit.cpp"]),
        ("preprocess",["/nologo","/c","/E","unit.cpp"]),
        ("line-override",["/nologo","/c","/E","line_override.cpp"]),
        ("help",["/?"])):
        result=subprocess.run([str(compiler),*args],cwd=out,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=60)
        (out/(name+"-stdout.bin")).write_bytes(result.stdout)
        (out/(name+"-stderr.bin")).write_bytes(result.stderr)
        stdout=result.stdout.decode("cp1251",errors="strict")
        stderr=result.stderr.decode("cp1251",errors="strict")
        paths=re.findall(r'^#line\s+\d+\s+"([^"]+)"',stdout,re.MULTILINE)
        trials[name]=dict(exit=result.returncode,paths=paths,
            ignored_show_includes="D4002" in stderr and "/showIncludes" in stderr,
            show_includes_in_help="/showIncludes" in stdout+stderr)
        if name=="help":
            version=re.search(r"Version\s+([0-9.]+)",stdout+stderr)
            if not version:raise ValueError("Compiler version is unavailable")
            trials[name]["version"]=version.group(1)
    return dict(schema=1,profile=profile,deriver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        compiler_sha256=hashlib.sha256(compiler.read_bytes()).hexdigest(),
        source_hashes={n:hashlib.sha256((SOURCE/n).read_bytes()).hexdigest() for n in FILES},
        trials=trials,reported_override_exists=(out/"reported-not-read.h").exists(),
        dependency_coverage_established=False)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler",type=Path,required=True)
    parser.add_argument("--bin-dir",action="append",default=[],type=Path)
    parser.add_argument("--profile",choices=("msvc5","msvc6"),required=True)
    parser.add_argument("--out",type=Path,required=True)
    parser.add_argument("--facts",type=Path,required=True)
    args=parser.parse_args()
    result=observe(args.compiler,args.bin_dir,args.profile,args.out)
    args.facts.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n",encoding="utf-8",newline="\n")

if __name__=="__main__":main()
