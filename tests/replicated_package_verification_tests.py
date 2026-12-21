"""Independent profile-v3 replica package verification of real CLI exports.

Objects keep every copy in its real module (D25), so the production export verifier checks them as an
ordinary export, and reconstructs the policy tables from original records and PE bytes. Generated images and
objects are read only as data and never executed.
"""
import argparse
import csv
import io
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
import verify_export as v
from replicated_package_workflow import rows,write_rows,rehash,remove_home_output
from replicated_data_replay_tests import OBJECTS,WEAK
from replicated_package_declaration_tests import export
from replicated_policy_replay_tests import run

TOOL=Path(__file__).resolve().parents[1]/"tools"/"verify_export.py"
# Every module of every fixture except the blocked context ones, none emptied by an omission.
UNITS=153


def verify(project,package,unit):
    detail,_=v.verify(project,package,project/"original.exe",unit)
    replica=detail["replicated_definitions"]
    assert replica["replica_declarations_checked"]
    assert not replica["runtime_complete"]
    return replica


def refused(project,package):
    """A package is refused when any exported unit fails independent verification."""
    units=[u["id"] for u in csv.DictReader(io.StringIO((package/"units.csv").read_text(encoding="utf-8")))
           if u["status"]=="exported"]
    for unit in units:
        result=run([sys.executable,"-B",TOOL,"--project",project,"--export",package,"--image",project/"original.exe",
                    "--module",unit])
        if result.returncode!=0:
            return result
    raise AssertionError(("Corrupted replica package accepted",package))


def controls(root,project,package,unit,weak):
    count=0
    def check(label,change):
        nonlocal count
        out=root/label
        shutil.copytree(package,out)
        change(out)
        rehash(out)  # A recomputed package digest is no substitute for content proof.
        refused(project,out)
        count+=1
    def mutate(family,column,value,index=0):
        def change(out):
            values=rows(out,family)
            values[index][column]=value(values[index][column])
            write_rows(out/(family+".csv"),list(values[0]),values)
        return change
    # Every policy table: a changed target, omitted row or left-out definition, and a dropped or repeated row.
    for family,column in (("replicated-targets-v1","output_symbol"),("replicated-targets-v1","home_rva"),
                          ("replicated-omissions-v1","entity"),("replicated-omissions-v1","reason"),
                          ("replicated-hidden-v1","original"),("replicated-copies-v1","name")):
        value=(lambda x:hex(int(x,0)+1)) if column=="home_rva" else (lambda x:x+"!")
        check(family+"-"+column,mutate(family,column,value))
    for family in ("replicated-targets-v1","replicated-omissions-v1","replicated-hidden-v1"):
        def drop(out,family=family):
            values=rows(out,family);write_rows(out/(family+".csv"),list(values[0]),values[1:])
        check(family+"-dropped",drop)
        def duplicate(out,family=family):
            values=rows(out,family);write_rows(out/(family+".csv"),list(values[0]),values+values[:1])
        check(family+"-duplicated",duplicate)
    check("home-output-removed",remove_home_output)
    for key,replacement in (("revision = 2\n","revision = 3\n"),
                            ("revision = 2\n","revision = 2\nreplicated_definition_version = 1\n")):
        def manifest(out,key=key,replacement=replacement):
            path=out/"export.toml"
            path.write_text(path.read_text(encoding="utf-8").replace(key,replacement,1),encoding="utf-8",newline="\n")
        check("manifest-"+str(count),manifest)
    assert rows(package,"relocations")
    check("relocation-target",mutate("relocations","target_symbol",lambda x:x+"!"))
    return count


def with_common(cli,source,root):
    """A replica package whose objects also define COMMON symbols: both tools check it, and its whole COMMON table."""
    project=root/"project"
    shutil.copytree(source,project,ignore=shutil.ignore_patterns(".local"))
    digest=re.search(r"Mapping snapshot ([a-f0-9]+)",run([cli,"inspect",project]).stdout)[1]
    with next(project.glob("sections.csv")).open(encoding="utf-8",newline="") as stream:
        section=next(r["id"] for r in csv.DictReader(stream) if int(r["start"],0)==0x3000)
    edits=[dict(op="contribution",id="common",add=True,module="b",section=section,rva=0x3040,size=16,kind="bss",common=True)]
    edits+=[dict(op="symbol",id=name,add=True,name="_"+name,kind="data",contribution="common",rva=rva,size=8,
                 binding="external") for name,rva in (("first",0x3040),("second",0x3048))]
    lines=["schema_version = 1",'description = "Add COMMON symbols"',f'base_digest = "{digest}"']
    for edit in edits:
        lines+=["","[[edit]]",*(f"{key} = {json.dumps(value)}" for key,value in edit.items())]
    request=root/"edit.toml"
    request.write_text("\n".join(lines)+"\n",encoding="utf-8",newline="\n")
    result=run([cli,"edit",project,"--changes",request,"--image",project/"original.exe"])
    assert result.returncode==0,(result.stdout,result.stderr)
    package=root/"package"
    export(cli,project,package,"unfolded")
    assert {r["symbol"] for r in rows(package,"common-symbols-v1")}=={"first","second"}
    assert rows(package,"replicated-targets-v1")
    units=rows(package,"units")
    write_rows(package/"units.csv",list(units[0]),units[:1])
    write_rows(package/"units-1.csv",list(units[0]),units[1:])
    rehash(package)
    verify(project,package,"b")
    replica=TOOL.with_name("verify_replicated_package.py")
    def check(out):
        return run([sys.executable,"-B",replica,"--project",project,"--image",project/"original.exe","--export",out])
    result=check(package)
    assert result.returncode==0 and json.loads(result.stdout)["replica_declarations_checked"],(result.stdout,result.stderr)
    table="common-symbols-v1"
    for label,change in (("duplicated",lambda values:values+values[:1]),
                         ("unknown-unit",lambda values:values+[dict(values[0],unit="nobody")])):
        out=root/label
        shutil.copytree(package,out)
        values=rows(out,table)
        write_rows(out/(table+".csv"),list(values[0]),change(values))
        rehash(out)
        result=check(out)
        assert result.returncode==1 and "COMMON symbol row" in result.stderr,(label,result.stdout,result.stderr)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("objects","weak","cli"):parser.add_argument("--"+key,type=Path,required=True)
    args=parser.parse_args()
    cli=args.cli.resolve()
    with tempfile.TemporaryDirectory(prefix="diffzilla-replica-verification-") as directory:
        root=Path(directory)
        for key in ("objects","weak"):
            result=run([getattr(args,key).resolve(),"--work-dir",root/key])
            assert result.returncode==0,(key,result.stdout,result.stderr)
        packages=root/"packages";packages.mkdir()
        units=targets=0;selected={}
        for kind,names in (("objects",OBJECTS),("weak",WEAK)):
            for name in names:
                project=root/kind/name
                for mode in ("physical","unfolded"):
                    out=packages/f"{kind}-{name}-{mode}"
                    # A real-origin object can't refer to a local symbol in another module.
                    blocked=name.startswith("context-") and (mode=="physical" or name=="context-ordinary")
                    export(cli,project,out,mode,3 if blocked else 0)
                    for unit in csv.DictReader(io.StringIO((out/"units.csv").read_text(encoding="utf-8"))):
                        if unit["status"]!="exported":
                            continue
                        report=verify(project,out,unit["id"])
                        units+=1;targets=max(targets,report["targets"])
                        if any(r["unit"]==unit["id"] for r in rows(out,"replicated-omissions-v1")) and mode=="unfolded" and (kind,name) in (("objects","alias-coalesced"),("weak","context-member")):
                            selected.setdefault(kind,(project,out,unit["id"]))
        assert units==UNITS and targets>0,(units,targets)
        cases=root/"controls";cases.mkdir()
        count=0
        for kind in ("objects","weak"):
            (cases/kind).mkdir()
            count+=controls(cases/kind,*selected[kind],kind=="weak")
        common=root/"common";common.mkdir()
        with_common(cli,root/"objects"/"bss",common)
    print(f"Replica package verification: {units} exported units and {count} rehashed refusals passed")


if __name__=="__main__":
    main()
