"""Independent replica package declarations against real CLI exports.

Generated images and objects are read only as data and never executed.
"""
import argparse
import csv
import io
from pathlib import Path
import re
import shutil
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
import verify_export as base
from verify_replicated_data import Native,load_image
from verify_replicated_package import HEADERS,ReplicaDeclarations,check_package_declarations
from replicated_data_replay_tests import OBJECTS,WEAK,refuse
from replicated_payload_replay_tests import set_row,snapshot
from replicated_policy_replay_tests import run


def declarations(project,mode):
    model=Native(project)
    return ReplicaDeclarations(model,load_image(project/"original.exe",base.Pe,model.budget),mode)


def check(project,package,mode):
    report=check_package_declarations(declarations(project,mode),package)
    assert report["replica_declarations_checked"]
    assert not report["runtime_complete"]
    return report


def export(cli,project,out,mode,code=0,module=None):
    command=[cli,"export",project,"--image",project/"original.exe","--mode",mode,"--out",out]
    command+=["--module",module] if module else ["--all"]
    before=snapshot(project)
    result=run(command)
    # A unit line whose status is blocked, as "  Folded callers  blocked   1 errors".
    blocked=re.search(r"^  .*  blocked  ",result.stdout,re.M) is not None
    if code==0 and not module and result.returncode==3:
        # Every module exported; bytes no module claims stay out of every object.
        assert "Not complete:" in result.stdout and not blocked,(project,mode,result.stdout)
    else:
        assert result.returncode==code,(project,mode,result.returncode,result.stdout,result.stderr)
        # A blocked module, not gaps alone, is what exit 3 means here.
        assert code!=3 or blocked,(project,mode,result.stdout)
    assert snapshot(project)==before


def read(path):
    with path.open(encoding="utf-8",newline="") as stream:
        return list(csv.reader(stream))


def write(path,rows):
    text=io.StringIO(newline="")
    csv.writer(text,lineterminator="\n").writerows(rows)
    path.write_text(text.getvalue(),encoding="utf-8",newline="\n")


def controls(root,project,package,mode):
    count=0
    def changed(label,edit):
        nonlocal count
        bad=root/label
        shutil.copytree(package,bad)
        edit(bad)
        refuse(lambda:check(project,bad,mode),label)
        count+=1
    for family in HEADERS:
        table=read(package/(family+".csv"))
        for i,row in enumerate(table[1:],1):
            for j in range(len(row)):
                def corrupt(bad,family=family,i=i,j=j):
                    rows=read(bad/(family+".csv"));rows[i][j]+="!";write(bad/(family+".csv"),rows)
                changed(f"{family}-{i}-{j}",corrupt)
        if len(table)>1:
            changed(family+"-drop",lambda bad,f=family:write(bad/(f+".csv"),read(bad/(f+".csv"))[:-1]))
            changed(family+"-duplicate",lambda bad,f=family:write(bad/(f+".csv"),read(bad/(f+".csv"))+[read(bad/(f+".csv"))[1]]))
        changed(family+"-missing",lambda bad,f=family:(bad/(f+".csv")).unlink())
        changed(family+"-header",lambda bad,f=family:write(bad/(f+".csv"),[read(bad/(f+".csv"))[0][::-1]]+read(bad/(f+".csv"))[1:]))
        changed(family+"-part-name",lambda bad,f=family:write(bad/(f+"-01.csv"),[HEADERS[f]]))
    # The package declares one saved revision; a later mapping change is stale.
    for label,edit in (("renamed-copy",lambda p:set_row(p,"symbols","copy-b",name="_changed")),
                       ("moved-copy-owner",lambda p:set_row(p,"contribs","data-b",alignment="0x10"))):
        changed_project=root/("project-"+label)
        shutil.copytree(project,changed_project,ignore=shutil.ignore_patterns(".local"))
        edit(changed_project)
        refuse(lambda:check(changed_project,package,mode),label)
        count+=1
    return count


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("objects","weak","cli"):parser.add_argument("--"+key,type=Path,required=True)
    args=parser.parse_args()
    cli=args.cli.resolve()
    with tempfile.TemporaryDirectory(prefix="diffzilla-replica-declarations-") as directory:
        root=Path(directory)
        for key in ("objects","weak"):
            result=run([getattr(args,key).resolve(),"--work-dir",root/key])
            assert result.returncode==0,(key,result.stdout,result.stderr)
        packages=root/"packages";packages.mkdir()
        checked=0;statuses=set()
        for kind,names in (("objects",OBJECTS),("weak",WEAK)):
            for name in names:
                project=root/kind/name
                for mode in ("physical","unfolded"):
                    out=packages/f"{kind}-{name}-{mode}"
                    # A real-origin object can't refer to a local symbol in another module.
                    blocked=name.startswith("context-") and (mode=="physical" or name=="context-ordinary")
                    export(cli,project,out,mode,3 if blocked else 0)
                    report=check(project,out,mode)
                    assert report["groups"]==1 and report["admitted"]==["group"]
                    statuses|={r["status"] for r in csv.DictReader(io.StringIO((out/"units.csv").read_text(encoding="utf-8")))}
                    checked+=1
        # Copies stay in their own objects, so no unit is emptied by its omission.
        assert statuses=={"exported","blocked"},statuses
        # Partial packages keep the global census and only their own omissions.
        project=root/"objects"/"alias-coalesced"
        for unit,omissions in (("a",0),("b",1)):
            out=packages/("partial-"+unit)
            export(cli,project,out,"unfolded",module=unit)
            report=check(project,out,"unfolded")
            assert report["copies"]==2 and report["omissions"]==omissions;checked+=1
        cases=root/"controls";cases.mkdir()
        count=controls(cases,project,packages/"objects-alias-coalesced-unfolded","unfolded")
        tool=Path(__file__).resolve().parents[1]/"tools"/"verify_replicated_package.py"
        command=[sys.executable,"-B",tool,"--project",project,"--image",project/"original.exe",
                 "--export",packages/"objects-alias-coalesced-unfolded"]
        result=run(command);assert result.returncode==0,result.stderr;count+=1
        bad=cases/"revision";shutil.copytree(packages/"objects-alias-coalesced-unfolded",bad)
        manifest=bad/"export.toml"
        manifest.write_text(manifest.read_text(encoding="utf-8").replace("revision = 2\n","revision = 3\n",1),
                            encoding="utf-8",newline="\n")
        command[-1]=bad;result=run(command);assert result.returncode==1;count+=1
        assert checked==74,checked
    print(f"Replica package declarations: {checked} independent package checks and {count} refusal controls passed")


if __name__=="__main__":
    main()
