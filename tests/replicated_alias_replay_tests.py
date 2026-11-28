"""Cross-check exact alias projections with native read-only adoption captures."""
import argparse
from contextlib import nullcontext
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from verify_replicated_aliases import AliasPlacements,stored_alias_placements
from verify_replicated_data import Budget,DataReplay,Native
from verify_replicated_lifecycle import LifecycleReplay
from verify_export import Pe
from replicated_data_replay_tests import OBJECTS,WEAK,refuse
from replicated_payload_replay_tests import table,set_row,image_change,snapshot
from replicated_policy_replay_tests import run


def inputs(project,image):
    return LifecycleReplay(DataReplay(Native(project),Pe(image.read_bytes()),"group"))


def selected(life):
    review=next(r for r in life.records.reviews.values() if r["group"]=="group")
    return review,sorted((r["alias"],r["copy"],r["linkage"]) for r in life.records.aliases.values() if r["review"]==review["id"])


def capture(driver,project,image,choices=None,success=True):
    command=[driver,project,image,"group"]
    if choices is not None:
        command+=["--choices",*[v for row in choices for v in row]]
    before=snapshot(project)
    result=run(command)
    assert (result.returncode==0)==success,(project,result.returncode,result.stdout,result.stderr)
    assert snapshot(project)==before,"Read-only alias capture changed saved mapping"
    return json.loads(result.stdout) if success else None


def compare(driver,project,image,choices=None,saved=True):
    expected=capture(driver,project,image,choices)
    life=inputs(project,image);record,current=selected(life)
    proof=AliasPlacements(life.data,record["policy"],current if choices is None else choices,payload=life.payload)
    assert proof.facts()==expected["aliases"],(project,proof.facts(),expected)
    report=proof.summary()
    assert report["alias_placement_checked"] and not report["weak_contexts_checked"] and not report["policy_checked"]
    if saved:
        assert expected["saved_current"],(project,expected)
        assert stored_alias_placements(life).facts()==proof.facts()
    return proof,life


def controls(root,source,driver):
    count=0
    project,image=source,source.parent/"aliases.exe"
    life=inputs(project,image);record,choices=selected(life)
    def check(values,success=False):
        nonlocal count
        capture(driver,project,image,values,success)
        call=lambda:AliasPlacements(life.data,record["policy"],values,payload=life.payload)
        if success:
            proof=call();assert proof.facts()==capture(driver,project,image,values)["aliases"]
        else:
            refuse(call)
        count+=1
    assert len(choices)==2
    check([],False)
    check(choices[:1],False)
    check(choices+[choices[0]],False)
    for index,value in ((0,"deleted-alias"),(1,"wrong-copy"),(1,"member-a"),(2,"??_C@unproved"),
                        (2,"__real@3f800000"),(2,"__real@0000000000000000"),(2,"__real@invalid")):
        bad=[list(c) for c in choices];bad[-1][index]=value
        # member-a is the wrong original copy for alias-b.
        check(bad,False)
    merged=[(a,c,"_Merged") for a,c,n in choices]
    check(merged,True)
    check(list(reversed(merged)),True)
    proof=AliasPlacements(life.data,record["policy"],merged,payload=life.payload)
    assert {p["representative"] for p in proof.placements}=={"alias-a"}
    for values in ([("a","b")],[("a","b","c","d")],[(None,"b","c")],[("a","b","bad\nname")],
                   [("a","b","bad\x7fname")],[("a","b","x"*4097)]):
        refuse(lambda:AliasPlacements(life.data,record["policy"],values,payload=life.payload));count+=1
    for limit in (-1,4097,True,0):
        refuse(lambda:AliasPlacements(life.data,record["policy"],choices,payload=life.payload,aliases=limit));count+=1
    for budget in (Budget(visits=0),Budget(retained_bytes=0),Budget(visits=8000001),Budget(retained_bytes=128*1024*1024+1)):
        refuse(lambda:AliasPlacements(life.data,record["policy"],choices,payload=life.payload,budget=budget));count+=1
    normal=AliasPlacements(life.data,record["policy"],choices,payload=life.payload)
    work=8000000-normal.budget.work_left;memory=128*1024*1024-normal.budget.bytes_left
    exact=AliasPlacements(life.data,record["policy"],choices,payload=life.payload,budget=Budget(visits=work,retained_bytes=memory))
    assert exact.facts()==normal.facts();count+=1
    refuse(lambda:AliasPlacements(life.data,record["policy"],choices,payload=life.payload,budget=Budget(visits=work-1,retained_bytes=memory)));count+=1
    refuse(lambda:AliasPlacements(life.data,record["policy"],choices,payload=life.payload,budget=Budget(visits=work,retained_bytes=memory-1)));count+=1

    def changed(name,edit,values=merged):
        nonlocal count
        directory=root/name;directory.mkdir();p=directory/"project";i=directory/"original.exe"
        shutil.copytree(project,p,ignore=shutil.ignore_patterns(".local"));shutil.copy2(image,i)
        edit(p,directory)
        capture(driver,p,i,values,False)
        modified=inputs(p,i)
        refuse(lambda:AliasPlacements(modified.data,"single",values,payload=modified.payload))
        count+=1
    changed("offset-conflict",lambda p,d:set_row(p,"symbols","alias-a",rva="0x2100"))
    changed("size-conflict",lambda p,d:set_row(p,"symbols","alias-a",size="1"))
    changed("unknown-size",lambda p,d:set_row(p,"symbols","alias-a",size=""))
    changed("home-crossing",lambda p,d:set_row(p,"symbols","alias-a",size="4"))
    changed("original-copy-owner",lambda p,d:set_row(p,"symbols","alias-a",contribution="data-b"))
    group_name=life.data.group["linkage"]
    bad=[(a,c,group_name) for a,c,n in choices]
    check(bad,False)

    per_unit=root.parent/"objects"/"per-unit-alias"
    per_image=per_unit/"original.exe";per=inputs(per_unit,per_image)
    r,c=selected(per);assert not c
    assert not AliasPlacements(per.data,"per-unit",[],payload=per.payload).placements
    refuse(lambda:AliasPlacements(per.data,"per-unit",choices,payload=per.payload));count+=2
    bss=root.parent/"objects"/"alias-bss";bss_life=inputs(bss,bss/"original.exe");r,c=selected(bss_life)
    bad=[(a,cp,"__real@00000000") for a,cp,n in c]
    capture(driver,bss,bss/"original.exe",bad,False)
    refuse(lambda:AliasPlacements(bss_life.data,r["policy"],bad,payload=bss_life.payload));count+=1

    # A real-name view cannot describe bytes that will change when a symbolic
    # self pointer is relocated, even if its raw value currently looks right.
    directory=root/"value-alias-over-symbolic-field";directory.mkdir()
    p=directory/"project";i=directory/"original.exe"
    source_project=root.parent/"objects"/"single"
    shutil.copytree(source_project,p,ignore=shutil.ignore_patterns(".local"))
    shutil.copy2(source_project/"original.exe",i)
    table(p,"symbols",lambda rows:rows.append(dict(
        next(r for r in rows if r["id"]=="copy-a"),id="real-alias",name="UserNamedView",type="",catalog="",provenance="")))
    def fields(rows):
        for side,at in (("a","0x2100"),("b","0x2120")):
            rows.append(dict(rows[0],id="self-"+side,contribution="data-"+side,source=at,kind="dir32",
                target="copy-"+side,addend="0",observed_target=at,state="accepted",provenance=""))
    table(p,"relocs",fields)
    def bytes_change(data,pe):
        for at in (0x2100,0x2120):
            offset=pe.file_offset(at,4);assert offset is not None
            data[offset:offset+4]=struct.pack("<I",pe.base+at)
    image_change(directory,bytes_change)
    values=[("real-alias","member-a","__real@00402100")]
    capture(driver,p,i,values,False)
    symbolic=inputs(p,i)
    assert symbolic.payload.payload_equivalent and symbolic.payload.original_fields_consistent
    refuse(lambda:AliasPlacements(symbolic.data,"single",values,payload=symbolic.payload));count+=1
    # Home-first representative selection remains exact with long raw linkage.
    long_values=[(a,c,"_Alias"+1800*"x") for a,c,n in choices]
    capture(driver,project,image,long_values)
    long=AliasPlacements(life.data,record["policy"],long_values,payload=life.payload)
    assert long.budget.bytes_left<normal.budget.bytes_left
    assert {p["representative"] for p in long.placements}=={"alias-a"};count+=1
    real=root.parent/"objects"/"alias-real";real_life=inputs(real,real/"original.exe");r,c=selected(real_life)
    wrong=[(a,cp,"__real@3f800000") for a,cp,n in c]
    capture(driver,real,real/"original.exe",wrong,False)
    refuse(lambda:AliasPlacements(real_life.data,r["policy"],wrong,payload=real_life.payload));count+=1
    ordinary=[(a,cp,"UserNamedFloat") for a,cp,n in c]
    compare(driver,real,real/"original.exe",ordinary,saved=False);count+=1
    # Preserve NaN payload bits and the sign of zero; never compare via host FP.
    for label,bits,other in (("nan-payload",0x7fc00001,0x7fc00002),("negative-zero",0x80000000,0)):
        directory=root/label;directory.mkdir();p=directory/"project";i=directory/"original.exe"
        template=root.parent/"objects"/"alias-root-real"
        shutil.copytree(template,p,ignore=shutil.ignore_patterns(".local"))
        shutil.copy2(template/"original.exe",i)
        name="__real@"+format(bits,"08x")
        for side in ("a","b"):
            set_row(p,"symbols","copy-"+side,name=name)
        def group_name(rows):
            row=next(r for r in rows if r["kind"]=="replicated-definition-v1")
            value=json.loads(row["detail"]);value["linkage"]=name
            row["detail"]=json.dumps(value,separators=(",",":"))
        table(p,"evidence",group_name)
        def bit_pattern(data,pe):
            for at in (0x2100,0x2120):
                offset=pe.file_offset(at,4);assert offset is not None
                data[offset:offset+4]=struct.pack("<I",bits)
        image_change(directory,bit_pattern)
        changed=inputs(p,i);r,c=selected(changed)
        correct=[(a,cp,name) for a,cp,n in c]
        compare(driver,p,i,correct,saved=False);count+=1
        wrong=[(a,cp,"__real@"+format(other,"08x")) for a,cp,n in c]
        capture(driver,p,i,wrong,False)
        refuse(lambda:AliasPlacements(changed.data,r["policy"],wrong,payload=changed.payload));count+=1
    tool=Path(__file__).resolve().parents[1]/"tools"/"verify_replicated_data.py"
    result=run([sys.executable,"-B",tool,"--project",project,"--image",image,"--group","group","--check-alias-placements"])
    assert result.returncode==0,result.stderr
    report=json.loads(result.stdout)
    assert report["alias_placement_checked"] and report["aliases"]["alias_placement_checked"]
    assert not report["policy_checked"] and not report["aliases"]["weak_contexts_checked"]
    count+=1
    return count


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("objects","weak","adoption","capture"):parser.add_argument("--"+key,type=Path,required=True)
    parser.add_argument("--work-dir",type=Path)
    args=parser.parse_args()
    if args.work_dir:args.work_dir.mkdir()
    context=nullcontext(str(args.work_dir)) if args.work_dir else tempfile.TemporaryDirectory(prefix="diffzilla-alias-placement-")
    with context as directory:
        root=Path(directory)
        for key in ("objects","weak","adoption"):
            result=run([getattr(args,key).resolve(),"--work-dir",root/key])
            assert result.returncode==0,(key,result.stdout,result.stderr)
        projects=[(root/"objects"/n,root/"objects"/n/"original.exe") for n in OBJECTS]
        projects += [(root/"weak"/n,root/"weak"/n/"original.exe") for n in WEAK]
        projects += [(root/"adoption"/n,root/"adoption"/(n+".exe")) for n in ("project","no-home","native","aliases")]
        driver=args.capture.resolve()
        for project,image in projects:
            compare(driver,project,image)
        cases=root/"controls";cases.mkdir()
        count=controls(cases,root/"adoption"/"aliases",driver)
        assert len(projects)==40
    print(f"Independent alias placement: 40 native geometry/representative captures and {count} identity/value/budget controls passed")


if __name__=="__main__":
    main()
