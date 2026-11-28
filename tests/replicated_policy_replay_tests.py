"""Replay policy dependency receipts without using native comparison authority.

Only fixture/check drivers execute. Generated images remain input data.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from contextlib import nullcontext

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from verify_replicated_data import Budget,DataReplay,Native
from verify_replicated_lifecycle import LifecycleReplay
from verify_replicated_policy import PolicyDependencies,check_stored_policy_receipt
from verify_export import Pe
from replicated_data_replay_tests import OBJECTS,WEAK,refuse
from replicated_payload_replay_tests import table,snapshot

KEYS = ("digest","policy","unpaired","paired","identity","all_initializers","initializers","destructors","slots")


def run(command):
    return subprocess.run(list(map(str,command)),capture_output=True,text=True,
                          encoding="utf-8",errors="replace",timeout=180)


def lifecycle(project,image):
    return LifecycleReplay(DataReplay(Native(project),Pe(image.read_bytes()),"group"))


def compare(driver,project,image,policy,pairs):
    args = [v for pair in pairs for v in pair]
    result = run([driver,"--policy-existing",project,image,"group",policy,*args])
    assert result.returncode==0,(project,result.returncode,result.stdout,result.stderr)
    expected = json.loads(result.stdout)
    life = lifecycle(project,image)
    proof = PolicyDependencies(life,policy,pairs)
    report = proof.summary()
    actual = dict(report,policy=0 if policy=="per-unit" else 1,
                  initializers=report["nonhome_initializers"],destructors=report["nonhome_destructors"],
                  slots=report["nonhome_slots"])
    for key in KEYS:
        assert actual[key]==expected[key],(project,key,actual[key],expected[key])
    assert report["policy_dependencies_checked"] and not report["policy_checked"]
    assert not report["role_comparisons_checked"] and not report["native_schema_checked"]
    return life,proof


def rewrite(project,kind,edit):
    def change(rows):
        selected=[r for r in rows if r["kind"]==kind]
        assert selected
        for row in selected:
            detail=json.loads(row["detail"]);edit(detail)
            row["detail"]=json.dumps(detail,ensure_ascii=False,separators=(",",":"))
    table(project,"evidence",change)


def controls(root,source,driver):
    count=0
    project,image=source,source/"original.exe"
    base=lifecycle(project,image)
    record=next(r for r in base.records.reviews.values() if r["group"]=="group")
    policy=record["policy"]
    pairs=[(r["home"],r["member"]) for r in base.records.pairs.values() if r["review"]==record["id"]]
    # Empty pair selections are explicit; they never invent correspondences.
    other=PolicyDependencies(base,"per-unit",[])
    assert not other.pairs and other.digest!=PolicyDependencies(base,"single",[]).digest
    count+=1
    for left,right in (("UserFloat","AnotherFloat"),("__real@3f800000","__real@3f800000")):
        other.literal_domain(left,right);count+=1
    for left,right in (("__real@3f800000","__real@40000000"),("__real@3f800000","UserFloat"),
                       ("UserFloat","__real@3f800000"),("__real@invalid","__real@invalid")):
        refuse(lambda:other.literal_domain(left,right));count+=1
    for limits in ({"pairs":-1},{"pairs":257},{"pairs":True},{"aliases":4097},{"unknown":0}):
        refuse(lambda:PolicyDependencies(base,policy,pairs,**limits));count+=1
    for budget in (Budget(visits=8000001),Budget(retained_bytes=128*1024*1024+1),Budget(visits=0),Budget(retained_bytes=0)):
        refuse(lambda:PolicyDependencies(base,policy,pairs,budget));count+=1
    for request in (("guessed",[]),("single",[("absent","absent")]),("single",[("a","b","c")]),
                    ("single",[("a",4)])):
        refuse(lambda:PolicyDependencies(base,*request));count+=1
    # The adoption fixture supplies parents/slots for pair-specific controls.
    complex_project=root.parent/"adoption"/"project"
    complex_image=root.parent/"adoption"/"project.exe"
    life=lifecycle(complex_project,complex_image)
    stored=next(iter(life.records.reviews.values()))
    chosen=[(p["home"],p["member"]) for p in life.records.pairs.values() if p["review"]==stored["id"]]
    assert len(chosen)==5
    pair=chosen[0]
    disabled=copy.deepcopy(life)
    for role in disabled.roles:
        if role["original"]["copy"]!=disabled.data.group["home"]:
            role["original"]["enabled"]=False
    proof=PolicyDependencies(disabled,"single",chosen)
    assert not any(proof.counts.values()) and not proof.suppresses_all and proof.pairs==chosen
    count+=1
    # Required status does not implicitly enable a disabled logical occurrence.
    for role in disabled.roles:
        role["original"]["required"]=True
    assert not any(PolicyDependencies(disabled,"single",chosen).counts.values())
    count+=1
    for bad in (chosen+[pair],[(pair[1],pair[0])],[(pair[0],pair[0])],
                [p for p in chosen if "role-init-a"!=p[0]],
                [("role-init-a","role-dtor-b")]):
        refuse(lambda:PolicyDependencies(life,"single",bad));count+=1
    # The hash is independent of UI pair order.
    a=PolicyDependencies(life,"single",chosen)
    assert PolicyDependencies(life,"single",list(reversed(chosen))).digest==a.digest
    count+=1
    used=8000000-a.budget.work_left;retained=128*1024*1024-a.budget.bytes_left
    assert PolicyDependencies(life,"single",chosen,Budget(visits=used,retained_bytes=retained)).digest==a.digest
    refuse(lambda:PolicyDependencies(life,"single",chosen,Budget(visits=used-1,retained_bytes=retained)))
    refuse(lambda:PolicyDependencies(life,"single",chosen,Budget(visits=used,retained_bytes=retained-1)))
    count+=3

    def one(name,change,source_project=project,source_image=image):
        nonlocal count
        directory=root/name;directory.mkdir()
        p=directory/"project";i=directory/"original.exe"
        shutil.copytree(source_project,p,ignore=shutil.ignore_patterns(".local"))
        shutil.copy2(source_image,i)
        change(p)
        refuse(lambda:check_stored_policy_receipt(lifecycle(p,i)),name)
        count+=1
        return p,i

    for key,value in (("comparison_digest","0"*64),("lifecycle_digest","0"*64),("data_digest","0"*64),
                      ("nonhome_initializers",1),("nonhome_destructors",1),("nonhome_slots",1),
                      ("suppress_all_initializers",True),("address_identity",False)):
        # The original single data-only fixture has no lifecycle roles; changing
        # its address acknowledgement must still invalidate its source receipt.
        one("changed-"+key,lambda p,k=key,v=value:rewrite(p,"replicated-policy-review-v1",lambda d:d.update({k:v})))
    one("pair-source",lambda p:table(p,"evidence",lambda rows:next(r for r in rows if r["kind"]=="replicated-policy-pair-v1").update(record="2")),
        complex_project,complex_image)
    one("stale-member",lambda p:rewrite(p,"replicated-policy-pair-v1",lambda d:d.update(member="deleted-role")),
        complex_project,complex_image)
    one("wrong-pair-copy",lambda p:rewrite(p,"replicated-policy-pair-v1",lambda d:d.update(copy="copy-a")),
        complex_project,complex_image)
    def source_hash(p):
        # Source SHA is not the original image hash and is not mapping authority.
        path=p/"sources.csv"
        text=path.read_text(encoding="utf-8")
        source=base.model.tables["sources"][base.model.tables["evidence"][record["id"]]["source"]]
        assert source["sha256"] in text
        path.write_text(text.replace(source["sha256"],"0"*64),encoding="utf-8",newline="\n")
    one("source-hash",source_hash)
    aliases_project=root.parent/"adoption"/"aliases"
    aliases_image=root.parent/"adoption"/"aliases.exe"
    one("deleted-alias",lambda p:rewrite(p,"replicated-policy-alias-v1",lambda d:d.update(alias="missing-alias")),
        aliases_project,aliases_image)
    one("alias-source",lambda p:table(p,"evidence",lambda rows:
        next(r for r in rows if r["kind"]=="replicated-policy-alias-v1").update(record="2")),
        aliases_project,aliases_image)
    tool=Path(__file__).resolve().parents[1]/"tools"/"verify_replicated_data.py"
    args=[sys.executable,"-B",tool,"--project",project,"--image",image,"--group","group","--check-policy-receipt"]
    result=run(args);assert result.returncode==0,result.stderr
    report=json.loads(result.stdout)
    assert report["policy_receipt_checked"] and report["lifecycle_checked"]
    assert not report["policy_checked"] and not report["native_schema_checked"]
    assert not report["policy_receipt"]["role_comparisons_checked"] and not report["policy_receipt"]["alias_placement_checked"]
    count+=1
    bad=root/"changed-comparison_digest"/"project"
    args[args.index(project)]=bad
    args[args.index(image)]=bad.parent/"original.exe"
    result=run(args);assert result.returncode==1 and "stale stored policy comparison" in result.stderr,result.stderr
    count+=1
    return count


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("objects","weak","adoption","policy"):parser.add_argument("--"+key,type=Path,required=True)
    parser.add_argument("--work-dir",type=Path)
    args=parser.parse_args()
    if args.work_dir:args.work_dir.mkdir()
    context=nullcontext(str(args.work_dir)) if args.work_dir else tempfile.TemporaryDirectory(prefix="diffzilla-policy-receipt-")
    with context as directory:
        root=Path(directory)
        for key in ("objects","weak","adoption","policy"):
            result=run([getattr(args,key).resolve(),"--work-dir",root/key])
            assert result.returncode==0,(key,result.stdout,result.stderr)
        projects=[(root/"objects"/n,root/"objects"/n/"original.exe") for n in OBJECTS]
        projects += [(root/"weak"/n,root/"weak"/n/"original.exe") for n in WEAK]
        projects += [(root/"adoption"/n,root/"adoption"/(n+".exe")) for n in ("project","no-home","native","aliases")]
        driver=args.policy.resolve()
        captures=0
        for project,image in projects:
            before=snapshot(project)
            life=lifecycle(project,image)
            record=next(r for r in life.records.reviews.values() if r["group"]=="group")
            pairs=[(r["home"],r["member"]) for r in life.records.pairs.values() if r["review"]==record["id"]]
            compare(driver,project,image,record["policy"],pairs)
            report=check_stored_policy_receipt(life)
            assert report["policy_receipt_checked"] and not report["policy_checked"] and not report["package_output_checked"]
            assert snapshot(project)==before
            captures+=1
        for mode in ("plain","changed","numeric","weak","native-storage","no-home","per-unit"):
            p=root/"policy"/mode
            expected=json.loads((p/"policy.json").read_text(encoding="utf-8"))
            pairs=[(r["home"],r["member"]) for r in expected["comparisons"]]
            compare(driver,p/"project",p/"original.exe","per-unit" if expected["policy"]==0 else "single",pairs)
            captures+=1
        cases=root/"controls";cases.mkdir()
        count=controls(cases,root/"objects"/"single",driver)
        assert captures==47,captures
    print(f"Independent policy receipts: {captures} native dependency/consequence captures and {count} admission/freshness controls passed")


if __name__=="__main__":
    main()
