"""Compare independent conditional weak contexts with native read-only captures."""
import argparse
import copy
from contextlib import nullcontext
import json
from pathlib import Path
import shutil
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from verify_replicated_data import Budget
from verify_replicated_weak_data import WeakDataContexts,stored_weak_contexts
from replicated_alias_replay_tests import inputs,capture
from replicated_data_replay_tests import OBJECTS,WEAK,refuse
from replicated_payload_replay_tests import set_row,table,image_change,snapshot
from replicated_policy_replay_tests import run


def compare(driver,project,image):
    before=snapshot(project)
    expected=capture(driver,project,image)
    proof=stored_weak_contexts(inputs(project,image))
    wanted=copy.deepcopy(expected["weak"])
    # Routing digests belong to emitted-layout receipts, not original semantics.
    wanted["sources"]=[r[:5]+r[6:] for r in wanted["sources"]]
    assert proof.facts()==wanted,(project,proof.facts(),wanted)
    summary=proof.summary()
    assert summary["weak_contexts_checked"]
    for key in ("policy_checked","native_schema_checked","package_output_checked",
                "runtime_complete","routing_receipt_checked"):
        assert not summary[key],key
    assert expected["saved_current"]
    assert snapshot(project)==before
    return proof


def controls(root,fixtures,driver):
    count=0
    source=fixtures/"weak"/"context-member"
    proof=stored_weak_contexts(inputs(source,source/"original.exe"))
    def replay(life=None,**kwargs):
        return WeakDataContexts(life or proof.life,proof.selection,proof.aliases,roles=proof.roles,**kwargs)
    assert len(proof.sources)==4 and len(proof.contexts)==4
    assert all(r[9]==-1 for r in proof.references)
    assert {r[10] for r in proof.references}=={1,2}
    for key,maximum in proof.MAXIMUM.items():
        for value in (-1,True,maximum+1):
            refuse(lambda k=key,v=value:replay(**{k:v}));count+=1
    refuse(lambda:replay(unknown=1));count+=1
    for key,value in (("contexts",len(proof.contexts)-1),("sources",len(proof.sources)-1),
                      ("source_groups",0),("source_dependencies",0)):
        refuse(lambda k=key,v=value:replay(**{k:v}));count+=1
    for budget in (Budget(visits=0),Budget(retained_bytes=0),Budget(visits=8000001),
                   Budget(retained_bytes=128*1024*1024+1)):
        refuse(lambda b=budget:replay(budget=b));count+=1
    work=8000000-proof.budget.work_left
    memory=128*1024*1024-proof.budget.bytes_left
    exact=replay(budget=Budget(visits=work,retained_bytes=memory))
    assert exact.facts()==proof.facts();count+=1
    refuse(lambda:replay(budget=Budget(visits=work-1,retained_bytes=memory)));count+=1
    refuse(lambda:replay(budget=Budget(visits=work,retained_bytes=memory-1)));count+=1
    other=inputs(source,source/"original.exe")
    refuse(lambda:replay(life=other));count+=1

    def changed(label,edit):
        nonlocal count
        directory=root/label;directory.mkdir()
        project=directory/"project";image=directory/"original.exe"
        shutil.copytree(source,project,ignore=shutil.ignore_patterns(".local"))
        shutil.copy2(source/"original.exe",image)
        edit(directory,project)
        before=snapshot(project)
        # Fresh semantic replay deliberately does not trust or use the saved
        # policy fingerprint: original source proof must fail independently.
        def check():
            modified=inputs(project,image)
            from verify_replicated_policy import PolicyDependencies
            from verify_replicated_aliases import AliasPlacements
            selection=PolicyDependencies(modified,"single",[])
            choices=[(r["alias"],r["copy"],r["linkage"]) for r in modified.records.aliases.values()]
            aliases=AliasPlacements(modified.data,"single",choices,payload=modified.payload)
            WeakDataContexts(modified,selection,aliases)
        refuse(check);assert snapshot(project)==before
        capture(driver,project,image,success=False)
        count+=1

    changed("stale-copied-source-digest",
            lambda d,p:set_row(p,"fold-groups","callers",verification_digest="0"*64))
    changed("unverified-member",
            lambda d,p:set_row(p,"fold-members","caller-one",declaration="provisional"))
    changed("unresolved-source-field",
            lambda d,p:set_row(p,"relocs","load",state="accepted",target=""))
    changed("rejected-source-field",
            lambda d,p:set_row(p,"relocs","load",state="rejected",target=""))
    changed("field-crosses-body",
            lambda d,p:set_row(p,"fold-groups","callers",size="4"))
    changed("source-ownership-mismatch",
            lambda d,p:set_row(p,"relocs","load",contribution="data-b"))
    def stale_context(d,p):
        def edit(rows):
            row=next(r for r in rows if r["id"]=="projection-one")
            detail=json.loads(row["detail"]);detail["source"]="deleted-member"
            row["detail"]=json.dumps(detail,separators=(",",":"))
        table(p,"evidence",edit)
    changed("deleted-exact-source",stale_context)
    def wrong_addend(d,p):
        def edit(rows):
            row=next(r for r in rows if r["id"]=="projection-one")
            detail=json.loads(row["detail"]);detail["addend"]=0
            row["detail"]=json.dumps(detail,separators=(",",":"))
        table(p,"evidence",edit)
    changed("signed-destination-disagrees",wrong_addend)
    def changed_code(d,p):
        def mutate(data,pe):
            at=pe.file_offset(0x1000,1);assert at is not None
            data[at]=0x90
        image_change(d,mutate)
    changed("changed-original-source-bytes",changed_code)
    def invalid_with_fresh_digest(d,p):
        def mutate(data,pe):
            at=pe.file_offset(0x1000,2);assert at is not None
            data[at:at+2]=b"\x0f\x0b"
        image_change(d,mutate)
        # A freshly computed dependency digest is still no substitute for
        # independently decoding and checking the original copied body.
        from verify_replicated_data import Native
        from verify_fold_export import proof_digest
        import verify_export as common
        model=Native(p)
        digest=proof_digest(common,model.manifest,model.tables,"callers")
        set_row(p,"fold-groups","callers",verification_digest=digest)
    changed("unsupported-body-with-current-digest",invalid_with_fresh_digest)


    # Captures include member defaults and disabled physical occurrences, and
    # preserve explicit ordinary / alternate-declaration decisions.
    for name in ("context-disabled","context-ordinary","context-override"):
        p=fixtures/"weak"/name
        checked=stored_weak_contexts(inputs(p,p/"original.exe"))
        if name=="context-disabled":
            assert any(not r[12] for r in checked.contexts)
            assert any(r[13] for r in checked.contexts)
        elif name=="context-ordinary":
            assert any(r[7] and not r[6] for r in checked.contexts)
        else:
            assert len({r[6] for r in checked.contexts if r[6]})>=2
        count+=1
    # Inputs are retained snapshots: removing saved files after capture does
    # not change the original semantics or cause hidden rereads.
    p=root/"retained";shutil.copytree(source,p,ignore=shutil.ignore_patterns(".local"))
    captured=inputs(p,p/"original.exe")
    ready=stored_weak_contexts(captured)
    for path in (p/"fold-groups").glob("*.csv"):path.unlink()
    assert stored_weak_contexts(captured).facts()==ready.facts();count+=1
    tool=Path(__file__).resolve().parents[1]/"tools"/"verify_replicated_data.py"
    result=run([sys.executable,"-B",tool,"--project",source,"--image",source/"original.exe",
                "--group","group","--check-weak-contexts"])
    assert result.returncode==0,result.stderr
    report=json.loads(result.stdout)
    assert report["weak_contexts_checked"] and report["weak"]["weak_contexts_checked"]
    assert not report["policy_checked"] and not report["weak"]["package_output_checked"];count+=1
    return count


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("objects","weak","adoption","capture"):parser.add_argument("--"+key,type=Path,required=True)
    parser.add_argument("--work-dir",type=Path)
    args=parser.parse_args()
    if args.work_dir:args.work_dir.mkdir()
    context=nullcontext(str(args.work_dir)) if args.work_dir else tempfile.TemporaryDirectory(prefix="diffzilla-weak-context-")
    with context as directory:
        root=Path(directory)
        for key in ("objects","weak","adoption"):
            result=run([getattr(args,key).resolve(),"--work-dir",root/key])
            assert result.returncode==0,(key,result.stdout,result.stderr)
        projects=[(root/"objects"/n,root/"objects"/n/"original.exe") for n in OBJECTS]
        projects += [(root/"weak"/n,root/"weak"/n/"original.exe") for n in WEAK]
        projects += [(root/"adoption"/n,root/"adoption"/(n+".exe")) for n in ("project","no-home","native","aliases")]
        driver=args.capture.resolve()
        for project,image in projects:compare(driver,project,image)
        cases=root/"controls";cases.mkdir()
        count=controls(cases,root,driver)
        assert len(projects)==40
    print(f"Independent weak contexts: 40 native captures and {count} source/context/budget controls passed")


if __name__=="__main__":
    main()
