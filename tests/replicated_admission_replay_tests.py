"""Compare independent selected-policy admission with native adoption preparation."""
import argparse
from contextlib import nullcontext
import json
from pathlib import Path
import shutil
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from verify_replicated_data import Budget
from verify_replicated_admission import (ACKNOWLEDGEMENTS,PolicyAdmission,proposed_policy_admission,
                                         stored_policy_admission)
from verify_replicated_weak_data import stored_weak_contexts
from replicated_alias_replay_tests import inputs
from replicated_data_replay_tests import OBJECTS,WEAK,refuse
from replicated_payload_replay_tests import set_row,table,snapshot
from replicated_policy_replay_tests import run

PREFIX="Replicated policy adoption: "
MATCHED=[]


def native(driver,project,image,acknowledgements=None):
    command=[driver,project,image,"group"]
    if acknowledgements is not None:
        command+=["--acknowledgements",*("1" if acknowledgements[k] else "0" for k in ACKNOWLEDGEMENTS)]
    before=snapshot(project)
    result=run(command)
    assert snapshot(project)==before,"Read-only admission capture changed saved mapping"
    if result.returncode==0:
        return json.loads(result.stdout),None
    assert result.returncode==1,(project,result.returncode,result.stdout,result.stderr)
    return None,result.stderr.strip()


def request(life):
    review=next(r for r in life.records.reviews.values() if r["group"]=="group")
    pairs=[(p["home"],p["member"]) for p in life.records.pairs.values() if p["review"]==review["id"]]
    choices=[(a["alias"],a["copy"],a["linkage"]) for a in life.records.aliases.values() if a["review"]==review["id"]]
    acknowledgements={k:bool(json.loads(life.data.model.tables["evidence"][review["id"]]["detail"])[k])
                      for k in ACKNOWLEDGEMENTS}
    return review["policy"],pairs,choices,acknowledgements


def flags(proof):
    summary=proof.summary()
    assert summary["policy_admission_checked"]
    for key in ("policy_checked","native_schema_checked","package_output_checked",
                "runtime_complete","routing_receipt_checked"):
        assert not summary[key],key
    return summary


def compare(driver,project,image):
    expected,problem=native(driver,project,image)
    assert expected is not None and expected["saved_current"],(project,problem)
    proof=stored_policy_admission(inputs(project,image))
    summary=flags(proof)
    assert summary["admitted"] and not summary["problems"],(project,summary)
    consumers=sorted([k,v["kind"],v["consistent"]] for k,v in proof.consumers.items())
    assert consumers==sorted(expected["consumers"]),(project,consumers,expected["consumers"])
    assert summary["weak_references"]==expected["weak_references"]
    return proof


def agree(driver,project,image,acknowledgements=None):
    """Native preparation and the independent explicit request must agree."""
    expected,problem=native(driver,project,image,acknowledgements)
    life=inputs(project,image)
    policy,pairs,choices,saved=request(life)
    try:
        proof=proposed_policy_admission(life,policy,pairs,choices,acknowledgements or saved)
    except (ValueError,KeyError,UnicodeError) as error:
        assert expected is None,(project,"independent refusal before admission",str(error))
        return None,problem
    summary=flags(proof)
    assert summary["admitted"]==(expected is not None),(project,summary,problem)
    if expected is None and problem.startswith(PREFIX):
        assert problem[len(PREFIX):] in summary["problems"],(project,problem,summary["problems"])
        MATCHED.append(problem[len(PREFIX):])
    if expected is not None:
        consumers=sorted([k,v["kind"],v["consistent"]] for k,v in proof.consumers.items())
        assert consumers==sorted(expected["consumers"]),(project,consumers,expected["consumers"])
    return proof,problem


def controls(root,fixtures,driver):
    count=0
    adoption=fixtures/"adoption"
    native_project,native_image=adoption/"native",adoption/"native.exe"
    on={k:True for k in ACKNOWLEDGEMENTS}
    # Every merge acknowledgement is required where its consequence is declared.
    proof,problem=agree(driver,native_project,native_image,on)
    assert proof.admitted and problem is None;count+=1
    for key in ACKNOWLEDGEMENTS:
        proof,problem=agree(driver,native_project,native_image,dict(on,**{key:False}))
        assert proof is not None and not proof.admitted and problem,(key,problem);count+=1
    # Initialization/destruction acknowledgements are not required without
    # declared nonhome consequences; identity and runtime scope always are.
    single=fixtures/"objects"/"single"
    for key in ACKNOWLEDGEMENTS:
        proof,problem=agree(driver,single,single/"original.exe",dict(on,**{key:False}))
        assert proof.admitted==(key in ("initialization","destruction")),(key,problem);count+=1
    # Per-unit retains native copies: no merge admission or acknowledgement.
    off={k:False for k in ACKNOWLEDGEMENTS}
    proof,problem=agree(driver,adoption/"project",adoption/"project.exe",off)
    assert proof.admitted and problem is None;count+=1

    def changed(label,source,image_name,edit,admitted=False):
        nonlocal count
        directory=root/label;directory.mkdir()
        project=directory/"project";image=directory/"original.exe"
        shutil.copytree(source,project,ignore=shutil.ignore_patterns(".local","*.exe"))
        shutil.copy2(source.parent/image_name if image_name else source/"original.exe",image)
        edit(project)
        proof,problem=agree(driver,project,image)
        if admitted is not None:
            assert (proof is not None and proof.admitted)==admitted,(label,problem,proof and proof.problems)
        count+=1
        return proof,problem

    # An unresolved original decision is never admitted for merging.
    changed("unresolved-consumer",native_project,"native.exe",
            lambda p:set_row(p,"relocs","this-b",state="accepted",target="",addend="0"))
    # Dropping a selected home/member counterpart leaves an unpaired nonhome
    # role whose home kind exists; admission refuses the incomplete selection.
    for pair in ("role-dtor-b","role-helper-b"):
        def drop(p,member=pair):
            def edit(rows):
                rows[:]=[r for r in rows if not (r["kind"]=="replicated-policy-pair-v1" and
                                                 json.loads(r["detail"])["member"]==member)]
            table(p,"evidence",edit)
        changed("unpaired-"+pair,native_project,"native.exe",drop)
    # Owner anchors reach the data only by address coincidence; that is not a
    # routing identity even when the destination is preserved.
    def anchor(p):
        life=inputs(p,p.parent/"original.exe")
        field=next(f["row"] for f in life.data.fields if f["row"]["state"]=="accepted")
        target=life.data.model.tables["symbols"][field["target"]]
        owner=life.data.model.tables["contribs"][target["contribution"]]
        addend=int(target["rva"],0)+int(field["addend"],0)-int(owner["rva"],0)
        set_row(p,"relocs",field["id"],target="anchor:"+owner["id"],addend=hex(addend))
    proof,problem=changed("owner-anchor-consumer",fixtures/"objects"/"single",None,anchor)
    assert proof is not None and any(v["kind"]=="alias" for v in proof.consumers.values()),problem
    # Removing the only weak decision returns its field to ordinary routing.
    def no_weak(p):
        def edit(rows):
            before=len(rows)
            rows[:]=[r for r in rows if not r["kind"].startswith("weak-reference-")]
            assert len(rows)<before,"fixture has no weak reference decision"
        table(p,"evidence",edit)
    changed("weak-decision-removed",fixtures/"weak"/"direct",None,no_weak,admitted=None)

    # Input/limit hygiene: closed lowered limits, exact budgets and immutable captures.
    stored=stored_policy_admission(inputs(native_project,native_image))
    weak_input=stored.weak
    def replay(**kwargs):
        return PolicyAdmission(weak_input,dict(on),**kwargs)
    for value in (-1,True,PolicyAdmission.MAXIMUM["fields"]+1):
        refuse(lambda v=value:replay(fields=v));count+=1
    refuse(lambda:replay(fields=len(stored.consumers)-1));count+=1
    refuse(lambda:replay(unknown=1));count+=1
    for value in ({},dict(on,extra=True),dict(on,address_identity=1)):
        refuse(lambda v=value:PolicyAdmission(weak_input,v));count+=1
    for budget in (Budget(visits=8000001),Budget(retained_bytes=128*1024*1024+1)):
        refuse(lambda b=budget:replay(budget=b));count+=1
    work=8000000-stored.budget.work_left;memory=128*1024*1024-stored.budget.bytes_left
    exact=replay(budget=Budget(visits=work,retained_bytes=memory))
    assert exact.summary()==stored.summary();count+=1
    refuse(lambda:replay(budget=Budget(visits=work-1,retained_bytes=memory)));count+=1
    refuse(lambda:replay(budget=Budget(visits=work,retained_bytes=memory-1)));count+=1
    # Retained inputs are immutable snapshots.
    p=root/"retained";shutil.copytree(native_project,p,ignore=shutil.ignore_patterns(".local"))
    captured=inputs(p,native_image)
    ready=stored_policy_admission(captured).summary()
    for path in (p/"relocs").glob("*.csv"):path.unlink()
    assert stored_policy_admission(captured).summary()==ready;count+=1

    tool=Path(__file__).resolve().parents[1]/"tools"/"verify_replicated_data.py"
    result=run([sys.executable,"-B",tool,"--project",native_project,"--image",native_image,
                "--group","group","--check-policy-admission"])
    assert result.returncode==0,result.stderr
    report=json.loads(result.stdout)
    assert report["policy_admission_checked"] and report["admission"]["admitted"]
    assert not report["policy_checked"] and not report["admission"]["package_output_checked"];count+=1
    # Native refusals must be the same admission conditions, not merely refusals.
    assert {"acknowledge changed data identity and incomplete runtime scope",
            "acknowledge suppressed initialization","acknowledge suppressed destruction",
            "anchor or alias needs a route supported by the review",
            "original payload/geometry or field decisions disagree"}<=set(MATCHED),MATCHED
    return count


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("objects","weak","adoption","capture"):parser.add_argument("--"+key,type=Path,required=True)
    parser.add_argument("--work-dir",type=Path)
    args=parser.parse_args()
    if args.work_dir:args.work_dir.mkdir()
    context=nullcontext(str(args.work_dir)) if args.work_dir else tempfile.TemporaryDirectory(prefix="diffzilla-admission-")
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
    print(f"Independent policy admission: 40 native captures and {count} admission/budget controls passed")


if __name__=="__main__":
    main()
