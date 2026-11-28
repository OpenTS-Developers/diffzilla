"""Compare independent known-consumer lifecycle graphs with native captures.

Only compiled test drivers execute. Generated PE/COFF bytes remain data.
"""
import argparse
import copy
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from contextlib import nullcontext

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from verify_replicated_data import Budget,DataReplay,Native
from verify_replicated_lifecycle import LifecycleReplay,check_stored_lifecycle
from verify_export import Pe
from replicated_data_replay_tests import OBJECTS,WEAK,refuse
from replicated_records_replay_tests import LIFECYCLE
from replicated_payload_replay_tests import table,set_row,image_change,snapshot

KEYS=("digest","data_equal","relationships","closed","home_init","nonhome_init","instructions","functions",
      "unscanned","unscanned_bytes","indirect","hints","image_roots","nodes","roles","edges")


def run(command):
    return subprocess.run(list(map(str,command)),capture_output=True,text=True,encoding="utf-8",errors="replace",timeout=180)


def capture(project,image,**limits):
    return LifecycleReplay(DataReplay(Native(project),Pe(image.read_bytes()),"group"),**limits)


def compare(driver,project,image):
    result=run([driver,"--lifecycle-existing",project,image,"group"])
    assert result.returncode==0,(project,result.returncode,result.stdout,result.stderr)
    expected=json.loads(result.stdout)
    before=snapshot(project)
    proof=capture(project,image);actual=proof.summary()
    for key in KEYS:
        assert actual[key]==expected[key],(project,key,actual[key],expected[key])
    assert snapshot(project)==before
    assert actual["lifecycle_checked"] and not actual["runtime_complete"] and not actual["policy_checked"] and not actual["native_schema_checked"]
    return proof


def add_field(project,identity,at,kind,target="",state="rejected",observed=""):
    def edit(rows):
        row=dict(rows[0],id=identity,contribution="outside-code",source=hex(at),kind=kind,target=target,
                 addend="0",observed_target=observed,state=state,provenance="")
        rows.append(row)
    table(project,"relocs",edit)


def body(directory,at,code):
    def change(data,pe):
        offset=pe.file_offset(at,len(code))
        assert offset is not None
        data[offset:offset+len(code)]=code
    image_change(directory,change)


class Controls:
    def __init__(self,root,source,driver):
        self.root,self.source,self.driver,self.count=root,source,driver,0

    def one(self,name,change,closed=None):
        directory=self.root/name
        directory.mkdir()
        shutil.copytree(self.source/"project",directory/"project",ignore=shutil.ignore_patterns(".local"))
        shutil.copy2(self.source/"original.exe",directory/"original.exe")
        change(directory,directory/"project")
        result=compare(self.driver,directory/"project",directory/"original.exe")
        if closed is not None:assert result.closed==closed,(name,result.summary())
        self.count+=1
        return directory,result


def controls(root,source,driver,stored):
    c=Controls(root,source,driver)
    c.one("outside-short-jump",lambda d,p:body(d,0x10e0,bytes.fromhex("ebde909090c3")),False)
    c.one("outside-conditional",lambda d,p:body(d,0x10e0,bytes.fromhex("74de909090c3")),False)

    c.one("out-of-domain-relative",lambda d,p:body(d,0x10e0,b"\xe9"+struct.pack("<i",-1-0x10e5)+b"\x90"),True)
    c.one("sixteen-bit-relative",lambda d,p:body(d,0x10e0,b"\x66\xe9"+struct.pack("<h",0x10c0-0x10e4)+b"\x90\x90"),False)
    def far_call(d,p):
        set_row(p,"contribs","outside-code",size="8")
        set_row(p,"symbols","outside",size="8")
        body(d,0x10e0,b"\x9a"+struct.pack("<I",0x4010c0)+b"\x33\x00\xc3")
    _,proof=c.one("far-transfer-is-not-image-immediate",far_call,True)
    assert proof.indirect==1
    def rejected_call(d,p):
        body(d,0x10e0,b"\xe8"+struct.pack("<i",0x10c0-0x10e5)+b"\xc3")
        add_field(p,"rejected-call",0x10e1,"rel32")
    _,proof=c.one("rejected-control-flow",rejected_call,False)
    assert any(e["kind"]==1 and e["state"]==2 and e["strong"] for e in proof.edges)
    def immediate(d,p,accepted=False):
        body(d,0x10e0,b"\xb8"+struct.pack("<I",0x4010c0)+b"\xc3")
        if accepted:add_field(p,"literal-use",0x10e1,"dir32","dtor-b","accepted","0x10c0")
    _,proof=c.one("unrecorded-immediate",lambda d,p:immediate(d,p),True)
    assert any(e["kind"]==4 and not e["strong"] for e in proof.edges)
    c.one("accepted-immediate",lambda d,p:immediate(d,p,True),False)
    _,proof=c.one("unrecorded-memory",lambda d,p:body(d,0x10e0,b"\xa1"+struct.pack("<I",0x4010c0)+b"\xc3"),False)
    assert any(e["kind"]==3 and e["strong"] and not e["ref"] for e in proof.edges)
    _,proof=c.one("indirect-call",lambda d,p:body(d,0x10e0,bytes.fromhex("ffd0909090c3")),True)
    assert proof.indirect==1 and not proof.summary()["runtime_complete"]
    def segment(d,p,prefix):
        set_row(p,"contribs","outside-code",size="7")
        set_row(p,"symbols","outside",size="7")
        body(d,0x10e0,bytes((prefix,0xa1))+struct.pack("<I",0x4010c0)+b"\xc3")
    c.one("fs-is-not-image-pointer",lambda d,p:segment(d,p,0x64),True)
    c.one("gs-is-not-image-pointer",lambda d,p:segment(d,p,0x65),True)
    c.one("wrong-slot-bytes",lambda d,p:body(d,0x2104,struct.pack("<I",0x401020)),False)
    c.one("unresolved-code-field",lambda d,p:set_row(p,"relocs","dtor-use-b",state="accepted",target=""),False)
    def duplicate(d,p):
        table(p,"relocs",lambda rows:rows.append(dict(next(r for r in rows if r["id"]=="dtor-use-b"),id="duplicate")))
    c.one("duplicate-code-field",duplicate,False)
    c.one("unknown-helper-extent",lambda d,p:set_row(p,"symbols","helper-b",size=""),False)
    _,proof=c.one("invalid-code",lambda d,p:body(d,0x10a0,b"\x0f\x0f"),False)
    assert any(not n["decoded"] for n in proof.nodes if "role-helper-b" in n["roles"])
    def alias(d,p):
        table(p,"symbols",lambda rows:rows.append(dict(next(r for r in rows if r["id"]=="init-a"),id="aaa-alias",name="_Alias")))
    c.one("physical-function-alias",alias,True)
    def roles(d,p):
        def edit(rows):
            for side in ("a","b"):
                detail=dict(version=1,copy="copy-"+side,role="initializer-helper",entity_kind="symbol",
                            unit_kind="module",unit="common",parent="role-helper-"+side)
                rows.append(dict(id="shared-"+side,kind="replicated-role-v1",entity="register",source="source",
                                 record="1",detail=json.dumps(detail,separators=(",",":"))))
        table(p,"evidence",edit)
    _,proof=c.one("shared-helper",roles,True)
    assert any(n["shared"] and not n["candidate"] for n in proof.nodes if "shared-a" in n["roles"])
    def other_group(d,p):
        # Another group with its own copies: a symbol is a copy in one group only (Model D, D7(e)).
        table(p,"symbols",lambda rows:rows.extend(dict(next(r for r in rows if r["id"]==side),id="other-sym-"+side)
                                                   for side in ("a","b")))
        def edit(rows):
            def add(identity,kind,entity,detail):
                rows.append(dict(id=identity,kind=kind,entity=entity,source="source",record="1",
                                 detail=json.dumps(dict(version=1,**detail),separators=(",",":"))))
            add("other-group","replicated-definition-v1","other-sym-a",dict(home="other-copy-a",linkage="_Other",
                                                                 policy="per-unit",verification_digest=""))
            for side,unit in (("a","left"),("b","right")):
                add("other-copy-"+side,"replicated-copy-v1","other-sym-"+side,dict(group="other-group",unit_kind="module",unit=unit))
            add("other-role","replicated-role-v1","helper-b",
                dict(copy="other-copy-b",role="initializer",entity_kind="symbol",unit_kind="module",unit="right",parent=""))
        table(p,"evidence",edit)
    _,proof=c.one("other-group-role",other_group,False)
    assert any("other-role" in n["other_roles"] for n in proof.nodes)

    def weak_context(d,p):
        set_row(p,"symbols","dtor-b",binding="external")
        def edit(rows):
            def add(identity,kind,entity,detail):
                rows.append(dict(id=identity,kind=kind,entity=entity,source="source",record="1",
                                 detail=json.dumps(dict(version=1,**detail),separators=(",",":"))))
            add("weak","weak-external-v1","dtor-b",
                dict(unit_kind="module",unit="right",name="_WeakDtor",fallback_kind="symbol",search=2))
            add("projection","weak-reference-v1","dtor-use-b",
                dict(declaration="weak",context="canonical",source="",addend=0))
        table(p,"evidence",edit)
    _,proof=c.one("conditional-weak-role",weak_context,False)
    assert any(e["contextual"] for e in proof.edges if e["ref"]=="dtor-use-b")
    def disabled(d,p):
        from verify_replicated_data import HEADERS
        import csv,io
        def family(name,rows):
            (p/name).mkdir()
            text=io.StringIO(newline="")
            writer=csv.DictWriter(text,fieldnames=HEADERS[name],lineterminator="\n")
            writer.writeheader();writer.writerows(rows)
            (p/name/"idrange-00000000-100000000.csv").write_text(text.getvalue(),encoding="utf-8",newline="\n")
        family("comparison-units",[dict(id="future-unit",module="right",name="Future",object_path="future.obj",
                                       translation_unit="future.cpp",source_view="",provenance="")])
        family("fold-groups",[dict(id="fold",body="init-b",contribution="code-b",start="0x1080",size="6",
                                  evidence="fold-review",provenance="",verification_digest="")])
        family("fold-members",[dict(id="fold-member",group="fold",declaration_key="decl:initializer",name="_FutureInitializer",
                                   scope="",binding="external",size="6",name_evidence="documented",
                                   declaration="reviewed",evidence="fold-review",provenance="")])
        family("fold-emissions",[dict(id="future-emission",member="fold-member",unit="future-unit",source_view="",
                                     enabled="false",required="true",provenance="")])
        def edit(rows):
            rows.append(dict(id="fold-review",kind="fold-correspondence",entity="init-b",source="source",
                             record="1",detail="Synthetic disabled initializer"))
            for row in rows:
                if row["kind"] not in ("replicated-copy-v1","replicated-role-v1"):continue
                detail=json.loads(row["detail"])
                if row["id"]=="copy-b" or detail.get("copy")=="copy-b":
                    detail.update(unit_kind="unit",unit="future-unit")
                    if row["id"]=="role-init-b":
                        row["entity"]="future-emission";detail["entity_kind"]="emission"
                    row["detail"]=json.dumps(detail,separators=(",",":"))
        table(p,"evidence",edit)
    _,proof=c.one("disabled-role-emission",disabled,False)
    assert any(not r["enabled"] and r["entity"]=="future-emission" for r in proof.roles)
    # Boundary/resource checks must refuse before unbounded work or byte staging.
    p=source/"project";image=source/"original.exe"
    for limits in ({"nodes":0},{"edges":0},{"functions":0},{"instructions":0},{"function_bytes":0},
                   {"total_code_bytes":0},{"nodes":True},{"nodes":4097},{"unexpected":1}):
        if limits=={"function_bytes":0}:
            result=capture(p,image,**limits)
            assert result.unscanned and not result.closed
        else:refuse(lambda limits=limits:capture(p,image,**limits))
        c.count+=1
    budget=Budget(visits=16000000,retained_bytes=128*1024*1024)
    expected=capture(p,image,budget=budget).summary()
    work,size=16000000-budget.work_left,128*1024*1024-budget.bytes_left
    assert capture(p,image,budget=Budget(work,size)).summary()==expected
    for w,b in ((work-1,size),(work,size-1)):
        refuse(lambda w=w,b=b:capture(p,image,budget=Budget(w,b)))
        c.count+=1
    good,good_image=stored
    current=capture(good,good_image)
    check_stored_lifecycle(current)
    edited=copy.deepcopy(current.model)
    review=next(r for r in edited.tables["evidence"].values() if r["kind"]=="replicated-policy-review-v1")
    d=json.loads(review["detail"]);d["lifecycle_digest"]="0"*64
    review["detail"]=json.dumps(d,separators=(",",":"))
    stale=LifecycleReplay(DataReplay(edited,Pe(good_image.read_bytes()),"group"))
    assert stale.digest==current.digest
    refuse(lambda:check_stored_lifecycle(stale))
    c.count+=1
    return c.count


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("review","objects","weak","adoption","lifecycle"):parser.add_argument("--"+key,type=Path,required=True)
    parser.add_argument("--work-dir",type=Path)
    args=parser.parse_args()
    if args.work_dir:args.work_dir.mkdir()
    context=nullcontext(str(args.work_dir)) if args.work_dir else tempfile.TemporaryDirectory(prefix="diffzilla-independent-life-")
    with context as directory:
        root=Path(directory)
        for key in ("review","objects","weak","adoption","lifecycle"):
            result=run([getattr(args,key).resolve(),"--work-dir",root/key])
            assert result.returncode==0,(key,result.stdout,result.stderr)
        driver=args.lifecycle.resolve()
        projects=[(root/"review"/n/"project",root/"review"/n/"original.exe") for n in ("raw","symbolic","bss","large-bss")]
        projects += [(root/"objects"/n,root/"objects"/n/"original.exe") for n in OBJECTS]
        projects += [(root/"weak"/n,root/"weak"/n/"original.exe") for n in WEAK]
        projects += [(root/"adoption"/n,root/"adoption"/(n+".exe")) for n in ("project","no-home","native","aliases")]
        projects += [(root/"lifecycle"/n/"project",root/"lifecycle"/n/"original.exe") for n in LIFECYCLE]
        for project,image in projects:
            proof=compare(driver,project,image)
            if project.parent.name in ("adoption",) or project.parent.name in ("objects","weak"):
                check_stored_lifecycle(proof)
        cases=root/"controls";cases.mkdir()
        count=controls(cases,root/"lifecycle"/"plain",driver,(root/"objects"/"single",root/"objects"/"single"/"original.exe"))

        tool=Path(__file__).resolve().parents[1]/"tools"/"verify_replicated_data.py"
        p=root/"objects"/"single"
        result=run([sys.executable,"-B",tool,"--project",p,"--image",p/"original.exe","--group","group",
                    "--check-records","--check-payload","--check-lifecycle","--check-stored"])
        assert result.returncode==0,result.stderr
        report=json.loads(result.stdout)
        assert report["lifecycle_checked"] and report["lifecycle"]["lifecycle_checked"]
        assert not report["native_schema_checked"] and not report["policy_checked"] and not report["lifecycle"]["runtime_complete"]
        bad=root/"stale-life"
        shutil.copytree(p,bad,ignore=shutil.ignore_patterns(".local"))
        def corrupt(rows):
            record=next(r for r in rows if r["kind"]=="replicated-policy-review-v1")
            detail=json.loads(record["detail"]);detail["lifecycle_digest"]="0"*64
            record["detail"]=json.dumps(detail,separators=(",",":"))
        table(bad,"evidence",corrupt)
        result=run([sys.executable,"-B",tool,"--project",bad,"--image",bad/"original.exe","--group","group",
                    "--check-lifecycle","--check-stored"])
        assert result.returncode==1 and "stale stored lifecycle" in result.stderr,result.stderr
        count+=2
        assert len(projects)==51
    print(f"Independent lifecycle: 51 native graph/digest captures and {count} flow/closure/admission controls passed")


if __name__=="__main__":
    main()
