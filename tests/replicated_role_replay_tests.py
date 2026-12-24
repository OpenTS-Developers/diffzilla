"""Cross-check original-role comparisons and reject semantic substitutions."""
import argparse
import csv
from contextlib import nullcontext
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from verify_replicated_data import Budget,DataReplay,Native
from verify_replicated_lifecycle import LifecycleReplay
from verify_replicated_policy import PolicyDependencies
from verify_replicated_roles import RoleComparisons,stored_role_comparisons
from verify_export import Pe
from replicated_data_replay_tests import OBJECTS,WEAK,refuse
from replicated_payload_replay_tests import table,set_row,image_change,snapshot
from replicated_policy_replay_tests import run


def capture(project,image,policy,pairs,**limits):
    life=LifecycleReplay(DataReplay(Native(project),Pe(image.read_bytes()),"group"))
    return RoleComparisons(PolicyDependencies(life,policy,pairs),**limits)


def compare(driver,project,image,policy,pairs):
    result=run([driver,"--policy-existing",project,image,"group",policy,*[v for p in pairs for v in p]])
    assert result.returncode==0,(project,result.stdout,result.stderr)
    expected=json.loads(result.stdout)
    before=snapshot(project)
    proof=capture(project,image,policy,pairs)
    actual=proof.summary()
    assert actual["complete"]==expected["complete"],(project,"complete",actual,expected)
    assert actual["equal"]==expected["equal"],(project,"equal",actual,expected)
    assert len(proof.results)==len(expected["comparisons"])
    for got,want in zip(proof.results,expected["comparisons"]):
        for key in ("home","member","complete","equal"):
            assert got[key]==want[key],(project,key,got,want)
        assert got["raw_equal"]==(want["raw"]==100 and want["complete"]),(project,"raw",got,want)
    assert snapshot(project)==before
    assert actual["role_comparisons_checked"] and not actual["policy_checked"] and not actual["native_schema_checked"]
    return proof


def body(directory,at,code):
    def change(data,pe):
        offset=pe.file_offset(at,len(code));assert offset is not None
        data[offset:offset+len(code)]=code
    image_change(directory,change)


class Controls:
    def __init__(self,root,source,driver,pairs):
        self.root,self.source,self.driver,self.pairs=root,source,driver,pairs
        self.count=0

    def one(self,name,change,equal=None,complete=None,pairs=None):
        directory=self.root/name;directory.mkdir()
        project=directory/"project";image=directory/"original.exe"
        shutil.copytree(self.source/"project",project,ignore=shutil.ignore_patterns(".local"))
        shutil.copy2(self.source/"original.exe",image)
        change(directory,project)
        proof=compare(self.driver,project,image,"single",self.pairs if pairs is None else pairs)
        if equal is not None:assert proof.summary()["equal"]==equal,(name,proof.summary())
        if complete is not None:assert proof.summary()["complete"]==complete,(name,proof.summary())
        self.count+=1
        return proof


def controls(root,source,driver,pairs,stored):
    c=Controls(root,source,driver,pairs)
    c.one("changed-register",lambda d,p:body(d,0x10a0,b"\xba"),False,True)
    c.one("changed-constant",lambda d,p:body(d,0x10b6,b"\x09"),False,True)
    def tail(d,p):
        set_row(p,"contribs","code-b",size="0x42");set_row(p,"symbols","dtor-b",size="2")
        body(d,0x10c0,b"\xc3\x90")
    c.one("physical-tail-is-not-padding",tail,False,True)
    c.one("numeric-rejection",lambda d,p:set_row(p,"relocs","dtor-use-b",state="rejected",target="",observed_target=""),False,True)
    c.one("unresolved-field",lambda d,p:set_row(p,"relocs","dtor-use-b",state="accepted",target=""),False,False)
    c.one("unconfirmed-role",lambda d,p:set_row(p,"symbols","helper-b",size=""),False,False)
    c.one("invalid-code",lambda d,p:body(d,0x10a0,b"\x0f\x0f"),False,False)
    def different_addend(d,p):
        set_row(p,"relocs","this-b",addend="1",observed_target="0x3021")
        body(d,0x10a1,struct.pack("<I",0x403021))
    c.one("same-correspondence-different-addend",different_addend,False,True)
    def absolute(d,p):
        original=next((p/"symbols").glob("*.csv"))
        with original.open(encoding="utf-8",newline="") as stream:
            reader=csv.DictReader(stream);row=dict(next(reader))
            header=list(reader.fieldnames)+["absolute_value"]
        row.update(id="fixed",name="__except_list",rva="",size="",contribution="",
                   kind="data",binding="external",absolute_value="0")
        with (p/"symbols"/"idrange-00000000-100000000.csv").open("w",encoding="utf-8",newline="") as stream:
            writer=csv.DictWriter(stream,fieldnames=header,lineterminator="\n")
            writer.writeheader();writer.writerow(row)
        for side,at in (("a",0x1041),("b",0x10a1)):
            table(p,"relocs",lambda rows,s=side:next(r for r in rows if r["id"]=="this-"+s).update(target="fixed",observed_target="",observed_absolute_value="0"),("observed_absolute_value",))
            body(d,at,b"\0"*4)
    c.one("absolute-zero-is-not-rva-zero",absolute,True,True)
    # Equal names cannot excuse compiler value names that contradict bytes.
    def literal(d,p,name,bits):
        for side,at in (("a",0x2110),("b",0x2114)):
            set_row(p,"symbols","storage-"+side,name=name)
            body(d,at,struct.pack("<I",bits))
        table(p,"relocs",lambda rows:rows.__setitem__(slice(None),[r for r in rows if not r["id"].startswith("storage-ref-")]))
    c.one("real-value-valid",lambda d,p:literal(d,p,"__real@3fa00000",0x3fa00000),True,True)
    c.one("real-value-wrong-bytes",lambda d,p:literal(d,p,"__real@3fa00000",0x3f800000),False,False)
    c.one("user-named-float",lambda d,p:literal(d,p,"UserNamedFloat",0x3f800000),True,True)

    # Raw prefixes and operand sizes stay significant.
    def small(d,p,left,right):
        table(p,"relocs",lambda rows:rows.__setitem__(slice(None),[r for r in rows if r["id"] not in ("call-a","call-b")]))
        for side,at,code in (("a",0x1020,left),("b",0x1080,right)):
            set_row(p,"symbols","init-"+side,size=str(len(code)));body(d,at,code)
    c.one("same-local-branch-different-encoding",lambda d,p:small(d,p,bytes.fromhex("eb0090c3"),bytes.fromhex("e90000000090c3")),False,True)
    c.one("same-local-branch",lambda d,p:small(d,p,bytes.fromhex("eb0090c3"),bytes.fromhex("eb0090c3")),True,True)
    c.one("different-local-branch-destination",lambda d,p:small(d,p,bytes.fromhex("eb0090c3"),bytes.fromhex("eb0190c3")),False,True)
    c.one("rep-prefix-difference",lambda d,p:small(d,p,bytes.fromhex("f3a5c3"),bytes.fromhex("a5c3")),False,True)
    c.one("memory-base-difference",lambda d,p:small(d,p,bytes.fromhex("8b03c3"),bytes.fromhex("8b01c3")),False,True)
    c.one("segment-difference",lambda d,p:small(d,p,bytes.fromhex("64a100000000c3"),bytes.fromhex("65a100000000c3")),False,True)
    c.one("internal-call",lambda d,p:small(d,p,bytes.fromhex("e800000000c3"),bytes.fromhex("e800000000c3")),True,True)
    c.one("different-internal-call",lambda d,p:small(d,p,bytes.fromhex("e80000000090c3"),bytes.fromhex("e80100000090c3")),False,True)
    # Into mov eax,0x4030201.
    inner=bytes.fromhex("e801000000b801020304c3")
    c.one("call-into-an-instruction",lambda d,p:small(d,p,inner,inner),True,True)
    c.one("call-into-another-instruction",lambda d,p:small(d,p,inner,bytes.fromhex("e801000000b801020305c3")),False,True)
    c.one("call-to-another-byte",lambda d,p:small(d,p,inner,bytes.fromhex("e802000000b801020304c3")),False,True)
    # Each copy calls itself: with a reference, with one that the mapping rejects, or without any.
    def self_call(d,p,left,right):
        wanted={"call-a":left,"call-b":right}
        table(p,"relocs",lambda rows:rows.__setitem__(slice(None),[r for r in rows if wanted.get(r["id"],"")!="none"]))
        for side,at in (("a",0x1020),("b",0x1080)):
            set_row(p,"symbols","init-"+side,size="6");body(d,at,bytes.fromhex("e8fbffffffc3"))
            if wanted["call-"+side]=="accepted":set_row(p,"relocs","call-"+side,target="init-"+side,observed_target=hex(at),addend="0")
            if wanted["call-"+side]=="rejected":set_row(p,"relocs","call-"+side,state="rejected",target="",observed_target="",addend="0")
    for left,right,equal in (("none","none",True),("accepted","none",True),("none","accepted",True),("rejected","none",True),
                             ("rejected","rejected",True),("rejected","accepted",False),("accepted","rejected",False),("accepted","accepted",None)):
        c.one("self-call-"+left+"-"+right,lambda d,p,x=left,y=right:self_call(d,p,x,y),equal,True)
    # A place in reviewed data is no code, so nothing shows that both calls run the same.
    p=root/"internal-call"/"project"
    proof=capture(p,p.parent/"original.exe","single",pairs)
    values=[proof.inputs[i] for i in pairs[0]]
    assert proof.same(*values,"raw") and proof.same(*values,"canonical")
    for value in values:
        value.update(raw=[],canonical=[],ranges=[("data",5,1)]);proof.tokens(value)
    assert not proof.same(*values,"raw") and not proof.same(*values,"canonical");c.count+=1
    c.one("hle-acquire-prefix",lambda d,p:small(d,p,bytes.fromhex("f2f00100c3"),bytes.fromhex("f00100c3")),False,True)
    # These guards verify decoder details independently of the native score.
    # A complete equality result must never omit vector mask/rounding controls.
    for name,left,right in (
            ("vector-zero-mask","62f17c4958c1c3","62f17cc958c1c3"),
            ("vector-rounding","62f17c1858c1c3","62f17c3858c1c3"),
            ("vector-same","62f17cc958c1c3","62f17cc958c1c3")):
        directory=root/name;directory.mkdir();p=directory/"project"
        shutil.copytree(source/"project",p,ignore=shutil.ignore_patterns(".local"))
        shutil.copy2(source/"original.exe",directory/"original.exe")
        small(directory,p,bytes.fromhex(left),bytes.fromhex(right))
        guarded=capture(p,directory/"original.exe","single",pairs)
        assert guarded.summary()["complete"],guarded.summary()
        assert guarded.summary()["equal"]==(name=="vector-same"),guarded.summary()
        c.count+=1
    def wrong_kind(d,p,mode):
        for side,at,destination in (("a",0x1021,0x1040),("b",0x1081,0x10a0)) if mode==0 else (
                ("a",0x1041,0x3000),("b",0x10a1,0x3020)):
            set_row(p,"relocs",("call-" if mode==0 else "this-")+side,kind="dir32" if mode==0 else "rel32")
            body(d,at,struct.pack("<I",0x400000+destination if mode==0 else destination-at-4))
            if mode==2:
                body(d,at-1,b"\xa1")
    c.one("absolute-on-relative-branch",lambda d,p:wrong_kind(d,p,0),False,False)
    c.one("relative-on-absolute-immediate",lambda d,p:wrong_kind(d,p,1),False,False)
    c.one("relative-on-memory-displacement",lambda d,p:wrong_kind(d,p,2),False,False)
    c.one("role-storage-kind-differs",lambda d,p:set_row(p,"contribs","storage-owner-b",kind="data"),False,True)
    def data_tail(d,p):
        set_row(p,"symbols","storage-b",size="5");set_row(p,"contribs","storage-owner-b",size="5")
    c.one("base-only-data-tail",data_tail,False,True)
    def bss_roles(d,p,unequal=False):
        def append(rows):
            for side,unit in (("a","left"),("b","right")):
                detail=dict(version=1,copy="copy-"+side,role="initializer-storage",entity_kind="symbol",
                            unit_kind="module",unit=unit,parent="role-helper-"+side)
                rows.append(dict(id="role-bss-"+side,kind="replicated-role-v1",entity=side,source="source",
                                 record="1",detail=json.dumps(detail,separators=(",",":"))))
        table(p,"evidence",append)
        if unequal:
            set_row(p,"symbols","b",size="4");set_row(p,"contribs","data-b",size="4")
    bss_pairs=pairs+[("role-bss-a","role-bss-b")]
    c.one("bss-role-geometry",bss_roles,True,True,pairs=bss_pairs)
    c.one("bss-role-size-differs",lambda d,p:bss_roles(d,p,True),False,True,pairs=bss_pairs)
    def long_names(d,p):
        set_row(p,"symbols","dtor-a",name="Left"+1800*"a")
        set_row(p,"symbols","dtor-b",name="Right"+1800*"b")
    long=c.one("long-raw-name-accounting",long_names,True,True)
    literal_project=root/"real-value-valid"/"project";literal_image=literal_project.parent/"original.exe"
    literal_proof=capture(literal_project,literal_image,"single",pairs)
    assert literal_proof.input_bytes==sum(len(v["bytes"]) for v in literal_proof.inputs.values())+8
    exact=capture(literal_project,literal_image,"single",pairs,input_bytes=literal_proof.input_bytes)
    assert exact.summary()["equal"];c.count+=1
    refuse(lambda:capture(literal_project,literal_image,"single",pairs,input_bytes=literal_proof.input_bytes-1));c.count+=1
    base=capture(source/"project",source/"original.exe","single",pairs)
    assert long.budget.bytes_left<base.budget.bytes_left
    assert base.summary()["equal"]
    for limits in ({"input_bytes":0},{"fields":0},{"records":0},{"instructions":0},{"input_bytes":16*1024*1024+1},
                   {"records":8193},{"records":True},{"unknown":0},{"instructions":-1}):
        refuse(lambda:capture(source/"project",source/"original.exe","single",pairs,**limits));c.count+=1
    selection=base.selection
    for budget in (Budget(visits=0),Budget(retained_bytes=0),Budget(visits=8000001),Budget(retained_bytes=128*1024*1024+1)):
        refuse(lambda:RoleComparisons(selection,budget));c.count+=1
    used=8000000-base.budget.work_left;retained=128*1024*1024-base.budget.bytes_left
    assert RoleComparisons(selection,Budget(visits=used,retained_bytes=retained)).summary()["equal"]
    refuse(lambda:RoleComparisons(selection,Budget(visits=used-1,retained_bytes=retained)))
    refuse(lambda:RoleComparisons(selection,Budget(visits=used,retained_bytes=retained-1)))
    c.count+=3
    base.require_equivalent();c.count+=1
    changed=capture(root/"changed-register"/"project",root/"changed-register"/"original.exe","single",pairs)
    refuse(changed.require_equivalent);c.count+=1
    stored_project,stored_image=stored
    life=LifecycleReplay(DataReplay(Native(stored_project),Pe(stored_image.read_bytes()),"group"))
    proof=stored_role_comparisons(life);proof.require_equivalent();c.count+=1
    tool=Path(__file__).resolve().parents[1]/"tools"/"verify_replicated_data.py"
    result=run([sys.executable,"-B",tool,"--project",stored_project,"--image",stored_image,"--group","group","--check-role-comparisons"])
    assert result.returncode==0,result.stderr
    report=json.loads(result.stdout)
    assert report["role_comparisons_checked"] and report["roles"]["role_comparisons_checked"]
    assert not report["policy_checked"] and not report["roles"]["alias_placement_checked"]
    c.count+=1
    arguments=[str(tool),"--project",str(stored_project),"--image",str(stored_image),
               "--group","group","--check-role-comparisons"]
    bootstrap=("import builtins,runpy,sys\n"
               "original_import=builtins.__import__\n"
               "def importing(name,*args,**kwargs):\n"
               "    if name=='capstone' or name.startswith('capstone.'):\n"
               "        raise ImportError('Capstone is unavailable')\n"
               "    return original_import(name,*args,**kwargs)\n"
               "builtins.__import__=importing\n"
               "sys.argv="+repr(arguments)+"\n"
               "sys.path.insert(0,"+repr(str(tool.parent))+")\n"
               "runpy.run_path(sys.argv[0],run_name='__main__')\n")
    result=run([sys.executable,"-B","-c",bootstrap])
    assert result.returncode==1 and "Capstone is unavailable" in result.stderr and "Traceback" not in result.stderr,result.stderr
    c.count+=1
    return c.count


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("objects","weak","adoption","policy"):parser.add_argument("--"+key,type=Path,required=True)
    parser.add_argument("--work-dir",type=Path)
    args=parser.parse_args()
    if args.work_dir:args.work_dir.mkdir()
    context=nullcontext(str(args.work_dir)) if args.work_dir else tempfile.TemporaryDirectory(prefix="diffzilla-role-equality-")
    with context as directory:
        root=Path(directory)
        for key in ("objects","weak","adoption","policy"):
            result=run([getattr(args,key).resolve(),"--work-dir",root/key])
            assert result.returncode==0,(key,result.stdout,result.stderr)
        driver=args.policy.resolve()
        projects=[(root/"objects"/n,root/"objects"/n/"original.exe") for n in OBJECTS]
        projects += [(root/"weak"/n,root/"weak"/n/"original.exe") for n in WEAK]
        projects += [(root/"adoption"/n,root/"adoption"/(n+".exe")) for n in ("project","no-home","native","aliases")]
        captures=0
        for project,image in projects:
            life=LifecycleReplay(DataReplay(Native(project),Pe(image.read_bytes()),"group"))
            review=next(r for r in life.records.reviews.values() if r["group"]=="group")
            pairs=[(p["home"],p["member"]) for p in life.records.pairs.values() if p["review"]==review["id"]]
            proof=compare(driver,project,image,review["policy"],pairs)
            stored_role_comparisons(life).require_equivalent()
            captures+=1
        for mode in ("plain","changed","numeric","weak","native-storage","no-home","per-unit"):
            p=root/"policy"/mode;expected=json.loads((p/"policy.json").read_text(encoding="utf-8"))
            pairs=[(r["home"],r["member"]) for r in expected["comparisons"]]
            compare(driver,p/"project",p/"original.exe","per-unit" if expected["policy"]==0 else "single",pairs)
            captures+=1
        p=root/"policy"/"plain";expected=json.loads((p/"policy.json").read_text(encoding="utf-8"))
        pairs=[(r["home"],r["member"]) for r in expected["comparisons"]]
        cases=root/"controls";cases.mkdir()
        count=controls(cases,p,driver,pairs,(root/"adoption"/"project",root/"adoption"/"project.exe"))
    print(f"Independent original roles: {captures} native comparison captures and {count} equality/uncertainty controls passed")


if __name__=="__main__":
    main()
