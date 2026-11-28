"""Compare independent replica declarations with native stored-record captures.

Synthetic inputs only. Native captures are test oracles, never verifier inputs.
"""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from verify_replicated_data import Budget,DataReplay,Native
from verify_replicated_records import ReplicaRecords
from verify_export import Pe
from replicated_data_replay_tests import OBJECTS,WEAK,refuse
from replicated_payload_replay_tests import table,set_row,snapshot

LIFECYCLE = ("plain","outside","numeric","native-storage","symbolic-outside","symbolic-copy","anchor-outside")


def run(command):
    return subprocess.run(list(map(str,command)),capture_output=True,text=True,encoding="utf-8",errors="replace",timeout=180)


def native(driver,project):
    return run([driver,"--records-existing",project])


def capture(driver,project):
    expected=native(driver,project)
    assert expected.returncode==0,(project,expected.stdout,expected.stderr)
    before=snapshot(project)
    actual=ReplicaRecords(Native(project)).summary()
    expected=json.loads(expected.stdout)
    for family in ("groups","copies","roles","reviews","pairs","aliases"):
        a={r["id"]:r for r in actual[family]}
        b={r["id"]:r for r in expected[family]}
        assert a==b,(project,family,a,b)
    assert actual["replica_records_checked"] and not actual["native_schema_checked"] and not actual["lifecycle_checked"] and not actual["policy_checked"]
    assert snapshot(project)==before
    return actual


def detail(project,identity,**changes):
    def edit(rows):
        row=next(r for r in rows if r["id"]==identity)
        parsed=json.loads(row["detail"]);parsed.update(changes)
        row["detail"]=json.dumps(parsed,ensure_ascii=False,separators=(",",":"))
    table(project,"evidence",edit)


class Controls:
    def __init__(self,root,driver):
        self.root,self.driver,self.count=root,driver,0

    def one(self,name,source,mutate,valid=False):
        target=self.root/name
        shutil.copytree(source,target,ignore=shutil.ignore_patterns(".local"))
        mutate(target)
        result=native(self.driver,target)
        assert (result.returncode==0)==valid,(name,result.returncode,result.stdout,result.stderr)
        if valid:
            capture(self.driver,target)
        else:
            refuse(lambda: ReplicaRecords(Native(target)),"Malformed declaration accepted: "+name)
        self.count+=1
        return target


def controls(root,driver,life,adoption,weak):
    c=Controls(root,driver)
    one=lambda name,change,valid=False:c.one(name,life,change,valid)

    one("missing-owner-section",lambda p:set_row(p,"contribs","data-a",section="absent"))
    one("missing-owner-module",lambda p:set_row(p,"contribs","data-a",module="absent"))
    # A reference whose target is gone opens flagged (C9), so the records still load.
    one("missing-reference-target",lambda p:set_row(p,"relocs","call-a",target="absent"),True)
    one("accepted-without-owner",lambda p:set_row(p,"relocs","call-a",contribution=""))
    one("missing-symbol-type",lambda p:set_row(p,"symbols","helper-a",type="absent"))
    one("unknown-version",lambda p:set_row(p,"evidence","copy-a",kind="replicated-copy-v99"))
    one("unknown-field",lambda p:detail(p,"copy-a",program="cmd.exe"))
    one("float-version",lambda p:detail(p,"copy-a",version=1.0))
    one("array-detail",lambda p:detail(p,"copy-a",unit=[]))
    one("delete-home",lambda p:detail(p,"group",home="deleted-home"))
    one("wrong-home-symbol",lambda p:set_row(p,"evidence","group",entity="b"))
    one("copy-wrong-owner-module",lambda p:detail(p,"copy-a",unit="right"))
    one("copy-unknown-unit",lambda p:detail(p,"copy-a",unit="absent"))
    one("copy-unit-kind",lambda p:detail(p,"copy-a",unit_kind="anything"))
    one("copy-group-kind",lambda p:detail(p,"copy-a",group="role-init-a"))
    one("duplicate-scope",lambda p:detail(p,"copy-b",unit="left"))
    one("role-parent-cycle",lambda p:detail(p,"role-helper-a",parent="role-helper-a"))
    one("role-cross-copy-parent",lambda p:detail(p,"role-helper-a",parent="role-init-b"))
    one("role-wrong-lifecycle",lambda p:detail(p,"role-helper-a",parent="role-dtor-a"))
    one("root-parent",lambda p:detail(p,"role-init-a",parent="role-helper-a"))
    one("helper-no-parent",lambda p:detail(p,"role-helper-a",parent=""))
    one("role-kind",lambda p:detail(p,"role-helper-a",role="constructor-maybe"))
    one("role-module",lambda p:detail(p,"role-helper-a",unit="common"))
    one("role-storage-function",lambda p:detail(p,"role-helper-a",role="initializer-storage"))
    one("role-absent-emission",lambda p:detail(p,"role-helper-a",entity_kind="emission"))
    one("slot-wrong-parent",lambda p:detail(p,"role-slot-a",parent="role-helper-a"))
    one("slot-unsupported-encoding",lambda p:set_row(p,"relocs","slot-a",kind="rel32"))
    one("slot-inconsistent-observation",lambda p:set_row(p,"relocs","slot-a",observed_target="0x0"))
    one("unknown-function-size",lambda p:set_row(p,"symbols","helper-a",size=""),True)
    one("record-number",lambda p:set_row(p,"evidence","copy-a",record="2"))
    one("record-hex",lambda p:set_row(p,"evidence","copy-a",record="0x1"),True)
    one("source-label",lambda p: (p/"sources.csv").write_text(
        (p/"sources.csv").read_text(encoding="utf-8").replace("source,","source,broken-",1),encoding="utf-8",newline="\n"),True)
    # A wrong hash must be rejected, while changing a descriptive label is valid.
    def hash_source(p):
        path=p/"sources.csv"
        with path.open(encoding="utf-8",newline="") as f:reader=csv.DictReader(f);rows=list(reader);header=reader.fieldnames
        rows[0]["sha256"]="bad"
        out=io.StringIO(newline="");writer=csv.DictWriter(out,fieldnames=header,lineterminator="\n")
        writer.writeheader();writer.writerows(rows);path.write_text(out.getvalue(),encoding="utf-8",newline="\n")
    one("bad-source-hash",hash_source)
    one("source-provenance",lambda p:set_row(p,"symbols","helper-a",provenance="source:2"))
    def duplicate_id(p):
        table(p,"evidence",lambda rows:rows.append(dict(rows[0],id="a")))
    one("cross-family-id",duplicate_id)
    def duplicate_role(p):
        table(p,"evidence",lambda rows:rows.append(dict(next(r for r in rows if r["id"]=="role-helper-a"),id="duplicate")))
    one("duplicate-role-association",duplicate_role)
    def future(p):
        path=p/"project.toml";text=path.read_text(encoding="utf-8")
        path.write_text(text+"\n[required_features]\nfuture-capability = 1\n",encoding="utf-8",newline="\n")
    one("stored-feature-table",future)
    def diagnostic(p,entity):
        (p/"diagnostics").mkdir()
        text=io.StringIO(newline="")
        writer=csv.writer(text,lineterminator="\n")
        writer.writerow(("severity","code","entity","module","message"))
        writer.writerow(("warning","synthetic",entity,"left","Historical note"))
        (p/"diagnostics"/"idrange-00000000-100000000.csv").write_text(text.getvalue(),encoding="utf-8",newline="\n")
    one("valid-diagnostics",lambda p:diagnostic(p,"a"),True)
    one("missing-diagnostic-entity",lambda p:diagnostic(p,"deleted"))
    def empty_wrong_header(p):
        (p/"aliases").mkdir(exist_ok=True)
        (p/"aliases"/"idrange-00000000-100000000.csv").write_text("id,symbol,alias,source,record\n",encoding="utf-8",newline="\n")
    one("empty-wrong-header",empty_wrong_header)
    one("unrecognized-toml",lambda p:(p/"extra.toml").write_text("x=1\n",encoding="utf-8",newline="\n"))
    def unknown_module_key(p):
        path=p/"modules"/"left.toml"
        path.write_text(path.read_text(encoding="utf-8")+'program = "cmd.exe"\n',encoding="utf-8",newline="\n")
    one("unknown-module-key",unknown_module_key)
    def unknown_type_kind(p):
        (p/"types").mkdir()
        (p/"types"/"extra.toml").write_text('[types."bad"]\nkind="struct"\nsize=4\n',encoding="utf-8",newline="\n")
    one("unknown-type-kind",unknown_type_kind)
    def root_unknown(p):
        path=p/"project.toml"
        path.write_text('program="cmd.exe"\n'+path.read_text(encoding="utf-8"),encoding="utf-8",newline="\n")
    one("unknown-root-key",root_unknown)

    def overlap(p):
        folder=p/"symbols"
        (folder/"0-20000.csv").write_text((folder/"0-40000.csv").read_text(encoding="utf-8").splitlines()[0]+"\n",
                                        encoding="utf-8",newline="\n")
    one("empty-overlapping-partition",overlap)
    def stale_pair(p):
        rows=Native(p).tables["evidence"]
        identity=next(r["id"] for r in rows.values() if r["kind"]=="replicated-policy-pair-v1")
        detail(p,identity,home="deleted-home-role",member="deleted-member-role",copy="deleted-copy")
    c.one("historical-pair",adoption/"project",stale_pair,True)
    def stale_alias(p):
        rows=Native(p).tables["evidence"]
        identity=next(r["id"] for r in rows.values() if r["kind"]=="replicated-policy-alias-v1")
        detail(p,identity,alias="deleted-alias",copy="deleted-copy")
    c.one("historical-alias",adoption/"aliases",stale_alias,True)
    def compiler_name(p):
        table(p,"fold-members",lambda rows:rows[0].update(name_evidence="compiler_generated"))
    selected=c.one("compiler-generated-enum",weak/"context-member",compiler_name,True)
    # Numeric enum 2, not an invented hyphenated spelling, enters the data digest.
    image=weak/"context-member"/"original.exe"
    result=run([driver,"--review-existing",selected,image,"group"])
    assert result.returncode==0,result.stderr
    replay=DataReplay(Native(selected),Pe(image.read_bytes()),"group")
    assert replay.digest==json.loads(result.stdout)["digest"]
    c.one("wrong-generated-enum",weak/"context-member",
          lambda p:table(p,"fold-members",lambda rows:rows[0].update(name_evidence="compiler-generated")))
    budget=Budget(visits=4000000,retained_bytes=128*1024*1024)
    expected=ReplicaRecords(Native(life),budget).summary()
    work,size=4000000-budget.work_left,128*1024*1024-budget.bytes_left
    assert ReplicaRecords(Native(life),Budget(work,size)).summary()==expected
    for w,b in ((work-1,size),(work,size-1),(0,size)):
        refuse(lambda w=w,b=b:ReplicaRecords(Native(life),Budget(w,b)))
        c.count+=1
    return c.count


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("review","objects","weak","adoption","lifecycle"):
        parser.add_argument("--"+key,type=Path,required=True)
    parser.add_argument("--work-dir",type=Path)
    args=parser.parse_args()
    from contextlib import nullcontext
    if args.work_dir:args.work_dir.mkdir()
    context=nullcontext(str(args.work_dir)) if args.work_dir else tempfile.TemporaryDirectory(prefix="diffzilla-replica-records-")
    with context as directory:
        root=Path(directory)
        for key in ("review","objects","weak","adoption","lifecycle"):
            result=run([getattr(args,key).resolve(),"--work-dir",root/key])
            assert result.returncode==0,(key,result.stdout,result.stderr)
        projects=[root/"review"/case/"project" for case in ("raw","symbolic","bss","large-bss")]
        projects += [root/"objects"/case for case in OBJECTS]+[root/"weak"/case for case in WEAK]
        projects += [root/"adoption"/case for case in ("project","no-home","native","aliases")]
        projects += [root/"lifecycle"/case/"project" for case in LIFECYCLE]
        driver=args.review.resolve()
        for project in projects:capture(driver,project)
        cases=root/"controls";cases.mkdir()
        count=controls(cases,driver,root/"lifecycle"/"plain"/"project",root/"adoption",root/"weak")
        tool=Path(__file__).resolve().parents[1]/"tools"/"verify_replicated_data.py"
        p=root/"review"/"symbolic"
        result=run([sys.executable,"-B",tool,"--project",p/"project","--image",p/"original.exe",
                    "--group","group","--check-records","--check-payload"])
        assert result.returncode==0,result.stderr
        report=json.loads(result.stdout)
        assert report["replica_records_checked"] and not report["native_schema_checked"] and not report["lifecycle_checked"]
        assert len(projects)==51,len(projects)
    print(f"Independent replica records: 51 native captures and {count} graph/admission controls passed")


if __name__=="__main__":
    main()
