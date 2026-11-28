"""Replica suggestions through real CLI output; generated images/objects are never executed."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--driver",type=Path,required=True)
    parser.add_argument("--cli",type=Path,required=True)
    args=parser.parse_args()
    def run(command,expected=0):
        result=subprocess.run(command,capture_output=True,text=True,encoding="utf-8",timeout=90)
        assert result.returncode==expected,(command,result.returncode,result.stdout,result.stderr)
        return result.stdout
    with tempfile.TemporaryDirectory(prefix="diffzilla-replicas-") as directory:
        root=Path(directory)/"case"
        run([str(args.driver.resolve()),"--emit-fixture",str(root)])
        def hashes():
            return {p.relative_to(root).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in root.rglob("*") if p.is_file() and ".local" not in p.parts}
        before=hashes()
        command=[str(args.cli.resolve()),"diff",str(root/"project"),"--image",str(root/"original.exe"),
                 "--unit","b","--rebuilt-object",str(root/"b.obj"),"--row-limit","0","--format","json"]
        # Without a policy, entry's read of b's own copy differs from the rebuilt external (Model D, D18).
        single=json.loads(run(command+["--symbol","entry","--fail-under","100"],3))
        discovery=single["replica_discovery"]
        assert discovery["complete"] and discovery["version"]==1
        assert not any(discovery[key] for key in ("reviewed","changes_mapping","changes_scores","changes_export"))
        candidate,=discovery["candidates"]
        assert candidate["name"]=="?ONE_RAD@@3MB" and len(candidate["members"])==2
        assert {m["symbol_id"] for m in candidate["members"]}=={"copy-a","copy-b"}
        assert candidate["suggested_policy"]=="single" and candidate["external_symbol_index"] is not None
        assert candidate["triggers"][0]["reference_id"]=="load"
        assert single["strict_percent"]<100 and single["mapping_causes"]!=0
        report=json.loads(run(command,3))
        assert report["capabilities"]["replica_discovery"]
        assert report["settings"]["replica_discovery_version"]==1
        entry=next(s for s in report["symbols"] if s["symbol_id"]=="entry" and s["count_symbol"])
        local=next(s for s in report["symbols"] if s["symbol_id"]=="copy-b" and s["count_symbol"])
        assert entry["replica_discovery"]["candidates"][0]["id"]==candidate["id"]
        assert local["replica_discovery"]["candidates"][0]["id"]==candidate["id"]
        assert local["state"]=="target-only",local
        assert report["summary"]["logical_symbols"]==2 and not report["threshold_ready"]
        assert report["summary"]["denominator"]==11 and report["summary"]["data"]["target_bytes"]==4
        run(command+["--fail-under","100"],3)
        text=command.copy();text[text.index("--format")+1]="text"
        assert "Possible replicated constant ?ONE_RAD@@3MB" in run(text,3)
        assert "Possible replicated constant ?ONE_RAD@@3MB" in run(text+["--symbol","entry"],3)
        assert hashes()==before,"Discovery changed canonical files or generated inputs"
    print("diff_replica_workflow: passed")
if __name__=="__main__":
    main()
