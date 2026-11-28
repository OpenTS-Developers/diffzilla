"""CLI fold catalog, guarded editing, selection and independent verification."""
import argparse
import json
import subprocess
import tempfile
import tomllib
from pathlib import Path
p=argparse.ArgumentParser()
for key in ("cli","native","verifier"):
    p.add_argument("--"+key,type=Path,required=True)
args=p.parse_args()
def run(argv,success=True,code=None):
    result=subprocess.run(list(map(str,argv)),capture_output=True,text=True)
    passed=result.returncode==code if code is not None else (result.returncode==0)==success
    assert passed,(argv,result.returncode,result.stdout,result.stderr)
    return result.stdout
with tempfile.TemporaryDirectory(prefix="fold-cli-") as directory:
    root=Path(directory)/"fixture"
    run([args.native,root])
    project,image=root/"saved",root/"original.exe"
    page=json.loads(run([args.cli,"folds",project,"--family","fold-member","--unit","unit-b","--limit","1"]))
    assert page["total"]==2 and len(page["entries"])==1 and page["next_offset"]==1
    proof=json.loads(run([args.cli,"fold-verify",project,"--group","group","--image",image]))
    assert proof["valid"] and proof["byte_basis"] == "raw-image"
    assert proof["post_link_patch_set_sha256"] is None
    saved={str(f.relative_to(project)):f.read_bytes() for f in project.rglob("*") if f.is_file() and f.suffix in (".toml",".csv")}
    preview=run([args.cli,"fold-verify",project,"--group","group","--image",image,
                 "--expected-digest",proof["dependency_digest"],"--preview"])
    assert "Preview only" in preview
    assert saved=={str(f.relative_to(project)):f.read_bytes() for f in project.rglob("*") if f.is_file() and f.suffix in (".toml",".csv")}
    run([args.cli,"fold-verify",project,"--group","group","--image",image,"--expected-digest","0"*64],False)
    for mode in ("physical","unfolded"):
        package=Path(directory)/mode
        # Every module is exported; bytes no module claims stay out of every object and exit 3.
        out=run([args.cli,"export",project,"--all","--image",image,"--out",package,"--mode",mode,"--comparison-unit","unit-a"],code=3)
        assert "Not complete:" in out and " blocked" not in out,out
        manifest=tomllib.loads((package/"export.toml").read_text())
        assert manifest["export_mode"]==mode
        run([__import__("sys").executable,"-B",args.verifier,"--project",project,"--export",package,
             "--image",image,"--module","A TU" if mode=="unfolded" else "A"])
    rejected=Path(directory)/"bad-selection"
    run([args.cli,"export",project,"--all","--image",image,"--out",rejected,"--emission","absent"],code=1)
    assert not rejected.exists()
print("CLI fold preview, selection and independently verified export passed")
