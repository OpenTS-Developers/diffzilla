"""Canonical diff settings survive ordinary native-service edit histories."""
import argparse
from pathlib import Path
import sys as _sys
_sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import project_format  # noqa: E402  (derived schema and features, as the tool reads them)
import subprocess
import tempfile
import tomllib

from service_rpc_workflow import Client, apply, commit, draft_params, rename, symbol, view
from support.native_model import canonical_bytes, mapping_digest


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--service", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-diff-service-") as directory:
        root = Path(directory)
        subprocess.run([str(args.driver.resolve()), "--emit-fixture", str(root)], check=True, timeout=30)
        project = root / "project"
        manifest = (project / "project.toml").read_text(encoding="utf-8")
        manifest += '\n[toolchain]\ncompiler="msvc6"\n'
        (project / "project.toml").write_text(manifest, encoding="utf-8", newline="\n")
        (project / "diff.toml").write_text("schema_version=1\nrebuilt_root='..'\n[units.unit]\nobject_path='rebuilt.obj'\n", encoding="utf-8", newline="\n")
        (project / "diff").mkdir()
        (project / "diff/pairs.csv").write_text("id,unit,target,base_symbol\npair,unit,entry,Entry\n", encoding="utf-8", newline="\n")
        image_sha = tomllib.loads(manifest)["image"]["sha256"]
        (project / "diff/masks.csv").write_text(
            "id,image_sha256,unit,location,symbol,offset,size,side,kind,note,patch,confirmed_large\n"
            f"mask,{image_sha},unit,symbol,entry,1,1,target,unsolved,Reviewed synthetic mask,,false\n",
            encoding="utf-8", newline="\n")
        settings = {name: (project / name).read_bytes() for name in ("diff.toml", "diff/pairs.csv", "diff/masks.csv")}
        before = canonical_bytes(project)
        with Client(args.service.resolve(), root) as client:
            capabilities = client.call("service.capabilities")
            assert capabilities["package_format"] == "diffzilla-package" and capabilities["package_revision"] == 2
            assert capabilities["mapping_identity_version"] == 2
            assert capabilities["supported_required_features"]["toolchain"] == 1
            opened = client.call("project.open", {"path": str(project), "image": str(root / "original.exe")})
            old = view(client, opened["snapshot"]["snapshot"])
            draft = client.call("draft.begin", {"snapshot": opened["snapshot"]["snapshot"]})
            draft, _ = apply(client, draft, [rename("entry", "Renamed")])
            assert symbol(client, draft_params(draft), "entry")["name"] == "Renamed"
            draft = client.call("draft.undo", draft_params(draft))
            assert symbol(client, draft_params(draft), "entry")["name"] == "Entry"
            draft = client.call("draft.redo", draft_params(draft))
            preview = client.call("draft.preview", {**draft_params(draft), "description": "Diff settings retention"})
            assert all(not row["path"].startswith("diff") for row in preview["changes"]["files"])
            saved = commit(client, opened["project"], draft, "diff-settings-retention")
            assert saved["status"] == "committed"
            assert commit(client, opened["project"], draft, "diff-settings-retention") == saved
            assert symbol(client, old, "entry")["name"] == "Entry"
        after = canonical_bytes(project)
        assert saved["after_digest"] == mapping_digest(after) and after != before
        assert mapping_digest(after, projection=True) != mapping_digest(before, projection=True)
        assert all((project / name).read_bytes() == content for name, content in settings.items())
        loaded = project_format.derived_manifest(project)
        assert loaded["toolchain"]["compiler"] == "msvc6" and loaded["required_features"]["toolchain"] == 1
    print("diff_service_workflow: passed")


if __name__ == "__main__":
    main()
