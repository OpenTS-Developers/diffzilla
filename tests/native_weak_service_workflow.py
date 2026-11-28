"""Exercise reviewed weak metadata through the existing native service."""
import argparse
import csv
import json
from pathlib import Path
import sys as _sys
_sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import project_format  # noqa: E402  (derived schema and features, as the tool reads them)
import subprocess
import sys
import tempfile
import tomllib
from service_rpc_workflow import Client, apply, commit, draft_params, symbol, wait_job
from support.native_model import canonical_bytes, mapping_digest


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--service", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-weak-service-") as temporary:
        root = Path(temporary)
        case = root / "case"
        subprocess.run([str(args.driver.resolve()), "--work-dir", str(case)], check=True, timeout=45)
        project = case / "project"
        evidence = []
        for path in sorted((project / "evidence").glob("*.csv")):
            with path.open(encoding="utf-8", newline="") as stream:
                reader = csv.DictReader(stream)
                header, rows = reader.fieldnames, list(reader)
            evidence.extend(row for row in rows if row["kind"] in ("weak-external-v1", "weak-reference-v1"))
            with path.open("w", encoding="utf-8", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=header, lineterminator="\n")
                writer.writeheader()
                writer.writerows(row for row in rows if not row["kind"].startswith(("weak-external-v", "weak-reference-v")))
        # The manifest stores no features, so removing the weak rows is enough to start without them.
        assert len(evidence) == 2
        assert "weak-externals" not in project_format.derived_manifest(project)["required_features"]
        before = canonical_bytes(project)
        settings = (project / "diff.toml").read_bytes()
        operations = [{"op": "metadata", "family": "evidence", "id": row["id"], "add": True,
                       "fields": {k: v for k, v in row.items() if k != "id"}} for row in evidence]
        with Client(args.service.resolve(), root) as client:
            caps = client.call("service.capabilities")
            assert caps["supported_required_features"]["weak-externals"] == 1
            assert caps["weak_externals"] == {"object_emission": True, "live_projection": True}
            opened = client.call("project.open", {"path": str(project), "image": str(case / "original.exe")})
            draft = client.call("draft.begin", {"snapshot": opened["snapshot"]["snapshot"]})
            original = symbol(client, draft_params(draft), "entry")
            invalid = json.loads(json.dumps(operations))
            projection = next(op for op in invalid if op["fields"]["kind"] == "weak-reference-v1")
            detail = json.loads(projection["fields"]["detail"])
            detail["addend"] = 1
            projection["fields"]["detail"] = json.dumps(detail, separators=(",", ":"))
            info = client.call("draft.info", {"draft": draft["draft"]})
            reply = client.receive(client.send("draft.apply", {
                **draft_params(draft), "description": "Refuse changed original destination", "operations": invalid}))
            assert "error" in reply
            assert client.call("draft.info", {"draft": draft["draft"]}) == info
            assert canonical_bytes(project) == before
            draft, _ = apply(client, draft, operations)
            assert draft["dirty"]
            assert symbol(client, draft_params(draft), "entry") == original
            for edit in ({"binding": "local"}, {"name": "_WeakData"}, {"rva": "0x2004"}):
                info = client.call("draft.info", {"draft": draft["draft"]})
                reply = client.receive(client.send("draft.apply", {
                    **draft_params(draft), "description": "Refuse invalid weak dependency",
                    "operations": [{"op": "symbol", "id": "external", **edit}]}))
                assert "error" in reply
                assert client.call("draft.info", {"draft": draft["draft"]}) == info
            preview = client.call("draft.preview", {**draft_params(draft), "description": "Reviewed weak mapping"})
            # Features are derived from the records, so the manifest does not change.
            assert not any(row["path"] == "project.toml" for row in preview["changes"]["files"])
            draft = client.call("draft.undo", draft_params(draft))
            assert not draft["dirty"]
            draft = client.call("draft.redo", draft_params(draft))
            saved = commit(client, opened["project"], draft, "weak-native-storage")
            assert saved["status"] == "committed"
            assert commit(client, opened["project"], draft, "weak-native-storage") == saved
        after = canonical_bytes(project)
        assert saved["after_digest"] == mapping_digest(after)
        assert mapping_digest(before, projection=True) != mapping_digest(after, projection=True)
        assert (project / "diff.toml").read_bytes() == settings
        assert project_format.derived_manifest(project)["required_features"]["weak-externals"] == 1
        # Keep the original v1 round trip above. Update its exact stored row to
        # ordinary intent through the same generic metadata/history contract.
        before_ordinary = canonical_bytes(project)
        reference_bytes = {path: data for path, data in before_ordinary.items() if path.startswith("relocs/")}
        old_projection = next(row for row in evidence if row["kind"] == "weak-reference-v1")
        old_detail = json.loads(old_projection["detail"])
        declaration = json.loads(next(row for row in evidence if row["kind"] == "weak-external-v1")["detail"])
        assert declaration["unit_kind"] == "module"
        ordinary_detail = {"version": 2, "expression": "ordinary", "unit_kind": declaration["unit_kind"],
                           "unit": declaration["unit"], "context": old_detail["context"], "source": old_detail["source"]}
        operation = {"op": "metadata", "family": "evidence", "id": old_projection["id"],
                     "fields": {"kind": "weak-reference-v2",
                                "detail": json.dumps(ordinary_detail, separators=(",", ":"))}}
        with Client(args.service.resolve(), root) as client:
            opened = client.call("project.open", {"path": str(project), "image": str(case / "original.exe")})
            draft = client.call("draft.begin", {"snapshot": opened["snapshot"]["snapshot"]})
            original = symbol(client, draft_params(draft), "entry")
            draft, _ = apply(client, draft, [operation])
            assert draft["dirty"] and symbol(client, draft_params(draft), "entry") == original
            # An unused declaration still constrains its dependency.
            for edit in ({"binding": "local"}, {"name": "_WeakData"}):
                info = client.call("draft.info", {"draft": draft["draft"]})
                reply = client.receive(client.send("draft.apply", {
                    **draft_params(draft), "description": "Refuse invalid unused weak dependency",
                    "operations": [{"op": "symbol", "id": "external", **edit}]}))
                assert "error" in reply and client.call("draft.info", {"draft": draft["draft"]}) == info
            draft = client.call("draft.undo", draft_params(draft))
            assert not draft["dirty"] and canonical_bytes(project) == before_ordinary
            draft = client.call("draft.redo", draft_params(draft))
            saved_ordinary = commit(client, opened["project"], draft, "weak-ordinary-storage")
            assert saved_ordinary["status"] == "committed"
            assert commit(client, opened["project"], draft, "weak-ordinary-storage") == saved_ordinary
            output = root / "ordinary-service-package"
            job = client.call("job.start", {"kind": "export", "snapshot": saved_ordinary["snapshot"]["snapshot"],
                                           "module_id": declaration["unit"], "output": str(output)})
            wait_job(client, job["job"])
        after_ordinary = canonical_bytes(project)
        assert saved_ordinary["after_digest"] == mapping_digest(after_ordinary)
        assert mapping_digest(after, projection=True) != mapping_digest(after_ordinary, projection=True)
        assert {path: data for path, data in after_ordinary.items() if path.startswith("relocs/")} == reference_bytes
        assert (project / "diff.toml").read_bytes() == settings
        assert project_format.derived_manifest(project)["required_features"]["weak-externals"] == 1
        stored = [row for path in (project / "evidence").glob("*.csv")
                  for row in csv.DictReader(path.read_text(encoding="utf-8").splitlines())]
        assert sum(row["kind"] == "weak-external-v1" for row in stored) == 1
        assert sum(row["kind"] == "weak-reference-v2" for row in stored) == 1
        assert not any(row["kind"] == "weak-reference-v1" for row in stored)
        packet = tomllib.loads((output / "export.toml").read_text(encoding="utf-8"))
        assert packet["revision"] == 2 and (output / "weak-ordinary-overrides-v2.csv").is_file()
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
        import verify_export as verifier
        report, _ = verifier.verify(project, output, case / "original.exe", declaration["unit"])
        assert report["weak_contracts"] == {"declarations": 1, "projected_references": 0,
                                           "ordinary_overrides": 1, "link_resolution": "not_run"}
    print("native_weak_service_workflow: v1/v2 storage, shared history, canonical intent and independently verified export passed")


if __name__ == "__main__":
    main()
