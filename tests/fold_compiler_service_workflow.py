"""Source-generated fold byte-basis checks through the native RPC service."""
import argparse
import csv
import hashlib
import json
import shutil
import subprocess
import tempfile
import tomllib
from pathlib import Path

from service_rpc_workflow import Client, apply, canonical, draft_params, view


def group_digest(root, replacement=None):
    for path in sorted(root.rglob("*.csv")):
        with path.open(encoding="utf-8", newline="") as stream:
            reader = csv.DictReader(stream)
            fields, rows = reader.fieldnames, list(reader)
        if "verification_digest" not in fields:
            continue
        for row in rows:
            if row["id"] == "group":
                old = row["verification_digest"]
                if replacement is not None:
                    row["verification_digest"] = replacement
                    with path.open("w", encoding="utf-8", newline="") as stream:
                        writer = csv.DictWriter(stream, fields, lineterminator="\n")
                        writer.writeheader()
                        writer.writerows(rows)
                return old
    raise AssertionError("Missing fold group fixture")


def workflow(service, root):
    raw = root / "bss/folds/emission-project"
    compiler = root / "bss/proof-changed-project"
    image = root / "bss/folds/original.exe"
    expected = tomllib.loads((root / "bss/proof-changed-package/export.toml").read_text(encoding="utf-8"))
    old_digest = group_digest(raw)
    stale = root / "stale-project"
    shutil.copytree(compiler, stale, ignore=shutil.ignore_patterns(".local"))
    group_digest(stale, old_digest)
    before = {path: canonical(path) for path in (raw, compiler, stale)}
    image_hash = hashlib.sha256(image.read_bytes()).hexdigest()
    with Client(service, root) as client:
        assert client.call("service.capabilities")["supported_required_features"]["post-link-patches"] == 1
        def opened(path):
            return client.call("project.open", {"path": str(path), "image": str(image)})

        raw_open = opened(raw)
        raw_ctx = view(client, raw_open["snapshot"]["snapshot"])
        raw_preview = client.call("fold.verify_preview", {"ctx": raw_ctx, "id": "group"})
        assert raw_preview["valid"] and raw_preview["dependency_digest"] == old_digest
        assert raw_preview["byte_basis"] == "raw-image" and raw_preview["post_link_patch_set_sha256"] is None
        compiled_open = opened(compiler)
        compiled_ctx = view(client, compiled_open["snapshot"]["snapshot"])
        compiled_preview = client.call("fold.verify_preview", {"ctx": compiled_ctx, "id": "group"})
        assert compiled_preview["valid"] and compiled_preview["dependency_digest"] != old_digest
        assert compiled_preview["byte_basis"] == "compiler-preimage-v1"
        assert compiled_preview["post_link_patch_set_sha256"] == expected["post_link_patch_set_sha256"]
        stale_open = opened(stale)
        draft = client.call("draft.begin", {"snapshot": stale_open["snapshot"]["snapshot"]})

        def inspection(current):
            return client.call("inspect.fold", {"ctx": draft_params(current), "family": "fold-group", "id": "group"})

        assert not inspection(draft)["verification_current"]
        preview = client.call("fold.verify_preview", {"ctx": draft_params(draft), "id": "group"})
        assert preview["valid"] and preview["dependency_digest"] == compiled_preview["dependency_digest"]
        info = client.call("draft.info", {"draft": draft["draft"]})
        refused = client.receive(client.send("draft.apply", {**draft_params(draft), "description": "Stale raw proof",
            "operations": [{"op": "fold-verify", "id": "group", "expected_digest": old_digest}]}))
        assert "error" in refused and client.call("draft.info", {"draft": draft["draft"]}) == info
        draft, _ = apply(client, draft, [{"op": "fold-verify", "id": "group", "expected_digest": preview["dependency_digest"]}])
        assert inspection(draft)["verification_current"]
        draft = client.call("draft.undo", draft_params(draft))
        assert not inspection(draft)["verification_current"]
        draft = client.call("draft.redo", draft_params(draft))
        assert inspection(draft)["verification_current"]
        client.call("draft.discard", draft_params(draft))
    assert all(canonical(path) == data for path, data in before.items())
    assert hashlib.sha256(image.read_bytes()).hexdigest() == image_hash


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--service", type=Path, required=True)
    parser.add_argument("--driver", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="fold-compiler-rpc-") as temporary:
        root = Path(temporary) / "fixture"
        result = subprocess.run([str(args.driver), "--work-dir", str(root)], capture_output=True)
        assert result.returncode == 0, (result.stdout, result.stderr)
        workflow(args.service, root)
    print("Compiler-fold RPC basis, stale adoption and draft history passed")


if __name__ == "__main__":
    main()
