"""Exercise saved-snapshot jobs through the actual native subprocess."""

import argparse
import hashlib
import json
import shutil
import tempfile
import time
from pathlib import Path

from native_workflow import project_fixture, source_image
from service_rpc_workflow import Client, apply, canonical, commit, draft_params, rename, require, view


TERMINAL = {"completed", "failed", "cancelled", "interrupted", "unknown"}


def wait(client, job):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        result = client.call("job.status", {"job": job})
        if result["state"] in TERMINAL:
            return result
        time.sleep(0.01)
    raise AssertionError("Job did not reach a terminal outcome")


def files(directory):
    return {file.relative_to(directory).as_posix(): file.read_bytes()
            for file in directory.rglob("*") if file.is_file()}


def workflow(service, root):
    image = source_image()
    image_path = root / "image.exe"
    image_path.write_bytes(image)
    project = root / "project"
    project_fixture(project, image)
    with Client(service, root, ("--object-root", str(root))) as client:
        methods = client.call("service.capabilities")["methods"]
        require(all(method in methods for method in ("job.start", "job.list", "job.results", "history.reverse")),
                "Job and guarded history capabilities are advertised")
        opened = client.call("project.open", {"path": str(project), "image": str(image_path)})
        snapshot = opened["snapshot"]["snapshot"]
        pinned_digest = opened["snapshot"]["digest"]
        snapshot_view = view(client, snapshot)
        gaps = client.call("catalog.query", {"ctx": snapshot_view, "catalog": "gap", "page": {"limit": 1}})
        require(len(gaps["entries"]) <= 1, "Allocation gaps/conflicts are paged")
        check = client.call("job.start", {"kind": "check", "snapshot": snapshot, "module_id": "module-main"})
        require(wait(client, check["job"])["state"] == "completed", "Pinned native check completes")
        client.call("job.results", {"job": check["job"], "page": {"limit": 1}})
        client.reject("job.start", {"kind": "scan", "snapshot": snapshot,
                                    "scope": {"module_id": "module-main", "contribution_id": "c-text"}},
                      "protocol", "invalid_params")
        client.reject("job.start", {"kind": "scan", "snapshot": snapshot,
                                    "scope": {"start": "0x401000", "end": "0x400000"}},
                      "protocol", "invalid_params")
        client.reject("job.start", {"kind": "export", "snapshot": snapshot,
                                    "output": str(root.parent / "outside-output")}, "service", "invalid_path")
        client.reject("job.start", {"kind": "export", "snapshot": snapshot, "output": str(project)},
                      "service", "invalid_path")
        before = canonical(project)
        first_output, second_output = root / "export-one", root / "export-two"
        first = client.call("job.start", {"kind": "export", "snapshot": snapshot, "module_id": "module-main",
                                         "output": str(first_output)})
        edited = client.call("draft.begin", {"snapshot": snapshot})
        edited, _ = apply(client, edited, [rename("s-array", "_job_new_name")])
        saved = commit(client, opened["project"], edited, "jobs-concurrent-edit")
        require(saved["status"] == "committed", "Concurrent edit publishes")
        result = wait(client, first["job"])
        require(result["state"] == "completed" and result["input_digest"] == pinned_digest,
                "In-flight export retains its immutable input")
        second = client.call("job.start", {"kind": "export", "snapshot": snapshot, "module_id": "module-main",
                                          "output": str(second_output)})
        require(wait(client, second["job"])["state"] == "completed", "Repeated pinned export completes")
        require(files(first_output) == files(second_output), "Repeated native packages are byte-identical")
        client.reject("job.start", {"kind": "export", "snapshot": snapshot,
                                    "output": str(first_output)}, "service", "invalid_path")
        rows = client.call("job.results", {"job": first["job"], "page": {"limit": 1}})
        require(len(rows["entries"]) == 1 and int(rows["total"], 16) >= 1, "Export results are bounded owned rows")
        client.reject("job.results", {"job": first["job"], "page": {"limit": 257}}, "codec", "invalid_request")
        client.call("job.cancel", {"job": first["job"]})
        require(client.call("job.status", {"job": first["job"]})["state"] == "completed",
                "Cancelling a completed artifact does not relabel publication")
        current_snapshot = saved["snapshot"]["snapshot"]
        scan = client.call("job.start", {"kind": "scan", "snapshot": current_snapshot,
                                        "scope": {"contribution_id": "c-array"}})
        require(wait(client, scan["job"])["state"] == "completed", "Reference discovery produces proposals")
        dirty = client.call("draft.begin", {"snapshot": current_snapshot})
        dirty, _ = apply(client, dirty, [rename("s-next", "_dirty_scan_input")])
        client.reject("job.apply_scan", {"job": scan["job"], **draft_params(dirty), "description": "Refuse stale proposals"},
                      "service", "conflict")
        client.call("draft.discard", draft_params(dirty))
        clean = client.call("draft.begin", {"snapshot": current_snapshot})
        scanned = client.call("job.apply_scan", {"job": scan["job"], **draft_params(clean), "description": "Review scan proposals"})
        require(scanned["draft"]["base_digest"] == saved["after_digest"], "Scan apply retains base identity")
        client.call("draft.discard", draft_params(scanned["draft"]))
        reversed_draft = client.call("history.reverse", {"project": opened["project"], "receipt_id": saved["receipt_id"],
                                                         "description": "Reverse exact current receipt"})
        restored = commit(client, opened["project"], reversed_draft, "jobs-reverse")
        require(restored["status"] == "committed" and canonical(project) == before, "Guarded reversal restores exact native bytes")
        client.reject("history.reverse", {"project": opened["project"], "receipt_id": saved["receipt_id"],
                                          "description": "Cannot reverse old after-state"}, "service", "conflict")
        repack = client.call("job.start", {"kind": "repack", "snapshot": snapshot, "output": str(root / "repacked")})
        require(wait(client, repack["job"])["state"] == "completed", "Repack publishes a new native destination")
        resources = client.call("job.start", {"kind": "export-resources", "snapshot": snapshot,
                                              "output": str(root / "resources")})
        require(wait(client, resources["job"])["state"] == "completed", "Resource export publishes a new destination")
        written = files(root / "resources")
        require(sorted(written) == ["resource-export.json", "resources.res"], "Resource export writes the .res and its report")
        proposal = json.loads(written["resource-export.json"])
        require(proposal["schema"] == "diffzilla.resource-export-proposal"
                and proposal["res_sha256"] == hashlib.sha256(written["resources.res"]).hexdigest()
                and proposal["source_image_sha256"] == hashlib.sha256(image).hexdigest(),
                "The resource report names the .res it describes and the image it came from")
        require(written["resources.res"][:8] == bytes.fromhex("0000000020000000"), "The .res opens with its empty entry")
        client.reject("job.start", {"kind": "export-resources", "snapshot": snapshot, "output": str(root / "resources")},
                      "service", "invalid_path")
        listing = client.call("job.list", {"project": opened["project"], "page": {"limit": 1}})
        require(len(listing["entries"]) == 1 and listing["next_offset"] is not None, "Durable jobs are discoverable and paged")
        completed_job = first["job"]
        client.call("job.close", {"job": check["job"]})
    with Client(service, root, ("--object-root", str(root))) as restarted:
        opened = restarted.call("project.open", {"path": str(project), "image": str(image_path)})
        jobs = restarted.call("job.list", {"project": opened["project"]})
        require(any(item["job"] == completed_job for item in jobs["entries"]), "Restart retains artifact outcome IDs")
        status = restarted.call("job.status", {"job": completed_job})
        require(status["state"] in {"completed", "interrupted", "unknown"}, "Restart makes only verified outcome claims")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path)
    args = parser.parse_args()
    if args.work_dir:
        args.work_dir.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="jobs-synthetic-", dir=args.work_dir)).resolve()
    try:
        workflow(args.service.resolve(), root)
        print("Native jobs RPC workflow passed")
    finally:
        shutil.rmtree(root)


if __name__ == "__main__":
    main()
