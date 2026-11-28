"""Actual pinned MCP SDK folded-record review and export workflow."""
import argparse
import asyncio
import json
import subprocess
import tempfile
from pathlib import Path
import mcp_workflow as support


def snapshot_handle(result):
    value=result["snapshot"]
    return value["snapshot"] if isinstance(value,dict) else value


def number(value):
    return int(value, 0) if isinstance(value, str) else value


async def workflow(args, root):
    fixture = root / "fixture"
    subprocess.run([str(args.native), str(fixture)], capture_output=True, check=True)
    host = await support.Host(args.backend, root).start()
    try:
        async with support.http_client(host.url) as client:
            call = lambda method, args=None: support.call(client, method, args)
            caps = await call("service.capabilities")
            assert caps["native_schema_versions"] == [1, 2, 3] and caps["package_revision"] == 2
            opened = await call("project.open", {"path": str(fixture / "saved"), "image": str(fixture / "original.exe")})
            draft = await call("draft.begin", {"snapshot": opened["snapshot"]["snapshot"]})
            ctx = lambda: {"draft": draft["draft"], "generation": draft["generation"]}
            page = await call("catalog.query", {"ctx": ctx(), "catalog": "fold-member",
                                               "query": {"unit": "unit-b"}, "page": {"limit": 1}})
            assert number(page["total"]) == 2 and len(page["entries"]) == 1 and number(page["next_offset"]) == 1
            inspection = await call("inspect.fold", {"ctx": ctx(), "family": "fold-group", "id": "group"})
            assert inspection["verification_current"] and inspection["body"]["id"] == "body"
            before = await call("fold.verify_preview", {"ctx": ctx(), "id": "group"})
            assert before["valid"]
            edited = await call("draft.apply", {**ctx(), "description": "Explicit logical linkage edit",
                                              "operations": [{"op": "fold-member", "id": "member-a", "name": "_RenamedA"}]})
            draft = edited["draft"]
            inspection = await call("inspect.fold", {"ctx": ctx(), "family": "fold-group", "id": "group"})
            assert not inspection["verification_current"] and inspection["body"]["name"] == "_physical_body"
            preview = await call("fold.verify_preview", {"ctx": ctx(), "id": "group"})
            assert preview["valid"] and preview["dependency_digest"] != before["dependency_digest"]
            stale = await client.call_tool("diffzilla_draft_apply", {**ctx(), "description": "Stale review",
                                           "operations": [{"op": "fold-verify", "id": "group",
                                                           "expected_digest": before["dependency_digest"]}]})
            assert stale.is_error and not stale.structured_content["ok"]
            verified = await call("draft.apply", {**ctx(), "description": "Guarded correspondence review",
                                                 "operations": [{"op": "fold-verify", "id": "group",
                                                                 "expected_digest": preview["dependency_digest"]}]})
            draft = verified["draft"]
            undone = await call("draft.undo", ctx())
            redone = await call("draft.redo", {"draft": undone["draft"], "generation": undone["generation"]})
            draft = redone
            committed = await call("draft.commit", {"project": opened["project"], **ctx(),
                                                    "operation_id": "fold-sdk-save", "description": "Fold SDK checkpoint"})
            assert committed["status"] == "committed"
            status = await call("operation.status", {"project": opened["project"], "operation_id": "fold-sdk-save"})
            assert status["status"] == "committed"
            # Independent native fold creates retain deterministic identities while rebasing.
            refreshed = await call("project.refresh", {"project": opened["project"]})
            base = snapshot_handle(refreshed)
            left = await call("draft.begin", {"snapshot": base})
            right = await call("draft.begin", {"snapshot": base})
            async def new_unit(draft, module, suffix):
                edited = await call("draft.apply", {"draft": draft["draft"], "generation": draft["generation"],
                    "description": "Independent comparison TU", "operations": [{"op": "comparison-unit", "add": True,
                    "module": module, "name": suffix, "object_path": suffix+".obj", "translation_unit": suffix+".cpp",
                    "provenance": ""}]})
                assert len(edited["operation"]["effects"][0]["created_ids"]) == 1
                return edited["draft"]
            left = await new_unit(left, "module-a", "independent-a")
            right = await new_unit(right, "module-b", "independent-b")
            for draft, operation_id in ((left,"fold-concurrent-a"),(right,"fold-concurrent-b")):
                result = await call("draft.commit", {"project": opened["project"], "draft": draft["draft"],
                    "generation": draft["generation"], "operation_id": operation_id, "description": "Independent fold unit"})
                assert result["status"] == "committed", result
            refreshed = await call("project.refresh", {"project": opened["project"]})
            base = snapshot_handle(refreshed)
            left = await call("draft.begin", {"snapshot": base})
            right = await call("draft.begin", {"snapshot": base})
            async def rename_member(draft, name):
                result=await call("draft.apply", {"draft":draft["draft"],"generation":draft["generation"],
                    "description":"Overlapping declaration edit","operations":[{"op":"fold-member","id":"member-a","name":name}]})
                return result["draft"]
            left = await rename_member(left,"_ConcurrentA")
            right = await rename_member(right,"_ConcurrentB")
            first=await call("draft.commit",{"project":opened["project"],"draft":left["draft"],"generation":left["generation"],
                "operation_id":"fold-conflict-a","description":"First overlapping edit"})
            assert first["status"]=="committed"
            await support.call(client,"draft.commit",{"project":opened["project"],"draft":right["draft"],"generation":right["generation"],
                "operation_id":"fold-conflict-b","description":"Conflicting overlapping edit"},"conflict")
            await call("draft.discard",{"draft":right["draft"],"generation":right["generation"]})
            refreshed=await call("project.refresh",{"project":opened["project"]})
            repair=await call("draft.begin",{"snapshot":snapshot_handle(refreshed)})
            repair_ctx={"draft":repair["draft"],"generation":repair["generation"]}
            checked=await call("fold.verify_preview",{"ctx":repair_ctx,"id":"group"})
            verified=await call("draft.apply",{**repair_ctx,"description":"Refresh native proof",
                "operations":[{"op":"fold-verify","id":"group","expected_digest":checked["dependency_digest"]}]})
            repair=verified["draft"]
            result=await call("draft.commit",{"project":opened["project"],"draft":repair["draft"],"generation":repair["generation"],
                "operation_id":"fold-conflict-reverify","description":"Reverified folded export"})
            assert result["status"]=="committed"
            refreshed = await call("project.refresh", {"project": opened["project"]})
            snapshot = refreshed["snapshot"]
            # Snapshot info may be nested by the project endpoint.
            if isinstance(snapshot, dict):
                snapshot = snapshot["snapshot"]
            jobs = []
            for mode in ("unfolded", "physical"):
                started = await call("job.start", {"kind": "export", "snapshot": snapshot,
                                                 "output": str(root / mode),
                                                 "options": {"mode": mode, "comparison_units": ["unit-a"]}})
                jobs.append(started["job"])
                for _ in range(200):
                    info = await call("job.status", {"job": started["job"]})
                    if info["state"] not in ("queued", "running", "publishing"):
                        break
                    await asyncio.sleep(.02)
                assert info["state"] == "completed", info
                results = await call("job.results", {"job": started["job"], "page": {"limit": 128}})
                units = [r["value"] for r in results["entries"] if r["kind"] == "export_unit"]
                assert len(units) == 1 and units[0]["unit_id"] == ("unit-a" if mode == "unfolded" else "module-a")
        await host.close()
        host = await support.Host(args.backend, root).start()
        async with support.http_client(host.url) as client:
            opened = await support.call(client, "project.open", {"path": str(fixture / "saved"), "image": str(fixture / "original.exe")})
            await support.call(client, "job.list", {"project": opened["project"]})
            for job in jobs:
                outcome = await support.call(client, "job.status", {"job": job})
                assert outcome["state"] == "completed" and outcome["publication"] == "published"
        print(json.dumps({"case": "fold-mcp-sdk", "status": "passed", "catalog_page": 1,
                          "stale_review_refused": True, "independent_commits": 2, "overlap_conflict": True, "export_modes": 2, "journal_recovery": True}))
    finally:
        await host.close()


def main():
    parser = argparse.ArgumentParser()
    for key in ("backend", "native", "work-dir"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    args.backend, args.native = args.backend.resolve(), args.native.resolve()
    args.work_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="fold-sdk-", dir=args.work_dir.resolve()) as directory:
        asyncio.run(workflow(args, Path(directory)))


if __name__ == "__main__":
    main()
