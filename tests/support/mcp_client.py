"""Optional finite MCP transport regression client; no model calls.

Connects to a prestarted test host with explicit roots. Mutates only fresh
synthetic project states. Reports/artifacts use new WORK/output destinations.
"""

import argparse
import asyncio
import importlib.metadata
import json
import os
import re
import sys
import uuid
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SKIP = 77
TERMINAL = {"completed", "failed", "cancelled", "interrupted"}


class RegressionError(RuntimeError):
    """A regression assertion or structured native refusal, never a successful skip."""


class OptionalSDK(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise RegressionError(message)


def quantity(value):
    return int(value, 0) if isinstance(value, str) else value


def parser():
    result = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    result.add_argument("--url", required=True, help="Existing authenticated loopback HTTP /mcp endpoint")
    result.add_argument("--token-env", default="DIFFZILLA_MCP_TOKEN", help="Bearer token environment variable; never a literal token")
    result.add_argument("--workspace", required=True, type=Path, help="Fresh generated WORK with project, discovery-project, image, analysis, comparison, output")
    result.add_argument("--out", required=True, type=Path, help="NEW report/artifact directory inside the existing WORK/output")
    return result


def load_optional_sdk():
    # Argument parsing, including --help, needs only the Python standard library.
    try:
        version = importlib.metadata.version("mcp")
    except importlib.metadata.PackageNotFoundError as error:
        raise OptionalSDK("Optional MCP regression skipped: mcp==2.2.0 is not installed in this interpreter.") from error
    if version != "2.2.0":
        raise OptionalSDK("Optional MCP regression skipped: this interpreter needs the separately supplied mcp==2.2.0 environment.")
    try:
        import httpx2
        from mcp import Client
        from mcp.client.streamable_http import streamable_http_client
        sys.path.insert(0, str(ROOT / "mcp"))
        from diffzilla_mcp.schemas import FUNCTION_COLLECTIONS, TOOLS, validate_arguments
        from diffzilla_mcp.server import token_from_environment, validate_url
    except ImportError as error:
        raise OptionalSDK("Optional MCP regression skipped: the supplied MCP environment is incomplete; nothing was installed or started.") from error
    return httpx2, Client, streamable_http_client, FUNCTION_COLLECTIONS, TOOLS, validate_arguments, token_from_environment, validate_url


class Report:
    def __init__(self, workspace, token):
        self.workspace = workspace
        self.token = token
        self.data = {"status": "running", "transport": "official-mcp-2.2.0-streamable-http", "model_calls": 0,
                     "steps": [], "calls": [], "checks": {}, "cleanup": []}

    def safe(self, value):
        if isinstance(value, dict):
            return {self.safe(str(key)): self.safe(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [self.safe(item) for item in value]
        if not isinstance(value, str):
            return value
        text = value.replace(self.token, "<redacted-token>") if self.token else value
        # Exact workspace paths become portable paths. Other private absolute
        # paths (including native diagnostic text) are redacted, not serialized.
        for prefix in (str(self.workspace), self.workspace.as_posix(), str(self.workspace).replace("/", "\\")):
            text = text.replace(prefix, "WORK")
        text = re.sub(r"[A-Za-z]:[\\/][^\s\"<>]*|\\\\[^\s\"<>]+", "<redacted-path>", text)
        text = re.sub(r"(?<![\w:])/(?:[^\s\"<>]+)", "<redacted-path>", text)
        return text

    def step(self, message, choices=None):
        entry = {"step": message}
        if choices is not None:
            entry["choices"] = self.safe(choices)
        self.data["steps"].append(entry)
        print(message, flush=True)
        if choices is not None:
            print("  " + json.dumps(self.safe(choices), ensure_ascii=False), flush=True)

    def check(self, name, condition, message):
        require(condition, message)
        self.data["checks"][name] = "passed"

    def write(self, output):
        with (output / "report.json").open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(self.safe(self.data), stream, ensure_ascii=False, indent=2)
            stream.write("\n")


class RegressionClient:
    def __init__(self, client, report, sdk, output):
        self.client, self.report, self.output = client, report, output
        self.collections, self.tools, self.validate = sdk[3:6]
        self.projects, self.snapshots, self.views = [], [], []
        self.drafts, self.proposals, self.jobs = [], [], []

    async def call(self, method, arguments=None, expected_error=None, ignore_reply=False):
        arguments = arguments or {}
        name = "diffzilla_" + method.replace(".", "_")
        self.validate(name, arguments)
        entry = {"method": method, "arguments": self.report.safe(arguments), "mutating": self.tools[name].mutating}
        if expected_error:
            entry["expected_error"] = expected_error
        self.report.data["calls"].append(entry)
        if self.tools[name].mutating:
            print("  Mutation " + method + " " + json.dumps(entry["arguments"], ensure_ascii=False), flush=True)
        # Exactly one invocation. A timeout never replays a mutation.
        try:
            reply = await self.client.call_tool(name, arguments)
        except Exception as error:
            entry["outcome"] = {"status": "transport_error", "type": type(error).__name__, "replayed": False}
            raise RegressionError(f"{method} transport failed; no automatic retry. Inspect the report and native retained outcomes.") from error
        if ignore_reply:
            entry["outcome"] = {"status": "reply_intentionally_ignored", "replayed": False}
            return None
        content = reply.structured_content
        require(isinstance(content, dict) and isinstance(content.get("ok"), bool), f"{method} omitted its structured outcome")
        entry["outcome"] = self.report.safe(content)
        if expected_error:
            require(reply.is_error and not content["ok"] and content["error"]["code"] == expected_error,
                    f"{method} did not return expected {expected_error}")
            return content["error"]
        require(not reply.is_error and content["ok"], f"{method} refused; see structured report outcome")
        return content["result"]

    async def pages(self, method, arguments, limit=2):
        rows, offset, total = [], "0x0", None
        for _ in range(1024):
            page = await self.call(method, {**arguments, "page": {"offset": offset, "limit": limit}})
            require(isinstance(page["entries"], list) and len(page["entries"]) <= limit, "Native page exceeded requested bound")
            size = quantity(page["total"])
            total = size if total is None else total
            require(total == size and quantity(page["offset"]) == len(rows), "Native paging skipped/repeated rows or changed total")
            rows.extend(page["entries"])
            if page["next_offset"] is None:
                require(len(rows) == total, "Native paging omitted rows")
                return rows
            require(quantity(page["next_offset"]) == len(rows), "Native paging failed to advance")
            offset = page["next_offset"]
        raise RegressionError("Regression page budget exceeded")

    async def catalog(self, ctx, kind, query=None):
        return await self.pages("catalog.query", {"ctx": ctx, "catalog": kind, **({"query": query} if query else {})})

    async def named(self, ctx, kind, name):
        rows = [row for row in await self.catalog(ctx, kind, {"name": name}) if row["name"] == name]
        require(len(rows) == 1, f"Expected exactly one {kind} named {name} in fresh workspace")
        return rows[0]

    async def open(self, path):
        opened = await self.call("project.open", {"path": str(path), "image": str(self.report.workspace / "image/workshop.exe")})
        self.projects.append(opened["project"])
        self.snapshots.append(opened["snapshot"]["snapshot"])
        return opened

    async def pin(self, project):
        snapshot = await self.call("project.pin", {"project": project})
        self.snapshots.append(snapshot["snapshot"])
        return snapshot

    async def view(self, snapshot):
        result = await self.call("view.open", {"snapshot": snapshot})
        self.views.append(result["view"])
        return {"view": result["view"]}

    async def begin(self, snapshot):
        draft = await self.call("draft.begin", {"snapshot": snapshot})
        self.drafts.append(draft["draft"])
        return draft

    @staticmethod
    def ctx(draft):
        # Native generations are hex strings; do not infer or increment them.
        return {"draft": draft["draft"], "generation": draft["generation"]}

    async def apply(self, draft, operations, description):
        self.report.step(description, operations)
        result = await self.call("draft.apply", {**self.ctx(draft), "operations": operations, "description": description})
        return result["draft"]

    async def commit(self, project, draft, description, ignored=False, expected_error=None):
        operation_id = "synthetic-" + uuid.uuid4().hex
        self.report.step(description, {"operation_id": operation_id, **self.ctx(draft)})
        reply = await self.call("draft.commit", {**self.ctx(draft), "project": project,
                                "operation_id": operation_id, "description": description}, expected_error, ignored)
        if expected_error:
            latest = reply.get("details", {}).get("conflict", {}).get("latest", {})
            if latest.get("snapshot"):
                self.snapshots.append(latest["snapshot"])
            return reply
        if ignored:
            self.report.step("Ignore the commit reply; read operation.status with the SAME unique ID, without retrying the write.")
            reply = await self.call("operation.status", {"project": project, "operation_id": operation_id})
        require(reply["status"] == "committed", "Commit was not durably recorded as committed")
        self.drafts.remove(draft["draft"])  # Successful native commit consumes it.
        if "snapshot" in reply and isinstance(reply["snapshot"], dict):
            self.snapshots.append(reply["snapshot"]["snapshot"])
        return reply

    async def collaboration(self):
        self.report.step("Open the ready state. Pin a view and begin two independent drafts from that snapshot.")
        opened = await self.open(self.report.workspace / "project")
        project, snapshot = opened["project"], opened["snapshot"]["snapshot"]
        frozen = await self.view(snapshot)
        array = await self.named(frozen, "symbol", "_demo_array")
        next_symbol = await self.named(frozen, "symbol", "_demo_next")
        workshop = await self.named(frozen, "module", "Workshop")
        first, second = await self.begin(snapshot), await self.begin(snapshot)
        stale = dict(first)
        first = await self.apply(first, [{"op": "symbol", "id": array["id"], "name": "_demo_array_mcp"}], "Draft A: rename only the array identity.")
        await self.call("draft.apply", {**self.ctx(stale), "operations": [
            {"op": "symbol", "id": array["id"], "name": "_demo_array_stale"}],
            "description": "Refuse stale generation"}, expected_error="stale_generation")
        self.report.check("stale_generation_preserves_draft",
                          (await self.call("draft.info", {"draft": first["draft"]}))["generation"] == first["generation"],
                          "Stale request changed live draft generation")
        second = await self.apply(second, [{"op": "symbol", "id": next_symbol["id"], "name": "_demo_next_mcp"}], "Draft B: rename only the next identity.")
        await self.commit(project, first, "Commit A using a unique publication ID.", ignored=True)
        await self.commit(project, second, "Commit B: disjoint edits merge into the current shared state.")
        saved = await self.pin(project)
        current = await self.view(saved["snapshot"])
        self.report.check("disjoint_merge", (await self.named(current, "symbol", "_demo_array_mcp"))["id"] == array["id"]
                          and (await self.named(current, "symbol", "_demo_next_mcp"))["id"] == next_symbol["id"], "Disjoint edits did not merge")
        self.report.check("immutable_pinned_view", (await self.named(frozen, "symbol", "_demo_array"))["id"] == array["id"]
                          and (await self.named(frozen, "symbol", "_demo_next"))["id"] == next_symbol["id"], "Old pinned view changed")
        winner, loser = await self.begin(saved["snapshot"]), await self.begin(saved["snapshot"])
        winner = await self.apply(winner, [{"op": "symbol", "id": array["id"], "name": "_demo_array_winner"}], "Winning draft: rename the same array identity.")
        loser = await self.apply(loser, [{"op": "symbol", "id": array["id"], "name": "_demo_array_loser"}], "Losing draft: a different rename of the same identity.")
        await self.commit(project, winner, "Commit the winning rename.")
        await self.commit(project, loser, "Expect a same-symbol conflict, not a discarded draft.", expected_error="conflict")
        preserved = await self.call("draft.info", {"draft": loser["draft"]})
        self.report.check("conflict_preserves_losing_draft", preserved["dirty"] and preserved["generation"] == loser["generation"], "Conflict changed the losing draft")
        await self.named(self.ctx(preserved), "symbol", "_demo_array_loser")
        self.report.step("The losing draft is intact. Cleanup will explicitly discard only drafts created by this regression.")
        final = await self.pin(project)
        await self.jobs_from_saved(final, workshop["id"])

    async def jobs_from_saved(self, snapshot, module):
        self.report.step("Run check, scan and export on a SAVED committed snapshot. Scan results will NOT be applied.")
        await self.job({"kind": "check", "snapshot": snapshot["snapshot"]})
        await self.job({"kind": "scan", "snapshot": snapshot["snapshot"], "scope": {"module_id": module}})
        await self.job({"kind": "export", "snapshot": snapshot["snapshot"], "output": str(self.output / "ready-export")})
        self.report.data["checks"]["saved_snapshot_jobs"] = "passed"

    async def job(self, arguments):
        self.report.step("Start one bounded native job; poll status, never repeat job.start.", arguments)
        started = await self.call("job.start", arguments)
        self.jobs.append(started["job"])
        deadline = asyncio.get_running_loop().time() + 60
        for _ in range(240):
            status = await self.call("job.status", {"job": started["job"]})
            require(status["input_digest"] == started["input_digest"], "Job changed its immutable input digest")
            if status["state"] in TERMINAL:
                require(status["state"] == "completed", "Job did not complete; see recorded actual outcome")
                rows = await self.pages("job.results", {"job": started["job"]})
                require(all(row.get("kind") != "diagnostic" or row["value"]["severity"] != "error" for row in rows), "Completed job reported semantic errors")
                if arguments["kind"] == "export":
                    require(status["publication"] == "published", "Export completed without artifact publication")
                return status, rows
            if asyncio.get_running_loop().time() >= deadline:
                break
            await asyncio.sleep(0.25)
        raise RegressionError("Job polling budget expired; job remains on user host. Recover with job.list/status; do not replay start.")

    async def switch_review(self):
        self.report.step("Open the separate discovery seed. Discover RVA 0x1100 without allocating storage.")
        opened = await self.open(self.report.workspace / "discovery-project")
        project, snapshot = opened["project"], opened["snapshot"]["snapshot"]
        ctx = await self.view(snapshot)
        draft = await self.begin(snapshot)
        module = await self.named(ctx, "module", "Workshop")
        sections = [row for row in await self.catalog(ctx, "section") if row["name"] == ".text"
                    and quantity(row["start"]) <= 0x1100 < quantity(row["end"])]
        require(len(sections) == 1, "No unique .text section at reviewed switch RVA")
        before = await self.call("draft.info", {"draft": draft["draft"]})
        info = await self.call("function.discover", {"ctx": ctx, "address": "0x1100", "address_space": "rva"})
        self.proposals.append(info["proposal"])
        evidence = {collection: await self.pages("function.results", {"proposal": info["proposal"], "collection": collection})
                    for collection in self.collections}
        self.report.check("discovery_did_not_mutate", before == await self.call("draft.info", {"draft": draft["draft"]}), "Discovery mutated draft")
        require(info["complete"] and info["safe_layout"] and not info["limited"] and not info["membership_ambiguous"], "Switch native layout is not safe/complete")
        require(quantity(info["entry_rva"]) == 0x1100 and quantity(info["primary"]["end_rva"]) == 0x1128, "Unexpected switch extent")
        require(len(evidence["tables"]) == 1 and quantity(evidence["tables"][0]["start_rva"]) == 0x1120
                and quantity(evidence["tables"][0]["end_rva"]) == 0x1128 and evidence["tables"][0]["confirmed"]
                and len(evidence["table_destinations"]) == 2, "Switch inline table evidence differs from authored fixture")
        require(not evidence["detached"] and not evidence["frontier"], "Unexpected detached roots/frontier need manual review")
        review = {"name": "_demo_switch_mcp", "module": module["id"], "section": sections[0]["id"], "binding": "external",
                  "end": info["primary"]["end_rva"], "address_space": "rva", "review_uncertainty": False, "detached_roots": []}
        self.report.step("Explicit review: retain the proven inline table, accept no uncertainty and select no detached roots.", review)
        promoted = await self.call("draft.promote_function", {**self.ctx(draft), "proposal": info["proposal"],
                                   "description": "Synthetic reviewed switch and inline table", "review": review})
        draft = promoted["draft"]
        await self.call("function.close", {"proposal": info["proposal"]})
        self.proposals.remove(info["proposal"])
        refs = await self.catalog(self.ctx(draft), "ref", {"contribution": promoted["definition"]["contribution_id"]})
        refs = [row["reference"] for row in refs]
        require(len(refs) == 3 and all(row["state"] == "accepted" for row in refs), "Promotion omitted code relocations")
        self.report.step("Promotion stores three code relocations. Inspect their original observations before saving.")
        expected = {0x1108: 0x1120, 0x1120: 0x1110, 0x1124: 0x1118}
        require({quantity(row["source"]): quantity(row["observed_target"]) for row in refs} == expected, "Switch relocation observations differ from original bytes")
        for reference in refs:
            await self.call("inspect.reference", {"ctx": self.ctx(draft), "id": reference["id"]})
        self.report.data["checks"]["promotion_code_relocations"] = "passed"
        draft = await self.apply(draft, [{"op": "decide", "id": [row["id"] for row in refs], "state": "accepted"}],
                                 "Explicit decision: accept the three verified dispatch/table fields, in a separate history group.")
        checked = await self.call("draft.check", {**self.ctx(draft), "module_id": module["id"]})
        require(all(row["severity"] != "error" for row in checked["diagnostics"]), "Reviewed switch has semantic errors")
        await self.call("draft.preview", {**self.ctx(draft), "description": "Preview only, before publishing reviewed switch"})
        await self.commit(project, draft, "Commit reviewed switch AFTER explicit reference decisions.")
        self.report.data["checks"]["reviewed_switch_published"] = "passed"
        saved = await self.pin(project)
        await self.job({"kind": "export", "snapshot": saved["snapshot"], "module_id": module["id"], "output": str(self.output / "switch-export")})
        return opened

    async def cleanup(self):
        # Never close an alias/draft/job belonging to another client. No host kill,
        # project-file deletion, publication reversal, root grant or replay here.
        async def close(method, arguments):
            try:
                await self.call(method, arguments)
                self.report.data["cleanup"].append({"method": method, "status": "closed"})
            except Exception as error:
                self.report.data["cleanup"].append({"method": method, "status": "failed", "type": type(error).__name__})
        for handle in reversed(self.proposals):
            await close("function.close", {"proposal": handle})
        for handle in reversed(self.jobs):
            try:
                state = await self.call("job.status", {"job": handle})
                if state["state"] in TERMINAL:
                    await close("job.close", {"job": handle})
                else:
                    self.report.data["cleanup"].append({"method": "job.close", "status": "retained_running", "job": handle})
            except Exception:
                self.report.data["cleanup"].append({"method": "job.close", "status": "unknown", "job": handle})
        for handle in reversed(self.drafts):
            try:
                info = await self.call("draft.info", {"draft": handle})
                await close("draft.discard", self.ctx(info))
            except Exception as error:
                self.report.data["cleanup"].append({"method": "draft.discard", "status": "failed", "type": type(error).__name__})
        for method, key, handles in (("view.close", "view", self.views), ("snapshot.close", "snapshot", self.snapshots),
                                     ("project.close", "project", self.projects)):
            for handle in reversed(list(dict.fromkeys(handles))):
                await close(method, {key: handle})

    async def run(self):
        tools = await self.client.list_tools(cache_mode="bypass")
        for advertised in tools.tools:
            if advertised.name in self.tools:
                require(advertised.input_schema == self.tools[advertised.name].input_schema, "Host tool schemas differ from this regression checkout")
        await self.call("service.capabilities")
        await self.collaboration()
        await self.switch_review()


def local_paths(options):
    workspace = options.workspace.resolve(strict=True)
    require(workspace.is_dir(), "Workspace must be an existing generated directory")
    for relative in ("project/project.toml", "discovery-project/project.toml", "image/workshop.exe"):
        path = workspace / relative
        require(path.is_file() and path.resolve().is_relative_to(workspace), f"Missing generated workspace input: {relative}")
    image_path = workspace / "image/workshop.exe"
    require(image_path.stat().st_size == 4096, "Image is not the bounded authored synthetic regression input")
    image = image_path.read_bytes()
    require(b"SYNTHETIC METADATA DEMO - NEVER EXECUTE\0" in image[:128], "Image is not the authored synthetic regression input")
    parent = workspace / "output"
    require(parent.is_dir() and parent.resolve().is_relative_to(workspace), "WORK/output must be an existing local directory")
    output = options.out.resolve()
    require(output.is_relative_to(parent.resolve()) and output != parent.resolve(), "--out must be a NEW child of WORK/output")
    require(output.parent.is_dir() and not output.exists(), "--out must not exist and its immediate parent must exist")
    return workspace, output


async def execute(options, sdk, workspace, output, token):
    httpx2, Client, streamable_http_client = sdk[:3]
    report = Report(workspace, token)
    regression = None
    output.mkdir()  # Exclusive local destination, not a native artifact directory.
    try:
        async with httpx2.AsyncClient(headers={"Authorization": "Bearer " + token}, trust_env=False,
                                      timeout=httpx2.Timeout(10.0, read=45.0)) as http:
            async with Client(streamable_http_client(options.url, http_client=http), cache=None,
                              read_timeout_seconds=45) as client:
                regression = RegressionClient(client, report, sdk, output)
                try:
                    await regression.run()
                    report.data["status"] = "passed"
                finally:
                    await regression.cleanup()
                require(all(row["status"] == "closed" for row in report.data["cleanup"]), "Regression handle cleanup was incomplete")
    except Exception as error:
        report.data["status"] = "failed"
        report.data["error"] = {"type": type(error).__name__, "message": str(error) if isinstance(error, RegressionError) else "Connection/SDK failure; no mutation was retried."}
    finally:
        if report.data["status"] == "running":
            report.data["status"] = "interrupted"
            report.data["error"] = {"message": "Client interrupted. Inspect retained native outcomes before any new writes."}
        report.write(output)
    print("MCP regression " + report.data["status"] + ". Report: WORK/" + output.relative_to(workspace).as_posix() + "/report.json")
    return 0 if report.data["status"] == "passed" else 1


def main(argv=None):
    options = parser().parse_args(argv)
    try:
        sdk = load_optional_sdk()
        sdk[7](options.url)
        token = sdk[6](options.token_env)
        workspace, output = local_paths(options)
    except OptionalSDK as error:
        print(str(error), file=sys.stderr)
        return SKIP
    except (ValueError, OSError, RegressionError):
        print("MCP regression refused invalid endpoint/token/workspace/output. Use a fresh generated workspace and a new WORK/output child.", file=sys.stderr)
        return 1
    try:
        return asyncio.run(execute(options, sdk, workspace, output, token))
    except OSError:
        print("MCP regression could not create its NEW local report; nothing was overwritten. Inspect native retained outcomes before new writes.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("MCP regression interrupted; the user host remains running. Inspect retained outcomes before new writes.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
