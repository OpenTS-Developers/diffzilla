"""Finite MCP SDK transport and shared-native-service checks using generated inputs."""

import argparse
import asyncio
import hashlib
import json
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "mcp"))
sys.path.insert(0, str(ROOT / "tools"))

import verify_export as export_verifier
import httpx2
import mcp.types as mcp_types
from mcp import Client
from mcp.client.stdio import StdioServerParameters
from mcp.client.streamable_http import streamable_http_client

from diffzilla_mcp.backend import Backend, BackendConfig, BackendError, NativeError
from diffzilla_mcp.schemas import (FORMATS, FUNCTION_LIMIT_CEILINGS, METHODS, MUTATING, SPECS, TOOLS,
                               StrictValidator, validate_arguments)
from diffzilla_mcp.server import compact_summary, make_server, validate_loopback, validate_url
from function_fixture import (COLLECTION_FIELDS, REVIEW, evidence_checks, info_checks, promotion_checks,
                              switch_evidence, switch_image, switch_project, switch_references, verify_switch_package)
from native_workflow import HEADERS, MODULE, import_image, invoke, project_fixture, project_format, read_rows, source_image, write_csv
from import_fixture import EXPECTED_METHODS



TOKEN_ENV = "DIFFZILLA_MCP_TEST_TOKEN"
TOKEN = "test-only-diffzilla-mcp-bearer-" + "0123456789abcdef" * 3
TIMEOUT = 45


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def rejects(function):
    try:
        function()
    except (ValueError, UnicodeError):
        return
    raise AssertionError("Expected validation rejection")


def environment():
    value = dict(os.environ)
    value[TOKEN_ENV] = TOKEN
    value["PYTHONPATH"] = str(ROOT / "mcp")
    value["PYTHONUNBUFFERED"] = "1"
    return value


def free_port():
    import socket
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def process_alive(pid):
    if os.name == "nt":
        import pywintypes
        import win32api
        import win32event
        try:
            process = win32api.OpenProcess(0x00100000, False, pid)
        except pywintypes.error as error:
            if error.args[0] == 87:
                return False
            raise
        try:
            return win32event.WaitForSingleObject(process, 0) == 258
        finally:
            process.Close()
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


def kill_process(pid):
    if os.name == "nt":
        import win32api
        process = win32api.OpenProcess(1, False, pid)
        try:
            win32api.TerminateProcess(process, 99)
        finally:
            process.Close()
    else:
        os.kill(pid, signal.SIGKILL)


class Host:
    def __init__(self, backend, root, import_roots=None):
        self.backend = backend
        self.root = root
        self.import_roots = (root,) if import_roots is None else import_roots
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}/mcp"
        self.process = None
        self.stderr = bytearray()
        self.stdout = bytearray()
        self.tasks = []
        self.native_pids = []

    async def _collect(self, stream, target, native=False):
        while line := await stream.readline():
            target.extend(line)
            if len(target) > 256 * 1024:
                del target[:-256 * 1024]
            if native:
                found = re.search(rb"Native backend started pid=(\d+)", line)
                if found:
                    self.native_pids.append(int(found.group(1)))

    async def start(self):
        flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        self.process = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "diffzilla_mcp", "serve", "--backend", str(self.backend),
            "--project-root", str(self.root), "--image-root", str(self.root), "--output-root", str(self.root),
            "--object-root", str(self.root),
            *(argument for root in self.import_roots for argument in ("--import-root", str(root))),
            "--port", str(self.port), "--token-env", TOKEN_ENV.lower() if os.name == "nt" else TOKEN_ENV, env=environment(),
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            creationflags=flags, limit=256 * 1024)
        self.tasks = [asyncio.create_task(self._collect(self.process.stderr, self.stderr, True)),
                      asyncio.create_task(self._collect(self.process.stdout, self.stdout))]
        deadline = asyncio.get_running_loop().time() + TIMEOUT
        try:
            async with httpx2.AsyncClient(trust_env=False, timeout=1) as http:
                while asyncio.get_running_loop().time() < deadline:
                    if self.process.returncode is not None:
                        raise AssertionError("Host exited during startup: " + self.stderr.decode("utf-8", "replace"))
                    try:
                        response = await http.get(f"http://127.0.0.1:{self.port}/.well-known/oauth-protected-resource/mcp")
                        if response.status_code == 200 and self.native_pids:
                            return self
                    except httpx2.HTTPError:
                        pass
                    await asyncio.sleep(0.05)
            raise AssertionError("Host did not become ready: " + self.stderr.decode("utf-8", "replace"))
        except BaseException:
            await self.close()
            raise

    async def close(self, crash=False):
        if self.process is None:
            return
        if self.process.returncode is None:
            if crash:
                self.process.kill()
            else:
                self.process.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGTERM)
            try:
                await asyncio.wait_for(self.process.wait(), 40)
            except asyncio.TimeoutError:
                self.process.kill()
                await self.process.wait()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        require(TOKEN.encode() not in self.stderr and TOKEN.encode() not in self.stdout, "Host leaked its bearer token")
        for pid in self.native_pids:
            for _ in range(100):
                if not process_alive(pid):
                    break
                await asyncio.sleep(0.02)
            require(not process_alive(pid), "Native backend survived host shutdown/crash")
        self.process = None


@asynccontextmanager
async def http_client(url, mode="auto"):
    async with httpx2.AsyncClient(headers={"Authorization": "Bearer " + TOKEN}, trust_env=False,
                                  timeout=httpx2.Timeout(10.0, read=TIMEOUT)) as http:
        async with Client(streamable_http_client(url, http_client=http), mode=mode, cache=None,
                          read_timeout_seconds=TIMEOUT) as client:
            yield client


@asynccontextmanager
async def stdio_bridge(url, mode="auto"):
    parameters = StdioServerParameters(command=sys.executable,
        args=["-m", "diffzilla_mcp", "bridge", "--url", url, "--token-env", TOKEN_ENV], env=environment(), cwd=ROOT)
    async with Client(parameters, mode=mode, cache=None, read_timeout_seconds=TIMEOUT) as client:
        yield client


async def call(client, method, arguments=None, expected_error=None):
    response = await client.call_tool("diffzilla_" + method.replace(".", "_"), arguments or {})
    content = response.structured_content
    require(isinstance(content, dict) and isinstance(content.get("ok"), bool), "Tool returned no structured native outcome")
    require(len(response.content) == 1 and len(response.content[0].text) <= 2200, "Text summary duplicated a large native payload")
    if expected_error:
        require(response.is_error and not content["ok"] and content["error"]["code"] == expected_error,
                "Unexpected structured error: " + repr(content))
        return content["error"]
    require(not response.is_error and content["ok"], "Native tool failed: " + repr(content))
    return content["result"]


def schema_checks():
    require(len(SPECS) == len(METHODS) == 64 and METHODS == EXPECTED_METHODS, "Exact 64-tool native roster changed")
    require({"draft.create_modules","draft.move_symbol_owner"} <= MUTATING and "module.plan_from_objects" not in MUTATING,
            "Create module must preview without changing the mapping and apply only explicitly")
    for selected in ("folder/unit.obj", "object:folder/unit.obj", "D:/objects/unit.obj"):
        require(validate_arguments("diffzilla_module_plan_from_objects", {"draft":"d", "generation":1,
                "objects_folder":"D:/objects", "objects":[selected]}) is None,
                "Create module refused a supported object selector")
    plan_text = TOOLS["diffzilla_module_plan_from_objects"].description
    require("A pointer in data that does not agree with the original is listed and left as a number." in plan_text
            and "rows list the relocations your object proves" in plan_text,
            "The Create module preview does not describe pointers left as numbers and proven relocations")
    require("Supply ticked with the symbol IDs and relocation row IDs to include" in TOOLS["diffzilla_draft_create_modules"].description,
            "Create module apply does not say that relocation rows can be ticked")
    require("After a lost reply, read draft.info. Do not retry automatically." in TOOLS["diffzilla_draft_apply_names"].description,
            "Apply names lacks lost-reply guidance")
    require("point relocations to them" in TOOLS["diffzilla_draft_apply_names_list"].description
            and "convert-relocations" in TOOLS["diffzilla_draft_apply_names_list"].description,
            "Names-list apply does not describe its relocation write")
    require("draft.apply_names" in MUTATING and "diff.name_proposals" not in MUTATING,
            "Names must preview read only and apply only explicitly")
    require(validate_arguments("diffzilla_draft_apply_names", {"draft":"d", "generation":1,
            "digest":"0"*64, "ticked":[0,1], "description":"Apply names"}) is None,
            "Apply names did not accept explicit row indices")
    require("draft.apply_names_list" in MUTATING and "names.plan" not in MUTATING,
            "The names list preview must read only and its apply must be marked as a change")
    require(validate_arguments("diffzilla_names_plan", {"draft": "d", "generation": 1, "path": "C:/names.csv"}) is None,
            "A names list preview with only its required fields was refused")
    replacement = {"draft": "d", "generation": 1, "path": "C:/names.csv", "replace_lines": ["0x5", 9]}
    validate_arguments("diffzilla_names_plan", replacement)
    rejects(lambda: validate_arguments("diffzilla_names_plan", {**replacement, "replace_lines": True}))
    rejects(lambda: validate_arguments("diffzilla_names_plan", {**replacement, "replace_lines": [1, 1]}))
    rejects(lambda: validate_arguments("diffzilla_names_plan", {**replacement, "rename_ticked": True}))
    for wrong in ({"draft": "d", "generation": 1, "path": "C:/names.csv", "expected_digest": "A" * 64, "description": "x"},
                  {"draft": "d", "generation": 1, "path": "C:/names.csv", "expected_digest": "0" * 63, "description": "x"}):
        try:
            validate_arguments("diffzilla_draft_apply_names_list", wrong)
        except ValueError:
            continue
        raise AssertionError("A names list apply without a lowercase SHA-256 digest was accepted")
    confirmed_apply = {"draft": "d", "generation": 1, "path": "C:/names.csv", "expected_digest": "0" * 64, "description": "x"}
    require(validate_arguments("diffzilla_draft_apply_names_list", {**confirmed_apply, "confirm_uncalled_functions": True}) is None,
            "A names list apply with the explicit confirmation was refused")
    try:
        validate_arguments("diffzilla_draft_apply_names_list", {**confirmed_apply, "confirm_uncalled_functions": "yes"})
    except ValueError:
        pass
    else:
        raise AssertionError("A names list confirmation that is not a boolean was accepted")
    require({"function.discover", "function.list", "function.results", "function.close", "draft.promote_function"}
        <= METHODS, "Function discovery/review tools were not advertised")
    require({"function.discover", "function.close", "draft.promote_function"} <= MUTATING
        and not {"function.list", "function.results"} & MUTATING, "Function lost-response/hints classification changed")
    require({"job.start", "job.status", "job.results", "job.list", "job.cancel", "job.close", "job.apply_scan", "history.reverse"}
        <= METHODS, "Stage4 job/history tools were not advertised")
    for spec in SPECS:
        StrictValidator.check_schema(spec.schema)
        require(spec.schema["type"] == "object" and spec.schema["additionalProperties"] is False,
                "Tool exposes an open input object")
    preview_name = "diffzilla_inspect_switch_storage_preview"
    require("inspect.switch_storage_preview" in METHODS and "inspect.switch_storage_preview" not in MUTATING,
            "Read-only v2 preview was hidden or classified as a mutation")
    preview = {"ctx": {"draft": "d", "generation": "0x0"}, "owner_id": "f", "detail": "{}"}
    validate_arguments(preview_name, preview)
    validate_arguments(preview_name, {**preview, "ctx": {"view": "v"}, "prerequisite_operations": []})
    validate_arguments(preview_name, {**preview, "prerequisite_operations": [{"op": "symbol", "id": "f", "size": "34"}]})
    for count in (33, 1023):
        validate_arguments(preview_name, {**preview, "prerequisite_operations": [{"op": "symbol", "id": "f"}] * count})
    for extra in ({"unknown": True}, {"detail": {}}, {"detail": ""}, {"detail": "a" * 4097},
                  {"ctx": {"draft": "d"}}, {"ctx": {"view": "v", "generation": "0x1"}},
                  {"prerequisite_operations": [{"op": "symbol", "id": "f"}] * 1024}):
        rejects(lambda extra=extra: validate_arguments(preview_name, {**preview, **extra}))
    reproof_name = "diffzilla_inspect_switch_storage_reproof_preview"
    require("inspect.switch_storage_reproof_preview" in METHODS and "inspect.switch_storage_reproof_preview" not in MUTATING,
            "Reproof preview was hidden or classified as a mutation")
    root = {"owner_id": "owner", "evidence_id": "evidence", "detail": "{}"}
    reproof = {"ctx": {"draft": "d", "generation": "0xffffffffffffffff"}, "roots": [root]}
    validate_arguments(reproof_name, reproof)
    validate_arguments(reproof_name, {**reproof, "ctx": {"view": "v"}, "prerequisite_operations": []})
    validate_arguments(reproof_name, {**reproof, "roots": [root] * 64})
    operation = {"op": "symbol", "id": "owner", "size": "0x22"}
    validate_arguments(reproof_name, {**reproof, "prerequisite_operations": [operation] * 1023})
    validate_arguments(reproof_name, {**reproof, "roots": [root] * 64, "prerequisite_operations": [operation] * 960})
    validate_arguments(reproof_name, {**reproof, "roots": [{**root, "detail": "a" * 4096}]})
    validate_arguments(reproof_name, {**reproof, "roots": [{**root, "detail": "\u00e9" * 2048}]})
    for extra in ({"unknown": True}, {"roots": []}, {"roots": {}}, {"roots": [root] * 65},
                  {"roots": [{"owner_id": "owner", "detail": "{}"}]},
                  {"roots": [{**root, "unknown": True}]}, {"roots": [{**root, "detail": {}}]},
                  {"roots": [{**root, "detail": ""}]}, {"roots": [{**root, "owner_id": ""}]},
                  {"roots": [{**root, "evidence_id": None}]}, {"roots": [{**root, "detail": "a" * 4097}]},
                  {"roots": [{**root, "detail": "\u00e9" * 2049}]},
                  {"ctx": {"draft": "d"}}, {"ctx": {"view": "v", "generation": "0x0"}},
                  {"prerequisite_operations": {}}, {"prerequisite_operations": [{"op": "sql"}]},
                  {"prerequisite_operations": [operation] * 1024},
                  {"roots": [root] * 64, "prerequisite_operations": [operation] * 961}):
        rejects(lambda extra=extra: validate_arguments(reproof_name, {**reproof, **extra}))
    draft = {"draft": "d", "generation": "0x0", "description": "Schema group"}
    validate_arguments("diffzilla_draft_apply", {**draft, "operations": [{"op": "symbol", "id": "s", "size": None}]})
    validate_arguments("diffzilla_draft_apply", {**draft, "operations": [{"op": "symbol", "add": True,
        "name": "_new", "binding": "external", "kind": "data", "address": "0x00000000000000401000"}]})
    for common in (True, False):
        validate_arguments("diffzilla_draft_apply", {**draft, "operations": [{"op": "contribution", "id": "c", "common": common}]})
    for operation in ({"op": "symbol", "id": "s", "rva": "0x1000"},
                      {"op": "symbol", "id": "s", "name": None},
                      {"op": "symbol", "id": "s", "size": 1.0},
                      {"op": "symbol", "id": "s", "size": True},
                      {"op": "contribution", "id": "c", "common": "true"},
                      {"op": "metadata", "family": "evidence", "id": "e", "fields": {"path": "outside"}},
                      {"op": "sql", "query": "update symbols set name='x'"}):
        rejects(lambda: validate_arguments("diffzilla_draft_apply", {**draft, "operations": [operation]}))
    rejects(lambda: validate_arguments("diffzilla_catalog_query", {"ctx": {"view": "v"}, "catalog": "type", "query": {"module": "m"}}))
    rejects(lambda: validate_arguments("diffzilla_catalog_query", {"ctx": {"view": "v"}, "catalog": "symbol", "page": {"limit": 257}}))
    rejects(lambda: validate_arguments("diffzilla_draft_apply", {**draft, "operations": [], "seed": "imports"}))
    discover = {"ctx": {"view": "v"}, "address": "0x401000"}
    validate_arguments("diffzilla_function_discover", discover)
    validate_arguments("diffzilla_function_discover", {"ctx": {"draft": "d", "generation": "0x0"},
        "address": {"address": "0x1000", "address_space": "rva"},
        "limits": {key: hex(value) for key, value in FUNCTION_LIMIT_CEILINGS.items()}})
    for key, ceiling in FUNCTION_LIMIT_CEILINGS.items():
        for value in (0, "0x0", -1, True, 1.0, ceiling + 1, hex(ceiling + 1), "18446744073709551616", None):
            rejects(lambda key=key, value=value: validate_arguments("diffzilla_function_discover",
                {**discover, "limits": {key: value}}))
    for extra in ({"proposal": {}}, {"limits": {"unknown": 1}}, {"start": "0x401000"}, {"CFG": []}):
        rejects(lambda extra=extra: validate_arguments("diffzilla_function_discover", {**discover, **extra}))
    promote = {**draft, "proposal": "p", "review": REVIEW}
    validate_arguments("diffzilla_draft_promote_function", promote)
    validate_arguments("diffzilla_draft_promote_function", {**promote, "review": {**REVIEW, "end": "0x1028",
        "size": None, "review_uncertainty": True, "detached_roots": ["0x1030"], "address_space": "rva"}})
    for field in ("start", "kind", "storage", "limits", "proposal", "CFG", "deliberate", "evidence", "reviewed"):
        rejects(lambda field=field: validate_arguments("diffzilla_draft_promote_function",
            {**promote, "review": {**REVIEW, field: True}}))
    for roots in (["0x1000"] * 2, [hex(0x1000 + index) for index in range(9)], [True], [None]):
        rejects(lambda roots=roots: validate_arguments("diffzilla_draft_promote_function",
            {**promote, "review": {**REVIEW, "detached_roots": roots}}))
    for missing in REVIEW:
        rejects(lambda missing=missing: validate_arguments("diffzilla_draft_promote_function",
            {**promote, "review": {key: value for key, value in REVIEW.items() if key != missing}}))
    for collection in COLLECTION_FIELDS:
        validate_arguments("diffzilla_function_results", {"proposal": "p", "collection": collection, "page": {"limit": "0x100"}})
    for arguments in ({"proposal": "p", "collection": "CFG"},
                      {"proposal": "p", "collection": "tables", "page": {"limit": "0x101"}},
                      {"proposal": "p", "collection": "edges", "fields": []}):
        rejects(lambda arguments=arguments: validate_arguments("diffzilla_function_results", arguments))
    summary = compact_summary("draft.promote_function", {"draft": {"draft": "d", "generation": "0x1", "undo": ["x"] * 4096},
        "definition": {"symbol_id": "s", "contribution_id": "c"},
        "operation": {"changed": True, "effects": [{"created_ids": ["x"] * 4096}]}})
    require(len(summary) < 600 and '"created_ids_count":4096' in summary and '"generation":"0x1"' in summary,
            "Promotion summary is missing compact recovery facts or duplicating evidence")
    plan_summary = compact_summary("names.plan", {"draft": {"draft": "d", "generation": "0x1"}, "needs_confirmation": True,
        "counts": {"added": "0x14"}, "warnings": ["The names list may be for another executable: " + "x" * 4096, "Note"]})
    require('"needs_confirmation":true' in plan_summary and "may be for another executable" in plan_summary
            and '"warning_count":2' in plan_summary and len(plan_summary) < 1200 and "refused" not in plan_summary,
            "The names list summary does not say that confirmation is needed: " + plan_summary)
    created = compact_summary("draft.create_modules", {"draft": {"draft": "d", "generation": "0x2"}, "changed": True,
        "counts": {"modules": "0x1", "allocations": "0x2", "symbols": "0x2", "relocations": "0x3", "left_as_numbers": "0x1",
                   "relocations_changed": "0x1"},
        "left_alone": {"total": "0x1", "entries": [{"object": "b.obj", "message": "x" * 4096}]}})
    require(all(f'"{key}":"{value}"' in created for key, value in (("modules", "0x1"), ("allocations", "0x2"),
            ("symbols", "0x2"), ("relocations", "0x3"), ("left_as_numbers", "0x1"), ("relocations_changed", "0x1")))
            and '"left_alone":{"total":"0x1"}' in created and len(created) < 600,
            "The Create module summary drops its counts or what was left alone: " + created)
    named = compact_summary("draft.apply_names", {"draft": {"draft": "d", "generation": "0x3"}, "changed": True,
        "counts": {"names": "0x2", "rebound": "0x1"}, "left_alone": {"total": "0x0", "entries": []}})
    require('"names":"0x2"' in named and '"rebound":"0x1"' in named and '"left_alone":{"total":"0x0"}' in named,
            "The Apply names summary drops its counts: " + named)
    # The count names pass only inside counts: a list under the same name in another part of a result stays out.
    elsewhere = compact_summary("names.plan", {"draft": {"draft": "d", "generation": "0x4"},
        "output": {"symbols": ["x" * 64] * 64, "names": ["y" * 64] * 64, "digest": "z"},
        "source": {"modules": ["w" * 64] * 64}, "counts": {"symbols": "0x2"}})
    require('"symbols":"0x2"' in elsewhere and '"digest":"z"' in elsewhere and "xxxx" not in elsewhere
            and "yyyy" not in elsewhere and "wwww" not in elsewhere and len(elsewhere) < 600,
            "The summary copies count names from outside counts: " + elsewhere)
    for url in ("http://example.com:1234/mcp", "http://0.0.0.0:1234/mcp", "http://127.0.0.1:1234/other",
                "http://user@127.0.0.1:1234/mcp", "http://127.0.0.1:1234/mcp?token=bad", "https://127.0.0.1:1234/mcp"):
        rejects(lambda: validate_url(url))
    rejects(lambda: validate_loopback("0.0.0.0", 1234))


async def schema_exposure_checks():
    # Exercise the real callbacks without a lifespan, native backend or mapping mutations.
    server = make_server(None, "unused")
    catalog = await server.get_request_handler("tools/list").handler(None, None)
    require(len(catalog.tools) == len(SPECS), "Compatible catalog lost a tool")
    changed = set()
    for advertised, spec in zip(catalog.tools, SPECS):
        schema = advertised.input_schema
        StrictValidator.check_schema(schema)
        require(advertised.name == spec.name and schema == spec.input_schema, "Catalog differs from compatible schemas")
        require(schema["type"] == "object" and schema["additionalProperties"] is False
            and not {"oneOf", "anyOf", "allOf"} & schema.keys(), "Tool input root is not client-compatible")
        if schema != spec.schema:
            changed.add(spec.method)
            require({**schema, "oneOf": spec.schema["oneOf"]} == spec.schema, "Exposure changed non-conditional fields")
    require(changed == {"draft.apply", "job.start", "catalog.query", "operation.abandon_unknown"}, "Unexpected schema exposure changes")
    resource = await server.get_request_handler("resources/read").handler(None,
        mcp_types.ReadResourceRequestParams(uri="diffzilla://schema/tools"))
    require(json.loads(resource.contents[0].text) == {spec.name: spec.schema for spec in SPECS},
            "Schema resource lost authoritative conditional constraints")

    draft = {"draft": "d", "generation": "0x0", "description": "Schema-only check"}
    operation = {"operations": [{"op": "symbol", "id": "s", "size": None}]}
    definition = {"definition": {"kind": "data", "binding": "local", "start": "0x401000", "end": "0x401004",
        "module": "m", "section": "s", "name": "_data", "storage": "data"}}
    cases = [("draft.apply", {**draft, **variant}, True) for variant in (operation, definition, {"seed": "imports"})]
    cases += [("draft.apply", {**draft, **variant}, False) for variant in (
        {}, {**operation, **definition}, {**operation, "seed": "imports"}, {"operations": []},
        {"seed": "other"}, {**operation, "unknown": True})]
    job = {"snapshot": "s"}
    cases += [("job.start", {**job, **variant}, True) for variant in (
        {"kind": "scan", "scope": {"module_id": "m"}}, {"kind": "check"},
        {"kind": "export", "output": "D:/fixture/export"}, {"kind": "repack", "output": "D:/fixture/repack"},
        {"kind": "export-resources", "output": "D:/fixture/resources"})]
    cases += [("job.start", {**job, **variant}, False) for variant in (
        {"kind": "scan"}, {"kind": "check", "output": "D:/fixture/check"}, {"kind": "export"}, {"kind": "repack"}, {"kind": "export-resources"},
        {"kind": "export-resources", "output": "D:/fixture/resources", "module_id": "m"},
        {"kind": "check", "scope": {"module_id": "m"}},
        {"kind": "export", "output": "relative"}, {"kind": "shell"})]
    ctx = {"ctx": {"view": "v"}}
    cases += [("catalog.query", {**ctx, "catalog": "symbol", "query": {"unassigned": True}}, True),
              ("catalog.query", {**ctx, "catalog": "metadata", "query": {"family": "sources"}}, True),
              ("catalog.query", {**ctx, "catalog": "metadata"}, False),
              ("catalog.query", {**ctx, "catalog": "type", "query": {"module": "m"}}, False)]


    class NoDispatch:
        async def call(self, *args):
            raise AssertionError("Invalid arguments reached native dispatch")

    for method, arguments, valid in cases:
        name = "diffzilla_" + method.replace(".", "_")
        spec = TOOLS[name]
        require(StrictValidator(spec.schema, format_checker=FORMATS).is_valid(arguments) == valid,
                "Original variant constraint changed: " + method + repr(arguments))
        if valid:
            require(StrictValidator(spec.input_schema, format_checker=FORMATS).is_valid(arguments),
                    "Compatible exposure rejects valid original arguments")
            validate_arguments(name, arguments)
        else:
            rejects(lambda: validate_arguments(name, arguments))
            reply = await server.get_request_handler("tools/call").handler(SimpleNamespace(lifespan_context=NoDispatch()),
                mcp_types.CallToolRequestParams(name=name, arguments=arguments))
            require(reply.is_error and reply.structured_content["error"]["code"] == "invalid_arguments",
                    "Invalid variant bypassed authoritative validation")


async def security_checks(host):
    discover = {"jsonrpc": "2.0", "id": "security", "method": "server/discover", "params": {}}
    base = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    async with httpx2.AsyncClient(trust_env=False, timeout=10) as http:
        for auth in (None, "Bearer wrong-token"):
            headers = dict(base)
            if auth:
                headers["Authorization"] = auth
            response = await http.post(host.url, headers=headers, json=discover)
            require(response.status_code == 401, "Missing/invalid token was accepted")
        headers = {**base, "Authorization": "Bearer " + TOKEN, "Origin": "http://evil.example"}
        require((await http.post(host.url, headers=headers, json=discover)).status_code == 403, "External Origin was accepted")
        headers = {**base, "Authorization": "Bearer " + TOKEN, "Host": "evil.example"}
        require((await http.post(host.url, headers=headers, json=discover)).status_code == 421, "Rebound Host was accepted")


async def shared_workflow(backend, cli, work):
    image_data = source_image()
    image_path = work / "image.exe"
    image_path.write_bytes(image_data)
    project = work / "project"
    project_fixture(project, image_data)
    write_csv(project / "symbols/idrange-00000000-100000000.csv", HEADERS["symbols"], [
        [f"large-{index:04}", f"_large_{index:04}", "", "", "", "external", "data", "", "", "", ""]
        for index in range(3000)])
    host = await Host(backend, work).start()
    try:
        await security_checks(host)
        async with AsyncExitStack() as stack:
            current = await stack.enter_async_context(http_client(host.url, "2026-07-28"))
            legacy = await stack.enter_async_context(http_client(host.url, "legacy"))
            bridge = await stack.enter_async_context(stdio_bridge(host.url))
            require(current.protocol_version == "2026-07-28" and legacy.protocol_version == "2025-11-25",
                    "Actual SDK current/legacy protocols were not negotiated")
            tools = await current.list_tools(cache_mode="bypass")
            bridged_tools = await bridge.list_tools(cache_mode="bypass")
            require([tool.model_dump(by_alias=True) for tool in tools.tools]
                == [tool.model_dump(by_alias=True) for tool in bridged_tools.tools], "Bridge changed advertised tool schemas")
            require(len(tools.tools) == len(SPECS), "Actual SDK tools/list lost a native method")
            legacy_tools = await legacy.list_tools(cache_mode="bypass")
            require([tool.model_dump(by_alias=True) for tool in tools.tools]
                == [tool.model_dump(by_alias=True) for tool in legacy_tools.tools], "Legacy HTTP changed schemas/hints")
            for advertised, spec in zip(tools.tools, SPECS):
                require(advertised.name == spec.name and advertised.input_schema == spec.input_schema,
                        "Actual SDK tools/list diverges from the closed Python schemas")
                require(advertised.annotations.read_only_hint == (not spec.mutating)
                    and advertised.annotations.destructive_hint == spec.mutating
                    and advertised.annotations.idempotent_hint is False and advertised.annotations.open_world_hint is False,
                    "Actual SDK mutation/read hints changed")
            native_methods = await call(current, "service.capabilities")
            require(set(native_methods["methods"]) == METHODS, "MCP schemas differ from the compiled native method roster")
            resources = await bridge.list_resources(cache_mode="bypass")
            require(any(resource.uri == "diffzilla://schema/tools" for resource in resources.resources), "Bridge omitted schema resource")
            require((await bridge.read_resource("diffzilla://help/workflow")).contents[0].text.startswith("Open an allowed project"),
                    "Official resource forwarding changed")
            opened_a = await call(current, "project.open", {"path": str(project), "image": str(image_path)})
            opened_b = await call(bridge, "project.open", {"path": str(project), "image": str(image_path)})
            require(opened_a["project"] != opened_b["project"] and opened_a["snapshot"]["digest"] == opened_b["snapshot"]["digest"],
                    "Two clients did not obtain independent handles to one native project")
            competitor = Backend(BackendConfig(backend, (work,), (work,), (work,)))
            await competitor.start()
            try:
                try:
                    await competitor.call("project.open", {"path": str(project)})
                except NativeError as error:
                    require(error.payload()["code"] == "project_busy", "A second native host failed for the wrong reason")
                else:
                    raise AssertionError("A second native host claimed the shared lease")
            finally:
                await competitor.close()
            view_a = (await call(current, "view.open", {"snapshot": opened_a["snapshot"]["snapshot"]}))["view"]
            draft_a = await call(current, "draft.begin", {"snapshot": opened_a["snapshot"]["snapshot"]})
            draft_b = await call(bridge, "draft.begin", {"snapshot": opened_b["snapshot"]["snapshot"]})
            preview = await call(current, "inspect.switch_storage_preview", {
                "ctx": {"draft": draft_a["draft"], "generation": draft_a["generation"]},
                "owner_id": "s-entry", "detail": "{}"})
            require(not preview["ready"] and preview["refusals"]
                and (await call(current, "draft.info", {"draft": draft_a["draft"]})) == draft_a,
                "Read-only MCP preview changed history or returned a fabricated proof")
            reproof_args = {"ctx": {"draft": draft_b["draft"], "generation": draft_b["generation"]},
                            "roots": [{"owner_id": "s-entry", "evidence_id": "missing-proof", "detail": "{}"}],
                            "prerequisite_operations": []}
            bridged_reproof = next(tool for tool in bridged_tools.tools
                                   if tool.name == "diffzilla_inspect_switch_storage_reproof_preview")
            require(bridged_reproof.input_schema == TOOLS[bridged_reproof.name].schema
                    and bridged_reproof.annotations.read_only_hint and not bridged_reproof.annotations.destructive_hint
                    and len(bridged_tools.tools) == 64,
                    "Fresh bridge omitted the closed readonly reproof schema or 61-tool catalog")
            reproof = await call(bridge, "inspect.switch_storage_reproof_preview", reproof_args)
            require(not reproof["ready"] and reproof["refusals"] and reproof["updates"] == []
                    and reproof["candidate_digest"] == "" and reproof["source_handle"] == draft_b["draft"]
                    and (await call(bridge, "draft.info", {"draft": draft_b["draft"]})) == draft_b
                    and native_methods["switch_storage_reproof_version"] == 3 and native_methods["package_revision"] == 2,
                    "Bridge reproof forwarding lost exact identity/read-only behavior or changed package revision")
            require(native_methods["native_schema_versions"] == [1, 2, 3]
                and native_methods["supported_required_features"]["function-owned-switch-storage"] == 2,
                "Native v2 compatibility capabilities are missing")
            changed_a = await call(current, "draft.apply", {"draft": draft_a["draft"], "generation": draft_a["generation"],
                "operations": [{"op": "symbol", "id": "s-array", "name": "_array_http"}], "description": "HTTP edit"})
            changed_b = await call(bridge, "draft.apply", {"draft": draft_b["draft"], "generation": draft_b["generation"],
                "operations": [{"op": "symbol", "id": "s-next", "name": "_next_bridge"}], "description": "Bridge edit"})
            for client, opened, changed, opid in ((current, opened_a, changed_a, "http-first"),
                                                   (bridge, opened_b, changed_b, "bridge-second")):
                draft = changed["draft"]
                committed = await call(client, "draft.commit", {"project": opened["project"], "draft": draft["draft"],
                    "generation": draft["generation"], "operation_id": opid, "description": "Shared SDK publication"})
                require(committed["status"] == "committed", "Independent edit did not persist")
                require((await call(client, "operation.status", {"project": opened["project"], "operation_id": opid}))["status"]
                    == "committed", "Durable operation status changed")
            page = await call(legacy, "catalog.query", {"ctx": {"view": view_a}, "catalog": "symbol", "page": {"limit": 2}})
            require(len(page["entries"]) == 2 and page["next_offset"] is not None, "Legacy SDK catalog paging was not bounded")
            require(next(row for row in page["entries"] if row["id"] == "s-entry")["name"] == "_entry", "Pinned view changed unexpectedly")
            seen = set()
            offset = "0x0"
            while True:
                large = await call(current, "catalog.query", {"ctx": {"view": view_a}, "catalog": "symbol",
                    "page": {"limit": 256, "offset": offset}})
                require(int(large["total"], 0) == 3006 and len(large["entries"]) <= 256, "Large catalog was capped or unbounded")
                for row in large["entries"]:
                    require(row["id"] not in seen, "Large paging repeated a record")
                    seen.add(row["id"])
                if large["next_offset"] is None:
                    break
                offset = large["next_offset"]
            require(len(seen) == 3006, "Large catalog paging omitted records")
            await call(current, "image.read", {"ctx": {"view": view_a}, "address": "0x401000", "size": 16})
            await call(current, "inspect.reference", {"ctx": {"view": view_a}, "id": "r-array-end"})
            await call(current, "listing.page", {"ctx": {"view": view_a}, "address": "0x401000", "limit": 4})
            latest = await call(current, "project.pin", {"project": opened_a["project"]})
            conflict_a = await call(current, "draft.begin", {"snapshot": latest["snapshot"]})
            conflict_b = await call(bridge, "draft.begin", {"snapshot": latest["snapshot"]})
            ca = await call(current, "draft.apply", {"draft": conflict_a["draft"], "generation": conflict_a["generation"],
                "operations": [{"op": "symbol", "id": "s-array", "name": "_winner"}], "description": "Winning edit"})
            cb = await call(bridge, "draft.apply", {"draft": conflict_b["draft"], "generation": conflict_b["generation"],
                "operations": [{"op": "symbol", "id": "s-array", "name": "_loser"}], "description": "Conflicting edit"})
            winner = ca["draft"]
            await call(current, "draft.commit", {"project": opened_a["project"], "draft": winner["draft"],
                "generation": winner["generation"], "operation_id": "winner", "description": "Winning publication"})
            loser = cb["draft"]
            await call(bridge, "draft.commit", {"project": opened_b["project"], "draft": loser["draft"],
                "generation": loser["generation"], "operation_id": "loser", "description": "Conflicting publication"}, "conflict")
            preserved = await call(bridge, "draft.info", {"draft": loser["draft"]})
            require(preserved["dirty"] and preserved["generation"] == loser["generation"], "Conflict discarded or changed the draft")
            await call(bridge, "project.open", {"path": str(work.parent / "outside-project")}, "invalid_path")
            bad = await current.call_tool("diffzilla_catalog_query", {"ctx": {"view": view_a}, "catalog": "symbol", "page": {"limit": 257}})
            require(bad.is_error and not bad.structured_content["ok"], "Advertised schema validation was not enforced")
            pending = asyncio.create_task(current.call_tool("diffzilla_catalog_query", {"ctx": {"view": view_a}, "catalog": "symbol"}))
            pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)
            await call(legacy, "service.capabilities")
            require(len(host.native_pids) == 1, "HTTP/stdio clients created more than one shared native child")
        async with http_client(host.url) as client:
            await call(client, "service.capabilities")
            seeded_image = work / "imports.exe"
            seeded_image.write_bytes(import_image())
            created = await call(client, "project.create", {"path": str(work / "seeded"), "image": str(seeded_image), "name": "Seeded SDK"})
            seeded = await call(client, "draft.begin", {"snapshot": created["snapshot"]["snapshot"]})
            applied = await call(client, "draft.apply", {"draft": seeded["draft"], "generation": seeded["generation"], "seed": "imports", "description": "Seed imports"})
            require(int(applied["seed"]["symbols"], 0) > 0, "Imports seed mutation did not use native analysis")
            committed = await call(client, "draft.commit", {"project": created["project"], "draft": applied["draft"]["draft"],
                "generation": applied["draft"]["generation"], "operation_id": "seeded-imports", "description": "Publish imports"})
            require(committed["status"] == "committed", "Seed group was not published")
    finally:
        await host.close()
    symbols = [row for file in (project / "symbols").glob("*.csv") for row in read_rows(file)]
    require(next(row for row in symbols if row["id"] == "s-array")["name"] == "_winner"
        and next(row for row in symbols if row["id"] == "s-next")["name"] == "_next_bridge", "Shared persisted edits were lost")
    invoke(cli, "check", project, "--module", MODULE, "--image", image_path)
    invoke(cli, "check", work / "seeded", "--image", work / "imports.exe")


JOB_TERMINAL = {"completed", "failed", "cancelled", "interrupted", "unknown"}


def artifact_files(directory):
    return {file.relative_to(directory).as_posix(): file.read_bytes()
            for file in directory.rglob("*") if file.is_file() and ".local" not in file.relative_to(directory).parts}


async def wait_job(client, started, expected="completed"):
    deadline = asyncio.get_running_loop().time() + 60
    while asyncio.get_running_loop().time() < deadline:
        status = await call(client, "job.status", {"job": started["job"]})
        require(status["input_digest"] == started["input_digest"], "Job input digest changed while running")
        if status["state"] in JOB_TERMINAL:
            if expected is not None:
                require(status["state"] == expected, "Unexpected job outcome: " + repr(status))
            return status
        await asyncio.sleep(0.01)
    raise AssertionError("Job did not reach a terminal outcome")


async def job_rows(client, job, limit=2):
    offset = "0x0"
    entries = []
    total = None
    while True:
        page = await call(client, "job.results", {"job": job, "page": {"offset": offset, "limit": limit}})
        if total is None:
            total = int(page["total"], 0)
        require(int(page["total"], 0) == total and len(page["entries"]) <= limit, "Job page total or bound changed")
        require(int(page["offset"], 0) == len(entries), "Job page offset skipped or repeated rows")
        entries.extend(page["entries"])
        if page["next_offset"] is None:
            break
        require(int(page["next_offset"], 0) == len(entries), "Job continuation offset changed")
        offset = page["next_offset"]
    require(len(entries) == total, "Job paging omitted results")
    return entries


def verify_package(project, package, image):
    report, object_path = export_verifier.verify(project, package, image, MODULE)
    require(report["status"] == "passed" and report["verification_scope"] == "native", "Independent package verification failed")
    require("raw_coff_layout" in report["checks"] and "all_relocation_types_targets_addends" in report["checks"],
            "Independent verification omitted COFF/binding checks")
    return report, object_path


async def jobs_workflow(backend, cli, work):
    root = work / "jobs"
    root.mkdir()
    image = root / "image.exe"
    image_data = source_image()
    image.write_bytes(image_data)
    project = root / "project"
    project_fixture(project, image_data)
    baseline = root / "baseline"
    shutil.copytree(project, baseline)
    before = artifact_files(baseline)
    host = await Host(backend, work).start()
    try:
        async with AsyncExitStack() as stack:
            current = await stack.enter_async_context(http_client(host.url, "2026-07-28"))
            legacy = await stack.enter_async_context(http_client(host.url, "legacy"))
            bridge = await stack.enter_async_context(stdio_bridge(host.url))
            opened = await call(current, "project.open", {"path": str(project), "image": str(image)})
            pinned = opened["snapshot"]
            snapshot = pinned["snapshot"]
            view = (await call(current, "view.open", {"snapshot": snapshot}))["view"]
            found = await call(current, "catalog.query", {"ctx": {"view": view}, "catalog": "symbol",
                "query": {"id": "s-next"}})
            require(found["entries"][0]["name"] == "_next", "Job workflow did not query the original symbol")
            gaps = await call(legacy, "catalog.query", {"ctx": {"view": view}, "catalog": "gap",
                "query": {"section": "l-data", "conflict": False}, "page": {"limit": 1}})
            require(len(gaps["entries"]) <= 1 and int(gaps["total"], 0) >= 1, "Gap catalog scope/page failed")
            edit = await call(current, "draft.begin", {"snapshot": snapshot})
            changed = await call(current, "draft.apply", {"draft": edit["draft"], "generation": edit["generation"],
                "operations": [{"op": "symbol", "id": "s-next", "name": "_next_jobs"}], "description": "Edit before job check"})
            edit = changed["draft"]
            await call(current, "draft.check", {"draft": edit["draft"], "generation": edit["generation"], "module_id": MODULE})
            check = await call(legacy, "job.start", {"kind": "check", "snapshot": snapshot, "module_id": MODULE})
            checked = await wait_job(legacy, check)
            require(checked["input_digest"] == pinned["digest"], "Check job read an unsaved draft instead of its snapshot")
            diagnostics = await job_rows(legacy, check["job"])
            require(all(row["kind"] == "diagnostic" and row["value"]["severity"] != "error" for row in diagnostics),
                    "Pinned module check unexpectedly failed")
            first_output, second_output = root / "export-pinned-one", root / "export-pinned-two"
            first = await call(bridge, "job.start", {"kind": "export", "snapshot": snapshot,
                "module_id": MODULE, "output": str(first_output)})
            committed = await call(current, "draft.commit", {"project": opened["project"], "draft": edit["draft"],
                "generation": edit["generation"], "operation_id": "jobs-edit", "description": "Publish later than pinned export"})
            require(committed["status"] == "committed", "Job workflow edit did not publish")
            completed = await wait_job(bridge, first)
            require(completed["input_digest"] == pinned["digest"] and completed["publication"] == "published",
                    "Pinned export mixed newer edits or lost publication state")
            first_report, first_object = verify_package(baseline, first_output, image)
            second = await call(legacy, "job.start", {"kind": "export", "snapshot": snapshot,
                "module_id": MODULE, "output": str(second_output)})
            await wait_job(legacy, second)
            second_report, _ = verify_package(baseline, second_output, image)
            require(artifact_files(first_output) == artifact_files(second_output)
                and first_report["export_id"] == second_report["export_id"], "Repeated pinned exports were not byte-identical")
            latest_output = root / "export-current"
            latest = await call(current, "job.start", {"kind": "export", "snapshot": committed["snapshot"]["snapshot"],
                "module_id": MODULE, "output": str(latest_output)})
            latest_status = await wait_job(current, latest)
            latest_report, _ = verify_package(project, latest_output, image)
            require(latest_status["input_digest"] == committed["after_digest"]
                and latest_report["object_sha256"] != first_report["object_sha256"], "Latest export did not use the committed symbol rename")
            rows = await job_rows(bridge, first["job"], limit=1)
            require(any(row["kind"] == "export_unit" and row["value"]["module_id"] == MODULE
                and row["value"]["status"] == "exported" for row in rows), "Export job omitted its owned module outcome")
            require(any(row["kind"] == "artifact" for row in rows), "Export job omitted its published artifact records")
            for row in rows:
                if row["kind"] == "artifact":
                    artifact = Path(row["value"]["path"])
                    require(artifact.is_file() and artifact.resolve().is_relative_to(first_output.resolve())
                        and row["value"]["kind"] == "file", "Job reported a missing/non-file artifact or an outside path")
                    contents = artifact.read_bytes()
                    require(hashlib.sha256(contents).hexdigest() == row["value"]["sha256"]
                        and len(contents) == int(row["value"]["bytes"], 0), "Job artifact hash/size differs from its file")
            await call(current, "job.start", {"kind": "export", "snapshot": snapshot,
                "output": str(work.parent / "outside-job-export")}, "invalid_path")
            await call(current, "job.start", {"kind": "export", "snapshot": snapshot,
                "output": str(first_output)}, "invalid_path")
            await call(current, "job.start", {"kind": "repack", "snapshot": snapshot,
                "output": str(project)}, "invalid_path")
            cancelled = await call(legacy, "job.cancel", {"job": first["job"]})
            require(cancelled["state"] == "completed" and cancelled["publication"] == "published",
                    "Cancel relabeled a completed publication as rolled back")
            reverse = await call(bridge, "history.reverse", {"project": opened["project"], "receipt_id": committed["receipt_id"],
                "description": "Prepare guarded reversal"})
            restored_symbol = await call(bridge, "inspect.symbol", {"ctx": {"draft": reverse["draft"], "generation": reverse["generation"]}, "id": "s-next"})
            require(restored_symbol["symbol"]["name"] == "_next", "Guarded reversal draft did not restore original symbol facts")
            restored = await call(bridge, "draft.commit", {"project": opened["project"], "draft": reverse["draft"],
                "generation": reverse["generation"], "operation_id": "jobs-reverse", "description": "Publish guarded reversal"})
            require(restored["status"] == "committed" and artifact_files(project) == before,
                    "Reversal did not restore the exact original metadata")
            await call(current, "history.reverse", {"project": opened["project"], "receipt_id": committed["receipt_id"],
                "description": "Refuse old after-state"}, "conflict")
            repacked = root / "repacked"
            repack = await call(legacy, "job.start", {"kind": "repack", "snapshot": snapshot, "output": str(repacked)})
            repack_status = await wait_job(legacy, repack)
            require(repack_status["publication"] == "published" and repack_status["input_digest"] == pinned["digest"],
                    "Repack lost its captured input or failed publication")
            invoke(cli, "check", repacked, "--module", MODULE, "--image", image)
            repacked_project = await call(bridge, "project.open", {"path": str(repacked), "image": str(image)})
            repacked_output = root / "export-repacked"
            repacked_export = await call(bridge, "job.start", {"kind": "export",
                "snapshot": repacked_project["snapshot"]["snapshot"], "module_id": MODULE, "output": str(repacked_output)})
            await wait_job(bridge, repacked_export)
            _, repacked_object = verify_package(repacked, repacked_output, image)
            require(repacked_object.read_bytes() == first_object.read_bytes(), "Repacking changed the module's native COFF semantics")
            cancel_output = root / "cancel-repack"
            cancel_job = await call(current, "job.start", {"kind": "repack", "snapshot": snapshot, "output": str(cancel_output)})
            await call(bridge, "job.cancel", {"job": cancel_job["job"]})
            cancel_status = await wait_job(current, cancel_job, expected=None)
            require(cancel_status["state"] in {"completed", "cancelled"}, "Cancellation produced an unexpected terminal state")
            if cancel_status["state"] == "cancelled":
                require(not cancel_output.exists(), "Cancelled pre-publication job left a destination")
            else:
                require(cancel_status["publication"] == "published" and (cancel_output / "project.toml").is_file(),
                        "A completed cancellation race lost its actual published outcome")
            lifetime_pin = await call(current, "project.pin", {"project": opened["project"]})
            lifetime_output = root / "export-after-snapshot-close"
            lifetime_job = await call(current, "job.start", {"kind": "export", "snapshot": lifetime_pin["snapshot"],
                "module_id": MODULE, "output": str(lifetime_output)})
            await call(bridge, "snapshot.close", {"snapshot": lifetime_pin["snapshot"]})
            lifetime_status = await wait_job(legacy, lifetime_job)
            require(lifetime_status["input_digest"] == lifetime_pin["digest"], "Closing the client snapshot lost captured job ownership")
            verify_package(project, lifetime_output, image)
            listed = await call(bridge, "job.list", {"project": opened["project"], "page": {"limit": 1}})
            require(len(listed["entries"]) == 1 and listed["next_offset"] is not None, "Job discovery was not paged")
            retained = artifact_files(first_output)
            await call(current, "job.close", {"job": first["job"]})
            require(artifact_files(first_output) == retained, "Closing a job deleted its published package")
            require(len(host.native_pids) == 1, "Job tools started an extra native backend")
    finally:
        await host.close()


async def scan_job_workflow(backend, work):
    root = work / "scan-jobs"
    root.mkdir()
    image_data = bytearray(source_image())
    struct.pack_into("<I", image_data, 0x448, 0x40200c)
    struct.pack_into("<I", image_data, 0x44c, 0x402004)
    image_data[0x220:0x226] = b"\xb8\x0c\x20\x40\x00\xc3"
    image = root / "scan.exe"
    image.write_bytes(image_data)
    project = root / "project"
    project_fixture(project, image_data)
    write_csv(project / "relocs/00002000-00003000.csv", HEADERS["relocs"],
              [["r-manual-unresolved", "c-next", "0x204c", "dir32", "s-next", "0x0", "0x2040", "accepted", ""]])
    write_csv(project / "symbols/00001000-00002000.csv", HEADERS["symbols"],
        [["s-entry", "_entry", "", "c-text", "0x1000", "external", "function", "0x30", "", "", ""],
         ["s-probe", "_scan_probe", "", "c-text", "0x1020", "external", "function", "0x6", "", "", ""]])
    project_format.relist(project)
    before = artifact_files(project)
    host = await Host(backend, work).start()
    try:
        async with AsyncExitStack() as stack:
            current = await stack.enter_async_context(http_client(host.url, "2026-07-28"))
            legacy = await stack.enter_async_context(http_client(host.url, "legacy"))
            bridge = await stack.enter_async_context(stdio_bridge(host.url))
            opened = await call(current, "project.open", {"path": str(project), "image": str(image)})
            snapshot = opened["snapshot"]["snapshot"]
            view = (await call(current, "view.open", {"snapshot": snapshot}))["view"]
            original = await call(current, "catalog.query", {"ctx": {"view": view}, "catalog": "ref", "page": {"limit": 256}})
            old_references = {row["reference"]["id"]: row["reference"] for row in original["entries"]}
            require(len(old_references) == 9, "Scan fixture lost relocations/struck-out/manual relocations records")
            scan = await call(bridge, "job.start", {"kind": "scan", "snapshot": snapshot, "scope": {"module_id": MODULE}})
            status = await wait_job(bridge, scan)
            require(status["scan_applicable"] and int(status["summary"]["scan"]["added"], 0) >= 1,
                    "Native scan did not produce reviewable proposals")
            proposals = await job_rows(legacy, scan["job"], limit=1)
            proposed = [row["value"] for row in proposals if row["kind"] == "reference" and row["value"]["source"] == "0x1021"]
            require(len(proposed) == 1 and proposed[0]["state"] == "accepted" and proposed[0]["observed_target"] == "0x200c",
                    "Expected bounded native code relocation was not returned")
            require(artifact_files(project) == before, "Scan job wrote canonical metadata before explicit application")
            dirty = await call(current, "draft.begin", {"snapshot": snapshot})
            changed = await call(current, "draft.apply", {"draft": dirty["draft"], "generation": dirty["generation"],
                "operations": [{"op": "symbol", "id": "s-array", "name": "_dirty_scan"}], "description": "Dirty scan input"})
            dirty = changed["draft"]
            await call(current, "job.apply_scan", {"job": scan["job"], "draft": dirty["draft"],
                "generation": dirty["generation"], "description": "Refuse dirty proposal application"}, "conflict")
            clean = await call(bridge, "draft.begin", {"snapshot": snapshot})
            applied = await call(bridge, "job.apply_scan", {"job": scan["job"], "draft": clean["draft"],
                "generation": clean["generation"], "description": "Apply reviewed scan proposals"})
            clean = applied["draft"]
            require(clean["dirty"] and len(clean["undo"]) == 1 and applied["operation"]["changed"],
                    "Proposal application was not one native draft history group")
            updated = await call(bridge, "catalog.query", {"ctx": {"draft": clean["draft"], "generation": clean["generation"]},
                "catalog": "ref", "page": {"limit": 256}})
            new_references = {row["reference"]["id"]: row["reference"] for row in updated["entries"]}
            require(all(new_references[identity] == reference for identity, reference in old_references.items()),
                    "Scan application changed saved relocations/struck-out/manual relocations knowledge")
            require(proposed[0]["id"] in new_references, "Reviewed proposal ID changed on native application")
            require(artifact_files(project) == before, "Uncommitted scan application changed canonical files")
            await call(legacy, "draft.discard", {"draft": clean["draft"], "generation": clean["generation"]})
            await call(current, "draft.discard", {"draft": dirty["draft"], "generation": dirty["generation"]})
            closed = await call(bridge, "job.close", {"job": scan["job"]})
            require(closed["closed"] and artifact_files(project) == before, "Closing proposals altered mapping files")
            require(len(host.native_pids) == 1, "Scan/apply tools spawned an extra native child")
    finally:
        await host.close()


async def function_rows(client, info, collection, limit=1):
    entries, offset = [], "0x0"
    while True:
        arguments = {"proposal": info["proposal"], "collection": collection, "page": {"offset": offset, "limit": limit}}
        page = await call(client, "function.results", arguments)
        require(page == await call(client, "function.results", arguments), "Immutable function page was single-use or unstable")
        evidence_checks(info, collection, page, limit)
        require(int(page["offset"], 0) == len(entries), "Function page skipped/repeated evidence")
        entries.extend(page["entries"])
        if page["next_offset"] is None:
            break
        offset = page["next_offset"]
    require(len(entries) == int(info["counts"][collection], 0), "Function paging omitted native evidence")
    empty = await call(client, "function.results", {"proposal": info["proposal"], "collection": collection,
        "page": {"offset": info["counts"][collection], "limit": 1}})
    require(empty["entries"] == [] and empty["next_offset"] is None, "Offset equal to total is not a valid empty page")
    return entries


async def function_workflow(backend, work):
    root = work / "functions"
    root.mkdir()
    image_data = switch_image()
    image = root / "switch.exe"
    image.write_bytes(image_data)
    project = root / "project"
    switch_project(project, image_data)
    foreign_project = root / "foreign"
    switch_project(foreign_project, image_data)
    before = artifact_files(project)
    host = await Host(backend, work).start()
    try:
        async with AsyncExitStack() as stack:
            current = await stack.enter_async_context(http_client(host.url, "2026-07-28"))
            legacy = await stack.enter_async_context(http_client(host.url, "legacy"))
            bridge = await stack.enter_async_context(stdio_bridge(host.url))
            opened = await call(current, "project.open", {"path": str(project), "image": str(image)})
            other = await call(bridge, "project.open", {"path": str(project), "image": str(image)})
            snapshot = opened["snapshot"]["snapshot"]
            ctx = {"view": (await call(current, "view.open", {"snapshot": snapshot}))["view"]}
            draft = await call(bridge, "draft.begin", {"snapshot": snapshot})
            sweep = await call(legacy, "listing.sweep", {"ctx": ctx, "address": "0x401000"})
            info_before = await call(bridge, "draft.info", {"draft": draft["draft"]})
            # Ignore the tool reply and recover the only retained handle through another client's alias.
            await current.call_tool("diffzilla_function_discover", {"ctx": ctx, "address": "0x401000"})
            listed = await call(bridge, "function.list", {"project": other["project"], "page": {"limit": 1}})
            require(int(listed["total"], 0) == 1 and len(listed["entries"]) == 1, "Lost discovery reply could not be recovered")
            proposal = listed["entries"][0]
            info_checks(proposal, image_data)
            require(await call(bridge, "draft.info", {"draft": draft["draft"]}) == info_before
                and artifact_files(project) == before, "Discovery altered draft/canonical metadata")
            require(await call(legacy, "listing.sweep", {"ctx": ctx, "address": "0x401000"}) == sweep,
                    "Function discovery changed legacy linear sweep")
            rows = {collection: await function_rows((legacy, bridge, current)[index % 3], proposal, collection)
                    for index, collection in enumerate(COLLECTION_FIELDS)}
            switch_evidence(rows)
            await call(current, "function.results", {"proposal": proposal["proposal"], "collection": "tables",
                "page": {"offset": 2}}, "limit_exceeded")
            for method, arguments in (
                    ("function.discover", {"ctx": ctx, "address": "0x401000", "limits": {"bytes": "0x0"}}),
                    ("function.results", {"proposal": proposal["proposal"], "collection": "tables", "page": {"limit": 257}}),
                    ("draft.promote_function", {"draft": draft["draft"], "generation": draft["generation"],
                        "proposal": proposal["proposal"], "description": "Fabricated facts", "review": {**REVIEW, "start": "0x401000"}}),
                    ("draft.promote_function", {"draft": draft["draft"], "generation": draft["generation"],
                        "proposal": proposal["proposal"], "description": "Fabricated proposal", "review": REVIEW,
                        "evidence": rows})):
                await call(current, method, arguments, "invalid_arguments")
            require(await call(bridge, "draft.info", {"draft": draft["draft"]}) == info_before,
                    "Rejected fabricated review changed draft/history")
            foreign = await call(current, "project.open", {"path": str(foreign_project), "image": str(image)})
            foreign_draft = await call(current, "draft.begin", {"snapshot": foreign["snapshot"]["snapshot"]})
            await call(current, "draft.promote_function", {"draft": foreign_draft["draft"], "generation": foreign_draft["generation"],
                "proposal": proposal["proposal"], "description": "Foreign coordinator", "review": REVIEW}, "invalid_handle")
            await call(current, "draft.discard", {"draft": foreign_draft["draft"], "generation": foreign_draft["generation"]})
            stale = await call(current, "draft.begin", {"snapshot": snapshot})
            dirty = await call(current, "draft.apply", {"draft": stale["draft"], "generation": stale["generation"],
                "description": "Dirty discovery input", "operations": [{"op": "module", "id": MODULE, "name": "dirty"}]})
            stale = dirty["draft"]
            captured = await call(current, "function.discover", {"ctx": {"draft": stale["draft"], "generation": stale["generation"]},
                "address": "0x1000", "address_space": "rva"})
            info_checks(captured, image_data, "draft")
            require(captured["input_digest"] != captured["base_digest"] and captured["source_generation"] == stale["generation"],
                    "Dirty discovery used only its saved base digest")
            undone = await call(current, "draft.undo", {"draft": stale["draft"], "generation": stale["generation"]})
            redone = await call(current, "draft.redo", {"draft": undone["draft"], "generation": undone["generation"]})
            await call(current, "draft.promote_function", {"draft": redone["draft"], "generation": redone["generation"],
                "proposal": captured["proposal"], "description": "Reject stale capture", "review": REVIEW}, "stale_generation")
            await function_rows(legacy, captured, "table_destinations")
            await call(current, "draft.discard", {"draft": redone["draft"], "generation": redone["generation"]})
            await function_rows(bridge, captured, "tables")
            await call(bridge, "function.close", {"proposal": captured["proposal"]})
            await call(current, "function.results", {"proposal": captured["proposal"], "collection": "tables"}, "invalid_handle")
            # Saved evidence owns its input independently of its originating public handles.
            await call(current, "view.close", ctx)
            await call(current, "snapshot.close", {"snapshot": snapshot})
            await call(current, "project.close", {"project": opened["project"]})
            await function_rows(legacy, proposal, "table_destinations")
            cursor = await call(bridge, "listing.page", {"ctx": {"draft": draft["draft"], "generation": draft["generation"]},
                "address": "0x401000", "limit": 1})
            old_generation = draft["generation"]
            arguments = {"draft": draft["draft"], "generation": draft["generation"], "proposal": proposal["proposal"],
                         "description": "Review native inline switch", "review": REVIEW}
            # Two shared clients race the same generation: only one adoption can succeed.
            replies = await asyncio.gather(current.call_tool("diffzilla_draft_promote_function", arguments),
                                           bridge.call_tool("diffzilla_draft_promote_function", arguments))
            winners = [reply for reply in replies if not reply.is_error]
            losers = [reply for reply in replies if reply.is_error]
            require(len(winners) == len(losers) == 1 and losers[0].structured_content["error"]["code"] == "stale_generation",
                    "Shared-client promotion race did not enforce generation atomicity")
            promoted = winners[0].structured_content["result"]
            promotion_checks(promoted)
            draft = promoted["draft"]
            require(await call(legacy, "draft.info", {"draft": draft["draft"]}) == draft,
                    "Lost promotion reply could not be recovered by authoritative draft.info")
            await call(bridge, "listing.resume", {"ctx": {"draft": draft["draft"], "generation": old_generation},
                "cursor": cursor["continuation"]}, "stale_generation")
            await call(bridge, "listing.resume", {"ctx": {"draft": draft["draft"], "generation": draft["generation"]},
                "cursor": cursor["continuation"]}, "stale_cursor")
            await call(legacy, "function.close", {"proposal": proposal["proposal"]})
            require(int((await call(bridge, "function.list", {"project": other["project"]}))["total"], 0) == 0,
                    "Explicit close did not reclaim retained proposal ownership")
            contribution = promoted["definition"]["contribution_id"]
            references = await call(bridge, "catalog.query", {"ctx": {"draft": draft["draft"], "generation": draft["generation"]},
                "catalog": "ref"})
            switch_references(references["entries"], contribution)
            require(artifact_files(project) == before, "Uncommitted promotion published native files")
            draft = await call(bridge, "draft.undo", {"draft": draft["draft"], "generation": draft["generation"]})
            require(not draft["dirty"], "Promotion undo left ownership/references after proposal close")
            draft = await call(bridge, "draft.redo", {"draft": draft["draft"], "generation": draft["generation"]})
            decided = await call(legacy, "draft.apply", {"draft": draft["draft"], "generation": draft["generation"],
                "description": "Accept explicitly reviewed switch fields", "operations": [{"op": "decide", "state": "accepted",
                    "id": [row["reference"]["id"] for row in references["entries"]]}]})
            draft = decided["draft"]
            require(len(draft["undo"]) == 1, "An unchanged restore created a history group")
            await call(current, "draft.check", {"draft": draft["draft"], "generation": draft["generation"], "module_id": MODULE})
            preview = await call(legacy, "draft.preview", {"draft": draft["draft"], "generation": draft["generation"],
                "description": "Preview reviewed switch"})
            require(preview["changes"]["files"] and artifact_files(project) == before, "Preview published or lost native changes")
            committed = await call(bridge, "draft.commit", {"project": other["project"], "draft": draft["draft"],
                "generation": draft["generation"], "operation_id": "mcp-function-review", "description": "Publish reviewed switch"})
            require(committed["status"] == "committed", "Reviewed switch failed guarded publication")
            reopened = await call(legacy, "project.open", {"path": str(project), "image": str(image)})
            saved_ctx = {"view": (await call(current, "view.open", {"snapshot": reopened["snapshot"]["snapshot"]}))["view"]}
            saved_refs = await call(current, "catalog.query", {"ctx": saved_ctx, "catalog": "ref"})
            switch_references(saved_refs["entries"], contribution, "accepted")
            table = await call(legacy, "listing.page", {"ctx": saved_ctx, "address": "0x401023", "limit": 1})
            require(table["rows"][0]["start"] == "0x1020" and table["rows"][0]["end"] == "0x1024"
                and table["rows"][0]["text"].startswith("dd ") and table["rows"][0]["owner_ids"] == [contribution],
                    "Reopened listing lost inline table ownership")
            output = root / "export"
            export = await call(bridge, "job.start", {"kind": "export", "snapshot": reopened["snapshot"]["snapshot"],
                "module_id": MODULE, "output": str(output)})
            await wait_job(legacy, export)
            verify_switch_package(export_verifier, project, output, image)
            require(len(host.native_pids) == 1, "Function HTTP/legacy/stdio clients started private native hosts")
    finally:
        await host.close()


async def create_modules_workflow(backend, cli, work):
    from create_module_workflow import object_bytes
    from support.synthetic_fixture import image_bytes
    root = work / "create-modules"
    root.mkdir()
    image, project, objects = root / "original.exe", root / "project", root / "objects"
    data = image_bytes()
    image.write_bytes(data)
    for n, folder in enumerate(("a", "b")):
        (objects / folder).mkdir(parents=True)
        (objects / folder / "unit.obj").write_bytes(object_bytes(f"_value{n}", data[0xc00+4*n:0xc04+4*n]))
    names = root / "names.csv"
    names.write_bytes(b"address,name,size,kind\n0x404000,_value0,4,data\n0x404004,_value1,4,data\n")
    for command in (("new", project, "--image", image), ("names-list", project, "--image", image, "--file", names, "--apply")):
        result = subprocess.run([str(cli), *map(str, command)], capture_output=True, timeout=60)
        require(result.returncode == 0, repr((command, result.stdout, result.stderr)))
    baseline = artifact_files(project)
    host = await Host(backend, work).start()
    try:
        async with http_client(host.url) as client:
            removed = await call(client, "imports.prepare", expected_error="invalid_arguments")
            require("Use diffzilla_names_plan and diffzilla_draft_apply_names_list" in removed["message"],
                    "The retired MCP tool did not point to the names list")
            opened = await call(client, "project.open", {"path": str(project), "image": str(image)})
            draft = await call(client, "draft.begin", {"snapshot": opened["snapshot"]["snapshot"]})
            params = {"draft": draft["draft"], "generation": draft["generation"]}
            plan = await call(client, "module.plan_from_objects", {**params, "objects_folder": str(objects), "page": {"limit": 2}})
            require(int(plan["counts"]["modules"], 0) == 2 and len(plan["rows"]["entries"]) == 2 and plan["rows"]["next_offset"],
                    "Create module preview is not paged or has the wrong count")
            rows = list(plan["rows"]["entries"])
            while plan["rows"]["next_offset"] is not None:
                plan = await call(client, "module.plan_from_objects", {**params, "objects_folder": str(objects),
                    "page": {"offset": plan["rows"]["next_offset"], "limit": 2}})
                rows.extend(plan["rows"]["entries"])
            require(len([row for row in rows if row["kind"] == "module"]) == 2 and artifact_files(project) == baseline,
                    "Preview omitted modules or saved the mapping")
            review = [row for row in rows if row["kind"] == "review-symbol"]
            require(len(review) == 2 and all(row["ticked"] and row["selectable"] and row["before"] == row["after"]
                                            for row in review), "The paged preview lost the match scores or default ticks")
            ticked = [row["symbol"] for row in review]
            await call(client, "draft.create_modules", {**params, "digest": plan["digest"],
                         "ticked": [ticked[0], ticked[0]], "description": "Duplicate tick"}, expected_error="invalid_arguments")
            require(artifact_files(project) == baseline, "A duplicate tick changed the saved mapping")
            await call(client, "draft.create_modules", {**params, "digest": "0" * 64, "description": "Stale modules"}, expected_error="conflict")
            stale_object = objects / "a" / "unit.obj"
            stamp = stale_object.stat()
            os.utime(stale_object, ns=(stamp.st_atime_ns, stamp.st_mtime_ns + 2_000_000_000))
            for selection in ({"ticked": ticked}, {"ticked": [ticked[1]]}, {}):
                partial = await call(client, "draft.create_modules", {**params, **selection, "digest": plan["digest"],
                                     "description": "Leave changed object alone"})
                require(partial["changed"] and int(partial["counts"]["modules"], 0) == 1
                        and int(partial["left_alone"]["total"], 0) == 1, "One changed object blocked the bulk call or was partly created")
                reason = partial["left_alone"]["entries"][0]
                require(reason["reason"] == reason["message"] and all(word in reason["message"] for word in
                        ("a/unit.obj", "_value0", "Compare")), "Apply lost the changed object's actionable preview reason")
                draft = partial["draft"]
                draft = await call(client, "draft.undo", {"draft": draft["draft"], "generation": draft["generation"]})
                require(not draft["dirty"], "Undo did not restore both objects after a partial bulk call")
                params = {"draft": draft["draft"], "generation": draft["generation"]}
                if selection:
                    os.utime(stale_object, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
                    plan = await call(client, "module.plan_from_objects", {**params, "objects_folder": str(objects)})
                    os.utime(stale_object, ns=(stamp.st_atime_ns, stamp.st_mtime_ns + 2_000_000_000))
            os.utime(stale_object, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
            plan = await call(client, "module.plan_from_objects", {**params, "objects_folder": str(objects)})
            applied = await call(client, "draft.create_modules", {**params, "digest": plan["digest"], "ticked": ticked,
                                 "description": "Create two modules"})
            require(int(applied["counts"]["modules"], 0) == 2 and int(applied["left_alone"]["total"], 0) == 0,
                    "Apply did not report its exact created and skipped counts")
            require(applied["changed"] and len(applied["draft"]["undo"]) == 1, "Create module is not one bulk step")
            draft = applied["draft"]
            params = {"draft": draft["draft"], "generation": draft["generation"]}
            require(not (await call(client, "draft.check", params))["diagnostics"], "Created modules failed Check")
            draft = await call(client, "draft.undo", params)
            require(not draft["dirty"], "Undo did not restore the original mapping")
            draft = await call(client, "draft.redo", {"draft": draft["draft"], "generation": draft["generation"]})
            params = {"draft": draft["draft"], "generation": draft["generation"]}
            require(artifact_files(project) == baseline, "Create module saved before commit")
            saved = await call(client, "draft.commit", {**params, "project": opened["project"], "operation_id": "create-modules-save", "description": "Save modules"})
            require(saved["status"] == "committed", "Bulk Create module did not commit")
            again = await call(client, "draft.begin", {"snapshot": saved["snapshot"]["snapshot"]})
            params = {"draft": again["draft"], "generation": again["generation"]}
            repeat = await call(client, "module.plan_from_objects", {**params, "objects_folder": str(objects)})
            require(int(repeat["counts"]["modules"], 0) == int(repeat["counts"]["symbols"], 0) == 0, "Repeated Create module is not a no-op")
            unchanged = await call(client, "draft.create_modules", {**params, "digest": repeat["digest"], "description": "Already created"})
            require(not unchanged["changed"], "Repeated Create module changed the mapping")
    finally:
        await host.close()


async def names_compact_workflow(backend, work):
    from service_rpc_workflow import compact_names_fixture
    image, project, names, count = compact_names_fixture(work / "mcp-names")
    first_ids = None
    for restart in (False, True):
        host = await Host(backend, work, import_roots=(image.parent,)).start()
        try:
            async with http_client(host.url, "2026-07-28") as client:
                opened = await call(client, "project.open", {"path": str(project), "image": str(image)})
                project_handle = opened["project"]
                if not restart:
                    caps = await call(client, "service.capabilities")
                    require(caps["names"]["requires_import_root"] and int(caps["names"]["timeout_seconds"], 0) == 180,
                            "MCP capabilities hid the names-list timeout or root")
                    draft = await call(client, "draft.begin", {"snapshot": opened["snapshot"]["snapshot"]})
                    params = {"draft": draft["draft"], "generation": draft["generation"]}
                    plan = await call(client, "names.plan", {**params, "path": str(names)})
                    applied = await call(client, "draft.apply_names_list", {**params, "path": str(names), "expected_digest": plan["digest"], "description": "Native names"})
                    draft = applied["draft"]; params = {"draft": draft["draft"], "generation": draft["generation"]}
                    preview = await call(client, "draft.preview", {**params, "description": "Compact names", "compact": True})
                    entity_count = int(preview["changes"]["entity_count"], 0)
                    require(entity_count >= count and len(json.dumps(preview)) < 128 * 1024, "MCP names preview expanded IDs")
                    saved = await call(client, "draft.commit", {**params, "project": project_handle, "operation_id": "mcp-names-save", "description": "Save names"})
                    require(saved["status"] == "committed" and not saved["changed_ids"] and int(saved["changed_count"], 0) == entity_count,
                            "MCP names commit lost compact identities")
                    history = await call(client, "history.list", {"project": project_handle, "compact": True, "page": {"limit": 1}})
                    require(int(history["entries"][0]["changed_count"], 0) == entity_count, "MCP compact history count differs")
                    receipt = await call(client, "history.get", {"project": project_handle, "receipt_id": saved["receipt_id"], "compact": True})
                    require(receipt["after_digest"] == saved["after_digest"] and len(json.dumps(receipt)) < 128 * 1024, "MCP compact receipt expanded")
                status = await call(client, "operation.status", {"project": project_handle, "operation_id": "mcp-names-save", "page": {"offset": 128 if restart else 0, "limit": 128}})
                require(status["status"] == "committed" and len(status["ids"]["entries"]) == 128
                        and int(status["ids"]["total"], 0) == entity_count and status["changed_digest"] == preview["changes"]["entity_digest"],
                        "MCP names status paging lost its durable count/digest")
                if restart:
                    require(not set(first_ids) & set(status["ids"]["entries"]), "Restart repeated the first ID page")
                    draft = await call(client, "draft.begin", {"snapshot": opened["snapshot"]["snapshot"]})
                    replace = image.parent / "replace.csv"
                    with names.open(encoding="utf-8") as source:
                        address = source.readline().split(",", 1)[0]
                    replace.write_text(f"{address},_reviewed_name\n", encoding="utf-8")
                    params = {"draft": draft["draft"], "generation": draft["generation"], "path": str(replace)}
                    untouched = await call(client, "names.plan", params)
                    candidate = untouched["rows"]["entries"][0]
                    require(candidate["replacement_available"] and candidate["current_name"] == "_native_0"
                            and untouched["counts"]["renamed"] == "0x0", "MCP lost plain CSV replacement review facts")
                    replace_lines = [candidate["line"]]
                    review = await call(client, "names.plan", {**params, "replace_lines": replace_lines, "rows": "changes"})
                    require(review["rows"]["entries"][0]["outcome"] == "rename", "MCP changes page lost the selected rename")
                    apply_args = {**params, "expected_digest": review["digest"], "description": "Review existing data name"}
                    await call(client, "draft.apply_names_list", apply_args, "conflict")
                    applied = await call(client, "draft.apply_names_list", {**apply_args, "replace_lines": replace_lines})
                    edited = {"draft": draft["draft"], "generation": applied["draft"]["generation"]}
                    data = (await call(client, "inspect.symbol", {"ctx": edited, "id": candidate["symbol"]}))["symbol"]
                    require(applied["changed"] and data["name"] == "_reviewed_name" and data["size"] == "0x4",
                            "MCP replacement changed the data size or failed to write the explicit selection")
                    undone = await call(client, "draft.undo", edited)
                    require(not undone["dirty"], "MCP replacement did not undo")

                    prefix = "L" * 1100
                    current_name, next_name = prefix + "_old", prefix + "_new"
                    old = (await call(client, "draft.apply", {"draft": undone["draft"], "generation": undone["generation"],
                        "description": "Synthetic long name", "operations": [{"op": "symbol", "id": candidate["symbol"],
                            "name": current_name}]}))["draft"]
                    replace.write_text(f"{address},{next_name}\n", encoding="utf-8")
                    params = {"draft": old["draft"], "generation": old["generation"], "path": str(replace)}
                    abbreviated = (await call(client, "names.plan", params))["rows"]["entries"][0]
                    require(abbreviated["name"] == abbreviated["current_name"] and abbreviated["names_truncated"],
                            "An abbreviated overview concealed that it shortened both names")
                    exact = await call(client, "names.plan", {**params, "replace_lines": replace_lines})
                    selected = exact["selected_replacements"]
                    require(not exact["rows"]["entries"] and len(selected) == 1 and selected[0]["line"] == candidate["line"]
                            and selected[0]["current_name"] == current_name and selected[0]["name"] == next_name
                            and not selected[0]["names_truncated"], "Selected review did not return exact names independently of paging")
                    changed_suffix = await call(client, "draft.apply_names_list", {**params, "expected_digest": exact["digest"],
                        "replace_lines": replace_lines, "description": "Replace the exact long name"})
                    long_ctx = {"draft": old["draft"], "generation": changed_suffix["draft"]["generation"]}
                    observed = (await call(client, "inspect.symbol", {"ctx": long_ctx, "id": candidate["symbol"]}))["symbol"]
                    require(observed["name"] == next_name, "Apply wrote a shortened or different name")
                else:
                    first_ids = status["ids"]["entries"]
        finally:
            await host.close()


async def backend_fault_checks(work):
    import anyio

    script = work / "native-transport-fixture.py"
    state = work / "transport-count.json"
    script.write_text('''import json, os, sys, threading, time
from pathlib import Path
methods = json.loads(sys.argv[1])
state = Path(sys.argv[2])
delay_cap = float(sys.argv[3])
count = 0
lock = threading.Lock()
workers = []
def respond(request):
    global count
    method = request["method"]
    if method == "service.capabilities":
        time.sleep(delay_cap)
        result = {"methods": methods}
    elif method in ("project.close", "draft.commit", "function.discover", "function.close", "draft.promote_function",
                    "draft.apply_names_list"):
        time.sleep(5 if request["params"].get("slow") else 0.15)
        with lock:
            count += 1
            state.write_text(json.dumps({"count": count}))
        result = {"count": count, "status": "committed"}
    elif method == "names.plan":
        time.sleep(0.15)
        result = {"count": count}
    elif method in ("diff.name_proposals", "draft.apply_names"):
        time.sleep(2.5)
        result = {"bulk": True}
    else:
        result = {"count": count, "credential_visible": bool(os.environ.get("DIFFZILLA_MCP_TEST_TOKEN"))}
    with lock:
        print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)
print("diagnostic" * 12000, file=sys.stderr, flush=True)
for line in sys.stdin:
    worker = threading.Thread(target=respond, args=(json.loads(line),))
    workers.append(worker)
    worker.start()
for worker in workers:
    worker.join()
''', encoding="utf-8")

    class FixtureConfig(BackendConfig):
        def command(self):
            return [sys.executable, str(script), json.dumps(sorted(METHODS)), str(state), "0"]

    backend = Backend(FixtureConfig(Path(sys.executable), (work,), (work,), (work,), timeout=2, concurrency=2, shutdown_grace=2))
    await backend.start()
    try:
        try:
            await backend.call("draft.commit", {"operation_id": "lost-reply"}, timeout=0.02)
        except BackendError as error:
            require(error.code == "timeout" and error.dispatched and error.uncertain, "Lost write reply claimed rollback or was retried")
        else:
            raise AssertionError("Delayed write did not time out")
        require(len(backend.pending) == 1, "Timed-out dispatch lost its bounded in-flight reservation")
        await asyncio.sleep(0.2)
        require((await backend.call("operation.status", {}))["count"] == 1, "Timed-out write executed more than once")
        cancelled = asyncio.create_task(backend.call("project.close", {}))
        for _ in range(100):
            if any(pending.method == "project.close" and pending.dispatched for pending in backend.pending.values()):
                break
            await asyncio.sleep(0.001)
        require(any(pending.method == "project.close" and pending.dispatched for pending in backend.pending.values()),
                "Cancellation fixture did not reach native dispatch")
        cancelled.cancel()
        await asyncio.gather(cancelled, return_exceptions=True)
        require(backend.pending, "Client cancellation removed a dispatched request")
        await asyncio.sleep(0.2)
        require((await backend.call("operation.status", {}))["count"] == 2, "Cancelled write was retried or skipped")
        # Names from objects compares a whole image like the other bulk methods, so it may run past the ordinary
        # timeout (2 s here).
        replies = await asyncio.gather(*(backend.call(method, {}) for method in ("diff.name_proposals", "draft.apply_names")))
        require(all(reply.get("bulk") for reply in replies), "Names from objects did not get the bulk timeout")
        writes =[asyncio.create_task(backend.call("project.close", {})) for _ in range(2)]
        for _ in range(100):
            if len(backend.pending) == 2:
                break
            await asyncio.sleep(0.001)
        try:
            await backend.call("service.capabilities", {}, timeout=0.01)
        except BackendError as error:
            require(error.code == "backend_busy" and not error.dispatched and not error.uncertain, "Queue timeout was misclassified")
        else:
            raise AssertionError("In-flight semaphore was not bounded")
        blocked = [asyncio.create_task(backend.call("service.capabilities", {}, timeout=0.5)) for _ in range(2)]
        for _ in range(100):
            if backend._waiting == 2:
                break
            await asyncio.sleep(0.001)
        require(backend._waiting == 2, "Waiting-queue fixture did not reach its bound")
        try:
            await backend.call("service.capabilities", {})
        except BackendError as error:
            require(error.code == "backend_busy" and not error.dispatched, "Full waiting queue was not rejected before dispatch")
        else:
            raise AssertionError("Backend waiting queue admitted an unbounded extra request")
        for task in blocked:
            task.cancel()
        await asyncio.gather(*blocked, return_exceptions=True)
        require(backend._waiting == 0, "Cancelled admission waiters retained queue capacity")
        await asyncio.gather(*writes)
        count = (await backend.call("operation.status", {}))["count"]
        for method in ("function.discover", "function.close", "draft.promote_function"):
            try:
                await backend.call(method, {}, timeout=0.02)
            except BackendError as error:
                require(error.code == "timeout" and error.dispatched and error.uncertain,
                        "Lost function mutation reply was mislabeled read-only")
            else:
                raise AssertionError("Delayed function mutation did not time out")
            await asyncio.sleep(0.2)
            count += 1
            require((await backend.call("operation.status", {}))["count"] == count,
                    "Adapter automatically retried a function mutation")
        for method in ("function.discover", "function.close", "draft.promote_function", "function.results", "function.list"):
            native = NativeError({"code": -32603, "message": "Bounded reply", "data": {
                "category": "protocol", "code": "response_limit"}}, method=method)
            require(native.uncertain == (method in MUTATING), "Function native response-limit uncertainty changed")
        require(len(backend.stderr) <= 64 * 1024, "Native stderr retention grew beyond its budget")
        slow = [asyncio.create_task(backend.call("project.close", {"slow": True})) for _ in range(2)]
        for _ in range(100):
            if len(backend.pending) == 2 and all(pending.dispatched for pending in backend.pending.values()):
                break
            await asyncio.sleep(0.001)
        backend.process.kill()
        await backend.process.wait()
        failures = await asyncio.gather(*slow, return_exceptions=True)
        require(all(isinstance(error, BackendError) and error.uncertain for error in failures),
                "Backend crash did not fail all dispatched write futures as uncertain")
        require(not backend.pending, "Backend crash retained pending requests")
    finally:
        await backend.close()
    require(not process_alive(backend.pid), "Fault fixture process was not reaped")
    prior_token = os.environ.get(TOKEN_ENV)
    os.environ[TOKEN_ENV] = TOKEN
    credential_config = FixtureConfig(Path(sys.executable), (work,), (work,), (work,),
                                     remove_environment=(TOKEN_ENV.lower() if os.name == "nt" else TOKEN_ENV,))
    credential_backend = Backend(credential_config)
    try:
        await credential_backend.start()
        status = await credential_backend.call("operation.status", {})
        require(not status["credential_visible"], "Case-variant bearer environment name leaked to the native child")
    finally:
        await credential_backend.close()
        if prior_token is None:
            os.environ.pop(TOKEN_ENV, None)
        else:
            os.environ[TOKEN_ENV] = prior_token

    class SlowStartupConfig(FixtureConfig):
        def command(self):
            command = super().command()
            command[-1] = "0.25"
            return command

    cancelled_start = Backend(SlowStartupConfig(Path(sys.executable), (work,), (work,), (work,), shutdown_grace=2))
    startup_scope = anyio.CancelScope()

    async def startup():
        with startup_scope:
            await cancelled_start.start()

    async with anyio.create_task_group() as group:
        group.start_soon(startup)
        for _ in range(1000):
            if cancelled_start.process is not None and cancelled_start.pending:
                break
            await asyncio.sleep(0.001)
        require(cancelled_start.process is not None and cancelled_start.pending, "Startup cancellation fixture did not dispatch")
        startup_scope.cancel()
    with anyio.CancelScope(shield=True):
        await cancelled_start.close()
    require(cancelled_start.process.returncode is not None and cancelled_start.job is None
        and all(task.done() for task in cancelled_start._tasks), "Cancelled startup permanently skipped child/job cleanup")


async def crash_cleanup(backend, work):
    host = await Host(backend, work).start()
    try:
        async with http_client(host.url) as client:
            kill_process(host.native_pids[0])
            await asyncio.sleep(0.1)
            response = await client.call_tool("diffzilla_service_capabilities", {})
            require(response.is_error and response.structured_content["error"]["code"] == "backend_failed",
                    "Backend EOF was not a structured shared-host failure")
        require(len(host.native_pids) == 1, "Backend crash triggered an automatic restart")
    finally:
        await host.close()
    second = await Host(backend, work).start()
    await second.close(crash=True)


async def main_checks(options, work):
    if options.create_modules_only:
        await create_modules_workflow(options.backend, options.cli, work)
        return
    if options.names_only:
        schema_checks()
        await names_compact_workflow(options.backend, work)
        return
    schema_checks()
    await schema_exposure_checks()
    await backend_fault_checks(work)
    await shared_workflow(options.backend, options.cli, work)
    await jobs_workflow(options.backend, options.cli, work)
    await scan_job_workflow(options.backend, work)
    await function_workflow(options.backend, work)
    await names_compact_workflow(options.backend, work)
    await create_modules_workflow(options.backend, options.cli, work)
    await crash_cleanup(options.backend, work)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--backend", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, help="Existing or new parent for an isolated temporary fixture child")
    parser.add_argument("--keep", action="store_true")
    exclusive = parser.add_mutually_exclusive_group()
    exclusive.add_argument("--create-modules-only", action="store_true")
    exclusive.add_argument("--names-only", action="store_true")
    options = parser.parse_args()
    options.backend = options.backend.resolve(strict=True)
    options.cli = options.cli.resolve(strict=True)
    if options.work_dir:
        parent = options.work_dir.resolve()
        parent.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix="mcp-workflow-", dir=parent))
    else:
        work = Path(tempfile.mkdtemp(prefix="diffzilla-mcp-"))
    try:
        asyncio.run(asyncio.wait_for(main_checks(options, work), 240))
        if options.names_only:
            print("MCP names-list review, replacement and undo checks passed")
        else:
            print("MCP 61-tool HTTP/stdio, Create module and discovery/review, auth, pinned jobs, COFF verification and cleanup checks passed")
    finally:
        if not options.keep:
            shutil.rmtree(work)


if __name__ == "__main__":
    main()
