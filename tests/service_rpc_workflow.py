"""Check the native JSON-RPC backend using generated inputs only."""

import argparse
import hashlib
import json
import queue
import shutil
import struct
import subprocess
import tempfile
import threading
from pathlib import Path

from function_fixture import (COLLECTION_FIELDS, LIMIT_CEILINGS, REVIEW, detached_image, evidence_checks, info_checks,
                              promotion_checks, switch_evidence, switch_image, switch_project,
                              switch_references, verify_switch_package)
from native_workflow import MODULE, import_image, project_fixture, read_rows, source_image
from import_fixture import EXPECTED_METHODS, fixture as import_fixture



TIMEOUT = 30


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def canonical(project):
    return {path.relative_to(project).as_posix(): path.read_bytes()
            for path in project.rglob("*") if path.is_file()
            and not any(part.startswith(".") for part in path.relative_to(project).parts)}


class Client:
    def __init__(self, executable, root, extra=()):
        self.process = subprocess.Popen(
            [str(executable), "--project-root", str(root), "--image-root", str(root),
             "--output-root", str(root), "--workers", "4", *extra],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.replies = queue.Queue()
        self.pending = {}
        self.stderr = bytearray()
        self.sequence = 0
        self.response_bytes = int(extra[extra.index("--response-bytes") + 1]) if "--response-bytes" in extra else 4 * 1024 * 1024
        self.closed = False
        self.readers = [threading.Thread(target=self._stdout, daemon=True),
                        threading.Thread(target=self._stderr, daemon=True)]
        for reader in self.readers:
            reader.start()

    def _stdout(self):
        try:
            for line in self.process.stdout:
                require(line.endswith(b"\n"), "Every response must end in a newline")
                require(len(line) <= self.response_bytes + 1, "Configured response byte ceiling")
                response = json.loads(line.decode("utf-8"))
                require(response.get("jsonrpc") == "2.0", "stdout contains only JSON-RPC")
                require(set(response) == {"jsonrpc", "id", "result"}
                        or set(response) == {"jsonrpc", "id", "error"}, "Strict response envelope")
                self.replies.put(response)
        except BaseException as failure:
            self.replies.put(failure)

    def _stderr(self):
        while data := self.process.stderr.read(4096):
            self.stderr.extend(data)

    def raw(self, data):
        failures = []

        def write():
            try:
                self.process.stdin.write(data)
                self.process.stdin.flush()
            except BaseException as failure:
                failures.append(failure)

        writer = threading.Thread(target=write, daemon=True)
        writer.start()
        writer.join(timeout=TIMEOUT)
        if writer.is_alive():
            self.process.kill()
            self.process.wait(timeout=TIMEOUT)
            writer.join(timeout=TIMEOUT)
            require(not writer.is_alive(), "Backend pipe writer was reaped")
            raise AssertionError("Backend stdin write timed out")
        if failures:
            raise failures[0]

    def send(self, method, params=None, identity=None):
        self.sequence += 1
        identity = identity if identity is not None else f"request-{self.sequence}"
        self.raw((json.dumps({"jsonrpc": "2.0", "id": identity, "method": method,
                              "params": params if params is not None else {}},
                             ensure_ascii=False) + "\n").encode("utf-8"))
        return identity

    def receive(self, identity):
        if identity in self.pending:
            return self.pending.pop(identity)
        while True:
            try:
                response = self.replies.get(timeout=TIMEOUT)
            except queue.Empty as failure:
                raise AssertionError(f"Timed out waiting for {identity}; stderr={self.stderr.decode('utf-8', 'replace')}") from failure
            if isinstance(response, BaseException):
                raise response
            if response["id"] == identity:
                return response
            require(response["id"] not in self.pending, "No duplicate response IDs")
            self.pending[response["id"]] = response

    def call(self, method, params=None):
        reply = self.receive(self.send(method, params))
        require("result" in reply, f"{method}: {reply}")
        return reply["result"]

    def reject(self, method, params, category, code):
        reply = self.receive(self.send(method, params))
        check_error(reply, category, code)
        return reply["error"]["data"]

    def finish(self):
        if not self.closed:
            self.process.stdin.close()
            self.closed = True
        try:
            result = self.process.wait(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=TIMEOUT)
            raise AssertionError("Backend did not drain at EOF")
        for reader in self.readers:
            reader.join(timeout=TIMEOUT)
            require(not reader.is_alive(), "Backend pipe reader was reaped")
        require(result == 0, f"Backend exit {result}: {self.stderr.decode('utf-8', 'replace')}")

    def __enter__(self):
        return self

    def __exit__(self, kind, failure, traceback):
        try:
            if kind is None:
                self.finish()
            else:
                if self.process.poll() is None:
                    self.process.kill()
                self.process.wait(timeout=TIMEOUT)
                for reader in self.readers:
                    reader.join(timeout=TIMEOUT)
        finally:
            for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
                stream.close()


def check_error(reply, category, code):
    require("error" in reply, f"Expected {category}/{code}: {reply}")
    error = reply["error"]
    require(isinstance(error["code"], int), "Numeric JSON-RPC error")
    require(error["data"]["category"] == category and error["data"]["code"] == code,
            f"Structured error {category}/{code}: {reply}")


def view(client, snapshot):
    return {"view": client.call("view.open", {"snapshot": snapshot})["view"]}


def draft_params(draft):
    return {"draft": draft["draft"], "generation": draft["generation"]}


def apply(client, draft, operations):
    result = client.call("draft.apply", {**draft_params(draft), "operations": operations,
                                         "description": "Synthetic grouped edit"})
    return result["draft"], result


def rename(identity, value):
    return {"op": "symbol", "id": identity, "name": value}


def symbol(client, ctx, identity):
    return client.call("inspect.symbol", {"ctx": ctx, "id": identity})["symbol"]


def commit(client, project, draft, operation_id):
    return client.call("draft.commit", {"project": project, **draft_params(draft),
                                        "operation_id": operation_id, "description": "Synthetic commit"})


def workflow(service, root, project, image_path):
    with Client(service, root) as client:
        capabilities = client.call("service.capabilities")
        assert capabilities["diff_configuration_version"] == 2
        require("service.activity" in capabilities["methods"], "service.activity is not advertised")
        require(client.call("service.activity") == {"requests": []}, "An idle service lists activity")
        client.reject("service.activity", {"project": "x"}, "protocol", "invalid_params")
        names = capabilities["names"]
        require(names["requires_import_root"] is True and int(names["timeout_seconds"], 0) == 180
                and all(int(names[key], 0) > 0 for key in ("facts_bytes", "retained_bytes", "staging_bytes")),
                "Names-list bulk limits, timeout or import-root requirement were not advertised")
        require("draft.commit" in capabilities["methods"] and "analysis.start" not in capabilities["methods"],
                "Capabilities advertise implemented stage-2 methods only")
        opened = client.call("project.open", {"path": str(project), "image": str(image_path)})
        closed_handle = opened["project"]
        second_open = client.call("project.open", {"path": str(project), "image": str(image_path)})
        project_handle = second_open["project"]
        require(project_handle != closed_handle, "Each client receives an independent project alias")
        base = opened["snapshot"]["snapshot"]
        old_view, other_view = view(client, base), view(client, base)
        first = client.call("draft.begin", {"snapshot": base})
        second = client.call("draft.begin", {"snapshot": base})
        require(capabilities["native_schema_versions"] == [1, 2, 3]
                and capabilities["supported_required_features"]["function-owned-switch-storage"] == 2
                and int(capabilities["switch_storage"]["preview_prerequisites"], 16) == 1023,
                "V2 schema/features/limits capability contract missing")
        before_preview = client.call("draft.info", {"draft": first["draft"]})
        for preview_ctx in (old_view, draft_params(first)):
            for identity, target, normalized, addend in (
                    ("r-negative", "s-next", "s-next", -0x40),
                    ("r-array-end", "c-array", "anchor:c-array", 0x40)):
                original = client.call("inspect.reference", {"ctx": preview_ctx, "id": identity})["facts"]["reference"]
                rebound = client.call("reference.preview", {"ctx": preview_ctx, "reference_id": identity, "target_id": target})
                require(rebound == {**original, "target": normalized, "addend": str(addend)},
                        "RPC preview changed reply shape, reference fields, current intent or observed target")
            client.reject("reference.preview", {"ctx": preview_ctx, "reference_id": "missing-reference", "target_id": "s-next"},
                          "query", "not_found")
            client.reject("reference.preview", {"ctx": preview_ctx, "reference_id": "r-rejected", "target_id": "s-next"},
                          "query", "validation_failed")
            client.reject("reference.preview", {"ctx": preview_ctx, "reference_id": "r-negative", "target_id": "missing-target"},
                          "query", "validation_failed")
            require(client.call("draft.info", {"draft": first["draft"]}) == before_preview,
                    "RPC reference preview changed the draft generation or history")
        refusal = client.call("inspect.switch_storage_preview", {"ctx": draft_params(first),
            "owner_id": "s-entry", "detail": "{}", "prerequisite_operations": []})
        require(not refusal["ready"] and refusal["refusals"]
                and client.call("draft.info", {"draft": first["draft"]}) == before_preview,
                "Read-only RPC preview changed draft/history or invented a ready proof")
        for count in (33, 1023):
            refusal = client.call("inspect.switch_storage_preview", {"ctx": draft_params(first), "owner_id": "s-entry",
                "detail": "{}", "prerequisite_operations": [{"op": "symbol", "id": "s-entry"}] * count})
            require(not refusal["ready"] and refusal["refusals"], "Switch preview refused an allowed prerequisite count")
        client.reject("inspect.switch_storage_preview", {"ctx": draft_params(first), "owner_id": "s-entry", "detail": "{}",
            "prerequisite_operations": [{"op": "symbol", "id": "s-entry"}] * 1024}, "protocol", "invalid_params")
        client.reject("inspect.switch_storage_preview", {"ctx": draft_params(first), "owner_id": "s-entry", "detail": "{}",
            "unknown": True}, "protocol", "invalid_params")
        require(capabilities["switch_storage_reproof_version"] == 3 and capabilities["package_revision"] == 2,
                "Reproof transient capability or unchanged package revision missing")
        reproof = {"ctx": draft_params(first), "roots": [{"owner_id": "s-entry", "evidence_id": "missing-proof", "detail": "{}"}]}
        expected_fields = {"ready", "project_id", "source_handle", "generation", "base_digest", "input_digest", "image_sha256",
                           "candidate_digest", "prerequisite_effects", "updates", "affected_evidence_ids", "refusals"}
        for ctx in (draft_params(first), old_view):
            refusal = client.call("inspect.switch_storage_reproof_preview", {**reproof, "ctx": ctx})
            require(set(refusal) == expected_fields and not refusal["ready"] and refusal["refusals"]
                    and refusal["updates"] == [] and refusal["candidate_digest"] == ""
                    and refusal["source_handle"] == ctx.get("draft", ctx.get("view"))
                    and client.call("draft.info", {"draft": first["draft"]}) == before_preview,
                    "Read-only reproof transport changed identity/history or exposed a partial seal")
        for extra in ({"roots": []}, {"roots": {}}, {"roots": reproof["roots"] * 65},
                      {"roots": [{"owner_id": "s-entry", "detail": "{}"}]},
                      {"roots": [{**reproof["roots"][0], "unknown": True}]},
                      {"roots": [{**reproof["roots"][0], "detail": ""}]},
                      {"roots": [{**reproof["roots"][0], "detail": "a" * 4097}]},
                      {"prerequisite_operations": [{"op": "sql"}]}):
            client.reject("inspect.switch_storage_reproof_preview", {**reproof, **extra}, "codec", "invalid_request")
        for extra in ({"unknown": True}, {"ctx": {"draft": first["draft"]}},
                      {"ctx": {**old_view, "generation": "0x0"}}, {"prerequisite_operations": {}},
                      {"prerequisite_operations": [{"op": "symbol", "id": "s-entry"}] * 1024},
                      {"roots": reproof["roots"] * 64,
                       "prerequisite_operations": [{"op": "symbol", "id": "s-entry"}] * 961}):
            client.reject("inspect.switch_storage_reproof_preview", {**reproof, **extra}, "protocol", "invalid_params")
        for roots, prerequisites in ((reproof["roots"] * 64, []),
                                     (reproof["roots"], [{"op": "symbol", "id": "s-entry"}] * 1023),
                                     (reproof["roots"] * 64, [{"op": "symbol", "id": "s-entry"}] * 960)):
            refusal = client.call("inspect.switch_storage_reproof_preview", {**reproof, "roots": roots,
                "prerequisite_operations": prerequisites})
            require(not refusal["ready"] and refusal["refusals"], "Reproof transport lost its inclusive count boundaries")
        require(client.call("draft.info", {"draft": first["draft"]}) == before_preview,
                "Reproof transport rejection changed captured draft")
        original_generation = first["generation"]
        draft_cursor = client.call("listing.page", {"ctx": draft_params(first), "address": "0x402000", "limit": 1})["continuation"]
        first, roundtrip = apply(client, first, [rename("s-array", "_array_rpc")])
        client.reject("inspect.switch_storage_reproof_preview", reproof, "service", "stale_generation")
        client.reject("inspect.switch_storage_reproof_preview", {**reproof,
            "prerequisite_operations": [{"op": "symbol", "id": "s-entry"}]}, "service", "stale_generation")
        client.reject("listing.resume", {"ctx": {"draft": first["draft"], "generation": original_generation}, "cursor": draft_cursor},
                      "service", "stale_generation")
        client.reject("listing.resume", {"ctx": draft_params(first), "cursor": draft_cursor}, "cursor", "stale_cursor")
        new_cursor = client.call("listing.page", {"ctx": draft_params(first), "address": "0x402000", "limit": 1})["continuation"]
        client.call("listing.resume", {"ctx": draft_params(first), "cursor": new_cursor, "limit": 1})
        second, _ = apply(client, second, [rename("s-next", "_next_rpc")])
        require(roundtrip["operations"][0]["address_space"] == "rva", "Canonical typed opcode coordinates")
        roundtrip_draft = client.call("draft.begin", {"snapshot": base})
        roundtrip_draft, replay = apply(client, roundtrip_draft, roundtrip["operations"])
        require(replay["operations"] == roundtrip["operations"], "Canonical opcodes round-trip")
        client.call("draft.discard", draft_params(roundtrip_draft))
        client.reject("catalog.query", {"ctx": {"draft": first["draft"], "generation": original_generation},
                                        "catalog": "symbol"}, "service", "stale_generation")
        client.call("project.close", {"project": closed_handle})
        client.reject("project.pin", {"project": closed_handle}, "service", "invalid_handle")
        require(symbol(client, other_view, "s-array")["name"] == "_array", "Alias close preserves active pinned views")
        saved_first = commit(client, project_handle, first, "rpc-disjoint-first")
        saved_second = commit(client, project_handle, second, "rpc-disjoint-second")
        require(saved_first["status"] == saved_second["status"] == "committed", "Disjoint same-CSV edits both commit")
        require(commit(client, project_handle, first, "rpc-disjoint-first") == saved_first,
                "Matching retry is found before consumed draft lookup")
        client.reject("draft.info", {"draft": first["draft"]}, "service", "invalid_handle")
        require(symbol(client, old_view, "s-array")["name"] == "_array", "Pinned view retains old snapshot")
        latest = view(client, saved_second["snapshot"]["snapshot"])
        require(symbol(client, latest, "s-array")["name"] == "_array_rpc", "First disjoint edit survives")
        require(symbol(client, latest, "s-next")["name"] == "_next_rpc", "Second disjoint edit survives")
        rows = read_rows(project / "symbols/00002000-00003000.csv")
        require({row["id"]: row["name"] for row in rows}["s-array"] == "_array_rpc", "Canonical CSV committed")

        conflict_base = saved_second["snapshot"]["snapshot"]
        left = client.call("draft.begin", {"snapshot": conflict_base})
        right = client.call("draft.begin", {"snapshot": conflict_base})
        left, _ = apply(client, left, [rename("s-array", "_winner")])
        right, _ = apply(client, right, [rename("s-array", "_loser"), rename("s-next", "_must_not_publish")])
        left_saved = commit(client, project_handle, left, "rpc-conflict-winner")
        before_conflict = canonical(project)
        data = client.reject("draft.commit", {"project": project_handle, **draft_params(right),
                                              "operation_id": "rpc-conflict-loser", "description": "Synthetic commit"},
                             "service", "conflict")
        require("s-array" in data["conflict"]["record_ids"], "Conflict identifies the stable record")
        require(canonical(project) == before_conflict, "Conflicting group publishes no unrelated edit")
        client.call("draft.discard", draft_params(right))
        history = client.call("history.list", {"project": project_handle, "page": {"limit": 1}})
        require(len(history["entries"]) == 1 and history["next_offset"] is not None, "Bounded native receipt page")
        receipt = client.call("history.get", {"project": project_handle, "receipt_id": left_saved["receipt_id"]})
        require(receipt["after_digest"] == left_saved["after_digest"], "Owned receipt lookup")

        page = client.call("catalog.query", {"ctx": old_view, "catalog": "symbol",
                                             "query": {"module": "module-main"}, "page": {"limit": 2}})
        require(len(page["entries"]) == 2 and page["next_offset"] is not None, "Catalog scope and pagination")
        rest = client.call("catalog.query", {"ctx": old_view, "catalog": "symbol",
                                             "query": {"module": "module-main"},
                                             "page": {"offset": page["next_offset"], "limit": 256}})
        require(not ({item["id"] for item in page["entries"]} & {item["id"] for item in rest["entries"]}), "Owned pages do not repeat rows")
        listing = client.call("listing.page", {"ctx": old_view, "address": "0x402000", "limit": 1})
        token = listing["continuation"]
        require(isinstance(token, str), "Listing continuation is an opaque service token")
        client.reject("listing.resume", {"ctx": other_view, "cursor": token}, "cursor", "foreign_cursor")
        client.call("listing.resume", {"ctx": old_view, "cursor": token, "limit": 1})
        client.reject("listing.resume", {"ctx": old_view, "cursor": token}, "cursor", "stale_cursor")
        obsolete = client.call("listing.page", {"ctx": old_view, "address": "0x402000", "limit": 1})["continuation"]
        client.call("listing.decode", {"ctx": old_view, "addresses": ["0x401080"]})
        client.reject("listing.resume", {"ctx": old_view, "cursor": obsolete}, "cursor", "stale_cursor")
        tentative = client.call("listing.page", {"ctx": old_view, "address": "0x401080", "limit": 1})
        undecoded = client.call("listing.page", {"ctx": other_view, "address": "0x401080", "limit": 1})
        require(tentative["rows"][0]["tentative"] and not undecoded["rows"][0]["tentative"], "Decode seeds are view-local")
        read = client.call("image.read", {"ctx": old_view, "address": "0x402000", "size": 16})
        require(read["backing"] == "file_bytes" and read["segments"][0]["bytes"] == bytes(range(0xA0, 0xB0)).hex(), "Bounded image bytes")
        require(client.call("image.read", {"ctx": old_view, "address": "0x402200", "size": 16})["backing"] == "virtual_zero_fill", "Image zero-fill backing")
        client.reject("image.read", {"ctx": old_view, "address": "0x402000", "size": 65537}, "codec", "invalid_request")
        client.reject("catalog.query", {"ctx": old_view, "catalog": "symbol", "page": {"limit": 257}}, "codec", "invalid_request")
        client.reject("catalog.query", {"ctx": old_view, "catalog": "symbol", "query": {"unknown": True}}, "codec", "invalid_request")
        client.reject("project.pin", {"project": project_handle, "unknown": True}, "protocol", "invalid_params")
        client.reject("export.start", {}, "protocol", "method_not_found")
        bad_draft = client.call("draft.begin", {"snapshot": conflict_base})
        client.reject("draft.apply", {**draft_params(bad_draft), "operations": [dict(rename("s-array", "bad"), unknown=True)]}, "codec", "invalid_request")
        client.reject("draft.apply", {**draft_params(bad_draft), "operations": [rename("s-array", "bad")] * 1025}, "codec", "invalid_request")
        client.call("draft.discard", draft_params(bad_draft))

        for raw, code in ((b"{malformed}\n", "parse_error"),
                          (b"{\"jsonrpc\":\"2.0\",\"method\":\"service.capabilities\",\"method\":\"other\"}\n", "duplicate_key"),
                          (b"[" * 65 + b"0" + b"]" * 65 + b"\n", "nesting_limit"),
                          (b"x" * (1024 * 1024 + 1) + b"\n", "line_limit")):
            client.raw(raw)
            check_error(client.receive(None), "protocol", code)
            client.call("service.capabilities")
        client.raw(b'{"jsonrpc":"2.0","id":9007199254740992,"method":"service.capabilities"}\n')
        check_error(client.receive(None), "protocol", "invalid_id")
        client.raw(b'{"jsonrpc":"2.0","method":"service.capabilities"}\n')
        identifiers = [client.send("inspect.symbol", {"ctx": old_view if index % 2 else other_view, "id": "s-array"},
                                   f"concurrent-{index}") for index in range(80)]
        for identity in reversed(identifiers):
            require(client.receive(identity)["result"]["symbol"]["name"] == "_array", "Concurrent replies preserve request IDs")

        with Client(service, root) as competing:
            competing.reject("project.open", {"path": str(project)}, "service", "project_busy")

        drain_draft = client.call("draft.begin", {"snapshot": left_saved["snapshot"]["snapshot"]})
        drain_draft, _ = apply(client, drain_draft, [rename("s-next", "_drained")])
        drained_commit = client.send("draft.commit", {"project": project_handle, **draft_params(drain_draft),
                                                     "operation_id": "rpc-eof-commit", "description": "Synthetic commit"})
        drained_reads = [client.send("inspect.symbol", {"ctx": old_view, "id": "s-array"}) for _ in range(40)]
        client.finish()
        require(client.receive(drained_commit)["result"]["status"] == "committed", "EOF finishes the native commit")
        for identity in drained_reads:
            require("result" in client.receive(identity), "EOF drains queued reads")
        require(not client.pending and client.replies.empty(), "No unsolicited stdout lines or notification replies")

    with Client(service, root) as restarted:
        opened = restarted.call("project.open", {"path": str(project), "image": str(image_path)})
        known = restarted.call("operation.status", {"project": opened["project"], "operation_id": "rpc-eof-commit"})
        require(known["status"] == "committed", "Operation ledger survives backend restart")
        current = view(restarted, opened["snapshot"]["snapshot"])
        require(symbol(restarted, current, "s-next")["name"] == "_drained", "EOF commit survives reopen")

    with Client(service, root, ("--response-bytes", "1024")) as bounded:
        bounded.send("service.capabilities", identity="\x01" * 256)
        check_error(bounded.receive(None), "protocol", "invalid_id")
        bounded.send("service.capabilities", identity="\x01" * 80)
        check_error(bounded.receive("\x01" * 80), "protocol", "response_limit")
        opened = bounded.call("project.open", {"path": str(project), "image": str(image_path)})
        ctx = view(bounded, opened["snapshot"]["snapshot"])
        bounded.reject("image.read", {"ctx": ctx, "address": "0x402000", "size": 512}, "protocol", "response_limit")
        bounded.call("image.read", {"ctx": ctx, "address": "0x402000", "size": 1})


def creation_and_wide_addresses(service, root):
    imported_image = root / "imports.exe"
    imported_image.write_bytes(import_image())
    wide_image = bytearray(source_image())
    struct.pack_into("<I", wide_image, 0x98 + 28, 0xFFFFD000)
    require(0xFFFFD000 + struct.unpack_from("<I", wide_image, 0x98 + 56)[0] == 1 << 32,
            "Synthetic PE32 ends exactly at the 32-bit address-space boundary")
    wide_image_path = root / "wide.exe"
    wide_image_path.write_bytes(wide_image)
    wide_project = root / "wide-project"
    project_fixture(wide_project, wide_image)
    descriptor = wide_project / "project.toml"
    descriptor.write_text(descriptor.read_text(encoding="utf-8").replace("image_base = 0x400000", "image_base = 0xffffd000"),
                          encoding="utf-8", newline="\n")
    with Client(service, root) as client:
        created = client.call("project.create", {"path": str(root / "created"), "image": str(imported_image), "name": "RPC synthetic"})
        snapshot = created["snapshot"]["snapshot"]
        draft = client.call("draft.begin", {"snapshot": snapshot})
        seeded = client.call("draft.apply", {**draft_params(draft), "seed": "imports", "description": "Seed synthetic imports"})
        draft = seeded["draft"]
        require(int(seeded["seed"]["symbols"], 16) > 0, "Typed logged import seeding")
        draft = client.call("draft.undo", draft_params(draft))
        require(not draft["dirty"], "Seed undo restores base")
        draft = client.call("draft.redo", draft_params(draft))
        draft, _ = apply(client, draft, [{"op": "module", "id": "rpc-module", "add": True,
                                         "name": "RPC module", "object_path": "rpc.obj"}])
        sections = client.call("catalog.query", {"ctx": draft_params(draft), "catalog": "section", "query": {"name": ".text"}})
        require(len(sections["entries"]) == 1, "Synthetic code section")
        defined = client.call("draft.apply", {**draft_params(draft), "description": "Define synthetic code",
                              "definition": {"kind": "function", "binding": "external", "start": "0x401000", "end": "0x401006",
                                             "module": "rpc-module", "section": sections["entries"][0]["id"],
                                             "name": "_rpc_defined", "storage": "code"}})
        draft = defined["draft"]
        require(defined["definition"]["symbol_id"] and defined["definition"]["contribution_id"], "Atomic definition returns actual identities")
        require(client.call("draft.preview", {**draft_params(draft), "description": "Synthetic preview"})["changes"]["files"], "Owned preview file content")
        client.call("draft.check", draft_params(draft))
        client.reject("listing.decode", {"ctx": draft_params(draft), "addresses": []}, "protocol", "invalid_params")
        client.call("draft.discard", draft_params(draft))
        attached = client.call("project.attach", {"project": created["project"], "image": str(imported_image)})
        pin = client.call("project.pin", {"project": created["project"]})
        refreshed = client.call("project.refresh", {"project": created["project"]})
        for handle in {snapshot, attached["snapshot"]["snapshot"], pin["snapshot"], refreshed["snapshot"]}:
            client.call("snapshot.close", {"snapshot": handle})
        client.call("project.close", {"project": created["project"]})

        wide = client.call("project.open", {"path": str(wide_project), "image": str(wide_image_path)})
        ctx = view(client, wide["snapshot"]["snapshot"])
        read = client.call("image.read", {"ctx": ctx, "address": "0xfffff000", "size": 1})
        require(read["address"] == "0x2000" and read["segments"][0]["bytes"] == "a0", "Wide VA is parsed without narrowing or float loss")
        same = client.call("image.read", {"ctx": ctx, "address": {"address": "0x2000", "address_space": "rva"}, "size": 1})
        require(same == read, "Explicit RVA and default VA agree")
        draft = client.call("draft.begin", {"snapshot": wide["snapshot"]["snapshot"]})
        draft, result = apply(client, draft, [{"op": "symbol", "id": "s-array", "name": "_wide", "address": "0xfffff000"},
                                              {"op": "section", "id": "l-bss", "end": "0x100000000"}])
        require(result["operations"][0]["address"] == "0x2000" and "rva" not in result["operations"][0], "Canonical mutation uses generic address key in RVA space")
        require(result["operations"][1]["end"] == "0x3000", "Wide exclusive VA end converts without narrowing")
        sections = client.call("catalog.query", {"ctx": draft_params(draft), "catalog": "section", "query": {"id": "l-bss"}})
        require(sections["entries"][0]["end"] == "0x3000", "Exclusive image end persists in native RVA coordinates")
        require(symbol(client, draft_params(draft), "s-array")["rva"] == "0x2000", "Core public RVA is unchanged")
        client.call("draft.discard", draft_params(draft))
        client.call("view.close", ctx)
        client.reject("inspect.symbol", {"ctx": ctx, "id": "s-array"}, "service", "invalid_handle")


def function_rows(client, info, collection, limit=1):
    entries, offset = [], "0x0"
    while True:
        arguments = {"proposal": info["proposal"], "collection": collection,
                     "page": {"offset": offset, "limit": limit}}
        page = client.call("function.results", arguments)
        require(client.call("function.results", arguments) == page, "Function evidence pages are not repeatable")
        evidence_checks(info, collection, page, limit)
        require(int(page["offset"], 0) == len(entries), "Function evidence offset skipped or repeated rows")
        entries.extend(page["entries"])
        if page["next_offset"] is None:
            break
        offset = page["next_offset"]
    require(len(entries) == int(info["counts"][collection], 0), "Paged evidence omitted native facts")
    empty = client.call("function.results", {"proposal": info["proposal"], "collection": collection,
        "page": {"offset": info["counts"][collection]}})
    require(empty["entries"] == [] and empty["next_offset"] is None, "Offset equal to total should be valid/empty")
    client.reject("function.results", {"proposal": info["proposal"], "collection": collection,
        "page": {"offset": hex(int(info["counts"][collection], 0) + 1)}}, "service", "limit_exceeded")
    return entries


def wait_job(client, job):
    import time
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        status = client.call("job.status", {"job": job})
        if status["state"] in {"completed", "failed", "cancelled", "interrupted", "unknown"}:
            require(status["state"] == "completed", "Native switch export failed: " + repr(status))
            return status
        time.sleep(0.01)
    raise AssertionError("Native switch export did not complete")


def function_workflow(service, root):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
    import verify_export as verifier

    base = root / "function-rpc"
    base.mkdir()
    image_data = switch_image()
    image = base / "switch.exe"
    image.write_bytes(image_data)
    project, foreign_project = base / "project", base / "foreign"
    switch_project(project, image_data)
    switch_project(foreign_project, image_data)
    before = canonical(project)
    closed_proposal = None
    with Client(service, root) as client:
        catalog = client.call("service.capabilities")["methods"]
        require(len(catalog) == len(set(catalog)) == 64 and set(catalog) == EXPECTED_METHODS,
                "Native catalog does not advertise the exact 64 implemented tools")
        opened = client.call("project.open", {"path": str(project), "image": str(image)})
        alias = client.call("project.open", {"path": str(project), "image": str(image)})
        snapshot = opened["snapshot"]["snapshot"]
        ctx = view(client, snapshot)
        draft = client.call("draft.begin", {"snapshot": snapshot})
        original_info = client.call("draft.info", {"draft": draft["draft"]})
        sweep = client.call("listing.sweep", {"ctx": ctx, "address": "0x401000"})
        # Dispatch once, deliberately discard the successful reply, then recover via list on an independent alias.
        lost = client.send("function.discover", {"ctx": ctx, "address": "0x401000"})
        require("result" in client.receive(lost), "Discovery dispatch failed before simulated reply loss")
        listed = client.call("function.list", {"project": alias["project"], "page": {"limit": 1}})
        require(int(listed["total"], 0) == 1 and len(listed["entries"]) == 1, "Lost discovery handle could not be enumerated")
        proposal = listed["entries"][0]
        info_checks(proposal, image_data)
        require(proposal["source_handle"] == ctx["view"] and proposal["base_digest"] == opened["snapshot"]["digest"]
            and proposal["input_digest"] == proposal["base_digest"], "Saved source identities changed")
        require(client.call("draft.info", {"draft": draft["draft"]}) == original_info and canonical(project) == before,
                "Discovery mutated draft/history or canonical files")
        require(client.call("listing.sweep", {"ctx": ctx, "address": "0x401000"}) == sweep,
                "Discovery replaced the existing linear sweep")
        rows = {collection: function_rows(client, proposal, collection) for collection in COLLECTION_FIELDS}
        switch_evidence(rows)
        require(client.call("function.results", {"proposal": proposal["proposal"], "collection": "tables"})["entries"] == rows["tables"],
                "Default evidence paging differs from explicit paging")
        for key, maximum in LIMIT_CEILINGS.items():
            for value in (0, "0x0", True, 1.0, -1, maximum + 1, hex(maximum + 1), "18446744073709551616"):
                client.reject("function.discover", {"ctx": ctx, "address": "0x401000", "limits": {key: value}},
                    "codec", "invalid_request")
        client.reject("function.discover", {"ctx": ctx, "address": "0x401000", "limits": {"CFG": 1}}, "codec", "invalid_request")
        client.reject("function.discover", {"ctx": ctx, "address": "0x401000", "proposal": {}}, "protocol", "invalid_params")
        for limit in (0, True, 1.0, 257, "0x101"):
            client.reject("function.results", {"proposal": proposal["proposal"], "collection": "tables", "page": {"limit": limit}},
                "codec", "invalid_request")
        client.reject("function.results", {"proposal": proposal["proposal"], "collection": "CFG"}, "codec", "invalid_request")
        client.reject("function.results", {"proposal": proposal["proposal"], "collection": "tables", "evidence": []},
            "protocol", "invalid_params")
        arguments = {**draft_params(draft), "proposal": proposal["proposal"], "description": "Review inline switch", "review": REVIEW}
        for field in ("start", "kind", "storage", "limits", "proposal", "CFG", "deliberate", "evidence", "reviewed"):
            client.reject("draft.promote_function", {**arguments, "review": {**REVIEW, field: True}}, "codec", "invalid_request")
        client.reject("draft.promote_function", {**arguments, "proposal": {"entry_rva": "0x1000", "primary": {}}},
            "protocol", "invalid_params")
        for roots in (["0x401010", "0x401010"], [hex(0x401010 + index) for index in range(9)]):
            client.reject("draft.promote_function", {**arguments, "review": {**REVIEW, "detached_roots": roots}},
                "codec", "invalid_request")
        client.reject("draft.promote_function", {**arguments, "review": {**REVIEW, "detached_roots": ["0x401010"]}},
            "service", "invalid_request")
        foreign = client.call("project.open", {"path": str(foreign_project), "image": str(image)})
        foreign_draft = client.call("draft.begin", {"snapshot": foreign["snapshot"]["snapshot"]})
        client.reject("draft.promote_function", {**arguments, **draft_params(foreign_draft)}, "service", "invalid_handle")
        client.call("draft.discard", draft_params(foreign_draft))
        require(client.call("draft.info", {"draft": draft["draft"]}) == original_info,
                "Invalid review altered draft/generation/history")
        # Dirty captures distinguish saved-base and effective digest and can promote only their original generation.
        dirty = client.call("draft.begin", {"snapshot": snapshot})
        dirty, _ = apply(client, dirty, [{"op": "module", "id": MODULE, "name": "Dirty captured input"}])
        client.reject("draft.promote_function", {**arguments, **draft_params(dirty)}, "service", "conflict")
        captured = client.call("function.discover", {"ctx": draft_params(dirty), "address": "0x1000", "address_space": "rva"})
        info_checks(captured, image_data, "draft")
        require(captured["input_digest"] != captured["base_digest"] and captured["source_handle"] == dirty["draft"]
            and captured["source_generation"] == dirty["generation"], "Draft discovery failed its full effective input identity")
        # A wrong draft cannot borrow another draft's exact capture, even when its bytes match.
        twin = client.call("draft.begin", {"snapshot": snapshot})
        twin, _ = apply(client, twin, [{"op": "module", "id": MODULE, "name": "Dirty captured input"}])
        client.reject("draft.promote_function", {**arguments, **draft_params(twin), "proposal": captured["proposal"]},
            "service", "invalid_handle")
        client.call("draft.discard", draft_params(twin))
        dirty = client.call("draft.undo", draft_params(dirty))
        dirty = client.call("draft.redo", draft_params(dirty))
        client.reject("draft.promote_function", {**arguments, **draft_params(dirty), "proposal": captured["proposal"]},
            "service", "stale_generation")
        function_rows(client, captured, "tables")
        client.call("function.close", {"proposal": captured["proposal"]})
        fresh = client.call("function.discover", {"ctx": draft_params(dirty), "address": {"address": "0x1000", "address_space": "rva"}})
        dirty_promoted = client.call("draft.promote_function", {**arguments, **draft_params(dirty), "proposal": fresh["proposal"],
            "review": {**REVIEW, "name": "_dirty_switch", "end": "0x1028", "size": None, "address_space": "rva"}})
        require(len(dirty_promoted["draft"]["undo"]) == 2 and dirty_promoted["operation"]["changed"],
                "Promotion dropped a dirty draft's full history prefix")
        client.call("function.close", {"proposal": fresh["proposal"]})
        client.call("draft.discard", draft_params(dirty_promoted["draft"]))
        require(canonical(project) == before, "Dirty reviewed promotion/discard published metadata")
        limited = client.call("function.discover", {"ctx": ctx, "address": "0x401000", "limits": {"instructions": "0x1"}})
        require(limited["limited"] and not limited["complete"] and limited["limits"]["instructions"] == "0x1",
                "Native lowered limit was clamped or silently presented as complete")
        listed_first = client.call("function.list", {"project": alias["project"], "page": {"limit": 1}})
        listed_second = client.call("function.list", {"project": alias["project"],
            "page": {"offset": listed_first["next_offset"], "limit": 1}})
        require(listed_first["total"] == listed_second["total"] == "0x2" and listed_second["next_offset"] is None
            and {listed_first["entries"][0]["proposal"], listed_second["entries"][0]["proposal"]}
                == {proposal["proposal"], limited["proposal"]}, "Project proposal enumeration skipped/duplicated retained handles")
        client.reject("function.list", {"project": alias["project"], "page": {"offset": 3}}, "service", "limit_exceeded")
        require(client.call("function.list", {"project": foreign["project"]})["entries"] == [],
                "A foreign coordinator enumerated shared proposal handles")
        client.reject("draft.promote_function", {**arguments, "proposal": limited["proposal"]}, "query", "invalid_definition")
        client.call("function.close", {"proposal": limited["proposal"]})
        # Source closure is not evidence destruction; promotion uses retained input rather than a public lookup.
        client.call("view.close", ctx)
        client.call("snapshot.close", {"snapshot": snapshot})
        client.call("project.close", {"project": opened["project"]})
        function_rows(client, proposal, "table_destinations")
        cursor = client.call("listing.page", {"ctx": draft_params(draft), "address": "0x401000", "limit": 1})["continuation"]
        old_generation = draft["generation"]
        race = [client.send("draft.promote_function", arguments) for _ in range(2)]
        replies = [client.receive(identity) for identity in race]
        winners = [reply for reply in replies if "result" in reply]
        losers = [reply for reply in replies if "error" in reply]
        require(len(winners) == len(losers) == 1, "Concurrent promotions did not serialize exact generation adoption")
        check_error(losers[0], "service", "stale_generation")
        promoted = winners[0]["result"]
        promotion_checks(promoted)
        draft = promoted["draft"]
        require(client.call("draft.info", {"draft": draft["draft"]}) == draft,
                "Promotion outcome cannot be recovered without automatically replaying mutation")
        client.reject("listing.resume", {"ctx": {"draft": draft["draft"], "generation": old_generation}, "cursor": cursor},
            "service", "stale_generation")
        client.reject("listing.resume", {"ctx": draft_params(draft), "cursor": cursor}, "cursor", "stale_cursor")
        closed_proposal = proposal["proposal"]
        client.call("function.close", {"proposal": closed_proposal})
        client.reject("function.results", {"proposal": closed_proposal, "collection": "tables"}, "service", "invalid_handle")
        require(int(client.call("function.list", {"project": alias["project"]})["total"], 0) == 0,
                "Explicit proposal close leaked registry retention")
        contribution = promoted["definition"]["contribution_id"]
        references = client.call("catalog.query", {"ctx": draft_params(draft), "catalog": "ref"})["entries"]
        switch_references(references, contribution)
        allocations = client.call("catalog.query", {"ctx": draft_params(draft), "catalog": "contribution"})["entries"]
        require(len(allocations) == 1 and allocations[0]["kind"] == "code" and allocations[0]["size"] == "0x28",
                "Promotion split native code/table ownership")
        draft = client.call("draft.undo", draft_params(draft))
        require(not draft["dirty"] and not client.call("catalog.query", {"ctx": draft_params(draft), "catalog": "ref"})["entries"],
                "Undo after proposal close retained scan-created references")
        draft = client.call("draft.redo", draft_params(draft))
        switch_references(client.call("catalog.query", {"ctx": draft_params(draft), "catalog": "ref"})["entries"], contribution)
        draft, _ = apply(client, draft, [{"op": "decide", "id": [row["reference"]["id"] for row in references], "state": "accepted"}])
        require(len(draft["undo"]) == 1, "An unchanged restore created a history group")
        client.call("draft.check", {**draft_params(draft), "module_id": "module-main"})
        preview = client.call("draft.preview", {**draft_params(draft), "description": "Preview explicit function review"})
        require(preview["changes"]["files"] and canonical(project) == before, "Preview changed canonical mapping files")
        saved = commit(client, alias["project"], draft, "rpc-function-review")
        require(saved["status"] == "committed" and commit(client, alias["project"], draft, "rpc-function-review") == saved,
                "Promotion lost guarded commit retry identity")
        receipt = client.call("history.get", {"project": alias["project"], "receipt_id": saved["receipt_id"]})
        require(receipt["after_digest"] == saved["after_digest"], "Promotion receipt omitted durable after identity")
    with Client(service, root) as client:
        reopened = client.call("project.open", {"path": str(project), "image": str(image)})
        require(client.call("operation.status", {"project": reopened["project"], "operation_id": "rpc-function-review"})["status"]
            == "committed", "Reviewed publication outcome lost on native restart")
        client.reject("function.results", {"proposal": closed_proposal, "collection": "tables"}, "service", "invalid_handle")
        require(int(client.call("function.list", {"project": reopened["project"]})["total"], 0) == 0,
                "Transient function registry was incorrectly persisted")
        ctx = view(client, reopened["snapshot"]["snapshot"])
        switch_references(client.call("catalog.query", {"ctx": ctx, "catalog": "ref"})["entries"], contribution, "accepted")
        table = client.call("listing.page", {"ctx": ctx, "address": "0x401023", "limit": 1})
        require(table["rows"][0]["start"] == "0x1020" and table["rows"][0]["end"] == "0x1024"
            and table["rows"][0]["text"].startswith("dd ") and table["rows"][0]["owner_ids"] == [contribution],
                "Reopened listing lost inline storage interpretation")
        output = base / "export"
        job = client.call("job.start", {"kind": "export", "snapshot": reopened["snapshot"]["snapshot"],
            "module_id": "module-main", "output": str(output)})
        wait_job(client, job["job"])
        verify_switch_package(verifier, project, output, image)

    # Bounded wire results must refuse before retaining/adopting native state, not leak a lost handle/group.
    with Client(service, root, ("--response-bytes", "1024")) as client:
        opened = client.call("project.open", {"path": str(foreign_project), "image": str(image)})
        ctx = view(client, opened["snapshot"]["snapshot"])
        client.reject("function.discover", {"ctx": ctx, "address": "0x401000"}, "protocol", "response_limit")
        require(int(client.call("function.list", {"project": opened["project"]})["total"], 0) == 0,
                "Response-limited discovery leaked a retained handle")
    with Client(service, root, ("--response-bytes", "2048")) as client:
        opened = client.call("project.open", {"path": str(foreign_project), "image": str(image)})
        ctx = view(client, opened["snapshot"]["snapshot"])
        proposal = client.call("function.discover", {"ctx": ctx, "address": "0x401000"})
        draft = client.call("draft.begin", {"snapshot": opened["snapshot"]["snapshot"]})
        before_draft = client.call("draft.info", {"draft": draft["draft"]})
        client.reject("draft.promote_function", {**draft_params(draft), "proposal": proposal["proposal"],
            "description": "x" * 4096, "review": REVIEW}, "protocol", "response_limit")
        require(client.call("draft.info", {"draft": draft["draft"]}) == before_draft,
                "Promotion response preflight adopted an unreturnable history group")
        client.call("function.close", {"proposal": proposal["proposal"]})


def detached_function_workflow(service, root):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
    import verify_export as verifier
    from verify_coff import Coff

    for short_edge in (True, False):
        base = root / ("detached-short" if short_edge else "detached-rel32")
        base.mkdir()
        image = base / "image.exe"
        image_data = detached_image(short_edge)
        image.write_bytes(image_data)
        project = base / "project"
        switch_project(project, image_data)
        before = canonical(project)
        with Client(service, root) as client:
            opened = client.call("project.open", {"path": str(project), "image": str(image)})
            ctx = view(client, opened["snapshot"]["snapshot"])
            proposal = client.call("function.discover", {"ctx": ctx, "address": "0x401020"})
            require(proposal["membership_ambiguous"] and function_rows(client, proposal, "detached") == [{"target_rva": "0x1000"}],
                    "Detached native root was not retained as explicit review evidence")
            draft = client.call("draft.begin", {"snapshot": opened["snapshot"]["snapshot"]})
            info_before = client.call("draft.info", {"draft": draft["draft"]})
            arguments = {**draft_params(draft), "proposal": proposal["proposal"], "description": "Review selected native detached root",
                "review": {**REVIEW, "name": "_detached", "review_uncertainty": True, "detached_roots": ["0x401000"]}}
            if short_edge:
                client.reject("draft.promote_function", arguments, "query", "invalid_definition")
                require(client.call("draft.info", {"draft": draft["draft"]}) == info_before and canonical(project) == before,
                        "Detached short-edge refusal left partial native ownership/history")
                client.call("function.close", {"proposal": proposal["proposal"]})
                client.call("draft.discard", draft_params(draft))
                continue
            client.reject("draft.promote_function", {**arguments, "review": {**arguments["review"], "review_uncertainty": False}},
                "query", "invalid_definition")
            promoted = client.call("draft.promote_function", arguments)
            draft = promoted["draft"]
            require(len(draft["undo"]) == 1 and promoted["operation"]["changed"], "Detached roots were not one atomic group")
            client.call("function.close", {"proposal": proposal["proposal"]})
            allocations = client.call("catalog.query", {"ctx": draft_params(draft), "catalog": "contribution"})["entries"]
            require({(int(row["rva"], 0), int(row["size"], 0)) for row in allocations} == {(0x1000, 1), (0x1020, 5)},
                    "Native selected-root extents were dropped or duplicated")
            refs = client.call("catalog.query", {"ctx": draft_params(draft), "catalog": "ref"})["entries"]
            require(len(refs) == 1 and refs[0]["reference"]["kind"] == "rel32"
                and refs[0]["reference"]["state"] == "accepted" and refs[0]["reference"]["source"] == "0x1021"
                and refs[0]["reference"]["observed_target"] == "0x1000" and refs[0]["reference"]["target"].startswith("anchor:"),
                    "Detached REL32 did not retain an explicit unresolved contribution anchor")
            created = {identity for effect in promoted["operation"]["effects"] for identity in effect["created_ids"]}
            require({row["id"] for row in allocations} <= created and refs[0]["reference"]["id"] in created,
                    "Atomic promotion effects omitted selected detached allocations/reference")
            draft, _ = apply(client, draft, [{"op": "decide", "id": refs[0]["reference"]["id"], "state": "accepted"}])
            client.call("draft.check", {**draft_params(draft), "module_id": "module-main"})
            client.call("draft.preview", {**draft_params(draft), "description": "Preview detached allocation review"})
            saved = commit(client, opened["project"], draft, "rpc-detached-rel32")
            output = base / "export"
            job = client.call("job.start", {"kind": "export", "snapshot": saved["snapshot"]["snapshot"],
                "module_id": "module-main", "output": str(output)})
            wait_job(client, job["job"])
            report, object_path = verifier.verify(project, output, image, "module-main")
            require(report["status"] == "passed", "Independent detached package verification failed")
            coff = Coff(object_path)
            coff.check_layout()
            require(sorted(section["size"] for section in coff.sections) == [1, 5], "Raw detached COFF allocations changed")
            source = next(section for section in coff.sections if section["size"] == 5)
            relocations = coff.relocations(source)
            require(len(relocations) == 1 and relocations[1][0] == 0x14,
                    "Detached native reference was not serialized as COFF REL32")


def names_list_workflow(service, root):
    """A names list over RPC: a preview that changes nothing, then one undoable group, then nothing."""
    _, image, project, _ = import_fixture(root / "names-list")
    names = image.parent / "names.csv"
    names.write_bytes("address,name\r\n0x401100,_rpc_second\r\n0x401180,\"rpc, with a comma\"\r\n0x40110G,_typo\r\n"
                      .encode("utf-8"))
    before = canonical(project)
    with Client(service, root) as client:
        removed = client.receive(client.send("imports.prepare", {}))
        check_error(removed, "protocol", "method_not_found")
        require("Use names.plan and draft.apply_names_list" in removed["error"]["message"],
                "The retired RPC method did not point to the names list")
        opened = client.call("project.open", {"path": str(project), "image": str(image)})
        draft = client.call("draft.begin", {"snapshot": opened["snapshot"]["snapshot"]})
        client.reject("names.plan", {**draft_params(draft), "path": str(names)}, "service", "invalid_path")
    with Client(service, root, ("--import-root", str(image.parent))) as client:
        opened = client.call("project.open", {"path": str(project), "image": str(image)})
        draft = client.call("draft.begin", {"snapshot": opened["snapshot"]["snapshot"]})
        plan = client.call("names.plan", {**draft_params(draft), "path": str(names)})
        require(plan["address_space"] == "va" and plan["image_base"] == "0x400000" and not plan["needs_confirmation"]
                and plan["counts"]["added"] == "0x2" and plan["counts"]["skipped"] == "0x1" and len(plan["digest"]) == 64,
                "names.plan returned the wrong summary: " + json.dumps(plan)[:800])
        skipped = plan["rows"]["entries"]
        require(plan["rows"]["total"] == "0x1" and skipped[0]["line"] == "0x4" and skipped[0]["address"] is None
                and "hex" in skipped[0]["reason"], "names.plan did not page the skipped row: " + json.dumps(skipped))
        changes = client.call("names.plan", {**draft_params(draft), "path": str(names), "rows": "changes"})["rows"]["entries"]
        require([row["name"] for row in changes] == ["_rpc_second", "rpc, with a comma"]
                and all(row["outcome"] == "add" and row["kind"] == "function" for row in changes),
                "names.plan did not list the names it adds: " + json.dumps(changes))
        require(client.call("draft.info", {"draft": draft["draft"]})["generation"] == draft["generation"], "names.plan changed the draft")
        client.reject("draft.apply_names_list", {**draft_params(draft), "path": str(names), "expected_digest": "0" * 64,
                                                 "description": "Stale"}, "service", "conflict")
        applied = client.call("draft.apply_names_list", {**draft_params(draft), "path": str(names),
                                                         "expected_digest": plan["digest"], "description": "Names from the list"})
        require(applied["changed"] and applied["draft"]["undo"] == ["Names from the list"], "The names list was not one undo step")
        again = client.call("names.plan", {**draft_params(applied["draft"]), "path": str(names)})
        require(again["counts"]["added"] == "0x0" and again["counts"]["unchanged"] == "0x2", "The same list would apply twice")
        repeated = client.call("draft.apply_names_list", {**draft_params(applied["draft"]), "path": str(names),
                                                          "expected_digest": again["digest"], "description": "Again"})
        require(not repeated["changed"] and repeated["draft"]["generation"] == applied["draft"]["generation"],
                "Applying the same list twice changed the draft")
        # Twenty function rows that nothing calls: a warning, and apply only with the explicit yes.
        doubtful = image.parent / "doubtful.csv"
        doubtful.write_text("".join(f"0x{0x401101 + i:x},_unused{i}\n" for i in range(20)), encoding="utf-8")
        asked = client.call("names.plan", {**draft_params(repeated["draft"]), "path": str(doubtful)})
        require(asked["needs_confirmation"] and asked["warnings"] and asked["counts"]["added"] == "0x14",
                "names.plan did not ask about a list whose functions nothing calls: " + json.dumps(asked)[:800])
        client.reject("draft.apply_names_list", {**draft_params(repeated["draft"]), "path": str(doubtful),
                                                 "expected_digest": asked["digest"], "description": "Doubtful"},
                      "service", "invalid_request")
        confirmed = client.call("draft.apply_names_list", {**draft_params(repeated["draft"]), "path": str(doubtful),
                                                           "expected_digest": asked["digest"], "description": "Doubtful",
                                                           "confirm_uncalled_functions": True})
        require(confirmed["changed"], "A confirmed names list was not applied")

        draft = confirmed["draft"]
        replacement = image.parent / "replace.csv"
        original_csv = "0x401100,_reviewed\n0x401180,_leave_existing\n0x401190,_also_add\n0x401194,_rpc_second\n"
        replacement.write_text(original_csv, encoding="utf-8")
        params = {**draft_params(draft), "path": str(replacement)}
        default = client.call("names.plan", {**params, "page": {"limit": 1}})
        candidate = default["rows"]["entries"][0]
        require(default["counts"]["renamed"] == "0x0" and candidate["line"] == "0x1"
                and candidate["address"] == "0x401100" and candidate["current_name"] == "_rpc_second"
                and candidate["name"] == "_reviewed" and candidate["replacement_available"],
                "Plain CSV conflicts were not offered for explicit review")
        following = client.call("names.plan", {**params, "page": {"offset": default["rows"]["next_offset"]}})
        require(following["rows"]["entries"][0]["line"] == "0x2", "Names paging lost the source line number")
        other_id = following["rows"]["entries"][0]["symbol"]
        client.reject("names.plan", {**params, "replace_lines": [4]}, "service", "invalid_request")
        client.reject("names.plan", {**params, "replace_lines": [1, "0x1"]}, "service", "invalid_request")
        reviewed = client.call("names.plan", {**params, "replace_lines": [candidate["line"]], "rows": "changes"})
        require([(row["line"], row["outcome"]) for row in reviewed["rows"]["entries"]] == [("0x1", "rename"), ("0x3", "add")],
                "Replacement was missing from the changes page or included an unselected row")
        request = {**params, "expected_digest": reviewed["digest"], "description": "One replacement plus one addition",
                   "replace_lines": [1]}
        client.reject("draft.apply_names_list", {**request, "replace_lines": []}, "service", "conflict")
        client.reject("draft.apply_names_list", {**request, "replace_lines": [2]}, "service", "conflict")
        replacement.write_text(original_csv.replace("_reviewed", "_never_reviewed"), encoding="utf-8")
        client.reject("draft.apply_names_list", request, "service", "conflict")
        replacement.write_text(original_csv, encoding="utf-8")
        require(client.call("draft.info", {"draft": draft["draft"]})["generation"] == draft["generation"],
                "A stale or mismatched replacement partially applied")
        renamed = client.call("draft.apply_names_list", request)["draft"]
        require(symbol(client, draft_params(renamed), candidate["symbol"])["name"] == "_reviewed"
                and symbol(client, draft_params(renamed), other_id)["name"] == "rpc, with a comma",
                "The scoped apply changed the wrong symbol or lost the stable ID")
        undone = client.call("draft.undo", draft_params(renamed))
        require(symbol(client, draft_params(undone), candidate["symbol"])["name"] == "_rpc_second"
                and not client.call("catalog.query", {"ctx": draft_params(undone), "catalog": "symbol",
                                                      "query": {"name": "_also_add"}})["entries"],
                "One undo did not remove both the replacement and the addition")
        client.reject("draft.apply_names_list", request, "service", "stale_generation")
        client.reject("draft.apply_names_list", {**request, **draft_params(undone)}, "service", "conflict")

        move_params = {**params, **draft_params(undone)}
        before_move = client.call("names.plan", {**move_params, "replace_lines": [1]})
        old_request = {**move_params, "expected_digest": before_move["digest"], "replace_lines": [1],
                       "description": "Refuse a replacement after an RVA move"}
        moved, _ = apply(client, undone, [{"op": "symbol", "id": candidate["symbol"], "address": "0x401198"}])
        require(symbol(client, draft_params(moved), candidate["symbol"])["rva"] == "0x1198", "Concurrent RVA move did not happen")
        client.reject("draft.apply_names_list", old_request, "service", "stale_generation")
        client.reject("draft.apply_names_list", {**old_request, **draft_params(moved)}, "service", "conflict")
        after_move = client.call("names.plan", {**params, **draft_params(moved), "rows": "all"})
        require(after_move["rows"]["entries"][0]["outcome"] == "add"
                and client.call("draft.info", {"draft": moved["draft"]})["generation"] == moved["generation"],
                "The moved target was harmless only because the old line did not change meaning")
        client.call("draft.discard", draft_params(moved))
    require(canonical(project) == before, "A names list draft wrote to the project")


def compact_names_fixture(root):
    root.mkdir(parents=True, exist_ok=True)
    _, image, project, _ = import_fixture(root / "names-compact")
    names = image.parent / "compact.csv"
    count = 5000
    data = bytearray(image.read_bytes())
    pe = struct.unpack_from("<I", data, 0x3c)[0]
    optional = pe + 24
    sections = optional + struct.unpack_from("<H", data, pe + 20)[0]
    last = sections + (struct.unpack_from("<H", data, pe + 6)[0] - 1) * 40
    rva = struct.unpack_from("<I", data, last + 12)[0]
    extent = count * 4 + 0x100
    size = (rva + extent + 0xfff) & ~0xfff
    struct.pack_into("<I", data, last + 8, extent)
    struct.pack_into("<I", data, optional + 56, size)
    image.write_bytes(data)
    shutil.rmtree(project); switch_project(project, bytes(data))
    manifest = project / "project.toml"
    manifest.write_text(manifest.read_text(encoding="utf-8").replace("image_size = 0x4000", f"image_size = 0x{size:x}"), encoding="utf-8", newline="\n")
    names.write_text("".join(f"0x{0x400000 + rva + 4*i:x},_native_{i},4,data\n" for i in range(count)), encoding="utf-8")
    return image, project, names, count


def names_list_compact_workflow(service, root):
    image, project, names, count = compact_names_fixture(root)
    allow = ("--import-root", str(image.parent))
    with Client(service, root, allow) as client:
        opened = client.call("project.open", {"path": str(project), "image": str(image)})
        draft = client.call("draft.begin", {"snapshot": opened["snapshot"]["snapshot"]})
        plan = client.call("names.plan", {**draft_params(draft), "path": str(names)})
        require(int(plan["counts"]["added"], 0) == count, "Compact names fixture lost rows")
        applied = client.call("draft.apply_names_list", {**draft_params(draft), "path": str(names), "expected_digest": plan["digest"], "description": "Native names"})
        draft = applied["draft"]
        preview = client.call("draft.preview", {**draft_params(draft), "description": "Save native names", "compact": True})
        entity_count = int(preview["changes"]["entity_count"], 0)
        require(entity_count >= count and len(json.dumps(preview)) < 128 * 1024, "Preview expanded bulk identities")
        saved = commit(client, opened["project"], draft, "names-compact-save")
        require(saved["status"] == "committed" and not saved["changed_ids"] and int(saved["changed_count"], 0) == entity_count, "Commit did not stay compact")
        def status_page(offset):
            return client.call("operation.status", {"project": opened["project"], "operation_id": "names-compact-save", "page": {"offset": offset, "limit": 128}})
        first = status_page(0)
        require(first["changed_digest"] == preview["changes"]["entity_digest"] and len(first["ids"]["entries"]) == 128, "Status lost compact identity proof")
        history = client.call("history.list", {"project": opened["project"], "compact": True, "page": {"limit": 1}})
        require(int(history["entries"][0]["changed_count"], 0) == entity_count, "History list expanded or lost bulk count")
        receipt = client.call("history.get", {"project": opened["project"], "receipt_id": saved["receipt_id"], "compact": True})
        require(receipt["after_digest"] == saved["after_digest"] and len(json.dumps(receipt)) < 128 * 1024, "History receipt did not stay compact")
    with Client(service, root, allow) as client:
        opened = client.call("project.open", {"path": str(project), "image": str(image)})
        status = status_page(128)
        require(status["status"] == "committed" and int(status["ids"]["total"], 0) == entity_count
                and len(status["ids"]["entries"]) == 128 and not set(status["ids"]["entries"]) & set(first["ids"]["entries"]), "Restart lost paged compact IDs")


def claims_workflow(service, root):
    from support.synthetic_fixture import image_bytes

    image = root / "claims.exe"
    image.write_bytes(image_bytes())
    project = root / "claim-project"
    with Client(service, root) as client:
        opened = client.call("project.create", {"path": str(project), "image": str(image), "name": "Claims fixture"})
        snapshot = opened["snapshot"]["snapshot"]
        draft = client.call("draft.begin", {"snapshot": snapshot})
        other = client.call("draft.begin", {"snapshot": snapshot})
        section, = client.call("catalog.query", {"ctx": draft_params(draft), "catalog": "section", "query": {"name": ".bss"}})["entries"]
        original = canonical(project)
        draft, _ = apply(client, draft, [
            {"op": "claim-group", "id": "replicas", "add": True, "label": "Copies", "expected_copies": 2},
            {"op": "claim", "id": "copy", "add": True, "address_space": "rva", "section": section["id"], "start": 0x5000, "end": 0x5010,
             "content": "zero-bss", "reason": "Working attribution", "replica_group": "replicas", "replica_slot": "first"},
            {"op": "grade", "subject_kind": "claim", "subject": "copy", "axis": "identity",
             "grade": "inferred", "basis": "Possible duplicate"},
        ])
        stale = draft_params(draft)
        other, _ = apply(client, other, [{"op": "module", "id": "other", "add": True, "name": "Independent", "object_path": "independent.obj"}])
        commit(client, opened["project"], other, "claims-independent-change")
        original = canonical(project)
        draft = client.call("draft.rebase", draft_params(draft))["draft"]
        client.reject("draft.apply", {**stale, "description": "Stale", "operations": [{"op": "claim", "id": "copy", "remove": True}]},
                      "service", "stale_generation")
        symbol_op = {"op": "symbol", "id": "piece", "add": True, "name": "_piece", "kind": "data",
                     "binding": "external", "address_space": "rva", "address": 0x5004, "size": 4}
        refused = client.receive(client.send("draft.apply", {**draft_params(draft), "description": "Overlap", "operations": [symbol_op]}))
        require("error" in refused and "overlaps" in json.dumps(refused), f"Claim did not refuse overlap: {refused}")
        draft, _ = apply(client, draft, [
            {"op": "split-claim", "id": "copy", "address_space": "rva", "ranges": [{"symbol": "piece", "start": 0x5004, "end": 0x5008}],
             "residual_ids": ["head", "tail"]},
            symbol_op,
            {"op": "grade", "subject_kind": "symbol", "subject": "piece", "axis": "extent",
             "grade": "attested", "basis": "Exact bytes"},
        ])
        ctx = draft_params(draft)
        claim = client.call("inspect.claim", {"ctx": ctx, "id": "tail"})
        require(claim["claim"]["replica_slot"] == "first" and claim["grades"]["identity"]["grade"] == "inferred",
                "Residual lost its copy identity or grade")
        named = client.call("inspect.symbol", {"ctx": ctx, "id": "piece"})
        require(named["claim_origins"][0]["reason"] == "Working attribution" and
                named["grades"]["extent"]["end"] == "0x5008", "Split lost origin or extent")
        for catalog, grade, axis, count in [("claim", "inferred", "identity", 2), ("symbol", "attested", "extent", 1)]:
            rows = client.call("catalog.query", {"ctx": ctx, "catalog": catalog, "query": {"grade": grade, "axis": axis}})
            require(int(rows["total"], 0) == count, "Stored grade filter missed a subject")
        preview = client.call("draft.preview", {**ctx, "description": "Review split"})
        require(preview["changes"]["files"] and canonical(project) == original, "Split preview published changes")
        draft = client.call("draft.undo", ctx)
        restored = client.call("inspect.claim", {"ctx": draft_params(draft), "id": "copy"})
        require(restored["claim"]["end"] == "0x5010", "Undo did not restore claim geometry")
        # grow = true on a symbol update grows its allocation over free bytes, and a claim on the bytes stops it.
        draft, _ = apply(client, draft, [
            {"op": "module", "id": "grow-module", "add": True, "name": "Grow", "object_path": "grow.obj"},
            {"op": "contribution", "id": "grow-owner", "add": True, "module": "grow-module", "section": section["id"],
             "address_space": "rva", "address": 0x5020, "size": 4, "kind": "bss"},
            {"op": "symbol", "id": "grower", "add": True, "name": "_grower", "kind": "data", "binding": "external",
             "contribution": "grow-owner", "address_space": "rva", "address": 0x5020, "size": 4},
            {"op": "claim", "id": "late", "add": True, "address_space": "rva", "section": section["id"], "start": 0x5030,
             "end": 0x5040, "content": "zero-bss", "reason": "Unknown bytes"},
        ])
        blocked = client.receive(client.send("draft.apply", {**draft_params(draft), "description": "Grow into a claim",
                                                             "operations": [{"op": "symbol", "id": "grower", "size": 0x18, "grow": True}]}))
        require("error" in blocked and "in claim late" in json.dumps(blocked) and "Split the claim or remove it" in json.dumps(blocked),
                f"A claim did not stop growth: {blocked}")
        client.reject("draft.apply", {**draft_params(draft), "description": "Grow without a size",
                                      "operations": [{"op": "symbol", "id": "grower", "name": "_other", "grow": True}]},
                      "codec", "invalid_request")
        # Without grow, a size past the allocation is refused; a resize earlier in the same batch makes room.
        past = client.receive(client.send("draft.apply", {**draft_params(draft), "description": "Size past the allocation",
                                                          "operations": [{"op": "symbol", "id": "grower", "size": 8}]}))
        require("error" in past and "Symbol _grower would end at VA" in json.dumps(past)
                and "past its allocation grow-owner" in json.dumps(past) and "add grow = true" in json.dumps(past),
                f"A size past the allocation was not refused: {past}")
        draft, _ = apply(client, draft, [{"op": "resize", "id": "grow-owner", "end": 0x5028, "address_space": "rva"},
                                         {"op": "symbol", "id": "grower", "size": 8}])
        draft, _ = apply(client, draft, [{"op": "symbol", "id": "grower", "size": 8, "grow": True}])
        owner, =[row for row in client.call("catalog.query", {"ctx": draft_params(draft), "catalog": "contribution"})["entries"]
                  if row["id"] == "grow-owner"]
        require(owner["size"] == "0x8", f"grow did not grow the allocation: {owner}")
        # A claim with no owner that lies whole inside the grown bytes is removed, and a claim origin row says where the
        # symbol's bytes came from. The partly covered claim still stops growth, as above.
        draft, _ = apply(client, draft, [{"op": "claim", "id": "whole", "add": True, "address_space": "rva", "section": section["id"],
                                          "start": 0x5028, "end": 0x502c, "content": "zero-bss", "reason": "Unknown bytes"}])
        draft, _ = apply(client, draft, [{"op": "symbol", "id": "grower", "size": 0x10, "grow": True}])
        ctx = draft_params(draft)
        claims = [row["id"] for row in client.call("catalog.query", {"ctx": ctx, "catalog": "claim"})["entries"]]
        require("whole" not in claims and "late" in claims, f"Growth did not remove only the whole claim: {claims}")
        grown = client.call("inspect.symbol", {"ctx": ctx, "id": "grower"})
        origins = grown["claim_origins"]
        require(len(origins) == 1 and origins[0]["former_claim"] == "whole" and origins[0]["end"] == "0x502c"
                and origins[0]["reason"] == "Unknown bytes", f"The removed claim has no origin row: {origins}")
        saved = commit(client, opened["project"], draft, "claims-grow")
        require(saved["status"] == "committed", f"The grown symbol did not commit: {saved}")
    # The journal entry, with grow in it, reads back when the project opens again.
    with Client(service, root) as client:
        reopened = client.call("project.open", {"path": str(project), "image": str(image)})
        require(not reopened["mutation_frozen"] and "journal_problems" not in reopened, f"The grow journal entry froze the project: {reopened}")
        status = client.call("operation.status", {"project": reopened["project"], "operation_id": "claims-grow"})
        require(status["status"] == "committed", f"The grow journal entry did not read back: {status}")
    # A journal file that does not load moves out of the journal on request, and the project accepts changes again.
    broken = project / ".local" / "diffzilla" / "service" / "operations" / (hashlib.sha256(b"broken").hexdigest() + ".json")
    broken.write_text("not json", encoding="utf-8")
    with Client(service, root) as client:
        reopened = client.call("project.open", {"path": str(project), "image": str(image)})
        require(reopened["mutation_frozen"] and len(reopened.get("journal_problems", [])) == 1, f"The broken file was not listed: {reopened}")
        listed = reopened["journal_problems"][0]["file"]
        client.reject("operation.abandon_unknown", {"project": reopened["project"], "journal_file": "../" + broken.name},
                      "service", "invalid_request")
        client.reject("operation.abandon_unknown", {"project": reopened["project"], "journal_file": listed, "operation_id": "claims-grow"},
                      "protocol", "invalid_params")
        moved = client.call("operation.abandon_unknown", {"project": reopened["project"], "journal_file": listed})
        require(moved["journal_file"] == listed and moved["moved_to"] == ".local/diffzilla/service/operations/unreadable/" + broken.name
                and not moved["mutation_frozen"] and "journal_problems" not in moved
                and moved["warnings"][0].endswith("Check the saved mapping before continuing."), f"The file did not move: {moved}")
        require(not broken.exists() and (broken.parent / "unreadable" / broken.name).read_text(encoding="utf-8") == "not json",
                "The moved file was lost or changed")
        client.call("draft.begin", {"snapshot": reopened["snapshot"]["snapshot"]})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service", type=Path, required=True)
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--work-dir", type=Path)
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()
    if args.work_dir:
        args.work_dir.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="rpc-synthetic-", dir=args.work_dir)).resolve()
    try:
        image = source_image()
        image_path = root / "image.exe"
        image_path.write_bytes(image)
        project = root / "project-λ"
        project_fixture(project, image)
        workflow(args.service.resolve(), root, project, image_path)
        creation_and_wide_addresses(args.service.resolve(), root)
        claims_workflow(args.service.resolve(), root)
        function_workflow(args.service.resolve(), root)
        detached_function_workflow(args.service.resolve(), root)
        names_list_workflow(args.service.resolve(), root)
        names_list_compact_workflow(args.service.resolve(), root)
        if args.cli:
            checked = subprocess.run([str(args.cli.resolve()), "check", str(project), "--module", "module-main", "--image", str(image_path)],
                                     capture_output=True, timeout=TIMEOUT)
            require(checked.returncode == 0, f"Existing CLI canonical check: {checked.stdout!r} {checked.stderr!r}")
        print("Native service RPC synthetic workflow passed")
    finally:
        if args.keep:
            print(f"Preserved synthetic inputs: {root}")
        else:
            shutil.rmtree(root)


if __name__ == "__main__":
    main()
