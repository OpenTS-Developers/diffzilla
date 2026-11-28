"""Validate portable legacy-MSVC observations; optionally check the native lexer against real tools.

The optional compiler run compiles synthetic sources only. Generated objects are read, never executed.
It flattens tokens as a test oracle, not as a supported production replay method.
"""
import argparse
import copy
import ctypes
import json
import ntpath
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import probe_compile_responses as probe


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def inputs(case):
    name = case.get("name", "options.rsp")
    files = {} if case.get("no_response") else {name: case["data"]}
    files.update(case.get("extra", {}))
    token = "@" + ('"' + name + '"' if case.get("quoted") else name)
    args = ["/nologo", "/c", "/Od", "/Zl"]
    if case.get("full"):
        args.append(token)
    else:
        args += ["/Foresult.obj", *case.get("before", [])]
        if not case.get("no_response"):
            args.append(token)
        args += [*case.get("after", []), "response.c"]
    env = {key: case.get(key) for key in ["CL", "_CL_"]}
    env.update(case.get("extra_environment", {}))
    return args, files, env


def expected(case_id):
    failures = {"response-name-literal-quotes", "text-escaped", "doubled-quotes", "environment-newline"}
    if case_id in failures:
        return 2, []
    value = {"multiline": 12, "argument-after": 4, "environment-order": 31, "multiple-files": 41,
             "nested-final": 41, "nested-relative": 81, "source-relative": 71, "source-output-spaces": 51,
             "zero-followed-by-line": 12, "link-parent-reference": 111, "nonascii-source": 91}.get(case_id, 11)
    if case_id.startswith("utf"):
        value = -123
    if case_id.startswith("long-line-"):
        value = 101
    fact = {"file": "result.obj", "response_value": value}
    if case_id == "source-relative":
        return 0, [fact]
    fact.update(environment_only={"environment-response": 61, "post-environment-response": 62,
        "vertical-whitespace": 23, "hash-environment": 63, "hash-response": 63,
        "comment-looking-token": 22, "literal-percent-reference": 65, "hash-environment-reference": 67,
        "hash-file-reference": 67, "environment-vertical-whitespace": 73}.get(case_id, -456),
        response_text_hex=("two words" if case_id in {"text-outer-quotes", "direct-argv"} else "default").encode().hex(),
        token_text_hex={"direct-argv": "alpha beta", "quoted-token": "alpha beta",
            "literal-quoted-token": '"alpha beta"', "quoted-newline": "alpha",
            "quoted-carriage-return": "alpha beta"}.get(case_id, "unset").encode().hex())
    if case_id == "source-output-spaces":
        fact["file"] = "object space.obj"
    if case_id == "output-directory":
        fact["file"] = "object dir/response.obj"
    return 0, [fact]


def facts(objects):
    return [{k: v for k, v in obj.items() if k != "sha256"} for obj in objects]


def validate(summary, profile):
    require(summary["schema"] == 1 and summary["profile"] == profile, "Wrong observation schema/profile")
    require(summary["generated_outputs_executed"] is False, "Generated-output execution is forbidden")
    require(summary["ansi_codepage"] == 1251, "These pinned observations cover ACP 1251 only")
    major = "11." if profile == "msvc5" else "12."
    require(summary["compiler_version"].startswith(major), "Compiler profile/version mismatch")
    require(summary["collector_sha256"] == probe.sha((ROOT / "tools/probe_compile_responses.py").read_bytes()), "Collector changed")
    require(summary["source_sha256"] == probe.sha(probe.SOURCE.read_bytes()), "Probe source changed")
    require(summary["coff_reader_sha256"] == probe.sha((ROOT / "tools/coff_reader.py").read_bytes()), "COFF reader changed")
    parent = json.loads((ROOT / ("tests/fixtures/diff-toolchain/vc" + ("5" if profile == "msvc5" else "6") + "-observed.json")).read_text(encoding="utf-8"))
    require(summary["tool_hashes"]["CL.EXE"] == parent["tool_hashes"]["CL.EXE"], "Compiler differs from P0 observations")
    for digest in summary["tool_hashes"].values():
        require(re.fullmatch(r"[0-9a-f]{64}", digest), "Invalid tool hash")
    definitions = probe.cases(probe.SOURCE.read_bytes(), summary["ansi_codepage"])
    require(len(definitions) == 46 and [c["id"] for c in definitions] == [c["id"] for c in summary["cases"]], "Missing/reordered observation")
    for case, row in zip(definitions, summary["cases"]):
        args, files, env = inputs(case)
        require(row["argv"] == args and row["files"] == {k: v.hex() for k, v in files.items()} and
                row["environment"] == env and row["links"] == case.get("links", {}), "Observation input changed: " + case["id"])
        status, objects = expected(case["id"])
        require(row["exit_code"] == status and facts(row["objects"]) == objects, "Observed compiler semantics changed: " + case["id"])
        if case["id"].startswith("utf"):
            require(row["diagnostics"] == ["D4024", "D4027"], "BOM no longer silently ignored as a filename")
        for obj in row["objects"]:
            require(re.fullmatch(r"[0-9a-f]{64}", obj["sha256"]), "Invalid object hash")
    return definitions


class Lexer:
    def __init__(self, program, work):
        self.program, self.work, self.cache = program, work, {}

    def words(self, data, kind):
        key = data, kind
        if key not in self.cache:
            path = self.work / "lexer-input.bin"
            path.write_bytes(data)
            run = subprocess.run([str(self.program), "--lex-file", str(path), kind], capture_output=True, timeout=15)
            require(run.returncode == 0, "Native lexer failed: " + run.stderr.decode("utf-8", errors="replace"))
            rows = json.loads(run.stdout)
            for row in rows:
                require(0 <= row["begin"] <= row["end"] <= len(data) and row["line"] >= 1, "Invalid native source range")
            self.cache[key] = [bytes.fromhex(row["hex"]) for row in rows]
        return self.cache[key]

    def expand(self, case, codepage):
        args, files, env = inputs(case)
        codec = "cp" + str(codepage)
        expanded = []
        def add(word, stack=()):
            if not word.startswith(b"@"):
                expanded.append(word.decode(codec))
                return
            # Actual legacy compiler paths use DOS lexical normalization before links.
            name = ntpath.normpath(word[1:].decode(codec)).replace("\\", "/")
            require(name in files and name not in stack and len(stack) < 16, "Missing/cyclic test response: " + name)
            for child in self.words(files[name], "response"):
                add(child, (*stack, name))
        for word in self.words((env["CL"] or "").encode(codec), "environment"):
            add(word)
        for arg in args:
            add(arg.encode(codec))  # Already structured arguments: never re-lex them.
        for word in self.words((env["_CL_"] or "").encode(codec), "environment"):
            add(word)
        return expanded


def lexer_checks(lexer, definitions, codepage):
    known = [
        (b'/DVALUE=11 "/DTEXT=\\\"two words\\\""', "response", [b'/DVALUE=11', b'/DTEXT="two words"']),
        (b'/DTOKEN="alpha""beta"', "response", [b'/DTOKEN=alpha"beta']),
        (b'"alpha\r\nbeta"', "response", [b'alpha', b'beta']),
        (b'"alpha\r\nbeta"', "environment", [b'alpha\r\nbeta']),
        (b'one\0ignored\ntwo', "response", [b'one', b'two']),
        (b'one\x1aignored\ntwo', "response", [b'one']),
        (b'"alpha\r', "response", [b'alpha\r']),
        (b'"" # %NAME%', "response", [b'', b'#', b'%NAME%']),
    ]
    for data, kind, result in known:
        require(lexer.words(data, kind) == result, "Native lexer disagrees with byte grammar")
    outputs = {}
    for case in definitions:
        if case.get("quoted"):
            require(inputs(case)[0][-2] == '@"options space.rsp"', "Literal quotes in structured argv disappeared")
            continue
        outputs[case["id"]] = lexer.expand(case, codepage)
    require('/DVALUE=111' in outputs["link-parent-reference"] and '/DVALUE=112' not in outputs["link-parent-reference"], "Wrong DOS path semantics")
    require(outputs["environment-order"].index('/DVALUE=21') < outputs["environment-order"].index('/DVALUE=11') < outputs["environment-order"].index('/DVALUE=31'), "Option sources reordered")
    return outputs


def response_names(case):
    extra_references = {
        "environment-response": "environment.rsp", "post-environment-response": "environment.rsp",
        "multiple-files": "second.rsp", "nested-final": "inner.rsp", "nested-relative": "inner.rsp",
        "literal-percent-reference": "%RSP_CASE%.rsp", "hash-environment-reference": "hash#name.rsp",
        "hash-file-reference": "hash#name.rsp", "link-parent-reference": "child.rsp",
    }
    names = [] if case.get("no_response") else [case.get("name", "options.rsp")]
    extra = extra_references.get(case["id"])
    if case["id"].startswith("long-line-"):
        extra = "inner file.rsp"
    if extra:
        names.append(extra)
    return names


def capture_checks(program, lexer, summary, definitions, parent):
    if os.name != "nt" or ctypes.windll.kernel32.GetACP() != 1251:
        print("Windows ACP 1251 graph adapter unavailable; portable observations still checked")
        return
    for case in definitions:
        work = parent / (summary["profile"] + "-" + case["id"])
        work.mkdir()
        for directory in case.get("directories", []):
            (work / probe.portable_name(directory)).mkdir(parents=True, exist_ok=True)
        for link, target in case.get("links", {}).items():
            try:
                (work / probe.portable_name(link)).symlink_to(work / probe.portable_name(target), target_is_directory=True)
            except OSError:
                print("Directory link creation unavailable; normalized DOS dot-path control still checked")
                # input-link/.. normalizes away before access, even without a link.
        args, files, env = inputs(case)
        for name, data in files.items():
            path = work / probe.portable_name(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        request = work / "request.json"
        body = {"cwd": str(work), "argv": args, "environment": env, "profile": summary["profile"]}
        request.write_text(json.dumps(body), encoding="utf-8")
        run = subprocess.run([str(program), "--capture", str(request)], capture_output=True, timeout=15)
        if case.get("quoted"):
            require(run.returncode != 0 and not run.stdout, "Malformed structured response path gained capture authority")
            continue
        require(run.returncode == 0, "Native graph capture failed: " + case["id"] + ": " + run.stderr.decode("utf-8", errors="replace"))
        captured = json.loads(run.stdout)
        expanded = lexer.expand(case, summary["ansi_codepage"])
        require([o["hex"] for o in captured["options"]] == [w.encode("cp1251").hex() for w in expanded], "Native graph changed effective options: " + case["id"])
        reached = response_names(case)
        require(sorted(f["hex"] for f in captured["files"]) == sorted(files[name].hex() for name in reached), "Captured raw file set differs: " + case["id"])
        for file in captured["files"]:
            require(file["sha256"] == probe.sha(bytes.fromhex(file["hex"])), "Captured raw file hash differs")
        require(re.fullmatch(r"[0-9a-f]{64}", captured["fingerprint"]), "Missing response graph identity")


def compiler_checks(compiler, bins, output, profile, definitions, summary, lexer):
    require(os.name == "nt", "Historical compiler parity requires Windows")
    require(ctypes.windll.kernel32.GetACP() == summary["ansi_codepage"], "Compiler code page differs from recorded observation")
    require(probe.sha(compiler.read_bytes()) == summary["tool_hashes"]["CL.EXE"], "Wrong compiler executable")
    for name, digest in summary["tool_hashes"].items():
        require(probe.sha((compiler.parent / name).read_bytes()) == digest, "Compiler component changed: " + name)
    output.mkdir(parents=True, exist_ok=False)
    results = []
    env = probe.environment([compiler.parent, *bins])
    for case in definitions:
        if case.get("quoted"):
            continue  # Intentionally invalid response path; no valid file can be flattened.
        work = output / case["id"]
        work.mkdir()
        (work / "response.c").write_bytes(probe.SOURCE.read_bytes())
        (work / "source space.c").write_bytes(probe.SOURCE.read_bytes())
        for directory in case.get("directories", []):
            (work / probe.portable_name(directory)).mkdir(parents=True, exist_ok=True)
        for relative, data in case.get("extra", {}).items():
            target = work / probe.portable_name(relative)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        args = lexer.expand(case, summary["ansi_codepage"])
        run = subprocess.run([str(compiler), *args], cwd=work, env=env, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, timeout=30, creationflags=subprocess.CREATE_NO_WINDOW)
        (work / "compiler.log").write_bytes(run.stdout)
        objects = [{"file": p.relative_to(work).as_posix(), **probe.object_facts(p.read_bytes())} for p in sorted(work.rglob("*.obj"))]
        status, wanted = expected(case["id"])
        require(run.returncode == status and facts(objects) == wanted, "Native lexer/compiler parity failed: " + profile + "/" + case["id"])
        results.append({"id": case["id"], "exit_code": run.returncode, "objects": objects})
    provenance = {"profile": profile, "mode": "flattened-oracle",
        "generated_outputs_executed": False, "cases": results,
        "checker_sha256": probe.sha(Path(__file__).read_bytes()),
        "lexer_binary_sha256": probe.sha(lexer.program.read_bytes()), "tool_hashes": summary["tool_hashes"]}
    (output / "parity.json").write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lexer", type=Path)
    parser.add_argument("--capture", type=Path)
    parser.add_argument("--compiler", type=Path)
    parser.add_argument("--bin-dir", type=Path, action="append", default=[])
    parser.add_argument("--profile", choices=["msvc5", "msvc6"])
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    require(not args.compiler or (args.lexer and args.profile and args.out), "Compiler parity requires lexer, profile and new output directory")
    summaries = {}
    for profile, filename in [("msvc5", "vc5-observed.json"), ("msvc6", "vc6-observed.json")]:
        summary = json.loads((ROOT / "tests/fixtures/diff-toolchain/response" / filename).read_text(encoding="utf-8"))
        definitions = validate(summary, profile)
        summaries[profile] = summary, definitions
        for mutation in [lambda s: s["cases"][0]["objects"][0].update(response_value=12),
                         lambda s: s["cases"][0].update(exit_code=2),
                         lambda s: s["cases"][12]["objects"][0].update(response_value=11),
                         lambda s: s["cases"][9]["files"].clear()]:
            bad = copy.deepcopy(summary)
            mutation(bad)
            try:
                validate(bad, profile)
            except AssertionError:
                pass
            else:
                raise AssertionError("Corrupted observation was accepted")
    for bad in ["nul", "CON.txt", "../x", "a/../x", "a//x", "C:/x", "a\\x", "a."]:
        try:
            probe.portable_name(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("Unsafe fixture name accepted")
    before = dict(os.environ)
    probe.environment([])
    require(dict(os.environ) == before, "Collector changed caller environment")
    require(not args.capture or args.lexer, "Graph observation checks require the byte lexer driver")
    if args.lexer:
        with tempfile.TemporaryDirectory(prefix="diffzilla-response-lexer-") as temp:
            lexer = Lexer(args.lexer.resolve(strict=True), Path(temp))
            for summary, definitions in summaries.values():
                lexer_checks(lexer, definitions, summary["ansi_codepage"])
                if args.capture:
                    capture_checks(args.capture.resolve(strict=True), lexer, summary, definitions, Path(temp))
            if args.compiler:
                summary, definitions = summaries[args.profile]
                compiler_checks(args.compiler.resolve(strict=True), args.bin_dir, args.out.resolve(), args.profile, definitions, summary, lexer)
    print("compile_response_observations: passed")


if __name__ == "__main__":
    main()
