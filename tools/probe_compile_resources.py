"""Observe VC5/VC6 PCH and writable compiler outputs from synthetic sources.

The explicit compiler is run only in a new private output directory.
Generated objects, PCHs, PDBs and browse/listing files are inspected, never run.
Portable summaries contain no machine paths, raw binary outputs or environment.
"""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
from coff_reader import CoffObject

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tests/fixtures/diff-toolchain/resources"
SOURCES = ("pch.h", "nested.h", "create.c", "use.c", "other.c", "forced.c", "create.cpp", "use.cpp")
DIRECTORIES = ("obj", "pch", "pdb", "sbr", "asm", "alternate")
BASE = ["/nologo", "/c", "/W3", "/Od", "/Zl"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def step(*args, write=None, environment=None):
    return {"arguments": list(args), "write": write or {}, "environment": environment or {}}


def cases():
    creator = step("/Ycpch.h", "/Fppch/shared.pch", "/Foobj/create.obj", "create.c")
    user = step("/Yupch.h", "/Fppch/shared.pch", "/Foobj/use.obj", "use.c")
    return [
        ("plain", [step("/Foobj/use.obj", "use.c")]),
        ("explicit-pch", [creator, user]),
        ("default-pch", [step("/Ycpch.h", "/Foobj/create.obj", "create.c"),
                         step("/Yupch.h", "/Foobj/use.obj", "use.c")]),
        ("missing-pch", [user]),
        ("stale-header", [creator,
            step(*user["arguments"], write={"pch.h": '#include "nested.h"\n#define PCH_VALUE 73\nstruct PchProbe { int value; };\n'}),
            step("/Foobj/fresh.obj", "use.c")]),
        ("stale-nested-header", [creator,
            step(*user["arguments"], write={"nested.h": "#define NESTED_VALUE 80\n"}),
            step("/Foobj/fresh.obj", "use.c")]),
        ("disable-pch-last", [step("/Yupch.h", "/Y-", "/Fppch/missing.pch", "/Foobj/use.obj", "use.c")]),
        ("disable-pch-first", [step("/Y-", "/Yupch.h", "/Fppch/missing.pch", "/Foobj/use.obj", "use.c")]),
        ("create-and-use", [step("/Ycpch.h", "/Yupch.h", "/Fppch/shared.pch", "/Foobj/create.obj", "create.c")]),
        ("use-and-create", [step("/Yupch.h", "/Ycpch.h", "/Fppch/shared.pch", "/Foobj/create.obj", "create.c")]),
        ("repeated-pch-path", [step("/Ycpch.h", "/Fppch/first.pch", "/Fppch/second.pch", "/Foobj/create.obj", "create.c"),
                              step("/Yupch.h", "/Fppch/second.pch", "/Foobj/use.obj", "use.c")]),
        ("pch-path-without-extension", [step("/Ycpch.h", "/Fppch/shared", "/Foobj/create.obj", "create.c"),
                                       step("/Yupch.h", "/Fppch/shared", "/Foobj/use.obj", "use.c")]),
        ("repeated-object-path", [step("/Foobj/first.obj", "/Foobj/second.obj", "use.c")]),
        ("default-object", [step("use.c")]),
        ("object-directory", [step("/Foobj/", "use.c")]),
        ("multiple-sources-directory", [step("/Foobj/", "use.c", "other.c")]),
        ("multiple-sources-file", [step("/Foobj/shared.obj", "use.c", "other.c")]),
        ("explicit-pdb", [step("/Zi", "/Fdpdb/shared.pdb", "/Foobj/use.obj", "use.c"),
                          step("/Zi", "/Fdpdb/shared.pdb", "/Foobj/other.obj", "other.c")]),
        ("default-pdb", [step("/Zi", "/Foobj/use.obj", "use.c")]),
        ("pdb-path-without-extension", [step("/Zi", "/Fdpdb/shared", "/Foobj/use.obj", "use.c")]),
        ("z7-explicit-pdb", [step("/Z7", "/Fdpdb/shared.pdb", "/Foobj/use.obj", "use.c")]),
        ("explicit-browse", [step("/FRsbr/use.sbr", "/Foobj/use.obj", "use.c")]),
        ("local-browse", [step("/Frsbr/use.sbr", "/Foobj/use.obj", "use.c")]),
        ("default-browse", [step("/FR", "/Foobj/use.obj", "use.c")]),
        ("explicit-listing", [step("/FAs", "/Faasm/use.asm", "/Foobj/use.obj", "use.c")]),
        ("directory-listing", [step("/FA", "/Faasm/", "/Foobj/use.obj", "use.c")]),
        ("forced-include", [step("/FIpch.h", "/Foobj/forced.obj", "forced.c")]),
        ("pch-debug", [step("/Zi", "/Fdpdb/shared.pdb", *creator["arguments"]),
                       step("/Zi", "/Fdpdb/shared.pdb", *user["arguments"])]),
        ("environment-output-order", [step("/Zi", "/Fdpdb/argv.pdb", "/Foobj/use.obj", "use.c",
                environment={"CL": "/Fdpdb/prefix.pdb", "_CL_": "/Fdpdb/suffix.pdb"})]),
        ("automatic-pch", [
            step("/YXpch.h", "/Fppch/shared.pch", "/Foobj/use.obj", "use.c"),
            step("/YXpch.h", "/Fppch/shared.pch", "/Foobj/other.obj", "other.c"),
            step("/YXpch.h", "/Fppch/shared.pch", "/Foobj/use.obj", "use.c",
                 write={"pch.h": '#include "nested.h"\n#define PCH_VALUE 73\nstruct PchProbe { int value; };\n'})]),
        ("automatic-nested-change", [
            step("/YXpch.h", "/Fppch/shared.pch", "/Foobj/use.obj", "use.c"),
            step("/YXpch.h", "/Fppch/shared.pch", "/Foobj/use.obj", "use.c",
                 write={"nested.h": "#define NESTED_VALUE 80\n"})]),
        ("automatic-default", [step("/YX", "/Foobj/use.obj", "use.c")]),
        ("incremental-code", [step("/Gi", "/Fdpdb/shared.pdb", "/Foobj/use.obj", "use.cpp")]),
        ("minimal-rebuild", [
            step("/Gm", "/Zi", "/Fdpdb/shared.pdb", "/Foobj/use.obj", "use.cpp"),
            step("/Gm", "/Zi", "/Fdpdb/shared.pdb", "/Foobj/use.obj", "use.cpp",
                 write={"nested.h": "#define NESTED_VALUE 80\n"})]),
        ("incremental-pch", [
            step("/Gi", "/Gm", "/Zi", "/Fdpdb/shared.pdb", "/Ycpch.h", "/Fppch/shared.pch", "/Foobj/create.obj", "create.cpp"),
            step("/Gi", "/Gm", "/Zi", "/Fdpdb/shared.pdb", "/Yupch.h", "/Fppch/shared.pch", "/Foobj/use.obj", "use.cpp")]),
        ("preprocess-file", [step("/P", "/Foobj/use.obj", "use.c")]),
        ("preprocess-stdout", [step("/E", "/Foobj/use.obj", "use.c")]),
        ("syntax-only", [step("/Zs", "/Foobj/use.obj", "use.c")]),
        ("listing-path-without-enable", [step("/Faasm/use.asm", "/Foobj/use.obj", "use.c")]),
        ("browse-directory", [step("/FRsbr/", "/Foobj/use.obj", "use.c")]),
        ("pdb-directory", [step("/Zi", "/Fdpdb/", "/Foobj/use.obj", "use.c")]),
        ("pch-directory", [step("/Ycpch.h", "/Fppch/", "/Foobj/create.obj", "create.c")]),
    ]


def object_facts(raw):
    obj = CoffObject(raw)
    result = {}
    for symbol in obj.symbols:
        name = symbol.name.removeprefix("_")
        if symbol.section <= 0 or name not in {"pch_creator", "pch_value", "other_value", "forced_value", "cpp_creator", "cpp_value"}:
            continue
        data = obj.payload(obj.sections[symbol.section - 1])[symbol.value:symbol.value + 4]
        if len(data) != 4:
            raise ValueError("Truncated synthetic data value")
        result[name] = int.from_bytes(data, "little", signed=True)
    return result


def environment(bins):
    result = os.environ.copy()
    for key in list(result):
        if key.upper() in {"CL", "_CL_", "LINK", "_LINK_", "INCLUDE", "LIB", "LIBPATH"}:
            del result[key]
    result["PATH"] = os.pathsep.join(str(p) for p in bins) + os.pathsep + result.get("PATH", "")
    return result


def outputs(work):
    result = {}
    for file in sorted(work.rglob("*")):
        if not file.is_file():
            continue
        name = file.relative_to(work).as_posix()
        if name in SOURCES or name.endswith(".log"):
            continue
        raw = file.read_bytes()
        row = {"bytes": len(raw), "sha256": sha(raw)}
        if file.suffix.lower() == ".obj":
            row["values"] = object_facts(raw)
        result[name] = row
    return result


def collect(compiler, bins, output, profile):
    if os.name != "nt":
        raise RuntimeError("Historical compiler observations require Windows")
    output.mkdir(parents=True, exist_ok=False)
    env = environment([compiler.parent, *bins])
    banner = subprocess.run([str(compiler), "/?"], cwd=output, env=env,
        capture_output=True, timeout=30, creationflags=subprocess.CREATE_NO_WINDOW)
    (output / "compiler-version.log").write_bytes(banner.stdout + banner.stderr)
    match = re.search(rb"Compiler Version ([^\r\n]+)", banner.stdout + banner.stderr)
    version = match.group(1).decode("ascii") if match else "unknown"
    if not version.startswith("11." if profile == "msvc5" else "12."):
        raise ValueError("Selected compiler does not match the requested profile")
    tool_names = {"CL.EXE", "C1.DLL", "C1XX.DLL", "C2.EXE", "C2.DLL"}
    summary = {"schema": 1, "profile": profile, "compiler_version": version,
        "ansi_codepage": ctypes.windll.kernel32.GetACP(),
        "tool_hashes": {p.name.upper(): sha(p.read_bytes()) for p in compiler.parent.iterdir() if p.name.upper() in tool_names},
        "source_hashes": {name: sha((SOURCE / name).read_bytes()) for name in SOURCES},
        "collector_sha256": sha(Path(__file__).read_bytes()),
        "coff_reader_sha256": sha((ROOT / "tools/coff_reader.py").read_bytes()),
        "generated_outputs_executed": False, "cases": []}
    commands = []
    for case_id, steps in cases():
        work = output / case_id
        work.mkdir()
        for directory in DIRECTORIES:
            (work / directory).mkdir()
        for name in SOURCES:
            (work / name).write_bytes((SOURCE / name).read_bytes())
        row = {"id": case_id, "steps": []}
        before = {}
        for index, spec in enumerate(steps):
            for name, data in spec["write"].items():
                if name not in SOURCES:
                    raise ValueError("Probe mutations must name a synthetic input")
                changed_input = work / name
                changed_input.write_text(data, encoding="ascii", newline="\n")
                # Beat the old tools' coarse timestamp resolution. Header
                # edits are deliberately newer than every existing output.
                newer = max([time.time(), *(p.stat().st_mtime for p in work.rglob("*") if p.is_file())]) + 5
                os.utime(changed_input, (newer, newer))
            child_env = env.copy()
            child_env.update(spec["environment"])
            argv = [str(compiler), *BASE, *spec["arguments"]]
            run = subprocess.run(argv, cwd=work, env=child_env, capture_output=True,
                timeout=30, creationflags=subprocess.CREATE_NO_WINDOW)
            log = run.stdout + run.stderr
            (work / (str(index) + ".log")).write_bytes(log)
            after = outputs(work)
            row["steps"].append({"specification": spec, "exit_code": run.returncode,
                "diagnostics": sorted(set(v.decode("ascii") for v in re.findall(rb"(?:C|D|LNK)\d{4}", log))),
                "files": after,
                "changed": [name for name in after if before.get(name) != after[name]],
                "removed": sorted(set(before) - set(after))})
            before = after
            commands.append({"case": case_id, "step": index, "argv": argv, "cwd": str(work)})
            print(profile, case_id, index, run.returncode, sorted(after), flush=True)
        summary["cases"].append(row)
        (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8", newline="\n")
        (output / "observations.json").write_text(json.dumps({**summary, "commands": commands}, indent=2) + "\n", encoding="utf-8", newline="\n")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, action="append", default=[])
    parser.add_argument("--profile", choices=("msvc5", "msvc6"), required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    collect(args.compiler.resolve(strict=True), [p.resolve(strict=True) for p in args.bin_dir],
            args.out.resolve(), args.profile)


if __name__ == "__main__":
    main()
