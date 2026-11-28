"""Compile synthetic sources with an explicitly selected historical MSVC.

No downloads, SDK headers or generated-image execution. The compiler is trusted
local tooling; generated objects/images are inspected only. Evidence stays in a
new output directory. This records observations, not universal compiler rules.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

from coff_reader import CoffObject

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tests" / "fixtures" / "diff-toolchain"
VARIANTS = {
    "od": ["/Od"],
    "o1": ["/O1"],
    "o2": ["/O2"],
    "z7": ["/O2", "/Z7"],
    "zd": ["/O2", "/Zd"],
    "array": ["/O2", "/DPROBE_ARRAY_DELETE"],
    "pooled": ["/Od", "/GF"],
    "zi": ["/O2", "/Zi"],
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def environment(bins):
    env = os.environ.copy()
    # Never inherit options or PCH/debug outputs from the caller's build.
    for name in list(env):
        if name.upper() in {"CL", "_CL_", "LINK", "_LINK_", "INCLUDE", "LIB", "LIBPATH"}:
            del env[name]
    env["PATH"] = os.pathsep.join(str(p) for p in bins) + os.pathsep + env.get("PATH", "")
    return env


def run(command, cwd, env, log):
    completed = subprocess.run([str(s) for s in command], cwd=cwd, env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               timeout=60, check=False)
    log.write_bytes(completed.stdout)
    if completed.returncode:
        raise RuntimeError(f"tool exited {completed.returncode}; see {log}")
    return {"arguments": [str(s) for s in command], "cwd": str(cwd),
            "exit_code": completed.returncode, "log": log.name}


def inspect_object(data):
    obj = CoffObject(data)
    symbols = []
    for s in obj.symbols:
        row = {"index": s.index, "name": s.name, "section": s.section,
               "value": s.value, "storage": s.storage, "type": s.type,
               "aux": [a.hex() for a in s.aux]}
        if s.section > 0 and s.name.startswith(("__real@", "??_R")):
            section = obj.sections[s.section - 1]
            row["section_size"] = section.size
            row["payload_prefix"] = obj.payload(section)[s.value:s.value + 32].hex()
        if s.storage == 105 and len(s.aux) == 1:
            fallback, search = struct.unpack_from("<II", s.aux[0])
            row["weak"] = {"fallback_index": fallback, "search": search,
                           "fallback_name": obj.by_index[fallback].name}
        symbols.append(row)
    sections = []
    for s in obj.sections:
        payload = obj.payload(s)
        line_count = struct.unpack_from("<H", data, 20 + (s.index - 1) * 40 + 34)[0]
        sections.append({"index": s.index, "name": s.name, "kind": s.kind,
                         "line_count": line_count,
                         "size": s.size, "alignment": s.alignment,
                         "flags": s.flags, "selection": obj.selection(s),
                         "payload_sha256": sha(payload),
                         "debug_signature": payload[:4].hex() if s.name.startswith(".debug$") else None,
                         "relocations": [{"offset": at, "kind": kind,
                                          "target": obj.by_index[target].name,
                                          "target_index": target}
                                         for at, target, kind in s.relocations]})
    return {"sha256": sha(data), "symbols": symbols, "sections": sections}


def difference_ranges(a, b):
    ranges = []
    start = None
    for i in range(max(len(a), len(b))):
        different = i >= len(a) or i >= len(b) or a[i] != b[i]
        if different and start is None:
            start = i
        if not different and start is not None:
            ranges.append([start, i])
            start = None
    if start is not None:
        ranges.append([start, max(len(a), len(b))])
    return ranges


def image_facts(data):
    pe = struct.unpack_from("<I", data, 0x3c)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("fixture link did not produce PE")
    return {"sha256": sha(data), "size": len(data), "pe_offset": pe,
            "timestamp": struct.unpack_from("<I", data, pe + 8)[0],
            "characteristics": struct.unpack_from("<H", data, pe + 22)[0]}


def collect(compiler, linker, dumpbin, bins, output, profile):
    output.mkdir(exist_ok=False, parents=True)
    env = environment(bins)
    compiler_tools = {p.name: sha(p.read_bytes()) for p in compiler.parent.iterdir()
                      if p.name.upper() in {"CL.EXE", "C1.DLL", "C1XX.DLL", "C2.EXE", "C2.DLL", "LINK.EXE"}}
    sources = sorted(p for p in SOURCE.iterdir() if p.suffix in {".c", ".cpp"})
    result = {"schema": 1, "profile": profile,
              "tools": {"compiler": str(compiler), "linker": str(linker),
                        "compiler_directory_hashes": compiler_tools,
                        "dumpbin_sha256": sha(dumpbin.read_bytes())},
              "sources": {p.name: sha(p.read_bytes()) for p in sources},
              "collector_sha256": sha(Path(__file__).read_bytes()),
              "coff_reader_sha256": sha((Path(__file__).parent / "coff_reader.py").read_bytes()),
              "commands": [], "objects": {}, "links": {}}
    # Local copies keep old compiler command lines short and make all output paths private.
    for source in sources:
        (output / source.name).write_bytes(source.read_bytes())
    for name, flags in VARIANTS.items():
        command = [compiler, "/nologo", "/c", "/W3", "/GX", "/GR", "/Gy", "/Zl",
                   *flags, f"/Fo{name}.obj", f"/Fd{name}.pdb", "probe.cpp"]
        result["commands"].append(run(command, output, env, output / f"{name}-compile.txt"))
        data = (output / f"{name}.obj").read_bytes()
        result["objects"][name] = inspect_object(data)
        result["commands"].append(run([dumpbin, "/symbols", "/relocations", "/disasm", f"{name}.obj"],
                                      output, env, output / f"{name}-dumpbin.txt"))
    result["commands"].append(run([compiler, "/nologo", "/c", "/Od", "/Zl", "/Foentry.obj", "entry.c"],
                                  output, env, output / "entry-compile.txt"))
    # Same output name and flags each time, except the inspected option. Preserve
    # every result before the next link; /DEBUG output is research only.
    for name, flags in {"plain": [], "map": ["/map:entry.map"],
                        "debug": ["/debug", "/map:entry.map"]}.items():
        command = [linker, "/nologo", "/nodefaultlib", "/entry:entry", "/subsystem:console",
                   "/fixed", "/base:0x400000", "/out:entry.exe", *flags, "entry.obj"]
        result["commands"].append(run(command, output, env, output / f"{name}-link.txt"))
        data = (output / "entry.exe").read_bytes()
        (output / f"{name}.exe").write_bytes(data)
        result["links"][name] = image_facts(data)
        if flags:
            map_data = (output / "entry.map").read_bytes()
            (output / f"{name}.map").write_bytes(map_data)
            result["links"][name]["map_sha256"] = sha(map_data)
        pdb = output / "entry.pdb"
        if name == "debug" and pdb.exists():
            result["links"][name]["pdb_prefix_hex"] = pdb.read_bytes()[:64].hex()
    result["commands"].append(run([compiler, "/?"], output, env, output / "compiler-version.txt"))
    result["compiler_banner"] = (output / "compiler-version.txt").read_bytes().decode("ascii", errors="replace").splitlines()[:4]
    crt = compiler.parent.parent / "LIB" / "LIBCMT.LIB"
    if crt.exists():
        result["commands"].append(run([dumpbin, "/symbols", crt], output, env, output / "crt-symbols.txt"))
        lines = (output / "crt-symbols.txt").read_bytes().decode("ascii", errors="replace").splitlines()
        result["crt"] = {"sha256": sha(crt.read_bytes()),
                         "except_list": [line.strip() for line in lines if "__except_list" in line]}
    plain = (output / "plain.exe").read_bytes()
    result["map_difference_ranges"] = difference_ranges(plain, (output / "map.exe").read_bytes())
    result["debug_difference_ranges"] = difference_ranges(plain, (output / "debug.exe").read_bytes())
    (output / "observations.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (output / "summary.json").write_text(json.dumps(summarize(result), indent=2) + "\n", encoding="utf-8")
    return result


def nondebug_sections(obj):
    return [(s["name"], s["kind"], s["size"], s["flags"], s["selection"], s["payload_sha256"],
             [(r["offset"], r["kind"], r["target"]) for r in s["relocations"]])
            for s in obj["sections"] if not s["name"].startswith(".debug")]


def summarize(result):
    variants = {}
    for name, obj in result["objects"].items():
        symbols = obj["symbols"]
        variants[name] = {
            "weak": [{"name": s["name"], **s["weak"]} for s in symbols if "weak" in s],
            "deleting_destructor_definitions": sorted({s["name"] for s in symbols
                if s["section"] > 0 and s["name"].startswith(("??_E", "??_G"))}),
            "literal_names": sorted(s["name"] for s in symbols
                if s["name"].startswith(("__real@", "$T", "$SG", "??_C@"))),
            "generated_names": sorted(s["name"] for s in symbols if s["name"].startswith(("_$", "??__"))),
            "literal_payloads": {s["name"]: s["payload_prefix"] for s in symbols if s["name"].startswith("__real@")},
            "rtti_sizes": {s["name"]: s["section_size"] for s in symbols if s["name"].startswith("??_R") and s["section"] > 0},
            "except_list_relocations": sum(r["target"] == "__except_list" for section in obj["sections"]
                for r in section["relocations"]),
            "debug_signatures": sorted({(s["name"], s["debug_signature"]) for s in obj["sections"] if s["debug_signature"]}),
            "relocation_types": sorted({r["kind"] for s in obj["sections"] for r in s["relocations"]}),
            "line_records": sum(s["line_count"] for s in obj["sections"]),
        }
    return {"schema": 1, "profile": result["profile"], "compiler_banner": result["compiler_banner"],
            "collector_sha256": result["collector_sha256"], "coff_reader_sha256": result["coff_reader_sha256"],
            "tool_hashes": result["tools"]["compiler_directory_hashes"], "source_hashes": result["sources"],
            "variants": variants, "crt": result.get("crt"),
            "map_difference_ranges": result["map_difference_ranges"],
            "z7_nondebug_sections_equal": nondebug_sections(result["objects"]["o2"]) == nondebug_sections(result["objects"]["z7"]),
            "debug_link_changed": result["links"]["plain"]["sha256"] != result["links"]["debug"]["sha256"],
            "pdb_prefix_hex": result["links"]["debug"].get("pdb_prefix_hex")}


def collect_seh(compiler, dumpbin, bins, output, profile):
    """Keep natural compiler output separate from explicit assembler controls."""
    import collections
    import re
    output.mkdir(exist_ok=False, parents=True)
    env = environment(bins)
    sources = SOURCE / "seh"
    result = {"schema": 1, "profile": profile, "source_hashes": {}, "objects": {},
              "compiler_generated_forms": {}, "assembler_control_forms": {}}
    result["tool_hashes"] = {p.name: sha(p.read_bytes()) for p in compiler.parent.iterdir()
                             if p.name.upper() in {"CL.EXE", "C1.DLL", "C1XX.DLL", "C2.EXE", "C2.DLL", "LINK.EXE"}}
    commands = []
    natural, controls, isolated = collections.Counter(), collections.Counter(), collections.Counter()
    for source in sorted(sources.glob("*.cpp")):
        result["source_hashes"][source.name] = sha(source.read_bytes())
        (output / source.name).write_bytes(source.read_bytes())
        for variant, flags in {"od": ["/Od"], "o1": ["/O1"], "o2": ["/O2"], "frame": ["/O2", "/Oy-"]}.items():
            name = source.stem + "-" + variant
            commands.append(run([compiler, "/nologo", "/c", "/W3", "/GX", "/Gy", "/Zl", *flags,
                                 f"/Fo{name}.obj", f"/Fd{name}.pdb", source.name], output, env, output / f"{name}-compile.txt"))
            commands.append(run([dumpbin, "/symbols", "/relocations", "/disasm", name + ".obj"], output, env, output / f"{name}-dumpbin.txt"))
            data = (output / (name + ".obj")).read_bytes()
            obj = CoffObject(data)
            facts = inspect_object(data)
            facts["fields"] = []
            for section in obj.sections:
                payload = obj.payload(section)
                for at, target_index, kind in section.relocations:
                    target = obj.by_index[target_index]
                    if target.name != "__except_list":
                        continue
                    form, start = "unconfirmed", at
                    if at >= 2 and payload[at-2:at] in (b"\x64\xa1", b"\x64\xa3"):
                        form, start = "MOV", at - 2
                    elif at >= 3 and payload[at-3] == 0x64 and payload[at-1] & 0xc7 == 5:
                        opcode = payload[at-2]
                        if opcode in (0x89, 0x8b): form, start = "MOV", at - 3
                        elif payload[at-3:at] == b"\x64\xff\x35": form, start = "PUSH", at - 3
                        elif payload[at-3:at] == b"\x64\x8f\x05": form, start = "POP", at - 3
                    entry = {"section": section.index, "field_offset": at, "kind": kind, "target": target.name,
                             "target_section": target.section, "target_value": target.value, "target_storage": target.storage,
                             "field_hex": payload[at:at+4].hex(), "instruction_offset": start,
                             "instruction_hex": payload[start:at+4].hex(), "form": form}
                    facts["fields"].append(entry)
                    (natural if source.stem == "natural" else controls if source.stem == "controls" else isolated)[form] += 1
            result["objects"][name] = facts
    crt = compiler.parent.parent / "LIB" / "LIBCMT.LIB"
    if not crt.is_file(): raise RuntimeError("Selected CRT is unavailable")
    commands.append(run([dumpbin, "/symbols", crt], output, env, output / "crt-symbols.txt"))
    crt_text = (output / "crt-symbols.txt").read_bytes().decode("ascii", errors="replace")
    result["crt"] = {"sha256": sha(crt.read_bytes()), "except_list_abs_zero": bool(re.search(r"\b00000000\s+ABS\s+.*External.*\|\s+__except_list\b", crt_text))}
    if not result["crt"]["except_list_abs_zero"]: raise RuntimeError("CRT does not establish __except_list ABS zero")
    result["compiler_generated_forms"] = dict(natural)
    result["assembler_control_forms"] = dict(controls)
    result["isolated_forms"] = dict(isolated)
    (output / "observations.json").write_text(json.dumps({**result, "commands": commands}, indent=2) + "\n", encoding="utf-8")
    (output / "summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--linker", type=Path, required=True)
    parser.add_argument("--dumpbin", type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, action="append", default=[])
    parser.add_argument("--out", type=Path, required=True, help="new evidence directory")
    parser.add_argument("--profile", choices=["msvc5", "msvc6", "control"], required=True)
    parser.add_argument("--seh-only", action="store_true", help="focused SEH/EH and assembler-control evidence")
    args = parser.parse_args()
    if args.seh_only:
        result = collect_seh(args.compiler.resolve(strict=True), args.dumpbin.resolve(strict=True), args.bin_dir,
                             args.out.resolve(), args.profile)
        print(json.dumps({"profile": result["profile"], "compiler_generated_forms": result["compiler_generated_forms"],
                          "assembler_control_forms": result["assembler_control_forms"]}))
        return
    result = collect(args.compiler.resolve(strict=True), args.linker.resolve(strict=True),
                     args.dumpbin.resolve(strict=True), args.bin_dir,
                     args.out.resolve(), args.profile)
    print(json.dumps({"profile": result["profile"], "objects": len(result["objects"]),
                      "map_difference_ranges": result["map_difference_ranges"]}))


if __name__ == "__main__":
    main()
