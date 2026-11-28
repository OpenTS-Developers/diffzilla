"""Observe legacy COFF copies, shared definitions and initialization topology.

Only explicitly selected local compiler/dumpbin tools run. Sources have no SDK
dependencies. Objects are inspected, never linked or executed. Full evidence
belongs in a new private output directory; observations are not compiler-wide
rules or proof that suppressing an initializer preserves program semantics.
"""
import argparse
import json
from pathlib import Path
import struct

from coff_reader import CoffObject
from probe_diff_toolchain import environment, inspect_object, run, sha

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tests" / "fixtures" / "diff-replicated-definitions"
TOKENS = ("replica_scalar", "replica_blob", "replica_payload", "unrelated_payload")
OPTIONS = {"od": ["/Od", "/Gy"], "o2": ["/O2", "/Gy"],
           "od-default": ["/Od"], "o2-default": ["/O2"]}


def topology(data):
    """Record COFF coordinates. Section tails are not established object sizes."""
    obj = CoffObject(data)
    variables = []
    for symbol in obj.symbols:
        if not any(token in symbol.name for token in TOKENS) or symbol.function:
            continue
        section = obj.sections[symbol.section - 1] if symbol.section > 0 else None
        if section and section.kind == "code":
            continue
        variables.append({
            "name": symbol.name, "raw_slot": symbol.index, "storage": symbol.storage,
            "section": symbol.section, "coff_section_offset": symbol.value,
            "section_kind": section.kind if section else None,
            "section_name": section.name if section else None,
            "section_size": section.size if section else None,
            "available_section_tail": section.size - symbol.value if section else None,
            "payload_prefix": obj.payload(section)[symbol.value:symbol.value + 32].hex()
            if section and not section.uninitialized else None,
            "established_object_extent": None})
    crt = []
    function_sections = []
    for section in obj.sections:
        if section.name.startswith(".CRT"):
            payload = obj.payload(section)
            relocations = []
            for offset, target_index, kind in section.relocations:
                target = obj.by_index[target_index]
                addend = struct.unpack_from("<I", payload, offset)[0] if kind == 6 and offset + 4 <= len(payload) else None
                destination = target.value + addend if target.section > 0 and addend is not None else None
                candidates = [s.name for s in obj.symbols if destination is not None
                              and s.section == target.section and s.value == destination and s.function]
                relocations.append({
                    "offset": offset, "type": kind, "target_raw_slot": target_index,
                    "target": target.name, "target_section": target.section,
                    "raw_addend": addend, "target_coff_section_offset": destination,
                    "same_offset_function_candidates": candidates})
            crt.append({"index": section.index, "name": section.name,
                        "size": section.size, "relocations": relocations})
        if section.kind == "code":
            functions = [s for s in obj.symbols if s.section == section.index and s.function]
            if functions or section.relocations:
                function_sections.append({
                    "index": section.index, "name": section.name, "size": section.size,
                    "definitions": [{"name": s.name, "offset": s.value, "storage": s.storage}
                                    for s in functions],
                    "section_relocations": [{"offset": at, "target": obj.by_index[target].name, "type": kind}
                                            for at, target, kind in section.relocations]})
    return {"variables": variables, "crt": crt, "function_sections": function_sections}


def collect(compiler, dumpbin, bins, output, profile):
    output.mkdir(parents=True, exist_ok=False)
    env = environment(bins)
    sources = sorted(p for p in SOURCE.iterdir() if p.suffix in {".hpp", ".cpp"})
    if len(sources) != 4:
        raise ValueError("Expected exactly the four synthetic probe sources")
    result = {
        "schema_version": 1, "profile": profile,
        "compiler": str(compiler), "dumpbin": str(dumpbin),
        "tool_hashes": {p.name: sha(p.read_bytes()) for p in compiler.parent.iterdir()
                        if p.name.upper() in {"CL.EXE", "C1.DLL", "C1XX.DLL", "C2.EXE", "C2.DLL"}},
        "dumpbin_sha256": sha(dumpbin.read_bytes()),
        "source_hashes": {p.name: sha(p.read_bytes()) for p in sources},
        "collector_sha256": sha(Path(__file__).read_bytes()),
        "coff_reader_sha256": sha((ROOT / "tools" / "coff_reader.py").read_bytes()),
        "helper_sha256": sha((ROOT / "tools" / "probe_diff_toolchain.py").read_bytes()),
        "commands": [], "objects": {}}
    for source in sources:
        (output / source.name).write_bytes(source.read_bytes())
    for policy in ("per-unit", "single"):
        for option, flags in OPTIONS.items():
            for unit in ("a", "b", "home"):
                name = f"{policy}-{option}-{unit}"
                command = [compiler, "/nologo", "/c", "/W3", "/GX", "/GR", "/Zl",
                           *flags, *([] if policy == "per-unit" else ["/DREPLICA_SINGLE"]),
                           f"/Fo{name}.obj", f"/Fd{name}.pdb", unit + ".cpp"]
                result["commands"].append(run(command, output, env, output / (name + "-compile.txt")))
                raw = (output / (name + ".obj")).read_bytes()
                result["objects"][name] = {"coff": inspect_object(raw), "topology": topology(raw)}
                result["commands"].append(run(
                    [dumpbin, "/headers", "/symbols", "/relocations", "/disasm", name + ".obj"],
                    output, env, output / (name + "-dumpbin.txt")))
    result["commands"].append(run([compiler, "/?"], output, env, output / "compiler-version.txt"))
    result["compiler_banner"] = (output / "compiler-version.txt").read_bytes().decode("ascii", errors="replace").splitlines()[:4]
    (output / "observations.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    portable = {k: result[k] for k in (
        "schema_version", "profile", "tool_hashes", "dumpbin_sha256", "source_hashes",
        "collector_sha256", "coff_reader_sha256", "helper_sha256", "compiler_banner")}
    portable["cases"] = {name: {"object_sha256": value["coff"]["sha256"],
                                **value["topology"]} for name, value in result["objects"].items()}
    portable["scope"] = "Exact installed compilers and recorded options. COFF section coordinates and available tails are not original image addresses or proven object extents. Initializer/destructor omission is not a runtime-equivalence claim."
    (output / "summary.json").write_text(json.dumps(portable, indent=2) + "\n", encoding="utf-8")
    return portable


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--dumpbin", type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, action="append", default=[])
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--profile", required=True)
    args = parser.parse_args()
    result = collect(args.compiler.resolve(strict=True), args.dumpbin.resolve(strict=True),
                     [p.resolve(strict=True) for p in args.bin_dir], args.out.resolve(), args.profile)
    print(json.dumps({"profile": result["profile"], "objects": len(result["cases"]),
                      "compiler_banner": result["compiler_banner"]}))


if __name__ == "__main__":
    main()
