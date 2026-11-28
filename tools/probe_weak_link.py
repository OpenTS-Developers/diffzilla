"""Observe weak-external resolution with explicit legacy LINK/LIB tools.

All COFF instruction bytes below are synthetic link controls. Images are inspected
as data and are NEVER executed. The optional reference object is read only to
confirm the compiler record shape. Commands and generated output stay in a NEW
private directory. No real project build options or tool installations change.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess

from coff_reader import CoffObject
from probe_diff_toolchain import environment

WEAK = "??_EBase@@UAEPAXI@Z"
FALLBACK = "??_GBase@@UAEPAXI@Z"
ENTRY = "_entry"
FALLBACK_VALUE = 0x11111111
STRONG_VALUE = 0x22222222


def sha(data):
    return hashlib.sha256(data).hexdigest()


def object_bytes(payload, symbols, relocations=()):
    """One .text section; explicit primary/auxiliary slots, no native writer."""
    strings = bytearray(b"\0\0\0\0")

    def name(text):
        value = text.encode("ascii")
        if len(value) <= 8:
            return value.ljust(8, b"\0")
        offset = len(strings)
        strings.extend(value + b"\0")
        return struct.pack("<II", 0, offset)

    table = bytearray()
    indices = {}
    raw = 2  # Section primary plus auxiliary.
    for label, _, _, _, aux in symbols:
        if label in indices:
            raise ValueError("Duplicate synthetic primary name")
        indices[label] = raw
        raw += 1 + len(aux)
    section_aux = struct.pack("<IHHIhBBH", len(payload), len(relocations), 0, 0, 0, 0, 0, 0)
    table += struct.pack("<8sIhHBB", b".text\0\0\0", 0, 1, 0, 3, 1) + section_aux
    for label, value, section, storage, aux in symbols:
        table += struct.pack("<8sIhHBB", name(label), value, section, 0x20, storage, len(aux))
        for record in aux:
            if isinstance(record, tuple):
                fallback, search = record
                record = struct.pack("<II10x", indices[fallback], search)
            if len(record) != 18:
                raise ValueError("Synthetic auxiliary must have 18 bytes")
            table += record
    field_table = b"".join(struct.pack("<IIH", offset, indices[target], typ)
                           for offset, target, typ in relocations)
    symbol_offset = 60 + len(payload) + len(field_table)
    header = struct.pack("<HHIIIHH", 0x14C, 1, 0, symbol_offset, raw, 0, 0)
    section = struct.pack("<8sIIIIIIHHI", b".text\0\0\0", 0, 0, len(payload), 60,
                          60 + len(payload) if field_table else 0, 0, len(relocations), 0, 0x60100020)
    struct.pack_into("<I", strings, 0, len(strings))
    return header + section + payload + field_table + table + strings


def function_aux(size):
    return struct.pack("<II10x", 0, size)


def make_weak_object(search=2, own_fallback=True, fallback_binding=2):
    if type(search) is not int or search not in (1, 2, 3) or type(own_fallback) is not bool:
        raise ValueError("Unsupported synthetic weak declaration")
    if fallback_binding not in (2, 3) or not own_fallback and fallback_binding != 2:
        raise ValueError("Unsupported fallback storage")
    # CALL weak, RET; optionally MOV EAX, marker, RET. Never executed.
    payload = b"\xe8\0\0\0\0\xc3"
    symbols = [(ENTRY, 0, 1, 2, [function_aux(6)])]
    if own_fallback:
        payload += b"\xb8" + struct.pack("<I", FALLBACK_VALUE) + b"\xc3"
        symbols += [(FALLBACK, 6, 1, fallback_binding, [function_aux(6)])]
    else:
        symbols += [(FALLBACK, 0, 0, 2, [])]
    symbols += [(WEAK, 0, 0, 105, [(FALLBACK, search)])]
    return object_bytes(payload, symbols, [(1, WEAK, 0x14)])


def make_definition(name, marker):
    return object_bytes(b"\xb8" + struct.pack("<I", marker) + b"\xc3",
                        [(name, 0, 1, 2, [function_aux(6)])])


def make_strong_member():
    payload = b"\xb8" + struct.pack("<I", STRONG_VALUE) + b"\xc3"
    payload += b"\xb8" + struct.pack("<I", 0x33333333) + b"\xc3"
    return object_bytes(payload, [(WEAK, 0, 1, 2, [function_aux(6)]),
                                  ("_companion", 6, 1, 2, [function_aux(6)])])


def make_archive_request():
    # This ordinary reference selects the member independently of the weak name.
    return object_bytes(b"\xe8\0\0\0\0\xc3",
                        [("_request", 0, 1, 2, [function_aux(6)]), ("_companion", 0, 0, 2, [])],
                        [(1, "_companion", 0x14)])


def inspect_destination(data):
    """Read entry's one REL32 CALL and distinguish the linked body markers."""
    if len(data) < 64 or len(data) > 8 * 1024 * 1024 or data[:2] != b"MZ":
        raise ValueError("Invalid bounded generated image")

    def unpack(fmt, at):
        size = struct.calcsize(fmt)
        if at < 0 or at + size > len(data):
            raise ValueError("Truncated generated image")
        return struct.unpack_from(fmt, data, at)

    pe, = unpack("<I", 60)
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("Missing PE signature")
    machine, count, _, _, _, optional_size, _ = unpack("<HHIIIHH", pe + 4)
    if machine != 0x14C or not 0 < count <= 96 or optional_size < 96:
        raise ValueError("Unsupported generated image layout")
    optional = pe + 24
    magic, = unpack("<H", optional)
    entry, = unpack("<I", optional + 16)
    if magic != 0x10B:
        raise ValueError("Generated image is not PE32")
    sections = []
    for i in range(count):
        _, virtual_size, rva, size, offset, _, _, _, _, _ = unpack("<8sIIIIIIHHI", optional + optional_size + 40 * i)
        if offset + size > len(data) or rva + max(size, virtual_size) > 0x100000000:
            raise ValueError("Generated section exceeds backing/address space")
        sections.append((rva, size, offset))

    def raw(rva, size):
        hits = [offset + rva - start for start, count, offset in sections
                if start <= rva and rva + size <= start + count]
        if len(hits) != 1:
            raise ValueError("Generated code has missing/ambiguous backing")
        return hits[0]

    call = raw(entry, 6)
    if data[call] != 0xE8 or data[call + 5] != 0xC3:
        raise ValueError("Entry CALL/RET control changed")
    displacement, = unpack("<i", call + 1)
    target = entry + 5 + displacement
    body = raw(target, 6)
    if data[body] != 0xB8 or data[body + 5] != 0xC3:
        raise ValueError("Chosen body is not the synthetic MOV/RET")
    marker, = unpack("<I", body + 1)
    names = {FALLBACK_VALUE: "fallback", STRONG_VALUE: "strong"}
    if marker not in names:
        raise ValueError("Unknown chosen body marker")
    return dict(target=names[marker], marker=marker, entry_rva=entry, target_rva=target)


def reference_shape(data):
    obj = CoffObject(data)
    records = [s for s in obj.symbols if s.name == WEAK and s.storage == 105]
    if len(records) != 1:
        raise ValueError("Reference lacks one compiler weak record")
    symbol = records[0]
    if len(symbol.aux) != 1:
        raise ValueError("Reference weak auxiliary count")
    fallback, search = struct.unpack_from("<II", symbol.aux[0])
    target = obj.by_index.get(fallback)
    if not target or target.name != FALLBACK:
        raise ValueError("Reference weak fallback identity")
    shape = dict(name=symbol.name, value=symbol.value, section=symbol.section,
                 storage=symbol.storage, type=symbol.type, search=search,
                 fallback=target.name, unused=symbol.aux[0][8:].hex())
    expected = dict(name=WEAK, value=0, section=0, storage=105, type=32,
                    search=2, fallback=FALLBACK, unused="00" * 10)
    if shape != expected:
        raise ValueError(f"Unconfirmed compiler weak record: {shape}")
    return shape


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("msvc5", "msvc6"), required=True)
    parser.add_argument("--linker", type=Path, required=True)
    parser.add_argument("--librarian", type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, action="append", required=True)
    parser.add_argument("--reference-object", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    for tool in (args.linker, args.librarian):
        if not tool.is_absolute() or not tool.is_file():
            parser.error("Tools must be explicit absolute files")
    out = args.out.absolute()
    out.mkdir(parents=True, exist_ok=False)
    collector_before = sha(Path(__file__).read_bytes())
    helpers = ("coff_reader.py", "probe_diff_toolchain.py")
    helpers_before = {name: sha((Path(__file__).parent / name).read_bytes()) for name in helpers}
    tools_before = {p.name: sha(p.read_bytes()) for p in (args.linker, args.librarian)}
    if args.reference_object.stat().st_size > 64 * 1024 * 1024:
        parser.error("Reference object exceeds the 64 MiB bound")
    ref = args.reference_object.read_bytes()
    shape = reference_shape(ref)
    env = environment(args.bin_dir)
    (out / "tmp").mkdir()
    env["TMP"] = env["TEMP"] = str(out / "tmp")
    commands = []

    def run(argv, label):
        result = subprocess.run(list(map(str, argv)), cwd=out, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        (out / (label + ".log")).write_bytes(result.stdout)
        commands.append(dict(arguments=list(map(str, argv)), cwd=str(out), exit=result.returncode, log=label + ".log"))
        return result

    objects = {f"weak-{i}.obj": make_weak_object(i) for i in (1, 2, 3)}
    objects.update({f"weak-external-{i}.obj": make_weak_object(i, False) for i in (1, 2, 3)})
    objects["strong.obj"] = make_strong_member()
    objects["request.obj"] = make_archive_request()
    objects["weak-local.obj"] = make_weak_object(2, True, 3)
    objects["fallback.obj"] = make_definition(FALLBACK, FALLBACK_VALUE)
    objects["duplicate.obj"] = make_definition(WEAK, STRONG_VALUE + 1)
    for name, data in objects.items():
        (out / name).write_bytes(data)
        CoffObject(data)  # Admit independently before invoking trusted host tools.
    for name, source in (("strong", "strong"), ("fallback", "fallback")):
        result = run([args.librarian, "/nologo", "/out:" + name + ".lib", source + ".obj"], "lib-" + name)
        if result.returncode:
            raise RuntimeError("Librarian control failed; inspect private log")
    cases = []
    for search in (1, 2, 3):
        weak = f"weak-{search}.obj"
        for suffix, inputs in (
            ("alone", [weak]),
            ("strong-after", [weak, "strong.obj"]),
            ("strong-before", ["strong.obj", weak]),
            ("library-after", [weak, "strong.lib"]),
            ("library-before", ["strong.lib", weak]),
            ("library-forced-after", [weak, "request.obj", "strong.lib"]),
            ("library-forced-before", ["strong.lib", "request.obj", weak]),
            ("missing-fallback", [f"weak-external-{search}.obj"]),
            ("external-fallback", [f"weak-external-{search}.obj", "fallback.lib"]),
            ("strong-without-fallback", [f"weak-external-{search}.obj", "strong.obj"]),
        ):
            label = f"search-{search}-{suffix}"
            argv = [args.linker, "/nodefaultlib", "/entry:entry", "/subsystem:console", "/fixed",
                    "/base:0x400000", "/incremental:no", "/map:" + label + ".map", "/out:" + label + ".exe", *inputs]
            result = run(argv, label)
            row = dict(case=label, search=search, inputs=inputs, exit=result.returncode)
            row["errors"] = sorted(set(re.findall(r"(?:fatal error|error) (LNK\d+)", result.stdout.decode("ascii", "replace"))))
            if not result.returncode:
                image = (out / (label + ".exe")).read_bytes()
                row.update(inspect_destination(image))
            cases.append(row)
    label = "local-fallback"
    result = run([args.linker, "/nodefaultlib", "/entry:entry", "/subsystem:console", "/fixed",
                  "/incremental:no", "/out:" + label + ".exe", "weak-local.obj"], label)
    row = dict(case=label, search=2, inputs=["weak-local.obj"], exit=result.returncode,
               errors=sorted(set(re.findall(r"(?:fatal error|error) (LNK\d+)", result.stdout.decode("ascii", "replace")))))
    if not result.returncode: row.update(inspect_destination((out / (label + ".exe")).read_bytes()))
    cases.append(row)
    label = "duplicate-strong"
    result = run([args.linker, "/nodefaultlib", "/entry:entry", "/subsystem:console", "/fixed",
                  "/incremental:no", "/out:" + label + ".exe", "weak-2.obj", "strong.obj", "duplicate.obj"], label)
    cases.append(dict(case=label, search=2, inputs=["weak-2.obj", "strong.obj", "duplicate.obj"],
                      exit=result.returncode, errors=sorted(set(re.findall(r"(?:fatal error|error) (LNK\d+)",
                      result.stdout.decode("ascii", "replace"))))))
    if sha(Path(__file__).read_bytes()) != collector_before or sha(args.reference_object.read_bytes()) != sha(ref):
        raise RuntimeError("Collector or reference changed during observation")
    if {p.name: sha(p.read_bytes()) for p in (args.linker, args.librarian)} != tools_before:
        raise RuntimeError("Tool binaries changed during observation")
    if {name: sha((Path(__file__).parent / name).read_bytes()) for name in helpers} != helpers_before:
        raise RuntimeError("Collector helpers changed during observation")
    banner = (out / "search-2-alone.log").read_text(encoding="ascii", errors="replace").splitlines()[:1]
    summary = dict(schema=1, profile=args.profile, collector_sha256=collector_before,
                   linker_banner=banner, tools=tools_before, helper_sha256=helpers_before,
                   archives={name + ".lib": sha((out / (name + ".lib")).read_bytes()) for name in ("strong", "fallback")},
                   reference_object_sha256=sha(ref), reference_shape=shape,
                   objects={name: sha(data) for name, data in objects.items()}, cases=cases,
                   generated_images_executed=False)
    (out / "observed.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    (out / "commands.json").write_text(json.dumps(commands, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"profile": args.profile, "cases": len(cases), "success": sum(c["exit"] == 0 for c in cases),
                      "out": str(out)}, indent=2))


if __name__ == "__main__":
    main()
