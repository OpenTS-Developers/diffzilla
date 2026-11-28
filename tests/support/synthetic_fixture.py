"""Authored PE32/i386 regression inputs. NEVER EXECUTE the image.

Only constructs bytes and metadata in memory; no compiler, disassembler, test
runner, external executable or filesystem publication are used.
The tiny comparison COFF tests object-loading plumbing, not compiler agreement.
"""

import hashlib
import struct

from .pe_builder import PEImage


BASE = 0x400000
SIZE = 0x7000
# name, RVA, virtual size, raw offset, raw size, PE characteristics
_SECTIONS = (
    (".text", 0x1000, 0x400, 0x400, 0x400, 0x60000020),
    (".idata", 0x2000, 0x200, 0x800, 0x200, 0xC0000040),
    (".rdata", 0x3000, 0x200, 0xA00, 0x200, 0x40000040),
    (".data", 0x4000, 0x300, 0xC00, 0x200, 0xC0000040),
    (".bss", 0x5000, 0x100, 0, 0, 0xC0000080),
    (".reloc", 0x6000, 0x200, 0xE00, 0x200, 0x42000040),
)
_FUNCTIONS = (
    ("main", "_demo_main", 0x1000, 0x1017),
    ("helper", "_demo_helper", 0x1040, 0x104C),
    ("switch", "_demo_switch", 0x1100, 0x1128),
)
_OBJECTS = (
    ("message", "_demo_message", 0x3000, 0x3020, "rodata"),
    ("array", "_demo_array", 0x4000, 0x4040, "data"),
    ("next", "_demo_next", 0x4040, 0x4044, "data"),
    ("pointers", "_demo_pointers", 0x4044, 0x4054, "data"),
    ("magic", "_demo_magic", 0x4054, 0x4058, "data"),
    ("bss", "_demo_bss", 0x5000, 0x5040, "bss"),
)
_IMPORTS = (
    (0x2060, "__imp__GetStdHandle", "KERNEL32.dll", "GetStdHandle", None),
    (0x2064, "__imp__ExitProcess", "KERNEL32.dll", "ExitProcess", None),
    (0x2070, "__imp__WSOCK32_23", "WSOCK32.dll", None, 23),
)
# source field RVA, encoding, observed target RVA, target key, anchor RVA.
# Inline switch anchors intentionally bind to its one allocation with addends.
_FIELDS = (
    (0x1002, "dir32", 0x2060, "iat-getstdhandle", 0x2060),
    (0x1008, "dir32", 0x2064, "iat-exitprocess", 0x2064),
    (0x100D, "rel32", 0x1040, "helper", 0x1040),
    (0x1012, "dir32", 0x3000, "message", 0x3000),
    (0x1041, "dir32", 0x4000, "array", 0x4000),
    (0x1047, "dir32", 0x4040, "next", 0x4040),
    (0x1108, "dir32", 0x1120, "switch", 0x1100),
    (0x1120, "dir32", 0x1110, "switch", 0x1100),
    (0x1124, "dir32", 0x1118, "switch", 0x1100),
    (0x4044, "dir32", 0x4040, "next", 0x4040),
    (0x4048, "dir32", 0x4000, "array", 0x4000),
    (0x404C, "dir32", 0x3000, "message", 0x3000),
    (0x4050, "dir32", 0x1040, "helper", 0x1040),
)
_MESSAGE = b"Synthetic diffzilla demo.\0".ljust(0x20, b"\0")


def _raw(rva, width=1):
    """Internal unique raw-backing crosswalk; BSS deliberately has none."""
    for _, start, _, raw, size, _ in _SECTIONS:
        if size and start <= rva and rva + width <= start + size:
            return raw + rva - start
    raise ValueError("Synthetic RVA is not raw-backed")


def image_bytes() -> bytes:
    """Return the deterministic 4096-byte synthetic PE. NEVER EXECUTE it."""
    image = bytearray(0x1000)
    pe, optional = 0x80, 0x98
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, pe)
    warning = b"SYNTHETIC METADATA DEMO - NEVER EXECUTE\0"
    image[0x40:0x40 + len(warning)] = warning
    # Executable i386, relocations present (IMAGE_FILE_RELOCS_STRIPPED is clear).
    struct.pack_into("<IHHIIIHH", image, pe, 0x4550, 0x14C, 6, 0, 0, 0, 224, 0x102)
    struct.pack_into("<H", image, optional, 0x10B)
    for offset, value in ((4, 0x400), (8, 0x800), (12, 0x200),
                          (16, 0x1000), (20, 0x1000), (24, 0x2000),
                          (28, BASE), (32, 0x1000), (36, 0x200),
                          (56, SIZE), (60, 0x400), (72, 0x100000),
                          (76, 0x1000), (80, 0x100000), (84, 0x1000), (92, 16)):
        struct.pack_into("<I", image, optional + offset, value)
    struct.pack_into("<HH", image, optional + 40, 4, 0)  # OS version
    struct.pack_into("<HH", image, optional + 48, 4, 0)  # Subsystem version
    struct.pack_into("<H", image, optional + 68, 3)  # Windows CUI; not a runnable program.
    struct.pack_into("<II", image, optional + 96 + 8, 0x2000, 0x3C)
    struct.pack_into("<II", image, optional + 96 + 12 * 8, 0x2060, 0x18)
    for index, (name, rva, virtual, raw, raw_size, flags) in enumerate(_SECTIONS):
        struct.pack_into("<8sIIIIIIHHI", image, optional + 224 + index * 40,
                         name.encode("ascii"), virtual, rva, raw_size, raw, 0, 0, 0, 0, flags)
    image[0x400:0x800] = b"\xCC" * 0x400

    # Authored original assembly, not the output of a compiler or executing code.
    image[_raw(0x1000):_raw(0x1017)] = bytes.fromhex(
        "ff 15 60 20 40 00 ff 15 64 20 40 00 e8 2f 00 00 00 "
        "b8 00 30 40 00 c3")
    image[_raw(0x1040):_raw(0x104C)] = bytes.fromhex(
        "a1 00 40 40 00 03 05 40 40 40 00 c3")
    # Transplanted switch proof from function_fixture.switch_image at +0x100.
    image[_raw(0x1100):_raw(0x1108)] = bytes.fromhex("83 f8 01 77 09 ff 24 85")
    struct.pack_into("<I", image, _raw(0x1108), BASE + 0x1120)
    for rva in (0x110E, 0x1110, 0x1118):
        image[_raw(rva)] = 0xC3
    struct.pack_into("<II", image, _raw(0x1120), BASE + 0x1110, BASE + 0x1118)

    # Two import descriptors, their null terminator, ILT, IAT, hints and names.
    struct.pack_into("<IIIII", image, _raw(0x2000), 0x2040, 0, 0, 0x20A0, 0x2060)
    struct.pack_into("<IIIII", image, _raw(0x2014), 0x2050, 0, 0, 0x20B0, 0x2070)
    for rva in (0x2040, 0x2060):
        struct.pack_into("<III", image, _raw(rva), 0x2080, 0x2090, 0)
    for rva in (0x2050, 0x2070):
        struct.pack_into("<II", image, _raw(rva), 0x80000017, 0)
    struct.pack_into("<H", image, _raw(0x2080), 0)
    struct.pack_into("<H", image, _raw(0x2090), 1)
    for rva, value in ((0x2082, b"GetStdHandle\0"), (0x2092, b"ExitProcess\0"),
                       (0x20A0, b"KERNEL32.dll\0"), (0x20B0, b"WSOCK32.dll\0")):
        image[_raw(rva):_raw(rva) + len(value)] = value
    image[_raw(0x3000):_raw(0x3020)] = _MESSAGE
    struct.pack_into("<16I", image, _raw(0x4000), *range(16))
    struct.pack_into("<I", image, _raw(0x4040), 7)
    struct.pack_into("<4I", image, _raw(0x4044),
                     BASE + 0x4040, BASE + 0x4000, BASE + 0x3000, BASE + 0x1040)
    struct.pack_into("<I", image, _raw(0x4054), BASE + 0x4008)

    fixups = [source for source, kind, _, _, _ in _FIELDS if kind == "dir32"]
    directory = bytearray()
    for page in sorted({source & ~0xFFF for source in fixups}):
        entries = [(3 << 12) | (source & 0xFFF) for source in fixups if source & ~0xFFF == page]
        if len(entries) % 2:
            entries.append(0)  # IMAGE_REL_BASED_ABSOLUTE alignment padding.
        directory.extend(struct.pack("<II", page, 8 + 2 * len(entries)))
        directory.extend(struct.pack("<" + "H" * len(entries), *entries))
    image[0xE00:0xE00 + len(directory)] = directory
    struct.pack_into("<II", image, optional + 96 + 5 * 8, 0x6000, len(directory))
    return bytes(image)


def facts() -> dict:
    """Return a fresh, JSON-friendly original-image oracle (integer RVAs)."""
    functions = {key: {"key": key, "name": name, "rva": start, "end": end,
                       "size": end - start, "kind": "code",
                       "executable_ranges": [{"start": start, "end": end}], "inline_tables": []}
                 for key, name, start, end in _FUNCTIONS}
    functions["switch"]["executable_ranges"] = [
        {"start": start, "end": end} for start, end in
        ((0x1100, 0x110C), (0x110E, 0x110F), (0x1110, 0x1111), (0x1118, 0x1119))]
    functions["switch"]["inline_tables"] = [{"start": 0x1120, "end": 0x1128,
        "dispatch": 0x1105, "destinations": [0x1110, 0x1118]}]
    objects = {key: {"key": key, "name": name, "rva": start, "end": end,
                     "size": end - start, "kind": kind}
               for key, name, start, end, kind in _OBJECTS}
    references = [{"source": source, "kind": kind, "width": 4, "target": target,
                   "target_key": key, "anchor": anchor, "addend": target - anchor,
                   "loader_fixup": kind == "dir32"}
                  for source, kind, target, key, anchor in _FIELDS]
    return {"format": "diffzilla-synthetic-fixture", "version": 1, "never_execute": True,
        "image_base": BASE, "image_size": SIZE, "file_size": 0x1000,
        "headers_size": 0x400, "section_alignment": 0x1000, "file_alignment": 0x200,
        "entry_rva": 0x1000, "image_sha256": hashlib.sha256(image_bytes()).hexdigest(),
        "sections": [{"name": name, "rva": rva, "virtual_size": virtual,
            "raw_offset": raw, "raw_size": size, "characteristics": flags}
            for name, rva, virtual, raw, size, flags in _SECTIONS],
        "functions": functions, "objects": objects,
        "imports": [{"key": key, "rva": rva, "name": name, "dll": dll, "function": function,
                     "ordinal": ordinal, "ownerless_when_seeded": True}
                    for key, (rva, name, dll, function, ordinal) in zip(
                        ("iat-getstdhandle", "iat-exitprocess", "iat-ordinal"), _IMPORTS)],
        "references": references, "true_fields": {hex(row["source"]): dict(row) for row in references},
        "loader_fixups": [row["source"] for row in references if row["loader_fixup"]],
        "rejected_candidates": [{"source": 0x4054, "kind": "dir32", "width": 4,
            "target": 0x4008, "value": BASE + 0x4008, "reason": "Authored numeric magic, not a pointer or PE loader fixup."}],
        "spare_data": {"start": 0x4080, "end": 0x4090, "bytes": "00" * 16},
        "comparison": {"module_name": "Synthetic", "object_path": "synthetic.obj",
                       "symbol": "_demo_main", "section": ".text", "bytes": "c3",
                       "synthetic_loading_plumbing_only": True, "compiler_proof": False}}


def comparison_object() -> bytes:
    """Authored valid i386 COFF containing RET, NOT a compiler-produced rebuild."""
    # COFF header + one section + four-byte-aligned payload + three symbols.
    strings = b"_demo_main\0"
    result = bytearray(122 + len(strings))
    struct.pack_into("<HHIIIHH", result, 0, 0x14C, 1, 0, 64, 3, 0, 0)
    struct.pack_into("<8sIIIIIIHHI", result, 20, b".text", 0, 0, 1, 60,
                     0, 0, 0, 0, 0x60100020)
    result[60] = 0xC3
    struct.pack_into("<8sIhHBB", result, 64, b".text", 0, 1, 0, 3, 1)
    struct.pack_into("<I", result, 82, 1)  # Section-definition auxiliary length.
    struct.pack_into("<IIIhHBB", result, 100, 0, 4, 0, 1, 0x20, 2, 0)
    struct.pack_into("<I", result, 118, 4 + len(strings))
    result[122:] = strings
    return bytes(result)
