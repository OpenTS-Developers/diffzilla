"""Independently inspect synthetic COFF output, then ask Microsoft tools to link it.

Fixture expectations are defined here, independently of the C++ exporter.
Linked images are read as data and are never executed.
"""

import argparse
import re
import struct
import subprocess
import tempfile
from pathlib import Path


# Original RVAs in fixture_driver.cpp: 0x1000, 0x1040, 0x2000, 0x2200, 0x2240.
SECTION_NAMES = [".array_payload_long_name", ".next_payload_long_name", ".text", ".bss", ".tail_data_long_name"]
SECTION_SIZES = [64, 16, 64, 37, 8]
SECTION_ALIGNMENTS = [16, 16, 16, 32, 4]
SECTION_FLAGS = [0xC0000040, 0x40000040, 0x60000020, 0xC0000080, 0xC0000040]
EXTERNAL_NAME = "_external_data_long_symbol"
TAIL_POINTER_NAME = "?mapped_long_symbol@@3HA"
ORIGINAL_TAIL = bytes.fromhex("11 12 13 14 0d 22 40 00")
ORIGINAL_SYMBOLS = {"_array": 0x401000, "_next": 0x401040, EXTERNAL_NAME: 0x403000, "_scratch": 0x402207}
MOVED_SYMBOLS = {"_array": 0x3000, "_next": 0x5000, EXTERNAL_NAME: 0x8000, "_scratch": 0x7007}


def equal(actual, expected, context):
    if actual != expected:
        raise AssertionError(f"{context}: expected {expected!r}, got {actual!r}")


def align4(value):
    return (value + 3) & ~3


def expected_relocations(rebound=False):
    return {
        4: (6, "_array", 0), 8: (6, "_array", 6), 12: (6, "_array", -4),
        16: (0x14, "_array", 0), 20: (0x14, "_array", 6), 24: (0x14, "_array", -4),
        28: (6, EXTERNAL_NAME, 6),
        32: (6, "_array", 0x40) if rebound else (6, "_next", 0),
        36: (6, "_scratch", 0),
        41: (0x14, EXTERNAL_NAME, 0),
    }


def patched_value(kind, symbol_va, addend, source_va):
    value = symbol_va + addend
    if kind == 0x14:
        value -= source_va + 4
    return value & 0xFFFFFFFF


def original_text():
    result = bytearray([0xC3] + [0xCC] * 63)
    result[40] = 0xE8
    for offset, (kind, target, addend) in expected_relocations().items():
        struct.pack_into("<I", result, offset, patched_value(kind, ORIGINAL_SYMBOLS[target], addend, 0x402000 + offset))
    return bytes(result)


class Coff:
    def __init__(self, path):
        self.path = path
        self.data = path.read_bytes()
        machine, count, timestamp, self.symbol_pointer, self.symbol_count, optional, flags = self.unpack("<HHIIIHH", 0)
        equal((machine, timestamp, optional, flags), (0x14C, 0, 0, 0), f"{path.name} COFF header")
        self.string_pointer = self.symbol_pointer + self.symbol_count * 18
        self.string_size = self.unpack("<I", self.string_pointer)[0]
        if self.string_size < 4:
            raise AssertionError("String table length is smaller than its header")
        equal(self.string_pointer + self.string_size, len(self.data), "Complete string table/file extent")
        self.sections = []
        for index in range(count):
            raw_name, virtual_size, address, size, raw, relocs, lines, nreloc, nline, characteristics = self.unpack("<8sIIIIIIHHI", 20 + index * 40)
            short = raw_name.rstrip(b"\0").decode("ascii")
            name = self.string(int(short[1:])) if short.startswith("/") else short
            equal((virtual_size, address, lines, nline), (0, 0, 0, 0), f"{name} unused section fields")
            self.sections.append({"name": name, "size": size, "raw": raw, "relocs": relocs, "nreloc": nreloc, "flags": characteristics})
        self.symbols = []
        self.by_name = {}
        self.by_index = {}
        index = 0
        while index < self.symbol_count:
            offset = self.symbol_pointer + index * 18
            raw_name = self.data[offset:offset + 8]
            name = self.string(struct.unpack_from("<I", raw_name, 4)[0]) if raw_name[:4] == b"\0" * 4 else raw_name.rstrip(b"\0").decode("ascii")
            value, section, typ, storage, aux_count = self.unpack("<IhHBB", offset + 8)
            if index + aux_count >= self.symbol_count:
                raise AssertionError("Auxiliary record extends beyond symbol table")
            symbol = {"name": name, "index": index, "value": value, "section": section, "type": typ, "storage": storage,
                      "aux": [self.data[offset + 18 * (i + 1):offset + 18 * (i + 2)] for i in range(aux_count)]}
            self.symbols.append(symbol)
            self.by_name.setdefault(name, []).append(symbol)
            self.by_index[index] = symbol
            index += aux_count + 1
        equal(index, self.symbol_count, "Symbol table walk")

    def symbol(self, name):
        matches = self.by_name.get(name, [])
        equal(len(matches), 1, f"Unique expected symbol {name}")
        return matches[0]

    def unpack(self, fmt, offset):
        if offset < 0 or offset + struct.calcsize(fmt) > len(self.data):
            raise AssertionError(f"Truncated COFF range {offset} {fmt}")
        return struct.unpack_from(fmt, self.data, offset)

    def string(self, offset):
        if not 4 <= offset < self.string_size:
            raise AssertionError(f"Invalid string-table offset {offset}")
        start = self.string_pointer + offset
        end = self.data.index(b"\0", start, self.string_pointer + self.string_size)
        return self.data[start:end].decode("ascii")

    def payload(self, section):
        if section["flags"] & 0x80:
            equal(section["raw"], 0, "BSS has no file pointer")
            return b""
        start = section["raw"]
        return self.data[start:start + section["size"]]

    def relocations(self, section):
        result = {}
        for index in range(section["nreloc"]):
            offset, symbol_index, typ = self.unpack("<IIH", section["relocs"] + index * 10)
            if symbol_index not in self.by_index:
                raise AssertionError(f"Relocation targets an auxiliary/invalid symbol index {symbol_index}")
            if offset in result:
                raise AssertionError("Duplicate relocation field")
            result[offset] = (typ, self.by_index[symbol_index]["name"], struct.unpack_from("<i", self.payload(section), offset)[0])
        return result

    def check_layout(self):
        cursor = 20 + 40 * len(self.sections)
        for section in self.sections:
            if section["flags"] & 0x80:
                equal((section["raw"], section["relocs"], section["nreloc"]), (0, 0, 0), "BSS has no payload or relocations")
            else:
                equal(section["raw"], align4(cursor), f"{section['name']} physical offset")
                equal(self.data[cursor:section["raw"]], bytes(section["raw"] - cursor), "Only alignment padding before initialized payload")
                cursor = section["raw"] + section["size"]
            if section["nreloc"]:
                equal(section["relocs"], align4(cursor), "Relocation table offset")
                equal(self.data[cursor:section["relocs"]], bytes(section["relocs"] - cursor), "Relocation alignment padding")
                cursor = section["relocs"] + section["nreloc"] * 10
            else:
                equal(section["relocs"], 0, "Empty relocation pointer")
        equal(self.symbol_pointer, align4(cursor), "BSS reserves no physical bytes or alignment gap")
        equal(self.data[cursor:self.symbol_pointer], bytes(self.symbol_pointer - cursor), "Symbol table alignment padding")
        for index, section in enumerate(self.sections, start=1):
            definitions = [symbol for symbol in self.symbols if symbol["section"] == index and symbol["storage"] == 3 and len(symbol["aux"]) == 1]
            equal(len(definitions), 1, f"Section {index} has one definition record")
            symbol = definitions[0]
            equal(symbol["name"], section["name"], "Section definition name")
            equal((symbol["value"], symbol["section"], symbol["type"], symbol["storage"], len(symbol["aux"])), (0, index, 0, 3, 1), "Section definition symbol")
            length, nreloc, nline, checksum, number, selection, reserved, high = struct.unpack("<IHHIhBBH", symbol["aux"][0])
            equal((length, nreloc, nline, number, selection, reserved, high), (section["size"], section["nreloc"], 0, 0, 0, 0, 0), "Section auxiliary record")


def check_main(coff, rebound):
    equal([s["name"] for s in coff.sections], SECTION_NAMES, "Section order and long section names")
    equal([s["size"] for s in coff.sections], SECTION_SIZES, "Section lengths including BSS")
    for section, base_flags, alignment in zip(coff.sections, SECTION_FLAGS, SECTION_ALIGNMENTS):
        equal(section["flags"], base_flags | (alignment.bit_length() << 20), "Section type/access/alignment flags")
    # Five generated section primary/auxiliary pairs precede explicit symbols.
    # Native addresses order explicit symbols: 0x1000, 0x1040, 0x2000,
    # 0x2207, 0x2243, 0x2244, then the known-address undefined at 0x3000.
    expected_symbols = {
        "_array": (10, 0, 1, 0, 2), "_next": (11, 0, 2, 0, 2), "_entry": (12, 0, 3, 0x20, 2),
        "_scratch": (13, 7, 4, 0, 2), "_local_marker": (14, 3, 5, 0, 3),
        TAIL_POINTER_NAME: (15, 4, 5, 0, 2), EXTERNAL_NAME: (16, 0, 0, 0, 2),
    }
    equal((coff.symbol_count, len(coff.symbols)), (17, 12), "Exact main symbol record counts")
    equal(set(coff.by_name), set(SECTION_NAMES) | set(expected_symbols), "Complete symbol set")
    for name, expected in expected_symbols.items():
        symbol = coff.symbol(name)
        equal((symbol["index"], symbol["value"], symbol["section"], symbol["type"], symbol["storage"]), expected, name)
        equal(symbol["aux"], [], f"{name} has no auxiliary records")
    equal(coff.relocations(coff.sections[2]), expected_relocations(rebound), "Raw relocation types, symbol indices, and signed addends")
    text = coff.payload(coff.sections[2])
    equal(text[40], 0xE8, "CALL opcode preceding unaligned REL32 field preserved")
    original = original_text()
    fields = {i for offset in expected_relocations() for i in range(offset, offset + 4)}
    equal(bytes(value for i, value in enumerate(text) if i not in fields), bytes(value for i, value in enumerate(original) if i not in fields), "Non-relocation bytes preserved")
    reconstructed = bytearray(text)
    moved = {}
    for offset, (kind, target, addend) in coff.relocations(coff.sections[2]).items():
        struct.pack_into("<I", reconstructed, offset, patched_value(kind, ORIGINAL_SYMBOLS[target], addend, 0x402000 + offset))
        moved[offset] = patched_value(kind, MOVED_SYMBOLS[target], addend, 0x9000 + offset)
    equal(bytes(reconstructed), original, "Independent reapplication reproduces original linked bytes")
    equal(moved[32], 0x3040 if rebound else 0x5000, "Independent section movement follows chosen anchor")
    equal(struct.unpack_from("<I", original, 32)[0] - 0x400000, 0x1040, "Original input target remains 0x1040")
    tail_section = coff.sections[4]
    equal(coff.relocations(tail_section), {4: (6, "_scratch", 6)}, "Initialized data boundary fixup targets BSS interior with addend")
    tail = coff.payload(tail_section)
    equal(tail[:4], ORIGINAL_TAIL[:4], "Non-relocation tail bytes preserved")
    equal(len(tail), 8, "Four-byte fixup ends exactly at tail section boundary")
    tail_reconstructed = bytearray(tail)
    offset, (kind, target, addend) = next(iter(coff.relocations(tail_section).items()))
    struct.pack_into("<I", tail_reconstructed, offset, patched_value(kind, ORIGINAL_SYMBOLS[target], addend, 0x402240 + offset))
    equal(bytes(tail_reconstructed), ORIGINAL_TAIL, "Independent data-to-BSS reapplication reproduces original bytes")
    equal(patched_value(kind, MOVED_SYMBOLS[target], addend, 0x6000 + offset), 0x700D, "Moved BSS interior plus addend")
    for section, expected in zip(coff.sections[:2], (bytes(range(0x80, 0xC0)), bytes(range(0xD0, 0xE0)))):
        equal(coff.payload(section), expected, "Initialized data bytes preserved")
    coff.check_layout()


def check_external(coff):
    equal([s["name"] for s in coff.sections], [".external_long_data"], "External definition section")
    equal(coff.payload(coff.sections[0]), bytes(range(0xE1, 0xE9)), "External object payload")
    equal((coff.symbol_count, len(coff.symbols)), (3, 2), "Exact external symbol record counts")
    equal(set(coff.by_name), {".external_long_data", EXTERNAL_NAME}, "External symbol set")
    symbol = coff.symbol(EXTERNAL_NAME)
    equal((symbol["value"], symbol["section"], symbol["type"], symbol["storage"]), (0, 1, 0, 2), "Undefined external resolves to real definition")
    coff.check_layout()


def check_edge_names(coff):
    equal([section["name"] for section in coff.sections], [".data", ".data", "/4"], "Duplicate section names and literal slash name")
    equal([section["size"] for section in coff.sections], [4, 8, 3], "Distinct duplicate-section lengths")
    equal([section["flags"] for section in coff.sections], [0xC0300040, 0xC0400040, 0x40100040], "Edge section alignment flags")
    equal((coff.symbol_count, len(coff.symbols)), (9, 6), "Exact edge symbol record counts")
    equal(set(coff.by_name), {".data", "/4", "_duplicate_first", "_duplicate_second", "_slash_section_symbol"}, "Edge symbol name set")
    equal(len(coff.by_name[".data"]), 2, "Both .data section definitions retained")
    for name, section_index, offset in (("_duplicate_first", 1, 1), ("_duplicate_second", 2, 4), ("_slash_section_symbol", 3, 0)):
        symbol = coff.symbol(name)
        equal((symbol["section"], symbol["value"], symbol["type"], symbol["storage"], len(symbol["aux"])), (section_index, offset, 0, 2, 0), "Edge symbol refers to distinct section index/offset")
    for section, payload in zip(coff.sections, (bytes(range(1, 5)), bytes(range(0x21, 0x29)), bytes(range(0x41, 0x44)))):
        equal(coff.payload(section), payload, "Distinct edge section payload")
        equal(coff.relocations(section), {}, "No edge relocation records")
    coff.check_layout()


def run(command):
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True, errors="replace", timeout=60)
    if result.returncode:
        raise AssertionError(f"Command failed ({result.returncode}): {command}\n{result.stdout}\n{result.stderr}")
    return result.stdout


def pe_u32(data, va):
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    equal(data[pe:pe + 4], b"PE\0\0", "Linked image signature")
    machine, count, _, _, _, optional_size, _ = struct.unpack_from("<HHIIIHH", data, pe + 4)
    equal(machine, 0x14C, "Linked image is x86")
    optional = pe + 24
    equal(struct.unpack_from("<H", data, optional)[0], 0x10B, "Linked image is PE32")
    base = struct.unpack_from("<I", data, optional + 28)[0]
    rva = va - base
    for index in range(count):
        _, _, start, raw_size, raw, _, _, _, _, _ = struct.unpack_from("<8sIIIIIIHHI", data, optional + optional_size + index * 40)
        if start <= rva and rva + 4 <= start + raw_size:
            return struct.unpack_from("<I", data, raw + rva - start)[0]
    raise AssertionError(f"Linked field at {va:#x} is not file-backed")


def check_microsoft(dumpbin, linker, directory):
    for name in ("main.obj", "rebound.obj", "roundtrip.obj", "external.obj", "edge_names.obj"):
        run([dumpbin, "/nologo", "/headers", "/symbols", "/relocations", directory / name])
    for filename, rebound in (("main", False), ("rebound", True)):
        image = directory / (filename + ".exe")
        map_path = directory / (filename + ".map")
        run([linker, "/nologo", "/machine:x86", "/nodefaultlib", "/entry:entry", "/subsystem:console", "/fixed", "/incremental:no",
             f"/out:{image}", f"/map:{map_path}", directory / (filename + ".obj"), directory / "external.obj"])
        addresses = {}
        for line in map_path.read_text(encoding="utf-8", errors="replace").splitlines():
            match = re.match(r"\s*[0-9A-Fa-f]{4}:[0-9A-Fa-f]{8}\s+(\S+)\s+([0-9A-Fa-f]{8,16})(?:\s|$)", line)
            if match:
                addresses[match[1]] = int(match[2], 16)
        for name in ("_entry", "_array", "_next", "_scratch", EXTERNAL_NAME, TAIL_POINTER_NAME):
            if name not in addresses:
                raise AssertionError(f"Microsoft map omitted {name}")
        image_bytes = image.read_bytes()
        for offset, (kind, target, addend) in expected_relocations(rebound).items():
            field_va = addresses["_entry"] + offset
            equal(pe_u32(image_bytes, field_va), patched_value(kind, addresses[target], addend, field_va), "Microsoft linker applied relocation and addend correctly")
        equal(pe_u32(image_bytes, addresses[TAIL_POINTER_NAME]), addresses["_scratch"] + 6, "Microsoft linker applied data-to-BSS boundary relocation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--dumpbin", type=Path)
    parser.add_argument("--link", type=Path)
    parser.add_argument("--parser-only", action="store_true", help="Run independent parser/evaluator checks without Microsoft tools.")
    args = parser.parse_args()
    if not args.parser_only and (args.dumpbin is None or args.link is None):
        parser.error("full validation requires --dumpbin and --link; use --parser-only for parser checks")
    args.work_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="coff-fixtures-", dir=args.work_dir.resolve()) as temporary:
        first, second = Path(temporary) / "first", Path(temporary) / "second"
        run([args.driver.resolve(), first])
        run([args.driver.resolve(), second])
        names = {"main.obj", "rebound.obj", "roundtrip.obj", "external.obj", "edge_names.obj"}
        equal({path.name for path in first.iterdir()}, names, "Only complete fixture files published")
        equal({path.name for path in second.iterdir()}, names, "Repeated fixture output set")
        for name in names:
            equal((first / name).read_bytes(), (second / name).read_bytes(), f"Deterministic output for {name}")
            coff = Coff(first / name)
            if name == "external.obj":
                check_external(coff)
            elif name == "edge_names.obj":
                check_edge_names(coff)
            else:
                check_main(coff, name == "rebound.obj")
        equal((first / "roundtrip.obj").read_bytes(), (first / "main.obj").read_bytes(), "Rebinding back restores the original object")
        before = {name: (first / name).read_bytes() for name in names}
        refusal = subprocess.run([str(args.driver.resolve()), str(first)], capture_output=True, timeout=60)
        if refusal.returncode == 0:
            raise AssertionError("Fixture driver overwrote an existing output directory")
        equal({name: (first / name).read_bytes() for name in names}, before, "Existing fixtures were preserved")
        if not args.parser_only:
            check_microsoft(args.dumpbin.resolve(), args.link.resolve(), first)
    suffix = "parser/evaluator only" if args.parser_only else "independent parser/evaluator, dumpbin, and Microsoft link"
    print(f"Synthetic COFF checks passed: {suffix}. Linked images were not executed.")


if __name__ == "__main__":
    main()
