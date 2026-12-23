"""Independently verify a native export against its project metadata and the original image alone.

Python 3.11 common framing; independent v2 code replay requires installed Capstone.
Inputs are read only; no image/object is executed.
The optional report must be a new file outside all input directories.
"""

import argparse
import collections
import csv
import hashlib
import json
import struct
import subprocess
import tomllib
from pathlib import Path


def require(condition, context):
    if not condition:
        raise ValueError(context)


def equal(actual, expected, context):
    if actual != expected:
        if isinstance(actual, bytes) or isinstance(expected, bytes):
            raise ValueError(f"{context}: byte sequences differ")
        raise ValueError(f"{context}: expected {expected!r}, got {actual!r}")


def integer(value):
    require(not isinstance(value, bool), "Boolean is not an integer")
    return int(value, 0) if isinstance(value, str) else int(value)


def align4(value):
    return (value + 3) & ~3


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def unique(rows, key, context):
    result = {row[key]: row for row in rows}
    equal(len(result), len(rows), f"Unique {context}")
    return result


def extended(base, value, family):
    """The headers that a symbol or relocation partition can have, without the lead and module columns of a symbol."""
    return [base, base + [value]] + ([base + [value, "alias"]] if family == "relocs" else [])


def rows_at(directory, family, native=False):
    def part_order(path):
        if path.stem == family:
            return (0, path.name)
        suffix = path.stem.removeprefix(family + "-")
        return (int(suffix) + 1 if suffix.isdecimal() else float("inf"), path.name)
    files = sorted((directory / family).glob("*.csv")) if native else sorted(directory.glob(family + "*.csv"), key=part_order)
    rows, header, leads = [], None, set()
    for path in files:
        with path.open(encoding="utf-8", newline="") as stream:
            reader = csv.DictReader(stream)
            if header is None:
                header = reader.fieldnames
            extension = {"symbols": ("id,name,display_name,contribution,rva,binding,kind,size,type,catalog,provenance".split(","), "absolute_value"),
                         "relocs": ("id,contribution,source,kind,target,addend,observed_target,state,provenance".split(","), "observed_absolute_value")}.get(family) if native else None
            # Only a contribution partition with a COMMON allocation has the common column.
            contributions = "id,module,section,rva,size,kind,alignment,comdat,provenance".split(",")
            # A symbol partition can leave out the absolute value column, before a lead column too. One with the
            # module of an absolute symbol has every symbol column; the others all have a lead column or none has.
            names = reader.fieldnames or []
            if extension and family == "symbols" and names[-1:] != ["module"]:
                leads.add(names[-1:] == ["lead"])
                require(len(leads) < 2, f"Consistent {family} CSV headers")
            if extension and family == "symbols" and {"lead", "module"} & {*names[-1:], *(header or [])[-1:]}:
                base, value = extension
                require(names in (base, base + [value], base + ["lead"], base + [value, "lead"], base + [value, "lead", "module"]),
                        f"Consistent {family} CSV headers")
            elif extension and names in extended(*extension, family) and header in extended(*extension, family):
                # A partition with a library alias has the absolute value column too, also where no row has a value.
                aliased = names[-1:] == ["alias"]
                if aliased:
                    part = list(reader)
                    rows.extend(part)
                    require(native_manifest(directory).get("reference_alias_version") == 1, "Alias column requires its project key")
                if any(row[extension[1]] for row in part) if aliased else extension[1] in names:
                    manifest = native_manifest(directory)
                    require(manifest.get("schema_version") == 3 and type(manifest.get("required_features", {}).get("absolute-references")) is int
                            and manifest["required_features"]["absolute-references"] == 1, "Absolute columns require native feature1")
            elif not (native and family == "contribs" and names in (contributions, contributions + ["common"])
                      and header in (contributions, contributions + ["common"])):
                equal(reader.fieldnames, header, f"Consistent {family} CSV headers")
            rows.extend(reader)
    return rows


def native_manifest(directory):
    """project.toml with the schema and features the tool derives from the records."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("project_format", Path(__file__).with_name("project_format.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.derived_manifest(directory)


# A package of a project with one of these says so, because its comparisons follow that compiler's rules.
WATCOM_COMPILERS = ("watcom10.5", "watcom10.6")
PACKAGE_FORMAT = "diffzilla-package"
PACKAGE_REVISION = 2
PACKAGE_KEYS = {"format", "revision", "export_mode", "project_id", "image_id", "image_sha256", "image_base", "image_format",
                "machine", "mapping_digest", "exporter_version", "export_scope", "units", "exported", "blocked", "empty",
                "checks", "comparison_unit_selection", "selected_unit_digest", "emission_selection", "selected_emissions",
                "selected_emission_digest", "export_id"}
OPTIONAL_PACKAGE_KEYS = {"post_link_patch_set_sha256", "grouped_section_names", "symbol_lead_version", "common_symbol_version",
                         "reference_alias_version", "symbol_place_version", "compiler"}


def package_manifest(export):
    """export.toml, refused unless it is this package revision with its format and revision on the first two lines.
    Which optional parts a package uses follows from the tables it holds; see package_has."""
    raw = (export / "export.toml").read_bytes()
    package = tomllib.loads(raw.decode("utf-8"))
    older = (package.get("format") == PACKAGE_FORMAT and type(package.get("revision")) is int
             and 1 <= package["revision"] < PACKAGE_REVISION)
    require("schema_version" not in package and "coff_writer_version" not in package and not older,
            "Package from an older version: export it again with this one")
    require(package.get("format") == PACKAGE_FORMAT and type(package.get("revision")) is int
            and package["revision"] == PACKAGE_REVISION, f"Not a {PACKAGE_FORMAT} revision {PACKAGE_REVISION} manifest")
    require(raw.startswith(f'format = "{PACKAGE_FORMAT}"\nrevision = {PACKAGE_REVISION}\n'.encode("ascii")),
            "Package format and revision must be the first two manifest lines")
    require(PACKAGE_KEYS <= set(package) <= PACKAGE_KEYS | OPTIONAL_PACKAGE_KEYS,
            "Package manifest keys: missing " + ", ".join(sorted(PACKAGE_KEYS - set(package)))
            + "; unknown " + ", ".join(sorted(set(package) - PACKAGE_KEYS - OPTIONAL_PACKAGE_KEYS)))
    require((package["image_format"], package["machine"]) == ("pe32", "i386"), "Package image format")
    require(("symbol_lead_version" in package) == package_has(export, "symbol-lead-v1")
            and package.get("symbol_lead_version", 1) == 1, "Symbol lead table and manifest version disagree")
    require(("common_symbol_version" in package) == package_has(export, "common-symbols-v1")
            and type(package.get("common_symbol_version", 1)) is int and package.get("common_symbol_version", 1) == 1,
            "COMMON symbol table and manifest version disagree")
    require(("reference_alias_version" in package) == package_has(export, "reference-aliases-v1")
            and type(package.get("reference_alias_version", 1)) is int and package.get("reference_alias_version", 1) == 1,
            "Relocation alias table and manifest version disagree")
    require(("symbol_place_version" in package) == package_has(export, "symbol-places-v1")
            and type(package.get("symbol_place_version", 1)) is int and package.get("symbol_place_version", 1) == 1
            and ("compiler" in package or "symbol_place_version" not in package), "Symbol place table and manifest version disagree")
    require("compiler" not in package or package["compiler"] in WATCOM_COMPILERS, "Unknown package compiler")
    return package


def package_has(export, family):
    """Whether the package holds a table family, as one file or numbered parts."""
    return (export / (family + ".csv")).is_file() or any(
        path.stem[len(family) + 1:].isdecimal() for path in export.glob(family + "-*.csv"))


COMMON_HEADER = "unit,symbol,section,section_name,allocation_rva,allocation_size".split(",")
LEAD_HEADER = "unit,symbol,lead".split(",")
PLACE_HEADER = "rva,name,binding,module".split(",")
ALIAS_HEADER = "unit,relocation,reference,symbol,alias,name,default_symbol,default_name".split(",")


def common_symbols(export):
    """Every row of the COMMON symbol table; see optional_table."""
    return optional_table(export, "common-symbols-v1", COMMON_HEADER, "COMMON symbol", "symbol")


def symbol_leads(export):
    """Every row of the symbol lead table; see optional_table."""
    return optional_table(export, "symbol-lead-v1", LEAD_HEADER, "Symbol lead", "symbol")


def symbol_places(export):
    """Every row of the symbol place table."""
    return optional_table(export, "symbol-places-v1", PLACE_HEADER, "Symbol place")


def reference_aliases(export):
    """Every row of the relocation alias table; see optional_table."""
    return optional_table(export, "reference-aliases-v1", ALIAS_HEADER, "Relocation alias", "relocation")


def optional_table(export, family, expected, what, key=None):
    """Every row of an optional table, with the table checked as a whole; see package_has. No table, no rows."""
    parts = {path.name for path in export.glob(family + "*.csv")}
    if not parts:
        return []
    rows = []
    for i in range(len(parts)):
        name = f"{family}-{i}.csv" if i else family + ".csv"
        require(i <= 4096 and name in parts, f"Invalid {what} table parts")
        with (export / name).open(encoding="utf-8", newline="") as stream:
            table = list(csv.reader(stream))
        equal(table[0] if table else None, expected, f"{what} table header")
        require(all(len(row) == len(expected) for row in table), f"{what} table width")
        rows.extend(dict(zip(expected, row)) for row in table[1:])
    require(rows, f"No empty {what} table")
    require(key is None or len({(row["unit"], row[key]) for row in rows}) == len(rows), f"Duplicate {what} row")
    units = {row["id"] for row in rows_at(export, "units") if row["status"] == "exported"}
    require(key is None or all(row["unit"] in units for row in rows), f"{what} row of an unknown object")
    return rows


def fixed_rows(path):
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def project_digest(directory, mapping_only=False):
    digest = hashlib.sha256()
    ignored = {".git", "out", ".local"}
    files = [path for path in directory.rglob("*") if path.is_file()
             and path.suffix in (".toml", ".csv")
             and path.relative_to(directory).parts[0] not in ignored]
    for path in sorted(files, key=lambda item: item.relative_to(directory).as_posix()):
        relative = path.relative_to(directory).as_posix()
        if mapping_only and (relative == "diff.toml" or relative.startswith("diff/")):
            continue
        name = relative.encode("utf-8")
        data = path.read_bytes()
        digest.update(struct.pack("<Q", len(name)))
        digest.update(name)
        digest.update(struct.pack("<Q", len(data)))
        digest.update(data)
    return digest.hexdigest()


def export_files_digest(files):
    require("export.toml" in files, "Export package requires its manifest")
    digest = hashlib.sha256()
    for relative, original in sorted(files.items(), key=lambda item: item[0].encode("utf-8")):
        data = original
        if relative == "export.toml":
            lines = data.splitlines(keepends=True)
            require(lines and lines[-1].startswith(b"export_id = ") and lines[-1].endswith(b"\n"),
                    "Export manifest must end with its export_id line")
            require(sum(line.startswith(b"export_id = ") for line in lines) == 1,
                    "Export manifest must contain exactly one export_id line")
            data = b"".join(lines[:-1])
        name = relative.encode("utf-8")
        digest.update(struct.pack("<Q", len(name)))
        digest.update(name)
        digest.update(struct.pack("<Q", len(data)))
        digest.update(data)
    return digest.hexdigest()


def export_digest(directory):
    return export_files_digest({path.relative_to(directory).as_posix(): path.read_bytes()
                                for path in directory.rglob("*") if path.is_file()})


class Pe:
    def __init__(self, data):
        self.data = data
        equal(data[:2], b"MZ", "Original DOS signature")
        pe = self.unpack("<I", 0x3C)[0]
        equal(data[pe:pe + 4], b"PE\0\0", "Original PE signature")
        machine, count, _, _, _, optional_size, _ = self.unpack("<HHIIIHH", pe + 4)
        equal(machine, 0x14C, "Original image architecture")
        optional = pe + 24
        equal(self.unpack("<H", optional)[0], 0x10B, "Original PE32 header")
        self.base = self.unpack("<I", optional + 28)[0]
        self.size = self.unpack("<I", optional + 56)[0]
        self.header_size = self.unpack("<I", optional + 60)[0]
        require(self.header_size <= min(len(data), self.size), "PE header backing exceeds input/image")
        self.sections = []
        section_alignment = self.unpack("<I", optional + 32)[0]
        for index in range(count):
            _, size, rva, raw_size, raw, _, _, _, _, flags = self.unpack("<8sIIIIIIHHI", optional + optional_size + 40 * index)
            # Watcom's linker leaves the virtual size 0, and gives .bss a raw size without a place in the file.
            size = size or raw_size
            if section_alignment >= 4096 and raw == 0 and flags & 0x80:
                raw_size = 0
            require(not raw_size or raw + raw_size <= len(data), "PE raw section exceeds input")
            self.sections.append((rva, size, raw, raw_size))

    def unpack(self, fmt, offset):
        require(0 <= offset and offset + struct.calcsize(fmt) <= len(self.data), "Truncated PE field")
        return struct.unpack_from(fmt, self.data, offset)

    def file_offset(self, rva, size=1):
        offsets = ([rva] if 0 <= rva and rva + size <= self.header_size else []) + [raw + rva - start for start, _, raw, raw_size in self.sections
                   if raw_size and start <= rva and rva + size <= start + raw_size]
        require(len(offsets) <= 1, "Ambiguous PE file backing")
        return offsets[0] if offsets else None

    def read(self, rva, size):
        offset = self.file_offset(rva, size)
        require(offset is not None, "Initialized contribution has no complete file backing")
        return self.data[offset:offset + size]


def relocation_value(kind, image_base, target_rva, addend, source_rva):
    if kind == "dir32":
        return (image_base + target_rva + addend) & 0xFFFFFFFF
    equal(kind, "rel32", "Supported relocation kind")
    return (target_rva + addend - source_rva - 4) & 0xFFFFFFFF


def observed_target(kind, image_base, field, source_rva):
    if kind == "dir32":
        return (field - image_base) & 0xFFFFFFFF
    equal(kind, "rel32", "Supported observed relocation kind")
    return (source_rva + 4 + field) & 0xFFFFFFFF


class Coff:
    def __init__(self, data):
        self.data = data
        machine, count, timestamp, self.symbol_pointer, self.symbol_count, optional, flags = self.unpack("<HHIIIHH", 0)
        equal((machine, timestamp, optional, flags), (0x14C, 0, 0, 0), "Generated COFF header")
        self.string_pointer = self.symbol_pointer + self.symbol_count * 18
        self.string_size = self.unpack("<I", self.string_pointer)[0]
        if self.string_size < 4:
            raise AssertionError("String table length is smaller than its header")
        equal(self.string_pointer + self.string_size, len(self.data), "Complete string table/file extent")
        self.sections = []
        for index in range(count):
            raw_name, virtual_size, address, size, raw, relocs, lines, nreloc, nline, characteristics = self.unpack("<8sIIIIIIHHI", 20 + index * 40)
            short = raw_name.rstrip(b"\0").decode("utf-8")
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
            name = self.string(struct.unpack_from("<I", raw_name, 4)[0]) if raw_name[:4] == b"\0" * 4 else raw_name.rstrip(b"\0").decode("utf-8")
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
        return self.data[start:end].decode("utf-8")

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

    def check_layout(self, leads=()):
        """leads: the key offsets the package's symbol-lead-v1 rows declare for this unit."""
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
            comdat = 2 if section["flags"] & 0x1000 else 0  # COMDAT output is always selection ANY.
            equal((length, nreloc, nline, number, selection, reserved, high), (section["size"], section["nreloc"], 0, 0, comdat, 0, 0), "Section auxiliary record")
            if comdat:
                # LINK keys the COMDAT on the first symbol defined in the section. A
                # symbol with a lead owns bytes before its key, so its key sits at the lead.
                defined = [s for s in self.symbols if s["section"] == index and s is not symbol]
                require(defined and defined[0]["storage"] == 2 and (defined[0]["value"] == 0 or defined[0]["value"] in leads),
                        "COMDAT key is the section's first symbol, external at offset 0 or at a declared lead")
                equal(sum(s["storage"] == 2 for s in defined), 1, "COMDAT section has one external symbol")


def verify_units(export, units):
    """Check every unit the package declares, not only the one being verified."""
    diagnostics = rows_at(export, "validation")
    errors = {key: 0 for key in units}
    warnings = {key: 0 for key in units}
    for row in diagnostics:
        require(row["unit"] in units, "Validation row names an undeclared unit " + row["unit"])
        require(row["severity"] in ("error", "warning"), "Unknown diagnostic severity " + row["severity"])
        (errors if row["severity"] == "error" else warnings)[row["unit"]] += 1
    paths = set()
    for key, unit in units.items():
        require(unit["status"] in ("exported", "blocked", "empty"), "Unknown unit status " + unit["status"])
        equal((integer(unit["errors"]), integer(unit["warnings"])), (errors[key], warnings[key]),
              "Unit diagnostic counts match the validation table")
        if unit["status"] != "exported":
            equal((unit["object_path"], unit["sha256"], unit["rebuilt_path"]), ("", "", ""),
                  "A unit that did not export claims no artifact")
            equal(errors[key] > 0, unit["status"] == "blocked", "A blocked unit records why it was blocked")
            continue
        equal(errors[key], 0, "An exported unit carries no error")
        for name in ("object_path", "rebuilt_path"):
            relative = unit[name]
            if not relative:
                continue
            require(relative not in paths, "Two units share the artifact path " + relative)
            paths.add(relative)
            path = (export / relative).resolve()
            require(path.is_relative_to(export.resolve()), "Artifact path must remain within export")
            expected = unit["sha256"] if name == "object_path" else unit["rebuilt_sha256"]
            equal(sha256(path.read_bytes()), expected, "Declared hash of " + relative)
    declared = {unit["object_path"] for unit in units.values() if unit["object_path"]}
    objects = export / "objects"
    found = {path.relative_to(export).as_posix() for path in objects.rglob("*")
             if path.is_file()} if objects.is_dir() else set()
    equal(found, declared, "Every emitted object belongs to a declared unit")


def verify(project, export, image_path, module_name):
    manifest = native_manifest(project)
    package_manifest(export)
    import importlib.util
    from types import SimpleNamespace
    spec = importlib.util.spec_from_file_location("verify_switch_storage_v2", Path(__file__).with_name("verify_switch_storage_v2.py"))
    features = importlib.util.module_from_spec(spec); spec.loader.exec_module(features)
    # Admit declarations before payload IO. Byte proofs still require the
    # independently verified compiler view in the modern package verifier.
    features.validate_features(SimpleNamespace(**globals()), manifest, {}, post_link=True)
    spec = importlib.util.spec_from_file_location("verify_fold_export", Path(__file__).with_name("verify_fold_export.py"))
    verifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)
    return verifier.verify(SimpleNamespace(**globals()), project, export, image_path, module_name)


def self_check():
    package = {"objects/unit.obj": bytes([0x4C, 1, 0x7F]),
               "export.toml": b'schema_version = 1\nexport_id = "ignored"\n',
               "joins.csv": b"id,index\ns,2\n"}
    expected = "1b7cf90464652d8ab8d44d5d5899df09b698a87923c95a7c21b3614e6518d13c"
    equal(export_files_digest(package), expected, "Independent literal package digest framing")
    changed = dict(package, **{"export.toml": b'schema_version = 1\nexport_id = "replaced"\n'})
    equal(export_files_digest(changed), expected, "Only export identity line is omitted")
    for path in package:
        changed = dict(package)
        changed[path] = changed[path].replace(b"1", b"2", 1) if path == "export.toml" else changed[path] + b"x"
        require(export_files_digest(changed) != expected, "Every package file contributes to export identity")
    data = bytearray(232)
    struct.pack_into("<HHIIIHH", data, 0, 0x14C, 2, 0, 120, 6, 0, 0)
    struct.pack_into("<8sIIIIIIHHI", data, 20, b".text", 0, 0, 8, 100, 108, 0, 1, 0, 0x60100020)
    struct.pack_into("<8sIIIIIIHHI", data, 60, b".bss", 0, 0, 4, 0, 0, 0, 0, 0, 0xC0100080)
    struct.pack_into("<I", data, 104, 6)
    struct.pack_into("<IIH", data, 108, 4, 5, 6)
    struct.pack_into("<8sIhHBB", data, 120, b".text", 0, 1, 0, 3, 1)
    struct.pack_into("<IHHIhBBH", data, 138, 8, 1, 0, 0, 0, 0, 0, 0)
    struct.pack_into("<8sIhHBB", data, 156, b".bss", 0, 2, 0, 3, 1)
    struct.pack_into("<IHHIhBBH", data, 174, 4, 0, 0, 0, 0, 0, 0, 0)
    struct.pack_into("<8sIhHBB", data, 192, b"_entry", 0, 1, 0x20, 2, 0)
    struct.pack_into("<8sIhHBB", data, 210, b"_scratch", 0, 2, 0, 2, 0)
    struct.pack_into("<I", data, 228, 4)
    coff = Coff(bytes(data))
    coff.check_layout()
    equal(coff.relocations(coff.sections[0]), {4: (6, "_scratch", 6)}, "Synthetic raw relocation")
    equal(relocation_value("dir32", 0x400000, 0x2000, 6, 0x1004), 0x402006, "Synthetic original DIR32 reapplication")
    equal(relocation_value("rel32", 0x400000, 0x2000, -4, 0x1004), 0xFF4, "Synthetic original REL32 reapplication")
    broken = bytearray(data)
    struct.pack_into("<I", broken, 112, 1)
    invalid = Coff(bytes(broken))
    try:
        invalid.relocations(invalid.sections[0])
    except AssertionError:
        pass
    else:
        raise ValueError("Parser accepted a relocation to an auxiliary record")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path)
    parser.add_argument("--export", dest="export_directory", type=Path)
    parser.add_argument("--image", type=Path)
    parser.add_argument("--module", default="addon")
    parser.add_argument("--report", type=Path, help="New JSON path outside input directories; JSON is also printed to stdout.")
    parser.add_argument("--self-check", action="store_true", help="Run a synthetic parser/evaluator check entirely in memory.")
    args = parser.parse_args(argv)
    if args.self_check:
        self_check()
        print("Synthetic independent export-verifier checks passed.")
        return
    if not all((args.project, args.export_directory, args.image)):
        parser.error("--project, --export, and --image are required")
    try:
        if args.report:
            require(not args.report.exists() and not args.report.is_symlink(), "Report path must be new")
            inputs = [args.project, args.export_directory]
            require(not any(args.report.resolve().is_relative_to(directory.resolve()) for directory in inputs),
                    "Report must be outside the native project and export directories")
        report, _ = verify(args.project, args.export_directory, args.image, args.module)
        output = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            with args.report.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(output)
        print(output, end="")
    except (OSError, ValueError, AssertionError, KeyError, TypeError, struct.error, subprocess.SubprocessError) as error:
        parser.exit(1, f"Export verification failed: {error}\n")


if __name__ == "__main__":
    main()
