"""Derive a native project from compiler objects, a linker map and the linked image.

Developer tooling for the ground-truth fixture. The build inputs are known, so
this produces the mapping a perfect ground-up session would reach, and the
exporter, the independent verifier and objdiff gain an answer key. It is not
part of the application, it never runs over an edited project, and it refuses
any construct it cannot derive rather than guessing one.

Python 3.11 standard library only. Inputs are read as data; nothing is executed.
"""

import argparse
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import coff_reader as coff
import native_files as native
import verify_export as verifier

require = verifier.require
equal = verifier.equal

KINDS = {coff.DIR32: "dir32", coff.REL32: "rel32"}
MAP_LABEL = "linker.map"


class GroundTruth:
    """One derivation pass over an image, its map and its compiler objects."""

    def __init__(self, image_path, map_path, object_paths, name):
        self.name = name
        self.image_path = image_path
        self.image_data = image_path.read_bytes()
        self.image = verifier.Pe(self.image_data)
        self.image_sha256 = verifier.sha256(self.image_data)
        self.map_data = map_path.read_bytes()
        self.map = coff.parse_map(self.map_data.decode("utf-8", errors="replace"))
        # The shared reader keeps LINK's "i" (inline) flag as the start of the
        # origin column: "f i a.obj". The flag is not part of the object name.
        for symbol in self.map["symbols"]:
            if symbol.origin.startswith("i "):
                symbol.origin = symbol.origin[2:].lstrip()
        equal(self.map["base"], self.image.base, "Linker map and image agree on the load address")
        self.objects = []
        for path in object_paths:
            data = path.read_bytes()
            self.objects.append((path.stem, path.name, coff.CoffObject(data, path.name),
                                 verifier.sha256(data)))
        require(len({stem for stem, _, _, _ in self.objects}) == len(self.objects),
                "Object stems name the modules and must be unique")
        self.sources = {}
        self.tables = {key: [] for key in ("sections", "contribs", "symbols", "relocs",
                                           "diagnostics", "sources", "aliases", "evidence", "ranges")}
        self.modules = []
        self.report = {"derivation_version": 1, "image_sha256": self.image_sha256,
                       "skipped_sections": [], "discarded_sections": [], "modules": {}}

    # Sources and identities

    def source(self, label, digest, records):
        identity = "source-" + label
        require(identity not in self.sources, "Duplicate source label " + label)
        self.sources[identity] = records
        self.tables["sources"].append([identity, label, digest, records])
        return identity

    def provenance(self, identity, record):
        require(1 <= record <= self.sources[identity], f"Source record {record} outside {identity}")
        return f"{identity}:{record}"

    def evidence(self, kind, entity, source, record, detail):
        identity = f"evidence-{kind}-{len(self.tables['evidence']) + 1}"
        self.tables["evidence"].append([identity, kind, entity, source, record, detail])

    # Image and map geometry

    def section_rva(self, index, offset=0):
        require(1 <= index <= len(self.image.sections), f"Map section {index} is outside the image")
        return self.image.sections[index - 1][0] + offset

    def build(self):
        self.read_map_indexes()
        self.map_source = self.source(MAP_LABEL, verifier.sha256(self.map_data),
                                      len(self.map["symbols"]))
        self.image_source = self.source(self.image_path.name, self.image_sha256, len(self.imports))
        self.logical_sections()
        self.place_objects()
        self.resolve_external_symbols()
        self.build_references()
        return self.serialize()

    def read_map_indexes(self):
        self.publics = {}
        self.statics = {}
        for record, symbol in enumerate(self.map["symbols"], 1):
            symbol.record = record
            if symbol.static:
                self.statics.setdefault((symbol.origin, symbol.name), []).append(symbol)
            else:
                require(symbol.name not in self.publics, "Duplicate public symbol " + symbol.name)
                self.publics[symbol.name] = symbol
        require(self.map["entry"] is not None, "Linker map has no entry point")
        self.entry_rva = self.section_rva(self.map["entry"][0], self.map["entry"][1])
        self.report["entry_rva"] = hex(self.entry_rva)
        self.imports = self.read_imports()
        self.report["imports"] = [{"dll": dll, "entry": entry, "iat_rva": hex(rva)}
                                  for rva, (dll, entry) in sorted(self.imports.items())]

    def read_imports(self):
        """IAT slot RVA to importing library and imported name or ordinal."""
        directory, size = self.image.unpack("<II", self.image.unpack("<I", 0x3C)[0] + 24 + 104)
        if not directory or not size:
            return {}
        result = {}
        for index in range(size // 20):
            lookup, _, _, name, table = self.image.unpack("<IIIII", self.image.file_offset(directory + index * 20, 20))
            if not (lookup or name or table):
                break
            library = self.string_at(name)
            slot = 0
            while True:
                entry = self.image.unpack("<I", self.image.file_offset(lookup + slot * 4, 4))[0]
                if not entry:
                    break
                described = f"ordinal {entry & 0xFFFF}" if entry & 0x80000000 else self.string_at(entry + 2)
                result[table + slot * 4] = (library, described)
                slot += 1
        return result

    def string_at(self, rva):
        offset = self.image.file_offset(rva, 1)
        require(offset is not None, f"String at {rva:#x} has no file backing")
        end = self.image_data.index(b"\0", offset)
        return self.image_data[offset:end].decode("ascii")

    def logical_sections(self):
        self.groups = []
        for index, group in enumerate(self.map["groups"], 1):
            if not group.length:
                continue
            start = self.section_rva(group.section, group.offset)
            identity = f"section-{index:02d}-{group.name}"
            self.groups.append((identity, group.name, start, start + group.length))
            self.tables["sections"].append([identity, group.name, hex(start), hex(start + group.length)])
        require(self.groups, "Linker map lists no placed groups")

    def containing_group(self, rva, size):
        matches = [identity for identity, _, start, end in self.groups if start <= rva and rva + size <= end]
        equal(len(matches), 1, f"Exactly one logical section contains {rva:#x}+{size:#x}")
        return matches[0]

    # Allocation

    def place_objects(self):
        self.contributions = {}
        self.symbols = {}
        self.by_name = {}
        for stem, filename, obj, digest in self.objects:
            module = "module-" + stem
            self.modules.append((module, stem, native.object_path(stem)))
            sections = self.source(filename + "#sections", digest, len(obj.sections))
            symbols = self.source(filename + "#symbols", digest, len(obj.by_index) and max(obj.by_index) + 1)
            relocations = self.source(filename + "#relocations", digest,
                                      sum(len(section.relocations) for section in obj.sections))
            obj.identities = {"module": module, "sections": sections, "symbols": symbols,
                              "relocations": relocations, "stem": stem, "file": filename}
            self.report["modules"][stem] = {"object_sha256": digest}
            self.place_sections(obj)
            self.place_commons(obj)

    def placement(self, obj, section):
        """The section's image RVA, or None when the linker discarded it."""
        candidates, discarded = set(), 0
        defined = [symbol for symbol in obj.defined(section) if not symbol.label]
        for symbol in defined:
            if symbol.binding == "local":
                matches = self.statics.get((obj.identities["file"], symbol.name), [])
                equal(len(matches), 1, f"Unique static {symbol.name} from {obj.identities['file']}")
                found = matches[0]
            else:
                found = self.publics.get(symbol.name)
                require(found is not None, f"Map has no symbol {symbol.name} for {obj.identities['file']}")
                if found.origin != obj.identities["file"]:
                    discarded += 1
                    continue
            candidates.add(found.address - self.image.base - symbol.value)
        if discarded:
            equal(discarded, len(defined), f"Partly discarded section {section.name} in {obj.identities['file']}")
            return None
        require(candidates, f"No map symbol places {section.name} in {obj.identities['file']}")
        equal(len(candidates), 1, f"Consistent placement of {section.name} in {obj.identities['file']}")
        return candidates.pop()

    def place_sections(self, obj):
        for section in obj.sections:
            if section.ignored:
                self.report["skipped_sections"].append(f"{obj.identities['file']}:{section.name}")
                continue
            rva = self.placement(obj, section)
            if rva is None:
                self.report["discarded_sections"].append(f"{obj.identities['file']}:{section.name}")
                continue
            identity = f"contrib-{obj.identities['stem']}-{section.index}"
            group = self.containing_group(rva, section.size)
            if not section.uninitialized:
                self.check_payload(obj, section, rva)
            self.tables["contribs"].append([
                identity, obj.identities["module"], group, hex(rva), hex(section.size),
                section.kind, hex(section.alignment), "false",
                self.provenance(obj.identities["sections"], section.index)])
            self.contributions[(obj.identities["stem"], section.index)] = (identity, rva, section)
            if section.comdat:
                self.evidence("comdat-selection", identity, obj.identities["sections"], section.index,
                              f"COMDAT selection {obj.selection(section)}")
            self.place_symbols(obj, section, identity, rva)

    def check_payload(self, obj, section, rva):
        """Every byte the linker did not rewrite must still match the object."""
        payload = bytearray(obj.payload(section))
        equal(len(payload), section.size, f"Complete payload for {section.name}")
        original = bytearray(self.image.read(rva, section.size))
        for offset, _, _ in section.relocations:
            require(offset + 4 <= section.size, "Relocation field inside its section")
            original[offset:offset + 4] = payload[offset:offset + 4]
        equal(bytes(original), bytes(payload),
              f"Image bytes outside relocation fields match {section.name} at {rva:#x}")

    def place_symbols(self, obj, section, contribution, rva):
        defined = [symbol for symbol in obj.defined(section) if not symbol.label]
        sized = len(defined) == 1 and not defined[0].value
        for symbol in defined:
            identity = f"symbol-{obj.identities['stem']}-{symbol.index}"
            self.record_symbol(identity, symbol.name, contribution, rva + symbol.value, symbol.binding,
                               "function" if symbol.function else "data",
                               hex(section.size) if sized else "",
                               self.provenance(obj.identities["symbols"], symbol.index + 1))
            self.symbols[(obj.identities["stem"], symbol.index)] = identity

    def record_symbol(self, identity, name, contribution, rva, binding, kind, size, provenance):
        self.tables["symbols"].append([identity, name, "", contribution, hex(rva) if rva is not None else "",
                                       binding, kind, size, "", "", provenance])
        if binding == "external":
            require(name not in self.by_name, "Duplicate external definition " + name)
            self.by_name[name] = identity

    def place_commons(self, obj):
        """A common symbol allocates storage the object never gave a section."""
        for symbol in obj.symbols:
            if not symbol.common:
                continue
            found = self.publics.get(symbol.name)
            require(found is not None and found.origin == "<common>",
                    f"Common symbol {symbol.name} is not placed as common storage")
            rva = found.address - self.image.base
            identity = f"contrib-{obj.identities['stem']}-common-{symbol.index}"
            self.tables["contribs"].append([
                identity, obj.identities["module"], self.containing_group(rva, symbol.value),
                hex(rva), hex(symbol.value), "bss", "", "false",
                self.provenance(obj.identities["symbols"], symbol.index + 1)])
            self.evidence("common-allocation", identity, obj.identities["symbols"], symbol.index + 1,
                          "Common symbol storage; the object declares no section")
            self.record_symbol(f"symbol-{obj.identities['stem']}-{symbol.index}", symbol.name, identity, rva,
                               "external", "data", hex(symbol.value),
                               self.provenance(obj.identities["symbols"], symbol.index + 1))
            self.symbols[(obj.identities["stem"], symbol.index)] = f"symbol-{obj.identities['stem']}-{symbol.index}"

    # References

    def resolve_external_symbols(self):
        """Undefined targets the link resolved outside the mapped modules."""
        self.externals = {}
        for stem, filename, obj, _ in self.objects:
            for section in obj.sections:
                if section.ignored or (stem, section.index) not in self.contributions:
                    continue
                for _, index, _ in section.relocations:
                    symbol = obj.by_index[index]
                    if not symbol.undefined or symbol.name in self.by_name or symbol.name in self.externals:
                        continue
                    found = self.publics.get(symbol.name)
                    require(found is not None, f"Map does not resolve external {symbol.name}")
                    require(found.origin not in ("<absolute>", "<common>"),
                            f"External {symbol.name} resolves to unsupported storage {found.origin}")
                    identity = "external-" + symbol.name
                    rva = found.address - self.image.base
                    self.record_symbol(identity, symbol.name, "", rva, "external",
                                       "function" if found.function else "data", "",
                                       self.provenance(self.map_source, found.record))
                    self.externals[symbol.name] = identity
                    self.evidence("link-origin", identity, self.map_source, found.record,
                                  "Resolved by " + found.origin)
                    if rva in self.imports:
                        library, entry = self.imports[rva]
                        self.evidence("import", identity, self.image_source,
                                      sorted(self.imports).index(rva) + 1,
                                      f"{library} {entry} at import address table slot {rva:#x}")

    def target(self, obj, symbol, addend):
        """The saved binding for one relocation target, with its byte addend."""
        stem = obj.identities["stem"]
        if symbol.absolute:
            raise ValueError(f"Relocation targets absolute symbol {symbol.name}")
        if symbol.label:
            owner = self.contributions.get((stem, symbol.section))
            require(owner is not None, f"Label {symbol.name} has no placed owner")
            leading = self.leading_symbol(obj, owner)
            return leading, addend + symbol.value
        if symbol.undefined:
            return self.by_name.get(symbol.name) or self.externals[symbol.name], addend
        if symbol.common:
            return self.symbols[(stem, symbol.index)], addend
        if (stem, symbol.index) in self.symbols:
            return self.symbols[(stem, symbol.index)], addend
        require(obj.section_symbol(obj.sections[symbol.section - 1]) is not symbol,
                f"Relocation targets the section definition record of {symbol.name}")
        found = self.by_name.get(symbol.name)
        require(found is not None, f"Discarded definition {symbol.name} has no retained owner")
        return found, addend

    def leading_symbol(self, obj, owner):
        identity, rva, section = owner
        candidates = [symbol for symbol in obj.defined(section) if not symbol.label and not symbol.value]
        require(candidates, f"Contribution {identity} has no symbol at its start")
        return self.symbols[(obj.identities["stem"], candidates[0].index)]

    def build_references(self):
        require(self.tables["contribs"], "Derivation placed no contribution")
        located = {row[0]: verifier.integer(row[4]) for row in self.tables["symbols"] if row[4]}
        for stem, filename, obj, _ in self.objects:
            ordinal = 0
            for section in obj.sections:
                placed = self.contributions.get((stem, section.index))
                for offset, index, kind in section.relocations:
                    ordinal += 1
                    if placed is None:
                        continue
                    identity, rva, _ = placed
                    require(kind in KINDS, f"Unsupported relocation type {kind:#x} in {filename}")
                    payload = obj.payload(section)
                    addend = struct.unpack_from("<i", payload, offset)[0]
                    binding, addend = self.target(obj, obj.by_index[index], addend)
                    source = rva + offset
                    field = struct.unpack_from("<I", self.image.read(source, 4), 0)[0]
                    observed = verifier.observed_target(KINDS[kind], self.image.base, field, source)
                    intended = (located[binding] + addend) & 0xFFFFFFFF
                    equal(intended, observed, f"Derived binding reproduces the image field at {source:#x}")
                    self.tables["relocs"].append([
                        f"reloc-{stem}-{section.index}-{offset:04x}", identity, hex(source), KINDS[kind],
                        binding, hex(addend), hex(observed), "accepted",
                        self.provenance(obj.identities["relocations"], ordinal)])

    # Output

    def serialize(self):
        project = self.image_sha256[:16]
        manifest = ("format = \"diffzilla-project\"\nrevision = 2\n"
                    f"id = \"project-{project}\"\n"
                    f"name = {json.dumps(self.name)}\n\n"
                    "[image]\n"
                    f"id = \"image-{project}\"\n"
                    f"name = {json.dumps(self.image_path.name)}\n"
                    f"sha256 = \"{self.image_sha256}\"\n"
                    f"image_base = {hex(self.image.base)}\n"
                    f"image_size = {hex(self.image.size)}\n"
                    "format = \"pe32\"\n"
                    "machine = \"i386\"\n")
        files = {"project.toml": manifest.encode("utf-8")}
        for identity, name, path in self.modules:
            files[f"modules/{identity}.toml"] = (
                f"id = \"{identity}\"\nname = {json.dumps(name)}\nobject_path = {json.dumps(path)}\n").encode("utf-8")
        files["sections.csv"] = native.csv_bytes(native.HEADERS["sections"].split(","),
                                                 sorted(self.tables["sections"]))
        files["sources.csv"] = native.csv_bytes(native.HEADERS["sources"].split(","),
                                                sorted(self.tables["sources"]))
        for table, column in (("contribs", 3), ("symbols", 4), ("relocs", 2)):
            files.update(native.dense_files(table, self.tables[table], column))
        for table in ("evidence", "diagnostics"):
            files.update(native.auxiliary_files(table, self.tables[table]))
        # project.toml lists every other mapping file, one path per line, in path order.
        listed = "files = [\n" + "".join(f"    {json.dumps(path)},\n" for path in sorted(files) if path != "project.toml") + "]\n"
        head, revision, rest = files["project.toml"].decode("utf-8").partition("revision = 2\n")
        files["project.toml"] = (head + revision + listed + rest).encode("utf-8")
        for path, data in files.items():
            if len(data) > native.MAX_FILE:
                raise ValueError(f"Metadata budget exceeded: {path}")
        self.report["counts"] = {"modules": len(self.modules), "logical_sections": len(self.groups),
                                 "external_symbols": len(self.externals),
                                 **{key: len(rows) for key, rows in self.tables.items() if rows}}
        self.report["files"] = len(files)
        self.report["modules"] = {stem: self.module_counts(stem, detail)
                                  for stem, detail in self.report["modules"].items()}
        return files, self.report

    def module_counts(self, stem, detail):
        module = "module-" + stem
        owned = {row[0]: row for row in self.tables["contribs"] if row[1] == module}
        bss = [row for row in owned.values() if row[5] == "bss"]
        definitions = [row for row in self.tables["symbols"] if row[3] in owned]
        references = [row for row in self.tables["relocs"] if row[1] in owned]
        return {**detail, "counts": {
            "sections": len(owned), "owned_definitions": len(definitions), "relocations": len(references),
            "bss_sections": len(bss), "bss_size": sum(verifier.integer(row[4]) for row in bss),
            "initialized_bytes": sum(verifier.integer(row[4]) for row in owned.values() if row[5] != "bss"),
            "bindings_differing_from_image": 0}}


def derive(image, map_path, objects, out, name):
    truth = GroundTruth(image, map_path, objects, name)
    files, report = truth.build()
    native.write_new_project(files, out)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--map", dest="map_path", type=Path, required=True)
    parser.add_argument("--objects", type=Path, nargs="+", required=True,
                        help="Compiler-produced objects in link order; each stem names a module.")
    parser.add_argument("--out", type=Path, required=True, help="New native project directory.")
    parser.add_argument("--name", default="ground truth")
    parser.add_argument("--report", type=Path, help="Optional new JSON report path outside the project.")
    args = parser.parse_args(argv)
    try:
        if args.report and (args.report.exists() or args.report.resolve().is_relative_to(args.out.resolve())):
            parser.error("--report must be a new path outside the project")
        report = derive(args.image, args.map_path, args.objects, args.out, args.name)
        output = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            with args.report.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(output)
        print(output, end="")
    except (OSError, ValueError, KeyError, IndexError, TypeError, struct.error) as error:
        parser.exit(1, f"Derivation failed: {error}\n")


if __name__ == "__main__":
    main()
