"""Bounded independent reader for native regression assertions.

Native validation remains a separate gate; no canonical metadata is written.
"""

import csv
import hashlib
import io
import json
import re
import os
import struct
import tomllib
from pathlib import Path

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from native_files import InputReader, Limits, fenced_path

MAX_FILE = 512 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_FILES = 4096
MAX_LINE = 4096
MAX_ROWS = 4096
CSV_FAMILIES = ("contribs", "symbols", "relocs", "aliases", "evidence", "ranges", "diagnostics")


def number(value):
    return None if value in (None, "") else int(value, 0) if isinstance(value, str) else value


def metadata_paths(project):
    project = fenced_path(Path(project))
    paths, visited = [], 0
    pending = [(project, 0)]
    ignored = {".git", "out", ".local"}
    while pending:
        directory, depth = pending.pop()
        if depth > 16:
            raise ValueError("Native metadata directory depth exceeds budget")
        fenced_path(directory)
        with os.scandir(directory) as entries:
            for entry in entries:
                visited += 1
                if visited > MAX_FILES * 4:
                    raise ValueError("Native metadata directory entry budget exceeded")
                path = fenced_path(Path(entry.path))
                relative = path.relative_to(project)
                if relative.parts[0] in ignored:
                    continue
                if entry.is_dir(follow_symlinks=False):
                    pending.append((path, depth + 1))
                    continue
                if path.suffix not in (".toml", ".csv"):
                    continue
                parts = relative.parts
                diff_path = relative.as_posix() == "diff.toml" or (len(parts) == 2 and parts[0] == "diff"
                    and re.fullmatch(r"(?:pairs|ignored|masks)(?:-[1-9][0-9]*)?\.csv", parts[1]) is not None)
                valid = diff_path or relative.as_posix() in ("project.toml", "sections.csv", "sources.csv") or (
                    len(parts) == 2 and ((parts[0] in CSV_FAMILIES and path.suffix == ".csv") or
                                        (parts[0] in ("modules", "types") and path.suffix == ".toml")))
                if not valid:
                    raise ValueError("Unrecognized native metadata path: " + relative.as_posix())
                paths.append(path)
                if len(paths) > MAX_FILES:
                    raise ValueError("Project exceeds the native metadata file budget")
    if not {"project.toml", "sections.csv"}.issubset(path.relative_to(project).as_posix() for path in paths):
        raise ValueError("Native project.toml and sections.csv are required")
    return sorted(paths)



def canonical_bytes(project):
    result = {}
    total = 0
    for path in metadata_paths(project):
        path = fenced_path(path)
        if not path.is_file() or path.stat().st_size > MAX_FILE:
            raise ValueError("Metadata must be a bounded regular file")
        raw = InputReader(Limits(file_bytes=MAX_FILE, total_bytes=MAX_FILE)).read(path)
        total += len(raw)
        if len(raw) > MAX_FILE or total > MAX_TOTAL:
            raise ValueError("Metadata byte budget exceeded")
        if b"\0" in raw or b"\r" in raw or any(len(line) > MAX_LINE for line in io.BytesIO(raw)):
            raise ValueError("Metadata must use bounded NUL-free physical LF lines")
        raw.decode("utf-8")
        result[path.relative_to(project).as_posix()] = raw
    return result


def mapping_digest(files, projection=False):
    # Historical default is the full project/write-guard digest. Package3
    # provenance opts into the reserved diff-namespace exclusion explicitly.
    digest = hashlib.sha256()
    for name, raw in sorted(files.items()):
        if projection and (name == "diff.toml" or name.startswith("diff/")):
            continue
        encoded = name.encode("utf-8")
        digest.update(struct.pack("<Q", len(encoded)))
        digest.update(encoded)
        digest.update(struct.pack("<Q", len(raw)))
        digest.update(raw)
    return digest.hexdigest()


def byte_inventory(files):
    return {name: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
            for name, raw in sorted(files.items())}


def model(project, files=None):
    files = canonical_bytes(Path(project)) if files is None else files
    tables = {name: [] for name in (*CSV_FAMILIES, "sections", "sources")}
    modules = []
    types = {}
    manifest = tomllib.loads(files["project.toml"].decode("utf-8"))
    if manifest.get("format") != "diffzilla-project" or manifest.get("revision") != 2:
        raise ValueError("Assertions require a diffzilla-project revision 2 manifest")
    for name, raw in files.items():
        if name == "diff.toml" or name.startswith("diff/"):
            continue  # Comparison decisions are not native mapping records.
        if name.endswith(".csv"):
            family = name.split("/", 1)[0] if "/" in name else name.removesuffix(".csv")
            if family not in tables:
                raise ValueError("Unknown native metadata family")
            rows = list(csv.DictReader(io.StringIO(raw.decode("utf-8"), newline="")))
            if len(rows) > MAX_ROWS or any(None in row or None in row.values() for row in rows):
                raise ValueError("Malformed or oversized CSV metadata")
            tables[family].extend(rows)
        elif name.startswith("modules/"):
            modules.append(tomllib.loads(raw.decode("utf-8")))
        elif name.startswith("types/"):
            for identity, value in tomllib.loads(raw.decode("utf-8")).get("types", {}).items():
                if identity in types:
                    raise ValueError("Duplicate type identity")
                types[identity] = value
    for family, rows in [("modules", modules), *tables.items()]:
        if family == "diagnostics":
            continue
        identities = [row["id"] for row in rows]
        if len(identities) != len(set(identities)):
            raise ValueError("Duplicate " + family + " identity")
    return {"manifest": manifest, "modules": modules, "types": types, **tables}


def by_name(rows, name):
    matches = [row for row in rows if row["name"] == name]
    if len(matches) != 1:
        raise ValueError(f"Expected one record named {name!r}, found {len(matches)}")
    return matches[0]


def section_at(value, rva, end=None):
    end = rva + 1 if end is None else end
    matches = [row for row in value["sections"] if number(row["start"]) <= rva and end <= number(row["end"])]
    if len(matches) != 1:
        raise ValueError("Expected one logical section containing the complete extent")
    return matches[0]


def contribution_at(value, rva, end=None):
    end = rva + 1 if end is None else end
    matches = [row for row in value["contribs"] if number(row["rva"]) <= rva
               and end <= number(row["rva"]) + number(row["size"])]
    if len(matches) != 1:
        raise ValueError("Expected one source owner containing the complete extent")
    return matches[0]


def reference_at(value, source):
    matches = [row for row in value["relocs"] if number(row["source"]) == source]
    if len(matches) != 1:
        raise ValueError(f"Expected one reference at RVA {source:#x}, found {len(matches)}")
    return matches[0]


def owner(value, identity):
    if not identity:
        return None
    contribution = next((row for row in value["contribs"] if row["id"] == identity), None)
    if contribution is None:
        raise ValueError("Dangling contribution identity")
    module = next((row for row in value["modules"] if row["id"] == contribution["module"]), None)
    if module is None:
        raise ValueError("Dangling module identity")
    return (module["name"], number(contribution["rva"]), number(contribution["size"]), contribution["kind"])


def target(value, identity):
    if not identity:
        return None
    if identity.startswith("anchor:"):
        geometry = owner(value, identity.removeprefix("anchor:"))
        return ("anchor", *geometry)
    symbol = next((row for row in value["symbols"] if row["id"] == identity), None)
    if symbol is None:
        raise ValueError("Dangling target identity")
    return ("symbol", symbol["name"], number(symbol["rva"]))


def semantic_inventory(value):
    """Resolve identities without losing symbol/anchor distinction or addends."""
    return {
        "image": {key: value["manifest"]["image"][key] for key in
                  ("sha256", "image_base", "image_size", "format", "machine")},
        "modules": sorted((row["name"], row["object_path"]) for row in value["modules"]),
        "contributions": sorted(owner(value, row["id"]) + (number(row["alignment"]), row["comdat"])
                                for row in value["contribs"]),
        "symbols": sorted([(row["name"], number(row["rva"]), row["kind"], row["binding"],
                            owner(value, row["contribution"]), number(row["size"]), row["display_name"],
                            value["types"].get(row["type"])) for row in value["symbols"]], key=repr),
        "references": sorted([(number(row["source"]), row["kind"], owner(value, row["contribution"]),
                               target(value, row["target"]), number(row["addend"]),
                               number(row["observed_target"]), row["state"]) for row in value["relocs"]], key=repr),
    }


def entity_inventory(value):
    """Complete decoded inventory for repack: IDs and auxiliary proof must survive."""
    numeric = {"rva", "source", "addend", "observed_target", "alignment", "size", "start", "end", "records", "record"}
    tables = {}
    for family in (*CSV_FAMILIES, "sections", "sources"):
        numeric_fields = numeric if family == "relocs" else numeric - {"source"}
        records = [{key: number(cell) if key in numeric_fields else cell for key, cell in row.items()}
                   for row in value[family]]
        tables[family] = sorted(records, key=lambda row: json.dumps(row, sort_keys=True))
    return {"manifest": value["manifest"], "modules": sorted(value["modules"], key=lambda row: row["id"]),
            "types": value["types"], "tables": tables}


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def assert_seeded(value, oracle):
    image = value["manifest"]["image"]
    require((image["sha256"], image["image_base"], image["image_size"], image["format"], image["machine"])
            == (oracle["image_sha256"], oracle["image_base"], oracle["image_size"], "pe32", "i386"),
            "Synthetic image identity/profile changed")
    imports = [row for row in value["symbols"] if row["name"].startswith("__imp__")]
    require({(row["name"], number(row["rva"])) for row in imports}
            == {(row["name"], row["rva"]) for row in oracle["imports"]} and len(imports) == 3,
            "Import seeding lost a named or ordinal IAT identity")
    require(all(not row["contribution"] and row["binding"] == "external" and row["kind"] == "data"
                and number(row["size"]) == 4 for row in imports), "Seeded IAT slots acquired native ownership")


def assert_modules(value):
    require(sorted((row["name"], row["object_path"]) for row in value["modules"])
            == [("Empty", "empty.obj"), ("Storage", "storage.obj"), ("Workshop", "workshop.obj")],
            "Unexpected synthetic modules")
    spare = contribution_at(value, 0x4080, 0x4090)
    require(owner(value, spare["id"]) == ("Storage", 0x4080, 0x10, "data"), "Spare allocation geometry changed")
    require(any(record.get("name") == "Workshop DWORD array" and record.get("size") == 0x40
                for record in value["types"].values()), "Opaque array type missing")


def assert_functions(value, oracle):
    for spec in oracle["functions"].values():
        symbol = by_name(value["symbols"], spec["name"])
        require(number(symbol["rva"]) == spec["rva"] and symbol["kind"] == "function"
                and symbol["binding"] == "external"
                and owner(value, symbol["contribution"]) == ("Workshop", spec["rva"], spec["size"], "code"),
                "Wrong function identity/primary storage: " + spec["name"])


def assert_imported(value, oracle):
    assert_seeded(value, oracle)
    assert_modules(value)
    assert_functions(value, oracle)
    require(len(value["symbols"]) == 6 and len(value["contribs"]) == 4, "Import invented data/storage")
    require(len(value["relocs"]) == 13, "Import dropped/duplicated hints")
    require({number(row["source"]) for row in value["relocs"]} == {row["source"] for row in oracle["references"]},
            "Import changed source fields")
    for spec in oracle["references"]:
        row = reference_at(value, spec["source"])
        containing = [function for function in oracle["functions"].values()
                      if function["rva"] <= spec["source"] and spec["source"] + 4 <= function["end"]]
        expected = ("Workshop", containing[0]["rva"], containing[0]["size"], "code") if containing else None
        require(row["kind"] == spec["kind"] and number(row["observed_target"]) == spec["target"]
                and row["state"] == "rejected" and not row["target"] and number(row["addend"]) == 0
                and owner(value, row["contribution"]) == expected,
                f"Observation-only hint {spec['source']:#x} acquired guessed binding/state/owner")
    require(bool(value["sources"]) and bool(value["evidence"]), "Import lost its source/evidence proof")


def assert_reviewed(value, oracle, *, rebound=False, history=False):
    assert_seeded(value, oracle)
    assert_modules(value)
    assert_functions(value, oracle)
    require(len(value["symbols"]) == 12 and len(value["contribs"]) == 10, "Definition inventory changed")
    for key, spec in oracle["objects"].items():
        symbol = by_name(value["symbols"], spec["name"])
        require(number(symbol["rva"]) == spec["rva"] and symbol["kind"] == "data"
                and owner(value, symbol["contribution"]) == ("Storage", spec["rva"], spec["size"], spec["kind"]),
                "Wrong data storage: " + key)
        if key == "array":
            require(number(symbol["size"]) == 0x40 and value["types"][symbol["type"]]["size"] == 0x40,
                    "Array size/type relationship changed")
    require(len(value["relocs"]) == 14 and {number(row["source"]) for row in value["relocs"]}
            == {row["source"] for row in oracle["references"]} | {0x4054}, "Reviewed source inventory changed")
    all_specs = {**oracle["functions"], **oracle["objects"], **{row["key"]: row for row in oracle["imports"]}}
    for spec in oracle["references"]:
        row = reference_at(value, spec["source"])
        geometry = owner(value, row["contribution"])
        require(row["kind"] == spec["kind"] and row["state"] == "accepted"
                and number(row["observed_target"]) == spec["target"] and geometry is not None
                and geometry[1] <= spec["source"] and spec["source"] + 4 <= geometry[1] + geometry[2],
                f"Accepted field {spec['source']:#x} lost observation or complete source ownership")
        target_spec = all_specs[spec["target_key"]]
        relation = ("symbol", target_spec["name"], target_spec["rva"])
        addend = spec["target"] - target_spec["rva"]
        if rebound and spec["source"] == 0x4044:
            relation, addend = ("symbol", "_demo_array", 0x4000), 0x40
        elif rebound and spec["source"] == 0x4048:
            relation, addend = ("symbol", "_demo_next", 0x4040), -0x40
        elif rebound and spec["source"] == 0x1108:
            relation, addend = ("anchor", "Workshop", 0x1100, 0x28, "code"), 0x20
        require(target(value, row["target"]) == relation and number(row["addend"]) == addend,
                f"Field {spec['source']:#x}: target identity/anchor AND signed addend differ")
    trap = reference_at(value, 0x4054)
    require(trap["state"] == "rejected" and trap["kind"] == "dir32" and number(trap["observed_target"]) == 0x4008
            and owner(value, trap["contribution"]) == ("Storage", 0x4054, 4, "data")
            and target(value, trap["target"]) == ("symbol", "_demo_array", 0x4000) and number(trap["addend"]) == 8,
            "Rejected numeric candidate lost its original witness")
    if history:
        require(by_name(value["symbols"], "_demo_array")["display_name"] == "Workshop array"
                and by_name(value["symbols"], "_demo_next")["display_name"] == "Externally reviewed next",
                "Durable inverse/history lost display names")


def assert_export_proof(report, module):
    """Exact independent COFF counts, including bytes, observations and BSS."""
    common = {"emissions": 0, "bindings_differing_from_image": 0, "initialized_sections_with_intentional_differences": 0,
              "ordinary_data_views": 0, "defined_nonowning_views": 0}
    expected = {
        "Workshop": {"sections": 3, "owned_definitions": 4, "undefined_symbols": 5,
            "raw_symbol_records": 15, "relocations": 9, "relocation_kinds": {"dir32": 8, "rel32": 1},
            "initialized_bytes": 75, "bss_sections": 0, "bss_size": 0, "bindings_matching_image": 9,
            "observed_targets_verified": 9, "initialized_sections_reproducing_image": 3},
        "Storage": {"sections": 7, "owned_definitions": 6, "undefined_symbols": 1,
            "raw_symbol_records": 21, "relocations": 4, "relocation_kinds": {"dir32": 4},
            "initialized_bytes": 136, "bss_sections": 1, "bss_size": 64, "bindings_matching_image": 4,
            "observed_targets_verified": 4, "initialized_sections_reproducing_image": 6},
        "Switch": {"sections": 1, "owned_definitions": 1, "undefined_symbols": 0,
            "raw_symbol_records": 3, "relocations": 3, "relocation_kinds": {"dir32": 3},
            "initialized_bytes": 40, "bss_sections": 0, "bss_size": 0, "bindings_matching_image": 3,
            "observed_targets_verified": 3, "initialized_sections_reproducing_image": 1},
    }
    require(report["status"] == "passed" and report["counts"] == {**expected[module], **common},
            "Independent full COFF proof counts changed: " + module + " " + repr(report["counts"]))
