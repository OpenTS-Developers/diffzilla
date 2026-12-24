"""Exercise the native CLI against source-generated PE and TOML/CSV inputs.

The source image, canonical rows, and expected COFF relationships are defined
here independently of the C++ implementation. No generated image is executed.
"""

import argparse
import csv
import hashlib
import io
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

from verify_coff import Coff, equal

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import project_format  # noqa: E402


HEADERS = {
    "sections": ["id", "name", "start", "end"],
    "contribs": ["id", "module", "section", "rva", "size", "kind", "alignment", "comdat", "provenance"],
    "symbols": ["id", "name", "display_name", "contribution", "rva", "binding", "kind", "size", "type", "catalog", "provenance"],
    "relocs": ["id", "contribution", "source", "kind", "target", "addend", "observed_target", "state", "provenance"],
    "diagnostics": ["severity", "code", "entity", "module", "message"],
    "sources": ["id", "label", "sha256", "records"],
    "aliases": ["id", "symbol", "name", "source", "record"],
    "evidence": ["id", "kind", "entity", "source", "record", "detail"],
    "ranges": ["id", "module", "section", "start", "end", "locked", "source", "record"],
}

MODULE = "module-main"
RELOC_FILE = "relocs/00001000-00002000.csv"
CONTRIBUTIONS = {
    "c-array": (0x2000, 0x40, "data", ".data", 16),
    "c-bss-backed": (0x21F0, 8, "bss", ".bss", 4),
    "c-bss-virtual": (0x2200, 0x20, "bss", ".bss", 4),
    "c-next": (0x2040, 0x10, "data", ".data", 1),
    "c-text": (0x1000, 0x30, "code", ".text", 1),
}
SYMBOLS = {
    "s-array": ("_array", "c-array", 0x2000),
    "s-backed": ("_backed_bss", "c-bss-backed", 0x21F2),
    "s-bss": ("_virtual_bss", "c-bss-virtual", 0x2207),
    "s-entry": ("_entry", "c-text", 0x1000),
    "s-external": ("_external", "c-external", 0x2070),
    "s-next": ("_next", "c-next", 0x2040),
    "anchor:c-external": ("__diffzilla_anchor_c-external", "c-external", 0x2070),
}


def csv_bytes(header, rows):
    text = io.StringIO(newline="")
    writer = csv.writer(text, lineterminator="\n")
    writer.writerow(header)
    writer.writerows(rows)
    return text.getvalue().encode("utf-8")


def write_csv(path, header, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(csv_bytes(header, rows))


def read_rows(path):
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def diagnostic_record(row):
    text = io.StringIO(newline="")
    csv.writer(text, lineterminator="\n").writerow(row)
    return text.getvalue().encode("utf-8")


def add_diagnostics(directory, rows):
    records = list(rows)
    for path in sorted((directory / "diagnostics").glob("*.csv")):
        records.extend([[row[key] for key in HEADERS["diagnostics"]] for row in read_rows(path)])
        path.unlink()
    write_csv(directory / "diagnostics" / "idrange-00000000-100000000.csv", HEADERS["diagnostics"],
              sorted(records, key=diagnostic_record))


def replace_module_path(project, value):
    path = project / "modules/main.toml"
    text = path.read_text(encoding="utf-8")
    old = 'object_path = "Game/main.obj"'
    equal(text.count(old), 1, "Fixture has one object-path declaration")
    path.write_text(text.replace(old, "object_path = " + json.dumps(value, ensure_ascii=False)),
                    encoding="utf-8", newline="\n")


def snapshot(directory):
    return {
        path.relative_to(directory).as_posix(): path.read_bytes()
        for path in sorted(directory.rglob("*")) if path.is_file()
        and path.relative_to(directory).parts[0] not in {".git", ".local", "out"}
    }


def digest_snapshot(files):
    digest = hashlib.sha256()
    for name, content in sorted(files.items()):
        encoded = name.encode("utf-8")
        digest.update(struct.pack("<Q", len(encoded)))
        digest.update(encoded)
        digest.update(struct.pack("<Q", len(content)))
        digest.update(content)
    return digest.hexdigest()


def source_image():
    image = bytearray(0x600)
    pe, optional = 0x80, 0x98
    struct.pack_into("<H", image, 0, 0x5A4D)
    struct.pack_into("<I", image, 0x3C, pe)
    struct.pack_into("<IHHIIIHH", image, pe, 0x4550, 0x14C, 2, 0, 0, 0, 224, 0x102)
    struct.pack_into("<H", image, optional, 0x10B)
    struct.pack_into("<I", image, optional + 28, 0x400000)
    struct.pack_into("<II", image, optional + 32, 0x1000, 0x200)
    struct.pack_into("<II", image, optional + 56, 0x3000, 0x200)
    struct.pack_into("<I", image, optional + 92, 16)
    table = optional + 224
    struct.pack_into("<8sIIIIIIHHI", image, table,
                     b".text", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", image, table + 40,
                     b".data", 0x280, 0x2000, 0x200, 0x400, 0, 0, 0, 0, 0xC0000040)
    image[0x200:0x230] = bytes([0xCC]) * 0x30
    image[0x200] = 0xE8
    struct.pack_into("<I", image, 0x201, (0x402076 - 0x401005) & 0xFFFFFFFF)
    for offset, value in ((8, 0x402040), (12, 0x402000), (16, 0x402207),
                          (20, 0x402070), (24, 0x402000), (28, 0x4021F2)):
        struct.pack_into("<I", image, 0x200 + offset, value)
    image[0x400:0x440] = bytes(range(0xA0, 0xE0))
    image[0x440:0x450] = bytes(range(0xC0, 0xD0))
    image[0x470:0x478] = bytes(range(0x11, 0x19))
    return bytes(image)


def rebuilt_object():
    result = bytearray(122)
    struct.pack_into("<HHIIIHH", result, 0, 0x14C, 1, 0, 64, 3, 0, 0)
    struct.pack_into("<8sIIIIIIHHI", result, 20, b".text", 0, 0, 1, 60, 0, 0, 0, 0, 0x60100020)
    result[60] = 0xC3
    struct.pack_into("<8sIhHBB", result, 64, b".text", 0, 1, 0, 3, 1)
    struct.pack_into("<I", result, 82, 1)
    struct.pack_into("<8sIhHBB", result, 100, b"_entry", 0, 1, 0x20, 2, 0)
    struct.pack_into("<I", result, 118, 4)
    return bytes(result)


def project_fixture(directory, image):
    directory.mkdir()
    (directory / "modules").mkdir()
    (directory / "types").mkdir()
    image_hash = hashlib.sha256(image).hexdigest()
    (directory / "project.toml").write_text(
        'format = "diffzilla-project"\nrevision = 2\nfiles = []\nid = "project-fixture"\nname = "Native fixture"\n'
        '[image]\nid = "image-fixture"\nname = "Synthetic PE32"\n'
        f'sha256 = "{image_hash}"\nimage_base = 0x400000\nimage_size = 0x3000\n'
        'format = "pe32"\nmachine = "i386"\n', encoding="utf-8", newline="\n")
    for filename, identity, name, output in (
            ("main", MODULE, "Fixture/main", "Game/main.obj"),
            ("external", "module-external", "Fixture/external", "external.obj"),
            ("other", "module-other", "Fixture/other", "other.obj")):
        (directory / "modules" / f"{filename}.toml").write_text(
            f'id = "{identity}"\nname = "{name}"\nobject_path = "{output}"\n',
            encoding="utf-8", newline="\n")
    (directory / "types" / "core-000.toml").write_text(
        '[types."t-array"]\nkind = "opaque"\nname = "ArrayBytes"\nsize = 0x40\nalignment = 16\n'
        '[types."t-unknown"]\nkind = "opaque"\nsize = 8\n'
        '[types."t-other-unknown"]\nkind = "opaque"\nsize = 8\n', encoding="utf-8", newline="\n")
    write_csv(directory / "sections.csv", HEADERS["sections"], [
        ["l-text", ".text", "0x1000", "0x1200"],
        ["l-data", ".data", "0x2000", "0x21f0"],
        ["l-bss", ".bss", "0x21f0", "0x2280"],
    ])
    write_csv(directory / "contribs/00001000-00002000.csv", HEADERS["contribs"], [
        ["c-text", MODULE, "l-text", "0x1000", "0x30", "code", "0x1", "false", ""],
        ["c-other", "module-other", "l-text", "0x1100", "0x8", "code", "0x1", "false", ""],
    ])
    write_csv(directory / "contribs/00002000-00003000.csv", HEADERS["contribs"], [
        ["c-array", MODULE, "l-data", "0x2000", "0x40", "data", "0x10", "false", ""],
        ["c-next", MODULE, "l-data", "0x2040", "0x10", "data", "", "false", ""],
        ["c-external", "module-external", "l-data", "0x2070", "0x8", "data", "0x4", "false", ""],
        ["c-bss-backed", MODULE, "l-bss", "0x21f0", "0x8", "bss", "0x4", "false", ""],
        ["c-bss-virtual", MODULE, "l-bss", "0x2200", "0x20", "bss", "0x4", "false", ""],
    ])
    write_csv(directory / "symbols/00001000-00002000.csv", HEADERS["symbols"], [
        ["s-entry", "_entry", "", "c-text", "0x1000", "external", "function", "0x30", "", "", ""],
    ])
    write_csv(directory / "symbols/00002000-00003000.csv", HEADERS["symbols"], [
        ["s-array", "_array", "array, bytes", "c-array", "0x2000", "external", "data", "0x40", "t-array", "", ""],
        ["s-next", "_next", "", "c-next", "0x2040", "external", "data", "0x8", "t-unknown", "", ""],
        ["s-external", "_external", "", "c-external", "0x2070", "external", "data", "0x8", "t-other-unknown", "", ""],
        ["s-backed", "_backed_bss", "", "c-bss-backed", "0x21f2", "external", "data", "0x4", "", "", ""],
        ["s-bss", "_virtual_bss", "", "c-bss-virtual", "0x2207", "external", "data", "0x4", "", "", ""],
    ])
    write_csv(directory / RELOC_FILE, HEADERS["relocs"], [
        ["r-external", "c-text", "0x1001", "rel32", "s-external", "0x6", "0x2076", "accepted", ""],
        ["r-array-end", "c-text", "0x1008", "dir32", "s-next", "0x0", "0x2040", "accepted", ""],
        ["r-negative", "c-text", "0x100c", "dir32", "s-array", "0x0", "0x2000", "accepted", ""],
        ["r-bss", "c-text", "0x1010", "dir32", "s-bss", "0x0", "0x2207", "accepted", ""],
        ["r-anchor", "c-text", "0x1014", "dir32", "anchor:c-external", "0x0", "0x2070", "accepted", ""],
        ["r-rejected", "c-text", "0x1018", "dir32", "s-array", "0x0", "0x2000", "rejected", ""],
        ["r-backed", "c-text", "0x101c", "dir32", "s-backed", "0x0", "0x21f2", "accepted", ""],
        ["r-unresolved", "c-other", "0x1100", "dir32", "", "0x0", "", "accepted", ""],
    ])
    add_diagnostics(directory, [
        ["warning", "legacy-note", "c-other", "module-other", "Unrelated baseline note"],
    ])
    write_csv(directory / "sources.csv", HEADERS["sources"], [])
    project_format.relist(directory)
    return image_hash


def invoke(cli, command, project, *options, expected=0):
    result = subprocess.run([str(cli), command, str(project), *(str(value) for value in options)],
                            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    if result.returncode != expected:
        raise AssertionError(f"Unexpected CLI exit {result.returncode}, expected {expected}: {command} {options}\n"
                             f"{result.stdout}\n{result.stderr}")
    return result.stdout + result.stderr


def assert_one_row(before, after, identity, target, addend, *, marks_legacy=False):
    equal(set(after), set(before), "Rebinding preserves canonical file placement")
    changed = [name for name in before if before[name] != after[name]]
    if marks_legacy:
        expected_manifest = before["project.toml"].replace(
            b"revision = 2\n", b"revision = 2\nrelocation_targets_version = 1\n", 1)
        equal(after["project.toml"], expected_manifest, "First save adds only the legacy relocation marker")
        changed.remove("project.toml")
    equal(len(changed), 1, "Only one relocation file changes")
    changed_file = changed[0]
    equal(changed_file.startswith("relocs/") and changed_file.endswith(".csv"), True,
          "The changed file is a relocation shard")
    old_lines, new_lines = before[changed_file].splitlines(), after[changed_file].splitlines()
    equal(len(old_lines), len(new_lines), "Rebinding preserves row count")
    equal(sum(old != new for old, new in zip(old_lines, new_lines)), 1, "One physical record changes")
    old_rows = list(csv.DictReader(io.StringIO(before[changed_file].decode("utf-8"))))
    new_rows = list(csv.DictReader(io.StringIO(after[changed_file].decode("utf-8"))))
    old = next(row for row in old_rows if row["id"] == identity)
    new = next(row for row in new_rows if row["id"] == identity)
    equal(new["target"], target, "Selected target identity persisted")
    equal(int(new["addend"], 0), addend, "Calculated signed addend persisted")
    equal({key: value for key, value in new.items() if key not in ("target", "addend")},
          {key: value for key, value in old.items() if key not in ("target", "addend")},
          "Observed target and unrelated fields remain intact")


def rows_by_id(path, key="id"):
    rows = read_rows(path)
    result = {row[key]: row for row in rows}
    equal(len(result), len(rows), f"Unique {key} values in {path.name}")
    return result


def verify_package(directory, project_files, image, rebuilt=None, contribution_anchor=False,
                   relative_object="objects/Game/main.obj"):
    with (directory / "export.toml").open("rb") as stream:
        manifest = tomllib.load(stream)
    equal((manifest["format"], manifest["revision"]), ("diffzilla-package", 2), "Package format and revision")
    equal(manifest["project_id"], "project-fixture", "Stable project identity")
    equal(manifest["image_id"], "image-fixture", "Stable image identity")
    equal(manifest["image_sha256"], hashlib.sha256(image).hexdigest(), "Export source image hash")
    equal(manifest["image_base"], 0x400000, "Image base is explicit")
    equal((manifest["image_format"], manifest["machine"]), ("pe32", "i386"), "Image format")
    equal(manifest["mapping_digest"], digest_snapshot(project_files), "Exact canonical snapshot digest")
    equal(len(manifest["export_id"]), 64, "Content-addressed export identity")
    package_files = snapshot(directory)
    identity_line = ('export_id = "' + manifest["export_id"] + '"\n').encode("ascii")
    manifest_bytes = package_files["export.toml"]
    equal(manifest_bytes.endswith(identity_line), True, "Export identity is the final manifest line")
    equal(manifest_bytes.count(identity_line), 1, "Exactly one export identity line is excluded")
    package_files["export.toml"] = manifest_bytes[:-len(identity_line)]
    equal(manifest["export_id"], digest_snapshot(package_files),
          "Export identity covers all package files and exact serialized sidecars")
    equal(set(manifest["checks"]), {"project_structure", "dependency_closure", "image_identity", "file_backing", "coff_validation"},
          "Export only claims checks it performed")
    equal(manifest["export_scope"], "module", "A selected module declares its export scope")
    equal((manifest["units"], manifest["exported"], manifest["blocked"], manifest["empty"]), (1, 1, 0, 0),
          "Per-unit counts describe the selected module alone")
    units = rows_by_id(directory / "units.csv")
    equal(set(units), {MODULE}, "Only the selected module is exported")
    equal(units[MODULE]["status"], "exported", "The unit records that it exported")
    equal((units[MODULE]["errors"], units[MODULE]["warnings"]), ("0", "2"),
          "The unit carries its own diagnostic counts")
    equal(units[MODULE]["object_path"], relative_object, "Portable object output path")
    object_path = directory / units[MODULE]["object_path"]
    object_bytes = object_path.read_bytes()
    object_hash = hashlib.sha256(object_bytes).hexdigest()
    equal(units[MODULE]["sha256"], object_hash, "Unit artifact digest")
    coff = Coff(object_path)
    coff.check_layout()
    contributions = rows_by_id(directory / "contributions.csv")
    equal(set(contributions), set(CONTRIBUTIONS), "Selected contribution set")
    equal(len(coff.sections), len(CONTRIBUTIONS), "One object section per selected contribution")
    for identity, (rva, size, kind, name, alignment) in CONTRIBUTIONS.items():
        row = contributions[identity]
        equal((int(row["rva"], 0), int(row["size"], 0), row["kind"], int(row["emitted_alignment"], 0)),
              (rva, size, kind, alignment), f"{identity} explicit image/storage metadata")
        section = coff.sections[int(row["object_section"]) - 1]
        equal(section["name"], name, "Actual logical section name")
        equal(int(row["raw_offset"], 0), section["raw"], "Actual serialized raw pointer")
        equal(section["size"], size, "Logical allocation size")
        if kind == "bss":
            equal((section["raw"], coff.payload(section)), (0, b""), "BSS has no object payload")
        elif identity != "c-text":
            offset = 0x400 + rva - 0x2000
            equal(coff.payload(section), image[offset:offset + size], "Initialized bytes copied from file offset, not RVA")
    equal(contributions["c-next"]["alignment"], "", "Unknown recovered alignment is not invented")
    symbols = rows_by_id(directory / "symbols.csv")
    expected_symbols = dict(SYMBOLS)
    if contribution_anchor:
        expected_symbols["anchor:c-array"] = ("__diffzilla_anchor_c-array", "c-array", 0x2000)
    equal(set(symbols), set(expected_symbols), "Selected definitions and exact external dependency set")
    joins = rows_by_id(directory / "object-symbols.csv", "symbol")
    equal(set(joins), set(expected_symbols), "Every explicit emitted symbol has a join")
    equal(len({int(row["symbol_index"]) for row in joins.values()}), len(joins), "Distinct raw symbol slots")
    for identity, (name, contribution, rva) in expected_symbols.items():
        symbol, join = symbols[identity], joins[identity]
        raw_index = int(join["symbol_index"])
        raw = coff.by_index[raw_index]
        equal(raw["name"], name, "Raw slot identifies the exact emitted linkage name")
        equal((join["role"], join["object_sha256"], join["unit"]), ("reference", object_hash, MODULE),
              "Join is scoped to the hashed reference object")
        equal((int(join["section_index"]), int(join["offset"], 0)), (raw["section"], raw["value"]),
              "Join section/offset comes from serialization")
        equal((symbol["name"], symbol["contribution"], int(symbol["rva"], 0)), (name, contribution, rva),
              "Stable symbol identity and original location")
        if contribution == "c-external":
            equal((raw["section"], raw["value"], symbol["module"]), (0, 0, "module-external"),
                  "Cross-module target remains an explicit external")
        else:
            equal(raw["section"], int(contributions[contribution]["object_section"]),
                  "Defined symbol refers to its exact object section")
        if identity == "s-bss":
            equal(symbol["file_offset"], "", "Virtual BSS symbol has no input file offset")
        else:
            source_offset = (0x200 + rva - 0x1000) if rva < 0x2000 else (0x400 + rva - 0x2000)
            equal(int(symbol["file_offset"], 0), source_offset, "Actual input backing remains distinct from object storage")
    equal(symbols["s-array"]["display_name"], "array, bytes", "Quoted CSV display name preserved")
    equal(symbols["s-array"]["type"], "t-array", "Named type identity preserved")
    equal(symbols["s-next"]["type"], "t-unknown", "Unnamed type identity preserved")
    equal(symbols["s-external"]["type"], "t-other-unknown", "Same-sized unnamed types remain distinct")
    source_section = coff.sections[int(contributions["c-text"]["object_section"]) - 1]
    expected = {
        1: (0x14, "_external", 6),
        8: (6, "__diffzilla_anchor_c-array" if contribution_anchor else "_array", 0x40),
        12: (6, "_next", -0x40),
        16: (6, "_virtual_bss", 0),
        20: (6, "__diffzilla_anchor_c-external", 0),
        28: (6, "_backed_bss", 0),
    }
    equal(coff.relocations(source_section), expected, "Explicit bindings and signed addends survive native export")
    reconstructed = bytearray(coff.payload(source_section))
    addresses = {name: 0x400000 + rva for name, _, rva in expected_symbols.values()}
    for offset, (kind, name, addend) in expected.items():
        value = addresses[name] + addend
        if kind == 0x14:
            value -= 0x401000 + offset + 4
        struct.pack_into("<I", reconstructed, offset, value & 0xFFFFFFFF)
    equal(bytes(reconstructed), image[0x200:0x230], "Reapplying emitted relocations reproduces original image bytes")
    equal(int(joins["s-array"]["symbol_index"]) >= 2 * len(CONTRIBUTIONS), True,
          "Raw symbol indices include section auxiliary slots")
    diagnostics = read_rows(directory / "validation.csv")
    equal([(row["unit"], row["severity"], row["code"], row["entity"]) for row in diagnostics],
          [(MODULE, "warning", "unknown-alignment", "c-next"),
           (MODULE, "warning", "data-without-relocation-evidence", MODULE)],
          "Unrelated unresolved module does not contaminate scoped validation")
    if rebuilt is None:
        equal((directory / "rebuilt").exists(), False, "No rebuilt artifact is invented")
    else:
        rebuilt_path = "rebuilt/" + relative_object[len("objects/"):]
        equal(units[MODULE]["rebuilt_path"], rebuilt_path, "The unit names its own rebuilt object")
        equal((directory / rebuilt_path).read_bytes(), rebuilt, "Rebuilt object copied without modification")
        equal(units[MODULE]["rebuilt_sha256"], hashlib.sha256(rebuilt).hexdigest(), "Rebuilt provenance")


def failed_output(cli, project, image_path, output, *extra):
    invoke(cli, "export", project, "--module", MODULE, "--image", image_path, "--out", output, *extra, expected=1)
    equal(output.exists(), False, "Failed export publishes no destination")
    equal(list(output.parent.glob(output.name + ".tmp-*")), [], "Failed export leaves no staging package")


def scenario(cli, root):
    image = source_image()
    image_path = root / "source.exe"
    image_path.write_bytes(image)
    rebuilt = rebuilt_object()
    rebuilt_path = root / "compiled.obj"
    rebuilt_path.write_bytes(rebuilt)
    Coff(rebuilt_path).check_layout()
    project = root / "project"
    project_fixture(project, image)
    initial = snapshot(project)
    text = invoke(cli, "check", project, "--module", "Fixture/main")
    if "Metadata checks only" not in text:
        raise AssertionError("Metadata-only check overstates executable validation")
    text = invoke(cli, "check", project, "--module", MODULE, "--image", image_path)
    if "Metadata and image checks" not in text:
        raise AssertionError("Image check does not distinguish its validation scope")
    text = invoke(cli, "check", project, expected=3)
    if "relocation-without-target" not in text:
        raise AssertionError("Whole-project check hid an unresolved unrelated reference")
    invoke(cli, "inspect", project)
    text = invoke(cli, "inspect", project, "--module", MODULE, "--reloc", "r-array-end")
    if "Current target 0x2040" not in text:
        raise AssertionError("Initial effective array-end target is wrong")
    invoke(cli, "rebind", project, "--reloc", "r-array-end", "--to", "s-array")
    after_array = snapshot(project)
    assert_one_row(initial, after_array, "r-array-end", "s-array", 0x40, marks_legacy=True)
    text = invoke(cli, "inspect", project, "--reloc", "r-array-end")
    binding = next((line for line in text.splitlines() if line.startswith("Binding ")), "")
    if not binding.startswith("Binding s-array ") or not binding.endswith(" + 0x40") or "Current target 0x2040" not in text:
        raise AssertionError("Fresh-process reload lost explicit array-end binding")
    invoke(cli, "rebind", project, "--reloc", "r-array-end", "--to", "s-array")
    equal(snapshot(project), after_array, "No-op rebinding changes no content")
    invoke(cli, "rebind", project, "--reloc", "r-negative", "--to", "s-next")
    final_project = snapshot(project)
    assert_one_row(after_array, final_project, "r-negative", "s-next", -0x40)
    text = invoke(cli, "inspect", project, "--reloc", "r-negative")
    if "Current target 0x2000" not in text or "-0x40" not in text:
        raise AssertionError("Negative rebinding was clamped or lost on reload")
    first = root / "first"
    invoke(cli, "export", project, "--module", MODULE, "--image", image_path, "--out", first, "--rebuilt-object", rebuilt_path)
    verify_package(first, final_project, image, rebuilt)
    reopened = root / "reopened-project"
    shutil.copytree(project, reopened)
    second = root / "second"
    invoke(cli, "export", reopened, "--module", "Fixture/main", "--image", image_path, "--out", second, "--rebuilt-object", rebuilt_path)
    verify_package(second, snapshot(reopened), image, rebuilt)
    equal(snapshot(second), snapshot(first), "Repeated package bytes are independent of destination and project location")
    before_existing = snapshot(first)
    invoke(cli, "export", project, "--module", MODULE, "--image", image_path, "--out", first, expected=1)
    equal(snapshot(first), before_existing, "Existing output directory was not overwritten")
    wrong_image = root / "wrong.exe"
    wrong_bytes = bytearray(image)
    wrong_bytes[0x400] ^= 1
    wrong_image.write_bytes(wrong_bytes)
    text = invoke(cli, "check", project, "--module", MODULE, "--image", wrong_image, expected=3)
    if "image-mismatch" not in text:
        raise AssertionError("Wrong image SHA-256 was not reported")
    failed_output(cli, project, wrong_image, root / "wrong-export")
    unbacked = root / "unbacked-project"
    shutil.copytree(project, unbacked)
    path = unbacked / "contribs/00002000-00003000.csv"
    rows = read_rows(path)
    next(row for row in rows if row["id"] == "c-bss-virtual")["kind"] = "data"
    write_csv(path, HEADERS["contribs"], [[row[key] for key in HEADERS["contribs"]] for row in rows])
    invoke(cli, "check", unbacked, "--module", MODULE)
    text = invoke(cli, "check", unbacked, "--module", MODULE, "--image", image_path, expected=3)
    if "unbacked-initialized-data" not in text:
        raise AssertionError("Image check fabricated initialized virtual-tail bytes")
    failed_output(cli, unbacked, image_path, root / "unbacked-export")
    closure = root / "closure-project"
    shutil.copytree(project, closure)
    add_diagnostics(closure,
              [["error", "unresolved-external", "c-external", "module-external", "External target needs review"]])
    text = invoke(cli, "check", closure, "--module", MODULE, expected=3)
    if "unresolved-external" not in text:
        raise AssertionError("Scoped validation skipped an affected external dependency")
    failed_output(cli, closure, image_path, root / "closure-export")
    unicode_project = root / "проект-測試"
    shutil.copytree(project, unicode_project)
    unicode_object = "Game/данные-測試.obj"
    replace_module_path(unicode_project, unicode_object)
    unicode_image = root / "исходник-測試.exe"
    unicode_image.write_bytes(image)
    unicode_rebuilt = root / "сборка-測試.obj"
    unicode_rebuilt.write_bytes(rebuilt)
    unicode_output = root / "выгрузка-測試"
    invoke(cli, "check", unicode_project, "--module", MODULE, "--image", unicode_image)
    invoke(cli, "export", unicode_project, "--module", MODULE, "--image", unicode_image,
           "--out", unicode_output, "--rebuilt-object", unicode_rebuilt)
    verify_package(unicode_output, snapshot(unicode_project), image, rebuilt,
                   relative_object="objects/" + unicode_object)
    equal((unicode_output / "objects" / unicode_object).is_file(), True,
          "Unicode object filename exists exactly as declared")

    escaped_project = root / "escaped-project"
    shutil.copytree(project, escaped_project)
    manifest_path = escaped_project / "project.toml"
    manifest_path.write_text(manifest_path.read_text(encoding="utf-8").replace(
        'id = "project-fixture"', 'id = "project-\\u007f"'), encoding="utf-8", newline="\n")
    escaped_output = root / "escaped-export"
    invoke(cli, "export", escaped_project, "--module", MODULE, "--image", image_path, "--out", escaped_output)
    manifest = tomllib.loads((escaped_output / "export.toml").read_text(encoding="utf-8"))
    equal(manifest["project_id"], "project-\x7f", "Package TOML preserves escaped DEL in a valid input ID")

    reserved = root / "reserved-project"
    shutil.copytree(project, reserved)
    replace_module_path(reserved, "NUL.obj")
    text = invoke(cli, "check", reserved, "--module", MODULE, expected=1)
    if "reserved Windows path component" not in text:
        raise AssertionError("Reserved Windows device name was not rejected structurally")
    failed_output(cli, reserved, image_path, root / "reserved-export")

    nonzero = root / "nonzero-bss-project"
    shutil.copytree(project, nonzero)
    nonzero_bytes = bytearray(image)
    nonzero_bytes[0x5F2] = 0x7F
    nonzero_image = root / "nonzero-bss.exe"
    nonzero_image.write_bytes(nonzero_bytes)
    manifest_path = nonzero / "project.toml"
    manifest_text = manifest_path.read_text(encoding="utf-8")
    old_hash = hashlib.sha256(image).hexdigest()
    equal(manifest_text.count(old_hash), 1, "Fixture has one source digest")
    manifest_path.write_text(
        manifest_text.replace(old_hash, hashlib.sha256(nonzero_bytes).hexdigest()),
        encoding="utf-8", newline="\n")
    invoke(cli, "check", nonzero, "--module", MODULE)
    text = invoke(cli, "check", nonzero, "--module", MODULE, "--image", nonzero_image, expected=3)
    if "nonzero-bss-backing" not in text:
        raise AssertionError("Backed BSS silently discarded nonzero source bytes")
    failed_output(cli, nonzero, nonzero_image, root / "nonzero-bss-export")

    for identity, wrong_target in (("r-array-end", "0x2041"), ("r-external", "0x2077")):
        observations = root / ("observation-" + identity)
        shutil.copytree(project, observations)
        rows = read_rows(observations / RELOC_FILE)
        next(row for row in rows if row["id"] == identity)["observed_target"] = wrong_target
        write_csv(observations / RELOC_FILE, HEADERS["relocs"],
                  [[row[key] for key in HEADERS["relocs"]] for row in rows])
        invoke(cli, "check", observations, "--module", MODULE)
        text = invoke(cli, "check", observations, "--module", MODULE, "--image", image_path, expected=3)
        if "observation-mismatch" not in text or identity not in text:
            raise AssertionError("Stored relocation observation was not checked against image bytes")
        failed_output(cli, observations, image_path, root / ("observation-export-" + identity))

    bad_rebuilt = root / "wrong-machine.obj"
    bad_rebuilt.write_bytes(bytes(20))
    failed_output(cli, project, image_path, root / "bad-rebuilt-export", "--rebuilt-object", bad_rebuilt)
    before_anchor = snapshot(project)
    invoke(cli, "rebind", project, "--reloc", "r-array-end", "--to", "c-array")
    after_anchor = snapshot(project)
    assert_one_row(before_anchor, after_anchor, "r-array-end", "anchor:c-array", 0x40)
    anchor_output = root / "anchor-export"
    invoke(cli, "export", project, "--module", MODULE, "--image", image_path, "--out", anchor_output)
    verify_package(anchor_output, after_anchor, image, contribution_anchor=True)


def semantic_records(directory):
    numeric = {
        "sections": {"start", "end"},
        "contribs": {"rva", "size", "alignment"},
        "symbols": {"rva", "size"},
        "relocs": {"source", "addend", "observed_target"},
        "sources": {"records"},
    }
    result = {"toml": {}, "csv": {}}
    for path in sorted(directory.rglob("*")):
        if path.suffix == ".toml":
            with path.open("rb") as stream:
                value = tomllib.load(stream)
            if path.relative_to(directory).as_posix() == "project.toml":
                value.pop("files", None)  # lists the partitions, which repacking changes
                value.pop("relocation_targets_version", None)  # version gate, not a record
            result["toml"][path.relative_to(directory).as_posix()] = value
        elif path.suffix == ".csv":
            family = path.parent.name if path.parent != directory else path.stem
            with path.open(encoding="utf-8", newline="") as stream:
                reader = csv.DictReader(stream)
                equal(reader.fieldnames, HEADERS[family], "Canonical CSV schema remains intact")
                rows = result["csv"].setdefault(family, [])
                for row in reader:
                    for key in numeric.get(family, ()):
                        row[key] = int(row[key], 0) if row[key] else None
                    rows.append(row)
    for rows in result["csv"].values():
        rows.sort(key=lambda row: json.dumps(row, sort_keys=True, ensure_ascii=False))
    return result


def seed_fine_bulk_project(directory, image):
    project_fixture(directory, image)
    references = []
    for path in sorted((directory / "relocs").glob("*.csv")):
        references.extend([[row[key] for key in HEADERS["relocs"]] for row in read_rows(path)])
        path.unlink()
    symbols = {}
    for index in range(400):
        identity = f"bulk-symbol-{index:04d}"
        # Fine hash ranges: one per leading byte of the ID's SHA-256, far narrower than the tool would choose.
        top = int(hashlib.sha256(identity.encode("utf-8")).hexdigest()[:2], 16)
        symbols.setdefault(top, []).append(
            [identity, f"_bulk_{index:04d}", "", "", "", "external", "data", "", "", "", ""])
        references.append([f"bulk-reference-{index:04d}", "", hex(0x1300 + index * 4),
                           "dir32", identity, "0x0", "", "rejected", ""])
    for top, rows in symbols.items():
        write_csv(directory / "symbols" / f"idrange-{top << 24:08x}-{(top + 1) << 24:08x}.csv", HEADERS["symbols"],
                  sorted(rows))
    partitions = {}
    for row in references:
        start = int(row[2], 0) & ~0x7F
        partitions.setdefault(start, []).append(row)
    for start, rows in partitions.items():
        write_csv(directory / "relocs" / f"{start:08x}-{start + 0x80:08x}.csv", HEADERS["relocs"],
                  sorted(rows, key=lambda row: (int(row[2], 0), row[0])))
    project_format.relist(directory)


def repack_scenario(cli, root):
    image = source_image()
    image_path = root / "bulk-source.exe"
    image_path.write_bytes(image)
    fine = root / "fine-project"
    seed_fine_bulk_project(fine, image)
    original_files = snapshot(fine)
    original_records = semantic_records(fine)
    equal(len(original_records["csv"]["symbols"]), 406, "Bulk fixture retains every symbol")
    equal(len(original_records["csv"]["relocs"]), 408, "Bulk fixture retains every reference")
    invoke(cli, "check", fine, "--module", MODULE, "--image", image_path)
    before_export = root / "before-repack-export"
    invoke(cli, "export", fine, "--module", MODULE, "--image", image_path, "--out", before_export)

    repacked = root / "repacked-project"
    invoke(cli, "repack", fine, "--out", repacked)
    repacked_files = snapshot(repacked)
    equal(project_format.read_manifest(repacked).get("relocation_targets_version"), 1,
          "Repack writes the marker for the retained targetless relocation")
    equal(snapshot(fine), original_files, "Explicit repacking leaves the old project byte-identical")
    equal(semantic_records(repacked), original_records,
          "Repacking preserves all typed records, IDs, module paths, and type bundle placement")
    for family in ("symbols", "relocs"):
        old_paths = list((fine / family).glob("*.csv"))
        new_paths = list((repacked / family).glob("*.csv"))
        equal(len(new_paths) < len(old_paths), True, f"Repacking consolidates fine {family} shards")
        equal(max(len(read_rows(path)) for path in new_paths) >= 400, True,
              f"Repacked {family} shards hold hundreds of rows")
    again = root / "repacked-again"
    invoke(cli, "repack", fine, "--out", again)
    equal(snapshot(again), repacked_files, "Repacking the same source uses deterministic CSV placement")

    invoke(cli, "check", repacked, "--module", MODULE, "--image", image_path)
    after_export = root / "after-repack-export"
    invoke(cli, "export", repacked, "--module", MODULE, "--image", image_path, "--out", after_export)
    before_package, after_package = snapshot(before_export), snapshot(after_export)
    equal({key: value for key, value in before_package.items() if key != "export.toml"},
          {key: value for key, value in after_package.items() if key != "export.toml"},
          "Repacking leaves COFF bytes, actual symbol joins, and package sidecars identical")
    for package, canonical_files in ((before_export, original_files), (after_export, repacked_files)):
        with (package / "export.toml").open("rb") as stream:
            manifest = tomllib.load(stream)
        equal(manifest["mapping_digest"], digest_snapshot(canonical_files),
              "Manifest identifies the exact physical layout used for export")
        units = rows_by_id(package / "units.csv")
        equal(set(units), {MODULE}, "Bulk unresolved records stay outside the selected export closure")
        Coff(package / units[MODULE]["object_path"]).check_layout()

    invoke(cli, "rebind", repacked, "--reloc", "r-array-end", "--to", "s-array")
    rebound_files = snapshot(repacked)
    assert_one_row(repacked_files, rebound_files, "r-array-end", "s-array", 0x40)
    text = invoke(cli, "inspect", repacked, "--reloc", "r-array-end")
    binding = next((line for line in text.splitlines() if line.startswith("Binding ")), "")
    if not binding.startswith("Binding s-array ") or not binding.endswith(" + 0x40") or "Current target 0x2040" not in text:
        raise AssertionError("Fresh-process reload lost the binding in a repacked shard")
    rebound_export = root / "after-repacked-rebind"
    invoke(cli, "export", repacked, "--module", MODULE, "--image", image_path, "--out", rebound_export)
    units = rows_by_id(rebound_export / "units.csv")
    coff = Coff(rebound_export / units[MODULE]["object_path"])
    coff.check_layout()
    contributions = rows_by_id(rebound_export / "contributions.csv")
    code = coff.sections[int(contributions["c-text"]["object_section"]) - 1]
    equal(coff.relocations(code)[8], (6, "_array", 0x40),
          "The writer honors the binding saved in the repacked shard")
    invoke(cli, "repack", fine, "--out", repacked, expected=1)
    equal(snapshot(repacked), rebound_files, "Existing repack destination is refused without changes")
    equal(snapshot(fine), original_files, "Later edits and failed repacks leave the original project untouched")


IMPORTS = {0x2060: ("KERNEL32.dll", "GetStdHandle"), 0x2064: ("KERNEL32.dll", "ExitProcess"),
           0x2070: ("WSOCK32.dll", "ordinal 23")}
IMPORT_TABLE = (0x2060, 0x2078)


def import_image():
    """A PE32 image whose read-only section carries a complete import directory."""
    image = bytearray(0xA00)
    pe, optional = 0x80, 0x98
    struct.pack_into("<H", image, 0, 0x5A4D)
    struct.pack_into("<I", image, 0x3C, pe)
    struct.pack_into("<IHHIIIHH", image, pe, 0x4550, 0x14C, 3, 0, 0, 0, 224, 0x102)
    struct.pack_into("<H", image, optional, 0x10B)
    struct.pack_into("<I", image, optional + 16, 0x1000)
    struct.pack_into("<I", image, optional + 28, 0x400000)
    struct.pack_into("<II", image, optional + 32, 0x1000, 0x200)
    struct.pack_into("<II", image, optional + 56, 0x4000, 0x200)
    struct.pack_into("<I", image, optional + 92, 16)
    struct.pack_into("<II", image, optional + 96 + 8, 0x2000, 0x3C)
    struct.pack_into("<II", image, optional + 96 + 12 * 8, IMPORT_TABLE[0], IMPORT_TABLE[1] - IMPORT_TABLE[0])
    table = optional + 224
    for index, name, rva, raw, size, flags in (
            (0, b".text", 0x1000, 0x200, 0x200, 0x60000020),
            (1, b".rdata", 0x2000, 0x400, 0x400, 0x40000040),
            (2, b".data", 0x3000, 0x800, 0x200, 0xC0000040)):
        struct.pack_into("<8sIIIIIIHHI", image, table + index * 40,
                         name, size, rva, size, raw, 0, 0, 0, 0, flags)
    image[0x200:0x400] = bytes([0xCC]) * 0x200
    # An entry that calls both imports and a local helper, then returns.
    struct.pack_into("<HI", image, 0x200, 0x15FF, 0x400000 + 0x2060)
    struct.pack_into("<HI", image, 0x206, 0x15FF, 0x400000 + 0x2070)
    struct.pack_into("<BI", image, 0x20C, 0xE8, 0xF)
    image[0x211] = 0xC3
    image[0x220:0x227] = bytes([0x55, 0x8B, 0xEC, 0x33, 0xC0, 0x5D, 0xC3])

    def at(rva):
        return rva - 0x2000 + 0x400

    struct.pack_into("<IIIII", image, at(0x2000), 0x2040, 0, 0, 0x20A0, 0x2060)
    struct.pack_into("<IIIII", image, at(0x2014), 0x2050, 0, 0, 0x20B0, 0x2070)
    for lookup in (0x2040, 0x2060):
        struct.pack_into("<III", image, at(lookup), 0x2080, 0x2090, 0)
    for lookup in (0x2050, 0x2070):
        struct.pack_into("<II", image, at(lookup), 0x80000000 | 23, 0)
    struct.pack_into("<H", image, at(0x2080), 0)
    image[at(0x2082):at(0x2082) + 12] = b"GetStdHandle"
    struct.pack_into("<H", image, at(0x2090), 1)
    image[at(0x2092):at(0x2092) + 11] = b"ExitProcess"
    image[at(0x20A0):at(0x20A0) + 12] = b"KERNEL32.dll"
    image[at(0x20B0):at(0x20B0) + 11] = b"WSOCK32.dll"
    image[0x800:0xA00] = bytes([0x5A]) * 0x200
    return bytes(image)


def family_rows(directory, family):
    rows = []
    for path in sorted((directory / family).glob("*.csv")):
        rows += read_rows(path)
    return rows


def seed_scenario(cli, root):
    """Create a project from an executable, then seed its import directory."""
    image = root / "imports.exe"
    image.write_bytes(import_image())
    project = root / "seeded"
    created = invoke(cli, "new", project, "--image", image)
    equal("3 logical sections, entry point 0x1000" in created, True,
          "Creation did not report the parsed image: " + created)
    invoke(cli, "new", project, "--image", image, expected=1)
    equal(invoke(cli, "check", project, "--image", image).endswith("0 errors, 0 warnings\n"), True,
          "A created project is not clean")
    repeated = root / "repeated"
    invoke(cli, "new", repeated, "--image", image, "--name", "Other")
    equal({name: value for name, value in snapshot(repeated).items() if name != "project.toml"},
          {name: value for name, value in snapshot(project).items() if name != "project.toml"},
          "Creation is not deterministic")

    before = snapshot(project)
    preview = invoke(cli, "seed", project, "--image", image, "--preview")
    equal("3 import symbols" in preview and preview.rstrip().endswith("Preview only"), True,
          "Seeding did not preview its own change: " + preview)
    equal(snapshot(project), before, "A previewed seed changed the project")

    saved = invoke(cli, "seed", project, "--image", image)
    receipt = saved.rstrip().rsplit(" ", 1)[-1]
    equal(len(receipt), 64, "Seeding produced no receipt: " + saved)
    equal(invoke(cli, "check", project, "--image", image).endswith("0 errors, 0 warnings\n"), True,
          "A seeded project is not clean")

    sections = read_rows(project / "sections.csv")
    table = next(row for row in sections if row["name"] == ".idata$5")
    equal((int(table["start"], 0), int(table["end"], 0)), IMPORT_TABLE, "Wrong seeded section extent")
    equal(len([row for row in sections if row["name"] == ".rdata"]), 2,
          "The parent section was not split around the table")
    symbols = {int(row["rva"], 0): row for row in family_rows(project, "symbols")}
    equal(sorted(symbols), sorted(IMPORTS), "Wrong seeded import slots")
    image_hash = hashlib.sha256(image.read_bytes()).hexdigest()
    equal(symbols[0x2060]["id"], derived_id(image_hash, "import", "0x2060"), "Wrong derived symbol identity")
    equal(table["id"], derived_id(image_hash, "iat", ""), "Wrong derived section identity")
    equal(symbols[0x2060]["name"], "__imp__GetStdHandle", "Wrong named import symbol")
    equal(symbols[0x2070]["name"], "__imp__WSOCK32_23", "Wrong ordinal import symbol")
    for row in symbols.values():
        equal((row["contribution"], row["binding"], row["kind"], int(row["size"], 0)),
              ("", "external", "data", 4), "A seeded import is not an unowned external")
    source = read_rows(project / "sources.csv")[0]
    equal((source["label"], source["records"]), ("imports.exe#imports", "3"), "Wrong import source record")
    evidence = family_rows(project, "evidence")
    equal(len(evidence), 3, "Wrong evidence count")
    equal({row["detail"] for row in evidence},
          {library + " " + name + " at import address table slot " + hex(slot)
           for slot, (library, name) in IMPORTS.items()}, "Wrong import evidence")
    equal({row["entity"] for row in evidence}, {row["id"] for row in symbols.values()},
          "Evidence does not name the seeded symbols")

    invoke(cli, "seed", project, "--image", image, expected=1)
    invoke(cli, "undo", project, "--change", receipt)
    equal(snapshot(project), before, "Undo did not restore the created project")


def define_scenario(cli, root):
    """Decode unowned bytes, then define a function and a datum from what they show."""
    image = root / "define.exe"
    image.write_bytes(import_image())
    image_hash = hashlib.sha256(image.read_bytes()).hexdigest()
    project = root / "defined"
    invoke(cli, "new", project, "--image", image, "--name", "define")
    invoke(cli, "seed", project, "--image", image)
    seeded = snapshot(project)

    entry = invoke(cli, "sweep", project, "--image", image, "--rva", "0x1000")
    equal("Sweep 0x1000..0x1012" in entry and "4 instructions" in entry
          and "Ends at an unconditional transfer" in entry, True, "Wrong entry sweep: " + entry)
    helper = invoke(cli, "sweep", project, "--image", image, "--rva", "0x1020")
    equal("Sweep 0x1020..0x1027" in helper and "5 instructions" in helper, True, "Wrong helper sweep: " + helper)
    boundary = invoke(cli, "sweep", project, "--image", image, "--rva", "0x1000", "--to-boundary")
    equal("Sweep 0x1000..0x1200" in boundary and "Ends at a mapping boundary" in boundary, True,
          "A sweep without a transfer stop did not reach the section end: " + boundary)
    invoke(cli, "sweep", project, "--image", image, "--rva", "bogus", expected=2)
    equal(snapshot(project), seeded, "Sweeping changed the project")

    text_section = derived_id(image_hash, "section", "1")
    data_section = derived_id(image_hash, "section", "3")
    module = derived_id(image_hash, "module", "entry")
    code = derived_id(image_hash, "contribution", text_section + ":0x1000")
    helper_code = derived_id(image_hash, "contribution", text_section + ":0x1020")
    flag = derived_id(image_hash, "contribution", data_section + ":0x3000")
    entry_symbol = derived_id(image_hash, "symbol", "_entry:0x1000")
    helper_symbol = derived_id(image_hash, "symbol", "_helper:0x1020")
    flag_symbol = derived_id(image_hash, "symbol", "_flag:0x3000")
    definitions = root / "definitions.toml"
    write_request(definitions, project, f"""
[[edit]]
op = "module"
id = "{module}"
add = true
name = "entry"
object_path = "entry.obj"
[[edit]]
op = "contribution"
id = "{code}"
add = true
module = "{module}"
section = "{text_section}"
rva = 0x1000
size = 0x12
kind = "code"
[[edit]]
op = "symbol"
id = "{entry_symbol}"
add = true
name = "_entry"
binding = "external"
kind = "function"
contribution = "{code}"
rva = 0x1000
size = 0x12
[[edit]]
op = "contribution"
id = "{helper_code}"
add = true
module = "{module}"
section = "{text_section}"
rva = 0x1020
size = 0x7
kind = "code"
[[edit]]
op = "symbol"
id = "{helper_symbol}"
add = true
name = "_helper"
binding = "local"
kind = "function"
contribution = "{helper_code}"
rva = 0x1020
[[edit]]
op = "contribution"
id = "{flag}"
add = true
module = "{module}"
section = "{data_section}"
rva = 0x3000
size = 4
kind = "data"
[[edit]]
op = "symbol"
id = "{flag_symbol}"
add = true
name = "_flag"
binding = "external"
kind = "data"
contribution = "{flag}"
rva = 0x3000
size = 4
[[edit]]
op = "relocation"
id = "{derived_id(image_hash, 'reference', '0x100d')}"
add = true
contribution = "{code}"
source = 0x100d
kind = "rel32"
target = "{helper_symbol}"
addend = 0
state = "accepted"
""")
    preview = invoke(cli, "edit", project, "--changes", definitions, "--preview")
    equal("entity " + code in preview, True, "The preview did not name the defined allocation: " + preview)
    equal(snapshot(project), seeded, "A previewed definition changed the project")
    receipt = invoke(cli, "edit", project, "--changes", definitions).rstrip().rsplit(" ", 1)[-1]
    equal(len(receipt), 64, "Defining produced no receipt")

    checked = invoke(cli, "check", project, "--module", "entry", "--image", image)
    equal("0 errors" in checked, True, "A defined module is not clean: " + checked)
    output = root / "defined-export"
    invoke(cli, "export", project, "--module", "entry", "--image", image, "--out", output)
    units = rows_by_id(output / "units.csv")
    coff = Coff(output / units[module]["object_path"])
    start = coff.symbol("_entry")
    equal((start["type"], start["storage"]), (0x20, 2), "The defined function is not an external COFF function")
    local = coff.symbol("_helper")
    equal((local["type"], local["storage"]), (0x20, 3), "The local function did not become a static COFF symbol")
    datum = coff.symbol("_flag")
    equal((datum["type"], datum["storage"]), (0, 2), "The defined datum is not an external COFF datum")
    equal(coff.payload(coff.sections[start["section"] - 1])[:2], b"\xff\x15",
          "The exported function does not carry the image bytes it claims")
    repeated = root / "defined-export-again"
    invoke(cli, "export", project, "--module", "entry", "--image", image, "--out", repeated)
    equal(snapshot(repeated), snapshot(output), "Repeated exports of a defined module differ")

    refuses(cli, project, root, "stray-symbol", f"""
[[edit]]
op = "symbol"
id = "{flag_symbol}"
rva = 0x1100
""", "is outside")
    refuses(cli, project, root, "unnamed-symbol", f"""
[[edit]]
op = "symbol"
id = "{flag_symbol}"
name = ""
""", "needs a name")
    refuses(cli, project, root, "repeated-identity", f"""
[[edit]]
op = "symbol"
id = "{entry_symbol}"
add = true
name = "_again"
binding = "external"
kind = "data"
""", "already exists")

    invoke(cli, "undo", project, "--change", receipt)
    equal(snapshot(project), seeded, "Undo did not restore the seeded project")


def derived_id(image_hash, kind, key):
    """The identity formula the native format documents, implemented independently."""
    digest = hashlib.sha256(f"diffzilla:pe:{image_hash}:{kind}:{key}".encode("utf-8")).hexdigest()
    return f"{digest[:8]}-{digest[8:12]}-{digest[12:16]}-{digest[16:20]}-{digest[20:32]}"


def write_request(path, project, body):
    path.write_text(f'''schema_version = 1
description = "Allocation edits"
base_digest = "{digest_snapshot(snapshot(project))}"
{body}''', encoding="utf-8", newline="\n")


def refuses(cli, project, root, name, body, message):
    """A rejected request must change nothing and say why."""
    before = snapshot(project)
    path = root / (name + ".toml")
    write_request(path, project, body)
    output = invoke(cli, "edit", project, "--changes", path, expected=1)
    equal(message in output, True, f"{name} failed for another reason: {output}")
    equal(snapshot(project), before, f"{name} changed the project")


def allocation_scenario(cli, root):
    """Create, split, merge, resize and remove allocations through edit requests."""
    image = source_image()
    image_path = root / "allocation.exe"
    image_path.write_bytes(image)
    project = root / "allocation-project"
    project_fixture(project, image)
    original = snapshot(project)

    changes = root / "allocations.toml"
    write_request(changes, project, '''
[[edit]]
op = "module"
id = "module-new"
add = true
name = "Fixture/new"
object_path = "new.obj"
[[edit]]
op = "contribution"
id = "c-gap"
add = true
module = "module-new"
section = "l-text"
rva = 0x1030
size = 0xd0
kind = "code"
[[edit]]
op = "split"
id = "c-array"
at = 0x2020
tail = "c-array-tail"
[[edit]]
op = "merge"
id = "c-array"
with = "c-array-tail"
[[edit]]
op = "resize"
id = "c-next"
end = 0x2060
[[edit]]
op = "split-section"
id = "l-text"
at = 0x1100
tail = "l-text-tail"
name = ".text$tail"
''')
    preview = invoke(cli, "edit", project, "--changes", changes, "--preview")
    equal("entity c-gap" in preview and "entity l-text-tail" in preview,
          True, "Preview did not report the new allocations: " + preview)
    equal(snapshot(project), original, "A previewed allocation group changed the project")
    receipt = invoke(cli, "edit", project, "--changes", changes).rstrip().rsplit(" ", 1)[-1]
    equal(len(receipt), 64, "The allocation group produced no receipt")

    contributions = {row["id"]: row for row in family_rows(project, "contribs")}
    equal(int(contributions["c-gap"]["size"], 0), 0xd0, "The created allocation is wrong")
    equal(contributions["c-gap"]["alignment"], "", "Creation invented an alignment")
    equal(int(contributions["c-array"]["size"], 0), 0x40, "Splitting and merging changed the extent")
    equal("c-array-tail" in contributions, False, "The merged tail survived")
    equal(int(contributions["c-next"]["size"], 0), 0x20, "The resize did not apply")
    equal(contributions["c-other"]["section"], "l-text-tail", "The allocation did not follow its section split")
    sections = {row["id"]: row for row in read_rows(project / "sections.csv")}
    equal((int(sections["l-text"]["end"], 0), sections["l-text-tail"]["name"]), (0x1100, ".text$tail"),
          "The section split is wrong")
    equal("0 errors" in invoke(cli, "check", project, "--module", MODULE, "--image", image_path), True,
          "The edited module has errors")
    invoke(cli, "export", project, "--module", MODULE, "--image", image_path, "--out", root / "allocation-export")
    invoke(cli, "undo", project, "--change", receipt)
    equal(snapshot(project), original, "Undo did not restore every allocation byte-for-byte")

    refuses(cli, project, root, "straddling-split",
            '[[edit]]\nop = "split"\nid = "c-text"\nat = 0x1003\n', "straddles")
    refuses(cli, project, root, "distant-merge",
            '[[edit]]\nop = "merge"\nid = "c-text"\nwith = "c-array"\n', "does not start where")
    refuses(cli, project, root, "narrow-resize",
            '[[edit]]\nop = "resize"\nid = "c-text"\nend = 0x1010\n', "would fall outside")
    refuses(cli, project, root, "silent-overlap", '''
[[edit]]
op = "contribution"
id = "c-overlap"
add = true
module = "module-main"
section = "l-data"
rva = 0x2010
size = 0x10
kind = "data"
''', "would overlap")
    refuses(cli, project, root, "orphan-removal",
            '[[edit]]\nop = "contribution"\nid = "c-other"\nremove = true\n',
            "missing reference contribution")

    deliberate = root / "deliberate.toml"
    write_request(deliberate, project, '''
[[edit]]
op = "contribution"
id = "c-overlap"
add = true
module = "module-main"
section = "l-data"
rva = 0x2010
size = 0x10
kind = "data"
deliberate = true
''')
    invoke(cli, "edit", project, "--changes", deliberate)
    equal("overlapping-contributions" in invoke(cli, "check", project, expected=3), True,
          "A deliberate overlap is not reported")

    cascade = root / "cascade.toml"
    write_request(cascade, project, '''
[[edit]]
op = "contribution"
id = "c-overlap"
remove = true
[[edit]]
op = "relocation"
id = "r-unresolved"
remove = true
[[edit]]
op = "contribution"
id = "c-other"
remove = true
[[edit]]
op = "module"
id = "module-other"
remove = true
''')
    invoke(cli, "edit", project, "--changes", cascade)
    equal([row for row in family_rows(project, "diagnostics") if row["entity"] == "c-other"], [],
          "A removed allocation left its stored diagnostic behind")
    equal("0 errors" in invoke(cli, "check", project, "--image", image_path), True,
          "The whole project has errors after the removals")
    equal(image_path.read_bytes(), image, "The inspected executable was modified")



def scan_scenario(cli, root):
    """Discover references from decoded operands, then decide and export them."""
    image = root / "scan.exe"
    image.write_bytes(import_image())
    image_hash = hashlib.sha256(image.read_bytes()).hexdigest()
    project = root / "scanned"
    invoke(cli, "new", project, "--image", image, "--name", "scan")
    invoke(cli, "seed", project, "--image", image)
    seeded = snapshot(project)

    text_section = derived_id(image_hash, "section", "1")
    data_section = derived_id(image_hash, "section", "3")
    module = derived_id(image_hash, "module", "entry")
    code = derived_id(image_hash, "contribution", text_section + ":0x1000")
    helper_code = derived_id(image_hash, "contribution", text_section + ":0x1020")
    flag = derived_id(image_hash, "contribution", data_section + ":0x3000")
    entry_symbol = derived_id(image_hash, "symbol", "_entry:0x1000")
    helper_symbol = derived_id(image_hash, "symbol", "_helper:0x1020")
    flag_symbol = derived_id(image_hash, "symbol", "_flag:0x3000")
    definitions = root / "scan-definitions.toml"
    write_request(definitions, project, f"""
[[edit]]
op = "module"
id = "{module}"
add = true
name = "entry"
object_path = "entry.obj"
[[edit]]
op = "contribution"
id = "{code}"
add = true
module = "{module}"
section = "{text_section}"
rva = 0x1000
size = 0x12
kind = "code"
[[edit]]
op = "symbol"
id = "{entry_symbol}"
add = true
name = "_entry"
binding = "external"
kind = "function"
contribution = "{code}"
rva = 0x1000
size = 0x12
[[edit]]
op = "contribution"
id = "{flag}"
add = true
module = "{module}"
section = "{data_section}"
rva = 0x3000
size = 4
kind = "data"
[[edit]]
op = "symbol"
id = "{flag_symbol}"
add = true
name = "_flag"
binding = "external"
kind = "data"
contribution = "{flag}"
rva = 0x3000
size = 4
""")
    defined_receipt = invoke(cli, "edit", project, "--changes", definitions).rstrip().rsplit(" ", 1)[-1]
    defined = snapshot(project)

    preview = invoke(cli, "scan", project, "--image", image, "--module", "entry", "--preview")
    equal("3 new relocations (1 without a target)" in preview and preview.rstrip().endswith("Preview only"), True,
          "Wrong scan preview: " + preview)
    equal(snapshot(project), defined, "A previewed scan changed the project")

    scanned = invoke(cli, "scan", project, "--image", image, "--module", "entry")
    scan_receipt = scanned.rstrip().rsplit(" ", 1)[-1]
    equal(len(scan_receipt), 64, "Scanning produced no receipt: " + scanned)
    equal(project_format.read_manifest(project).get("relocation_targets_version"), 1,
          "Scan saved an unbound relocation without the version key")
    equal("Scanned 2 allocations" in scanned, True, "The scan reported the wrong scope: " + scanned)
    references = {int(row["source"], 0): row for row in family_rows(project, "relocs")}
    equal(sorted(references), [0x1002, 0x1008, 0x100D], "Wrong candidate sources")
    equal(references[0x1002]["id"], derived_id(image_hash, "reference", "0x1002"),
          "Wrong derived candidate identity")
    equal((references[0x1002]["kind"], references[0x1002]["state"], references[0x1002]["target"]),
          ("dir32", "accepted", derived_id(image_hash, "import", "0x2060")),
          "Wrong indirect call candidate")
    equal((references[0x1008]["kind"], references[0x1008]["target"]),
          ("dir32", derived_id(image_hash, "import", "0x2070")), "Wrong ordinal import candidate")
    equal((references[0x100D]["kind"], references[0x100D]["target"], references[0x100D]["observed_target"]),
          ("rel32", "", "0x1020"), "A candidate with no defined target gained a binding")
    source = next(row for row in read_rows(project / "sources.csv") if row["label"] == "scan.exe#scan")
    equal(source["records"], "3", "Wrong scan source record count")
    evidence = [row for row in family_rows(project, "evidence") if row["kind"] == "scan"]
    equal(len(evidence), 3, "Wrong scan evidence count")
    equal({row["entity"] for row in evidence}, {row["id"] for row in references.values()},
          "Scan evidence does not name its candidates")
    equal(all(row["detail"].startswith("scan 5: ") for row in evidence), True,
          "Scan evidence does not record the analyzer version")

    blocked = invoke(cli, "check", project, "--module", "entry", "--image", image, expected=3)
    equal(blocked.count("relocation-without-target"), 1,
          "Undecided candidates did not block the module: " + blocked)
    invoke(cli, "export", project, "--module", "entry", "--image", image,
           "--out", root / "scan-blocked", expected=1)

    helper = root / "scan-helper.toml"
    write_request(helper, project, f"""
[[edit]]
op = "contribution"
id = "{helper_code}"
add = true
module = "{module}"
section = "{text_section}"
rva = 0x1020
size = 0x7
kind = "code"
[[edit]]
op = "symbol"
id = "{helper_symbol}"
add = true
name = "_helper"
binding = "local"
kind = "function"
contribution = "{helper_code}"
rva = 0x1020
""")
    helper_receipt = invoke(cli, "edit", project, "--changes", helper).rstrip().rsplit(" ", 1)[-1]
    again = invoke(cli, "scan", project, "--image", image, "--module", "entry")
    again_receipt = again.rstrip().rsplit(" ", 1)[-1]
    equal("0 new relocations (0 without a target), 2 unchanged, 1 updated" in again, True, "Wrong rescan: " + again)
    references = {int(row["source"], 0): row for row in family_rows(project, "relocs")}
    equal(references[0x100D]["target"], helper_symbol, "The rescan did not bind the new definition")
    equal("relocation_targets_version" in project_format.read_manifest(project), False,
          "Rescan resolved the last unbound relocation but did not remove the version key")
    equal(next(row for row in read_rows(project / "sources.csv")
               if row["label"] == "scan.exe#scan")["records"], "3",
          "A rescan consumed record numbers")

    decisions = root / "scan-decisions.toml"
    write_request(decisions, project, f"""
[[edit]]
op = "decide"
id = "{derived_id(image_hash, "reference", "0x1008")}"
state = "rejected"
[[edit]]
op = "decide"
state = "accepted"
id = ["{derived_id(image_hash, "reference", "0x1002")}", "{references[0x100D]["id"]}"]
""")
    decide_receipt = invoke(cli, "edit", project, "--changes", decisions).rstrip().rsplit(" ", 1)[-1]
    references = {int(row["source"], 0): row for row in family_rows(project, "relocs")}
    equal([references[source]["state"] for source in sorted(references)],
          ["accepted", "rejected", "accepted"], "Wrong decided states")
    checked = invoke(cli, "check", project, "--module", "entry", "--image", image)
    equal("0 errors" in checked, True, "A decided module is not clean: " + checked)

    output = root / "scan-export"
    invoke(cli, "export", project, "--module", "entry", "--image", image, "--out", output)
    units = rows_by_id(output / "units.csv")
    coff = Coff(output / units[module]["object_path"])
    emitted = {}
    for section in coff.sections:
        emitted.update(coff.relocations(section))
    equal(sorted(emitted), [0x2, 0xD], "The object carries the wrong relocation fields")
    equal((emitted[0x2][0], emitted[0x2][1]), (0x6, "__imp__GetStdHandle"), "Wrong DIR32 relocation")
    equal((emitted[0xD][0], emitted[0xD][1], emitted[0xD][2]), (0x14, "_helper", 0), "Wrong REL32 relocation")

    quiet = invoke(cli, "scan", project, "--image", image, "--module", "entry")
    equal("3 unchanged" in quiet and quiet.rstrip().endswith("No changes"), True,
          "A settled rescan changed the project: " + quiet)

    invoke(cli, "scan", project, "--image", image, "--module", "entry", "--contribution", code, expected=1)
    whole = invoke(cli, "scan", project, "--image", image, "--all")
    equal("RVA 0x1000.." in whole and "3 unchanged" in whole and whole.rstrip().endswith("No changes"), True,
          "A scan of all code read something else: " + whole)
    invoke(cli, "scan", project, "--image", image, "--all", "--module", "entry", expected=2)
    invoke(cli, "scan", project, "--image", image, "--rva", "0x1000", expected=2)
    invoke(cli, "scan", project, "--image", image, "--module", "absent", expected=1)

    for receipt in (decide_receipt, again_receipt, helper_receipt, scan_receipt, defined_receipt):
        invoke(cli, "undo", project, "--change", receipt)
    equal(snapshot(project), seeded, "Undo did not restore the seeded project")


def export_all_scenario(cli, root):
    image = source_image()
    image_path = root / "whole-source.exe"
    image_path.write_bytes(image)
    project = root / "whole-project"
    project_fixture(project, image)
    before = snapshot(project)

    for refusal in (["--all", "--module", MODULE], ["--all", "--rebuilt-object", str(image_path)],
                    ["--module", MODULE, "--rebuilt-root", str(root)], []):
        invoke(cli, "export", project, "--image", image_path, "--out", root / "refused", *refusal, expected=2)
    equal((root / "refused").exists(), False, "A refused scope published a destination")

    partial = root / "whole-partial"
    printed = invoke(cli, "export", project, "--image", image_path, "--out", partial, "--all", expected=3)
    equal("Exported 2 of 3 modules" in printed and "(1 blocked, 0 empty)" in printed, True,
          "Whole-project export did not summarize its units: " + printed)
    units = rows_by_id(partial / "units.csv")
    equal({key: row["status"] for key, row in units.items()},
          {MODULE: "exported", "module-external": "exported", "module-other": "blocked"},
          "A blocked module stopped the others")
    equal(sorted(path.name for path in (partial / "objects").rglob("*.obj")), ["external.obj", "main.obj"],
          "A blocked module published an object")
    equal((units["module-other"]["object_path"], units["module-other"]["sha256"]), ("", ""),
          "A blocked unit claims an artifact")
    blocked = [row for row in read_rows(partial / "validation.csv")
               if row["unit"] == "module-other" and row["severity"] == "error"]
    equal([(row["code"], row["entity"]) for row in blocked], [("relocation-without-target", "r-unresolved")],
          "The blocked unit does not carry its own diagnostics")
    with (partial / "export.toml").open("rb") as stream:
        manifest = tomllib.load(stream)
    equal((manifest["export_scope"], manifest["units"], manifest["exported"], manifest["blocked"]),
          ("project", 3, 2, 1), "The manifest does not record the whole-project result")

    rebuilt_root = root / "whole-rebuilt"
    (rebuilt_root / "Game").mkdir(parents=True)
    source = partial / "objects" / "Game" / "main.obj"
    (rebuilt_root / "Game" / "main.obj").write_bytes(source.read_bytes())
    compared = root / "whole-compared"
    invoke(cli, "export", project, "--image", image_path, "--out", compared, "--all",
           "--rebuilt-root", rebuilt_root, expected=3)
    equal((compared / "rebuilt" / "Game" / "main.obj").read_bytes(), source.read_bytes(),
          "The rebuilt object was not copied verbatim")

    repeat = root / "whole-repeat"
    invoke(cli, "export", project, "--image", image_path, "--out", repeat, "--all",
           "--rebuilt-root", rebuilt_root, expected=3)
    equal(snapshot(repeat), snapshot(compared), "Repeated whole-project package bytes differ")
    equal(snapshot(project), before, "Exporting changed the project")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    args = parser.parse_args()
    args.work_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="native-workflow-", dir=args.work_dir.resolve()) as temporary:
        scenario(args.cli.resolve(), Path(temporary))
        repack_scenario(args.cli.resolve(), Path(temporary))
        seed_scenario(args.cli.resolve(), Path(temporary))
        allocation_scenario(args.cli.resolve(), Path(temporary))
        define_scenario(args.cli.resolve(), Path(temporary))
        scan_scenario(args.cli.resolve(), Path(temporary))
        export_all_scenario(args.cli.resolve(), Path(temporary))
    print("Native workflow checks passed: scoped validation, row-preserving rebinding, "
          "exact COFF joins, mixed BSS backing, reproducible packages, explicit coarse repacking, "
          "rebuilt object copies, creating and seeding a project from an executable, and "
          "allocation editing with its refusals, decoding unowned bytes into "
          "defined functions and data, and discovering, deciding and exporting references. "
          "Generated images were not executed.")


if __name__ == "__main__":
    main()
