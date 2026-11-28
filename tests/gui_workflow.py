"""Drive the Qt widgets, then independently check persisted rows and COFF bytes.

All PE inputs are generated from source. The widget driver opens them as data;
only the mapper CLI and Qt test driver are executed.
"""

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

from native_workflow import (
    CONTRIBUTIONS, MODULE, SYMBOLS, assert_one_row, derived_id, digest_snapshot, import_image,
    invoke, project_fixture, rows_by_id, snapshot, source_image, write_request,
)

VERIFIER = Path(__file__).resolve().parents[1] / "tools" / "verify_export.py"
from verify_coff import Coff, equal


def verify_package(directory, canonical, image, rebound):
    files = snapshot(directory)
    manifest_bytes = files["export.toml"]
    manifest = tomllib.loads(manifest_bytes.decode("utf-8"))
    equal(manifest["mapping_digest"], digest_snapshot(canonical), "Exact saved mapping digest")
    equal(manifest["image_sha256"], hashlib.sha256(image).hexdigest(), "Original executable digest")
    equal((manifest["format"], manifest["revision"]), ("diffzilla-package", 2), "Declared package format and revision")
    equal(manifest_bytes.startswith(b'format = "diffzilla-package"\nrevision = 2\n'), True, "Format and revision lines first")
    equal((manifest["image_format"], manifest["machine"]), ("pe32", "i386"), "Declared image format")
    identity_line = f'export_id = "{manifest["export_id"]}"\n'.encode("ascii")
    equal(manifest_bytes.endswith(identity_line), True, "Final manifest identity line")
    equal(manifest_bytes.count(identity_line), 1, "Exactly one identity line")
    identity_files = dict(files)
    identity_files["export.toml"] = manifest_bytes[:-len(identity_line)]
    equal(manifest["export_id"], digest_snapshot(identity_files), "Independent complete package identity")
    units = rows_by_id(directory / "units.csv")
    equal(set(units), {MODULE}, "Exactly the selected module")
    equal(units[MODULE]["object_path"], "objects/Game/main.obj", "Declared relative object path")
    object_path = directory / units[MODULE]["object_path"]
    object_hash = hashlib.sha256(object_path.read_bytes()).hexdigest()
    equal(units[MODULE]["sha256"], object_hash, "Actual reference object hash")
    coff = Coff(object_path)
    coff.check_layout()
    contributions = rows_by_id(directory / "contributions.csv")
    equal(set(contributions), set(CONTRIBUTIONS), "All selected contributions")
    equal(len(coff.sections), len(CONTRIBUTIONS), "One section per contribution")
    for identity, (rva, size, kind, name, alignment) in CONTRIBUTIONS.items():
        record = contributions[identity]
        section = coff.sections[int(record["object_section"]) - 1]
        equal((section["name"], section["size"]), (name, size), "Actual object section metadata")
        equal((int(record["rva"], 0), int(record["emitted_alignment"], 0)),
              (rva, alignment), "Canonical image address and emitted alignment")
        equal(int(record["raw_offset"], 0), section["raw"], "Actual raw object pointer")
        if kind == "bss":
            equal((section["raw"], coff.payload(section)), (0, b""), "BSS has no object payload")
        elif identity != "c-text":
            raw = 0x400 + rva - 0x2000
            equal(coff.payload(section), image[raw:raw + size], "Unchanged initialized bytes")

    joins = rows_by_id(directory / "object-symbols.csv", "symbol")
    equal(set(joins), set(SYMBOLS), "Every defined and dependency symbol has a join")
    for identity, (name, contribution, rva) in SYMBOLS.items():
        join = joins[identity]
        raw = coff.by_index[int(join["symbol_index"])]
        equal((raw["name"], join["object_sha256"], join["role"], join["unit"]),
              (name, object_hash, "reference", MODULE), "Exact raw symbol identity and object role")
        equal((int(join["section_index"]), int(join["offset"], 0)),
              (raw["section"], raw["value"]), "Writer indices include auxiliary slots")
        if contribution == "c-external":
            equal((raw["section"], raw["value"]), (0, 0), "Explicit cross-module external")
        else:
            equal(raw["section"], int(contributions[contribution]["object_section"]), "Symbol owner section")
            equal(raw["value"], rva - CONTRIBUTIONS[contribution][0], "Symbol contribution offset")

    code = coff.sections[int(contributions["c-text"]["object_section"]) - 1]
    expected = {
        1: (0x14, "_external", 6),
        8: (6, "_array", 0x40) if rebound else (6, "_next", 0),
        12: (6, "_array", 0),
        16: (6, "_virtual_bss", 0),
        20: (6, "__diffzilla_anchor_c-external", 0),
        28: (6, "_backed_bss", 0),
    }
    equal(coff.relocations(code), expected, "Raw COFF target indices and signed addends")
    reconstructed = bytearray(coff.payload(code))
    original_addresses = {name: 0x400000 + rva for name, _, rva in SYMBOLS.values()}
    for offset, (kind, target, addend) in expected.items():
        value = original_addresses[target] + addend
        if kind == 0x14:
            value -= 0x401000 + offset + 4
        struct.pack_into("<I", reconstructed, offset, value & 0xFFFFFFFF)
    equal(bytes(reconstructed), image[0x200:0x230], "Relocations and untouched bytes reproduce source code")
    kind, target, addend = coff.relocations(code)[8]
    moved = {"_array": 0x3000, "_next": 0x5000}
    equal(kind, 6, "Array-end relocation is DIR32")
    equal(moved[target] + addend, 0x3040 if rebound else 0x5000,
          "Saved anchor determines the target after independent layout changes")
    return files


def run_driver(driver, project, image, output, phase, scale):
    environment = os.environ.copy()
    environment.setdefault("QT_QPA_PLATFORM", "offscreen")
    if os.name == "nt" and environment["QT_QPA_PLATFORM"].startswith("offscreen"):
        fonts = Path(environment.get("WINDIR", "C:/Windows")) / "Fonts"
        if fonts.is_dir():
            environment.setdefault("QT_QPA_FONTDIR", str(fonts))
    environment["QT_SCALE_FACTOR"] = str(scale)
    environment["QT_SCALE_FACTOR_ROUNDING_POLICY"] = "PassThrough"
    command = [str(driver), "--project", str(project), "--image", str(image),
               "--out", str(output), "--phase", phase, "--screenshots"]
    completed = subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                               errors="replace", env=environment, timeout=120)
    if completed.returncode:
        log = output / f"qt-test-{phase}.txt"
        details = log.read_text(encoding="utf-8", errors="replace") if log.exists() else "(no QtTest log)"
        raise AssertionError(f"Widget phase {phase} failed ({completed.returncode}):\n"
                             f"{completed.stdout}\n{completed.stderr}\n{details}")
    report = json.loads((output / f"widget-{phase}.json").read_text(encoding="utf-8"))
    equal(report["phase"], phase, "Driver reports the completed phase")
    equal(report["screenshot"]["device_pixel_ratio"], scale, "Requested Qt scaling was applied")
    png = (output / f"window-{phase}.png").read_bytes()
    equal(png[:8], b"\x89PNG\r\n\x1a\n", "Widget screenshot is a PNG")
    width, height = struct.unpack(">II", png[16:24])
    equal((width, height), (report["screenshot"]["width"], report["screenshot"]["height"]),
          "Saved screenshot agrees with captured widget dimensions")
    if width < 600 or height < 400:
        raise AssertionError("Screenshot is too small to show the application")
    return report


def scenario(cli, driver, root):
    image = source_image()
    image_path = root / "source.exe"
    image_path.write_bytes(image)
    project = root / "project"
    project_fixture(project, image)
    # Start from a normalized save so the Undo check compares the same manifest.
    invoke(cli, "convert-relocations", project)
    original = snapshot(project)
    baseline = root / "baseline"
    invoke(cli, "export", project, "--module", MODULE, "--image", image_path, "--out", baseline)
    baseline_files = verify_package(baseline, original, image, False)
    output = root / "widgets"
    output.mkdir()
    reports = [run_driver(driver, project, image_path, output, "exercise", 1)]
    rebound = snapshot(project)
    assert_one_row(original, rebound, "r-array-end", "s-array", 0x40)
    rebound_files = verify_package(output / "rebound", rebound, image, True)
    equal(verify_package(output / "repeat", rebound, image, True), rebound_files,
          "Repeated GUI exports are byte-identical")
    equal(verify_package(output / "undo-saved", original, image, False), baseline_files,
          "Undo after save plus save restores the original exported snapshot")

    reports.append(run_driver(driver, project, image_path, output, "reopen", 1.5))
    equal(snapshot(project), rebound, "Fresh process inspection/export leaves saved metadata untouched")
    equal(verify_package(output / "reopened", rebound, image, True), rebound_files,
          "Fresh GUI process honors the persisted anchor")

    imports_path = root / "imports.exe"
    imports_path.write_bytes(import_image())
    reports.append(run_driver(driver, project, imports_path, output, "create", 1))
    expected = root / "expected"
    invoke(cli, "new", expected, "--image", imports_path, "--name", "imports")
    invoke(cli, "seed", expected, "--image", imports_path)
    created = snapshot(output / "created")
    equal(created, snapshot(expected), "The dialog and the command line produce different projects")
    equal(imports_path.read_bytes(), import_image(), "The inspected executable was modified")

    allocate_project = root / "allocate-project"
    image_hash = project_fixture(allocate_project, image)
    reports.append(run_driver(driver, allocate_project, image_path, output, "allocate", 1))
    expected_allocations = root / "expected-allocations"
    project_fixture(expected_allocations, image)
    module_id = derived_id(image_hash, "module", "Extra")
    contribution_id = derived_id(image_hash, "contribution", "l-text:0x1040")
    allocations = root / "allocations.toml"
    write_request(allocations, expected_allocations, f'''
[[edit]]
op = "module"
id = "{module_id}"
add = true
name = "Extra"
object_path = "Extra.obj"
[[edit]]
op = "contribution"
id = "{contribution_id}"
add = true
module = "{module_id}"
section = "l-text"
rva = 0x1040
size = 0x40
kind = "code"
alignment = 4
''')
    invoke(cli, "edit", expected_allocations, "--changes", allocations)
    equal(snapshot(allocate_project), snapshot(expected_allocations),
          "The allocation dialogs and the command line produce different projects")

    define_project = root / "define-project"
    invoke(cli, "new", define_project, "--image", imports_path, "--name", "imports")
    invoke(cli, "seed", define_project, "--image", imports_path)
    reports.append(run_driver(driver, define_project, imports_path, output, "define", 1))
    expected_definitions = root / "expected-definitions"
    invoke(cli, "new", expected_definitions, "--image", imports_path, "--name", "imports")
    invoke(cli, "seed", expected_definitions, "--image", imports_path)
    imports_hash = hashlib.sha256(imports_path.read_bytes()).hexdigest()
    text_section = derived_id(imports_hash, "section", "1")
    data_section = derived_id(imports_hash, "section", "3")
    entry_module = derived_id(imports_hash, "module", "entry")
    entry_code = derived_id(imports_hash, "contribution", text_section + ":0x1000")
    entry_symbol = derived_id(imports_hash, "symbol", "_entry:0x1000")
    flag_data = derived_id(imports_hash, "contribution", data_section + ":0x3000")
    flag_symbol = derived_id(imports_hash, "symbol", "_flag:0x3000")
    definitions = root / "definitions.toml"
    write_request(definitions, expected_definitions, f"""
[[edit]]
op = "module"
id = "{entry_module}"
add = true
name = "entry"
object_path = "entry.obj"
[[edit]]
op = "contribution"
id = "{entry_code}"
add = true
module = "{entry_module}"
section = "{text_section}"
rva = 0x1000
size = 0x12
kind = "code"
[[edit]]
op = "symbol"
id = "{entry_symbol}"
add = true
name = "_start"
binding = "external"
kind = "function"
contribution = "{entry_code}"
rva = 0x1000
size = 0x12
[[edit]]
op = "contribution"
id = "{flag_data}"
add = true
module = "{entry_module}"
section = "{data_section}"
rva = 0x3000
size = 4
kind = "data"
[[edit]]
op = "symbol"
id = "{flag_symbol}"
add = true
name = "_flag"
display_name = "flag word"
binding = "external"
kind = "data"
contribution = "{flag_data}"
rva = 0x3000
""")
    invoke(cli, "edit", expected_definitions, "--changes", definitions)
    equal(snapshot(define_project), snapshot(expected_definitions),
          "The definition dialogs and the command line produce different projects")
    expected_export = root / "expected-defined-export"
    invoke(cli, "export", expected_definitions, "--module", "entry", "--image", imports_path, "--out", expected_export)
    equal(snapshot(output / "defined"), snapshot(expected_export),
          "The exported package differs from the command line's")
    verified = subprocess.run([sys.executable, "-B", str(VERIFIER), "--project", str(define_project),
                              "--export", str(output / "defined"), "--image", str(imports_path),
                              "--module", "entry"], capture_output=True, text=True, encoding="utf-8",
                             errors="replace", timeout=120)
    if verified.returncode:
        raise AssertionError("Independent verification of the defined module failed:\n"
                             + verified.stdout + verified.stderr)

    scaled_output = root / "widgets-scaled"
    scaled_output.mkdir()
    reports.append(run_driver(driver, project, imports_path, scaled_output, "create", 1.5))
    equal(snapshot(scaled_output / "created"), snapshot(expected),
          "Scaled project creation differs from the command line")
    scaled_definitions = root / "define-project-scaled"
    invoke(cli, "new", scaled_definitions, "--image", imports_path, "--name", "imports")
    invoke(cli, "seed", scaled_definitions, "--image", imports_path)
    reports.append(run_driver(driver, scaled_definitions, imports_path, scaled_output, "define", 1.5))
    equal(snapshot(scaled_definitions), snapshot(expected_definitions),
          "Scaled definition dialogs differ from the command line")
    equal(snapshot(scaled_output / "defined"), snapshot(expected_export),
          "Scaled definition export differs from the command line")

    scan_project = root / "scan-project"
    shutil.copytree(expected_definitions, scan_project)
    shutil.rmtree(scan_project / ".local", ignore_errors=True)
    reports.append(run_driver(driver, scan_project, imports_path, output, "scan", 1))
    expected_scan = root / "expected-scan"
    shutil.copytree(expected_definitions, expected_scan)
    shutil.rmtree(expected_scan / ".local", ignore_errors=True)
    helper_code = derived_id(imports_hash, "contribution", text_section + ":0x1020")
    helper_symbol = derived_id(imports_hash, "symbol", "_helper:0x1020")
    helper = root / "helper.toml"
    write_request(helper, expected_scan, f"""
[[edit]]
op = "contribution"
id = "{helper_code}"
add = true
module = "{entry_module}"
section = "{text_section}"
rva = 0x1020
size = 0x7
kind = "code"
[[edit]]
op = "symbol"
id = "{helper_symbol}"
add = true
name = "_helper"
binding = "external"
kind = "function"
contribution = "{helper_code}"
rva = 0x1020
""")
    invoke(cli, "edit", expected_scan, "--changes", helper)
    invoke(cli, "scan", expected_scan, "--image", imports_path, "--contribution", helper_code)
    scanned = invoke(cli, "scan", expected_scan, "--image", imports_path, "--module", "entry")
    equal("3 new relocations (0 without a target)" in scanned, True, "The command line proposed something else: " + scanned)
    decisions = root / "decisions.toml"
    write_request(decisions, expected_scan, f"""
[[edit]]
op = "decide"
id = "{derived_id(imports_hash, "reference", "0x1008")}"
state = "rejected"
""")
    invoke(cli, "edit", expected_scan, "--changes", decisions)
    equal(snapshot(scan_project), snapshot(expected_scan),
          "Scanning and deciding in the editor differs from the command line")
    expected_scan_export = root / "expected-scan-export"
    invoke(cli, "export", expected_scan, "--module", "entry", "--image", imports_path, "--out", expected_scan_export)
    equal(snapshot(output / "scanned"), snapshot(expected_scan_export),
          "The exported package of a scanned module differs from the command line's")
    verified = subprocess.run([sys.executable, "-B", str(VERIFIER), "--project", str(scan_project),
                              "--export", str(output / "scanned"), "--image", str(imports_path),
                              "--module", "entry"], capture_output=True, text=True, encoding="utf-8",
                             errors="replace", timeout=120)
    if verified.returncode:
        raise AssertionError("Independent verification of the scanned module failed:\n"
                             + verified.stdout + verified.stderr)

    reports.append(run_driver(driver, scan_project, imports_path, output, "project", 1))
    expected_whole = root / "expected-whole-export"
    # Exit 3: every module is written, but bytes no module claims are in no object.
    whole = invoke(cli, "export", expected_scan, "--image", imports_path, "--out", expected_whole, "--all", expected=3)
    equal("blocked" not in whole, True, "The command line could not export every module: " + whole)
    equal("Not complete:" in whole, True, "The whole export exited 3 without unclaimed gaps: " + whole)
    equal(snapshot(output / "whole"), snapshot(expected_whole),
          "The whole-project package differs from the command line's")
    verified = subprocess.run([sys.executable, "-B", str(VERIFIER), "--project", str(scan_project),
                              "--export", str(output / "whole"), "--image", str(imports_path),
                              "--module", "entry"], capture_output=True, text=True, encoding="utf-8",
                             errors="replace", timeout=120)
    if verified.returncode:
        raise AssertionError("Independent verification of the whole-project package failed:\n"
                             + verified.stdout + verified.stderr)

    switch_bytes = bytearray(import_image())
    switch_bytes[0x200:0x240] = bytes([0xcc]) * 0x40
    switch_bytes[0x200:0x208] = bytes.fromhex("83f8017709ff2485")
    struct.pack_into("<I", switch_bytes, 0x208, 0x401020)
    for offset in (0x20e, 0x210, 0x218): switch_bytes[offset] = 0xc3
    struct.pack_into("<II", switch_bytes, 0x220, 0x401010, 0x401018)
    switch_image = root / "switch.exe"; switch_image.write_bytes(switch_bytes)
    switch_project = root / "switch-project"
    invoke(cli, "new", switch_project, "--image", switch_image, "--name", "switch")
    reports.append(run_driver(driver, switch_project, switch_image, output, "switch", 1))
    equal(switch_image.read_bytes(), bytes(switch_bytes), "Switch review modified its executable input")

    reports.append(run_driver(driver, project, image_path, output, "restore", 1))
    equal(snapshot(project), original, "Rebinding back restores every canonical file byte-for-byte")
    equal(verify_package(output / "restored", original, image, False), baseline_files,
          "Restoring through the GUI reproduces the CLI baseline package")
    equal(image_path.read_bytes(), image, "The attached executable is never modified")
    (root / "gui-workflow.json").write_text(
        json.dumps({"schema_version": 1, "phases": reports}, indent=2) + "\n",
        encoding="utf-8", newline="\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, default=Path(tempfile.gettempdir()))
    parser.add_argument("--keep", action="store_true", help="Keep successful reports and screenshots")
    args = parser.parse_args()
    args.work_dir.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="gui-workflow-", dir=args.work_dir.resolve()))
    try:
        scenario(args.cli.resolve(), args.driver.resolve(), directory)
    except BaseException:
        print(f"GUI workflow failure artifacts: {directory}")
        raise
    if args.keep:
        print(f"GUI workflow artifacts: {directory}")
    else:
        shutil.rmtree(directory)
    print("GUI workflow passed: actual widget search/selection, calculated array-end binding, "
          "keyboard undo/redo/save, fresh-process reopen, exact one-row persistence, "
          "independent COFF/package checks, restored bytes, allocation editing and definitions "
          "from decoded bytes that match the same edits made from the command line, "
          "and 100%/150% captures. "
          "Generated PE files were read as data and never executed.")


if __name__ == "__main__":
    main()
