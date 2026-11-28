"""Exercise native verification on a project built and exported with the native CLI.

The fixture contains intentional binding differences and an external with no
allocation. Mutations refresh package hashes so semantic checks must detect the
fault rather than relying on stale integrity metadata.
"""

import argparse
import csv
import importlib.util
import json
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

from support.export_fixture import build, contribution_starting, fork
from support.native_model import by_name, model, reference_at

TOOL = Path(__file__).resolve().parents[1] / "tools" / "verify_export.py"
SPEC = importlib.util.spec_from_file_location("verify_export", TOOL)
verifier = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verifier)


def run(command):
    result = subprocess.run([str(value) for value in command], capture_output=True,
                            text=True, encoding="utf-8", errors="replace", timeout=60)
    if result.returncode:
        raise AssertionError(f"Command failed ({result.returncode}): {command}\n{result.stdout}\n{result.stderr}")
    return result.stdout


def table_files(directory, family, native=False):
    return sorted((directory / family).glob("*.csv")) if native else sorted(directory.glob(family + "*.csv"))


def rewrite_rows(path, rows, header):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=header, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def mutate_row(directory, family, predicate, changes, native=False):
    matches = 0
    for path in table_files(directory, family, native):
        with path.open(encoding="utf-8", newline="") as stream:
            reader = csv.DictReader(stream)
            header, rows = reader.fieldnames, list(reader)
        dirty = False
        for row in rows:
            if predicate(row):
                row.update(changes)
                matches += 1
                dirty = True
        if dirty:
            rewrite_rows(path, rows, header)
    verifier.equal(matches, 1, "Mutation targets exactly one canonical record")


def replace_manifest_value(package, key, value):
    path = package / "export.toml"
    text = path.read_text(encoding="utf-8")
    text, count = re.subn(r"(?m)^" + re.escape(key) + r' = "[^"\n]*"$',
                         key + " = " + json.dumps(value), text)
    verifier.equal(count, 1, f"One manifest {key} field")
    path.write_bytes(text.encode("utf-8"))


def refresh_hashes(package, project=None, object_changed=False):
    if project is not None:
        replace_manifest_value(package, "mapping_digest", verifier.project_digest(project))
    if object_changed:
        units = verifier.rows_at(package, "units")
        verifier.equal(len(units), 1, "One fixture object")
        digest = verifier.sha256((package / units[0]["object_path"]).read_bytes())
        mutate_row(package, "units", lambda row: True, {"sha256": digest})
        for path in table_files(package, "object-symbols") + table_files(package, "relocations"):
            with path.open(encoding="utf-8", newline="") as stream:
                reader = csv.DictReader(stream)
                header, rows = reader.fieldnames, list(reader)
            for row in rows:
                row["object_sha256"] = digest
            rewrite_rows(path, rows, header)
    replace_manifest_value(package, "export_id", verifier.export_digest(package))


def export(cli, project, image, destination, module="fixture"):
    run([cli, "export", project, "--module", module, "--image", image, "--out", destination])


def setup(root, cli, matching=False):
    """Build the fixture with a REL32 addend of 0, so its field at 0x1010 differs unless the image matches."""
    runner = build(cli, root, "fixture", 0, matching)
    package = root / "export"
    export(cli, runner.project, runner.image, package)
    return runner, (runner.project, package, runner.image)


def check(inputs):
    project, package, image = inputs
    return verifier.verify(project, package, image, "fixture")[0]


def expect_failure(inputs, fragment):
    try:
        check(inputs)
    except (ValueError, AssertionError) as error:
        if fragment not in str(error):
            raise AssertionError(f"Expected semantic failure {fragment!r}, got {error}") from error
    else:
        raise AssertionError(f"Verifier accepted corruption: {fragment}")


def clone(root, name, inputs, project=False):
    source_project, source_package, image = inputs
    destination = root / name
    destination.mkdir()
    package = destination / "export"
    shutil.copytree(source_package, package)
    if project:
        selected_project = destination / "native"
        shutil.copytree(source_project, selected_project, ignore=shutil.ignore_patterns(".local"))
    else:
        selected_project = source_project
    return selected_project, package, image


def object_and_section(package):
    unit = verifier.rows_at(package, "units")[0]
    path = package / unit["object_path"]
    data = bytearray(path.read_bytes())
    coff = verifier.Coff(bytes(data))
    joins = verifier.rows_at(package, "contributions")
    text = next(row for row in joins if int(row["rva"], 0) == 0x1000)
    return path, data, coff, coff.sections[int(text["object_section"]) - 1]


def edited(cli, runner, name, operations=None, rebind=None):
    """Fork the project, change it with the CLI, export the fork and verify it."""
    changed = fork(runner, name)
    if operations:
        changed.edit(operations, name.replace("-", " "))
    if rebind:
        changed.run("rebind", changed.project, "--reloc", rebind[0], "--to", rebind[1])
    package = runner.workspace / (name + "-export")
    export(cli, changed.project, changed.image, package)
    return changed, check((changed.project, package, changed.image))


def scenario(cli, root):
    runner, inputs = setup(root / "different", cli)
    project, package, image = inputs
    report = check(inputs)
    verifier.equal(report["verification_version"], 4, "Intent-aware report version")
    verifier.equal(report["verification_scope"], "native", "Native scope is explicit")
    counts = report["counts"]
    expected = {"relocations": 5, "bindings_matching_image": 3, "bindings_differing_from_image": 2,
                "observed_targets_verified": 5, "initialized_sections_reproducing_image": 1,
                "initialized_sections_with_intentional_differences": 1}
    for key, value in expected.items():
        verifier.equal(counts[key], value, f"Expected fixture {key}")
    differences = report["binding_differences"]
    verifier.equal((differences["total"], differences["sample_limit"]), (2, 20), "Bounded difference sample")
    verifier.equal([(row["kind"], row["source_rva"], row["intended_target_rva"], row["observed_target_rva"], row["addend"])
                    for row in differences["sample"]],
                   [("dir32", "0x100c", "0x2000", "0x2008", 0), ("rel32", "0x1010", "0x1020", "0x101c", 0)],
                   "Saved DIR32 and REL32 intent is distinguished from input observations")
    verifier.require("original_layout_reapplication" not in report["checks"],
                     "Verifier must not claim universal reproduction for intended differences")
    verifier.equal(check(inputs), report, "Independent report is deterministic")

    _, matching = setup(root / "matching", cli, matching=True)
    matched_report = check(matching)
    verifier.equal(matched_report["counts"]["bindings_matching_image"], 5, "Matching fields reproduce the image")
    verifier.equal(matched_report["counts"]["bindings_differing_from_image"], 0, "Matching image has no invented difference")
    verifier.equal(matched_report["counts"]["initialized_sections_reproducing_image"], 2, "Matching initialized sections reproduce the image")
    verifier.equal(matched_report["binding_differences"]["sample"], [], "Matching image has an empty difference sample")

    value = model(project)
    selected = by_name(value["modules"], "fixture")
    unrelated = by_name(value["modules"], "unrelated")
    id_runner = fork(runner, "module-id-precedence")
    id_runner.edit([{"op": "module", "id": unrelated["id"], "name": selected["id"]}],
                   "Name another module after the selected ID")
    id_export = runner.workspace / "module-id-export"
    export(cli, id_runner.project, image, id_export, selected["id"])
    id_report, _ = verifier.verify(id_runner.project, id_export, image, selected["id"])
    verifier.equal(id_report["module_id"], selected["id"], "Exact module ID wins over another module's name")

    # A reference from the other module to the selected data allocation itself, as rebind records it.
    target = contribution_starting(value, 0x2000)
    anchor = fork(runner, "incoming-anchor-project")
    anchor.edit([{"op": "relocation", "id": "fixture-incoming", "add": True,
                  "contribution": contribution_starting(value, 0x1080)["id"], "source": 0x1080, "kind": "dir32",
                  "target": by_name(value["symbols"], "_array")["id"], "addend": 0, "state": "accepted"}],
                "Refer to the selected data from the other module")
    anchor.run("rebind", anchor.project, "--reloc", reference_at(model(anchor.project), 0x1080)["id"], "--to", target["id"])
    verifier.equal(reference_at(model(anchor.project), 0x1080)["target"], "anchor:" + target["id"],
                   "Rebinding to an allocation records an anchor target")
    anchor_export = runner.workspace / "incoming-anchor-export"
    export(cli, anchor.project, image, anchor_export)
    check((anchor.project, anchor_export, image))
    anchor_detail = next(row for row in verifier.rows_at(anchor_export, "symbols") if row["id"].startswith("anchor:"))
    verifier.equal({key: anchor_detail[key] for key in ("display_name", "size", "type", "catalog", "provenance")},
                   {key: "" for key in ("display_name", "size", "type", "catalog", "provenance")},
                   "Synthetic anchor detail uses explicit empty defaults")
    verifier.equal(anchor_detail["module"], target["module"], "Synthetic anchor detail preserves owning module")

    for key, replacement in (("module", "nonexistent-owner"), ("catalog", "fabricated-catalog"),
                             ("provenance", "wrong-source:999"), ("type", "fabricated-type"),
                             ("size", "0x3"), ("display_name", "fabricated display name")):
        changed = clone(root, "bad-symbol-detail-" + key, inputs)
        mutate_row(changed[1], "symbols", lambda row: row["name"] == "_array", {key: replacement})
        refresh_hashes(changed[1])
        expect_failure(changed, "Export symbol " + key)

    changed = clone(root, "bad-observation", inputs, project=True)
    mutate_row(changed[0], "relocs", lambda row: int(row["source"], 0) == 0x100C,
               {"observed_target": "0x2007"}, native=True)
    refresh_hashes(changed[1], project=changed[0])
    expect_failure(changed, "Immutable observed target matches input bytes")

    changed = clone(root, "bad-raw-addend", inputs)
    object_path, data, _, section = object_and_section(changed[1])
    struct.pack_into("<i", data, section["raw"] + 4, 7)
    object_path.write_bytes(data)
    refresh_hashes(changed[1], object_changed=True)
    expect_failure(changed, "Raw signed relocation addend")

    changed = clone(root, "bad-raw-target", inputs)
    object_path, data, coff, section = object_and_section(changed[1])
    relocation = next(index for index in range(section["nreloc"])
                      if struct.unpack_from("<I", data, section["relocs"] + index * 10)[0] == 4)
    struct.pack_into("<I", data, section["relocs"] + relocation * 10 + 4, coff.symbol("_entry")["index"])
    object_path.write_bytes(data)
    refresh_hashes(changed[1], object_changed=True)
    expect_failure(changed, "Raw relocation source/type/target index")

    changed = clone(root, "bad-nonrelocation", inputs)
    object_path, data, _, section = object_and_section(changed[1])
    data[section["raw"]] ^= 1
    object_path.write_bytes(data)
    refresh_hashes(changed[1], object_changed=True)
    expect_failure(changed, "Original non-relocation bytes preserved")

    differing = report["counts"]["bindings_differing_from_image"]
    reference = reference_at(value, 0x1004)
    _, result = edited(cli, runner, "edited-native-addend", [{"op": "relocation", "id": reference["id"], "addend": 7}])
    verifier.equal(result["counts"]["bindings_differing_from_image"], differing + 1,
                   "An edited addend is one more intentional difference")

    entry = by_name(value["symbols"], "_entry")
    changed, result = edited(cli, runner, "edited-native-anchor", rebind=(reference["id"], entry["id"]))
    rebound = reference_at(model(changed.project), 0x1004)
    verifier.equal(int(entry["rva"], 0) + int(rebound["addend"], 0), 0x2006,
                   "Edited anchor intentionally preserves the current effective target")
    verifier.equal(result["counts"]["bindings_differing_from_image"], differing,
                   "A rebind that preserves the effective target adds no difference")

    external = by_name(value["symbols"], "??_EWidget@@UAEPAXI@Z")
    _, result = edited(cli, runner, "edited-native-origin", [{"op": "symbol", "id": external["id"], "rva": 0x1024}])
    verifier.equal(result["counts"]["bindings_differing_from_image"], differing + 1,
                   "Moving the external moves its binding away from the observed target")

    _, result = edited(cli, runner, "edited-native-external-name",
                       [{"op": "symbol", "id": external["id"], "name": "_changed_external_name"}])
    verifier.equal(result["counts"]["bindings_differing_from_image"], differing,
                   "Renaming the external leaves every binding as it was")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    args = parser.parse_args()
    args.work_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="export-verifier-", dir=args.work_dir.resolve()) as temporary:
        scenario(args.cli.resolve(), Path(temporary))
    print("Independent native verification passed: matching and intentionally differing DIR32/REL32 targets, "
          "edits accepted as intended differences, and ten refreshed-hash corruption cases. No image was executed.")


if __name__ == "__main__":
    main()
