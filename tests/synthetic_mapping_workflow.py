"""Native mapping regressions on fresh authored input; the PE is never executed."""

import argparse
import csv
import io
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from native_files import cleanup_stage, fenced_path
from verify_export import verify
from support.synthetic_fixture import facts, image_bytes
from support.native_model import (assert_functions, assert_reviewed, assert_export_proof, by_name, canonical_bytes,
                                  model, number, reference_at, require,
                                  section_at)
from support.native_setup import (own_functions, boundaries, define_data, define_functions, export_and_verify,
                                  json_bytes, prepare_workspace, rebind,
                                  review_references, save_history, toml_request)


def files(directory):
    return {path.relative_to(directory).as_posix(): path.read_bytes()
            for path in sorted(directory.rglob("*")) if path.is_file()}


def units(package):
    return list(csv.DictReader(io.StringIO((package / "units.csv").read_text(encoding="utf-8"))))


def inspect_scope(runner):
    value = model(runner.project)
    before = canonical_bytes(runner.project)
    for name in ("Workshop", "Storage", "Empty"):
        module = by_name(value["modules"], name)
        owned = {row["id"] for row in value["contribs"] if row["module"] == module["id"]}
        text = runner.run("inspect", runner.project, "--module", name).stdout
        # Actual CLI prefixes, not a presumed machine-readable inspect schema.
        actual_symbols = {line.split()[1] for line in text.splitlines() if line.startswith("symbol ")}
        actual_references = {line.split()[1] for line in text.splitlines() if line.startswith("reloc ")}
        require(actual_symbols == {row["id"] for row in value["symbols"] if row["contribution"] in owned},
                "Module inspect includes foreign/ownerless symbols")
        require(actual_references == {row["id"] for row in value["relocs"] if row["contribution"] in owned},
                "Module inspect includes foreign references")
        require(name + ": " in text, "Scoped module summary missing")
    require(canonical_bytes(runner.project) == before, "Inspect changed canonical metadata")


def partial_export(cli, root):
    runner = prepare_workspace(cli, root, "Ready")
    value = model(runner.project)
    runner.edit([
        {"op": "module", "id": "synthetic-module-blocked", "add": True, "name": "Blocked", "object_path": "blocked.obj"},
        {"op": "contribution", "id": "synthetic-contrib-blocked", "add": True,
         "module": "synthetic-module-blocked", "section": section_at(value, 0x4090, 0x4094)["id"],
         "rva": 0x4090, "size": 4, "kind": "data", "alignment": 4},
        {"op": "relocation", "id": "synthetic-unreviewed", "add": True,
         "contribution": "synthetic-contrib-blocked", "source": 0x4090, "kind": "dir32",
         "target": "", "addend": 0, "state": "accepted"}], "Add isolated unresolved unit")
    before = canonical_bytes(runner.project)
    package = runner.workspace / "output/partial"
    runner.run("export", runner.project, "--image", runner.image, "--all", "--out", package, expected=3)
    rows = units(package)
    require(len(rows) == 4 and {row["name"]: row["status"] for row in rows}
            == {"Workshop": "exported", "Storage": "exported", "Empty": "empty", "Blocked": "blocked"},
            "Partial export did not preserve successful/empty/blocked units")
    require(all(not row["object_path"] for row in rows if row["name"] in ("Empty", "Blocked"))
            and not any(path.name in ("empty.obj", "blocked.obj") for path in package.rglob("*")),
            "Partial export published an empty/blocked object")
    for name in ("Workshop", "Storage"):
        report, _ = verify(runner.project, package, runner.image, name)
        assert_export_proof(report, name)
    require(canonical_bytes(runner.project) == before, "Partial export changed saved mapping")
    return runner.steps


def workflow(cli, root):
    runner = prepare_workspace(cli, root / "mapping", "Modules")
    oracle = facts()
    define_functions(runner)
    value = model(runner.project)
    assert_functions(value, oracle)
    initial = {row["source"]: row for row in oracle["references"] if row["source"] < 0x4000 and row["source"] != 0x1012}
    require(len(value["relocs"]) == 8 and {number(row["source"]) for row in value["relocs"]} == set(initial),
            "Initial definitions must produce eight fields; unlabelled MOV is found later")
    for source, spec in initial.items():
        row = reference_at(value, source)
        require(row["kind"] == spec["kind"] and row["state"] == "accepted"
                and number(row["observed_target"]) == spec["target"], "Definition changed unresolved observations")
    initial_ids = {number(row["source"]): row["id"] for row in value["relocs"]}
    define_data(runner)
    require(len(model(runner.project)["relocs"]) == 8, "Data definition implicitly scanned")
    review_references(runner)
    value = model(runner.project)
    assert_reviewed(value, oracle)
    require(all(reference_at(value, source)["id"] == identity for source, identity in initial_ids.items()),
            "Rescan replaced original reference identities")
    reviewed = {number(row["source"]): (row["id"], row["observed_target"], row["state"]) for row in value["relocs"]}
    rebind(runner)
    boundaries(runner)
    save_history(runner)
    value = model(runner.project)
    assert_reviewed(value, oracle, rebound=True, history=True)
    require({number(row["source"]): (row["id"], row["observed_target"], row["state"]) for row in value["relocs"]} == reviewed,
            "Rebind/history replaced identities, observations or decisions")
    inspect_scope(runner)
    stale = runner.file("stale-request", toml_request(runner.digest(), [
        {"op": "symbol", "id": by_name(value["symbols"], "_demo_array")["id"], "display_name": "Must not apply"}], "Stale request"))
    runner.edit([{"op": "symbol", "id": by_name(value["symbols"], "_demo_next")["id"],
                  "display_name": "External guard change"}], "Advance saved mapping")
    changed = canonical_bytes(runner.project)
    runner.run("edit", runner.project, "--changes", stale, expected=1)
    require(canonical_bytes(runner.project) == changed, "Stale native edit changed saved mapping")
    runner.edit([{"op": "symbol", "id": by_name(value["symbols"], "_demo_next")["id"],
                  "display_name": "Externally reviewed next"}], "Restore display name")
    before = canonical_bytes(runner.project)
    export_and_verify(runner)
    require(canonical_bytes(runner.project) == before, "Exports/repack changed canonical project")
    require({row["name"]: row["status"] for row in units(runner.workspace / "output/all")}
            == {"Workshop": "exported", "Storage": "exported", "Empty": "empty"}, "Whole export unit status differs")
    assigned = prepare_workspace(cli, root / "assignment", "Modules")
    assigned.edit([{"op": "symbol", "id": key, "add": True, "name": spec["name"],
                    "kind": "function", "binding": "external", "rva": spec["rva"]}
                   for key, spec in facts()["functions"].items()], "Add ownerless function names")
    own_functions(assigned)
    partial_steps = partial_export(cli, root / "partial")
    require(runner.image.read_bytes() == image_bytes(), "Native workflow modified authored image")
    return {"status": "passed", "generated_pe_executed": False, "initial_unresolved": 8,
            "reviewed_fields": 13, "rejected_candidates": 1,
            "partial_export_exit": 3,
            "steps": runner.steps + assigned.steps + partial_steps}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()
    parent = fenced_path(args.work_dir, missing=True)
    parent.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="synthetic-mapping-", dir=parent))
    try:
        report = workflow(fenced_path(args.cli), root)
        (root / "result.json").write_bytes(json_bytes(report))
    except BaseException:
        print("Synthetic mapping failure artifacts: " + str(root), file=sys.stderr)
        raise
    print(json.dumps({key: value for key, value in report.items() if key != "steps"}, indent=2))
    if args.keep:
        print("Synthetic mapping proof: " + str(root))
    else:
        cleanup_stage(root)


if __name__ == "__main__":
    main()
