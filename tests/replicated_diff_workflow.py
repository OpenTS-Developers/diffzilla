"""Saved-project diff and reports under reviewed replica policies.

Each reviewed fixture is compared against the objects its generator writes as a rebuild under the
policy: one definition at the home, referred to by its linkage. Omitted copies and coalesced aliases
must not appear as unit definitions, routed references must pair with the home linkage, and per-unit
objects must differ from single-policy expectations. The package export runs too, for the policy
tables it carries. Generated images are read only as data and never executed.
"""
import argparse
import csv
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parent))
from replicated_data_replay_tests import OBJECTS, WEAK
from replicated_package_declaration_tests import export, snapshot
from replicated_policy_replay_tests import run

# Fixtures without data labels inside a copy. Elsewhere a rebuilt object's
# unsized data label infers its extent up to the next label, as in per-unit
# packages, so those rows stay extent-unconfirmed rather than exact.
EXACT = {("objects", n) for n in ("single", "per-unit", "bss", "partial", "signed", "char", "real", "legacy-real",
                                   "unused", "alias-root", "alias-root-real", "alias-coalesced-real", "alias-real")}
EXACT |= {("weak", "direct"), ("weak", "root")}


def table(package, family):
    path = package / (family + ".csv")
    return list(csv.DictReader(io.StringIO(path.read_text(encoding="utf-8")))) if path.exists() else []


def rebuilt(project, root):
    """The generator writes each unit's rebuild as <unit>.obj; place it where the unit's object path says."""
    units = {m["id"]: m["object_path"] for m in (tomllib.loads(p.read_text(encoding="utf-8"))
                                                 for p in (project / "modules").glob("*.toml"))}
    for path in (project / "comparison-units").glob("*.csv"):
        units.update({u["id"]: u["object_path"] for u in csv.DictReader(io.StringIO(path.read_text(encoding="utf-8")))})
    root.mkdir()
    for unit, object_path in units.items():
        if (project / (unit + ".obj")).exists():
            shutil.copyfile(project / (unit + ".obj"), root / object_path)
    return root


def report(cli, project, root, *extra, code=None):
    result = run([cli, "diff", project, "--image", project / "original.exe", "--all", "--rebuilt-root", root,
                  "--format", "json", *extra])
    assert result.returncode in (0, 3), (project, result.returncode, result.stdout[-400:], result.stderr[-400:])
    value = json.loads(result.stdout)
    # Exit 3 when the report found something: a strict score short of 100.
    if code is None:
        code = 0 if value["summary"]["strict_percent"] == 100.0 else 3
    assert result.returncode == code, (project, result.returncode, value["summary"])
    return value


def check(cli, kind, project, package):
    before = snapshot(project)
    value = report(cli, project, package / "rebuilt", code=0 if (kind, project.name) in EXACT else None)
    assert snapshot(project) == before, "Diff changed mapping files"
    # Omitted copies are rows of their own, with the group's reason, and no comparison (Model D, D15).
    omitted_rows = {(r["unit_id"], r["symbol_id"]) for r in value["symbols"] if r["state"] == "omitted"}
    assert all(r["reason"].startswith("Single policy ") for r in value["symbols"] if r["state"] == "omitted")
    rows = [r for r in value["symbols"] if r["state"] != "omitted"]
    for row in rows:
        assert row["state"] not in ("target-only", "base-only", "incomplete"), (kind, project.name, row["name"], row["state"])
        assert row["analysis_complete"], (kind, project.name, row["name"], row["diagnostics"])
        if (kind, project.name) in EXACT:
            assert row["strict_percent"] == 100.0, (kind, project.name, row["name"])
        elif row["strict_percent"] != 100.0:
            assert row["state"] == "extent-unconfirmed" and row["base_extent_source"] == 2, (kind, project.name, row)
    defined = {(r["unit_id"], r["symbol_id"]) for r in rows}
    omissions = table(package, "replicated-omissions-v1")
    assert not defined & {(o["unit"], o["entity"]) for o in omissions}, "Omitted copy reported as a unit definition"
    assert {(o["unit"], o["entity"]) for o in omissions} <= omitted_rows, "Omitted copy has no omitted row"
    for group in table(package, "replicated-groups-v1"):
        if group["policy"] == "single":
            home = [r for r in rows if r["unit_id"] == group["home_unit"] and r["symbol_id"] == group["home_symbol"]]
            assert [r["name"] for r in home] == [group["linkage"]], (project.name, home)
    # One alias of each moved output is its definition, in the home's unit.
    outputs = {}
    for target in table(package, "replicated-targets-v1"):
        if target["output_symbol"].startswith("replicated-alias:"):
            outputs.setdefault((target["home_unit"], target["output_symbol"]), set()).add(target["symbol"])
    for (unit, output), aliases in outputs.items():
        assert len(defined & {(unit, a) for a in aliases}) == 1, ("Representative alias output", output)
    return len(rows), len(omissions)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("objects", "weak", "cli"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    cli = args.cli.resolve()
    with tempfile.TemporaryDirectory(prefix="diffzilla-replica-diff-") as directory:
        root = Path(directory)
        for key in ("objects", "weak"):
            result = run([getattr(args, key).resolve(), "--work-dir", root / key])
            assert result.returncode == 0, (key, result.stdout, result.stderr)
        packages = root / "packages"
        packages.mkdir()
        rows = omitted = 0
        for kind, names in (("objects", OBJECTS), ("weak", WEAK)):
            for name in names:
                out = packages / f"{kind}-{name}"
                # A real-origin object can't refer to a local symbol in another module.
                export(cli, root / kind / name, out, "unfolded", 3 if name == "context-ordinary" else 0)
                rebuilt(root / kind / name, out / "rebuilt")
                counted = check(cli, kind, root / kind / name, out)
                rows += counted[0]
                omitted += counted[1]
        assert omitted > 0 and rows > 0
        single, per_unit = root / "objects" / "single", root / "objects" / "per-unit"
        assert (single / "original.exe").read_bytes() == (per_unit / "original.exe").read_bytes()
        controls = 0
        # Single-policy expectations against per-unit objects, and the reverse.
        crossed = report(cli, single, packages / "objects-per-unit" / "rebuilt", code=3)
        states = {(r["unit_id"], r["name"]): r["state"] for r in crossed["symbols"]}
        linkage = table(packages / "objects-single", "replicated-groups-v1")[0]["linkage"]
        assert states[("a", linkage)] == "target-only" and states[("b", "_PrivateB")] == "base-only", states
        assert states[("b", "Entry")] != "exact", states
        controls += 1
        crossed = report(cli, per_unit, packages / "objects-single" / "rebuilt", code=3)
        assert crossed["summary"]["strict_percent"] < 100.0
        controls += 1
        objects = packages / "objects-single" / "rebuilt"
        symbol = lambda selector, obj: run([cli, "diff", single, "--image", single / "original.exe",
                                            "--rebuilt-object", objects / obj, "--symbol", selector])
        result = symbol("copy-b", "b.obj")
        assert result.returncode not in (0, 3) and "replicated-copy-omitted" in result.stderr + result.stdout, result
        controls += 1
        result = symbol("copy-a", "a.obj")
        assert result.returncode == 0 and f"{linkage} <-> {linkage}" in result.stdout, result.stdout
        controls += 1
        result = symbol("entry", "b.obj")
        assert result.returncode == 0 and result.stdout.count(f"[{linkage}]") == 2, result.stdout
        controls += 1
        unreviewed = root / "objects" / "unreviewed"
        out = root / "unreviewed.json"
        # The unreviewed fixture shares the single fixture's original image.
        result = run([cli, "diff", unreviewed, "--image", single / "original.exe", "--all", "--rebuilt-root",
                      objects, "--report", out])
        # Without an adopted policy nothing is grouped (Model D, D18): the copies compare as recorded.
        # Recorded copies differ from the single-policy objects, so the report finds something.
        assert result.returncode == 3 and out.exists(), result
        assert "replicated-copy-omitted" not in out.read_text(encoding="utf-8"), "An unreviewed group omitted a copy"
        controls += 1
    print(f"Replica diff: {rows} rows, {omitted} omitted copies hidden and {controls} controls passed")


if __name__ == "__main__":
    main()
