"""Run a bounded export audit gate with the native CLI and independent checker.

Python 3.11 standard library only. Images and objects are never executed.
"""
import argparse
import json
import re
import struct
import subprocess
import tomllib
from pathlib import Path, PurePosixPath

import verify_export as verifier


def relative_path(root, name):
    path = PurePosixPath(name)
    verifier.require(name and not path.is_absolute() and ".." not in path.parts
                     and "\\" not in name and ":" not in name, "Unsafe relative artifact path")
    result = root.joinpath(*path.parts).resolve()
    verifier.require(result != root.resolve() and result.is_relative_to(root.resolve()),
                     "Artifact path escapes its root")
    return result


def read_profile(path):
    profile = tomllib.loads(path.read_text(encoding="utf-8"))
    verifier.equal(profile.get("schema_version"), 1, "Supported suite profile version")
    verifier.require(set(profile) <= {"schema_version", "module"}, "Unknown suite profile key")
    modules = profile.get("module", [])
    verifier.require(isinstance(modules, list) and modules, "Suite requires modules")
    names = set()
    for case in modules:
        verifier.require(set(case) <= {"name", "expected", "errors", "counts"}, "Unknown suite case key")
        name = case.get("name")
        verifier.require(isinstance(name, str) and name and name not in names, "Module selectors must be unique")
        names.add(name)
        verifier.require(case.get("expected") in ("pass", "blocked"), "Case must expect pass or blocked")
        errors = case.get("errors", [])
        verifier.require(isinstance(errors, list) and all(isinstance(value, str)
                         and re.fullmatch(r"[a-z0-9-]+(?: [^\s]+)?", value) for value in errors),
                         "Expected errors require a code and optional entity ID; omit the ID for a global error")
        verifier.equal(len(set(errors)), len(errors), "Unique expected errors")
        verifier.equal(bool(errors), case["expected"] == "blocked", "Only blocked cases require exact errors")
        counts = case.get("counts", {})
        verifier.require(isinstance(counts, dict) and all(isinstance(value, int)
                         and not isinstance(value, bool) and value >= 0 for value in counts.values()),
                         "Expected counts must be nonnegative integers")
    return modules


def run_cli(cli, arguments):
    return subprocess.run([str(cli), *map(str, arguments)], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=180)


def package_files(directory):
    return {path.relative_to(directory).as_posix(): path.read_bytes()
            for path in directory.rglob("*") if path.is_file()}


def json_file(path, value):
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, indent=2, ensure_ascii=False)
        stream.write("\n")


def run_suite(cli, project, image, profile, out, rebuilt_root=None, whole_project=False):
    verifier.require(not out.exists() and not out.is_symlink(), "Suite output directory must be new")
    cli, project, image, profile, out = (path.resolve() for path in (cli, project, image, profile, out))
    rebuilt_root = rebuilt_root.resolve() if rebuilt_root else None
    cases = read_profile(profile)
    verifier.require(not out.exists() and not out.is_symlink(), "Suite output directory must be new")
    verifier.require(out.parent.is_dir(), "Suite output parent must exist")
    for source in (project, rebuilt_root):
        if source:
            verifier.require(not out.is_relative_to(source) and not source.is_relative_to(out),
                             "Suite output must be outside input directories")
    modules = [tomllib.loads(path.read_text(encoding="utf-8"))
               for path in sorted((project / "modules").glob("*.toml"))]
    selected = []
    for case in cases:
        matches = [module for module in modules if module["id"] == case["name"]]
        if not matches:
            matches = [module for module in modules if module["name"] == case["name"]]
        verifier.equal(len(matches), 1, "Unique selected module " + case["name"])
        selected.append(matches[0])
    verifier.equal(len({module["id"] for module in selected}), len(selected), "No repeated resolved modules")
    version = run_cli(cli, ["--version"])
    verifier.equal(version.returncode, 0, "Native CLI version query")
    snapshot = verifier.project_digest(project)
    mapping_snapshot = verifier.project_digest(project, mapping_only=True)
    report = {"suite_version": 1, "status": "passed",
              "verification_scope": "native",
              "profile_sha256": verifier.sha256(profile.read_bytes()), "project_digest": snapshot,
              "mapping_digest": mapping_snapshot, "mapping_identity_version": 2,
              "image_sha256": verifier.sha256(image.read_bytes()),
              "native_cli": {"version": version.stdout.strip(), "sha256": verifier.sha256(cli.read_bytes())},
              "runner_sha256": verifier.sha256(Path(__file__).read_bytes()),
              "verifier_sha256": verifier.sha256(Path(verifier.__file__).read_bytes()), "modules": []}
    out.mkdir()
    shared, units, diagnostics = None, {}, []
    if whole_project:
        shared = out / "export"
        arguments = ["export", project, "--image", image, "--out", shared, "--all"]
        if rebuilt_root:
            arguments += ["--rebuilt-root", rebuilt_root]
        result = run_cli(cli, arguments)
        verifier.require(result.returncode in (0, 3), "Whole-project export failed: " + result.stderr.strip())
        repeated = list(arguments)
        repeated[repeated.index("--out") + 1] = out / "repeat"
        second = run_cli(cli, repeated)
        verifier.equal(second.returncode, result.returncode, "Repeated whole-project export status")
        verifier.require(package_files(shared) == package_files(out / "repeat"), "Repeated package bytes differ")
        units = verifier.unique(verifier.rows_at(shared, "units"), "id", "export unit IDs")
        diagnostics = verifier.rows_at(shared, "validation")
        blocked = any(unit["status"] == "blocked" for unit in units.values())
        # Exit 3 also when bytes no module claims are left out of every object; the export names those gaps.
        gaps = "Not complete:" in result.stdout
        verifier.equal(result.returncode, 3 if blocked or gaps else 0, "Whole-project status reports blocked units and gaps")
        report["export_id"] = tomllib.loads((shared / "export.toml").read_text(encoding="utf-8"))["export_id"]
        report["package_counts"] = {status: sum(unit["status"] == status for unit in units.values())
                                    for status in ("exported", "blocked", "empty")}
    for index, (case, module) in enumerate(zip(cases, selected), 1):
        case_dir = out / f"{index:02d}"
        case_dir.mkdir()
        entry = {"name": module["name"], "id": module["id"], "expected": case["expected"],
                 "status": "failed"}
        report["modules"].append(entry)
        try:
            export = shared if shared is not None else case_dir / "export"
            rebuilt = None
            if rebuilt_root and case["expected"] == "pass":
                rebuilt = relative_path(rebuilt_root, module["object_path"])
                verifier.require(rebuilt.is_file(), "Required rebuilt object is missing")
            if shared is not None:
                verifier.require(module["id"] in units, "The package does not declare " + module["name"])
                unit = units[module["id"]]
                if case["expected"] == "blocked":
                    verifier.equal(unit["status"], "blocked", "Expected a blocked unit")
                    actual = sorted(row["code"] + (" " + row["entity"] if row["entity"] else "")
                                    for row in diagnostics
                                    if row["unit"] == module["id"] and row["severity"] == "error")
                    verifier.equal(actual, sorted(case["errors"]), "Exact expected blocking diagnostics")
                    entry.update(status="expected_block", errors=actual, output_published=False)
                    print(f"{module['name']}: {entry['status']}", flush=True)
                    continue
                verifier.equal(unit["status"], "exported", "Expected an exported unit")
            elif case["expected"] == "blocked":
                arguments = ["export", project, "--module", module["id"], "--image", image, "--out", export]
                result = run_cli(cli, arguments)
                verifier.equal(result.returncode, 1, "Expected rejected export")
                verifier.require(not any(case_dir.iterdir()), "Rejected export left output or staging artifacts")
                check = run_cli(cli, ["check", project, "--module", module["id"], "--image", image])
                verifier.equal(check.returncode, 3, "Expected semantic metadata failure")
                found = re.findall(r"^error \[([^]]+)\] (.*?): (.*)$", check.stdout, re.MULTILINE)
                verifier.equal(len(found), sum(line.startswith("error ") for line in check.stdout.splitlines()),
                               "Every blocking diagnostic must be parsed")
                actual = sorted(code + (" " + entity if entity else "") for code, entity, _ in found)
                verifier.equal(actual, sorted(case["errors"]), "Exact expected blocking diagnostics")
                verifier.require(any(f"'{entity}': {code}:" in result.stderr for code, entity, _ in found),
                                 "Export failed for a reason unrelated to the expected diagnostics")
                entry.update(status="expected_block", errors=actual, output_published=False)
                print(f"{module['name']}: {entry['status']}", flush=True)
                continue
            else:
                arguments = ["export", project, "--module", module["id"], "--image", image, "--out", export]
                if rebuilt:
                    arguments += ["--rebuilt-object", rebuilt]
                result = run_cli(cli, arguments)
                verifier.require(result.returncode == 0, "Native export failed: " + result.stderr.strip())
                repeated = list(arguments)
                repeated[repeated.index("--out") + 1] = case_dir / "repeat"
                second = run_cli(cli, repeated)
                verifier.require(second.returncode == 0, "Repeated export failed: " + second.stderr.strip())
                verifier.require(package_files(export) == package_files(case_dir / "repeat"),
                                 "Repeated package bytes differ")
            detail, _ = verifier.verify(project, export, image, module["id"])
            verifier.equal(detail["mapping_digest"], mapping_snapshot, "Verified module uses the initial mapping projection")
            verifier.equal(detail["image_sha256"], report["image_sha256"], "Verified module uses the initial image")
            for key, expected in case.get("counts", {}).items():
                verifier.equal(detail["counts"].get(key), expected, "Audited count " + key)
            if rebuilt:
                copied = export / units[module["id"]]["rebuilt_path"] if shared is not None \
                    else export / "rebuilt" / module["object_path"]
                verifier.equal(copied.read_bytes(), rebuilt.read_bytes(), "Explicit rebuilt artifact copied exactly")
            detail["checks"].append("byte_identical_repeated_packages")
            json_file(case_dir / "verification.json", detail)
            entry.update(status="passed", counts=detail["counts"], export_id=detail["export_id"],
                         object_sha256=detail["object_sha256"], repeated_packages_identical=True,
                         report=f"{index:02d}/verification.json")
        except (OSError, ValueError, AssertionError, KeyError, TypeError, struct.error, subprocess.SubprocessError) as error:
            entry["error"] = str(error)
            report["status"] = "failed"
        print(f"{module['name']}: {entry['status']}", flush=True)
    if verifier.project_digest(project) != snapshot or verifier.sha256(image.read_bytes()) != report["image_sha256"]:
        report.update(status="failed", error="Native metadata or image changed during the suite")
    report["counts"] = {status: sum(row["status"] == status for row in report["modules"])
                        for status in ("passed", "expected_block", "failed")}
    json_file(out / "suite.json", report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("cli", "project", "image", "profile", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--rebuilt-root", type=Path)
    parser.add_argument("--whole-project", action="store_true",
                        help="Audit every case against one whole-project export instead of one export per module.")
    args = parser.parse_args(argv)
    try:
        report = run_suite(args.cli, args.project, args.image, args.profile,
                           args.out, args.rebuilt_root, args.whole_project)
        print("Suite " + report["status"] + "; results in " + str(args.out / "suite.json"))
        return 0 if report["status"] == "passed" else 1
    except (OSError, ValueError, AssertionError, KeyError, TypeError, struct.error, subprocess.SubprocessError) as error:
        parser.exit(1, f"Suite failed: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
