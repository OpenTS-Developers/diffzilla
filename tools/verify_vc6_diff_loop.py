"""Explicit VC6 saved-map/diff acceptance over freestanding synthetic sources.

Trusted compiler/linker/CLI paths are supplied by the developer. All build
outputs and mapping edits stay under a new work directory. Generated PE/COFF
files are read as data; no generated code is executed. Not an application build
integration and not a substitute for remaining live/incremental acceptance.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

import derive_ground_truth
from probe_diff_toolchain import environment, run as build_command
import verify_export as verifier

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/diff-loop"
SOURCE_NAMES = ("entry", "math", "data", "arms", "switch")
COMMON = ("/nologo", "/c", "/X", "/W3", "/TC", "/Gy", "/Zl")
LINK = ("/nologo", "/nodefaultlib", "/entry:entry", "/subsystem:console", "/fixed",
        "/base:0x400000", "/incremental:no", "/opt:noref", "/opt:noicf")

PROFILE_CHECK = """#if !defined(_MSC_VER) || _MSC_VER != 1200
#error VC6 required: _MSC_VER must be 1200
#endif
int vc6_diff_acceptance_profile = _MSC_VER;
"""


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def command(args, cwd, env, expected=0):
    started = time.monotonic()
    result = subprocess.run([str(x) for x in args], cwd=cwd, env=env, capture_output=True,
                            encoding="utf-8", errors="replace", timeout=180)
    assert result.returncode == expected, (args, result.returncode, result.stdout, result.stderr)
    return result, round((time.monotonic() - started) * 1000, 3)


def diff(cli, directory, module, symbol, env, expected=0):
    args = [cli, "diff", directory / "project", "--image", directory / "loop.exe",
            "--rebuilt-object", directory / (module + ".obj"), "--module", module,
            "--symbol", symbol, "--format", "json", "--fail-under", "100"]
    before = verifier.project_digest(directory / "project")
    result, elapsed = command(args, directory, env, expected)
    assert verifier.project_digest(directory / "project") == before, "Read-only diff changed mapping metadata"
    value = json.loads(result.stdout)
    return {"elapsed_ms": elapsed, "exit_code": expected, "report": value}


def rename(cli, directory, identity, name, env, label):
    project = directory / "project"
    request = directory / (label + ".toml")
    request.write_text('schema_version = 1\ndescription = ' + json.dumps(label) +
                       '\nbase_digest = ' + json.dumps(verifier.project_digest(project)) +
                       '\n[[edit]]\nop = "symbol"\nid = ' + json.dumps(identity) +
                       '\nname = ' + json.dumps(name) + '\n', encoding="utf-8", newline="\n")
    command([cli, "edit", project, "--changes", request, "--image", directory / "loop.exe"], directory, env)


def run(args):
    directory = args.work_dir.resolve()
    directory.mkdir(parents=True, exist_ok=False)
    paths = {"compiler": args.compiler.resolve(), "linker": args.linker.resolve(), "cli": args.cli.resolve()}
    if args.incremental_driver:
        paths["incremental_driver"] = args.incremental_driver.resolve()
    if args.comparison_driver:
        paths["comparison_driver"] = args.comparison_driver.resolve()
        paths["objdiff"] = args.objdiff.resolve()
    assert all(path.is_file() for path in paths.values()), "Missing explicitly selected tool"
    env = environment([paths["compiler"].parent, *[p.resolve() for p in args.bin_dir]])
    sources = {name: (ROOT / "tests/fixtures/diff-coff-storage/switch.c" if name == "switch"
                      else FIXTURE / (name + ".c")) for name in SOURCE_NAMES}
    report = {"schema": 1, "profile": "msvc6", "collector_sha256": sha(Path(__file__)),
              "profile_guard_sha256": hashlib.sha256(PROFILE_CHECK.encode("ascii")).hexdigest(),
              "tools": {name: {"path": str(path), "sha256": sha(path)} for name, path in paths.items()},
              "sources": {name: sha(path) for name, path in sources.items()}, "variants": {}}
    for variant, flag in (("o2", "/O2"), ("od", "/Od")):
        out = directory / variant
        out.mkdir()
        (out / "compiler-profile.c").write_text(PROFILE_CHECK, encoding="ascii", newline="\n")
        commands = [build_command([paths["compiler"], *COMMON, flag, "/Focompiler-profile.obj", "compiler-profile.c"],
                                  out, env, out / "compiler-profile.txt")]
        objects = []
        for name, source in sources.items():
            (out / (name + ".c")).write_bytes(source.read_bytes())
            commands.append(build_command([paths["compiler"], *COMMON, flag, "/Fo" + name + ".obj", name + ".c"],
                                          out, env, out / (name + "-compile.txt")))
            objects.append(out / (name + ".obj"))
        commands.append(build_command([paths["linker"], *LINK, "/map:loop.map", "/out:loop.exe",
                                       *[p.name for p in objects]], out, env, out / "link.txt"))
        facts = derive_ground_truth.derive(out / "loop.exe", out / "loop.map", objects,
                                          out / "project", "VC6 diff-loop acceptance " + variant)
        manifest = out / "project/project.toml"
        text = manifest.read_text(encoding="utf-8")
        manifest.write_text(text + '\n[toolchain]\ncompiler = "msvc6"\n',
                            encoding="utf-8", newline="\n")
        command([paths["cli"], "check", out / "project", "--image", out / "loop.exe"], out, env)
        baseline = verifier.project_digest(out / "project")
        artifact_hashes = {path.name: sha(path) for path in [out / "loop.exe", out / "loop.map", *objects]}
        cases = [("math", "_scaled"), ("math", "_read_storage"), ("math", "_accumulate"), ("entry", "_entry"),
                 *[("arms", "_arm" + str(n)) for n in range(6)], ("data", "_bss_value")]
        comparisons = {}
        for module, symbol in cases:
            outcome = diff(paths["cli"], out, module, symbol, env)
            value = outcome["report"]
            assert value["complete"] and value["extent_confirmed"] and value["placement_matches"]
            assert value["strict_percent"] == 100 and value["code_only_percent"] == 100
            if module != "data":
                assert any("COMDAT" in note for note in value["annotations"]), value
            comparisons[symbol] = outcome
        # These remain explicit missing capabilities, never folded into the passing count.
        data = diff(paths["cli"], out, "data", "_g_data", env, 3)
        assert data["report"]["complete"] and not data["report"]["extent_confirmed"]
        switch = diff(paths["cli"], out, "switch", "_dispatch", env, 3)
        assert not switch["report"]["complete"], "Unreviewed original inline storage became complete"
        known_incomplete = {"data_extent": data, "unreviewed_original_switch_storage": switch}
        symbols = list(verifier.rows_at(out / "project", "symbols", True))
        identity = next(row["id"] for row in symbols if row["name"] == "_g_data")
        rename(paths["cli"], out, identity, "_mapping_mistake", env, "Introduce mapping-name error")
        wrong = diff(paths["cli"], out, "math", "_scaled", env, 3)
        assert wrong["report"]["strict_percent"] < 100, "Mapping-name error was not visible"
        rename(paths["cli"], out, identity, "_g_data", env, "Repair mapping-name error")
        repaired = diff(paths["cli"], out, "math", "_scaled", env)
        assert repaired["report"] == comparisons["_scaled"]["report"], "Saved repair did not restore the exact diff"
        assert verifier.project_digest(out / "project") == baseline, "Repair changed unrelated mapping bytes"
        incremental = {"status": "not run"}
        if "incremental_driver" in paths:
            result, elapsed = command([paths["incremental_driver"], "--project", out / "project", "--image", out / "loop.exe",
                                       "--object", out / "math.obj", "--symbol", "_scaled"], out, env)
            incremental = {"status": "passed", "elapsed_ms": elapsed, "report": json.loads(result.stdout)}
            assert incremental["report"]["native_phase_materializations"] == 0
            assert verifier.project_digest(out / "project") == baseline, "Parity driver changed saved metadata"
        verification = {}
        for module in SOURCE_NAMES:
            package = out / ("package-" + module)
            command([paths["cli"], "export", out / "project", "--image", out / "loop.exe",
                     "--module", module, "--out", package], out, env)
            result, _ = command([sys.executable, "-B", ROOT / "tools/verify_export.py", "--project", out / "project",
                                 "--image", out / "loop.exe", "--module", module, "--export", package], out, env)
            verification[module] = result.stdout
        reference = {"status": "not run"}
        if "comparison_driver" in paths:
            reference = {"status": "passed", "comparisons": {}}
            for module, symbol in cases:
                if module == "data":
                    continue  # The reference row gate covers code, not BSS geometry.
                result, elapsed = command([paths["comparison_driver"], "--objdiff", paths["objdiff"],
                    "--target", out / ("package-" + module) / "objects" / (module + ".obj"),
                    "--base", out / (module + ".obj"), "--symbol", symbol, "--expect", "equal",
                    "--work-dir", out / ("objdiff-" + symbol)], out, env)
                value = json.loads(result.stdout)
                assert value["passed"] and value["reference_executed"]
                reference["comparisons"][symbol] = {"elapsed_ms": elapsed, "report": value}
            result, _ = command([paths["comparison_driver"], "--objdiff", paths["objdiff"],
                "--target", out / "package-math/objects/math.obj", "--base", out / "math.obj",
                "--symbol", "_scaled", "--expect", "different", "--work-dir", out / "objdiff-negative-verdict"],
                out, env, expected=1)
            negative = json.loads(result.stdout)
            assert not negative["passed"] and negative["native_percent"] == negative["reference_percent"] == 100
            reference["negative_controls"] = {"equal_as_different": negative}
        assert artifact_hashes == {path.name: sha(path) for path in [out / "loop.exe", out / "loop.map", *objects]}, "Diff/edit/export changed compiler artifacts"
        report["variants"][variant] = {"commands": commands, "derivation": facts, "comparisons": comparisons,
            "known_incomplete": known_incomplete, "mapping_error": wrong, "repair": repaired,
            "independent_verification": verification, "artifact_hashes": artifact_hashes, "incremental": incremental, "objdiff": reference}
        (directory / "results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
        parity = ("; " + str(incremental["report"]["checks"]) + " retained/full checks") if incremental["status"] == "passed" else ""
        parity += ("; " + str(len(reference["comparisons"])) + " objdiff comparisons") if reference["status"] == "passed" else ""
        if reference["status"] == "passed":
            policies = [name for name, item in reference["comparisons"].items() if item["report"]["policy_difference"] != "none"]
            reference["categorized_policy_differences"] = policies
            parity += "; " + str(len(policies)) + " categorized extent-policy differences"
        # Persist the final summary as well as every raw score and row verdict.
        (directory / "results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(variant + ": " + str(len(cases)) + " complete scopes, mapping-name error/repair, 5 independently verified units; 2 capabilities still incomplete" + parity, flush=True)
    print("Saved VC6 diff-loop subset passed. Full live/incremental acceptance and the recorded missing capabilities remain unproved.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("compiler", "linker", "cli", "work-dir"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, action="append", default=[])
    parser.add_argument("--incremental-driver", type=Path, help="Optional diffzilla_diff_incremental_tests executable for retained/full input parity.")
    parser.add_argument("--comparison-driver", type=Path, help="Optional diffzilla_diff_objdiff_compare executable; requires --objdiff.")
    parser.add_argument("--objdiff", type=Path, help="Explicit trusted objdiff 3.8.3 executable; requires --comparison-driver.")
    args = parser.parse_args()
    if bool(args.comparison_driver) != bool(args.objdiff):
        parser.error("--comparison-driver and --objdiff must be supplied together")
    run(args)


if __name__ == "__main__":
    main()
