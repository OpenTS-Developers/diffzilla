"""Explicit VC6 linked-executable (Mode C) acceptance over synthetic sources.

Builds the freestanding diff-loop sources with a developer-supplied VC6
compiler and linker, links an original executable, then compares it with:

* an identical relink (only the link timestamp may differ),
* a relink with one object rebuilt at a different optimization level.

All outputs stay under a new work directory. Generated executables are read as
data and never run. Normal CTest does not require VC6.
"""
import argparse
import json
from pathlib import Path
import subprocess
import time

import derive_ground_truth
from probe_diff_toolchain import environment, run as build_command

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/diff-loop"
SOURCE_NAMES = ("entry", "math", "data", "arms", "switch")
COMMON = ("/nologo", "/c", "/X", "/W3", "/TC", "/Gy", "/Zl")
LINK = ("/nologo", "/nodefaultlib", "/entry:entry", "/subsystem:console", "/fixed",
        "/base:0x400000", "/incremental:no", "/opt:noref", "/opt:noicf")
PROFILE_CHECK = """#if !defined(_MSC_VER) || _MSC_VER != 1200
#error VC6 required: _MSC_VER must be 1200
#endif
int vc6_linked_acceptance_profile = _MSC_VER;
"""


def run(args, cwd, env, accepted=(0,)):
    result = subprocess.run([str(x) for x in args], cwd=cwd, env=env, capture_output=True,
                            encoding="utf-8", errors="replace", timeout=180)
    assert result.returncode in accepted, (args, result.returncode, result.stdout, result.stderr)
    return result


def build(paths, env, out, flags):
    """Compiles every source with its flag and links out/loop.exe with a map."""
    out.mkdir()
    (out / "profile.c").write_text(PROFILE_CHECK, encoding="ascii", newline="\n")
    build_command([paths["compiler"], *COMMON, "/Foprofile.obj", "profile.c"], out, env, out / "profile.txt")
    objects = []
    for name in SOURCE_NAMES:
        source = ROOT / "tests/fixtures/diff-coff-storage/switch.c" if name == "switch" else FIXTURE / (name + ".c")
        (out / (name + ".c")).write_bytes(source.read_bytes())
        build_command([paths["compiler"], *COMMON, flags.get(name, "/O2"), "/Fo" + name + ".obj", name + ".c"],
                      out, env, out / (name + "-compile.txt"))
        objects.append(out / (name + ".obj"))
    build_command([paths["linker"], *LINK, "/map:loop.map", "/out:loop.exe", *[p.name for p in objects]],
                  out, env, out / "link.txt")
    return objects


def linked(cli, original, rebuilt, env):
    """Raw comparison plus the mapped-definition collection over the rebuilt objects."""
    manifest = {"schema": "diffzilla.link-inputs", "schema_version": 1,
                "inputs": [{"id": name, "unit": "module-" + name, "map_object": name + ".obj", "path": name + ".obj"}
                           for name in SOURCE_NAMES]}
    (rebuilt / "inputs.json").write_text(json.dumps(manifest), encoding="utf-8", newline="\n")
    result = run([cli, "diff", original / "project", "--image", original / "loop.exe", "--mode", "linked",
                  "--rebuilt-exe", rebuilt / "loop.exe", "--map", rebuilt / "loop.map",
                  "--link-inputs", rebuilt / "inputs.json", "--all", "--format", "json"], original, env, (0, 1, 3))
    return json.loads(result.stdout)


def summary(report):
    """Different header fields and per-unit symbol states, for assertions and the log."""
    units = {}
    for unit in report["results"]["symbolic"]["units"]:
        effective = unit["effective_summary"]
        units[unit["id"]] = {"strict": effective["strict_percent"],
                             "states": {k: v for k, v in effective["states"].items() if v}}
    return {"raw_file_different_bytes": report["results"]["raw_file"]["different_bytes"],
            "header_fields": sorted(row["field"] for row in report["headers"]["rows"]), "units": units}


# The auto-derived mapping has no reviewed inline switch storage or data extents,
# so these units stay incomplete in every comparison (see verify_vc6_diff_loop.py).
KNOWN_INCOMPLETE = {"module-data": {"extent-unconfirmed": 1, "incomplete": 1}, "module-switch": {"incomplete": 1}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("compiler", "linker", "cli", "work-dir"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, action="append", default=[])
    args = parser.parse_args()
    directory = args.work_dir.resolve()
    directory.mkdir(parents=True, exist_ok=False)
    paths = {"compiler": args.compiler.resolve(), "linker": args.linker.resolve(), "cli": args.cli.resolve()}
    assert all(path.is_file() for path in paths.values()), "Missing explicitly selected tool"
    env = environment([paths["compiler"].parent, *[p.resolve() for p in args.bin_dir]])

    original = directory / "original"
    objects = build(paths, env, original, {})
    derive_ground_truth.derive(original / "loop.exe", original / "loop.map", objects, original / "project",
                               "VC6 linked acceptance")
    manifest = original / "project/project.toml"
    text = manifest.read_text(encoding="utf-8")
    manifest.write_text(text + '\n[toolchain]\ncompiler = "msvc6"\n',
                        encoding="utf-8", newline="\n")
    run([paths["cli"], "check", original / "project", "--image", original / "loop.exe"], original, env)

    time.sleep(1.1)  # A later link timestamp, so the header field must be the only difference.
    same = directory / "same"
    build(paths, env, same, {})
    changed = directory / "changed"
    build(paths, env, changed, {"math": "/Od"})

    results = {"same": linked(paths["cli"], original, same, env),
               "changed": linked(paths["cli"], original, changed, env)}
    (directory / "results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8", newline="\n")
    facts = {name: summary(report) for name, report in results.items()}
    print(json.dumps(facts, indent=2))

    same, changed = facts["same"], facts["changed"]
    assert same["header_fields"] == ["COFF.TimeDateStamp"], same["header_fields"]
    assert 1 <= same["raw_file_different_bytes"] <= 4, same
    for name in ("module-arms", "module-entry", "module-math"):
        assert same["units"][name]["strict"] == 100.0 and set(same["units"][name]["states"]) == {"exact"}, name
    for name, states in KNOWN_INCOMPLETE.items():
        assert same["units"][name]["states"] == states, (name, same["units"][name])
    # Only the rebuilt unit changes; the others keep their verdicts.
    assert changed["units"]["module-math"]["strict"] < 100 and "exact" not in changed["units"]["module-math"]["states"]
    for name in ("module-arms", "module-entry", *KNOWN_INCOMPLETE):
        assert changed["units"][name] == same["units"][name], name
    assert "COFF.TimeDateStamp" in changed["header_fields"]
    print("VC6 linked acceptance passed: an identical relink differs only in its timestamp and a rebuilt "
          "unit stays isolated to that unit. Switch storage and data extents remain incomplete.")

if __name__ == "__main__":
    main()
