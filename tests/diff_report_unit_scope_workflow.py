"""Per-unit report cache keys under mapping edits (plan 4.8).

Builds the reviewed two-module synthetic mapping, exports every module as the
rebuilt objects, and edits the mapping between project reports. After each
edit the report taken from the unit cache must equal a fresh report, and only
the units that read the edited rows may be recomputed. No PE is executed.
"""
import argparse
import json
from pathlib import Path
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from support.native_setup import prepare_workspace, rebind
from support.native_model import by_name, model


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-unit-scope-") as directory:
        root = Path(directory)
        runner = prepare_workspace(args.cli.resolve(), root / "mapping", "Reviewed")
        rebind(runner)
        package = root / "package"
        runner.export(runner.project, "--image", runner.image, "--all", "--out", package)
        objects = root / "objects"
        objects.mkdir()
        for path in package.rglob("*.obj"):
            shutil.copyfile(path, objects / path.name)
        cache = root / "cache"
        report = ["diff", runner.project, "--image", runner.image, "--all", "--rebuilt-root", objects,
                  "--format", "json"]

        def compare(expected_reused):
            fresh = runner.run(*report, expected={0, 3}).stdout
            cached = runner.run(*report, "--cache", cache, expected={0, 3})
            assert cached.stdout == fresh, "A unit taken from the cache differs from a fresh report"
            line = next((l for l in cached.stderr.splitlines() if "taken from the unit cache" in l), "")
            # A mapping seen before is taken whole from the report cache.
            whole = "Native report reused from the cache" in cached.stderr
            reused = len(json.loads(fresh)["units"]) if whole else int(line.rsplit(":", 1)[1]) if line else 0
            assert reused == expected_reused, (expected_reused, cached.stderr)
            return json.loads(fresh)

        first = compare(0)
        units = {row["name"]: row for row in first["units"]}
        assert {"Workshop", "Storage"} <= set(units) and first["summary"]["strict_percent"] == 100, first["summary"]
        # Every unit is cached, including one with no object to compare.
        built = len(first["units"])
        assert built >= 3, first["units"]
        symbols = model(runner.project)["symbols"]
        symbol = lambda name: by_name(symbols, name)["id"]

        # A display name of Storage's unreferenced data: only Storage reads it.
        runner.edit([{"op": "symbol", "id": symbol("_demo_magic"), "display_name": "Magic word"}], "Name magic")
        compare(built - 1)
        # Renaming a Storage symbol that no other object uses: Workshop is unaffected.
        runner.edit([{"op": "symbol", "id": symbol("_demo_bss"), "name": "_demo_bss_renamed"}], "Rename bss")
        renamed = compare(built - 1)
        assert renamed["summary"]["strict_percent"] < 100, "The renamed definition still paired"
        # Workshop's helper is named by Storage's object (a data pointer) and read by
        # Storage's reference target: both units are recomputed, and agree with a
        # fresh report.
        runner.edit([{"op": "symbol", "id": symbol("_demo_helper"), "name": "_demo_helper_renamed"}],
                    "Rename helper")
        compare(built - 2)
        # Restoring the names returns to a mapping already reported.
        runner.edit([{"op": "symbol", "id": symbol("_demo_helper"), "name": "_demo_helper"},
                     {"op": "symbol", "id": symbol("_demo_bss"), "name": "_demo_bss"}], "Restore names")
        restored = compare(built)
        assert restored["summary"] == first["summary"], restored["summary"]
        # Only the name check sees this one: an unreferenced Storage symbol takes the
        # name Workshop's object defines, so Workshop's rows are unchanged but its
        # name now resolves to two mapped symbols.
        runner.edit([{"op": "symbol", "id": symbol("_demo_magic"), "name": "_demo_helper"}], "Duplicate a name")
        compare(built - 2)
        runner.edit([{"op": "symbol", "id": symbol("_demo_magic"), "name": "_demo_magic"}], "Restore magic")
        compare(built)
        # A reference decision in Workshop: Storage keeps its cached unit.
        main_reference = next(row for row in model(runner.project)["relocs"] if row["state"] == "accepted"
                              and int(row["source"], 16) < 0x1100)
        manifest = runner.project / "project.toml"
        unmarked = manifest.read_bytes()
        runner.edit([{"op": "relocation", "id": main_reference["id"], "target": ""}], "Leave one relocation without a target")
        assert manifest.read_bytes() == unmarked.replace(
            b"revision = 2\n", b"revision = 2\nrelocation_targets_version = 1\n", 1
        ), "The relocation edit must add only the version key to the manifest"
        compare(built - 1)
    print("unit-scoped report cache: cached reports equal fresh reports across edits")


if __name__ == "__main__":
    main()
