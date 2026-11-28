"""Exercise saved/live weak projection through public CLI sources; never execute fixture images."""
import argparse
import csv
import json
from pathlib import Path
import struct
import subprocess
import tempfile


def run(command, expected=0):
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True, encoding="utf-8")
    assert result.returncode == expected, (command, result.returncode, result.stdout, result.stderr)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-live-weak-cli-") as temporary:
        root = Path(temporary)
        fixtures = root / "fixtures"
        run([args.driver.resolve(), "--emit-fixtures", fixtures])
        originals = {p: p.read_bytes() for p in fixtures.rglob("*") if p.is_file()}
        cases = (
            ("plain", "unit", "entry"), ("unused", "unit", "entry"), ("negative", "unit", "entry"),
            ("fixed", "unit", "entry"), ("folded", "unit-a", "caller-a-copy"),
            ("folded", "unit-b", "caller-b-copy"), ("folded", "unit-a", "incoming"),
            ("storage", "module", "function"),
        )
        policy = {"version": 3, "resolver_contracts": True, "link_resolution": False, "native_projections": True}
        for case, unit, symbol in cases:
            project = fixtures / case / "project"
            image = fixtures / case / "original.exe"
            packet = fixtures / case / "package"
            units = [row for table in sorted(packet.glob("units*.csv"))
                     for row in csv.DictReader(table.read_text(encoding="utf-8").splitlines())]
            obj = packet / next(row["object_path"] for row in units if row["id"] == unit)
            command = [args.cli.resolve(), "diff", project, "--image", image, "--unit", unit, "--symbol", symbol,
                       "--rebuilt-object", obj, "--format", "json", "--fail-under", "100"]
            result = json.loads(run(command).stdout)
            assert result["source"] == "saved" and result["complete"] and result["strict_percent"] == 100, result
            assert result["weak_reference_rules"] == policy
            if case in ("plain", "negative", "folded"):
                assert any("weak ->" in (row["target"] or "") for row in result["rows"]), result
            if case == "negative":
                assert any("- 0x4" in (row["target"] or "") or "-0x4" in (row["target"] or "")
                           or "- 4" in (row["target"] or "") for row in result["rows"]), result
        project = fixtures / "plain/project"
        image = fixtures / "plain/original.exe"
        obj = fixtures / "plain/package/objects/unit.obj"
        report = json.loads(run([args.cli.resolve(), "diff", project, "--image", image, "--unit", "unit",
                                 "--rebuilt-object", obj, "--format", "json"]).stdout)
        assert report["settings"]["weak_reference_rules"] == policy
        assert report["summary"]["strict_percent"] == 100, report["summary"]
        changed = bytearray(obj.read_bytes())
        table, count = struct.unpack_from("<II", changed, 8)
        index = 0
        while index < count:
            record = table + index * 18
            if changed[record + 16] == 105:
                struct.pack_into("<I", changed, record + 22, 3)
                break
            index += 1 + changed[record + 17]
        else:
            raise AssertionError("Missing raw weak control")
        changed_path = root / "search3.obj"
        changed_path.write_bytes(changed)
        command = [args.cli.resolve(), "diff", project, "--image", image, "--unit", "unit", "--symbol", "entry",
                   "--rebuilt-object", changed_path, "--format", "json", "--fail-under", "100"]
        difference = json.loads(run(command, 3).stdout)
        assert difference["complete"] and difference["strict_percent"] < 100 and difference["code_only_percent"] < 100
        assert any("search 3" in (row["base"] or "") for row in difference["rows"])
        assert all(p.read_bytes() == content for p, content in originals.items()), "Read-only comparison changed its inputs"
    print("Saved weak projection: eight CLI selections, aggregate policy, changed search and unchanged-input controls passed")


if __name__ == "__main__":
    main()
