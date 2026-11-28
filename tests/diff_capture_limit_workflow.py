"""Large initialized data through the real CLI; generated PE/COFF are never executed."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()

    def run(command, expected=0):
        result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=90)
        assert result.returncode == expected, (command, result.returncode, result.stdout, result.stderr)
        return result

    with tempfile.TemporaryDirectory(prefix="diffzilla-capture-limits-") as temporary:
        root = Path(temporary) / "case"
        run([str(args.driver.resolve()), "--emit-large-fixture", str(root)])

        def hashes():
            return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in root.rglob("*") if p.is_file() and ".local" not in p.parts}

        before = hashes()
        extent = 1024 * 1024 + 0x100
        command = [str(args.cli.resolve()), "diff", str(root / "large-project"), "--image", str(root / "large-original.exe"),
                   "--unit", "unit", "--rebuilt-object", str(root / "large.obj"), "--row-limit", "0", "--format", "json"]
        report = json.loads(run(command).stdout)
        assert report["settings"]["original_capture_limits"] == {"initialized_bytes": 64 * 1024 * 1024, "reference_fields": 100000}
        assert report["summary"]["data"]["target_bytes"] == report["summary"]["denominator"] == extent
        assert report["summary"]["analysis_complete"] and report["summary"]["strict_percent"] == 100
        assert not report["threshold_ready"] and not report["summary"]["extent_confirmed"]
        assert report["summary"]["data"]["fully_matched_bytes"] == 0
        run(command + ["--fail-under", "100"], 3)
        single = json.loads(run(command + ["--symbol", "large"]).stdout)
        assert single["target_bytes"] == single["base_bytes"] == extent and single["strict_percent"] == 100
        assert single["data_statistics"]["equal_value_bytes"] == single["data_statistics"]["value_bytes"] == extent
        assert single["complete"] and not single["extent_confirmed"] and not single["rows"]
        assert single["original_capture_limits"] == report["settings"]["original_capture_limits"]
        run(command + ["--symbol", "large", "--fail-under", "100"], 3)
        known = command.copy()
        known[2] = str(root / "large-known-project")
        known[known.index("--rebuilt-object") + 1] = str(root / "large-known.obj")
        exact = json.loads(run(known + ["--fail-under", "100"]).stdout)
        assert exact["threshold_ready"] and exact["summary"]["fully_matched"]
        assert exact["summary"]["data"]["fully_matched_bytes"] == extent
        known_single = json.loads(run(known + ["--symbol", "large", "--fail-under", "100"]).stdout)
        assert known_single["complete"] and known_single["extent_confirmed"] and known_single["strict_percent"] == 100
        assert not known_single["rows"]
        text = known.copy()
        text[text.index("--format") + 1] = "text"
        assert "_Large" in run(text + ["--symbol", "large", "--fail-under", "100"]).stdout
        assert hashes() == before, "Batch capture changed canonical metadata or generated inputs"
    print("diff_capture_limit_workflow: passed")


if __name__ == "__main__":
    main()
