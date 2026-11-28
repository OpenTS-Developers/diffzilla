"""Saved emission inputs agree with independently verified unfolded exports."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-emission-cli-") as directory:
        root = Path(directory)
        subprocess.run([str(args.driver.resolve()), "--emit-fixture", str(root)], check=True, timeout=60)
        project = root / "emission-project"
        before = {p.relative_to(project).as_posix(): p.read_bytes() for p in project.rglob("*") if p.is_file() and ".local" not in p.parts}
        for identity, member, unit, name in (("copy-a", "member-a", "unit-a", "_A"),
                ("copy-a-other", "member-a", "unit-b", "_A"), ("copy-b", "member-b", "unit-b", "_B")):
            result = subprocess.run([str(args.cli.resolve()), "diff", str(project), "--image", str(root / "original.exe"),
                "--symbol", identity, "--format", "json", "--fail-under", "100"],
                capture_output=True, text=True, encoding="utf-8", timeout=60)
            assert result.returncode == 0, (result.stdout, result.stderr)
            value = json.loads(result.stdout)
            assert value["symbol_id"] == "entry" and value["emission_id"] == identity
            assert value["member_id"] == member and value["unit_id"] == unit
            assert value["target_name"] == value["base_name"] == name
            assert value["complete"] and value["extent_confirmed"] and value["strict_percent"] == 100
            command = [str(args.cli.resolve()), "diff", str(project), "--image", str(root / "original.exe"),
                "--symbol", identity, "--unit", unit, "--format", "json", "--fail-under", "100"]
            explicit = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=60)
            assert explicit.returncode == 0, (explicit.stdout, explicit.stderr)
            assert json.loads(explicit.stdout)["unit_id"] == unit
            command[command.index("--unit") + 1] = "unit-b" if unit == "unit-a" else "unit-a"
            wrong = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=60)
            assert wrong.returncode == 1 and "another comparison unit" in wrong.stderr, (wrong.stdout, wrong.stderr)
        for unit in ("unit-a", "unit-b"):
            subprocess.run([sys.executable, "-B", str(ROOT / "tools/verify_export.py"), "--project", str(project),
                "--export", str(root / "emission-package"), "--image", str(root / "original.exe"), "--module", unit],
                check=True, capture_output=True, text=True, encoding="utf-8", timeout=60)
        after = {p.relative_to(project).as_posix(): p.read_bytes() for p in project.rglob("*") if p.is_file() and ".local" not in p.parts}
        assert before == after, "Emission comparison changed canonical mapping metadata"
    with tempfile.TemporaryDirectory(prefix="diffzilla-routing-cli-") as directory:
        root = Path(directory)
        subprocess.run([str(args.driver.resolve()), "--emit-routing-fixture", str(root)], check=True, timeout=60)
        project = root / "routing-project"
        for body in ("caller", "target", "branch", "load"):
            for side in ("a", "b"):
                identity = f"{body}-{side}-copy"
                result = subprocess.run([str(args.cli.resolve()), "diff", str(project), "--image", str(root / "routing.exe"),
                    "--symbol", identity, "--format", "json", "--fail-under", "100"],
                    capture_output=True, text=True, encoding="utf-8", timeout=60)
                assert result.returncode == 0, (identity, result.stdout, result.stderr)
                value = json.loads(result.stdout)
                assert value["complete"] and value["strict_percent"] == 100 and not value["criteria"]["relax_externals"]
        for identity, confirmed in (("incoming", True), ("data-symbol", False)):
            command = [str(args.cli.resolve()), "diff", str(project), "--image", str(root / "routing.exe"),
                "--symbol", identity, "--format", "json"]
            result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=60)
            assert result.returncode == 0, (identity, result.stdout, result.stderr)
            value = json.loads(result.stdout)
            assert value["complete"] and value["strict_percent"] == 100 and value["extent_confirmed"] == confirmed
            assert value["unit_id"] == "unit-a" and value["member_id"] == value["emission_id"] == ""
            gated = subprocess.run(command + ["--fail-under", "100"], capture_output=True, text=True, encoding="utf-8", timeout=60)
            assert gated.returncode == (0 if confirmed else 3), (gated.stdout, gated.stderr)
        for unit in ("unit-a", "unit-b"):
            subprocess.run([sys.executable, "-B", str(ROOT / "tools/verify_export.py"), "--project", str(project),
                "--export", str(root / "routing-package"), "--image", str(root / "routing.exe"), "--module", unit],
                check=True, capture_output=True, text=True, encoding="utf-8", timeout=60)
    print("diff_emission_workflow: passed")


if __name__ == "__main__":
    main()
