"""Exercise resolver-contract report gates through the real CLI. Never execute fixtures."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def run(command, expected=0):
    result = subprocess.run([str(value) for value in command], capture_output=True, text=True, timeout=120)
    if result.returncode != expected:
        raise AssertionError(f"{result.returncode} != {expected}: {result.stdout}\\n{result.stderr}")
    return result


def files(root):
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob("*") if p.is_file()}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", required=True)
    parser.add_argument("--cli", required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-weak-report-cli-") as directory:
        root = Path(directory) / "fixture"
        run([args.driver, "--emit-fixture", root])
        before = files(root / "weak-project")
        packet_before = files(root / "packet")
        image_before = hashlib.sha256((root / "original.exe").read_bytes()).hexdigest()
        for source in ("saved", "package"):
            command = [args.cli, "diff", root / "weak-project"] if source == "saved" else [
                args.cli, "diff", "-", "--target", "package:" + str(root / "packet")]
            command += ["--unit", "unit", "--format", "json"]
            if source == "saved":
                command += ["--image", root / "original.exe"]
            for object_name, expected, state in (("weak.obj", 0, "matched"),
                                                 ("rebuilt.obj", 3, "target_only"),
                                                 ("wrong.obj", 3, "different")):
                output = root / f"{source}-{object_name}.json"
                report = json.loads(run(command + ["--rebuilt-object", root / object_name,
                    "--fail-under", "100", "--report", output], expected).stdout)
                assert json.loads(output.read_text(encoding="utf-8")) == report
                assert report["schema_version"] == 5
                assert report["summary"]["strict_percent"] == 100
                assert report["summary"]["logical_symbols"] == 1 and report["summary"]["denominator"] == 6
                assert report["weak_declarations"][state] == 1
                assert report["gate"]["passed"] == (expected == 0)
                assert report["comparison_complete"] == (expected == 0)
                assert not report["settings"]["weak_declaration_rules"]["link_resolution"]
                assert not report["settings"]["weak_declaration_rules"]["masks_apply"]
            inspected = json.loads(run(command + ["--rebuilt-object", root / "wrong.obj"]).stdout)
            assert not inspected["threshold_ready"]  # inspection is permitted without a gate
        assert before == files(root / "weak-project")
        assert packet_before == files(root / "packet")
        assert image_before == hashlib.sha256((root / "original.exe").read_bytes()).hexdigest()
    print("diff_weak_report_workflow: passed")


if __name__ == "__main__":
    main()
