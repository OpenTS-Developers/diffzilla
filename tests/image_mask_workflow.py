"""Mode B listed masks: real CLI output, provenance and unchanged saved inputs."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--driver", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-image-mask-cli-") as temporary:
        root = Path(temporary) / "case"
        subprocess.run([str(args.driver), "--emit-fixture", str(root)], check=True, capture_output=True)
        project = root / "project"
        inputs = [p for p in root.rglob("*") if p.is_file()]
        before = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}
        command = [str(args.cli), "diff", str(project), "--image", str(root / "original.exe"),
                   "--mode", "image", "--rebuilt-object", str(root / "rebuilt.obj")]
        def call(*extra, code=0):
            result = subprocess.run([*command, *extra], capture_output=True, text=True, encoding="utf-8")
            assert result.returncode == code, (result.returncode, result.stdout, result.stderr)
            return result.stdout
        enabled = json.loads(call("--input-unit", "unit", "--format", "json"))
        row = next(r for r in enabled["symbols"] if r["name"] == "Entry")
        assert row["strict_percent"] < 100 and row["effective_strict_percent"] == 100, row
        assert row["state"] == "differing" and row["effective_state"] == "masked-match", row
        assert enabled["summary"]["matched"] == 0 and enabled["masking"]["resolved_own_target_bytes"] == 1
        assert enabled["masking"]["definitions"][0]["note"] == "Reviewed synthetic mismatch"
        disabled = json.loads(call("--input-unit", "unit", "--masks", "off", "--format", "json", code=3))
        off = next(r for r in disabled["symbols"] if r["name"] == "Entry")
        assert off["effective_strict_percent"] == off["strict_percent"] < 100
        assert enabled["overview"] == disabled["overview"] and enabled["project"] == disabled["project"]
        assert enabled["settings_sha256"] != disabled["settings_sha256"]
        assert enabled["coverage_version"] == 1 and enabled["capabilities"]["effective_image_overview"]
        assert enabled["summary"]["effective_overview_bytes"]["excluded"] == 1
        assert enabled["summary"]["effective_overview_bytes"]["matching"] == 5
        assert disabled["summary"]["effective_overview_bytes"]["excluded"] == 0
        assert sum(enabled["summary"]["overview_bytes"].values()) == sum(enabled["summary"]["effective_overview_bytes"].values())
        assert all(r["state"] in {"matching", "differing", "excluded", "mapped", "unmapped"} for r in enabled["effective_overview"])
        unbound = json.loads(call("--format", "json", code=3))  # The mask needs its unit, so Entry differs.
        assert unbound["masking"]["resolved_own_target_bytes"] == 0
        text = call("--input-unit", "unit")
        assert "raw strict" in text and "effective strict" in text and "raw states and overview retained" in text
        assert "raw code-only" in text and "effective code-only" in text and "Criteria:" in text
        definition = enabled["masking"]["definitions"][0]
        assert definition["note"] in text and ("listed " + definition["kind"] + ": 1 target / 0 rebuilt own bytes") in text
        call("--masks", "maybe", code=1)
        call("--mask-file", str(root / "not-admitted.csv"), code=2)
        output = root / "report.json"
        stdout = call("--input-unit", "unit", "--format", "json", "--report", str(output))
        assert output.read_bytes() == stdout.encode("utf-8")
        call("--input-unit", "unit", "--format", "json", "--report", str(output), code=1)
        assert all(hashlib.sha256(p.read_bytes()).hexdigest() == digest for p, digest in before.items())
    print("image_mask_workflow: passed")


if __name__ == "__main__":
    main()
