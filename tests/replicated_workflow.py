"""Check replicated mapping storage and refusal independently; never execute generated images."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib

def run(command, success=True):
    result = subprocess.run(list(map(str, command)), capture_output=True, text=True, encoding="utf-8", timeout=150)
    assert success is None or (result.returncode == 0) == success, (command, result.returncode, result.stdout, result.stderr)
    return result

def family(project, pattern):
    return [r for p in sorted(project.glob(pattern))
            for r in csv.DictReader(io.StringIO(p.read_text(encoding="utf-8")))]

def originals(project):
    return {p.relative_to(project).as_posix(): p.read_bytes()
            for p in project.rglob("*") if p.is_file() and ".local" not in p.relative_to(project).parts}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    driver, cli = args.driver.resolve(), args.cli.resolve()
    with tempfile.TemporaryDirectory(prefix="diffzilla-replicated-format-") as directory:
        root = Path(directory) / "case"
        run([driver, "--work-dir", root])
        project = root / "project"
        before = originals(project)
        manifest = tomllib.loads((project / "project.toml").read_text(encoding="utf-8"))
        assert manifest["format"] == "diffzilla-project" and "required_features" not in manifest, manifest
        evidence = {r["id"]: r for r in family(project, "evidence/*.csv")}
        group = evidence["replicas"]
        assert group["kind"] == "replicated-definition-v1" and group["entity"] == "data-a-symbol"
        gd = json.loads(group["detail"])
        assert gd == {"version": 1, "linkage": "?ExternalValue@@3NB", "home": "copy-a",
                      "policy": "single", "verification_digest": ""}
        copies = [evidence[c] for c in ("copy-a", "copy-b")]
        assert [r["entity"] for r in copies] == ["data-a-symbol", "data-b-symbol"]
        assert [json.loads(r["detail"])["unit"] for r in copies] == ["unit", "other"]
        symbols = {r["id"]: r for r in family(project, "symbols/*.csv")}
        assert symbols["data-a-symbol"]["name"] == "_value$S184", symbols
        assert symbols["data-b-symbol"]["name"] == "_value"
        assert symbols["data-b-symbol"]["size"] == "", "Unknown extent inferred from section tail"
        refs = family(project, "relocs/*.csv")
        slot = next(r for r in refs if r["id"] == "slot")
        assert slot["target"] == "entry" and int(slot["addend"], 0) == 0
        roles = {r["id"]: json.loads(r["detail"]) for r in evidence.values() if r["kind"] == "replicated-role-v1"}
        assert roles["slot-a"]["parent"] == "init-a" and roles["slot-a"]["entity_kind"] == "reference"
        sources = {r["id"]: r for r in family(project, "sources*.csv")}
        assert sources[group["source"]]["sha256"] == hashlib.sha256(b"replicated declarations").hexdigest()
        assert group["record"] == "1"
        for mode in ("physical", "unfolded"):
            destination = root / ("cli-export-" + mode)
            # A recorded group never stops an export: objects keep every copy in its real module (Model D, D25).
            result = run([cli, "export", project, "--image", root/"original.exe", "--all",
                          "--mode", mode, "--out", destination], None)
            assert result.returncode in (0, 3) and (destination / "export.toml").exists(), result
            assert "replicated-export-unavailable" not in result.stdout + result.stderr, result
        # Recorded groups with no adopted policy group nothing (Model D, D18): the copies compare as recorded.
        result = run([cli, "diff", project, "--image", root/"original.exe", "--rebuilt-object", root/"rebuilt.obj",
                      "--format", "json", "--symbol", "data-a-symbol"], None)
        output = result.stdout + result.stderr
        assert "replicated-diff-unavailable" not in output and "replicated-copy-omitted" not in output, output
        # Features come from the records: a stored feature table and an unknown record version both fail closed.
        for case in ("stored-feature", "version"):
            bad = root / case
            shutil.copytree(project, bad, ignore=shutil.ignore_patterns(".local"))
            if case == "stored-feature":
                path = bad / "project.toml"
                path.write_text(path.read_text(encoding="utf-8") + "\n[required_features]\nreplicated-definitions = 1\n",
                                encoding="utf-8", newline="\n")
            else:
                path = next(p for p in (bad / "evidence").glob("*.csv") if "replicated-definition-v1" in p.read_text(encoding="utf-8"))
                path.write_text(path.read_text(encoding="utf-8").replace("replicated-definition-v1", "replicated-definition-v4"),
                                encoding="utf-8", newline="\n")
            result = run([cli, "check", bad], False)
            assert ("required_features" if case == "stored-feature" else "replicated") in result.stdout + result.stderr, result
        assert originals(project) == before, "Read-only/refused checks changed mapping files"
    print("Replicated native storage: exact names/units/home/slot, unknown extent, version gates and exports passed")

if __name__ == "__main__":
    main()
