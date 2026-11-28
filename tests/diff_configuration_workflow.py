"""Independently check package3 mapping provenance and settings exclusion."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("diff_export_verifier", ROOT / "tools" / "verify_export.py")
V = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-diff-provenance-") as temp:
        work = Path(temp) / "case"
        subprocess.run([str(args.driver.resolve()), "--work-dir", str(work)], check=True, timeout=60)
        project, package = work / "profile-project", work / "profile-package"
        command = [sys.executable, "-B", str(ROOT / "tools" / "verify_export.py"),
                   "--project", str(project), "--export", str(package), "--image", str(work / "original.exe"), "--module", "Unit"]
        def verify(expected):
            result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=60)
            assert (result.returncode == 0) == expected, (result.stdout, result.stderr)
        verify(True)
        manifest_path = package / "export.toml"
        original = manifest_path.read_bytes()
        manifest = tomllib.loads(original.decode("utf-8"))
        assert manifest["format"] == "diffzilla-package" and manifest["revision"] == 2
        assert manifest["mapping_digest"] == V.project_digest(project, mapping_only=True)
        old_full = V.project_digest(project)
        (project / "diff.toml").write_bytes((project / "diff.toml").read_bytes() + b"# comparison settings only\n")
        assert V.project_digest(project) != old_full
        assert V.project_digest(project, mapping_only=True) == manifest["mapping_digest"]
        verify(True)
        masks_path = project / "diff/masks.csv"
        masks_before = masks_path.read_bytes()
        masks_path.write_bytes(masks_before.replace(b"Synthetic expected difference", b"Edited review note"))
        assert V.project_digest(project, mapping_only=True) == manifest["mapping_digest"]
        verify(True)
        # Saved masks are resolved explicitly; raw measures and project bytes remain available.
        diff_command = [str(args.cli.resolve()), "diff", str(project), "--image", str(work / "original.exe"),
                        "--rebuilt-object", str(work / "rebuilt.obj"), "--symbol", "entry", "--format", "json", "--fail-under", "100"]
        diff = subprocess.run(diff_command, capture_output=True, text=True, encoding="utf-8", timeout=60)
        assert diff.returncode == 0, (diff.stdout, diff.stderr)
        observed = json.loads(diff.stdout)
        assert observed["complete"] and observed["mask_binding"]["enabled"]
        assert observed["masked_measures"]["target_masked_bytes"] == 1
        config_path = project / "diff.toml"
        config_path.write_bytes(config_path.read_bytes() + b"[masks]\nenabled=false\n")
        diff = subprocess.run(diff_command, capture_output=True, text=True, encoding="utf-8", timeout=60)
        assert diff.returncode == 0 and json.loads(diff.stdout)["complete"], (diff.stdout, diff.stderr)
        verify(True)
        profile = work / "suite-profile.toml"
        profile.write_text('schema_version=1\n[[module]]\nname="Unit"\nexpected="pass"\n', encoding="utf-8", newline="\n")
        subprocess.run([sys.executable, "-B", str(ROOT / "tools/verify_export_suite.py"), "--cli", str(args.cli.resolve()),
            "--project", str(project), "--image", str(work / "original.exe"), "--profile", str(profile),
            "--out", str(work / "suite")], check=True, timeout=60)
        suite = json.loads((work / "suite/suite.json").read_text(encoding="utf-8"))
        assert suite["project_digest"] == V.project_digest(project)
        assert suite["mapping_digest"] == manifest["mapping_digest"] and suite["status"] == "passed"
        def rehash(content):
            lines = content.splitlines(keepends=True)
            assert lines[-1].startswith(b"export_id = ")
            files = {p.relative_to(package).as_posix(): p.read_bytes() for p in package.rglob("*") if p.is_file()}
            files["export.toml"] = b"".join(lines[:-1]) + b'export_id = "placeholder"\n'
            digest = V.export_files_digest(files)
            manifest_path.write_bytes(b"".join(lines[:-1]) + f'export_id = "{digest}"\n'.encode("ascii"))
        head = b'format = "diffzilla-package"\nrevision = 2\n'
        assert original.startswith(head)
        for content in (original.replace(b"revision = 2\n", b"revision = 2.0\n", 1),
                        original.replace(b"revision = 2\n", b"revision = 3\n", 1),
                        original.replace(head, b'revision = 2\nformat = "diffzilla-package"\n', 1),
                        original.replace(head, head + b"mapping_identity_version = 2\n", 1),
                        original.replace(head, b"schema_version = 3\nmapping_identity_version = 2\n", 1)):
            rehash(content)
            verify(False)
        manifest_path.write_bytes(original)
        path = next((project / "symbols").glob("*.csv"))
        path.write_bytes(path.read_bytes().replace(b"Entry", b"WrongMappingName"))
        verify(False)
    print("diff_configuration_provenance: passed")


if __name__ == "__main__":
    main()
