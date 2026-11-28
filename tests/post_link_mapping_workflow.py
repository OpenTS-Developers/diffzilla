"""Independent canonical evidence decoding and conservative CLI consumers."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import struct
import tempfile
import tomllib
import sys as _sys
_sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import project_format  # noqa: E402  (derived schema and features, as the tool reads them)


def run(command, success=True, code=None):
    result = subprocess.run(list(map(str, command)), capture_output=True, text=True,
                            encoding="utf-8", timeout=120)
    passed = result.returncode == code if code is not None else (result.returncode == 0) == success
    assert passed, (command, result.returncode, result.stdout[-800:], result.stderr[-800:])
    return result


def export(command):
    """Every module exported; bytes no module claims stay out of every object, so the export exits 3."""
    result = run(command, code=3)
    assert "Not complete:" in result.stdout and " blocked" not in result.stdout, result.stdout
    return result


def write_table(path, fields, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def reference_checks(cli, root, project):
    """The raw MOV immediate is 1; the authored compiler preimage is 2."""
    bound = root / "reference-project"
    shutil.copytree(project, bound, ignore=shutil.ignore_patterns(".local"))
    # Features are derived from records, so the absolute values below need no manifest edit.
    assert "required_features" not in (bound / "project.toml").read_text(encoding="utf-8")
    columns = ["id", "name", "display_name", "contribution", "rva", "binding", "kind", "size", "type", "catalog", "provenance", "absolute_value"]
    symbol = dict.fromkeys(columns, "")
    symbol.update(id="fixed-stamp", name="_stamp_value", binding="external", kind="data", absolute_value="0x2")
    path = bound / "symbols" / "idrange-00000000-100000000.csv"
    assert not path.exists()
    write_table(path, columns, [symbol])
    columns = ["id", "contribution", "source", "kind", "target", "addend", "observed_target", "state", "provenance", "observed_absolute_value"]
    reference = dict.fromkeys(columns, "")
    reference.update(id="stamp-reference", contribution="code", source="0x1001", kind="dir32", target="fixed-stamp",
                     addend="0", state="accepted", observed_absolute_value="0x1")
    path = bound / "relocs" / "00001000-00002000.csv"
    assert not path.exists()
    write_table(path, columns, [reference])
    command = [cli, "check", bound, "--image", root / "original.exe"]
    run([cli, "inspect", bound])
    run(command)
    reference["addend"] = "1"
    write_table(path, columns, [reference])
    mismatch = run(command, success=False)
    assert "post-link-reference-intent" in mismatch.stdout + mismatch.stderr
    reference.update(addend="0", observed_absolute_value="0x2")
    write_table(path, columns, [reference])
    stale = run(command, success=False)
    assert "observation-mismatch" in stale.stdout + stale.stderr
    reference["observed_absolute_value"] = "0x1"
    write_table(path, columns, [reference])
    for part in (bound / "evidence").glob("*.csv"):
        with part.open(encoding="utf-8", newline="") as stream:
            reader = csv.DictReader(stream)
            fields, rows = reader.fieldnames, list(reader)
        rows = [row for row in rows if row["kind"] != "post-link-preimage-v1"]
        for row in rows:
            if row["id"] == "stamp":
                detail = json.loads(row["detail"])
                detail["preimage_sha256"] = None
                row["detail"] = json.dumps(detail, separators=(",", ":"))
        write_table(part, fields, rows)
    missing = run(command, success=False)
    assert "post-link-preimage-unknown" in missing.stdout + missing.stderr
    reference["state"] = "rejected"
    write_table(path, columns, [reference])
    rejected = run(command, success=False)
    diagnostic = rejected.stdout + rejected.stderr
    assert "post-link-code-basis" in diagnostic
    assert "post-link-preimage-unknown" not in diagnostic and "post-link-reference-intent" not in diagnostic
    run([cli, "inspect", bound])


def rehash(package):
    manifest = package / "export.toml"
    content = manifest.read_bytes()
    prefix = content[:content.rfind(b"\n", 0, len(content) - 1) + 1]
    assert content[len(prefix):].startswith(b"export_id = ")
    digest = hashlib.sha256()
    for path in sorted(p for p in package.rglob("*") if p.is_file()):
        name = path.relative_to(package).as_posix().encode("utf-8")
        value = prefix if path == manifest else path.read_bytes()
        digest.update(struct.pack("<Q", len(name)) + name + struct.pack("<Q", len(value)) + value)
    manifest.write_bytes(prefix + b'export_id = "' + digest.hexdigest().encode("ascii") + b'"\n')


def package_checks(cli, root, project, destination):
    verifier = [sys.executable, "-B", Path(__file__).resolve().parents[1] / "tools/verify_export.py",
                "--project", project, "--image", root / "original.exe", "--module", "Unit"]
    command = [cli, "diff", "-", "--target", "package:" + str(destination), "--unit", "unit",
               "--symbol", "entry", "--rebuilt-object", root / "rebuilt.obj", "--format", "json"]
    # The rebuilt object differs from the compiler preimage (strict below 100), so each diff exits 3.
    result = json.loads(run(command + ["--image", root / "original.exe"], code=3).stdout)
    assert result["strict_percent"] < 100, result["strict_percent"]
    assert result["image_verified"] is True
    assert result["target_bytes_verified"] is False
    assert result["byte_basis"] == "compiler-preimage-v1"
    assert "Compiler-preimage package bytes" in json.dumps(result)
    rebuilt_root = root / "report-base"
    rebuilt_root.mkdir()
    shutil.copyfile(root / "rebuilt.obj", rebuilt_root / "unit.obj")
    aggregate = run([cli, "diff", "-", "--target", "package:" + str(destination), "--unit", "unit",
                     "--rebuilt-root", rebuilt_root, "--image", root / "original.exe", "--format", "json"], code=3)
    text = json.dumps(json.loads(aggregate.stdout))
    assert '"byte_basis": "compiler-preimage-v1"' in text and '"target_bytes_verified": false' in text
    oversized = root / "oversized-image.exe"
    with oversized.open("wb") as stream:
        stream.seek(128 * 1024 * 1024)
        stream.write(bytes([0]))
    oversized_command = verifier + ["--export", destination]
    oversized_command[oversized_command.index("--image") + 1] = oversized
    failed = run(oversized_command, success=False)
    assert "source image byte bound" in failed.stderr, failed.stderr
    for variant in ("missing-capture", "wrong-capture"):
        package = root / variant
        shutil.copytree(destination, package)
        manifest = package / "export.toml"
        lines = manifest.read_bytes().splitlines(keepends=True)
        updated = []
        for line in lines:
            if line.startswith(b"post_link_patch_set_sha256 = "):
                if variant == "missing-capture":
                    continue
                if variant == "wrong-capture":
                    line = b'post_link_patch_set_sha256 = "' + b"0" * 64 + b'"\n'
            updated.append(line)
        manifest.write_bytes(b"".join(updated))
        rehash(package)
        failed = run(verifier + ["--export", package], success=False)
        assert "Post-link verification" in failed.stderr, failed.stderr
        if variant == "missing-capture":
            # Without the key the package claims the raw-image basis; only the independent verifier can tell.
            plain_command = command.copy()
            plain_command[plain_command.index("--target") + 1] = "package:" + str(package)
            plain = json.loads(run(plain_command, code=3).stdout)
            assert plain["byte_basis"] == "raw-image" and plain["strict_percent"] < 100, plain
    # A package-only reader cannot derive historical bytes from its own hash.
    # The independent verifier must still catch a self-consistent raw-byte object.
    package = root / "raw-payload"
    shutil.copytree(destination, package)
    objects = list(package.rglob("*.obj"))
    assert len(objects) == 1
    raw = objects[0].read_bytes()
    body = b"\xb8\x02\x00\x00\x00\xc3"
    assert raw.count(body) == 1
    objects[0].write_bytes(raw.replace(body, b"\xb8\x01\x00\x00\x00\xc3"))
    old_hash = hashlib.sha256(raw).hexdigest()
    new_hash = hashlib.sha256(objects[0].read_bytes()).hexdigest()
    for path in package.glob("*.csv"):
        with path.open(encoding="utf-8", newline="") as stream:
            reader = csv.DictReader(stream)
            fields, rows = reader.fieldnames, list(reader)
        for row in rows:
            for key in ("sha256", "object_sha256"):
                if row.get(key) == old_hash:
                    row[key] = new_hash
        write_table(path, fields, rows)
    rehash(package)
    failed = run(verifier + ["--export", package], success=False)
    assert "Original non-relocation bytes preserved" in failed.stderr, failed.stderr


def compiler_fold_unicode_checks(cli, root):
    project = root / "unicode-fold-project"
    image = root / "bss/folds/original.exe"
    shutil.copytree(root / "bss/proof-changed-project", project, ignore=shutil.ignore_patterns(".local"))
    old = json.loads(run([cli, "fold-verify", project, "--group", "group", "--image", image]).stdout)
    changed = False
    for path in sorted((project / "evidence").glob("*.csv")):
        with path.open(encoding="utf-8", newline="") as stream:
            reader = csv.DictReader(stream)
            fields, rows = reader.fieldnames, list(reader)
        for row in rows:
            if row["kind"] == "post-link-patch-v1":
                detail = json.loads(row["detail"])
                detail["note"] += " \u2192"
                row["detail"] = json.dumps(detail, ensure_ascii=False, separators=(",", ":"))
                changed = True
        write_table(path, fields, rows)
    assert changed
    proof = json.loads(run([cli, "fold-verify", project, "--group", "group", "--image", image]).stdout)
    assert proof["valid"] and proof["byte_basis"] == "compiler-preimage-v1"
    assert proof["dependency_digest"] != old["dependency_digest"]
    assert proof["post_link_patch_set_sha256"] != old["post_link_patch_set_sha256"]
    run([cli, "fold-verify", project, "--group", "group", "--image", image,
         "--expected-digest", old["dependency_digest"]], success=False)
    run([cli, "fold-verify", project, "--group", "group", "--image", image,
         "--expected-digest", proof["dependency_digest"]])
    package = root / "unicode-fold-package"
    export([cli, "export", project, "--image", image, "--all", "--comparison-unit", "unit-a", "--out", package])
    run([sys.executable, "-B", Path(__file__).resolve().parents[1] / "tools/verify_export.py",
         "--project", project, "--image", image, "--export", package, "--module", "unit-a"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", required=True, type=Path)
    parser.add_argument("--cli", required=True, type=Path)
    parser.add_argument("--export-driver", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-post-link-storage-") as temporary:
        root = Path(temporary) / "case"
        run([args.driver, "--work-dir", root])
        export_root = root / "export-cases"
        run([args.export_driver, "--work-dir", export_root])
        for project_name, package_name, image_name in (
                ("code/compiler-project", "code/package", "code/original.exe"),
                ("references/dir-project", "references/dir-package", "references/original.exe"),
                ("references/rel-project", "references/rel-package", "references/relative.exe"),
                ("references/unpatched-project", "references/unpatched-package", "references/original.exe"),
                ("references/absolute-project", "references/absolute-package", "references/absolute/original.exe"),
                ("bss/compiler-project", "bss/compiler-package", "bss/original.exe")):
            run([sys.executable, "-B", Path(__file__).resolve().parents[1] / "tools/verify_export.py",
                 "--project", export_root / project_name, "--image", export_root / image_name,
                 "--export", export_root / package_name, "--module", "Unit"])
        for name in ("proof", "proof-changed"):
            run([sys.executable, "-B", Path(__file__).resolve().parents[1] / "tools/verify_export.py",
                 "--project", export_root / ("bss/" + name + "-project"), "--image", export_root / "bss/folds/original.exe",
                 "--export", export_root / ("bss/" + name + "-package"), "--module", "unit-a"])
        compiler_fold_unicode_checks(args.cli, export_root)
        project = root / "patch-project"
        manifest = project_format.derived_manifest(project)
        assert manifest["schema_version"] == 3
        assert manifest["required_features"]["post-link-patches"] == 1
        assert manifest["image"]["sha256"] == hashlib.sha256((root / "original.exe").read_bytes()).hexdigest()
        evidence = []
        for path in sorted((project / "evidence").glob("*.csv")):
            with path.open(encoding="utf-8", newline="") as stream:
                evidence += list(csv.DictReader(stream))
        declarations = {r["id"]: json.loads(r["detail"]) for r in evidence if r["kind"] == "post-link-patch-v1"}
        assert declarations["stamp"]["location"] == "rva"
        assert declarations["stamp"]["offset"] == 0x1001
        assert declarations["checksum"]["preimage_sha256"] is None
        blocks = sorted((json.loads(r["detail"]) for r in evidence
                         if r["kind"] == "post-link-preimage-v1" and r["entity"] == "stamp"), key=lambda b: b["offset"])
        decoded = bytearray()
        for block in blocks:
            assert block["offset"] == len(decoded)
            decoded += bytes.fromhex(block["bytes"])
        assert decoded == b"\x02\x00\x00\x00"
        assert len(decoded) == declarations["stamp"]["size"]
        assert hashlib.sha256(decoded).hexdigest() == declarations["stamp"]["preimage_sha256"]
        run([args.cli, "inspect", project])
        run([args.cli, "check", project, "--image", root / "original.exe"])
        destination = root / "compiler-export"
        export([args.cli, "export", project, "--image", root / "original.exe", "--all", "--out", destination])
        package = tomllib.loads((destination / "export.toml").read_text(encoding="utf-8"))
        assert len(package["post_link_patch_set_sha256"]) == 64
        run([sys.executable, "-B", Path(__file__).resolve().parents[1] / "tools/verify_export.py",
             "--project", project, "--image", root / "original.exe", "--export", destination, "--module", "Unit"])
        package_checks(args.cli, root, project, destination)
        command = [args.cli, "diff", project, "--image", root / "original.exe", "--rebuilt-object", root / "rebuilt.obj",
                   "--symbol", "entry", "--format", "json"]
        report = json.loads(run(command, code=3).stdout)
        assert report["complete"] is True and report["strict_percent"] < 100
        assert report["byte_basis"] == "compiler-preimage-v1" and report["post_link_patch_version"] == 1
        assert "Compiler-preimage bytes" in json.dumps(report)
        aggregate = json.loads(run([args.cli, "diff", project, "--image", root / "original.exe", "--all",
                                   "--rebuilt-root", root / "report-base", "--format", "json"], code=3).stdout)
        assert aggregate["summary"]["strict_percent"] < 100, aggregate["summary"]
        assert aggregate["settings"]["byte_basis"] == "compiler-preimage-v1"
        assert aggregate["project"]["post_link_patch_set_sha256"] == report["post_link_patch_set_sha256"]
        assert run(command + ["--fail-under", "100"], success=False).returncode == 3
        bad = root / "bad-preimage"
        shutil.copytree(project, bad, ignore=shutil.ignore_patterns(".local"))
        changed = False
        for path in (bad / "evidence").glob("*.csv"):
            with path.open(encoding="utf-8", newline="") as stream:
                reader = csv.DictReader(stream)
                fields, rows = reader.fieldnames, list(reader)
            for row in rows:
                if row["id"] == "preimage-low":
                    value = json.loads(row["detail"])
                    value["bytes"] = "0300"
                    row["detail"] = json.dumps(value, separators=(",", ":"))
                    changed = True
            with path.open("w", encoding="utf-8", newline="") as stream:
                writer = csv.DictWriter(stream, fields, lineterminator="\n")
                writer.writeheader()
                writer.writerows(rows)
        assert changed
        invalid = run([args.cli, "inspect", bad], success=False)
        assert "preimage hash mismatch" in invalid.stdout + invalid.stderr
        run([args.cli, "inspect", project])
        reference_checks(args.cli, root, project)
    print("Independent post-link evidence and CLI workflow passed")


if __name__ == "__main__":
    main()
