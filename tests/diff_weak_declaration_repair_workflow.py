"""Independently reconstruct standalone declaration edits. Never execute PE/COFF fixtures."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import tomllib

def run(command, expected=0):
    result = subprocess.run(list(map(str, command)), capture_output=True, text=True,
                            encoding="utf-8", timeout=180)
    assert result.returncode == expected, (command, result.returncode, result.stdout, result.stderr)
    return result

def family(root, glob):
    return [row for path in sorted(root.glob(glob))
            for row in csv.DictReader(path.read_text(encoding="utf-8").splitlines())]

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("driver", "cli", "verifier"):
        parser.add_argument("--" + flag, type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-declaration-review-") as directory:
        fixtures = Path(directory) / "cases"
        run([args.driver.resolve(), "--work-dir", fixtures])
        originals = {p: p.read_bytes() for p in fixtures.rglob("*") if p.is_file()}
        cases = [
            ("unused", "created-project", "unused-package", "unused.obj", "original.exe", ["unit"], "_Unused", 2),
            ("unused", "unused-project", "updated-package", "updated.obj", "original.exe", ["unit"], "_RenamedUnused", 3),
            ("used", "review-project", "package", "reviewed.obj", "original.exe", ["unit"], "_Renamed", 3),
            ("folded", "review-project", "package", "reviewed.obj", "routing.exe", ["unit-a", "unit-b"], "_Weak", 3)]
        verified = 0
        for case, native, packet, obj, image, units, name, search in cases:
            root = fixtures / case
            project, package = root / native, root / packet
            manifest = tomllib.loads((package / "export.toml").read_text(encoding="utf-8"))
            assert manifest["revision"] == 2 and (package / "weak-externals-v1.csv").is_file(), manifest
            for unit in units:
                run([sys.executable, "-B", args.verifier.resolve(), "--project", project, "--export", package,
                     "--image", root / image, "--module", unit])
                verified += 1
            evidence = family(project, "evidence/*.csv")
            declarations = [r for r in evidence if r["kind"] == "weak-external-v1"]
            assert len(declarations) == 1, declarations
            declaration = declarations[0]
            detail = json.loads(declaration["detail"])
            assert detail["name"] == name and detail["search"] == search
            raw = (root / obj).read_bytes()
            source = next(r for r in family(project, "sources*.csv") if r["id"] == declaration["source"])
            assert source["sha256"] == hashlib.sha256(raw).hexdigest()
            assert int(source["records"]) == len(raw)
            table, count = struct.unpack_from("<II", raw, 8)
            at = int(declaration["record"]) - 1
            assert at >= table and (at-table) % 18 == 0 and (at-table)//18 < count
            assert raw[at+16:at+18] == bytes((105, 1))
            fallback, raw_search = struct.unpack_from("<II", raw, at+18)
            assert fallback < count and raw_search == search and raw[at+26:at+36] == bytes(10)
            assert raw[table+fallback*18+16] == 2
            projections = [r for r in evidence if r["kind"] == "weak-reference-v1"]
            if case == "unused":
                assert not projections and not family(project, "relocs/*.csv")
                assert struct.unpack_from("<H", raw, 2)[0] == 0
                # No logical definitions leaves coverage incomplete, which counts as found (exit 3).
                report = json.loads(run([args.cli.resolve(), "diff", project, "--image", root/image,
                                        "--unit", "unit", "--rebuilt-object", root/obj, "--format", "json"], 3).stdout)
                assert report["weak_declarations"]["matched"] == 1
                assert report["summary"]["logical_symbols"] == 0
                assert not report["settings"]["weak_declaration_rules"]["link_resolution"]
            else:
                assert len(projections) == 1 and projections[0]["id"] == "projection", projections
                pd = json.loads(projections[0]["detail"])
                assert pd["declaration"] == declaration["id"] and pd["addend"] == 0
                assert any(r["id"] in ("source", "review-source") for r in family(project, "sources*.csv"))
                if case == "used":
                    field = next(r for r in family(project, "relocs/*.csv") if r["id"] == "field")
                    assert field["target"] == "external" and int(field["addend"], 0) == 0
        assert all(p.read_bytes() == raw for p, raw in originals.items()), "Read-only checks modified input files"
    print(f"Standalone weak declarations: {verified} independent unit reconstructions, raw auxiliary provenance, preserved projections and empty-unit report passed")

if __name__ == "__main__":
    main()
