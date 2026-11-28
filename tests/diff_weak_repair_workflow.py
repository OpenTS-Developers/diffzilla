"""Verify saved reviewed weak repairs independently; fixture objects/images are never executed."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys
import subprocess
import tempfile
import tomllib


def run(command, expected=0):
    reply = subprocess.run(list(map(str, command)), capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert reply.returncode == expected, (command, reply.returncode, reply.stdout, reply.stderr)
    return reply


def family(project, pattern):
    return [row for path in sorted(project.glob(pattern))
            for row in csv.DictReader(path.read_text(encoding="utf-8").splitlines())]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--verifier", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-reviewed-weak-") as temporary:
        fixtures = Path(temporary) / "cases"
        run([args.driver.resolve(), "--work-dir", fixtures])
        originals = {p: p.read_bytes() for p in fixtures.rglob("*") if p.is_file()}
        for case, unit, symbol, reference, fallback in (
                ("scalar", "unit", "entry", "field", "external"),
                ("data-view", "owner-module", "owner", "inside", "owner")):
            root = fixtures / case
            project, package = root / "project", root / "package"
            manifest = tomllib.loads((package / "export.toml").read_text(encoding="utf-8"))
            assert manifest["revision"] == 2 and (package / "weak-externals-v1.csv").is_file(), manifest
            run([sys.executable, "-B", args.verifier.resolve(), "--project", project, "--export", package,
                 "--image", root / "original.exe", "--module", unit])
            source = family(project, "sources*.csv")
            evidence = family(project, "evidence/*.csv")
            declaration = next(r for r in evidence if r["kind"] == "weak-external-v1")
            projection = next(r for r in evidence if r["kind"] == "weak-reference-v1")
            assert declaration["entity"] == fallback and projection["entity"] == reference
            assert declaration["source"] == projection["source"]
            record = next(r for r in source if r["id"] == declaration["source"])
            raw = (root / "reviewed.obj").read_bytes()
            assert record["sha256"] == hashlib.sha256(raw).hexdigest() and int(record["records"]) == len(raw)
            table, count = struct.unpack_from("<II", raw, 8)
            at = int(declaration["record"]) - 1
            assert at >= table and (at - table) % 18 == 0 and (at - table) // 18 < count
            assert raw[at + 16:at + 18] == bytes((105, 1))
            fallback_index, search = struct.unpack_from("<II", raw, at + 18)
            assert fallback_index < count and search == 2 and raw[at + 26:at + 36] == bytes(10)
            field = int(projection["record"]) - 1
            assert struct.unpack_from("<i", raw, field)[0] == 0
            nsections = struct.unpack_from("<H", raw, 2)[0]
            matches = []
            for n in range(nsections):
                header = 20 + n * 40
                size, payload, relocs = struct.unpack_from("<III", raw, header + 16)
                number = struct.unpack_from("<H", raw, header + 32)[0]
                if payload and payload <= field and field + 4 <= payload + size:
                    for k in range(number):
                        offset, target, kind = struct.unpack_from("<IIH", raw, relocs + k * 10)
                        if payload + offset == field:
                            matches.append((target, kind))
            assert matches == [((at - table) // 18, 6)], matches
            native = next(r for r in family(project, "relocs/*.csv") if r["id"] == reference)
            assert native["target"] == fallback and int(native["addend"], 0) == 0 and native["state"] == "accepted", native
            result = json.loads(run([args.cli.resolve(), "diff", project, "--image", root / "original.exe",
                                    "--unit", unit, "--symbol", symbol, "--rebuilt-object", root / "reviewed.obj",
                                    "--format", "json"]).stdout)
            assert result["complete"] and result["strict_percent"] == 100, result
            if case == "scalar":
                assert any("weak ->" in (row["target"] or "") for row in result["rows"]), result
            else:
                # Data rows preserve raw bytes; symbolic fields have separate statistics.
                stats = result["data_statistics"]
                assert stats["equal_fields"] == 1 and stats["different_fields"] == 0, stats
                assert stats["equal_relocation_bytes"] == 4 and stats["equal_value_bytes"] == 12, stats
        version_two_cases = [
            (fixtures / "version-two-scalar", "review-project", "package", "original.exe", "reviewed.obj", "unit", "entry", "field", 0),
            *[(fixtures / "version-two-folded", name+"-project", name+"-package", "routing.exe", name+".obj", "unit-a", "caller-a-copy", "call",
               1 if name == "inherited" else 0) for name in ("occurrence", "member", "inherited")],
            (fixtures / "version-two-folded", "shared-project", "shared-package", "routing.exe", "shared.obj", "unit-a", "incoming", "incoming-call", 1),
            (fixtures / "version-two-folded", "disabled-project", "disabled-package", "routing.exe", "disabled.obj", "unit-a", "incoming", "incoming-call", 0)]
        for root, native, packet, image, obj, unit, symbol, reference, ordinary_count in version_two_cases:
            project, package = root / native, root / packet
            manifest = tomllib.loads((package / "export.toml").read_text(encoding="utf-8"))
            # A weak package always carries the ordinary-override table, empty or not.
            assert (package / "weak-externals-v1.csv").is_file(), manifest
            assert (package / "weak-ordinary-overrides-v2.csv").is_file(), manifest
            for selected in ([unit] if unit == "unit" else ["unit-a", "unit-b"]):
                run([sys.executable, "-B", args.verifier.resolve(), "--project", project, "--export", package,
                     "--image", root / image, "--module", selected])
            evidence = family(project, "evidence/*.csv")
            assert len([r for r in evidence if r["kind"] == "weak-reference-v2"]) == ordinary_count
            projection = next(r for r in evidence if r["kind"] == "weak-reference-v1" and r["entity"] == reference)
            source = next(r for r in family(project,"sources*.csv") if r["id"] == projection["source"])
            raw = (root / obj).read_bytes()
            assert source["sha256"] == hashlib.sha256(raw).hexdigest() and int(source["records"]) == len(raw)
            assert any(r["id"] == "compiler-review" for r in family(project,"sources*.csv"))
            result = json.loads(run([args.cli.resolve(),"diff",project,"--image",root/image,
                                    "--unit",unit,"--symbol",symbol,"--rebuilt-object",root/obj,"--format","json"]).stdout)
            assert result["complete"] and result["strict_percent"] == 100, result
        assert all(p.read_bytes() == data for p, data in originals.items()), "Read-only verifier/CLI modified review inputs"
    print("Reviewed weak repair: independent package reconstruction, raw COFF byte provenance, canonical intent and CLI passed")


if __name__ == "__main__":
    main()
