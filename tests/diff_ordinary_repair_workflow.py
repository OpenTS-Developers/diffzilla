"""Independently reconstruct reviewed ordinary decisions; generated PE/COFF fixtures are never executed."""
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

from diff_weak_removal_workflow import coff


def run(command, expected=0):
    reply = subprocess.run(list(map(str, command)), capture_output=True, text=True, encoding="utf-8", timeout=180)
    assert reply.returncode == expected, (command, reply.returncode, reply.stdout, reply.stderr)
    return reply


def rows(root, pattern):
    return [row for path in sorted(root.glob(pattern))
            for row in csv.DictReader(path.read_text(encoding="utf-8").splitlines())]


def original_offset(image, rva, width):
    pe = struct.unpack_from("<I", image, 0x3c)[0]
    sections, optional_size = struct.unpack_from("<H", image, pe + 6)[0], struct.unpack_from("<H", image, pe + 20)[0]
    optional = pe + 24
    assert struct.unpack_from("<H", image, optional)[0] == 0x10b
    headers = struct.unpack_from("<I", image, optional + 60)[0]
    if rva + width <= headers:
        return rva
    choices = []
    for index in range(sections):
        at = optional + optional_size + index * 40
        start, size, raw = struct.unpack_from("<III", image, at + 12)
        if start <= rva and rva + width <= start + size:
            choices.append(raw + rva - start)
    assert len(choices) == 1, (rva, choices)
    assert choices[0] + width <= len(image)
    return choices[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--verifier", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-ordinary-author-") as temporary:
        cases = Path(temporary) / "cases"
        run([args.driver.resolve(), "--work-dir", cases])
        before = {p: p.read_bytes() for p in cases.rglob("*") if p.is_file()}
        checks = 0
        scenarios = [
            (cases / "scalar", "create-project", "create-package", "original.exe", ["unit"], "field", 1, 0, 0, "entry"),
            (cases / "scalar", "replace-project", "replace-package", "original.exe", ["unit"], "field", 1, 0, 1, "entry"),
            *[(cases / "folded", name+"-project", name+"-package", "routing.exe", ["unit-a", "unit-b"], "call",
               2 if name == "inherited-ordinary" else 1,
               1 if name in ("emission", "protected") else 0, 1,
               None if name == "disabled" else "caller-a-copy")
              for name in ("emission", "member", "protected", "disabled", "inherited-ordinary")],
            (cases / "folded", "branch-project", "branch-package", "routing.exe", ["unit-a", "unit-b"], "jump", 1, 0, 0, "branch-a-copy"),
            (cases / "data-view", "ordinary-project", "package", "original.exe", ["owner-module", "caller-module"], "inside", 1, 0, 0, "owner"),
            (cases / "absolute", "ordinary-project", "package", "original.exe", ["unit"], "field", 1, 0, 0, "entry"),
        ]
        for root, native, output, image_name, units, reference, count, weak_fields, declarations, symbol in scenarios:
            project, package, image_path = root/native, root/output, root/image_name
            image = image_path.read_bytes()
            assert (package/"weak-externals-v1.csv").is_file() and (package/"weak-ordinary-overrides-v2.csv").is_file()
            evidence = rows(project, "evidence/*.csv")
            ordinary = [r for r in evidence if r["kind"] == "weak-reference-v2"]
            assert len(ordinary) == count
            assert len([r for r in evidence if r["kind"] == "weak-reference-v1"]) == weak_fields
            assert len([r for r in evidence if r["kind"] == "weak-external-v1"]) == declarations
            sources = {r["id"]: r for r in rows(project, "sources*.csv")}
            created = [r for r in ordinary if sources[r["source"]]["label"] ==
                       "Captured original PE bytes (one record per byte)"]
            assert len(created) == 1, created
            decision = created[0]
            source = sources[decision["source"]]
            assert source["sha256"] == hashlib.sha256(image).hexdigest()
            assert int(source["records"]) == len(image)
            canonical = next(r for r in rows(project, "relocs/*.csv") if r["id"] == reference)
            assert canonical["state"] == "accepted" and int(canonical["addend"], 0) == (5 if reference == "jump" else 0)
            assert canonical["target"] == ("owner" if reference == "inside" else "branch" if reference == "jump" else "target" if units[0] == "unit-a" else "external")
            detail = json.loads(decision["detail"])
            assert set(detail) == {"version", "expression", "unit_kind", "unit", "context", "source"}
            assert type(detail["version"]) is int and detail["version"] == 2 and detail["expression"] == "ordinary"
            assert detail["unit"] == units[0] and decision["entity"] == reference
            offset = original_offset(image, int(canonical["source"], 0), 4)
            assert int(decision["record"]) == offset + 1
            assert offset + 4 <= len(image)
            unit_rows = {r["id"]: r for r in rows(package, "units.csv")}
            for unit in units:
                run([sys.executable, "-B", args.verifier.resolve(), "--project", project, "--export", package,
                     "--image", image_path, "--module", unit])
                checks += 1
                obj = package/unit_rows[unit]["object_path"]
                symbols, relocs = coff(obj)
                assert len([s for s in symbols.values() if s[1] == 105]) == (declarations if unit == units[0] else 0)
                if declarations and native != "protected-project":
                    assert all(name != "_Weak" for name, _, _ in relocs), relocs
            if symbol:
                obj = package/unit_rows[units[0]]["object_path"]
                result = json.loads(run([args.cli.resolve(), "diff", project, "--image", image_path,
                                        "--unit", units[0], "--symbol", symbol, "--rebuilt-object", obj,
                                        "--format", "json"], 3 if reference == "inside" else 0).stdout)
                assert result["complete"], result
                if reference == "inside":
                    # The raw COFF has overlapping aliases but no data-size
                    # auxiliary. Mapping evidence must not invent a rebuilt
                    # owner extent past its next alias at byte one.
                    stats = result["data_statistics"]
                    assert not result["extent_confirmed"] and result["target_bytes"] == 16, result
                    assert result["base_bytes"] == 1 and result["strict_percent"] < 100, result
                    assert stats["state"] == "extent-unconfirmed" and not stats["fully_matched"], result
                    assert stats["missing_base_fields"] == 1, result
                else:
                    assert result["strict_percent"] == 100, result
            if root.name == "absolute":
                obj = package/unit_rows["unit"]["object_path"]
                _, relocs = coff(obj)
                assert relocs == [("__except_list", 6, 0)], relocs
                assert struct.unpack_from("<I", image, offset)[0] == 0
            if native in ("protected-project", "disabled-project"):
                # Stored future intent has no effective emitted ordinary word.
                assert not rows(package, "weak-ordinary-overrides-v2.csv")
            if native == "replace-project":
                assert "review-source" in sources
        assert all(p.read_bytes() == content for p, content in before.items()), "Read-only verification modified saved inputs"
    print(f"Ordinary authoring: {checks} independent unit reconstructions, raw PE byte provenance, dependencies and CLI passed")


if __name__ == "__main__":
    main()
