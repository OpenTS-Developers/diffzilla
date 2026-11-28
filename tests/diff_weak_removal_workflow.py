"""Reconstruct saved weak removals independently; generated images/objects are never executed."""
import argparse
import csv
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import tomllib

def run(command):
    reply = subprocess.run(list(map(str, command)), capture_output=True, text=True, encoding="utf-8", timeout=150)
    assert reply.returncode == 0, (command, reply.returncode, reply.stdout, reply.stderr)
    return reply

def rows(project, glob):
    return [row for path in sorted(project.glob(glob))
            for row in csv.DictReader(path.read_text(encoding="utf-8").splitlines())]

def coff(path):
    data = path.read_bytes()
    nsections = struct.unpack_from("<H", data, 2)[0]
    table, count = struct.unpack_from("<II", data, 8)
    strings = table + count * 18
    symbols = {}
    at = 0
    while at < count:
        record = table + at * 18
        raw = data[record:record + 8]
        if raw[:4] == bytes(4):
            start = strings + struct.unpack_from("<I", raw, 4)[0]
            end = data.index(b"\0", start)
            name = data[start:end].decode("utf-8")
        else:
            name = raw.rstrip(b"\0").decode("utf-8")
        value, section, kind, storage, aux = struct.unpack_from("<IhHBB", data, record + 8)
        symbols[at] = (name, storage, aux)
        at += 1 + aux
    relocs = []
    for n in range(nsections):
        header = 20 + n * 40
        size, payload, records = struct.unpack_from("<III", data, header + 16)
        count = struct.unpack_from("<H", data, header + 32)[0]
        for k in range(count):
            offset, target, kind = struct.unpack_from("<IIH", data, records + k * 10)
            assert offset + 4 <= size and payload
            relocs.append((symbols[target][0], kind, struct.unpack_from("<i", data, payload + offset)[0]))
    return symbols, relocs

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--verifier", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-weak-removal-") as temporary:
        fixtures = Path(temporary) / "cases"
        run([args.driver.resolve(), "--work-dir", fixtures])
        before = {p: p.read_bytes() for p in fixtures.rglob("*") if p.is_file()}
        scalar = fixtures / "scalar"
        for project, package in (("projection-project", "projection-package"), ("review-project", "declaration-package")):
            run([sys.executable, "-B", args.verifier.resolve(), "--project", scalar / project,
                 "--export", scalar / package, "--image", scalar / "original.exe", "--module", "unit"])
            evidence = rows(scalar / project, "evidence/*.csv")
            assert not any(r["kind"] == "weak-reference-v1" for r in evidence)
            declarations = [r for r in evidence if r["kind"] == "weak-external-v1"]
            assert len(declarations) == (1 if project == "projection-project" else 0)
            assert any(r["id"] == "review-source" for r in rows(scalar / project, "sources*.csv"))
            objects = list((scalar / package).rglob("*.obj"))
            assert len(objects) == 1, objects
            symbols, relocations = coff(objects[0])
            assert relocations == [("_External", 6, 0)], relocations
            weak = [s for s in symbols.values() if s[1] == 105]
            assert len(weak) == len(declarations), (weak, declarations)
            if weak:
                assert weak == [("_Weak", 105, 1)], weak
            canonical = rows(scalar / project, "relocs/*.csv")
            field = next(r for r in canonical if r["id"] == "field")
            assert field["target"] == "external" and int(field["addend"], 0) == 0 and field["state"] == "accepted", field
        folded = fixtures / "folded"
        for unit in ("unit-a", "unit-b"):
            run([sys.executable, "-B", args.verifier.resolve(), "--project", folded / "review-project",
                 "--export", folded / "cascade-package", "--image", folded / "routing.exe", "--module", unit])
        evidence = rows(folded / "review-project", "evidence/*.csv")
        assert not any(r["kind"] in ("weak-reference-v1", "weak-external-v1") for r in evidence)
        for object in (folded / "cascade-package").rglob("*.obj"):
            symbols, _ = coff(object)
            assert not any(s[1] == 105 for s in symbols.values()), object
        version_two = fixtures / "version-two"
        for name in ("reveal-weak", "cascade", "reveal-ordinary", "plain"):
            project, package = version_two / (name + "-project"), version_two / (name + "-package")
            for unit in ("unit-a", "unit-b"):
                run([sys.executable, "-B", args.verifier.resolve(), "--project", project,
                     "--export", package, "--image", version_two / "routing.exe", "--module", unit])
            manifest = tomllib.loads((package / "export.toml").read_text(encoding="utf-8"))
            evidence = rows(project, "evidence/*.csv")
            ordinary = [r for r in evidence if r["kind"] == "weak-reference-v2"]
            # The weak tables, the ordinary-override one included, come exactly with weak records.
            weak_rows = any(r["kind"].startswith(("weak-external-v", "weak-reference-v")) for r in evidence)
            assert (package / "weak-externals-v1.csv").is_file() == weak_rows, (name, manifest)
            assert (package / "weak-ordinary-overrides-v2.csv").is_file() == weak_rows, (name, manifest)
            assert len(ordinary) == (1 if name in ("cascade", "reveal-ordinary") else 0), (name, ordinary)
            if name in ("cascade", "plain"):
                for object in package.rglob("*.obj"):
                    symbols, _ = coff(object)
                    assert not any(s[1] == 105 for s in symbols.values()), object
        assert all(p.read_bytes() == b for p, b in before.items()), "Verifier changed saved inputs"
    print("Weak removal: independent packages, unused declarations, ordinary relocations and folded cascade passed")

if __name__ == "__main__":
    main()
