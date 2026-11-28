"""Generated folded PE/COFF proofs; no original program is executed."""
import argparse
import csv
import importlib.util
import json
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

spec = importlib.util.spec_from_file_location("export_verifier", Path(__file__).resolve().parents[1] / "tools/verify_export.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


def run(args):
    result = subprocess.run(list(map(str, args)), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
    v.require(result.returncode == 0, f"Command failed: {args}: {result.stdout} {result.stderr}")
    return result.stdout


def rewrite(directory, family, change):
    for path in directory.glob(family + "*.csv"):
        with path.open(encoding="utf-8", newline="") as stream:
            reader = csv.DictReader(stream)
            header, rows = reader.fieldnames, list(reader)
        change(rows)
        with path.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=header, lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)


def manifest(directory, key, value):
    path = directory / "export.toml"
    text, count = re.subn(r"(?m)^" + key + r' = "[^"\n]*"$', key + " = " + json.dumps(value), path.read_text(encoding="utf-8"))
    v.equal(count, 1, "One manifest field")
    path.write_text(text, encoding="utf-8", newline="\n")


def refresh(package):
    hashes = {u["id"]: v.sha256((package / u["object_path"]).read_bytes()) for u in v.rows_at(package, "units") if u["object_path"]}
    rewrite(package, "units", lambda rows: [r.update(sha256=hashes[r["id"]]) for r in rows if r["object_path"]])
    for family in ("object-symbols", "relocations"):
        rewrite(package, family, lambda rows: [r.update(object_sha256=hashes[r["unit"]]) for r in rows])
    manifest(package, "export_id", v.export_digest(package))


def verify(root, package, unit, routing=False):
    return v.verify(root / ("routing" if routing else "saved"), package, root / ("routing.exe" if routing else "original.exe"), unit)[0]


def corruption(root, name, mutate, fragment, routing=False):
    dest = root / ("bad-" + name)
    shutil.copytree(root / ("routing-export" if routing else "export"), dest)
    mutate(dest)
    refresh(dest)
    try:
        verify(root, dest, "unit-b", routing)
    except (ValueError, AssertionError, KeyError) as error:
        v.require(fragment in str(error), f"{name}: wrong refusal: {error}")
    else:
        raise AssertionError("Accepted semantic corruption: " + name)


def object_mutation(package, mutate):
    unit = next(r for r in v.rows_at(package, "units") if r["id"] == "unit-b")
    path = package / unit["object_path"]
    data = bytearray(path.read_bytes())
    mutate(data, v.Coff(bytes(data)))
    path.write_bytes(data)


def proof(root, args):
    run([args.native, root])
    for name in ("export", "export-repeat"):
        for unit in ("unit-a", "unit-b"):
            v.equal(verify(root, root / name, unit)["status"], "passed", "Independent copied package")
    for unit in ("unit-a", "unit-b"):
        verify(root, root / "routing-export", unit, True)
    verify(root, root / "physical", "module-a")
    for unit in ("unit-a","unit-b","unit-extra"):
        v.verify(root/"extra-tu",root/"extra-tu-export",root/"original.exe",unit)
    v.verify(root/"foreign-only",root/"foreign-only-export",root/"original.exe","unit-b")
    empty=next(u for u in v.rows_at(root/"foreign-only-export","units") if u["id"]=="unit-a")
    v.equal(empty["status"],"empty","No extra canonical function definition")

    corruption(root, "byte", lambda p: object_mutation(p, lambda b, c: b.__setitem__(c.sections[0]["raw"], 0x90)), "Original non-relocation")
    corruption(root, "extent", lambda p: object_mutation(p, lambda b, c: struct.pack_into("<I", b, c.symbol_pointer + c.symbol("_B")["index"] * 18 + 22, 2)), "Function auxiliary")
    corruption(root, "next-index", lambda p: object_mutation(p, lambda b, c: struct.pack_into("<I", b, c.symbol_pointer + c.symbol("_B")["index"] * 18 + 30, 3)), "Function auxiliary")
    corruption(root, "primary-join", lambda p: rewrite(p, "object-symbols", lambda rows: [r.update(symbol_index=str(int(r["symbol_index"])+1)) for r in rows if r["unit"] == "unit-b" and r["symbol"] == "emission:emission-b"]), "Exact raw symbol join")
    corruption(root, "origin", lambda p: rewrite(p, "contributions", lambda rows: [r.update(rva="0x1001") for r in rows if r["unit"] == "unit-b"]), "Numeric section origin")
    corruption(root, "choice", lambda p: rewrite(p, "relocations", lambda rows: [r.update(choice="caller-b-route") for r in rows if r["id"] == "copy:caller-b-copy:call"]), "Reference origin choice", True)
    corruption(root, "target-index", lambda p: object_mutation(p, lambda b, c: struct.pack_into("<I", b, c.sections[0]["relocs"] + 4, 3)), "Raw relocation source", True)
    v.require(not (root / "refused").exists(), "Lowered budget left a publication")
    report = {"status": "passed", "semantic_corruption_cases": 7, "units_verified": 11}
    if args.dumpbin:
        output = run([args.dumpbin, "/headers", "/symbols", root / "export/objects/b.obj"])
        v.require("_A" in output and "_B" in output, "Second reader found both names")
        v.require([tuple(int(c,16) for c in row) for row in re.findall(r"tag index\s+([0-9a-f]+) size\s+([0-9a-f]+) lines\s+([0-9a-f]+) next function\s+([0-9a-f]+)", output, re.I)] == [(0,3,0,6),(0,3,0,0)], "Second reader confirms both established auxiliary sizes")
        report["second_reader"] = "Microsoft dumpbin"
    print(json.dumps(report))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--dumpbin", type=Path)
    args = parser.parse_args()
    args.native = args.native.resolve()
    args.work_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="fold-", dir=args.work_dir.resolve()) as directory:
        proof(Path(directory) / "fixture", args)
    print("Folded export proofs passed; no image was executed.")


if __name__ == "__main__":
    main()
