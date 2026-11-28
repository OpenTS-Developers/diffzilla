"""Value-named float literals renamed from their original bytes; the PE is never executed.

Maps __real@ symbols with wrong names over the authored synthetic image's data
and checks that literal-names recomputes each name from the stored bits in the
name's own encoding (raw bits or VC6 extended), independently of the native
formatter, and refuses relocated fields and names another symbol holds.
"""
import argparse
import csv
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from support.synthetic_fixture import image_bytes


def raw_name(data):
    return "__real@" + data[::-1].hex()


def extended_name(data):
    """VC6 80-bit spelling of an IEEE single/double, computed independently."""
    value = int.from_bytes(data, "little")
    precision, exponent_bits, bias = (23, 8, 127) if len(data) == 4 else (52, 11, 1023)
    fraction = value & ((1 << precision) - 1)
    exponent = (value >> precision) & ((1 << exponent_bits) - 1)
    header = (value >> (precision + exponent_bits)) << 15
    mantissa = 0
    if exponent:
        header |= exponent - bias + 16383
        mantissa = ((1 << precision) | fraction) << (63 - precision)
    elif fraction:
        top = fraction.bit_length() - 1
        header |= 1 - bias - precision + top + 16383
        mantissa = fraction << (63 - top)
    return f"__real@{len(data)}@{header:04x}{mantissa:016x}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    cli = args.cli.resolve()
    pe = image_bytes()
    raw = lambda rva, n: pe[0xC00 + rva - 0x4000:0xC00 + rva - 0x4000 + n]  # .data raw offset 0xC00
    with tempfile.TemporaryDirectory(prefix="diffzilla-literal-names-") as directory:
        root = Path(directory)
        image = root / "image.exe"
        image.write_bytes(pe)

        def run(*arguments, ok=True):
            result = subprocess.run([str(cli), *map(str, arguments)], capture_output=True, text=True,
                                    encoding="utf-8", timeout=120)
            assert (result.returncode == 0) == ok, (arguments, result.stdout[-800:], result.stderr[-800:])
            return result

        def names(project):
            return {r["id"]: r["name"] for p in sorted(project.glob("symbols/*.csv"))
                    for r in csv.DictReader(io.StringIO(p.read_text(encoding="utf-8")))}

        project = root / "project"
        run("new", project, "--image", image)
        data = next(line for line in (project / "sections.csv").read_text().splitlines() if ",.data," in line)
        magic = raw(0x4054, 4)
        nonzero = raw(0x4048, 8)
        assert any(magic) and any(nonzero), "Fixture bytes must be nonzero"
        holder = raw_name(magic)
        operations = [
            {"op": "module", "id": "m", "add": True, "name": "Data", "object_path": "data.obj"},
            {"op": "contribution", "id": "c", "add": True, "module": "m", "section": data.split(",")[0],
             "rva": 0x4000, "size": 0x100, "kind": "data"},
            {"op": "symbol", "id": "raw", "add": True, "name": "__real@00000001", "contribution": "c",
             "rva": 0x4054, "binding": "external", "kind": "data", "size": 4},
            {"op": "symbol", "id": "ext", "add": True, "name": "__real@8@3fff8000000000000000", "contribution": "c",
             "rva": 0x4048, "binding": "external", "kind": "data", "size": 8},
            # 1 as float bits is subnormal: no fixture pins VC6 names there.
            {"op": "symbol", "id": "sub", "add": True, "name": "__real@4@3ffe8000000000000000", "contribution": "c",
             "rva": 0x4004, "binding": "external", "kind": "data", "size": 4},
            {"op": "symbol", "id": "reloc", "add": True, "name": "__real@4@3fff8000000000000000", "contribution": "c",
             "rva": 0x4044, "binding": "external", "kind": "data"},
            {"op": "relocation", "id": "r", "add": True, "contribution": "c", "source": 0x4044, "kind": "dir32",
             "target": "ext", "addend": 0x40, "observed_target": 0x4040, "state": "accepted"},
            {"op": "symbol", "id": "zero", "add": True, "name": "__real@4@40008000000000000000",
             "contribution": "c", "rva": 0x40f0, "binding": "external", "kind": "data", "size": 4}]
        digest = next(line.split()[-1] for line in run("inspect", project).stdout.splitlines()
                      if line.startswith("Mapping snapshot"))
        text = f'schema_version = 1\ndescription = "literals"\nbase_digest = "{digest}"\n'
        for operation in operations:
            text += "\n[[edit]]\n" + "".join(f"{k} = {'true' if v is True else v if isinstance(v, int) else json.dumps(v)}\n"
                                              for k, v in operation.items())
        (root / "request.toml").write_text(text, encoding="utf-8", newline="\n")
        run("edit", project, "--changes", root / "request.toml")

        report = run("literal-names", project, "--image", image).stdout
        expected = {"raw": raw_name(magic), "ext": extended_name(nonzero), "zero": extended_name(raw(0x40f0, 4))}
        after = names(project)
        for key, name in expected.items():
            assert after[key] == name, (key, after[key], name, report)
        assert after["reloc"] == "__real@4@3fff8000000000000000", "A relocated field was renamed"
        assert "refused reloc" in report and "overlaps the named value" in report, report
        assert after["sub"] == "__real@4@3ffe8000000000000000" and "subnormal" in report, report
        evidence = [r for p in project.glob("evidence/*.csv") for r in csv.DictReader(io.StringIO(p.read_text()))
                    if r["kind"] == "literal-name"]
        assert {r["entity"] for r in evidence} == {"raw", "ext", "zero"}, evidence
        run("check", project)
        report = run("literal-names", project, "--image", image).stdout
        assert "0 renamed, 3 current" in report, report
        controls = 2

        # A computed name another symbol holds is a duplicate, never a second definition.
        dup = root / "dup"
        run("new", dup, "--image", image)
        digest = next(line.split()[-1] for line in run("inspect", dup).stdout.splitlines()
                      if line.startswith("Mapping snapshot"))
        operations = operations[:3] + [{"op": "symbol", "id": "holder", "add": True, "name": holder,
                                         "contribution": "c", "rva": 0x4080, "binding": "external", "kind": "data"}]
        text = f'schema_version = 1\ndescription = "dup"\nbase_digest = "{digest}"\n'
        for operation in operations:
            text += "\n[[edit]]\n" + "".join(f"{k} = {'true' if v is True else v if isinstance(v, int) else json.dumps(v)}\n"
                                              for k, v in operation.items())
        (root / "dup.toml").write_text(text, encoding="utf-8", newline="\n")
        run("edit", dup, "--changes", root / "dup.toml")
        report = run("literal-names", dup, "--image", image, "--preview").stdout
        assert "duplicate raw __real@00000001" in report, report
        controls += 1
    print(f"Literal names: raw and extended spellings recomputed from bytes; {controls} controls passed")


if __name__ == "__main__":
    main()
