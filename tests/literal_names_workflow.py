"""Value-named float literals and string literals renamed from their original bytes; the PE is never executed.

Maps __real@ symbols with wrong names over the authored synthetic image's data
and checks that literal-names recomputes each name from the stored bits in the
name's own encoding (raw bits or VC6 extended), independently of the native
formatter, and refuses relocated fields and names another symbol already has.
It then names the image's message text as a VC5/VC6 string literal: one symbol
with --symbol, which records the size and grows its allocation over a free
neighbour, and every ??_C@ name in bulk, under the msvc6 profile only.
"""
import argparse
import csv
import io
import json
from pathlib import Path
import struct
import shutil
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

        # A wider VC6 name whose value rounds to the stored bytes is current. VC6 emits such names, and the exact
        # spelling can already be taken in the same object. Its low bit lies below double precision.
        exact = after["ext"]
        wide = exact[:-1] + format(int(exact[-1], 16) | 1, "x")
        assert wide != exact
        digest = next(line.split()[-1] for line in run("inspect", project).stdout.splitlines()
                      if line.startswith("Mapping snapshot"))
        (root / "wide.toml").write_text(f'schema_version = 1\ndescription = "wide"\nbase_digest = "{digest}"\n\n'
                                        f'[[edit]]\nop = "symbol"\nid = "ext"\nname = "{wide}"\n',
                                        encoding="utf-8", newline="\n")
        run("edit", project, "--changes", root / "wide.toml")
        report = run("literal-names", project, "--image", image).stdout
        assert "0 renamed, 3 current" in report and names(project)["ext"] == wide, report
        run("check", project)
        controls += 1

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

        # String literals. The expected names come from the compiler, not from diffzilla.
        message = "??_C@_0BK@JKIC@Synthetic?5diffzilla?5demo?4?$AA@"
        handle = "??_C@_0N@BICI@GetStdHandle?$AA@"

        def request(project, name, operations):
            digest = next(line.split()[-1] for line in run("inspect", project).stdout.splitlines()
                          if line.startswith("Mapping snapshot"))
            text = f'schema_version = 1\ndescription = "{name}"\nbase_digest = "{digest}"\n'
            for operation in operations:
                text += "\n[[edit]]\n" + "".join(
                    f"{k} = {'true' if v is True else v if isinstance(v, int) else json.dumps(v)}\n"
                    for k, v in operation.items())
            (root / f"{name}.toml").write_text(text, encoding="utf-8", newline="\n")
            run("edit", project, "--changes", root / f"{name}.toml")

        def table(project, pattern):
            return {r["id"]: r for p in sorted(project.glob(pattern))
                    for r in csv.DictReader(io.StringIO(p.read_text(encoding="utf-8")))}

        def files(project):
            return {p.relative_to(project).as_posix(): p.read_bytes() for p in project.rglob("*")
                    if p.is_file() and ".local" not in p.relative_to(project).parts}

        plain = root / "plain"
        run("new", plain, "--image", image)
        rdata = next(line for line in (plain / "sections.csv").read_text().splitlines() if ",.rdata," in line)
        request(plain, "strings", [
            {"op": "module", "id": "m", "add": True, "name": "Strings", "object_path": "strings.obj"},
            {"op": "contribution", "id": "r1", "add": True, "module": "m", "section": rdata.split(",")[0],
             "rva": 0x3000, "size": 0x10, "kind": "rodata"},
            {"op": "contribution", "id": "r2", "add": True, "module": "m", "section": rdata.split(",")[0],
             "rva": 0x3010, "size": 0x10, "kind": "rodata"},
            {"op": "symbol", "id": "msg", "add": True, "name": "_message", "contribution": "r1",
             "rva": 0x3000, "binding": "external", "kind": "data"}])
        strings = root / "strings"
        shutil.copytree(plain, strings, ignore=shutil.ignore_patterns(".local"))
        manifest = strings / "project.toml"
        manifest.write_text(manifest.read_text(encoding="utf-8") + "\n[toolchain]\ncompiler = 'msvc6'\n",
                            encoding="utf-8", newline="\n")
        blocked = root / "blocked"
        shutil.copytree(strings, blocked, ignore=shutil.ignore_patterns(".local"))

        # Without a compiler profile nothing is guessed.
        report = run("literal-names", plain, "--image", image).stdout
        assert "String literal names: not supported for this compiler" in report, report
        result = run("literal-names", plain, "--image", image, "--symbol", "msg", ok=False)
        assert "not supported for this compiler" in result.stdout, result.stdout
        controls += 1

        # One symbol: the size runs through the terminator, and the allocation takes 10 free bytes.
        stable = files(strings)
        report = run("literal-names", strings, "--image", image, "--symbol", "msg", "--preview").stdout
        assert f"renamed msg _message -> {message} (26 bytes, size recorded)" in report, report
        assert "The allocation grew by 10 bytes to fit the symbol." in report and files(strings) == stable, report
        run("literal-names", strings, "--image", image, "--symbol", "msg")
        symbol = table(strings, "symbols/*.csv")["msg"]
        assert symbol["name"] == message and int(symbol["size"], 0) == 26, symbol
        allocations = table(strings, "contribs/*.csv")
        assert int(allocations["r1"]["size"], 0) == 26 and int(allocations["r2"]["rva"], 0) == 0x301A, allocations
        evidence = [r for r in table(strings, "evidence/*.csv").values() if r["entity"] == "msg"]
        assert len(evidence) == 1 and evidence[0]["kind"] == "literal-name", evidence
        run("check", strings)
        controls += 1

        # Bulk: a wrong name is fixed from the bytes; a name without a size is left alone.
        request(strings, "wrong", [
            {"op": "symbol", "id": "msg", "name": "??_C@_0BK@AAAA@Synthetic?5diffzilla?5demo?4?$AA@"},
            {"op": "symbol", "id": "unsized", "add": True, "name": handle, "contribution": "r2",
             "rva": 0x301C, "binding": "external", "kind": "data"}])
        report = run("literal-names", strings, "--image", image).stdout
        assert "2 string literals: 1 renamed, 0 current, 0 duplicate, 1 refused" in report, report
        assert "1 string literal has no size, so the bytes were not checked." in report, report
        assert table(strings, "symbols/*.csv")["msg"]["name"] == message, report
        controls += 1

        # A symbol in the way refuses the growth and says what it is.
        request(blocked, "blocker", [{"op": "symbol", "id": "next", "add": True, "name": "_next", "contribution": "r2",
                                      "rva": 0x3010, "binding": "external", "kind": "data"}])
        stable = files(blocked)
        result = run("literal-names", blocked, "--image", image, "--symbol", "msg", ok=False)
        assert "The string needs 10 more bytes. The next 10 bytes belong to _next." in result.stdout, result.stdout
        assert files(blocked) == stable
        controls += 1
    print(f"Literal names: raw and extended spellings and string literals recomputed from bytes; {controls} controls passed")


if __name__ == "__main__":
    main()
