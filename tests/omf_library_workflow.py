"""OMF libraries on the command line: every option that takes a library, with one that the test writes.

The library has a function of the synthetic original, a module that can't be compared, an alias module and
import definitions. The PE is never executed.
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

CODE_RVA, CODE_RAW = 0x1200, 0x600  # A free place in .text.
CODE = bytes.fromhex("8b 44 24 04 03 c0 40 c3")


def text(value):
    return bytes([len(value)]) + value.encode("ascii")


def record(kind, body):
    whole = struct.pack("<BH", kind, len(body) + 1) + body
    return whole + bytes([-sum(whole) & 255])


def module(name, *records):
    return record(0x80, text(name)) + b"".join(records) + record(0x8A, b"\0")


def function(name, public, code, use32=True):
    names = record(0x96, text("") + text("_TEXT") + text("CODE"))
    if not use32:
        return module(name, names, record(0x98, struct.pack("<BH", 0x28, len(code)) + b"\2\3\1"),
                      record(0x90, b"\0\1" + text(public) + b"\0\0\0"), record(0xA0, b"\1\0\0" + code))
    return module(name, names, record(0x99, struct.pack("<BI", 0xA9, len(code)) + b"\2\3\1"),
                  record(0x91, b"\0\1" + text(public) + bytes(5)), record(0xA1, b"\1" + bytes(4) + code))


def imported(symbol, dll, name="", ordinal=None):
    entry = text(name) if ordinal is None else struct.pack("<H", ordinal)
    return module(symbol, record(0x88, b"\x80\xa0\1" + bytes([ordinal is not None]) + text(symbol) + text(dll) + entry))


# What Watcom's fltused and segdefns modules have and no function has: a name for a number, a segment for the first
# bytes of the data, and the stack.
def number(name, public, value=0, frame=0):
    return module(name, record(0x96, text("") + text("_TEXT") + text("CODE")), record(0x99, struct.pack("<BI", 0xA9, 0) + b"\2\3\1"),
                  record(0x90, b"\0\0" + struct.pack("<H", frame) + text(public) + struct.pack("<H", value) + b"\0"))


def segments(name, public):
    return module(name, record(0x96, b"".join(map(text, ("", "_NULL", "BEGDATA", "STACK")))),
                  record(0x99, struct.pack("<BI", 0xA9, 4) + b"\2\3\1"), record(0x99, struct.pack("<BI", 0x75, 0x10000) + b"\4\4\1"),
                  record(0x90, b"\0\1" + text(public) + b"\0\0\0"), record(0xA0, b"\1\0\0\1\1\1\0"))


def library(modules, page=16):
    out = bytearray(page)
    for data in modules:
        out += data + bytes(-len(data) % page)
    end = len(out)
    out += bytes(-(end + 4) % 512 + 4)
    struct.pack_into("<BH", out, end, 0xF1, len(out) - end - 3)
    struct.pack_into("<BHIH", out, 0, 0xF0, page - 3, len(out), 1)
    return bytes(out + bytes(512))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    cli = parser.parse_args().cli.resolve()
    with tempfile.TemporaryDirectory(prefix="diffzilla-omf-library-") as directory:
        root = Path(directory)
        image, project = root / "image.exe", root / "project"
        original = bytearray(image_bytes())
        original[CODE_RAW:CODE_RAW + len(CODE)] = CODE
        image.write_bytes(original)

        def run(*arguments, code=0):
            result = subprocess.run([str(cli), *map(str, arguments)], capture_output=True, text=True, encoding="utf-8", timeout=120)
            assert result.returncode == code, (arguments, result.returncode, result.stdout[-1500:], result.stderr[-1500:])
            return result

        def edit(name, *operations):
            digest = next(line.split()[-1] for line in run("inspect", project).stdout.splitlines()
                          if line.startswith("Mapping snapshot"))
            request = f'schema_version = 1\ndescription = "{name}"\nbase_digest = "{digest}"\n'
            for operation in operations:
                request += "\n[[edit]]\n" + "".join(f"{k} = {'true' if v is True else v if isinstance(v, int) else json.dumps(v)}\n"
                                                    for k, v in operation.items())
            (root / "request.toml").write_text(request, encoding="utf-8", newline="\n")
            run("edit", project, "--changes", root / "request.toml")

        def rows(pattern):
            return [r for p in sorted(project.glob(pattern)) for r in csv.DictReader(io.StringIO(p.read_text(encoding="utf-8")))]

        run("new", project, "--image", image)
        run("seed", project, "--image", image)
        section = next(line for line in (project / "sections.csv").read_text(encoding="utf-8").splitlines() if ",.text," in line)
        edit("runtime",
             {"op": "module", "id": "runtime", "add": True, "name": "Runtime", "object_path": "runtime/small.obj"},
             {"op": "contribution", "id": "small-code", "add": True, "module": "runtime", "section": section.split(",")[0],
              "rva": CODE_RVA, "size": 8, "kind": "code"},
             {"op": "symbol", "id": "small", "add": True, "name": "small_", "contribution": "small-code",
              "rva": CODE_RVA, "binding": "external", "kind": "function", "size": 8})
        source = rows("sources.csv")[0]["id"] + ":1"

        # One symbol: the library's modules say where it is, and a module can be given by name.
        folder = root / "objects"
        folder.mkdir()
        path = folder / "RUNTIME.LIB"
        path.write_bytes(library([
            function("other", "other_", b"\xc3"), function("SRC\\SMALL.C", "small_", CODE), function("narrow", "narrow_", b"\xc3", False),
            imported("_small@4", "RUNTIME.DLL", "Small"), imported("numbered_", "RUNTIME.DLL", ordinal=7)]))
        base = ("diff", project, "--image", image)
        single = (*base, "--rebuilt-object", path, "--format", "json")
        for extra in ((), ("--archive-member", "small.c"), ("--archive-member", "SRC\\SMALL.C")):
            result = json.loads(run(*single, "--symbol", "small_", *extra).stdout)
            assert result["base_archive"]["member_name"] == "SRC\\SMALL.C", result["base_archive"]
        missing = run(*single, "--symbol", "small_", "--base-symbol", "absent_", code=1).stderr
        assert "No member of the library" in missing and "linker index" not in missing, missing
        narrow = run(*single, "--symbol", "small_", "--base-symbol", "narrow_", code=1).stderr
        assert "module narrow: OMF diff input: " in narrow, narrow
        record_json = json.loads(run(*single, "--symbol", "small_", "--base-symbol", "_small@4", code=3).stdout)
        assert record_json["import_record"] == {"dll": "RUNTIME.DLL", "symbol": "_small@4", "import_name": "Small",
                                                "by_ordinal": False, "ordinal": None, "hint": None, "type": None}, record_json
        assert "The linker makes its thunk" in record_json["message"] and "LINK" not in record_json["message"], record_json

        # Image mode with the library in the objects folder, then with a library record.
        def compare(*extra, code=0):
            return json.loads(run(*base, "--mode", "image", "--rebuilt-root", folder, "--format", "json", *extra, code=code).stdout)
        edit("library", {"op": "library-module", "id": "runtime-library", "add": True, "module": "runtime",
                         "archive": "RUNTIME.LIB", "member": "SRC\\SMALL.C", "provenance": source})
        result = compare(code=1)  # One member cannot be read.
        inputs = [row for row in result["inputs"] if row["path"] == "RUNTIME.LIB"]
        assert [(row["member_name"], row["module_id"]) for row in inputs] == [("SRC\\SMALL.C", "runtime")], inputs
        refused = result["rejected_inputs"]
        assert len(refused) == 1 and refused[0]["error"].startswith("module narrow: OMF diff input: "), refused
        # A module with such names and segments is read, so it doesn't change the status. A frame other than 0 can't be.
        plain = root / "plain"
        plain.mkdir()
        members = [function("SRC\\SMALL.C", "small_", CODE), number("fltused", "_fltused_"), segments("segdefns", "__nullarea")]
        for extra, code in (([], 0), ([number("framed", "framed_", frame=0x40)], 1)):
            (plain / "RUNTIME.LIB").write_bytes(library(members + extra))
            read = json.loads(run(*base, "--mode", "image", "--rebuilt-root", plain, "--format", "json", code=code).stdout)
            assert len(read["rejected_inputs"]) == len(extra), read["rejected_inputs"]
            assert [row["name"] for row in read["symbols"]] == ["small_"], read["symbols"]
        assert read["rejected_inputs"][0]["error"] == \
            "module framed: OMF diff input: public symbols in fixed frame 64 are not supported yet", read["rejected_inputs"]
        report = json.loads(run(*base, "--all", "--rebuilt-root", folder, "--library-root", folder, "--format", "json").stdout)
        unit = next(row for row in report["units"] if row["module_id"] == "runtime")
        assert unit["library"] == {"archive": "RUNTIME.LIB", "member": "SRC\\SMALL.C"} and not unit["diagnostics"], unit
        assert unit["summary"]["strict_percent"] == 100, unit["summary"]

        # In a listed folder the narrow module is a note, until a library record selects it.
        vendor, objects = root / "vendor", root / "empty"
        vendor.mkdir()
        objects.mkdir()
        (vendor / "RUNTIME.LIB").write_bytes(path.read_bytes())
        settings = project / "diff.toml"
        saved = settings.read_bytes() if settings.exists() else None
        settings.write_text("schema_version = 1\nlibrary_paths = ['../vendor']\n", encoding="utf-8", newline="\n")
        listed = (*base, "--mode", "image", "--rebuilt-root", objects, "--format", "json")
        note = json.loads(run(*listed).stdout)
        assert note["rejected_inputs"] == [] and note["skipped_library_files"][0]["unread_modules"] == 1, note["skipped_library_files"]
        edit("unselect", {"op": "library-module", "id": "runtime-library", "remove": True})
        edit("select", {"op": "library-module", "id": "runtime-library", "add": True, "module": "runtime",
                        "archive": "RUNTIME.LIB", "member": "narrow", "provenance": source})
        chosen = json.loads(run(*listed, code=1).stdout)
        assert len(chosen["rejected_inputs"]) == 1 and "skipped_library_files" not in chosen, chosen["rejected_inputs"]
        settings.unlink() if saved is None else settings.write_bytes(saved)

        # Import names, by name and by ordinal.
        names = root / "nt.lib"
        names.write_bytes(library([imported("_GetStdHandle@4", "KERNEL32.dll", "GetStdHandle"),
                                   imported("_ExitProcess@4", "KERNEL32.dll", "ExitProcess"),
                                   imported("_ntohl@4", "WSOCK32.dll", ordinal=23),
                                   imported("_wrong@4", "USER32.DLL", "ExitProcess")]))
        summary = run("import-names", project, "--image", image, "--library", names).stdout
        for name in ("_GetStdHandle@4", "_ExitProcess@4", "_ntohl@4"):
            assert f"-> __imp_{name}" in summary, summary
        assert "3 renamed" in summary, summary

        # An alias module: it declares a weak external and defines nothing.
        aliases = root / "ALIASES.LIB"
        aliases.write_bytes(library([function("code", "code_", b"\xc3"), module(
            "tiny", record(0x8C, text("tiny_") + b"\0" + text("small_") + b"\0"), record(0x88, b"\x80\xa8\1\2"))]))
        applied = run("link-aliases", project, "--image", image, "--library", aliases, "--all").stdout
        assert "add tiny_ -> small_" in applied and "as module aliases/tiny" in applied and "Saved change" in applied, applied
        again = run("link-aliases", project, "--image", image, "--library", aliases, "--all").stdout
        assert "recorded tiny_ -> small_" in again and "Nothing to add" in again, again
        run("check", project)

        # A damaged library is refused as one.
        (root / "bad.lib").write_bytes(path.read_bytes()[:-1])
        bad = run(*base, "--rebuilt-object", root / "bad.lib", "--symbol", "small_", code=1).stderr
        assert "OMF library input: the dictionary is not inside the file" in bad, bad
        print("OMF library workflow passed: symbol, member, image, report, import-names and link-aliases")


if __name__ == "__main__":
    main()
