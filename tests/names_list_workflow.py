"""Names list through the command line: preview, apply, apply again. The PE is never executed.

Writes a names list the way a person or another tool would (a byte order mark, CRLF, a header,
a comment, a quoted name with a comma) and checks that --preview writes nothing and names every
skipped row with its line number, that --apply adds the names as one saved change, that a second
--apply changes nothing and says so, that a list whose functions nothing calls is applied only
with --confirm-uncalled-functions, and that a file that is not comma-separated UTF-8 text is
refused with a plain message. An executable with Watcom debug information gives its own names.
"""
import argparse
import csv
import hashlib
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


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def watcom_debug(symbols):
    """The block that Watcom's linker appends: one module, and code symbols in the first segment."""
    module = bytes(20) + b"\x05a.cpp"
    named = b"".join(struct.pack("<IHHBB", offset, 1, 0, 4, len(name)) + name for offset, name in symbols)
    section = struct.pack("<4IH", 18, 18 + len(module), 18 + len(module) + len(named), 18 + len(module) + len(named), 0) + module + named
    return section + struct.pack("<H4B2HI", 0x8386, 3, 0, 1, 3, 0, 0, len(section) + 14)


def files(project):
    return {path.relative_to(project).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in project.rglob("*")
            if path.is_file() and not any(part.startswith(".") for part in path.relative_to(project).parts)}


def symbols(project):
    return {row["name"]: row for path in sorted(project.glob("symbols/*.csv"))
            for row in csv.DictReader(io.StringIO(path.read_text(encoding="utf-8")))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    cli = args.cli.resolve()
    with tempfile.TemporaryDirectory(prefix="diffzilla-names-list-") as directory:
        root = Path(directory)
        image = root / "image.exe"
        image.write_bytes(image_bytes())

        def run(*arguments, code=0):
            result = subprocess.run([str(cli), *map(str, arguments)], capture_output=True, text=True,
                                    encoding="utf-8", timeout=120)
            require(result.returncode == code, (arguments, result.returncode, result.stdout[-1500:], result.stderr[-1500:]))
            return result.stdout

        project = root / "project-非"
        run("new", project, "--image", image)
        refused = subprocess.run([str(cli), "import-ida", str(project)],
                                 capture_output=True, text=True, encoding="utf-8", timeout=120)
        require(refused.returncode == 2 and "names-list" in refused.stderr,
                "Removed command did not name the names list replacement")
        names = root / "names.csv"
        names.write_bytes("﻿address,name,size,kind\r\n"
                          "# written by hand\r\n"
                          "0x401000,_demo_main\r\n"
                          "401040,\"helper, the one with a comma\",,function\r\n"
                          "0x404000,_demo_array,64\r\n"
                          "0x404000,_demo_array_again\r\n"
                          "0x404040,_demo_next,4,data\r\n"
                          "0x40400G,_typo\r\n"
                          "0x401100,_demo_switch,0x28\r\n".encode("utf-8"))
        before = files(project)

        preview = run("names-list", project, "--image", image, "--file", names, "--preview")
        require(files(project) == before, "A preview wrote to the project")
        for expected in ("4 to add", "3 skipped", "line 5", "line 6", "line 8", "Preview only",
                         "virtual address", "is not stored"):
            require(expected in preview, f"The preview does not say '{expected}':\n{preview}")
        require("_demo_main" in preview and "helper, the one with a comma" in preview,
                "The preview does not list the names it adds")

        report = json.loads(run("names-list", project, "--image", image, "--file", names, "--preview",
                                "--format", "json"))
        require(report["schema"] == "diffzilla.names-list" and report["address_space"] == "va"
                and report["image_base"] == "0x400000" and not report["needs_confirmation"] and not report["applied"],
                "The JSON preview has the wrong frame: " + json.dumps(report)[:800])
        require(report["counts"]["added"] == 4 and report["counts"]["skipped"] == 3
                and report["counts"]["function_sizes_ignored"] == 1, "The JSON counts are wrong: " + json.dumps(report["counts"]))
        rows = {row["line"]: row for row in report["rows"]}
        require(rows[5]["outcome"] == "skip" and "line 6" in rows[5]["reason"], "A repeated address was not explained")
        require(rows[8]["outcome"] == "skip" and rows[8]["address"] is None, "A bad address was not reported as unreadable")
        require(rows[4]["name"] == "helper, the one with a comma" and rows[4]["kind"] == "function",
                "A quoted name with a comma was not kept whole")
        require(rows[9]["outcome"] == "add" and rows[9]["size"] is None, "A function size would be stored")
        require(files(project) == before, "A JSON preview wrote to the project")

        applied = run("names-list", project, "--image", image, "--file", names, "--apply")
        require("Saved change" in applied and "Added 4 names" in applied, "Apply did not save one change:\n" + applied)
        saved = symbols(project)
        require(set(saved) == {"_demo_main", "helper, the one with a comma", "_demo_next", "_demo_switch"},
                "The saved names are wrong: " + repr(sorted(saved)))
        require(int(saved["_demo_next"]["size"], 0) == 4 and saved["_demo_switch"]["size"] == ""
                and saved["_demo_main"]["contribution"] == "" and saved["_demo_main"]["kind"] == "function"
                and saved["_demo_next"]["kind"] == "data", "Saved names have the wrong kind, size or owner: " + repr(saved))
        require(all(row["rva"] for row in saved.values()), "A saved name lost its address")
        sources = list(csv.DictReader(io.StringIO((project / "sources.csv").read_text(encoding="utf-8"))))
        require(any(row["label"] == "names list names.csv"
                    and row["sha256"] == hashlib.sha256(names.read_bytes()).hexdigest() for row in sources),
                "The names list was not recorded as a source")
        after = files(project)

        again = run("names-list", project, "--image", image, "--file", names, "--apply")
        require("Nothing to change" in again and files(project) == after, "A second apply changed something:\n" + again)

        # An RVA row is skipped; twenty functions that nothing calls need the explicit yes.
        other = root / "other.csv"
        other.write_text("0x1000,_rva_not_va\n" + "".join(f"0x{0x401200 + i:x},_unused{i}\n" for i in range(20)),
                         encoding="utf-8")
        asked = run("names-list", project, "--image", image, "--file", other, "--preview")
        for expected in ("Warning: The names list may be for another executable", "--confirm-uncalled-functions",
                         "line 1", "below the image base", "RVA", "20 to add"):
            require(expected in asked, f"The preview does not say '{expected}':\n{asked}")
        held = run("names-list", project, "--image", image, "--file", other, "--apply", code=3)
        require("Nothing was written" in held and "--confirm-uncalled-functions" in held,
                "Apply did not ask for confirmation plainly:\n" + held)
        held_json = json.loads(run("names-list", project, "--image", image, "--file", other, "--apply",
                                   "--format", "json", code=3))
        require(held_json["needs_confirmation"] and not held_json["applied"], "The JSON does not say the apply was held")
        require(files(project) == after, "A list that needs confirmation wrote to the project")
        confirmed = run("names-list", project, "--image", image, "--file", other, "--apply", "--confirm-uncalled-functions")
        require("Added 20 names" in confirmed, "A confirmed list was not applied:\n" + confirmed)
        after = files(project)

        def refused(name, data, *parts):
            path = root / name
            path.write_bytes(data)
            result = subprocess.run([str(cli), "names-list", str(project), "--image", str(image), "--file", str(path),
                                     "--preview"], capture_output=True, text=True, encoding="utf-8", timeout=120)
            require(result.returncode == 1 and all(part in result.stderr for part in parts)
                    and "Nothing" not in result.stdout,
                    (name, result.returncode, result.stdout[-800:], result.stderr[-800:]))
        refused("utf16.csv", "address,name\r\n0x401000,_a\r\n".encode("utf-16"), "UTF-16", "UTF-8")
        refused("semicolons.csv", b"address;name\r\n0x401000;_a\r\n", "semicolons", "commas")
        refused("tabs.csv", b"0x401000\t_a\n", "tabs", "commas")
        refused("old-mac.csv", b"0x401000,_a\r0x401010,_b\r", "CR", "LF")
        refused("no-name.csv", b"address,comment\n0x401000,x\n", "address and name")
        require(files(project) == after, "A refused file wrote to the project")
        # A header column that is not read is ignored, and the preview names it in text and JSON.
        commented = root / "commented.csv"
        commented.write_bytes(b"address,name,comment\n0x401300,_commented,entry\n")
        noted = run("names-list", project, "--image", image, "--file", commented, "--preview")
        require('ignored: "comment"' in noted and "1 to add" in noted, "The preview does not name the ignored column:\n" + noted)
        noted_json = json.loads(run("names-list", project, "--image", image, "--file", commented, "--preview", "--format", "json"))
        require(any('"comment"' in warning for warning in noted_json["warnings"]) and noted_json["counts"]["added"] == 1,
                "The JSON preview does not name the ignored column: " + json.dumps(noted_json)[:800])
        require(files(project) == after, "A preview wrote to the project")

        # The original can have the names itself.
        named_image = root / "named.exe"
        named_image.write_bytes(image_bytes() + watcom_debug([(0, b"W?demo_main$n()v"), (0x40, b"helper_"), (0x700000, b"_nowhere")]))
        named_project = root / "named"
        run("new", named_project, "--image", named_image)
        from_image = run("names-list", named_project, "--image", named_image, "--file", named_image, "--apply")
        require("Added 2 names" in from_image and "line 3" in from_image and "in no section" in from_image,
                "The names in the executable were not added:\n" + from_image)
        require({name: int(row["rva"], 0) for name, row in symbols(named_project).items()} ==
                {"W?demo_main$n()v": 0x1000, "helper_": 0x1040}, "The executable's names have wrong addresses")
        refused("plain.exe", image_bytes(), "no Watcom debug information")
        refused("other.exe", named_image.read_bytes(), "another executable")

        result = subprocess.run([str(cli), "names-list", str(project), "--image", str(image), "--file", str(names)],
                                capture_output=True, text=True, encoding="utf-8", timeout=120)
        require(result.returncode == 2, "names-list without --preview or --apply was accepted")
        usage = run("--help")
        require("names-list PROJECT --image EXE --file NAMES.csv|EXE (--preview | --apply [--confirm-uncalled-functions])" in usage
                and "virtual address" in usage, "The help does not describe the names list")
    print("names list workflow passed")


if __name__ == "__main__":
    main()
