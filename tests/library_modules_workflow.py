"""Library modules (plan 6.5): a module recorded as a static-library member.

Exports the reviewed synthetic workspace, wraps the Storage object in a
hand-built archive, and records Storage as a member of that library. The
aggregate report then compares Storage with the archive member and totals it
apart from decompilation progress; image mode attributes the member to the
library module. Malformed records refuse without changing the mapping. The PE
is never executed.
"""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import sys as _sys
_sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import project_format  # noqa: E402  (derived schema and features, as the tool reads them)
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
from support.native_model import by_name, model
from support.native_setup import prepare_workspace


def archive(members):
    """Minimal COFF archive: '!<arch>' and plain members, no linker index."""
    out = bytearray(b"!<arch>\n")
    for name, data in members:
        header = f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{'100666':<8}{len(data):<10}`\n".encode("ascii")
        out += header + data + (b"\n" if len(data) % 2 else b"")
    return bytes(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-library-modules-") as directory:
        runner = prepare_workspace(args.cli.resolve(), Path(directory) / "work", "Ready")
        output = runner.workspace / "output" / "library"
        runner.export(runner.project, "--image", runner.image, "--all", "--out", output)
        objects = output / "objects"
        libraries = runner.workspace / "output" / "libraries"
        libraries.mkdir()
        storage_object = (objects / "storage.obj").read_bytes()
        (libraries / "VENDOR.LIB").write_bytes(archive([("other.obj", (objects / "workshop.obj").read_bytes()),
                                                         ("storage.obj", storage_object)]))
        value = model(runner.project)
        storage = by_name(value["modules"], "Storage")["id"]
        workshop = by_name(value["modules"], "Workshop")["id"]
        sources = list(csv.DictReader(io.StringIO((runner.project / "sources.csv").read_text(encoding="utf-8"))))
        source = sources[0]["id"] + ":1"

        def record(**fields):
            return {"op": "library-module", "id": "storage-library", "add": True, "module": storage,
                    "archive": "VENDOR.LIB", "provenance": source, **fields}

        # Malformed records refuse.
        for bad in (record(archive="libs/VENDOR.LIB"), record(archive="VENDOR.DLL"), record(module="missing"),
                    record(provenance="nosuch:1"), record(member="bad\tname")):
            runner.edit([bad], "Bad library", expected=1)
        controls = 1

        runner.edit([record()], "Storage comes from a library")
        manifest = project_format.derived_manifest(runner.project)
        assert manifest["required_features"].get("library-modules") == 1 and manifest["schema_version"] == 3, manifest
        runner.run("check", runner.project)
        runner.edit([record(id="second")], "Second record", expected=1)
        controls += 2

        def report(*extra, expected=0):
            return json.loads(runner.run("diff", runner.project, "--image", runner.image, "--all",
                                         "--rebuilt-root", objects, "--format", "json", *extra, expected=expected).stdout)

        def percent(group):
            value = group["summary"]["strict_percent"]
            return f"{(min(value, 99.99) if value < 100 else value):.2f}%"

        def strict_line(json_report, *extra):
            """The text report labels the overall figure and its project and library parts."""
            text = runner.run("diff", runner.project, "--image", runner.image, "--all", "--rebuilt-root", objects,
                              "--format", "text", *extra).stdout
            scopes = f"{percent(json_report['decompilation'])} project units"
            if json_report["library"] is not None:
                scopes += f"; {percent(json_report['library'])} library units"
            line = f"{percent(json_report)} strict, all units ({scopes}); "
            assert any(row.startswith(line) and row.endswith("% code-only") for row in text.splitlines()), (line, text)
            assert any(row.startswith("Project units: Code ") for row in text.splitlines()), text
            return text

        # The library unit compares with its archive member, not storage.obj.
        (objects / "storage.obj").unlink()
        result = report("--library-root", libraries)
        units = {row["module_id"]: row for row in result["units"]}
        assert units[storage]["library"] == {"archive": "VENDOR.LIB", "member": "storage.obj"}, units[storage]
        assert units[storage]["object_sha256"] == hashlib.sha256(storage_object).hexdigest(), units[storage]
        assert units[workshop]["library"] is None and not units[storage]["diagnostics"], units
        assert result["decompilation"]["summary"] == units[workshop]["summary"], result["decompilation"]
        assert result["library"]["summary"] == units[storage]["summary"], result["library"]
        assert units[storage]["summary"]["strict_percent"] == 100, units[storage]["summary"]
        assert "100.00% library units" in strict_line(result, "--library-root", libraries)
        controls += 3

        # Libraries come from several folders: a root without the archive is passed over for the next.
        empty = runner.workspace / "output" / "no-libraries"
        empty.mkdir()
        result = report("--library-root", empty, "--library-root", libraries)
        units = {row["module_id"]: row for row in result["units"]}
        assert units[storage]["object_sha256"] == hashlib.sha256(storage_object).hexdigest(), units[storage]
        result = report("--library-root", empty, expected=3)
        units = {row["module_id"]: row for row in result["units"]}
        assert units[storage]["object_sha256"] is None and units[storage]["diagnostics"], units[storage]
        controls += 2

        # Without a library root, the unit reports what is missing.
        result = report(expected=3)
        units = {row["module_id"]: row for row in result["units"]}
        assert units[storage]["object_sha256"] is None and units[storage]["diagnostics"], units[storage]
        runner.run("diff", runner.project, "--image", runner.image, "--symbol", "_demo_main",
                   "--library-root", libraries, expected=2)
        controls += 1

        # Storage is named by the library record. The duplicate Workshop member is
        # unused: its definitions belong to the loose, non-library Workshop module.
        mixed = runner.workspace / "output" / "mixed"
        shutil.copytree(objects, mixed)
        shutil.copy(libraries / "VENDOR.LIB", mixed / "VENDOR.LIB")
        image = json.loads(runner.run("diff", runner.project, "--image", runner.image, "--mode", "image",
                                      "--rebuilt-root", mixed, "--format", "json").stdout)
        library_inputs = [row for row in image["inputs"] if row["path"] == "VENDOR.LIB"]
        assert sorted(row["module_id"] or "" for row in library_inputs) == [storage], library_inputs
        assert [row["member_name"] for row in library_inputs] == ["storage.obj"], library_inputs
        assert image["summary"]["unused_library_members"] == 1, image["summary"]
        assert image["summary"]["ownership_disagreements"] == 0 and image["summary"]["not_built"] == 0, image["summary"]
        controls += 1

        # Removing the record restores an ordinary module.
        runner.edit([{"op": "library-module", "id": "storage-library", "remove": True}], "Not a library")
        (objects / "storage.obj").write_bytes(storage_object)
        result = report("--library-root", libraries)
        assert all(row["library"] is None for row in result["units"]) and result["library"] is None, result["units"]
        assert "library units" not in strict_line(result, "--library-root", libraries)
        controls += 2
    print(f"Library modules: archive member comparison and separate totals; {controls} controls passed")


if __name__ == "__main__":
    main()
