"""A drafted relink manifest binds MAP origins through project records; inputs are never executed."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile


wlink_header = """WATCOM Linker Version 10.6
Created on:       96/05/06 12:00:00
Executable Image: linked.exe
|   Segments   |
_TEXT                  CODE                          0001:00000000   00000010
|   Memory Map   |
"""


def archive_member(name, data):
    header = (name + "/").ljust(16) + "0".ljust(12) + "0".ljust(6) + "0".ljust(6) + "100644".ljust(8) + str(len(data)).ljust(10) + "`\n"
    assert len(header) == 60
    return b"!<arch>\n" + header.encode("ascii") + data + (b"\n" if len(data) % 2 else b"")


def archive(members):
    return b"!<arch>\n" + b"".join(archive_member(name, data)[8:] for name, data in members)


def import_record(symbol, hint):
    # A short import record from KERNEL32.dll, code imported by its undecorated name.
    names = symbol.encode() + b"\0KERNEL32.dll\0"
    return struct.pack("<HHHHIIHH", 0, 0xFFFF, 0, 0x14C, 0, len(names), hint, 3 << 2) + names


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-link-inputs-draft-") as temporary:
        root = Path(temporary) / "case"
        subprocess.run([str(args.driver.resolve()), "--emit", str(root)], check=True, timeout=30)
        cli = str(args.cli.resolve())
        project = root / "project"

        def run(command, expected=0):
            result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=60)
            assert result.returncode == expected, (command, result.returncode, result.stdout[-3000:], result.stderr)
            return result

        def draft(map_file, *extra, expected=0):
            return run([cli, "link-inputs", str(project), "--map", str(map_file), "--rebuilt-root", str(root), *extra], expected)

        def collection(manifest, map_file):
            # The relink differs from the original file, so the comparison finds something: exit 3.
            result = run([cli, "diff", str(project), "--mode", "linked", "--image", str(root / "original.exe"),
                          "--rebuilt-exe", str(root / "linked.exe"), "--map", str(map_file),
                          "--link-inputs", str(manifest), "--all", "--format", "json"], 3)
            return json.loads(result.stdout)["results"]["symbolic"]

        map_file = root / "linked.map"
        made = draft(map_file)
        value = json.loads(made.stdout)
        assert value["schema"] == "diffzilla.link-inputs" and value["schema_version"] == 1
        # The draft does not pin the MAP: every link writes a new one.
        assert "map_sha256" not in value, value
        assert [(i["id"], i["map_object"], i["unit"]) for i in value["inputs"]] == [("unit", "unit.obj", "unit")], value
        assert Path(value["inputs"][0]["path"]) == (root / "unit.obj").resolve()
        assert "1 bound to units" in made.stderr and "Review the draft" in made.stderr

        # The draft is a valid manifest and binds the unit as a reviewed one does.
        drafted = root / "drafted.json"
        draft(map_file, "--out", str(drafted))
        assert json.loads(drafted.read_bytes()) == value
        draft(map_file, "--out", str(drafted), expected=1)
        reviewed = json.loads((root / "inputs.json").read_bytes())
        reviewed["inputs"][0]["unit"] = "unit"
        (root / "reviewed.json").write_text(json.dumps(reviewed), encoding="utf-8")
        expected = collection(root / "reviewed.json", map_file)
        actual = collection(drafted, map_file)
        assert actual["summary"] == expected["summary"] and actual["original_coverage"] == expected["original_coverage"]
        assert actual["linked_inputs"]["inputs"][0]["unit"] == "unit"
        # Every link writes a new MAP; the draft still applies to it.
        relinked = root / "relinked.map"
        relinked.write_bytes(map_file.read_bytes() + b"\n")
        assert hashlib.sha256(relinked.read_bytes()).digest() != hashlib.sha256(map_file.read_bytes()).digest()
        assert collection(drafted, relinked)["summary"] == actual["summary"]
        # A list that pins the MAP by hand is still checked, and the refusal says what to do.
        pinned = json.loads(drafted.read_bytes())
        pinned["map_sha256"] = hashlib.sha256(map_file.read_bytes()).hexdigest()
        (root / "pinned.json").write_text(json.dumps(pinned), encoding="utf-8")
        stale = run([cli, "diff", str(project), "--mode", "linked", "--image", str(root / "original.exe"),
                     "--rebuilt-exe", str(root / "linked.exe"), "--map", str(relinked),
                     "--link-inputs", str(root / "pinned.json"), "--all", "--format", "json"], 1)
        assert "earlier build of the MAP" in stale.stderr and "remove map_sha256" in stale.stderr, stale.stderr

        # A missing object is skipped rather than drafted into a refused manifest.
        elsewhere = root / "elsewhere"
        elsewhere.mkdir()
        empty = run([cli, "link-inputs", str(project), "--map", str(map_file), "--rebuilt-root", str(elsewhere)])
        assert json.loads(empty.stdout)["inputs"] == [] and "not found" in empty.stderr

        # diff.toml says where the object was really built, so the draft looks there.
        moved = root / "moved" / "objects"
        moved.mkdir(parents=True)
        shutil.copyfile(root / "unit.obj", moved / "unit.obj")
        settings = project / "diff.toml"
        kept = settings.read_bytes() if settings.exists() else None
        settings.write_text('schema_version = 1\n\n[units.unit]\nobject_path = "moved/objects/unit.obj"\n', encoding="utf-8", newline="\n")
        relocated = json.loads(draft(map_file).stdout)
        assert Path(relocated["inputs"][0]["path"]) == (moved / "unit.obj").resolve(), relocated
        assert relocated["inputs"][0]["unit"] == "unit"
        if kept is None:
            settings.unlink()
        else:
            settings.write_bytes(kept)

        # A library origin: with an archive only it binds to the unit of that file name, or
        # is listed without a unit when there is none; a reviewed library record binds it to that module.
        (root / "runtime.lib").write_bytes(archive_member("unit.obj", (root / "unit.obj").read_bytes()))
        library_map = root / "library.map"
        library_map.write_bytes(map_file.read_bytes().replace(b" unit.obj", b" runtime:unit.obj"))
        unbound = draft(library_map)
        inputs = json.loads(unbound.stdout)["inputs"]
        assert len(inputs) == 1 and inputs[0]["unit"] == "unit" and inputs[0]["member"] == "unit.obj", inputs
        assert inputs[0]["map_object"] == "runtime:unit.obj" and "no library module record" not in unbound.stderr
        # LINK's output folder is searched too, because LIB's output often sits outside the objects.
        beside = root / "beside"
        beside.mkdir()
        shutil.copyfile(library_map, beside / "library.map")
        shutil.move(root / "runtime.lib", beside / "runtime.lib")
        moved_library = json.loads(draft(beside / "library.map").stdout)["inputs"]
        assert Path(moved_library[0]["path"]) == (beside / "runtime.lib").resolve(), moved_library
        # Libraries can be in several folders, and each --library-root adds one.
        nothing_here = root / "nothing-here"
        nothing_here.mkdir()
        several = json.loads(draft(library_map, "--library-root", str(nothing_here), "--library-root", str(beside)).stdout)["inputs"]
        assert Path(several[0]["path"]) == (beside / "runtime.lib").resolve(), several
        shutil.move(beside / "runtime.lib", root / "runtime.lib")
        (root / "runtime.lib").write_bytes(archive_member("other.obj", (root / "unit.obj").read_bytes()))
        other_map = root / "other.map"
        other_map.write_bytes(map_file.read_bytes().replace(b" unit.obj", b" runtime:other.obj"))
        nameless = draft(other_map)
        nameless_inputs = json.loads(nameless.stdout)["inputs"]
        assert len(nameless_inputs) == 1 and "unit" not in nameless_inputs[0], nameless_inputs
        assert "listed without a unit" in nameless.stderr
        (root / "runtime.lib").write_bytes(archive_member("unit.obj", (root / "unit.obj").read_bytes()))
        bare_manifest = root / "bare.json"
        bare_manifest.write_text(unbound.stdout, encoding="utf-8")
        bare = collection(bare_manifest, library_map)
        # LIB stores the path it was given while LINK prints only the file name:
        # the draft names the stored member, which the manifest then selects.
        unit_bytes = (root / "unit.obj").read_bytes()
        (root / "runtime.lib").write_bytes(archive_member("o\\unit.obj", unit_bytes))
        stored_draft = draft(library_map).stdout
        stored = json.loads(stored_draft)["inputs"]
        assert len(stored) == 1 and stored[0]["member"] == "o\\unit.obj", stored
        stored_manifest = root / "stored.json"
        stored_manifest.write_text(stored_draft, encoding="utf-8")
        selected = collection(stored_manifest, library_map)
        assert selected["summary"] == bare["summary"] and selected["original_coverage"] == bare["original_coverage"]
        # A list written by hand may give the member's file name alone, in any case.
        short = json.loads(stored_draft)
        short["inputs"][0]["member"] = "UNIT.OBJ"
        short_manifest = root / "short.json"
        short_manifest.write_text(json.dumps(short), encoding="utf-8")
        assert collection(short_manifest, library_map)["summary"] == bare["summary"]
        # WLINK's map gives an object by its file and then its module, and a library member the same way.
        wlink = root / "wlink.map"

        def wlink_map(*modules, symbol="_unit_"):
            wlink.write_text(wlink_header + "".join(f"Module: {module}\n0001:00000000  {symbol}\n" for module in modules)
                             + "\n|   Linker Statistics   |\nEntry point address:    0001:00000000\n",
                             encoding="ascii", newline="\r\n")
            return wlink

        plain = draft(wlink_map(r"unit.obj(C:\src\unit.cpp)"))
        assert [(i["map_object"], i["unit"]) for i in json.loads(plain.stdout)["inputs"]] == [
            (r"unit.obj(C:\src\unit.cpp)", "unit")], plain.stdout
        assert "mangledname" not in plain.stderr, plain.stderr
        from_library = json.loads(draft(wlink_map("runtime.lib(unit.obj)")).stdout)["inputs"]
        assert [(i["member"], Path(i["path"])) for i in from_library] == [("o\\unit.obj", (root / "runtime.lib").resolve())], from_library
        readable = draft(wlink_map("unit.obj(unit.cpp)", symbol="void near unit( void )"))
        assert "option mangledname" in readable.stderr, readable.stderr
        unlisted = draft(wlink_map(), expected=1)
        assert "lists no modules" in unlisted.stderr and "SORT GLOBAL" in unlisted.stderr, unlisted.stderr
        # A DLL origin is a set of import records, and the import library's descriptor objects
        # share the DLL's name. LINK makes the thunks and IAT entries: a note, not a warning.
        (root / "kernel32.lib").write_bytes(archive([("KERNEL32.dll", import_record("_GetTickCount@0", 1)),
                                                     ("KERNEL32.dll", import_record("_Sleep@4", 2)),
                                                     ("KERNEL32.dll", unit_bytes), ("KERNEL32.dll", unit_bytes)]))
        rows = map_file.read_bytes().splitlines(keepends=True)
        at = next(n for n, row in enumerate(rows) if row.rstrip().endswith(b" unit.obj"))
        name = rows[at].split()[1]
        rows.insert(at + 1, rows[at].replace(name, b"__imp__GetTickCount@0", 1).replace(b" unit.obj", b" kernel32:KERNEL32.dll"))
        dll_map = root / "dll.map"
        dll_map.write_bytes(b"".join(rows))
        with_dll = draft(dll_map)
        assert [i["map_object"] for i in json.loads(with_dll.stdout)["inputs"]] == ["unit.obj"], with_dll.stdout
        assert ("kernel32:KERNEL32.dll: 2 import records; LINK makes the thunks and IAT entries, compared under Imports"
                in with_dll.stderr), with_dll.stderr
        assert "several archive members" not in with_dll.stderr, with_dll.stderr
        assert "1 import DLL compared under Imports, 0 skipped" in with_dll.stderr, with_dll.stderr
        # An archive without an object of that file name skips the origin.
        (root / "runtime.lib").write_bytes(archive_member("other.obj", unit_bytes))
        missing = draft(library_map)
        assert json.loads(missing.stdout)["inputs"] == [] and "no object member with this file name" in missing.stderr
        (root / "runtime.lib").write_bytes(archive_member("unit.obj", unit_bytes))
        changes = root / "library.toml"
        (project / "sources.csv").write_bytes(b"id,label,sha256,records\ndraft-test,Synthetic library," + b"a" * 64 + b",1\n")
        digest = next(line.split()[-1] for line in run([cli, "inspect", str(project)]).stdout.splitlines()
                      if line.startswith("Mapping snapshot"))
        changes.write_text(f'schema_version = 1\ndescription = "library"\nbase_digest = "{digest}"\n\n[[edit]]\nop = "library-module"\nid = "unit-library"\nadd = true\nmodule = "unit"\n'
                           'archive = "runtime.lib"\nmember = "unit.obj"\nprovenance = "draft-test:1"\n', encoding="utf-8", newline="\n")
        run([cli, "edit", str(project), "--changes", str(changes)])
        bound = draft(library_map)
        library_value = json.loads(bound.stdout)
        entry = library_value["inputs"][0]
        assert (entry["id"], entry["unit"], entry["member"]) == ("unit", "unit", "unit.obj"), library_value
        assert Path(entry["path"]) == (root / "runtime.lib").resolve()
        library_manifest = root / "library.json"
        library_manifest.write_text(bound.stdout, encoding="utf-8")
        member = collection(library_manifest, library_map)
        assert member["original_coverage"] == expected["original_coverage"]
        assert member["linked_inputs"]["inputs"][0]["unit"] == "unit"
        # A library record that selects the DLL's member is still a set of import records, left out with a note.
        digest = next(line.split()[-1] for line in run([cli, "inspect", str(project)]).stdout.splitlines()
                      if line.startswith("Mapping snapshot"))
        changes.write_text(f'schema_version = 1\ndescription = "dll record"\nbase_digest = "{digest}"\n\n'
                           '[[edit]]\nop = "library-module"\nid = "unit-library"\nremove = true\n\n'
                           '[[edit]]\nop = "library-module"\nid = "k32-library"\nadd = true\nmodule = "unit"\n'
                           'archive = "kernel32.lib"\nmember = "KERNEL32.dll"\nprovenance = "draft-test:1"\n',
                           encoding="utf-8", newline="\n")
        run([cli, "edit", str(project), "--changes", str(changes)])
        recorded = draft(dll_map)
        assert all(i["map_object"] != "kernel32:KERNEL32.dll" for i in json.loads(recorded.stdout)["inputs"]), recorded.stdout
        assert ("kernel32:KERNEL32.dll: 2 import records; LINK makes the thunks and IAT entries, compared under Imports"
                in recorded.stderr), recorded.stderr
        assert "1 import DLL compared under Imports" in recorded.stderr, recorded.stderr
        c_runtime(args, Path(temporary) / "crt-case", run)
    print("Drafted link inputs bind objects and library members and match a reviewed manifest.")


def c_runtime(args, root, run):
    """The C runtime library is found through library_paths, and its absolute __except_list settles fs:[0]."""
    subprocess.run([str(args.driver.resolve()), "--emit-crt", str(root)], check=True, timeout=30)
    cli, project, map_file = str(args.cli.resolve()), root / "project", root / "linked.map"

    def draft():
        return run([cli, "link-inputs", str(project), "--map", str(map_file), "--rebuilt-root", str(root)])

    def entry(listed):
        manifest = root / "listed.json"
        manifest.write_text(listed.stdout, encoding="utf-8")
        # The relink differs from the original file, so the comparison finds something: exit 3.
        result = run([cli, "diff", str(project), "--mode", "linked", "--image", str(root / "original.exe"),
                      "--rebuilt-exe", str(root / "linked.exe"), "--map", str(map_file), "--link-inputs", str(manifest),
                      "--symbol", "entry", "--link-input", "unit", "--format", "json"], 3)
        return json.loads(result.stdout)["results"]["symbolic"]

    left_out = draft()
    assert not any(i["map_object"].startswith("LIBC:") for i in json.loads(left_out.stdout)["inputs"]), left_out.stdout
    assert "LIBC.lib was not found" in left_out.stderr and "exception frames stay unfinished" in left_out.stderr, left_out.stderr
    assert "library_paths" in left_out.stderr
    unfinished = entry(left_out)
    assert unfinished["strict_percent"] < 100 and unfinished["verified_fields"] == 2, unfinished
    # A library_paths entry names the library itself or its folder; either way the draft looks there.
    for value in ("../crt/LIBC.lib", "../crt"):
        (project / "diff.toml").write_text(f'schema_version = 1\nlibrary_paths = ["{value}"]\n', encoding="utf-8", newline="\n")
        found = draft()
        runtime = [i for i in json.loads(found.stdout)["inputs"] if i["map_object"] == "LIBC:exsup.obj"]
        assert len(runtime) == 1 and Path(runtime[0]["path"]) == (root / "crt" / "LIBC.lib").resolve(), found.stdout
        assert "was not found" not in found.stderr, found.stderr
        exact = entry(found)
        assert exact["strict_percent"] == 100 and exact["verified_fields"] == 3, exact


if __name__ == "__main__":
    main()
