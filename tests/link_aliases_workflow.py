"""Library aliases recorded from a generated OLDNAMES-style library; the PE is never executed.

The library's members define nothing and each declares one weak alias (storage class 105, search 3), as VC6
OLDNAMES.LIB's open.obj declares _open -> __open. link-aliases records the aliases that the rebuilt objects
refer to: a preview writes nothing, the change adds a module, a library-module record and a weak declaration,
and a second run adds nothing. A default the mapping does not have and a name the mapping already gives an
address are listed and not recorded. export --all leaves the alias module out, and --module writes its weak
external. Once the alias module defines an absolute symbol, export --all writes it. The independent verifier
expects the same units. Nothing is linked, extracted or executed.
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
import tomllib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from support.synthetic_fixture import image_bytes


def archive(members):
    data = bytearray(b"!<arch>\n")
    for name, payload in members:
        header = (name.encode().ljust(16) + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6)
                  + b"100644".ljust(8) + str(len(payload)).encode().ljust(10) + b"`\n")
        data += header + payload
        if len(data) % 2:
            data += b"\n"
    return bytes(data)


def coff(symbols, machine=0x14C):
    """An object with no sections. Each symbol is (name, section, storage class, weak default index or None)."""
    strings = bytearray(4)
    records = b""
    count = 0
    for name, section, storage, default in symbols:
        raw = name.encode()
        if len(raw) <= 8:
            short = raw.ljust(8, b"\0")
        else:
            short = struct.pack("<II", 0, len(strings))
            strings += raw + b"\0"
        records += short + struct.pack("<IhHBB", 0, section, 0, storage, 1 if default is not None else 0)
        count += 1
        if default is not None:
            # Weak external auxiliary record: the default's symbol index and the search characteristic.
            records += struct.pack("<II", default, 3) + bytes(10)
            count += 1
    struct.pack_into("<I", strings, 0, len(strings))
    return struct.pack("<HHIIIHH", machine, 0, 0, 20, count, 0, 0) + records + bytes(strings)


def weak_externals(data):
    """(name, default, search) for each class-105 symbol of an i386 COFF object."""
    symbols_at, count = struct.unpack_from("<II", data, 8)
    strings = symbols_at + 18 * count
    names, result, index = [], [], 0
    while index < count:
        at = symbols_at + 18 * index
        raw = data[at:at + 8]
        name = (data[strings + struct.unpack_from("<I", raw, 4)[0]:].split(b"\0")[0] if raw[:4] == b"\0\0\0\0"
                else raw.rstrip(b"\0")).decode()
        storage, aux = data[at + 16], data[at + 17]
        names.append(name)
        if storage == 105 and aux:
            default, search = struct.unpack_from("<II", data, at + 18)
            result.append((index, name, default, search))
        names.extend([""] * aux)
        index += 1 + aux
    return [(name, names[default], search) for _, name, default, search in result]


def alias_member(alias, default, machine=0x14C):
    return coff([(default, 0, 2, None), (alias, 0, 105, 0)], machine)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    cli = args.cli.resolve()
    with tempfile.TemporaryDirectory(prefix="diffzilla-link-aliases-") as directory:
        root = Path(directory)
        image = root / "image.exe"
        image.write_bytes(image_bytes())

        def run(*arguments, ok=True, code=None):
            result = subprocess.run([str(cli), *map(str, arguments)], capture_output=True, text=True,
                                    encoding="utf-8", timeout=120)
            if code is not None:
                assert result.returncode == code, (arguments, result.returncode, result.stdout[-800:], result.stderr[-800:])
            elif ok is not None:
                assert (result.returncode == 0) == ok, (arguments, result.stdout[-800:], result.stderr[-800:])
            return result

        def files(project):
            return {p.relative_to(project).as_posix(): p.read_bytes() for p in project.rglob("*")
                    if p.is_file() and ".local" not in p.relative_to(project).parts}

        def rows(project, pattern):
            return [r for p in sorted(project.glob(pattern)) for r in csv.DictReader(io.StringIO(p.read_text(encoding="utf-8")))]

        project = root / "project"
        run("new", project, "--image", image)
        text = next(line for line in (project / "sections.csv").read_text().splitlines() if ",.text," in line)
        operations = [
            {"op": "module", "id": "crt", "add": True, "name": "CRT", "object_path": "crt.obj"},
            {"op": "contribution", "id": "crt-code", "add": True, "module": "crt", "section": text.split(",")[0],
             "rva": 0x1040, "size": 0xE8, "kind": "code"},
            {"op": "symbol", "id": "open", "add": True, "name": "__open", "contribution": "crt-code",
             "rva": 0x1040, "binding": "external", "kind": "function", "size": 12},
            # The mapping spells this library function by its alias name.
            {"op": "symbol", "id": "wcsicmp", "add": True, "name": "_wcsicmp", "contribution": "crt-code",
             "rva": 0x1100, "binding": "external", "kind": "function", "size": 0x28}]
        digest = next(line.split()[-1] for line in run("inspect", project).stdout.splitlines()
                      if line.startswith("Mapping snapshot"))
        request = f'schema_version = 1\ndescription = "crt"\nbase_digest = "{digest}"\n'
        for operation in operations:
            request += "\n[[edit]]\n" + "".join(f"{k} = {'true' if v is True else v if isinstance(v, int) else json.dumps(v)}\n"
                                                for k, v in operation.items())
        (root / "request.toml").write_text(request, encoding="utf-8", newline="\n")
        run("edit", project, "--changes", root / "request.toml")

        library = root / "OLDNAMES.LIB"
        library.write_bytes(archive([
            # VC6 OLDNAMES.LIB writes its alias members with machine 0.
            ("open.obj/", alias_member("_open", "__open", machine=0)),
            ("lseek.obj/", alias_member("_lseek", "__lseek")),
            ("wcsicmp.obj/", alias_member("_wcsicmp", "__wcsicmp")),
            ("close.obj/", alias_member("_close", "__close")),
            # A member that defines an external is code, not an alias member.
            ("defines.obj/", coff([("_defined", -1, 2, None), ("_strdup", 0, 105, 0)])),
        ]))
        objects = root / "objects"
        objects.mkdir()
        (objects / "game.obj").write_bytes(coff([(name, 0, 2, None) for name in ("_open", "_lseek", "_wcsicmp", "_strdup")]))

        before = files(project)
        usage = run("link-aliases", project, "--image", image, "--library", library, code=2)
        assert "--rebuilt-root" in usage.stderr, usage.stderr
        preview = run("link-aliases", project, "--image", image, "--library", library, "--rebuilt-root", objects,
                      "--preview").stdout
        assert files(project) == before, "A preview changed the mapping"
        assert "OLDNAMES.LIB: 4 members declare weak aliases and define nothing; 3 aliases checked, 1 that no rebuilt" \
            in preview, preview
        assert "add _open -> __open (search 3, open.obj) as module oldnames/open" in preview, preview
        assert "unresolved _lseek -> __lseek" in preview and "no external mapping symbol" in preview, preview
        assert "alias-spelling _wcsicmp -> __wcsicmp" in preview and "symbol wcsicmp is named _wcsicmp" in preview, preview
        assert "_strdup" not in preview and "_close" not in preview, preview
        assert "1 to add, 0 already recorded, 1 unresolved, 1 where the mapping uses the alias spelling" in preview, preview
        assert "Preview only" in preview, preview

        applied = run("link-aliases", project, "--image", image, "--library", library, "--rebuilt-root", objects).stdout
        assert "Saved change" in applied, applied
        modules = [tomllib.loads(p.read_text(encoding="utf-8")) for p in sorted(project.glob("modules/*.toml"))]
        alias_module = next(m for m in modules if m["object_path"] == "oldnames/open.obj")
        assert alias_module["name"] == "oldnames/open" and alias_module.get("origin") == "library", modules
        assert not alias_module.get("contributions"), alias_module
        evidence = rows(project, "evidence/*.csv")
        weak = [r for r in evidence if r["kind"] == "weak-external-v1"]
        assert len(weak) == 1 and weak[0]["entity"] == "open", weak
        detail = json.loads(weak[0]["detail"])
        assert detail == {"version": 1, "unit_kind": "module", "unit": alias_module["id"], "name": "_open",
                          "fallback_kind": "symbol", "search": 3}, detail
        member = [r for r in evidence if r["kind"] == "library-module-v1"]
        assert len(member) == 1 and member[0]["entity"] == alias_module["id"], member
        assert json.loads(member[0]["detail"]) == {"version": 1, "archive": "OLDNAMES.LIB", "member": "open.obj"}, member
        assert any(r["sha256"] == hashlib.sha256(library.read_bytes()).hexdigest()
                   and r["label"] == "OLDNAMES.LIB (one record per byte)"
                   for r in rows(project, "sources.csv")), "The source is not the archive"
        run("check", project)

        after = files(project)
        again = run("link-aliases", project, "--image", image, "--library", library, "--rebuilt-root", objects).stdout
        assert "recorded _open -> __open" in again and "Nothing to add" in again, again
        assert files(project) == after, "A second run changed the mapping"

        # export --all leaves the alias module out: the link takes it from the library. --module still writes it.
        whole = run("export", project, "--image", image, "--out", root / "package", "--all", code=3)
        assert "of 1 modules" in whole.stdout and "oldnames/open" not in whole.stdout, whole.stdout
        units = rows(root / "package", "units.csv")
        assert all("oldnames" not in json.dumps(u) for u in units), units
        one = run("export", project, "--image", image, "--out", root / "member", "--module", "oldnames/open")
        assert "oldnames/open  exported" in one.stdout, one.stdout
        weak = weak_externals((root / "member" / "objects" / "oldnames" / "open.obj").read_bytes())
        assert weak == [("_open", "__open", 3)], weak
        def verify(package, module, blocked=False):
            result = subprocess.run([sys.executable, "-B", str(ROOT / "tools/verify_export.py"), "--project", str(project),
                                     "--image", str(image), "--export", str(package), "--module", module],
                                    capture_output=True, text=True, encoding="utf-8", timeout=120)
            if blocked:
                # Export blocks crt in this mapping. The verifier checks the unit set before it finds that
                # the selected unit was not exported.
                assert result.returncode != 0 and "Selected unit exported" in result.stderr, (package, result.stderr[-800:])
                return None
            assert result.returncode == 0, (package, module, result.stdout[-800:], result.stderr[-800:])
            return json.loads(result.stdout)
        # The independent verifier expects the same --all selection: without the alias module.
        verify(root / "package", "crt", blocked=True)
        # A library module that defines an absolute symbol still exports under --all, and the verifier expects it.
        digest = next(line.split()[-1] for line in run("inspect", project).stdout.splitlines()
                      if line.startswith("Mapping snapshot"))
        (root / "absolute.toml").write_text(
            f'schema_version = 1\ndescription = "absolute"\nbase_digest = "{digest}"\n\n[[edit]]\nop = "symbol"\nadd = true\n'
            f'id = "fixed"\nname = "__except_list"\nbinding = "external"\nkind = "data"\nabsolute_value = 0\n'
            f'module = "{alias_module["id"]}"\n', encoding="utf-8", newline="\n")
        run("edit", project, "--changes", root / "absolute.toml")
        defining = run("export", project, "--image", image, "--out", root / "defining", "--all", ok=None)
        assert defining.returncode in (0, 3), (defining.stdout[-800:], defining.stderr[-800:])
        assert any(u["module"] == alias_module["id"] for u in rows(root / "defining", "units.csv")), "--all left out the defining module"
        verify(root / "defining", "crt", blocked=True)
        counts = verify(root / "defining", "oldnames/open")["counts"]
        assert counts["owned_definitions"] == 1, counts
        every = run("link-aliases", project, "--image", image, "--library", library, "--all", "--preview").stdout
        assert "unresolved _close -> __close" in every and "recorded _open" in every and "Nothing to add" in every, every
        print("link-aliases workflow passed: preview, apply, rerun, export, unresolved default, alias spelling")


if __name__ == "__main__":
    main()
