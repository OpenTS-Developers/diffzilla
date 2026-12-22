"""Export a relocation that records a library alias, verify the package, and link its object against the library.

The mapping's caller calls __open under the name _open. The exported object refers to _open, which is an undefined
external and not a weak one, so only the library's alias member can resolve it. The linked image is read, never run.
"""
import argparse
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import common_symbols_workflow as common
from link_aliases_workflow import alias_member, archive, coff
import verify_export
import verify_replicated_data
from support.synthetic_fixture import image_bytes

TABLE = "reference-aliases-v1.csv"
CALLER, CALLEE = 0x1000, 0x1040


def retail():
    """The synthetic image, with a caller of six bytes: call __open; ret."""
    image = bytearray(image_bytes())
    image[0x400:0x406] = b"\xe8" + struct.pack("<i", CALLEE - (CALLER + 5)) + b"\xc3"
    image[0x440:0x446] = b"\xb8\x2a\0\0\0\xc3"
    return bytes(image)


def indexed_archive(members):
    """An archive with the symbol index that LINK needs. members is (file name, the name it defines, contents)."""
    names = b"".join(name.encode() + b"\0" for _, name, _ in members)
    at, offsets = 8 + 60 + 4 + 4 * len(members) + len(names), []
    for _, _, contents in members:
        at += at % 2
        offsets.append(at)
        at += 60 + len(contents)
    index = struct.pack(f">{1 + len(members)}I", len(members), *offsets) + names
    return archive([("/", index), *((file, contents) for file, _, contents in members)])


class Case(common.Case):
    def __init__(self, cli, root):
        self.cli, self.root = cli, root
        self.image, self.project = root / "retail.exe", root / "project"
        self.image.write_bytes(retail())
        self.run("new", self.project, "--image", self.image, "--name", "Alias")
        text = next(row["id"] for row in common.rows(self.project / "sections.csv") if row["name"] == ".text")
        operations = [dict(op="module", id=name, add=True, name=name, object_path=name + ".obj") for name in ("game", "crt")]
        for owner, symbol, name, rva in (("game", "caller", "_caller", CALLER), ("crt", "open", "__open", CALLEE)):
            operations += [dict(op="contribution", id=owner + "-code", add=True, module=owner, section=text, rva=rva, size=6, kind="code"),
                           dict(op="symbol", id=symbol, add=True, name=name, kind="function", contribution=owner + "-code", rva=rva,
                                size=6, binding="external")]
        self.edit(*operations, dict(op="relocation", id="call", add=True, contribution="game-code", source=CALLER + 1, kind="rel32",
                                    target="open", addend=0, observed_target=CALLEE, state="accepted"))
        self.library, objects = root / "OLDNAMES.LIB", root / "objects"
        self.library.write_bytes(indexed_archive([("open.obj/", "_open", alias_member("_open", "__open"))]))
        objects.mkdir()
        (objects / "game.obj").write_bytes(coff([("_open", 0, 2, None)]))
        self.run("link-aliases", self.project, "--image", self.image, "--library", self.library, "--rebuilt-root", objects)
        self.alias = next(row["id"] for path in sorted(self.project.glob("evidence/*.csv")) for row in common.rows(path)
                          if row["kind"] == "weak-external-v1")

    def export(self, name):
        package = self.root / name
        self.run("export", self.project, "--image", self.image, "--out", package, "--all", code=3)
        return package

    def verify(self, package, module="game", ok=True):
        return super().verify(package, module, ok)


def externals(contents):
    """The name, section, value and storage class of every symbol of an object that is not a section symbol."""
    table, count = struct.unpack_from("<II", contents, 8)
    index, found = 0, []
    while index < count:
        name, value, section, _, storage, auxiliary = struct.unpack_from("<8sIhHBB", contents, table + 18 * index)
        if storage != 3:
            found.append((name.rstrip(b"\0").decode("ascii"), section, value, storage))
        index += 1 + auxiliary
    return found


def link(case, linker, package, output, *extra, ok=True):
    """Links the package's two objects, with _caller as the entry point."""
    done = subprocess.run([str(linker), "/NOLOGO", "/MACHINE:X86", "/SUBSYSTEM:CONSOLE", "/ENTRY:caller", "/NODEFAULTLIB", "/SAFESEH:NO",
                           "/DYNAMICBASE:NO", "/INCREMENTAL:NO", f"/OUT:{case.root / output}", *map(str, extra),
                           *(str(common.object_path(package, unit)) for unit in ("game", "crt"))],
                          capture_output=True, text=True, errors="replace", timeout=60)
    assert (done.returncode == 0) == ok, (output, done.stdout, done.stderr)
    return done.stdout + done.stderr


def called_bytes(contents):
    """The six bytes that the entry point's call goes to."""
    pe = struct.unpack_from("<I", contents, 0x3C)[0]
    count, optional = struct.unpack_from("<H", contents, pe + 6)[0], struct.unpack_from("<H", contents, pe + 20)[0]

    def at(rva):
        for n in range(count):
            size, start, raw_size, raw = struct.unpack_from("<4I", contents, pe + 24 + optional + 40 * n + 8)
            if start <= rva < start + max(size, raw_size):
                return raw + rva - start
        raise AssertionError(hex(rva))

    entry = struct.unpack_from("<I", contents, pe + 40)[0]
    call = at(entry)
    assert contents[call] == 0xE8
    target = at(entry + 5 + struct.unpack_from("<i", contents, call + 1)[0])
    return contents[target:target + 6]


def workflow(cli, root, linker):
    case = Case(cli, root)
    before = case.export("before")
    assert not (before / TABLE).exists()
    assert ("__open", 0, 0, 2) in externals(common.object_path(before, "game").read_bytes())
    assert "relocation_aliases" not in case.verify(before)["counts"]

    case.edit(dict(op="relocation", id="call", alias=case.alias))
    package = case.export("package")
    symbols = externals(common.object_path(package, "game").read_bytes())
    assert ("_open", 0, 0, 2) in symbols and all(symbol[0] != "__open" for symbol in symbols), symbols
    row, = common.rows(package / TABLE)
    assert (row["relocation"], row["alias"], row["name"], row["default_symbol"], row["default_name"]) == \
        ("call", case.alias, "_open", "open", "__open"), row
    assert case.verify(package)["counts"]["relocation_aliases"] == 1
    assert "relocation_aliases" not in case.verify(package, "crt")["counts"]
    assert common.object_path(before, "crt").read_bytes() == common.object_path(package, "crt").read_bytes()
    native = verify_replicated_data.Native(case.project)
    assert native.tables["relocs"]["call"]["alias"] == case.alias and not native.absolute_columns

    # The verifier works out the alias from the project, so a package that agrees with itself is not enough.
    stale = verify_export.reference_aliases(package)
    assert len(stale) == 1
    refusal = subprocess.run([sys.executable, "-B", str(ROOT / "tools/verify_export.py"), "--project", str(case.project), "--export",
                              str(before), "--image", str(case.image), "--module", "game"], capture_output=True, text=True, timeout=60)
    assert refusal.returncode != 0, "The verifier took a package without the project's alias"

    def value(column, text):
        def change(rows):
            rows[0][column] = text
        return common.table(TABLE, change)

    def key(replacement):
        def change(copy):
            path = copy / "export.toml"
            text = path.read_text(encoding="utf-8")
            assert "reference_alias_version = 1\n" in text
            path.write_text(text.replace("reference_alias_version = 1\n", replacement), encoding="utf-8", newline="\n")
        return change

    for name, change, message in (
            ("name", value("name", "_other"), "Exact relocation aliases"),
            ("record", value("alias", "other"), "Exact relocation aliases"),
            ("default", value("default_name", "_other"), "Exact relocation aliases"),
            ("duplicate", common.table(TABLE, lambda rows: rows.append(dict(rows[0]))), "Duplicate Relocation alias"),
            ("unit", value("unit", "nobody"), "unknown object"),
            ("no-table", lambda copy: (copy / TABLE).unlink(), "manifest version"),
            ("no-key", key(""), "manifest version"),
            ("version", key("reference_alias_version = true\n"), "manifest version")):
        refusal = case.verify(common.changed(case, package, "bad-" + name, change), ok=False)
        assert message in refusal, (name, refusal)

    # The replicated-data reader takes the alias column only together with its key.
    unmarked = root / "unmarked"
    shutil.copytree(case.project, unmarked, ignore=shutil.ignore_patterns(".local"))
    manifest = unmarked / "project.toml"
    text = manifest.read_text(encoding="utf-8")
    assert "reference_alias_version = 1\n" in text
    manifest.write_text(text.replace("reference_alias_version = 1\n", ""), encoding="utf-8", newline="\n")
    try:
        verify_replicated_data.Native(unmarked)
    except ValueError:
        pass
    else:
        raise AssertionError("The replicated-data reader took an alias without its key")

    if linker:
        missing = link(case, linker, package, "missing.exe", ok=False)
        assert re.search(r"LNK2001|LNK2019", missing) and "_open" in missing, missing
        link(case, linker, package, "linked.exe", case.library)
        assert called_bytes((root / "linked.exe").read_bytes()) == b"\xb8\x2a\0\0\0\xc3"

    case.edit(dict(op="relocation", id="call", alias=""))
    cleared = case.export("cleared")
    files = lambda folder: {path.relative_to(folder).as_posix(): path.read_bytes() for path in folder.rglob("*") if path.is_file()}
    assert files(cleared) == files(before), "Clearing the alias did not give the first package"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--link", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-alias-export-") as directory:
        workflow(args.cli.resolve(), Path(directory), args.link)
    print(json.dumps({"linked": bool(args.link)}))


if __name__ == "__main__":
    main()
