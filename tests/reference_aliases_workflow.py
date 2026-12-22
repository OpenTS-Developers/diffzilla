"""Fill in the library aliases of relocations from rebuilt objects; the PE is never executed.

Each function of the mapping calls __open. The object calls it as _open, which a generated OLDNAMES-style library
declares, or by its own name. reference-aliases records the alias where both calls are at the same offset, and only
lists every other case.
"""
import argparse
import json
from pathlib import Path
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import common_symbols_workflow as common
from link_aliases_workflow import alias_member, archive, coff
from support.synthetic_fixture import image_bytes

CALLEE = 0x11F0
CALL, RET = b"\xe8", b"\xc3"


def mov(value):
    return b"\xb8" + struct.pack("<I", value)


# Name, the original's code, your code. A string is a call to that name, and __open or __other in the original.
FUNCTIONS = [
    ("same", ["__open", RET], ["_open", RET]),
    ("differs", [mov(1), "__open", RET], [mov(2), "_open", RET]),
    ("both", ["__open", "__open", RET], ["_open", "__open", RET]),
    ("moved", ["__open", RET], [mov(1), "_open", RET]),
    ("unknown", ["__open", RET], ["_elsewhere", RET]),
    ("twin", ["__other", RET], ["_open", RET]),
    ("removed", ["__open", RET], [mov(1), RET]),
    ("absent", ["__open", RET], None),
]


def assemble(code, address):
    """The bytes, and the offset and name of each call. address gives the destination of a call, or None for zero."""
    data, calls = b"", []
    for part in code:
        if isinstance(part, bytes):
            data += part
            continue
        calls.append((len(data) + 1, part))
        data += CALL + struct.pack("<i", 0 if address is None else CALLEE - (address + len(data) + 5))
    return data, calls


def rebuilt_object(functions):
    """An i386 object with one .text section, an external symbol per function and one per called name."""
    text, fields, names = b"", [], {}
    for name, _, code in functions:
        if code is None:
            continue
        text += b"\xcc" * (-len(text) % 16)
        start = len(text)
        names["_" + name] = (start, 1)
        data, calls = assemble(code, None)
        text += data
        fields += [(start + offset, target) for offset, target in calls]
    for _, target in fields:
        names.setdefault(target, (0, 0))
    order = list(names)
    strings, records = bytearray(4), b""
    for name, (value, section) in names.items():
        raw = name.encode()
        short = raw.ljust(8, b"\0") if len(raw) <= 8 else struct.pack("<II", 0, len(strings))
        if len(raw) > 8:
            strings += raw + b"\0"
        records += short + struct.pack("<IhHBB", value, section, 0x20, 2, 0)
    struct.pack_into("<I", strings, 0, len(strings))
    relocations = b"".join(struct.pack("<IIH", offset, order.index(target), 20) for offset, target in fields)
    raw_at = 60
    section = struct.pack("<8sIIIIIIHHI", b".text", 0, 0, len(text), raw_at, raw_at + len(text), 0, len(fields), 0, 0x60500020)
    header = struct.pack("<HHIIIHH", 0x14C, 1, 0, raw_at + len(text) + len(relocations), len(order), 0, 0)
    return header + section + text + relocations + records + bytes(strings)


class Case(common.Case):
    def __init__(self, cli, root):
        self.cli, self.root = cli, root
        self.image, self.project, self.objects = root / "retail.exe", root / "project", root / "objects"
        image = bytearray(image_bytes())
        operations = [dict(op="module", id=name, add=True, name=name, object_path=name + ".obj") for name in ("game", "crt", "extra")]
        placed = []
        for number, (name, code, _) in enumerate(FUNCTIONS):
            rva = 0x1000 + 0x20 * number
            data, calls = assemble(code, rva)
            image[0x400 + rva - 0x1000:0x400 + rva - 0x1000 + len(data)] = data
            placed.append((name, rva, len(data), calls))
        image[0x400 + CALLEE - 0x1000:0x406 + CALLEE - 0x1000] = b"\xb8\x2a\0\0\0\xc3"
        self.image.write_bytes(bytes(image))
        self.run("new", self.project, "--image", self.image, "--name", "Aliases")
        text = next(row["id"] for row in common.rows(self.project / "sections.csv") if row["name"] == ".text")
        operations.append(dict(op="contribution", id="crt-code", add=True, module="crt", section=text, rva=CALLEE, size=6, kind="code"))
        for symbol, name in (("open", "__open"), ("other", "__other")):
            operations.append(dict(op="symbol", id=symbol, add=True, name=name, kind="function", contribution="crt-code", rva=CALLEE, size=6,
                                   binding="external"))
        for name, rva, size, calls in placed:
            operations += [dict(op="contribution", id=name + "-code", add=True, module="game", section=text, rva=rva, size=size, kind="code"),
                           dict(op="symbol", id=name, add=True, name="_" + name, kind="function", contribution=name + "-code", rva=rva,
                                size=size, binding="external")]
            operations += [dict(op="relocation", id=f"{name}-{n}", add=True, contribution=name + "-code", source=rva + offset, kind="rel32",
                                target="open" if target == "__open" else "other", addend=0, observed_target=CALLEE, state="accepted")
                           for n, (offset, target) in enumerate(calls)]
        self.edit(*operations)
        self.objects.mkdir()
        (self.objects / "game.obj").write_bytes(rebuilt_object(FUNCTIONS))
        library, names = root / "OLDNAMES.LIB", root / "names"
        names.mkdir()
        (names / "names.obj").write_bytes(coff([("_open", 0, 2, None), ("_open_too", 0, 2, None)]))
        library.write_bytes(archive([("open.obj/", alias_member("_open", "__open")), ("opentoo.obj/", alias_member("_open_too", "__open"))]))
        self.run("link-aliases", self.project, "--image", self.image, "--library", library, "--rebuilt-root", names)
        self.aliases = {json.loads(row["detail"])["name"]: row["id"] for path in sorted(self.project.glob("evidence/*.csv"))
                        for row in common.rows(path) if row["kind"] == "weak-external-v1"}

    def fill(self, *options, code=0):
        return self.run("reference-aliases", self.project, "--image", self.image, "--rebuilt-root", self.objects, *options, code=code)

    def rows(self, *options, code=0):
        document = json.loads(self.fill("--json", *options, code=code))
        return {row["relocation"]: row for row in document["relocations"]}, document

    def files(self):
        return {path.relative_to(self.project).as_posix(): path.read_bytes() for path in self.project.rglob("*")
                if path.is_file() and ".local" not in path.relative_to(self.project).parts}

    def recorded(self):
        names = {value: name for name, value in self.aliases.items()}
        return {row["id"]: names[row["alias"]] for path in sorted(self.project.glob("relocs/**/*.csv")) for row in common.rows(path)
                if row.get("alias")}


def workflow(cli, root):
    case = Case(cli, root)
    before = case.files()
    rows, document = case.rows("--preview")
    expected = {"same-0": "set", "differs-0": "set", "both-0": "set", "both-1": "own-name", "moved-0": "suggested", "unknown-0": "skipped",
                "twin-0": "skipped", "removed-0": "skipped", "absent-0": "skipped"}
    assert {name: row["status"] for name, row in rows.items()} == expected, json.dumps(document, indent=1)
    reasons = {name: row["reason"] for name, row in rows.items() if row["reason"]}
    assert "no library alias" in reasons["unknown-0"] and "is an alias of __open" in reasons["twin-0"], reasons
    assert reasons["removed-0"] == "no aligned instruction" and "no function that pairs" in reasons["absent-0"], reasons
    assert (rows["moved-0"]["offset"], rows["moved-0"]["your_offset"], rows["moved-0"]["alias_id"]) == (1, 6, case.aliases["_open"]), rows["moved-0"]
    assert document["objects_read"] == 1 and document["functions_compared"] == 7 and document["change"] is None, document
    text = case.fill("--preview")
    assert "set _open (alias of __open): 3 relocations in 1 module" in text and "Preview only" in text, text
    assert case.files() == before, "A preview changed the mapping"

    filled = {"same-0": "_open", "differs-0": "_open", "both-0": "_open"}
    text = case.fill()
    assert "Saved change" in text and case.recorded() == filled, (text, case.recorded())
    case.run("check", case.project)
    after = case.files()
    text = case.fill()
    assert "already recorded: 3" in text and "Nothing to change" in text and case.files() == after, text

    # An alias that is set already stays, unless --replace is given. The target's own name then clears it.
    case.edit(dict(op="relocation", id="same-0", alias=case.aliases["_open_too"]), dict(op="relocation", id="both-1", alias=case.aliases["_open"]),
              dict(op="relocation", id="moved-0", alias=case.aliases["_open_too"]))
    changed = dict(filled, **{"same-0": "_open_too", "both-1": "_open", "moved-0": "_open_too"})
    assert "Nothing to change" in case.fill() and case.recorded() == changed, case.recorded()
    rows, document = case.rows("--replace")
    assert {name for name, row in rows.items() if row["status"] == "differs"} == {"same-0", "both-1", "moved-0"}, rows
    assert document["change"] and case.recorded() == dict(filled, **{"moved-0": "_open_too"}), case.recorded()
    case.run("undo", case.project, "--change", document["change"])
    assert case.recorded() == changed, "One undo did not restore the aliases"
    case.edit(*(dict(op="relocation", id=name, alias="") for name in changed))
    assert not case.recorded()

    assert case.rows("--module", "crt", "--preview")[0] == {} and len(case.rows("--module", "game", "--preview")[0]) == len(expected)
    # A link uses an object's own _open and not the library's alias.
    before = case.files()
    (case.objects / "extra.obj").write_bytes(coff([("_open", -1, 2, None)]))
    rows, _ = case.rows()
    assert all(row["status"] != "set" for row in rows.values()) and "defines _open" in rows["same-0"]["reason"], rows["same-0"]
    # An object that cannot be read might define it.
    (case.objects / "extra.obj").write_bytes(b"\x4c\x01\x01\0")
    text = case.fill(code=1)
    assert "cannot read" in text and "extra.obj" in text and "Nothing is applied" in text, text
    (case.objects / "extra.obj").unlink()
    (case.objects / "game.obj").unlink()
    text = case.fill()
    assert "9 relocations in 1 module without an object" in text and "Nothing to change" in text, text
    assert case.files() == before, "A run without a result changed the mapping"
    print("reference-aliases workflow passed: preview, fill, rerun, replace, undo, definitions, unreadable and missing objects")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-reference-aliases-") as directory:
        workflow(args.cli.resolve(), Path(directory))


if __name__ == "__main__":
    main()
