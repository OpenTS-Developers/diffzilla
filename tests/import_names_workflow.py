"""Import address table names verified by explicit import libraries.

Seeds the authored synthetic PE's imports, then renames them from generated
i386 libraries: short-import records (VC6 style, by name and by ordinal) and a
long-format import object (VC5 style). Ambiguous, conflicting and unmatched
imports keep their names. Nothing is linked, extracted or executed.
"""
import argparse
import csv
import hashlib
import io
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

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


def short_import(public, dll, name_type, ordinal_or_hint=0, machine=0x14C):
    strings = public.encode() + b"\0" + dll.encode() + b"\0"
    return struct.pack("<HHHHIIHH", 0, 0xFFFF, 0, machine, 0, len(strings), ordinal_or_hint, name_type << 2) + strings


def long_import(public, stem, name, hint=0):
    """A minimal pre-VC6 import object: __imp_ slot in .idata$5 naming .idata$6."""
    names = struct.pack("<H", hint) + name.encode() + b"\0"
    names += b"\0" * (len(names) % 2)
    slot = b"\0" * 4
    header_size, section_size = 20, 40
    raw5 = header_size + 2 * section_size
    reloc5 = raw5 + len(slot)
    raw6 = reloc5 + 10
    symbols_at = raw6 + len(names)
    strings = bytearray(b"\0\0\0\0")

    def symbol_name(text):
        if len(text) <= 8:
            return text.encode().ljust(8, b"\0")
        offset = len(strings)
        strings.extend(text.encode() + b"\0")
        return struct.pack("<II", 0, offset)
    records = b""
    for section, length, relocations in ((1, len(slot), 1), (2, len(names), 0)):
        records += symbol_name(".idata$" + ("5" if section == 1 else "6")) + struct.pack("<IhHBB", 0, section, 0, 3, 1)
        records += struct.pack("<IHHIHB", length, relocations, 0, 0, 0, 0) + b"\0" * 3
    records += symbol_name(public) + struct.pack("<IhHBB", 0, 1, 0, 2, 0)
    records += symbol_name("__IMPORT_DESCRIPTOR_" + stem) + struct.pack("<IhHBB", 0, 0, 0, 2, 0)
    struct.pack_into("<I", strings, 0, len(strings))
    sections = (b".idata$5" + struct.pack("<IIIIIIHHI", 0, 0, len(slot), raw5, reloc5, 0, 1, 0, 0xC0300040)
                + b".idata$6" + struct.pack("<IIIIIIHHI", 0, 0, len(names), raw6, 0, 0, 0, 0, 0xC0200040))
    header = struct.pack("<HHIIIHH", 0x14C, 2, 0, symbols_at, 6, 0, 0)
    # DIR32NB (7) from the slot to the .idata$6 section symbol (index 2).
    return header + sections + slot + struct.pack("<IIH", 0, 2, 7) + names + records + bytes(strings)


def dll_descriptor(dll, descriptor=None, optional=True):
    """Authored descriptor metadata, including section-class characteristics."""
    descriptor = descriptor or "__IMPORT_DESCRIPTOR_" + dll.rsplit(".", 1)[0]
    extra = 224 if optional else 0
    table = 20 + extra
    raw2, relocs = table + 80, table + 100
    raw6 = relocs + 30
    payload = dll.encode("ascii") + b"\0"
    symbols_at = raw6 + len(payload)
    strings = bytearray(4)
    def symbol_name(value):
        value=value.encode("ascii")
        if len(value)<=8:
            return value.ljust(8,b"\0")
        offset=len(strings);strings.extend(value+b"\0")
        return struct.pack("<II",0,offset)
    records=b""
    for value,number,section,storage in (
            (descriptor,0,1,2),(".idata$2",0xc0000040,1,104),(".idata$6",0,2,3),
            (".idata$4",0xc0000040,0,104),(".idata$5",0xc0000040,0,104),
            ("__NULL_IMPORT_DESCRIPTOR",0,0,2),("\x7fNULL_THUNK_DATA",0,0,2)):
        records+=symbol_name(value)+struct.pack("<IhHBB",number,section,0,storage,0)
    struct.pack_into("<I",strings,0,len(strings))
    header=struct.pack("<HHIIIHH",0x14c,2,0,symbols_at,7,extra,0x100)
    opt=(struct.pack("<H",0x10b)+bytes(222)) if optional else b""
    sections=(struct.pack("<8sIIIIIIHHI",b".idata$2",0,0,20,raw2,relocs,0,3,0,0xc0300040)+
              struct.pack("<8sIIIIIIHHI",b".idata$6",0,0,len(payload),raw6,0,0,0,0,0xc0200040))
    relocations=b"".join(struct.pack("<IIH",offset,target,7) for offset,target in ((0,3),(12,2),(16,4)))
    return header+opt+sections+bytes(20)+relocations+payload+records+bytes(strings)


class Case:
    def __init__(self, cli, root):
        self.cli, self.root = cli, root
        self.image = root / "image.exe"
        self.image.write_bytes(image_bytes())

    def run(self, *arguments, ok=True):
        result = subprocess.run([str(self.cli), *map(str, arguments)], capture_output=True, text=True,
                                encoding="utf-8", timeout=120)
        assert (result.returncode == 0) == ok, (arguments, result.stdout[-800:], result.stderr[-800:])
        return result

    def library(self, name, members):
        path = self.root / name
        path.write_bytes(archive(members))
        return path

    def names(self, project, library, preview=False, ok=True):
        return self.run("import-names", project, "--image", self.image, "--library", library,
                        *(["--preview"] if preview else []), ok=ok)


def files(project):
    return {p.relative_to(project).as_posix(): p.read_bytes() for p in project.rglob("*")
            if p.is_file() and ".local" not in p.relative_to(project).parts}


def symbols(project):
    return {r["name"]: r for p in sorted(project.glob("symbols/*.csv"))
            for r in csv.DictReader(io.StringIO(p.read_text(encoding="utf-8")))}


def table(project, pattern):
    return [r for p in sorted(project.glob(pattern)) for r in csv.DictReader(io.StringIO(p.read_text(encoding="utf-8")))]


def safe_import_projection_controls(case, library):
    original = image_bytes()
    pe = struct.unpack_from("<I", original, 0x3C)[0]
    optional = pe + 24
    section_count = struct.unpack_from("<H", original, pe + 6)[0]
    section_table = optional + struct.unpack_from("<H", original, pe + 20)[0]

    def offset(rva):
        for index in range(section_count):
            base = section_table + index * 40
            start, size, raw = struct.unpack_from("<III", original, base + 12)
            if start <= rva < start + size:
                return raw + rva - start
        raise AssertionError(("RVA has no authored backing", hex(rva)))

    imports = struct.unpack_from("<I", original, optional + 96 + 8)[0]
    descriptor = offset(imports)
    assert any(original[descriptor + 20:descriptor + 40]), "Fixture needs two DLL groups"
    first_iat = struct.unpack_from("<I", original, descriptor + 16)[0]
    second_library = struct.unpack_from("<I", original, descriptor + 20 + 12)[0]
    aliases = bytearray(original)
    aliases[descriptor + 20:descriptor + 40] = aliases[descriptor:descriptor + 20]
    image = case.root / "agreeing-aliases.exe"
    image.write_bytes(aliases)
    project = case.root / "agreeing-aliases"
    case.run("new", project, "--image", image)
    case.run("seed", project, "--image", image)
    assert set(symbols(project)) == {"__imp__GetStdHandle", "__imp__ExitProcess"}
    before = files(project)
    result = case.run("import-names", project, "--image", image, "--library", library, "--preview")
    assert "2 imports: 1 renamed" in result.stdout, result.stdout
    assert files(project) == before
    controls = 1

    variants = []
    bound = bytearray(original)
    struct.pack_into("<II", bound, descriptor, first_iat, 1)
    variants.append(("bound-alias", bound, "identities are unavailable"))
    fallback = bytearray(original)
    struct.pack_into("<II", fallback, descriptor, 0, 1)
    variants.append(("bound-fallback", fallback, "identities are unavailable"))
    conflict = bytearray(aliases)
    struct.pack_into("<I", conflict, descriptor + 20 + 12, second_library)
    variants.append(("conflicting-alias", conflict, "conflicting IAT"))
    short_range = bytearray(original)
    struct.pack_into("<I", short_range, optional + 96 + 12 * 8 + 4, 4)
    variants.append(("short-iat", short_range, "outside the declared import address table"))
    for label, content, diagnostic in variants:
        image = case.root / (label + ".exe")
        image.write_bytes(content)
        project = case.root / label
        case.run("new", project, "--image", image)
        before = files(project)
        result = case.run("seed", project, "--image", image, ok=False)
        assert diagnostic in result.stderr, result.stderr
        assert files(project) == before, (label, "Refused seeding changed canonical files")
        if label != "short-iat":
            result = case.run("import-names", project, "--image", image, "--library", library, ok=False)
            assert diagnostic in result.stderr, result.stderr
            assert files(project) == before, (label, "Refused naming changed canonical files")
        controls += 1
    return controls


def spelling_controls(case):
    """Two DLL names that differ only in case come from two libraries, and each library serves its own."""
    image = case.root / "spellings.exe"
    content = image_bytes()
    assert content.count(b"WSOCK32.dll\0\0") == 1
    image.write_bytes(content.replace(b"WSOCK32.dll\0\0", b"kernel32.dll\0"))
    seeded = case.root / "spellings"
    case.run("new", seeded, "--image", image)
    case.run("seed", seeded, "--image", image)

    def names(dll):
        library = case.library("spelled.lib", [("a/", short_import("_GetStdHandle@4", dll, 3)), ("b/", short_import("_ByNumber@4", dll, 0, 23))])
        return case.run("import-names", seeded, "--image", image, "--library", library, "--preview").stdout

    upper, folded, other = names("KERNEL32.dll"), names("kernel32.dll"), names("Kernel32.DLL")
    assert "1 renamed" in upper and "-> __imp__GetStdHandle@4" in upper, upper
    assert "1 renamed" in folded and "-> __imp__ByNumber@4" in folded, folded
    # The executable has neither, so the case changed on the way and says nothing.
    assert "2 renamed" in other, other
    return 3


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-import-names-") as directory:
        case = Case(args.cli.resolve(), Path(directory))
        project = case.root / "project"
        case.run("new", project, "--image", case.image)
        case.run("seed", project, "--image", case.image)
        seeded = symbols(project)
        for name in ("__imp__GetStdHandle", "__imp__ExitProcess", "__imp__WSOCK32_23"):
            assert name in seeded, sorted(seeded)
        controls = 0

        short = case.library("short.lib", [
            ("KERNEL32.dll/", short_import("_GetStdHandle@4", "KERNEL32.dll", 3)),
            ("WSOCK32.dll/", short_import("_socket@12", "WSOCK32.dll", 0, 23)),
            ("USER32.dll/", short_import("_MessageBoxA@16", "USER32.dll", 3)),
            # Another machine is not i386 evidence.
            ("KERNEL32.dll/", short_import("_ExitProcess@4", "KERNEL32.dll", 3, machine=0x8664))])
        before = files(project)
        report = case.names(project, short, preview=True).stdout
        assert "3 imports: 2 renamed, 0 current, 1 unmatched" in report, report
        assert "__imp__GetStdHandle -> __imp__GetStdHandle@4" in report and "-> __imp__socket@12" in report, report
        assert files(project) == before, "Preview changed the mapping"
        controls += 1

        case.names(project, short)
        renamed = symbols(project)
        assert {"__imp__GetStdHandle@4", "__imp__socket@12", "__imp__ExitProcess"} <= set(renamed), sorted(renamed)
        assert renamed["__imp__GetStdHandle@4"]["id"] == seeded["__imp__GetStdHandle"]["id"], "Rename changed identity"
        library_hash = hashlib.sha256(short.read_bytes()).hexdigest()
        source = next(r for r in table(project, "sources*.csv") if r["label"] == "short.lib#import-names")
        assert source["sha256"] == library_hash and source["records"] == "2", source
        evidence = [r for r in table(project, "evidence/*.csv") if r["kind"] == "import-name"]
        assert sorted(r["record"] for r in evidence) == ["1", "2"] and all(r["source"] == source["id"] for r in evidence)
        assert any("WSOCK32.dll ordinal 23 is __imp__socket@12" in r["detail"] and "was __imp__WSOCK32_23" in r["detail"]
                   for r in evidence), evidence
        case.run("check", project)
        # Repeating with the same library changes nothing.
        stable = files(project)
        report = case.names(project, short).stdout
        assert "0 renamed, 2 current" in report and files(project) == stable, report
        controls += 1

        # A VC5-style long-format import object names ExitProcess.
        legacy = case.library("legacy.lib", [("entry.obj/", long_import("__imp__ExitProcess@4", "KERNEL32", "ExitProcess", 7)), ("descriptor.obj/", dll_descriptor("KERNEL32.dll"))])
        report = case.names(project, legacy).stdout
        assert "1 renamed" in report and "__imp__ExitProcess -> __imp__ExitProcess@4" in report, report
        assert "__imp__ExitProcess@4" in symbols(project)
        controls += 1

        # Two records disagreeing about one import are ambiguous; a used name conflicts.
        fresh = case.root / "fresh"
        case.run("new", fresh, "--image", case.image)
        case.run("seed", fresh, "--image", case.image)
        ambiguous = case.library("ambiguous.lib", [
            ("KERNEL32.dll/", short_import("_GetStdHandle@4", "KERNEL32.dll", 3)),
            ("KERNEL32.dll/", short_import("_GetStdHandle@8", "kernel32.DLL", 3))])
        before = files(fresh)
        report = case.names(fresh, ambiguous).stdout
        assert "1 ambiguous" in report and files(fresh) == before, report
        controls += 1
        taken = case.root / "taken"
        shutil.copytree(fresh, taken, ignore=shutil.ignore_patterns(".local"))
        rows = symbols(taken)
        digest = next(line.split()[-1] for line in case.run("inspect", taken).stdout.splitlines()
                      if line.startswith("Mapping snapshot"))
        request = case.root / "taken.toml"
        request.write_text(f'schema_version = 1\ndescription = "take"\nbase_digest = "{digest}"\n\n[[edit]]\n'
                           f'op = "symbol"\nid = "{rows["__imp__ExitProcess"]["id"]}"\nname = "__imp__GetStdHandle@4"\n',
                           encoding="utf-8", newline="\n")
        case.run("edit", taken, "--changes", request)
        before = files(taken)
        report = case.names(taken, short).stdout
        assert "1 conflicting" in report and "conflict" in report, report
        assert symbols(taken)["__imp__GetStdHandle"]["id"] == rows["__imp__GetStdHandle"]["id"]
        controls += 1

        controls += safe_import_projection_controls(case, short)
        controls += spelling_controls(case)

        # Another image is refused before anything changes.
        other = bytearray(image_bytes())
        other[-1] ^= 1
        wrong = case.root / "other.exe"
        wrong.write_bytes(bytes(other))
        before = files(fresh)
        result = case.run("import-names", fresh, "--image", wrong, "--library", short, ok=False)
        assert files(fresh) == before, result
        controls += 1
    print(f"Import names: short, ordinal and long-format library verification; {controls} controls passed")


if __name__ == "__main__":
    main()
