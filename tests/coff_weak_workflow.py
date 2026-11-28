"""Independently check emitted weak COFF records; never execute generated objects."""
import argparse
import csv
from pathlib import Path
import struct
import subprocess
import tempfile


def require(value, message):
    if not value:
        raise ValueError(message)


def u16(data, at):
    require(0 <= at <= len(data) - 2, "u16 backing")
    return struct.unpack_from("<H", data, at)[0]


def u32(data, at):
    require(0 <= at <= len(data) - 4, "u32 backing")
    return struct.unpack_from("<I", data, at)[0]


def inspect(data, search, function, defined):
    require(u16(data, 0) == 0x14C and u16(data, 16) == 0, "i386 ordinary COFF")
    nsections, table, count = u16(data, 2), u32(data, 8), u32(data, 12)
    require(nsections == (2 if defined and not function else 1), "section count")
    strings = table + count * 18
    size = u32(data, strings)
    require(size >= 4 and strings + size == len(data), "exact string table backing")
    def name(at):
        raw = data[at:at + 8]
        require(len(raw) == 8, "name backing")
        if raw[:4] == b"\0" * 4:
            offset = u32(data, at + 4)
            require(4 <= offset < size, "long symbol name offset")
            end = data.find(b"\0", strings + offset, strings + size)
            require(end != -1, "long symbol name terminator")
            return data[strings + offset:end].decode("ascii")
        return raw.rstrip(b"\0").decode("ascii")
    primaries = {}
    raw = 0
    while raw < count:
        at = table + raw * 18
        require(at + 18 <= strings, "primary backing")
        aux = data[at + 17]
        require(raw + 1 + aux <= count, "auxiliary backing")
        primaries[raw] = dict(name=name(at), value=u32(data, at + 8),
            section=u16(data, at + 12), type=u16(data, at + 14), storage=data[at + 16], aux=aux, at=at)
        raw += 1 + aux
    weak_name = "??_EBase@@UAEPAXI@Z" if function else "_WeakData"
    fallback_name = "??_GBase@@UAEPAXI@Z" if function else "_GlobalData"
    expected_names = {"_entry", weak_name, fallback_name, ".text"}
    if defined and not function:
        expected_names.add(".data")
    require({s["name"] for s in primaries.values()} == expected_names, "exact raw primaries")
    require(len(primaries) == len(expected_names), "duplicate primary")
    by_name = {s["name"]: (index, s) for index, s in primaries.items()}
    weak_index, weak = by_name[weak_name]
    fallback_index, fallback = by_name[fallback_name]
    entry_index, entry = by_name["_entry"]
    require(weak["storage"] == 105 and weak["aux"] == 1 and weak["section"] == 0
            and weak["value"] == 0 and weak["type"] == (0x20 if function else 0), "weak primary shape")
    require(u32(data, weak["at"] + 18) == fallback_index, "exact fallback raw primary")
    require(u32(data, weak["at"] + 18) in primaries, "fallback is not auxiliary")
    require(u32(data, weak["at"] + 22) == search, "search characteristic")
    require(data[weak["at"] + 26:weak["at"] + 36] == b"\0" * 10, "weak reserved bytes")
    require(fallback["storage"] == 2 and fallback["type"] == (0x20 if function else 0), "fallback binding/type")
    require(fallback["section"] == ((1 if function else 2) if defined else 0), "fallback section")
    require(fallback["value"] == (6 if function and defined else 0), "fallback offset/value")
    require(fallback["aux"] == (1 if function and defined else 0), "fallback auxiliary count")
    require((fallback_index < weak_index) if defined else (fallback_index == weak_index + 2), "forward/backward raw index")
    require(entry["section"] == 1 and entry["value"] == 0 and entry["type"] == 0x20
            and entry["storage"] == 2 and entry["aux"] == 1, "entry function metadata")
    require(u32(data, entry["at"] + 22) == 6, "entry function extent")
    require(u32(data, entry["at"] + 30) == (fallback_index if function and defined else 0), "function-next raw primary")
    text = 20
    raw_data, reloc = u32(data, text + 20), u32(data, text + 24)
    require(u16(data, text + 32) == 1, "one entry relocation")
    require(u32(data, reloc) == 1 and u32(data, reloc + 4) == weak_index
            and u16(data, reloc + 8) == (20 if function else 6), "relocation targets weak primary")
    require(data[raw_data] == (0xE8 if function else 0xA1) and data[raw_data + 5] == 0xC3
            and u32(data, raw_data + 1) == 0, "normalized entry field")
    if defined:
        if function:
            require(data[raw_data + 6:raw_data + 12] == b"\xb8\x11\0\0\0\xc3", "defined fallback body")
        else:
            value = u32(data, 20 + 40 + 20)
            require(data[value:value + 4] == b"\x88\x77\x66\x55", "defined data fallback")
    return weak, weak_index, fallback, fallback_index, entry, reloc


def rejects(data, search, function, defined):
    try:
        inspect(data, search, function, defined)
    except (ValueError, UnicodeError, IndexError, struct.error):
        return
    raise AssertionError("Contradictory weak COFF control was accepted")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path, required=True)
    args = parser.parse_args()
    mutations = 0
    with tempfile.TemporaryDirectory(prefix="diffzilla-coff-weak-") as temporary:
        directory = Path(temporary) / "objects"
        reply = subprocess.run([str(args.driver.resolve()), "--emit-fixtures", str(directory)],
                               timeout=45, capture_output=True, text=True)
        require(reply.returncode == 0, reply.stdout + reply.stderr)
        with (directory / "objects.csv").open(encoding="utf-8", newline="") as stream:
            rows = list(csv.DictReader(stream))
        expected = {f"{search}-{'function' if function else 'data'}-{'defined' if defined else 'external'}"
                    for search in (1, 2, 3) for function in (False, True) for defined in (False, True)}
        require(len(rows) == 12 and {row["case"] for row in rows} == expected, "all twelve independent cases")
        for row in rows:
            # The fixed case identity supplies the oracle, not the producer's
            # manifest claims. Detect duplicated modes/types under other names.
            mode, kind, backing = row["case"].split("-")
            search, function, defined = int(mode), kind == "function", backing == "defined"
            require(row["search"] == str(search) and row["function"] == str(int(function))
                    and row["defined"] == str(int(defined)), "declared case facts")
            require(row["writer"] == "9", "weak artifact writer profile")
            data = (directory / (row["case"] + ".obj")).read_bytes()
            weak, wi, fallback, fi, entry, reloc = inspect(data, search, function, defined)
            edits = [(weak["at"] + 18, wi + 1, 4), (weak["at"] + 18, u32(data, reloc + 4), 4),
                     (weak["at"] + 22, 4, 4), (weak["at"] + 16, 2, 1),
                     (weak["at"] + 17, 0, 1), (weak["at"] + 26, 1, 1),
                     (reloc + 4, fi, 4), (fallback["at"] + 16, 3, 1),
                     (12, u32(data, 12) - 1, 4), (weak["at"] + 14, 0 if function else 0x20, 2)]
            for at, value, width in edits:
                broken = bytearray(data)
                broken[at:at + width] = value.to_bytes(width, "little")
                rejects(broken, search, function, defined)
                mutations += 1
    print(f"coff_weak_independent: 12 emitted cases, {mutations} contradictory controls passed")


if __name__ == "__main__":
    main()
