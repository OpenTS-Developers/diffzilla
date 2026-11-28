"""Independent byte checks for native unit weak lowering; generated inputs are never executed."""
import argparse
from pathlib import Path
import struct
import subprocess
import tempfile
from coff_weak_workflow import require, u16, u32

# Expected facts are fixed here, not read from an emitter-produced manifest.
CASES = {
    "plain": (2, "_External", False, False, "Entry", "_Weak", 0),
    "unused": (2, "_External", False, False, "Entry", "_External", 0),
    "negative": (2, "_Neighbor", False, False, "Entry", "_Weak", -4),
    "scope-a": (1, "_External", False, False, "Entry", "_Weak", 0),
    "scope-b": (3, "_Neighbor", False, False, None, None, 0),
    "route-a": (2, "_target-a", True, True, "_caller-a", "_Weak", 0),
    "route-b": (3, "_target-b", True, True, "_caller-b", "_Weak", 0),
    "foreign": (2, "_target-b", True, False, "_caller-a", "_target-a", 0),
    "literal": (2, "__real@3fa00000", False, False, "Entry", "__real@3fa00000", 0),
    "literal-only": (2, "__real@3fa00000", False, False, None, None, 0),
    "literal-owned": (2, "__real@3fa00000", False, True, "Entry", "__real@3fa00000", 0),
    "user-literal": (2, "UserFloat", False, False, "Entry", "UserFloat", 0),
}


def inspect(data, case):
    search, fallback_name, function, defined, source_name, target_name, addend = CASES[case]
    require(u16(data, 0) == 0x14C and u16(data, 16) == 0, "ordinary i386 COFF")
    nsections, table, count = u16(data, 2), u32(data, 8), u32(data, 12)
    strings = table + count * 18
    size = u32(data, strings)
    require(size >= 4 and strings + size == len(data), "exact string table")
    primary = {}
    raw = 0
    while raw < count:
        at = table + raw * 18
        require(at + 18 <= strings, "primary backing")
        name = data[at:at + 8]
        if name[:4] == b"\0" * 4:
            offset = u32(data, at + 4)
            require(4 <= offset < size, "symbol string offset")
            end = data.find(b"\0", strings + offset, strings + size)
            require(end != -1, "string terminator")
            name = data[strings + offset:end]
        else:
            name = name.rstrip(b"\0")
        auxiliary = data[at + 17]
        require(raw + 1 + auxiliary <= count, "auxiliary backing")
        primary[raw] = (name.decode("ascii"), at)
        raw += 1 + auxiliary
    # Different contributions can legitimately share a section-symbol name.
    linkage = {index: (name, at) for index, (name, at) in primary.items()
               if data[at + 16] in (2, 105)}
    by_name = {name: (index, at) for index, (name, at) in linkage.items()}
    require(len(by_name) == len(linkage), "unique emitted linkage names")
    require("_Weak" in by_name and fallback_name in by_name, "weak and fallback dependencies")
    wi, weak = by_name["_Weak"]
    fi, fallback = by_name[fallback_name]
    require(sum(data[at + 16] == 105 for _, at in primary.values()) == 1, "one unit-scoped weak declaration")
    require(data[weak + 16:weak + 18] == b"\x69\x01" and u32(data, weak + 8) == 0
            and u16(data, weak + 12) == 0 and u16(data, weak + 14) == (0x20 if function else 0),
            "addressless weak primary")
    require(u32(data, weak + 18) == fi and fi in primary and u32(data, weak + 22) == search,
            "exact fallback primary and search")
    require(data[weak + 26:weak + 36] == b"\0" * 10, "reserved auxiliary bytes")
    require(data[fallback + 16] == 2 and u16(data, fallback + 14) == (0x20 if function else 0),
            "ordinary fallback binding/type")
    section = u16(data, fallback + 12)
    require((1 <= section <= nsections) if defined else section == 0, "fallback allocation")
    require(data[fallback + 17] == int(function and defined), "fallback function auxiliary")
    if case == "literal-owned":
        header = 20 + 40 * (section - 1)
        at = u32(data, header + 20) + u32(data, fallback + 8)
        require(data[at:at + 4] == bytes.fromhex("0000a03f"), "literal fallback payload matches its value name")
    if function and defined:
        require(u32(data, fallback + 22) == 6, "exact fallback body extent")
    relocation = field = None
    if source_name is None:
        require(nsections == 0, "unused declaration-only unit has no invented storage")
    else:
        _, source = by_name[source_name]
        source_section, offset = u16(data, source + 12), u32(data, source + 8)
        require(1 <= source_section <= nsections, "source body allocation")
        header = 20 + 40 * (source_section - 1)
        field = u32(data, header + 20) + offset + 1
        relocation_table, number = u32(data, header + 24), u16(data, header + 32)
        found = [relocation_table + 10 * i for i in range(number)
                 if u32(data, relocation_table + 10 * i) == offset + 1]
        require(len(found) == 1, "exact original source occurrence")
        relocation = found[0]
        require(u32(data, relocation + 4) == by_name[target_name][0]
                and u16(data, relocation + 8) == (20 if function else 6), "reviewed relocation target")
        require(u32(data, field) == addend & 0xFFFFFFFF, "reviewed signed addend")
        require(data[field - 1] == (0xE8 if function else 0xA1) and data[field + 4] == 0xC3,
                "unchanged original instruction bytes")
    return wi, weak, fi, fallback, relocation, field


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path, required=True)
    args = parser.parse_args()
    mutations = 0
    with tempfile.TemporaryDirectory(prefix="diffzilla-weak-unit-") as temporary:
        out = Path(temporary) / "objects"
        reply = subprocess.run([str(args.driver.resolve()), "--emit-fixtures", str(out)],
                               timeout=80, capture_output=True, text=True)
        require(reply.returncode == 0, reply.stdout + reply.stderr)
        require({p.name for p in out.iterdir()} == {name + ".obj" for name in CASES}, "exact fixture set")
        for case in CASES:
            data = (out / (case + ".obj")).read_bytes()
            wi, weak, fi, fallback, relocation, field = inspect(data, case)
            edits = [(weak + 18, wi + 1, 4), (weak + 22, 4, 4), (weak + 26, 1, 1),
                     (weak + 16, 2, 1), (fallback + 16, 3, 1)]
            if relocation is not None:
                target = u32(data, relocation + 4)
                edits += [(relocation + 4, fi if target == wi else wi, 4),
                          (field, (u32(data, field) + 1) & 0xFFFFFFFF, 4)]
            for at, value, width in edits:
                broken = bytearray(data)
                broken[at:at + width] = value.to_bytes(width, "little")
                try:
                    inspect(broken, case)
                except (ValueError, UnicodeError, IndexError, struct.error, KeyError):
                    mutations += 1
                else:
                    raise AssertionError(f"Contradictory {case} mutation accepted at {at}")
    print(f"weak_unit_independent: {len(CASES)} native units, {mutations} contradictory byte controls passed")


if __name__ == "__main__":
    main()
