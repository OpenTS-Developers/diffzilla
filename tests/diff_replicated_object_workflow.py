"""Verify prepared replica objects from native records, original PE bytes and raw COFF.

No generated PE or object is executed. This fixture oracle checks data placement,
bindings, relocation addends and retained ranges; it does not certify runtime
equivalence or the still-gated package profile.
"""
import argparse
import copy
import csv
import hashlib
import io
import json
import math
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import tomllib
import sys as _sys
_sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import project_format  # noqa: E402  (derived schema and features, as the tool reads them)
from replicated_package_inventory import check_inventory_controls


def rows(root, pattern):
    return [r for p in sorted(root.glob(pattern))
            for r in csv.DictReader(io.StringIO(p.read_text(encoding="utf-8")))]


def coff(data):
    machine, count, stamp, table, total, optional, flags = struct.unpack_from("<HHIIIHH", data)
    assert machine == 0x14c and stamp == 0 and optional == 0
    assert 20 + count * 40 <= len(data) and table + total * 18 + 4 <= len(data)
    strings_at = table + total * 18
    strings_size = struct.unpack_from("<I", data, strings_at)[0]
    assert strings_size >= 4 and strings_at + strings_size <= len(data)

    def name(raw):
        if raw[:4] == b"\0" * 4:
            offset = struct.unpack_from("<I", raw, 4)[0]
            assert 4 <= offset < strings_size
            end = data.index(b"\0", strings_at + offset, strings_at + strings_size)
            return data[strings_at + offset:end].decode("utf-8")
        return raw.rstrip(b"\0").decode("utf-8")

    sections = []
    for i in range(count):
        raw, virtual, address, size, payload, relocs, lines, nrelocs, nlines, attrs = struct.unpack_from(
            "<8sIIIIIIHHI", data, 20 + 40 * i)
        assert not nlines and not lines and not (attrs & 0x01000000)
        assert payload == 0 or payload + size <= len(data)
        assert not nrelocs or relocs + nrelocs * 10 <= len(data)
        sections.append(dict(name=name(raw), size=size, payload=payload, relocs=relocs,
                             nrelocs=nrelocs, attrs=attrs, index=i + 1))
    primary = {}
    index = 0
    while index < total:
        offset = table + index * 18
        value, section, kind, storage, auxiliary = struct.unpack_from("<IhHBB", data, offset + 8)
        assert index + 1 + auxiliary <= total
        primary[index] = dict(name=name(data[offset:offset + 8]), value=value, section=section, kind=kind,
                              storage=storage, auxiliary=auxiliary, offset=offset,
                              aux=data[offset + 18:offset + 18 * (1 + auxiliary)])
        index += 1 + auxiliary
    ordinary = {}
    for index, row in primary.items():
        is_section = (row["storage"] == 3 and row["kind"] == 0 and row["auxiliary"] == 1
                      and 1 <= row["section"] <= count
                      and row["name"] == sections[row["section"] - 1]["name"])
        if not is_section:
            assert row["name"] not in ordinary
            ordinary[row["name"]] = row
    for s in sections:
        s["fields"] = []
        for i in range(s["nrelocs"]):
            offset, target, kind = struct.unpack_from("<IIH", data, s["relocs"] + i * 10)
            assert target in primary and offset + 4 <= s["size"] and kind == 6
            s["fields"].append((offset, primary[target]["name"], kind))
    return sections, ordinary


def verify(root, unit, data):
    manifest = project_format.derived_manifest(root)
    image = (root / "original.exe").read_bytes()
    assert hashlib.sha256(image).hexdigest() == manifest["image"]["sha256"]
    symbols = {r["id"]: r for r in rows(root, "symbols/*.csv")}
    owners = rows(root, "contribs/*.csv")
    refs = rows(root, "relocs/*.csv")
    names = {r["id"]: r["name"] for r in rows(root, "sections.csv")}
    evidence = {r["id"]: r for r in rows(root, "evidence/*.csv")}
    group = json.loads(evidence["group"]["detail"])
    home_id = evidence[group["home"]]["entity"]
    copies = {r["entity"]: json.loads(r["detail"]) for r in evidence.values()
              if r["kind"] == "replicated-copy-v1"}
    single = group["policy"] == "single"
    assert manifest["schema_version"] == 3
    alias_rows = [r for r in evidence.values() if r["kind"] == "replicated-policy-alias-v1"]
    placements = {json.loads(r["detail"])["alias"]: (r, json.loads(r["detail"])) for r in alias_rows}
    assert len(placements) == len(alias_rows)
    assert manifest["required_features"]["replicated-definitions"] == 1
    reviews = [r for r in evidence.values() if r["kind"] == "replicated-policy-review-v1"]
    assert len(reviews) == 1 and reviews[0]["entity"] == "group"
    review = json.loads(reviews[0]["detail"])
    assert review["policy"] == group["policy"] and review["home"] == group["home"]
    assert review["linkage"] == group["linkage"] and group["verification_digest"] == ""
    assert review["image_sha256"] == hashlib.sha256(image).hexdigest()
    assert not [r for r in evidence.values() if r["kind"] == "replicated-policy-pair-v1"]
    choice = dict(review, group="group", pairs=[])
    if placements:
        choice["aliases"] = sorted([d["alias"], d["copy"], d["linkage"]] for _, d in placements.values())
        for row, detail in placements.values():
            assert row["entity"] == reviews[0]["id"] and row["source"] == reviews[0]["source"] and row["record"] == "1"
            assert set(detail) == {"version", "alias", "copy", "linkage"} and type(detail["version"]) is int
            assert detail["version"] == 1
    sources = {r["id"]: r for r in rows(root, "sources*.csv")}
    source = sources[reviews[0]["source"]]
    assert reviews[0]["record"] == source["records"] == "1"
    payload = json.dumps(choice, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    assert source["sha256"] == hashlib.sha256(payload).hexdigest()
    base = manifest["image"]["image_base"]
    pe = struct.unpack_from("<I", image, 0x3c)[0]
    nsections = struct.unpack_from("<H", image, pe + 6)[0]
    optional = struct.unpack_from("<H", image, pe + 20)[0]
    pe_sections = [struct.unpack_from("<IIII", image, pe + 24 + optional + i * 40 + 8)
                   for i in range(nsections)]

    def at(rva, size):
        matches = [raw + rva - start for virtual, start, length, raw in pe_sections
                   if start <= rva < start + length and size <= start + length - rva]
        assert len(matches) == 1
        return matches[0]

    native_home = symbols[home_id]
    if group["linkage"].startswith("__real@"):
        parts = group["linkage"].split("@")
        if len(parts) == 2:
            expected = int(parts[1], 16).to_bytes(len(parts[1]) // 2, "little")
        else:
            assert len(parts) == 3
            width = int(parts[1])
            extended = int(parts[2], 16)
            exponent = (extended >> 64) & 0x7fff
            assert 0 < exponent < 0x7fff
            mantissa = extended & ((1 << 64) - 1)
            value = math.ldexp(mantissa, exponent - 16383 - 63)
            if extended >> 79:
                value = -value
            expected = struct.pack("<f" if width == 4 else "<d", value)
        begin = at(int(native_home["rva"], 0), len(expected))
        assert image[begin:begin + len(expected)] == expected

    expected_sections = []
    for owner in owners:
        if owner["module"] != unit:
            continue
        begin, end = int(owner["rva"], 0), int(owner["rva"], 0) + int(owner["size"], 0)
        cuts = sorted((int(s["rva"], 0), int(s["rva"], 0) + int(s["size"], 0))
                      for key, s in symbols.items() if single and key in copies and key != home_id
                      and s["contribution"] == owner["id"])
        spans = []
        cursor = begin
        for lo, hi in cuts:
            assert cursor <= lo < hi <= end
            if cursor < lo:
                spans.append((cursor, lo))
            cursor = hi
        if cursor < end:
            spans.append((cursor, end))
        for lo, hi in spans:
            alignment = int(owner["alignment"], 0) if owner["alignment"] else 1
            if lo != begin:
                alignment = math.gcd(alignment, lo - begin) if cuts else 1
            payload = None
            if owner["kind"] != "bss":
                pos = at(lo, hi - lo)
                payload = bytearray(image[pos:pos + hi - lo])
            expected_sections.append(dict(owner=owner, lo=lo, hi=hi, alignment=alignment,
                                          name=names[owner["section"]], bytes=payload, fields=[]))

    def location(symbol):
        source = int(symbol["rva"], 0)
        matching = [(i, s) for i, s in enumerate(expected_sections, 1)
                    if s["owner"]["id"] == symbol["contribution"] and s["lo"] <= source < s["hi"]]
        assert len(matching) == 1
        index, span = matching[0]
        return index, source - span["lo"]

    expected_symbols = {}
    copy_ids = {r["id"]: r for r in evidence.values() if r["kind"] == "replicated-copy-v1"}
    alias_facts = []
    for key, (record, detail) in sorted(placements.items()):
        original = symbols[key]
        copy = symbols[copy_ids[detail["copy"]]["entity"]]
        delta = int(original["rva"], 0) - int(copy["rva"], 0)
        assert 0 <= delta and delta + int(original["size"], 0) <= int(native_home["size"], 0)
        alias_facts.append(dict(group="group", placement=record["id"], copy=detail["copy"], symbol=key,
                                output_symbol="replicated-alias:" + record["id"],
                                original_owner=original["contribution"], home_symbol=home_id,
                                home_owner=native_home["contribution"], home_unit=next(
                                    o["module"] for o in owners if o["id"] == native_home["contribution"]),
                                name=detail["linkage"], original_start=int(original["rva"], 0),
                                home_start=int(native_home["rva"], 0) + delta, size=int(original["size"], 0)))

    by_name = {}
    for a in alias_facts:
        by_name.setdefault(a["name"], []).append(a)
    for name, members in by_name.items():
        assert len({(a["home_start"], a["size"]) for a in members}) == 1
        if name == group["linkage"]:
            assert members[0]["home_start"] == int(native_home["rva"], 0)
            assert members[0]["size"] == int(native_home["size"], 0)
            representative, output = home_id, home_id
        else:
            selected = sorted(members, key=lambda a: (a["copy"] != group["home"], a["symbol"]))[0]
            representative, output = selected["symbol"], "replicated-alias:" + selected["placement"]
        for a in members:
            a["representative"], a["output_symbol"] = representative, output
    receipt = json.loads((root / (unit + ".facts.json")).read_text(encoding="utf-8"))
    assert receipt["unit"] == unit
    assert len({o[0] for o in receipt["symbols"]}) == len(receipt["symbols"])
    assert sorted(receipt["aliases"], key=lambda a: a["symbol"]) == alias_facts

    def include(key):
        placed = single and key in placements
        alias_id = key
        if single and key in copies:
            key = home_id
        symbol = dict(symbols[key])
        promoted = single and key == home_id
        if placed:
            detail = placements[alias_id][1]
            original_copy = symbols[copy_ids[detail["copy"]]["entity"]]
            symbol["rva"] = hex(int(native_home["rva"], 0) + int(symbol["rva"], 0) - int(original_copy["rva"], 0))
            symbol["contribution"] = native_home["contribution"]
            name = detail["linkage"]
        else:
            name = group["linkage"] if promoted else symbol["name"]
        owner = next(r for r in owners if r["id"] == symbol["contribution"])
        if owner["module"] == unit:
            section, value = location(symbol)
        else:
            assert promoted or placed or symbol["binding"] == "external"
            section, value = 0, 0
        expected_symbol = dict(section=section, value=value,
                                     storage=2 if promoted or placed or symbol["binding"] == "external" else 3,
                                     kind=0x20 if symbol["kind"] == "function" else 0,
                                     size=int(symbol["size"], 0) if symbol["size"] else None)
        if name in expected_symbols:
            assert expected_symbols[name] == expected_symbol
        expected_symbols[name] = expected_symbol
        if placed:
            facts = [a for a in alias_facts if a["symbol"] == alias_id]
            assert len(facts) == 1
            origin = [o for o in receipt["symbols"] if o[0] == facts[0]["output_symbol"]]
            assert origin == [[facts[0]["output_symbol"], facts[0]["representative"], "", "", "", unit, ""]]
        return name

    for key, symbol in symbols.items():
        owner = next(r for r in owners if r["id"] == symbol["contribution"])
        if owner["module"] == unit and not (single and ((key in copies and key != home_id) or key in placements)):
            include(key)
    if single and next(o["module"] for o in owners if o["id"] == native_home["contribution"]) == unit:
        for key in placements:
            include(key)
    for ref in refs:
        owner = next(r for r in owners if r["id"] == ref["contribution"])
        if owner["module"] != unit or ref["state"] != "accepted":
            continue
        source = int(ref["source"], 0)
        matching = [s for s in expected_sections if s["owner"]["id"] == ref["contribution"]
                    and s["lo"] <= source < s["hi"]]
        if not matching:
            continue
        assert len(matching) == 1 and ref["kind"] == "dir32"
        span = matching[0]
        offset, addend = source - span["lo"], int(ref["addend"], 0)
        original = struct.unpack_from("<I", image, at(source, 4))[0] - base
        assert original == int(symbols[ref["target"]]["rva"], 0) + addend == int(ref["observed_target"], 0)
        span["bytes"][offset:offset + 4] = struct.pack("<I", addend & 0xffffffff)
        span["fields"].append((offset, include(ref["target"]), 6))
        origins = [o for o in receipt["references"] if o[1] == ref["id"]]
        assert len(origins) == 1 and origins[0][2:] == [unit, source, original, addend]

    actual_sections, actual_symbols = coff(data)
    assert len(actual_sections) == len(expected_sections)
    assert set(actual_symbols) == set(expected_symbols)
    for actual, expected in zip(actual_sections, expected_sections):
        assert actual["name"] == expected["name"] and actual["size"] == expected["hi"] - expected["lo"]
        attrs = {"code": 0x60000020, "rodata": 0x40000040, "data": 0xc0000040, "bss": 0xc0000080}[expected["owner"]["kind"]]
        attrs |= (expected["alignment"].bit_length()) << 20
        assert actual["attrs"] == attrs, (actual, attrs)
        if expected["bytes"] is None:
            assert actual["payload"] == 0 and not actual["fields"]
        else:
            assert actual["payload"] and data[actual["payload"]:actual["payload"] + actual["size"]] == expected["bytes"]
        assert actual["fields"] == expected["fields"]
    for name, expected in expected_symbols.items():
        actual = actual_symbols[name]
        for key in ("section", "value", "storage", "kind"):
            assert actual[key] == expected[key], (name, key, actual, expected)
        if expected["kind"] == 0x20 and expected["section"]:
            assert actual["auxiliary"] == 1 and struct.unpack_from("<I", actual["aux"], 4)[0] == expected["size"]
        else:
            assert actual["auxiliary"] == 0
    return actual_sections, actual_symbols


def run(command, success=True, code=None):
    result = subprocess.run([str(c) for c in command], capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=240)
    passed = result.returncode == code if code is not None else (result.returncode == 0) == success
    assert passed, (result.returncode, result.stdout, result.stderr)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    checks = controls = gates = 0
    with tempfile.TemporaryDirectory(prefix="diffzilla-object-") as parent:
        root = Path(parent) / "case"
        run([args.driver.resolve(), "--work-dir", root])
        inventory_controls = check_inventory_controls(root / "package-inventory")
        for case in ("single", "per-unit", "bss", "partial", "signed", "char", "real", "legacy-real", "unused",
                     "alias", "alias-signed", "alias-outside", "alias-real", "alias-bss", "alias-partial", "alias-unused", "per-unit-alias",
                     "alias-coalesced", "alias-coalesced-bss", "alias-coalesced-nohome", "alias-coalesced-real", "alias-root", "alias-root-real", "alias-coalesced-home-last"):
            project = root / case
            before = {p.relative_to(project): p.read_bytes() for p in project.rglob("*")
                      if p.is_file() and ".local" not in p.relative_to(project).parts}
            for unit in ("a", "b"):
                data = (project / (unit + ".obj")).read_bytes()
                sections, symbols = verify(project, unit, data)
                checks += 1
                variants = []
                if symbols:
                    bad = bytearray(data)
                    chosen = next(iter(symbols.values()))
                    bad[chosen["offset"] + 16] = 3 if chosen["storage"] == 2 else 2
                    variants.append(bad)
                checked_names = set()
                for record in rows(project, "evidence/*.csv"):
                    if record["kind"] != "replicated-policy-alias-v1":
                        continue
                    name = json.loads(record["detail"])["linkage"]
                    if name in symbols and name not in checked_names:
                        checked_names.add(name)
                        bad = bytearray(data)
                        struct.pack_into("<I", bad, symbols[name]["offset"] + 8, symbols[name]["value"] + 1)
                        variants.append(bad)
                for section in sections:
                    if section["fields"]:
                        bad = bytearray(data)
                        bad[section["payload"] + section["fields"][0][0]] ^= 1
                        variants.append(bad)
                        bad = bytearray(data)
                        struct.pack_into("<I", bad, section["relocs"] + 4, 1)  # Section auxiliary is not a primary.
                        variants.append(bad)
                for bad in variants:
                    try:
                        verify(project, unit, bad)
                    except AssertionError:
                        controls += 1
                    else:
                        raise AssertionError("Contradictory emitted object accepted")
            for mode in ("physical", "unfolded"):
                out = root.parent / "packets" / (case+"-"+mode)
                result = run([args.cli.resolve(), "export", project, "--image", project / "original.exe",
                              "--all", "--mode", mode, "--out", out], code=3)
                # Every module exported; bytes no module claims stay out of every object.
                assert "Not complete:" in result.stdout and not re.search(r"^  .*  blocked  ", result.stdout, re.M), \
                    result.stdout
                manifest = tomllib.loads((out / "export.toml").read_text(encoding="utf-8"))
                assert manifest["revision"] == 2 and any(out.glob("replicated-groups-v1*.csv"))
                # Every copy stays defined in its own unit's object (Model D, D25).
                exported_units = {u["id"] for u in rows(out, "units*.csv") if u["status"] == "exported"}
                defined = {(s["unit"], s["canonical_symbol"]) for s in rows(out, "symbols*.csv") if s["rva"]}
                for c in rows(out, "replicated-copies-v1*.csv"):
                    assert c["unit"] not in exported_units or (c["unit"], c["symbol"]) in defined, (case, c)
                gates += 1
            after = {p.relative_to(project): p.read_bytes() for p in project.rglob("*")
                     if p.is_file() and ".local" not in p.relative_to(project).parts}
            assert before == after
    assert checks == 48 and controls == 121 and gates == 48, (checks, controls, gates)
    print(f"Replicated objects: {checks} raw COFF/PE reconstructions, {controls} corruptions, "
          f"{gates} published packages and {inventory_controls} inventory contradictions passed")


if __name__ == "__main__":
    main()
