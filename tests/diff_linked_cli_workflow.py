"""Linked images are read as data. Identity gates must preserve all raw results."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile


def csv_bytes(rows, fields, newline="\n"):
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=fields, lineterminator=newline)
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue().encode("utf-8")


def initialized_rvas(data):
    """Independent small-fixture oracle; never allocate SizeOfImage bytes."""
    pe = struct.unpack_from("<I", data, 60)[0]
    count, optional_size = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
    headers = struct.unpack_from("<I", data, pe + 24 + 60)[0]
    result = dict(enumerate(data[:headers]))
    for n in range(count):
        at = pe + 24 + optional_size + n * 40
        rva, size, file = struct.unpack_from("<III", data, at + 12)
        result.update((rva + k, value) for k, value in enumerate(data[file:file + size]))
    return result


def check_measure(value, target, base, excluded=(), first_layout=None):
    keys = set(target) | set(base)
    active = keys - set(excluded)
    different = [k for k in active if k in target and k in base and target[k] != base[k]]
    target_only, base_only = active - set(base), active - set(target)
    equal = sum(k in target and k in base and target[k] == base[k] for k in active)
    assert value["total_bytes"] == len(keys)
    assert value["compared_bytes"] == len(active) and value["equal_bytes"] == equal
    assert value["different_bytes"] == len(different)
    assert value["target_only_bytes"] == len(target_only) and value["base_only_bytes"] == len(base_only)
    assert value["excluded_bytes"] == len(keys - active)
    expected = 100 * equal / len(active) if active else None
    assert value["percent"] == expected
    differences = set(different) | target_only | base_only
    first = min(differences) if differences else None
    if first_layout is not None:
        first = first_layout if first is None else min(first, first_layout)
    assert value["first_difference"] == first



def section_records(data):
    pe = struct.unpack_from("<I", data, 60)[0]
    count = struct.unpack_from("<H", data, pe + 6)[0]
    table = pe + 24 + struct.unpack_from("<H", data, pe + 20)[0]
    rows = []
    for index in range(count):
        at = table + index * 40
        name = data[at:at + 8].split(b"\0")[0]
        virtual, rva, raw, file = struct.unpack_from("<IIII", data, at + 8)
        rows.append({
            "section_index": index,
            "name_bytes_escaped": "".join(chr(c) if 32 <= c <= 126 and c != 92
                                        else f"\\x{c:02X}" for c in name),
            "rva": rva, "file_offset": file, "raw_bytes": raw, "virtual_bytes": virtual,
            "span_bytes": max(raw, virtual), "reserved_bytes": max(0, virtual - raw),
            "raw_beyond_virtual_bytes": max(0, raw - virtual),
            "characteristics": struct.unpack_from("<I", data, at + 36)[0]})
    return rows


def projection_geometry(data):
    pe = struct.unpack_from("<I", data, 60)[0]
    image_size, headers = struct.unpack_from("<II", data, pe + 24 + 56)
    spans = [(0, headers, "raw")]
    for section in section_records(data):
        start, raw, virtual = section["rva"], section["raw_bytes"], section["virtual_bytes"]
        if raw:
            spans.append((start, start + raw, "raw"))
        if virtual > raw:
            spans.append((start + raw, start + virtual, "reserved"))
    return image_size, spans


def check_section_layout(value, left, right, row_limit):
    layout = value["section_layout"]
    target, base = section_records(left), section_records(right)
    assert value["capabilities"]["section_layout"]
    assert layout["schema_version"] == 1 and layout["comparison"] == "raw-at-same-rva"
    assert layout["row_scope"] == "per-side-section" and layout["section_pairing"] == "none"
    assert layout["rows_additive"] is False
    assert layout["target_sections"] == len(target) and layout["base_sections"] == len(base)
    ordered = [(side, rows[index]) for index in range(max(len(target), len(base)))
               for side, rows in (("target", target), ("base", base)) if index < len(rows)]
    assert len(layout["rows"]) == min(row_limit, len(ordered))
    assert layout["rows_complete"] == (len(layout["rows"]) == len(ordered))
    raw_a, raw_b = initialized_rvas(left), initialized_rvas(right)
    geometry_a, geometry_b = projection_geometry(left), projection_geometry(right)

    def kind(geometry, at):
        size, spans = geometry
        return next((kind for begin, end, kind in spans if begin <= at < end),
                    "gap" if at < size else "outside")

    for row, (side, expected) in zip(layout["rows"], ordered):
        assert row["side"] == side
        assert all(row[key] == item for key, item in expected.items())
        begin, end = row["rva"], row["rva"] + row["span_bytes"]
        cuts = {begin, end}
        for size, spans in (geometry_a, geometry_b):
            if begin < size < end:
                cuts.add(size)
            cuts.update(at for first, last, _ in spans for at in (first, last) if begin < at < end)
        cuts = sorted(cuts)
        reserved_equal, different, first = 0, 0, None
        for at, until in zip(cuts, cuts[1:]):
            a, b = kind(geometry_a, at), kind(geometry_b, at)
            if a == b == "reserved":
                reserved_equal += until - at
            if a != b:
                different += until - at
                first = at if first is None else first
        measure = row["raw_same_rva"]
        a = {at: byte for at, byte in raw_a.items() if begin <= at < end}
        b = {at: byte for at, byte in raw_b.items() if begin <= at < end}
        check_measure(measure, a, b, first_layout=first)
        assert measure["geometry_equal"] == (different == 0)
        assert measure["layout_different_bytes"] == different
        assert measure["reserved_equal_bytes"] == reserved_equal
        assert measure["identical"] == ((measure["percent"] == 100 and not different) if a or b else None)
        assert measure["ranges"] == []


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    cli = str(args.cli.resolve())
    with tempfile.TemporaryDirectory(prefix="diffzilla-linked-cli-") as temporary:
        root = Path(temporary) / "case"
        subprocess.run([str(args.driver.resolve()), "--emit", str(root)], check=True, timeout=30)
        target, base = root / "original.exe", root / "linked.exe"
        masks = root / "masks.csv"
        records = list(csv.DictReader(io.StringIO(masks.read_bytes().decode("utf-8"))))
        fields = list(records[0])
        initial = {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}

        def run(extra=(), expected=0, project="-", image=target, rebuilt=base):
            command = [cli, "diff", str(project), "--mode", "linked", "--image", str(image),
                       "--rebuilt-exe", str(rebuilt), *extra]
            result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=30)
            assert result.returncode == expected, (command, result.returncode, result.stdout, result.stderr)
            return result

        def report(extra=(), expected=0, **kwargs):
            value = json.loads(run(["--format", "json", *extra], expected, **kwargs).stdout)
            assert value["schema"] == "diffzilla.linked-image-diff" and value["schema_version"] == 1
            assert value["capability"] == "raw-only" and value["raw_comparison_complete"]
            assert not value["results"]["symbolic"]["available"] and value["results"]["symbolic"]["score"] is None
            assert value["results"]["raw_file"]["coordinate"] == "file-offset"
            assert value["results"]["raw_image"]["coordinate"] == "rva"
            left, right = kwargs.get("image", target).read_bytes(), kwargs.get("rebuilt", base).read_bytes()
            assert value["target"]["sha256"] == hashlib.sha256(left).hexdigest()
            assert value["base"]["sha256"] == hashlib.sha256(right).hexdigest()
            a, b = dict(enumerate(left)), dict(enumerate(right))
            check_measure(value["results"]["raw_file"], a, b)
            check_measure(value["results"]["raw_image"], initialized_rvas(left), initialized_rvas(right))
            row_limit = int(extra[extra.index("--row-limit") + 1]) if "--row-limit" in extra else 4096
            check_section_layout(value, left, right, row_limit)
            excluded = set()
            for side, data in (("target", left), ("base", right)):
                for span in value["masking"][side]["file_spans"]:
                    excluded.update(range(span["offset"], min(len(data), span["offset"] + span["size"])))
            check_measure(value["results"]["masked_file"], a, b, excluded)
            return value

        first = report(expected=3)
        assert first["project"] is None and first["gate"] == {"require": None, "passed": None}
        assert all(first["results"][name]["identical"] is False for name in ("raw_file", "raw_image", "masked_file"))
        assert {f["field"] for f in first["headers"]["rows"]} == {"COFF.TimeDateStamp", "Optional.SizeOfStackReserve"}
        saved = report(expected=3, project=root / "project")
        assert saved["project"]["id"] and saved["project"]["project_digest"] == saved["project"]["mapping_digest"]
        assert saved["results"] == first["results"]
        assert report(["--target", "saved"], 3, project=root / "project")["results"] == saved["results"]
        identical = report(rebuilt=target)
        assert all(identical["results"][name]["identical"] is True for name in ("raw_file", "raw_image", "masked_file"))
        readable = run(expected=3).stdout
        assert "Section layout:" in readable and "section target[0]" in readable
        # Layout metadata and source names are not correspondence evidence.
        raw = bytearray(target.read_bytes())
        pe = struct.unpack_from("<I", raw, 60)[0]
        table = pe + 24 + struct.unpack_from("<H", raw, pe + 20)[0]
        duplicate = bytearray(raw)
        duplicate[table:table + 8] = b".same" + bytes(3)
        duplicate[table + 40:table + 48] = b".same" + bytes(3)
        duplicate[table:table + 40], duplicate[table + 40:table + 80] = (
            duplicate[table + 40:table + 80], duplicate[table:table + 40])
        duplicate_path = root / "duplicate-section-order.exe"
        duplicate_path.write_bytes(duplicate)
        report(expected=3, rebuilt=duplicate_path)
        duplicate[table:table + 8] = bytes([255, 92, 0, 0, 0, 0, 0, 0])
        escaped_path = root / "escaped-section.exe"
        escaped_path.write_bytes(duplicate)
        escaped = report(expected=3, rebuilt=escaped_path)
        assert escaped["section_layout"]["rows"][1]["name_bytes_escaped"] == chr(92) + "xFF" + chr(92) + "x5C"
        relocated = bytearray(raw)
        rva = struct.unpack_from("<I", raw, pe + 24 + 56)[0]
        alignment = struct.unpack_from("<I", raw, pe + 24 + 32)[0]
        struct.pack_into("<I", relocated, pe + 24 + 56, rva + alignment)
        struct.pack_into("<I", relocated, pe + 24 + 16, rva)
        struct.pack_into("<I", relocated, table + 12, rva)
        relocated_path = root / "moved-section.exe"
        relocated_path.write_bytes(relocated)
        moved = report(expected=3, rebuilt=relocated_path)
        assert moved["section_layout"]["rows"][0]["raw_same_rva"]["percent"] == 0
        assert moved["section_layout"]["rows"][1]["raw_same_rva"]["base_only_bytes"] > 0

        # A geometry-only tail divergence keeps 100% initialized-byte equality.
        long_tail, short_tail = bytearray(raw), bytearray(raw)
        struct.pack_into("<I", long_tail, table + 2 * 40 + 8, 0x300)
        struct.pack_into("<I", short_tail, table + 2 * 40 + 8, 0x280)
        long_path, short_path = root / "long-tail.exe", root / "short-tail.exe"
        long_path.write_bytes(long_tail)
        short_path.write_bytes(short_tail)
        tails = report(expected=3, image=long_path, rebuilt=short_path)
        tail = tails["section_layout"]["rows"][4]["raw_same_rva"]
        assert tail["percent"] == 100 and tail["geometry_equal"] is False
        assert tail["first_difference"] == 0x3280 and tail["layout_different_bytes"] == 0x80
        # The oracle walks intervals, so a gigabyte BSS never creates that many keys.
        huge = bytearray(raw)
        struct.pack_into("<I", huge, pe + 24 + 56, 0x40000000)
        struct.pack_into("<III", huge, table + 2 * 40 + 8, 0x3fffd000, 0x3000, 0)
        struct.pack_into("<I", huge, table + 2 * 40 + 20, 0)
        huge_path = root / "reserved-gigabyte.exe"
        huge_path.write_bytes(huge)
        reserved = report(image=huge_path, rebuilt=huge_path)
        reserve = reserved["section_layout"]["rows"][4]["raw_same_rva"]
        assert reserve["percent"] is None and reserve["reserved_equal_bytes"] == 0x3fffd000

        assert "Symbolic: unavailable" in readable and "file offset 0x" in readable and "RVA 0x" in readable

        masked_options = ["--mask-file", str(masks)]
        masked = report(masked_options)
        assert masked["results"]["masked_file"]["identical"] is True
        assert masked["results"]["raw_file"] == first["results"]["raw_file"]
        assert masked["results"]["raw_image"] == first["results"]["raw_image"]
        assert masked["results"]["masked_file"]["excluded_bytes"] == 8
        for required in ("raw-file", "raw-image", "masked-file"):
            gate = report([*masked_options, "--require", required], 0 if required == "masked-file" else 3)
            assert gate["gate"] == {"require": required, "passed": required == "masked-file"}
        assert "matches outside masks" in run(masked_options).stdout
        disabled = report([*masked_options, "--masks", "off", "--require", "masked-file"], 3)
        assert not disabled["masking"]["enabled"] and disabled["results"]["masked_file"]["excluded_bytes"] == 0
        assert {f["state"] for f in disabled["masking"]["target"]["findings"]} == {"disabled"}
        limited = report([*masked_options, "--row-limit", "0"])
        assert limited["headers"]["rows"] == [] and not limited["headers"]["rows_complete"]
        for name in ("raw_file", "raw_image", "masked_file"):
            assert limited["results"][name]["equal_bytes"] == masked["results"][name]["equal_bytes"]
            assert limited["results"][name]["ranges"] == []

        path = root / "report.json"
        rendered = run(["--format", "json", *masked_options, "--report", str(path)])
        assert path.read_bytes() == rendered.stdout.encode("utf-8")
        before_report = path.read_bytes()
        run(["--report", str(path)], 1)
        assert path.read_bytes() == before_report

        # MAP points are link evidence, never guessed function extents or scores.
        map_file = root / "linked.map"
        map_text = ("fixture\n Timestamp is 12345678 (fixture)\n Preferred load address is 00400000\n"
                    " Start Length Name Class\n 0007:00000000 00000006H .text CODE\n"
                    " 0009:00000000 00000004H .data DATA\n 000c:00000000 00000400H .rdata DATA\n"
                    " Address Publics by Value Rva+Base Lib:Object\n"
                    " 0007:00000000 Entry 00401000 f library.lib:entry.obj\n"
                    " 0007:00000000 Entry 00401000 f another.obj\n"
                    " 0009:00000000 _data 00403000 data.obj\n"
                    " 0000:00000000 __except_list 00000000 <absolute>\n"
                    " entry point at 0007:00000000\n Static symbols\n"
                    " 0009:00000001 _local 00403001 i folder with spaces/local.obj\n")
        map_file.write_bytes(map_text.encode("utf-8"))
        mapped = json.loads(run(["--map", str(map_file), "--format", "json"], 3).stdout)
        assert mapped["capability"] == "incomplete" and mapped["capabilities"]["map"]
        assert not mapped["results"]["symbolic"]["available"] and mapped["results"]["symbolic"]["score"] is None
        for name in ("raw_file", "raw_image", "masked_file"):
            assert mapped["results"][name] == first["results"][name]
        m = mapped["link_map"]
        assert m["sha256"] == hashlib.sha256(map_file.read_bytes()).hexdigest() and m["image_sha256"] == mapped["base"]["sha256"]
        assert m["timestamp"] == 0x12345678 and m["preferred_base"] == 0x400000 and not m["build_set_verified"]
        assert m["summary"]["symbol_points"] == 5 and m["summary"]["confirmed_symbol_extents"] == 0
        assert m["summary"]["matching_byte_credit"] == 0 and m["summary"]["initialized_group_bytes"] == 10
        assert m["summary"]["unlocated_groups"] == 1 and m["summary"]["unlocated_group_bytes"] == 1024
        assert m["groups"]["rows"][0]["rva"] == 0x1000 and m["groups"]["rows"][2]["rva"] is None
        assert [s["name"] for s in m["symbols"]["rows"][:2]] == ["Entry", "Entry"]
        assert m["symbols"]["rows"][0]["object"] != m["symbols"]["rows"][1]["object"]
        assert all(s["extent"] is None for s in m["symbols"]["rows"])
        absolute = next(s for s in m["symbols"]["rows"] if s["name"] == "__except_list")
        assert absolute["value"] == 0 and absolute["storage"] == "absolute" and absolute["rva"] is None
        assert m["symbols"]["rows"][-1]["static"] and m["symbols"]["rows"][-1]["indirect_flag"]
        reduced = json.loads(run(["--map", str(map_file), "--format", "json", "--row-limit", "0"], 3).stdout)
        assert reduced["link_map"]["summary"] == m["summary"] and not reduced["link_map"]["symbols"]["rows_complete"]
        assert reduced["link_map"]["symbols"]["rows"] == [] and reduced["link_map"]["groups"]["rows"] == []
        assert "symbol extents unknown" in run(["--map", str(map_file)], 3).stdout
        assert "MAP only" in run(["--map", str(map_file)], 3).stdout
        gate = json.loads(run(["--map", str(map_file), *masked_options, "--format", "json", "--require", "masked-file"]).stdout)
        assert gate["gate"]["passed"] and gate["capability"] == "incomplete"
        for bad_text in (map_text.replace("Timestamp is 12345678", "Timestamp is 00000000"),
                         map_text.replace("address is 00400000", "address is 00500000"),
                         map_text.replace("Rva+Base", "WrongHeading")):
            map_file.write_bytes(bad_text.encode("utf-8"))
            run(["--map", str(map_file), *masked_options, "--require", "masked-file"], 1)
        # One line whose address does not add up is a warning naming the line, and that symbol is not placed (A33).
        map_file.write_bytes(map_text.replace("Entry 00401000 f another", "Entry 00401001 f another").encode("utf-8"))
        odd = run(["--map", str(map_file), *masked_options, "--require", "masked-file"]).stdout
        assert "Warning: MAP line " in odd and "Entry at " in odd and "; not placed" in odd, odd
        jump_exe, jump_map = root / "entry-jump.exe", root / "entry-jump.map"
        jump_bytes = bytearray(base.read_bytes())
        pe = struct.unpack_from("<I", jump_bytes, 60)[0]
        sections = pe + 24 + struct.unpack_from("<H", jump_bytes, pe + 20)[0]
        code_raw = struct.unpack_from("<I", jump_bytes, sections + 20)[0]
        struct.pack_into("<I", jump_bytes, pe + 24 + 16, 0x1005)
        jump_bytes[code_raw + 5] = 0xe9
        struct.pack_into("<I", jump_bytes, code_raw + 6, 6)
        jump_bytes[code_raw + 0x10] = 0xc3
        jump_exe.write_bytes(jump_bytes)
        jump_text = map_text.replace("0007:00000000 Entry 00401000", "0007:00000010 Entry 00401010").replace(
            "entry point at 0007:00000000", "entry point at 0007:00000010").replace("00000006H .text", "00000020H .text")
        jump_map.write_bytes(jump_text.encode("utf-8"))
        jump_result = json.loads(run(["--map", str(jump_map), "--format", "json"], 3, rebuilt=jump_exe).stdout)["link_map"]
        assert jump_result["entry_checked"] and jump_result["entry_rva"] == 0x1010
        assert jump_result["entry_jumps"] == [{"source_rva": 0x1005, "target_rva": 0x1010, "size": 5}]
        jump_bytes[code_raw + 5] = 0x90
        jump_exe.write_bytes(jump_bytes)
        run(["--map", str(jump_map)], 1, rebuilt=jump_exe)

        # Raw name bytes survive output even when the legacy MAP is not UTF-8.
        map_file.write_bytes(map_text.encode("utf-8").replace(b"_local", b"_local\xe9") + b"\nExports\n  1 unknown record\n")
        legacy = json.loads(run(["--map", str(map_file), "--format", "json"], 3).stdout)["link_map"]
        assert legacy["symbols"]["rows"][-1]["name_bytes_hex"] == b"_local\xe9".hex()
        assert legacy["summary"]["unknown_lines"] == 2 and legacy["diagnostics"]["rows_complete"]
        map_file.write_bytes(map_text.replace("\n", "\r\n").encode("utf-8"))
        crlf_map = json.loads(run(["--map", str(map_file), "--format", "json"], 3).stdout)["link_map"]
        assert crlf_map["sha256"] != m["sha256"] and crlf_map["summary"] == m["summary"]
        map_file.write_bytes(map_text.replace("Timestamp is 12345678", "Timestamp is 00000000").encode("utf-8"))
        actual_identity = json.loads(run(["--map", str(map_file), "--format", "json", "--require", "raw-file"], rebuilt=target).stdout)
        assert actual_identity["gate"]["passed"] and actual_identity["capability"] == "incomplete"
        map_file.write_bytes(map_text.encode("utf-8"))
        run(["--map", str(root)], 1)
        bad_mode = subprocess.run([cli, "diff", "-", "--image", str(target), "--map", str(map_file)], capture_output=True, timeout=30)
        assert bad_mode.returncode == 2
        assert map_file.read_bytes() == map_text.encode("utf-8")

        # The optional external file is a replacement, never an edit to project masks.
        (root / "project/diff").mkdir()
        (root / "project/diff/masks.csv").write_bytes(masks.read_bytes())
        configured = report(project=root / "project")
        assert configured["results"]["masked_file"]["identical"] is True
        assert configured["project"]["mapping_digest"] == saved["project"]["mapping_digest"]
        assert configured["project"]["project_digest"] != saved["project"]["project_digest"]
        wrong = [{**r, "image_sha256": "a" * 64} for r in records]
        wrong_file = root / "wrong.csv"
        wrong_file.write_bytes(csv_bytes(wrong, fields))
        replaced = report(["--mask-file", str(wrong_file)], 3, project=root / "project")
        assert replaced["results"]["masked_file"]["identical"] is False
        assert {f["state"] for f in replaced["masking"]["target"]["findings"]} == {"other-image"}
        (root / "project/diff/masks.csv").unlink()
        (root / "project/diff").rmdir()

        crlf = root / "crlf.csv"
        unicode_records = [{**r, "note": "Reviewed \u2192 timestamp \u00b7 headers"} for r in records]
        crlf.write_bytes(csv_bytes(unicode_records, fields, "\r\n"))
        crlf_before = crlf.read_bytes()
        unicode_report = report(["--mask-file", str(crlf)])
        assert unicode_report["masking"]["decisions"][0]["note"] == unicode_records[0]["note"]
        assert crlf.read_bytes() == crlf_before and unicode_report["results"] == masked["results"]

        all_file = root / "all.csv"
        all_file.write_bytes(csv_bytes([{**records[0], "offset": "0", "size": str(target.stat().st_size),
                                        "confirmed_large": "true"}], fields))
        excluded = report(["--mask-file", str(all_file), "--require", "masked-file"], 3)
        assert excluded["results"]["masked_file"]["identical"] is None
        assert excluded["results"]["masked_file"]["percent"] is None
        assert excluded["results"]["masked_file"]["compared_bytes"] == 0

        overlay = root / "overlay.exe"
        overlay.write_bytes(target.read_bytes() + b"overlay")
        tail = report(expected=3, rebuilt=overlay)
        assert tail["results"]["raw_image"]["identical"] is True
        assert tail["results"]["raw_file"]["base_only_bytes"] == 7
        assert tail["capabilities"]["pe_records"] and tail["capabilities"]["rich_header_structure"]
        records = tail["pe_records"]
        assert records["fields_examined"] > 0 and records["rows_complete"]
        assert {row["field"] for row in records["rows"]} == {"Overlay.Offset", "Overlay.Size"}, records
        size = next(row for row in records["rows"] if row["field"] == "Overlay.Size")
        assert size["target"] == "0x00000000" and size["base"] == "0x00000007"
        assert size["target_file_offset"] is None and size["base_file_offset"] == len(target.read_bytes())
        assert not first["pe_records"]["different_fields"]
        clipped = report(["--mask-file", str(all_file), "--require", "masked-file"], 3, rebuilt=overlay)
        assert clipped["results"]["masked_file"]["base_only_bytes"] == 7
        run([], 1, project=root / "project", image=base)
        broken = root / "broken.exe"
        broken.write_bytes(b"MZ")
        run([], 1, rebuilt=broken)
        run([], 1, rebuilt=root)

        for extra in (["--score", "strict"], ["--fail-under", "100"], ["--symbol", "entry"],
                      ["--unit", "unit"], ["--target", "package:anywhere"], ["--target", "saved"],
                      ["--padding", "ignore"], ["--locate"]):
            run(extra, 2)
        for extra in (["--require", ""], ["--require", "symbolic"], ["--format", "invalid"],
                      ["--row-limit", "8193"], ["--row-limit", "-1"], ["--masks", "maybe"]):
            run(extra, 1)
        for extra in (["--rebuilt-exe", str(base)], ["--require", "raw-file"]):
            bad = subprocess.run([cli, "diff", "-", "--image", str(target), *extra], capture_output=True, timeout=30)
            assert bad.returncode == 2
        missing = subprocess.run([cli, "diff", "-", "--mode", "linked", "--image", str(target)],
                                 capture_output=True, timeout=30)
        assert missing.returncode == 2
        repeated = subprocess.run([str(args.driver.resolve()), "--emit", str(root)], capture_output=True, timeout=30)
        assert repeated.returncode == 1
        for name, data in initial.items():
            assert (root / name).read_bytes() == data, name
    print("Linked CLI identity, mask, header, option and immutability checks passed.")


if __name__ == "__main__":
    main()
