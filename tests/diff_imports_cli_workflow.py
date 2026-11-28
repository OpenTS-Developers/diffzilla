"""Independently check import observations in native linked CLI reports.

Only authored synthetic PE bytes are read. No generated image is executed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from support.synthetic_fixture import image_bytes


def layout(data):
    pe = struct.unpack_from("<I", data, 0x3c)[0]
    optional = pe + 24
    count = struct.unpack_from("<H", data, pe + 6)[0]
    table = optional + struct.unpack_from("<H", data, pe + 20)[0]

    def raw(rva):
        headers = struct.unpack_from("<I", data, optional + 60)[0]
        if rva < headers:
            return rva
        for index in range(count):
            start, size, file = struct.unpack_from("<III", data, table + index * 40 + 12)
            if start <= rva < start + size:
                return file + rva - start
        raise AssertionError(("No authored file backing", hex(rva)))

    return optional, raw


def backed_word(data, raw, rva):
    try:
        values = [data[raw(rva + n)] for n in range(4)]
    except AssertionError:
        return None
    return int.from_bytes(bytes(values), "little")


def spelling(value):
    return "".join(chr(c) if 32 <= c <= 126 and c != 92 else
                   "\\\\" if c == 92 else f"\\x{c:02x}" for c in value)


def observations(data, delay=False):
    optional, raw = layout(data)
    image_base = struct.unpack_from("<I", data, optional + 28)[0]
    rva, size = struct.unpack_from("<II", data, optional + 96 + (13 if delay else 1) * 8)
    if not rva and not size:
        return []

    def word(at):
        return struct.unpack_from("<I", data, raw(at))[0]

    def name(at):
        at = raw(at)
        return data[at:data.index(0, at)]

    rows = []
    width = 32 if delay else 20
    for offset in range(0, size - width + 1, width):
        fields = list(struct.unpack_from("<" + "I" * (width // 4), data, raw(rva + offset)))
        if not any(fields):
            return rows

        def pointer(value):
            return value - image_base if value and delay and not (fields[0] & 1) else value

        lookup = pointer(fields[4 if delay else 0])
        iat = pointer(fields[3 if delay else 4])
        library = name(pointer(fields[1 if delay else 3]))
        opaque = not lookup and (delay or fields[1])
        # A bound explicit lookup aliased to its own address storage is opaque.
        opaque |= not delay and bool(fields[1]) and lookup == iat
        module = pointer(fields[2]) if delay else 0
        bound = pointer(fields[5]) if delay else 0
        unload = pointer(fields[6]) if delay else 0
        symbols = []
        for index in range(128):
            value = word((lookup or iat) + index * 4)
            if not value:
                break
            row = {"lookup_value": value, "lookup_entry_rva": (lookup or iat) + index * 4,
                   "iat_rva": iat + index * 4, "iat_value": backed_word(data, raw, iat + index * 4),
                   "bound_value": word(bound + index * 4) if bound else None,
                   "unload_value": word(unload + index * 4) if unload else None,
                   "hint_name_rva": None}
            if opaque:
                row.update(kind="unknown", name=b"", ordinal=None, hint=None)
            elif value & 0x80000000:
                row.update(kind="ordinal", name=b"", ordinal=value & 0xffff, hint=None)
            else:
                at = pointer(value)
                row.update(kind="name", name=name(at + 2), ordinal=None, hint_name_rva=at,
                           hint=struct.unpack_from("<H", data, raw(at))[0])
            symbols.append(row)
        else:
            raise AssertionError("Authored thunk table is unterminated")
        rows.append({"rva": rva + offset, "raw_fields": fields, "library": library,
                     "lookup_rva": lookup, "iat_rva": iat, "symbols": symbols,
                     "name_rva": pointer(fields[1 if delay else 3]),
                     "module_rva": module, "module_value": word(module) if module else None,
                     "bound_iat_rva": bound, "unload_iat_rva": unload,
                     "timestamp": fields[7 if delay else 1],
                     "forwarder_chain": 0 if delay else fields[2],
                     "attributes": fields[0] if delay else 0,
                     "addresses_are_rvas": not delay or bool(fields[0] & 1),
                     "lookup_terminator_rva": (lookup or iat) + len(symbols) * 4,
                     "iat_terminator_rva": iat + len(symbols) * 4,
                     "iat_terminator_value": backed_word(data, raw, iat + len(symbols) * 4)})
    raise AssertionError("Authored descriptor table is unterminated")


def add_delay(data, legacy=False):
    result = bytearray(data)
    # Give .idata its own extra initialized page fragment for delay records.
    pe = struct.unpack_from("<I", result, 0x3c)[0]
    table = pe + 24 + struct.unpack_from("<H", result, pe + 20)[0]
    result[0xa00:0xa00] = bytes(0x200)
    struct.pack_into("<I", result, table + 40 + 8, 0x400)
    struct.pack_into("<I", result, table + 40 + 16, 0x400)
    for index in range(2, struct.unpack_from("<H", result, pe + 6)[0]):
        at = table + index * 40 + 20
        file = struct.unpack_from("<I", result, at)[0]
        if file:
            struct.pack_into("<I", result, at, file + 0x200)
    optional, raw = layout(result)
    image_base = struct.unpack_from("<I", result, optional + 28)[0]

    def pointer(value):
        return value + image_base if value and legacy else value

    def put(at, value):
        struct.pack_into("<I", result, raw(at), value)

    struct.pack_into("<II", result, optional + 96 + 13 * 8, 0x2200, 64)
    result[raw(0x2200):raw(0x2200) + 64] = bytes(64)
    fields = [0 if legacy else 1, pointer(0x2280), pointer(0x3020), pointer(0x3040),
              pointer(0x22a0), pointer(0x3060), pointer(0x3080), 0]
    struct.pack_into("<8I", result, raw(0x2200), *fields)
    result[raw(0x2280):raw(0x2280) + 10] = b"DELAY.dll\0"
    struct.pack_into("<III", result, raw(0x22a0), pointer(0x22c0), 0x80000013, 0)
    result[raw(0x22c0):raw(0x22c0) + 18] = struct.pack("<H", 7) + b"DelayedFunction\0"
    put(0x3020, 0)
    struct.pack_into("<III", result, raw(0x3040), 0x401040, 0x401060, 0)
    struct.pack_into("<II", result, raw(0x3060), 0x71001000, 0x71001010)
    struct.pack_into("<II", result, raw(0x3080), 0x401040, 0x401060)
    return bytes(result)


def add_bound(data):
    data = bytearray(data)
    optional, raw = layout(data)
    struct.pack_into("<II", data, optional + 96 + 11 * 8, 0x2300, 0x90)
    at = raw(0x2300)
    data[at:at+0x90] = bytes(0x90)
    for delta, fields in ((0, (0x11111111,0x40,2)), (8, (0x22222222,0x60,0)),
                          (16, (0x33333333,0x70,0)), (24, (0x44444444,0x50,0))):
        struct.pack_into("<IHH", data, at+delta, *fields)
    for offset, name in ((0x40,b"KERNEL32.dll"),(0x50,b"WSOCK32.dll"),(0x60,b"NTDLL.dll"),(0x70,b"ALT.dll")):
        data[at+offset:at+offset+len(name)+1] = name+b"\0"
    return bytes(data)


def check_bound(shown, data):
    optional, raw = layout(data)
    root, size = struct.unpack_from("<II", data, optional+96+11*8)
    assert shown["directory"] == {"rva":root, "bytes":size}
    if not root and not size:
        assert shown["state"] == "not-present" and shown["descriptor_count"] == 0
        assert shown["forwarder_count"] == 0 and not shown["descriptors"]
        return
    cursor = 0
    expected = []
    def name(offset):
        assert 0 <= offset < size
        first = raw(root+offset)
        return data[first:data.index(0,first,first+size-offset)]
    while True:
        timestamp, offset, count = struct.unpack_from("<IHH", data, raw(root+cursor))
        if not (timestamp or offset or count):
            break
        row = {"index":len(expected), "rva":root+cursor, "timestamp":timestamp, "name_offset":offset,
               "name_rva":root+offset, "forwarder_count":count, "library":name(offset), "forwarders":[]}
        cursor += 8
        for index in range(count):
            timestamp, offset, reserved = struct.unpack_from("<IHH", data, raw(root+cursor))
            row["forwarders"].append({"index":index,"rva":root+cursor,"timestamp":timestamp,
                "name_offset":offset,"name_rva":root+offset,"reserved":reserved,"library":name(offset)})
            cursor += 8
        expected.append(row)
    assert shown["state"] == "complete" and shown["descriptor_count"] == len(expected)
    assert shown["forwarder_count"] == sum(len(row["forwarders"]) for row in expected)
    assert shown["terminator_rva"] == root+cursor and shown["rows_complete"]
    assert shown["name_storage_overlaps_records"] == any(row["name_offset"] < cursor+8 or
        any(f["name_offset"] < cursor+8 for f in row["forwarders"]) for row in expected)
    assert shown["reserved_fields_zero"] == all(not f["reserved"] for row in expected for f in row["forwarders"])
    def fields(actual, row):
        assert actual["library_bytes_hex"] == row["library"].hex()
        assert actual["library_bytes_escaped"] == spelling(row["library"])
        for key, value in row.items():
            if key not in ("library","forwarders"):
                assert actual[key] == value, (key,actual,row)
    assert len(shown["descriptors"]) == len(expected)
    for actual,row in zip(shown["descriptors"],expected):
        fields(actual,row)
        assert actual["forwarders_complete"] and len(actual["forwarders"]) == len(row["forwarders"])
        for actual_f, row_f in zip(actual["forwarders"],row["forwarders"]):
            fields(actual_f,row_f)


def check_side(value, data):
    assert value["sha256"] == hashlib.sha256(data).hexdigest()
    assert value["state"] == "captured"
    for key, delayed in (("normal", False), ("delay", True)):
        expected = observations(data, delayed)
        shown = value[key]
        assert shown["state"] == ("complete" if expected else "not-present"), shown
        assert shown["descriptor_count"] == len(expected)
        assert shown["import_count"] == sum(len(row["symbols"]) for row in expected)
        assert shown["rows_complete"]
        assert len(shown["descriptors"]) == len(expected)
        for row, actual in zip(expected, shown["descriptors"]):
            assert actual["rva"] == row["rva"] and actual["raw_fields"] == row["raw_fields"]
            assert actual["library_bytes_hex"] == row["library"].hex()
            assert actual["library_bytes_escaped"] == spelling(row["library"])
            for field in ("lookup_rva", "iat_rva", "name_rva", "module_rva", "module_value", "bound_iat_rva",
                          "unload_iat_rva", "timestamp", "forwarder_chain", "attributes", "addresses_are_rvas",
                          "lookup_terminator_rva", "iat_terminator_rva", "iat_terminator_value"):
                assert actual[field] == row[field], (field, actual, row)
            assert actual["iat_values_complete"] == (row["iat_terminator_value"] is not None and
                all(symbol["iat_value"] is not None for symbol in row["symbols"]))
            assert actual["symbol_count"] == len(row["symbols"]) and actual["symbols_complete"]
            for symbol, rendered in zip(row["symbols"], actual["symbols"]):
                for field in ("kind", "ordinal", "hint", "hint_name_rva", "lookup_value", "lookup_entry_rva",
                              "iat_rva", "iat_value", "bound_value", "unload_value"):
                    assert rendered[field] == symbol[field], (field, rendered, symbol)
                assert rendered["name_bytes_hex"] == symbol["name"].hex()
                assert rendered["name_bytes_escaped"] == spelling(symbol["name"])
    optional, raw = layout(data)
    rva, size = struct.unpack_from("<II", data, optional + 96 + 12 * 8)
    words = [{"rva": at, "value": backed_word(data, raw, at)}
             for at in range(rva, rva + size, 4)]
    assert value["declared_iat"]["values_complete"] == all(word["value"] is not None for word in words)
    assert value["declared_iat"]["words"] == words
    assert value["declared_iat"]["directory"] == {"rva": rva, "bytes": size}
    assert value["image_bytes"] == struct.unpack_from("<I", data, optional + 56)[0]
    bound_rva, bound_size = struct.unpack_from("<II", data, optional + 96 + 11 * 8)
    assert value["bound_directory"] == {"rva": bound_rva, "bytes": bound_size}
    assert value["bound_records_inspected"] is True
    check_bound(value["bound"], data)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-import-cli-") as temp:
        root = Path(temp)
        left, right = root / "original.exe", root / "linked.exe"
        original = add_delay(image_bytes())
        left.write_bytes(original)

        def run(data, *extra, check=True):
            right.write_bytes(data)
            process = subprocess.run([str(args.cli), "diff", "-", "--mode", "linked", "--image", str(left),
                                      "--rebuilt-exe", str(right), "--format", "json", *extra],
                                     capture_output=True, text=True, encoding="utf-8", timeout=30)
            # No masks apply, so any byte change leaves the masked file different: exit 3.
            assert process.returncode == (0 if data == original else 3), (process.stdout, process.stderr)
            value = json.loads(process.stdout)
            assert value["capabilities"]["import_observations"] and value["capabilities"]["import_order"]
            assert value["imports"]["schema_version"] == 2
            assert not value["imports"]["masked"] and not value["imports"]["affects_scores"]
            assert value["results"]["raw_file"]["identical"] == (original == data)
            if check:
                check_side(value["imports"]["target"], original)
                check_side(value["imports"]["base"], data)
            assert left.read_bytes() == original and right.read_bytes() == data
            return value

        same = run(original)
        assert all(value is True for value in same["imports"]["order"]["normal"].values())
        assert all(value is True for value in same["imports"]["order"]["delay"].values())
        controls = 1
        optional, raw = layout(original)
        bound = bytearray(original)
        struct.pack_into("<II", bound, raw(0x2000), 0, 1)
        result = run(bytes(bound))
        normal = result["imports"]["order"]["normal"]
        assert normal["dll_order_equal"] and normal["iat_slot_rvas_equal"] and normal["iat_raw_values_equal"]
        assert normal["lookup_import_order_equal"] is None and normal["lookup_hint_sequence_equal"] is None
        assert normal["physical_iat_import_order_equal"] is None and not normal["descriptor_fields_equal"]
        controls += 1
        hint = bytearray(original)
        struct.pack_into("<H", hint, raw(0x2080), 17)
        normal = run(bytes(hint))["imports"]["order"]["normal"]
        assert normal["lookup_import_order_equal"] and not normal["lookup_hint_sequence_equal"]
        assert normal["descriptor_fields_equal"] and normal["iat_raw_values_equal"]
        controls += 1
        reordered = bytearray(original)
        first, second = bytes(reordered[raw(0x2000):raw(0x2000) + 20]), bytes(reordered[raw(0x2014):raw(0x2014) + 20])
        reordered[raw(0x2000):raw(0x2000) + 20] = second
        reordered[raw(0x2014):raw(0x2014) + 20] = first
        normal = run(bytes(reordered))["imports"]["order"]["normal"]
        assert not normal["dll_order_equal"] and not normal["lookup_import_order_equal"]
        assert normal["physical_iat_import_order_equal"] and normal["iat_slot_rvas_equal"]
        controls += 1
        moved = bytearray(original)
        moved[raw(0x2300):raw(0x2300) + 24] = moved[raw(0x2060):raw(0x2060) + 24]
        struct.pack_into("<I", moved, raw(0x2000) + 16, 0x2300)
        struct.pack_into("<I", moved, raw(0x2014) + 16, 0x2310)
        normal = run(bytes(moved))["imports"]["order"]["normal"]
        assert normal["dll_order_equal"] and normal["physical_iat_import_order_equal"]
        assert not normal["iat_slot_rvas_equal"] and normal["iat_raw_values_equal"]
        controls += 1
        raw_names = bytearray(original)
        raw_names[raw(0x20a0):raw(0x20a0) + 3] = bytes((0xff, 92, 65))
        run(bytes(raw_names))
        controls += 1
        legacy = add_delay(image_bytes(), legacy=True)
        delay = run(legacy)["imports"]["order"]["delay"]
        assert delay["lookup_import_order_equal"] and delay["physical_iat_import_order_equal"]
        assert not delay["descriptor_fields_equal"]
        controls += 1
        reserved = bytearray(original)
        struct.pack_into("<I", reserved, raw(0x2000) + 16, 0x5000)
        struct.pack_into("<I", reserved, raw(0x2014) + 16, 0x5010)
        struct.pack_into("<I", reserved, raw(0x2200) + 12, 0x5040)
        struct.pack_into("<II", reserved, optional + 96 + 12 * 8, 0x5000, 24)
        result = run(bytes(reserved))["imports"]
        assert result["base"]["normal"]["identities_complete"]
        assert not result["base"]["normal"]["iat_values_complete"]
        assert result["order"]["normal"]["lookup_import_order_equal"]
        assert result["order"]["normal"]["iat_raw_values_equal"] is None
        assert result["order"]["declared_iat_values_equal"] is None
        controls += 1
        saved_original = original
        original = bytes(reserved)
        left.write_bytes(original)
        self_reserved = run(original)["imports"]["order"]
        assert self_reserved["normal"]["iat_slot_rvas_equal"]
        assert self_reserved["normal"]["iat_raw_values_equal"] is None
        assert self_reserved["declared_iat_geometry_equal"]
        assert self_reserved["declared_iat_values_equal"] is None
        text_result = subprocess.run([str(args.cli), "diff", "-", "--mode", "linked", "--image", str(left),
            "--rebuilt-exe", str(right), "--format", "text"], capture_output=True, text=True, encoding="utf-8", timeout=30)
        assert text_result.returncode == 0 and "IAT word unavailable" in text_result.stdout, text_result.stderr
        original = saved_original
        left.write_bytes(original)
        controls += 1
        no_lookup = bytearray(reserved)
        struct.pack_into("<I", no_lookup, raw(0x2000), 0)
        failed = run(bytes(no_lookup), check=False)["imports"]
        assert failed["base"]["normal"]["state"] == "missing-backing"
        assert not failed["base"]["normal"]["iat_values_complete"]
        controls += 1
        gap = bytearray(reserved)
        struct.pack_into("<I", gap, raw(0x2000) + 16, 0x5200)
        struct.pack_into("<I", gap, optional + 96 + 12 * 8, 0x5200)
        failed = run(bytes(gap), check=False)["imports"]
        assert failed["base"]["normal"]["state"] == "missing-backing"
        assert failed["base"]["declared_iat"]["state"] == "missing-backing"
        controls += 1
        bound = add_bound(original)
        result = run(bound)["imports"]
        assert result["base"]["bound"]["descriptor_count"] == 2
        assert result["order"]["bound"]["dll_order_equal"] is False
        controls += 1
        saved_original = original
        original = bound
        left.write_bytes(original)
        bound_same = run(bound)["imports"]
        assert all(value is True for value in bound_same["order"]["bound"].values())
        controls += 1
        bound_at = raw(0x2300)
        timestamp = bytearray(bound)
        struct.pack_into("<I", timestamp, bound_at+8, 0x22222223)
        order = run(bytes(timestamp))["imports"]["order"]["bound"]
        assert order["dll_order_equal"] and order["forwarder_order_equal"]
        assert not order["timestamp_sequence_equal"] and not order["record_fields_equal"]
        controls += 1
        swapped = bytearray(bound)
        struct.pack_into("<H", swapped, bound_at+12, 0x70)
        struct.pack_into("<H", swapped, bound_at+20, 0x60)
        order = run(bytes(swapped))["imports"]["order"]["bound"]
        assert order["dll_order_equal"] and not order["forwarder_order_equal"] and order["timestamp_sequence_equal"]
        controls += 1
        reserved_field = bytearray(bound)
        struct.pack_into("<H", reserved_field, bound_at+14, 5)
        result = run(bytes(reserved_field))["imports"]
        assert not result["base"]["bound"]["reserved_fields_zero"]
        assert result["order"]["bound"]["forwarder_order_equal"]
        assert not result["order"]["bound"]["record_fields_equal"]
        controls += 1
        header_bound = bytearray(bound)
        header_bound[0x300:0x390] = header_bound[bound_at:bound_at+0x90]
        struct.pack_into("<I", header_bound, optional+96+11*8, 0x300)
        order = run(bytes(header_bound))["imports"]["order"]["bound"]
        assert order["dll_order_equal"] and order["forwarder_order_equal"] and order["timestamp_sequence_equal"]
        assert not order["record_fields_equal"]
        controls += 1
        alias = bytearray(bound)
        struct.pack_into("<H", alias, bound_at+4, 24)
        struct.pack_into("<IH", alias, bound_at+24, 0x6c642e44, 0x6c)
        alias[bound_at+0x6c:bound_at+0x6c+10] = b"Other.dll\0"
        aliased = run(bytes(alias))["imports"]["base"]["bound"]
        assert aliased["name_storage_overlaps_records"]
        assert aliased["descriptors"][0]["library_bytes_escaped"] == "D.dll"
        assert aliased["descriptors"][1]["library_bytes_escaped"] == "Other.dll"
        controls += 1
        at_zero = bytearray(bound)
        struct.pack_into("<IH",at_zero,bound_at,0x00612e62,0)
        struct.pack_into("<H",at_zero,bound_at+12,0)
        zero_names = run(bytes(at_zero))["imports"]["base"]["bound"]
        assert zero_names["name_storage_overlaps_records"]
        assert zero_names["descriptors"][0]["library_bytes_escaped"] == "b.a"
        assert zero_names["descriptors"][0]["forwarders"][0]["library_bytes_escaped"] == "b.a"
        controls += 1
        limited_bound = run(bound,"--row-limit","0",check=False)["imports"]
        assert limited_bound["base"]["bound"]["descriptor_count"] == 2
        assert not limited_bound["base"]["bound"]["descriptors"]
        assert not limited_bound["base"]["bound"]["rows_complete"]
        assert limited_bound["order"]["bound"] == bound_same["order"]["bound"]
        controls += 1
        for label,offset,value in (("name-offset",4,0x90),("forwarder-count",6,65535),("name-end",20,0x90)):
            bad = bytearray(bound)
            struct.pack_into("<H",bad,bound_at+offset,value)
            result = run(bytes(bad),check=False)["imports"]
            assert result["base"]["bound"]["state"] == "malformed", (label,result)
            assert result["base"]["bound"]["descriptor_count"] is None
            assert result["base"]["bound"]["reserved_fields_zero"] is None
            assert result["base"]["bound"]["name_storage_overlaps_records"] is None
            assert not result["base"]["bound"]["descriptors"]
            assert all(v is None for v in result["order"]["bound"].values())
            assert result["base"]["normal"]["import_count"] == 3
            controls += 1
        text_result = subprocess.run([str(args.cli),"diff","-","--mode","linked","--image",str(left),
            "--rebuilt-exe",str(right),"--format","text"],capture_output=True,text=True,encoding="utf-8",timeout=30)
        assert text_result.returncode == 3 and "bound imports: malformed" in text_result.stdout
        original = saved_original
        left.write_bytes(original)
        limited = run(original, "--row-limit", "0", check=False)
        assert limited["imports"]["order"] == same["imports"]["order"]
        for side in ("target", "base"):
            assert not limited["imports"][side]["normal"]["descriptors"]
            assert not limited["imports"][side]["presentation"]["rows_complete"]
        controls += 1
        malformed = bytearray(original)
        struct.pack_into("<I", malformed, optional + 96 + 8 + 4, 20)
        broken = run(bytes(malformed), check=False)["imports"]
        assert broken["base"]["normal"]["state"] == "malformed"
        assert broken["base"]["normal"]["descriptor_count"] is None
        assert not broken["base"]["normal"]["descriptors"]
        assert broken["base"]["delay"]["state"] == "complete"
        assert all(value is None for value in broken["order"]["normal"].values())
        assert all(value is True for value in broken["order"]["delay"].values())
        controls += 1
    print(f"Independent PE import CLI oracle: {controls} controls passed")


if __name__ == "__main__":
    main()
