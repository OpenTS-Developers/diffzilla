"""Independent PE resource oracle for native linked CLI reports. Never execute images."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from diff_imports_cli_workflow import layout
from support.synthetic_fixture import image_bytes


def fixture():
    data = bytearray(image_bytes())
    optional, raw = layout(data)
    root = raw(0x3000)
    data[root:root + 0x200] = bytes(0x200)
    struct.pack_into("<II", data, optional + 96 + 16, 0x3000, 0x200)
    def directory(at, names, ids):
        struct.pack_into("<IIHHHH", data, root + at, 0, 1234, 1, 2, names, ids)
    def edge(at, name, target):
        struct.pack_into("<II", data, root + at, name, target)
    directory(0, 0, 2)
    edge(16, 10, 0x80000020)
    edge(24, 24, 0x80000040)
    directory(0x20, 0, 2)
    edge(0x30, 101, 0x80000060)
    edge(0x38, 302, 0x80000080)
    directory(0x40, 1, 0)
    edge(0x50, 0x80000140, 0x800000a0)
    for at, target, language in ((0x60, 0xc0, 1033), (0x80, 0xd0, 1033), (0xa0, 0xe0, 1041)):
        directory(at, 0, 1)
        edge(at + 16, language, target)
    struct.pack_into("<H3H", data, root + 0x140, 3, 65, 0, 90)
    for index, payload in enumerate((b"\x11\x22\x33\x44", b"\xaa\xbb\xcc\xdd", b"\x77\x88\x99\x00\x12\x34")):
        struct.pack_into("<4I", data, root + 0xc0 + index * 16, 0x3180 + index * 16, len(payload), 932 if index == 2 else 1252, 7 if index == 2 else 0)
        data[root + 0x180 + index * 16:root + 0x180 + index * 16 + len(payload)] = payload
    return bytes(data)


def decode(data):
    optional, raw = layout(data)
    root_rva, _ = struct.unpack_from("<II", data, optional + 96 + 16)
    root = raw(root_rva)
    directories, entries, records, names, paths = {}, {}, {}, {}, {}
    def visit(offset, key=b""):
        fields = struct.unpack_from("<IIHHHH", data, root + offset)
        directories[offset] = fields
        for n in range(fields[4] + fields[5]):
            at = offset + 16 + n * 8
            name, target = struct.unpack_from("<II", data, root + at)
            if name & 0x80000000:
                string = root + (name & 0x7fffffff)
                count = struct.unpack_from("<H", data, string)[0]
                text = data[string + 2:string + 2 + count * 2]
                names[at] = text.hex()
                component = b"N" + struct.pack("<I", count) + text
            else:
                component = b"I" + struct.pack("<I", name)
            entries[at] = (name, target)
            if target & 0x80000000:
                visit(target & 0x7fffffff, key + component)
            else:
                rva, size, cp, reserved = struct.unpack_from("<4I", data, root + target)
                payload = bytes(data[raw(rva + n)] for n in range(size))
                records[target] = dict(rva=rva, size=size, codepage=cp, reserved=reserved,
                                       payload_sha256=hashlib.sha256(payload).hexdigest())
                paths[(key + component).hex()] = target
    visit(0)
    return directories, entries, records, names, paths


def check(side, data):
    directories, entries, records, names, paths = decode(data)
    assert side["sha256"] == hashlib.sha256(data).hexdigest()
    assert side["graph_state"] == "complete" and side["presentation"]["rows_complete"]
    assert len(side["directories"]) == len(directories)
    for node in side["directories"]:
        fields = directories[node["offset"]]
        assert [node[k] for k in ("characteristics", "timestamp", "major", "minor", "named_count", "id_count")] == list(fields)
        assert node["entries_complete"]
        for entry in node["entries"]:
            assert (entry["raw_name"], entry["raw_target"]) == entries[entry["offset"]]
            if entry["name"]["kind"] == "name":
                assert entry["name"]["utf16le_hex"] == names[entry["offset"]]
    assert len(side["data_entries"]) == len(records)
    for entry in side["data_entries"]:
        assert all(entry[k] == v for k, v in records[entry["offset"]].items())
    stats = side["statistics"]
    assert stats["data_entry_payload_bytes"] == sum(row["size"] for row in records.values())
    assert stats["directories"] == len(directories) and stats["data_entries"] == len(records)
    return paths


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", required=True, type=Path)
    args = parser.parse_args()
    original = fixture()
    with tempfile.TemporaryDirectory(prefix="diffzilla-resource-cli-") as temp:
        left, right = Path(temp) / "original.exe", Path(temp) / "linked.exe"
        left.write_bytes(original)
        def run(data, *extra, verify=True):
            right.write_bytes(data)
            result = subprocess.run([str(args.cli), "diff", "-", "--mode", "linked", "--image", str(left),
                                     "--rebuilt-exe", str(right), "--format", "json", *extra],
                                    capture_output=True, encoding="utf-8", timeout=30)
            # No masks apply, so any byte change leaves the masked file different: exit 3.
            assert result.returncode == (0 if data == original else 3), (result.stdout, result.stderr)
            report = json.loads(result.stdout)
            assert report["capabilities"]["structured_resources"]
            resources = report["resources"]
            assert resources["schema_version"] == 1 and not resources["affects_scores"] and not resources["masked"]
            assert report["results"]["raw_file"]["identical"] == (original == data)
            if verify:
                paths = check(resources["target"], original)
                assert set(row["key_hex"] for row in resources["comparison"]["rows"]) == set(paths)
                base_paths = check(resources["base"], data)
                for row in resources["comparison"]["rows"]:
                    assert resources["target"]["data_entries"][row["target_data_index"]]["offset"] == paths[row["key_hex"]]
                    assert resources["base"]["data_entries"][row["base_data_index"]]["offset"] == base_paths[row["key_hex"]]
            assert left.read_bytes() == original and right.read_bytes() == data
            return resources
        same = run(original)
        assert all(v is True for k, v in same["comparison"].items() if k.endswith("_equal"))
        assert same["comparison"]["equal_payloads"] == 3
        optional, raw = layout(original)
        root = raw(0x3000)
        content = bytearray(original); content[raw(0x3180)] ^= 1
        c = run(content)["comparison"]
        assert c["payload_content_equal"] is False and c["raw_records_equal"] and c["declared_payload_layout_equal"]
        assert c["equal_payloads"] == 2 and c["different_payloads"] == 1
        for offset, name in ((4, "timestamps_equal"), (0xc8, "codepages_equal"), (0xcc, "reserved_fields_equal")):
            changed = bytearray(original); changed[root + offset] ^= 1
            c = run(changed)["comparison"]
            assert c[name] is False and c["payload_content_equal"] and c["resource_set_equal"]
        moved = bytearray(original)
        moved[raw(0x3180):raw(0x3180)+4], moved[raw(0x3190):raw(0x3190)+4] = original[raw(0x3190):raw(0x3190)+4], original[raw(0x3180):raw(0x3180)+4]
        struct.pack_into("<I", moved, root + 0xc0, 0x3190)
        struct.pack_into("<I", moved, root + 0xd0, 0x3180)
        c = run(moved)["comparison"]
        assert c["payload_content_equal"] and c["tree_order_equal"] and not c["declared_payload_layout_equal"] and not c["declared_payload_start_order_equal"]
        reordered = bytearray(original)
        reordered[root+16:root+24], reordered[root+24:root+32] = original[root+24:root+32], original[root+16:root+24]
        c = run(reordered)["comparison"]
        assert not c["tree_order_equal"] and c["payload_content_equal"] and c["resource_set_equal"]
        bounded = run(original, "--row-limit", "0", verify=False)
        assert not bounded["target"]["directories"] and not bounded["target"]["presentation"]["rows_complete"]
        assert bounded["comparison"]["equal_payloads"] == 3 and not bounded["comparison"]["rows"]
        assert bounded["target"]["statistics"] == same["target"]["statistics"]
        unknown = bytearray(original); struct.pack_into("<I", unknown, root + 0xc0, 0x5000)
        evidence = run(unknown, verify=False)
        assert evidence["base"]["data_entries"][0]["payload_sha256"] is None
        assert evidence["comparison"]["payload_content_equal"] is None and evidence["comparison"]["unknown_payloads"] == 1
        duplicate = bytearray(original); struct.pack_into("<I", duplicate, root + 24, 10)
        both = run(duplicate, verify=False)
        # Only the rebuilt graph is ambiguous; it must not use unique original
        # paths to guess a descendant pairing through duplicate ancestors.
        assert both["base"]["statistics"]["duplicate_entry_keys"] == 1
        assert any(row["ambiguous"] for row in both["comparison"]["rows"])
        absent = bytearray(original); struct.pack_into("<II", absent, optional + 96 + 16, 0, 0)
        none = run(absent, verify=False)
        assert none["base"]["graph_state"] == "not-present"
        assert none["comparison"]["target_only_resources"] == 3 and none["comparison"]["base_only_resources"] == 0
        assert none["comparison"]["payload_content_equal"] is False
        malformed = bytearray(original); struct.pack_into("<I", malformed, root + 20, 0x80000000)
        evidence = run(malformed, verify=False)
        assert evidence["base"]["graph_state"] == "malformed" and evidence["base"]["statistics"] is None
        assert evidence["comparison"]["resource_set_equal"] is None and not evidence["comparison"]["rows"]
        result = subprocess.run([str(args.cli), "diff", "-", "--mode", "linked", "--image", str(left),
                                 "--rebuilt-exe", str(right), "--format", "text"], capture_output=True, encoding="utf-8", timeout=30)
        assert result.returncode == 3 and "Resource inspection:" in result.stdout and "graph: malformed" in result.stdout
    print("Independent PE resource CLI oracle: 13 controls passed")


if __name__ == "__main__":
    main()
