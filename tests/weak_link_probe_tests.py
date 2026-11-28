"""Portable recipe/observation gates for the optional legacy weak-link probe."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from coff_reader import CoffObject
from probe_weak_link import (ENTRY, FALLBACK, FALLBACK_VALUE, STRONG_VALUE, WEAK,
                            inspect_destination, make_archive_request, make_definition,
                            make_strong_member, make_weak_object, reference_shape)

HERE = ROOT / "tests/fixtures/diff-toolchain/weak-link"
READER = None


def objects():
    result = {f"weak-{i}.obj": make_weak_object(i) for i in (1, 2, 3)}
    result.update({f"weak-external-{i}.obj": make_weak_object(i, False) for i in (1, 2, 3)})
    result.update({"strong.obj": make_strong_member(), "request.obj": make_archive_request(),
                   "weak-local.obj": make_weak_object(2, True, 3),
                   "fallback.obj": make_definition(FALLBACK, FALLBACK_VALUE),
                   "duplicate.obj": make_definition(WEAK, STRONG_VALUE + 1)})
    return result


def digest(data):
    return hashlib.sha256(data).hexdigest()


def expected_cases():
    expected = {}
    for search in (1, 2, 3):
        weak = f"weak-{search}.obj"
        for suffix, inputs, target in (
            ("alone", [weak], "fallback"),
            ("strong-after", [weak, "strong.obj"], "strong"),
            ("strong-before", ["strong.obj", weak], "strong"),
            ("library-after", [weak, "strong.lib"], "strong" if search == 2 else "fallback"),
            ("library-before", ["strong.lib", weak], "strong" if search == 2 else "fallback"),
            ("library-forced-after", [weak, "request.obj", "strong.lib"], None if search == 1 else "strong"),
            ("library-forced-before", ["strong.lib", "request.obj", weak], None if search == 1 else "strong"),
            ("missing-fallback", [f"weak-external-{search}.obj"], None),
            ("external-fallback", [f"weak-external-{search}.obj", "fallback.lib"], "fallback"),
            ("strong-without-fallback", [f"weak-external-{search}.obj", "strong.obj"], None),
        ):
            expected[f"search-{search}-{suffix}"] = (search, inputs, target)
    expected["local-fallback"] = (2, ["weak-local.obj"], None)
    expected["duplicate-strong"] = (2, ["weak-2.obj", "strong.obj", "duplicate.obj"], None)
    return expected


def validate(observed):
    assert type(observed["schema"]) is int and observed["schema"] == 1
    profile = observed["profile"]
    assert profile in ("msvc5", "msvc6")
    assert observed["generated_images_executed"] is False
    assert observed["collector_sha256"] == digest((ROOT / "tools/probe_weak_link.py").read_bytes())
    assert observed["helper_sha256"] == {name: digest((ROOT / "tools" / name).read_bytes())
                                         for name in ("coff_reader.py", "probe_diff_toolchain.py")}
    assert observed["reference_shape"] == reference_shape(make_weak_object())
    assert len(observed["reference_object_sha256"]) == 64
    previous = json.loads((HERE.parent / ("vc5-observed.json" if profile == "msvc5" else "vc6-observed.json")).read_text())
    assert observed["tools"]["LINK.EXE"] == previous["tool_hashes"]["LINK.EXE"]
    assert set(observed["tools"]) == {"LINK.EXE", "LIB.EXE"}
    assert all(len(h) == 64 and int(h, 16) >= 0 for h in observed["tools"].values())
    assert observed["objects"] == {name: digest(body) for name, body in objects().items()}
    assert set(observed["archives"]) == {"strong.lib", "fallback.lib"}
    assert all(len(h) == 64 and int(h, 16) >= 0 for h in observed["archives"].values())
    expected = expected_cases()
    assert len(observed["cases"]) == len(expected) == 32
    assert len({c["case"] for c in observed["cases"]}) == 32
    success = 0
    for row in observed["cases"]:
        search, inputs, target = expected[row["case"]]
        assert type(row["search"]) is int and row["search"] == search
        assert row["inputs"] == inputs
        assert type(row["exit"]) is int
        if target is not None:
            assert row["exit"] == 0 and not row["errors"]
            assert row["target"] == target
            assert row["marker"] == {"fallback": FALLBACK_VALUE, "strong": STRONG_VALUE}[target]
            assert all(type(row[k]) is int and 0 < row[k] < 0x100000000 for k in ("entry_rva", "target_rva"))
            success += 1
        else:
            assert row["exit"] != 0 and "target" not in row and "marker" not in row
            duplicate = row["case"] == "duplicate-strong" or search == 1 and "-library-forced-" in row["case"]
            assert row["errors"] == (["LNK1169", "LNK2005"] if duplicate else ["LNK1120", "LNK2001"])
    assert success == 22


def linked_image(marker=FALLBACK_VALUE):
    data = bytearray(1024)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 128)
    data[128:132] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 132, 0x14C, 1, 0, 0, 0, 224, 0x102)
    struct.pack_into("<H", data, 152, 0x10B)
    struct.pack_into("<I", data, 168, 0x1000)
    struct.pack_into("<8sIIIIIIHHI", data, 376, b".text\0\0\0", 12, 0x1000, 512, 512, 0, 0, 0, 0, 0x60000020)
    data[512:524] = b"\xe8\x01\0\0\0\xc3\xb8" + struct.pack("<I", marker) + b"\xc3"
    return data


class WeakLinkProbeTests(unittest.TestCase):
    def test_recorded_profiles_and_changed_evidence(self):
        for profile in ("msvc5", "msvc6"):
            observed = json.loads((HERE / (profile + "-observed.json")).read_text(encoding="utf-8"))
            validate(observed)
            mutations = []
            for field, value in (("schema", True), ("collector_sha256", "0" * 64), ("generated_images_executed", True)):
                changed = copy.deepcopy(observed); changed[field] = value; mutations.append(changed)
            changed = copy.deepcopy(observed); changed["cases"].pop(); mutations.append(changed)
            changed = copy.deepcopy(observed); changed["objects"]["weak-2.obj"] = "0" * 64; mutations.append(changed)
            changed = copy.deepcopy(observed); changed["reference_shape"]["fallback"] = WEAK; mutations.append(changed)
            changed = copy.deepcopy(observed)
            row = next(c for c in changed["cases"] if c["case"] == "search-2-library-after")
            row.update(target="fallback", marker=FALLBACK_VALUE); mutations.append(changed)
            for changed in mutations:
                with self.assertRaises(AssertionError):
                    validate(changed)

    def test_primary_indices_and_separate_storage(self):
        for search in (1, 2, 3):
            for own in (True, False):
                obj = CoffObject(make_weak_object(search, own))
                weak = next(s for s in obj.symbols if s.name == WEAK)
                fallback = next(s for s in obj.symbols if s.name == FALLBACK)
                index, mode = struct.unpack_from("<II", weak.aux[0])
                self.assertEqual((weak.storage, weak.section, weak.value, weak.type, mode), (105, 0, 0, 32, search))
                self.assertEqual(index, fallback.index)
                self.assertIs(obj.by_index[index], fallback)
                self.assertEqual((fallback.section, fallback.storage), (1 if own else 0, 2))
                self.assertEqual(obj.sections[0].relocations, [(1, weak.index, 0x14)])
        obj = CoffObject(make_weak_object(2, True, 3))
        self.assertEqual(next(s for s in obj.symbols if s.name == FALLBACK).storage, 3)

    def test_image_inspection_is_bounded_and_destination_sensitive(self):
        for marker, label in ((FALLBACK_VALUE, "fallback"), (STRONG_VALUE, "strong")):
            self.assertEqual(inspect_destination(linked_image(marker))["target"], label)
        original = linked_image()
        for size in (0, 63, 150, 385, 520):
            with self.assertRaises(ValueError):
                inspect_destination(original[:size])
        for at, value in ((0, 0), (512, 0x90), (518, 0x90)):
            changed = bytearray(original); changed[at] = value
            with self.assertRaises(ValueError):
                inspect_destination(changed)
        changed = linked_image(0x44444444)
        with self.assertRaises(ValueError):
            inspect_destination(changed)

    def test_fixture_rejects_unconfirmed_search_modes(self):
        for value in (0, 4, True, 2.0):
            with self.assertRaises(ValueError):
                make_weak_object(value)

    def test_native_reader_keeps_all_synthetic_records(self):
        if READER is None:
            self.skipTest("Supply --reader for native COFF admission")
        with tempfile.TemporaryDirectory(prefix="weak-coff-") as name:
            paths = []
            for label, data in objects().items():
                path = Path(name) / label; path.write_bytes(data); paths.append(path)
            result = subprocess.run([str(READER), *map(str, paths)], capture_output=True,
                                    text=True, encoding="utf-8", errors="replace", timeout=60)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(result.stdout.count(".obj:"), 11)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--reader", type=Path)
    args, remaining = parser.parse_known_args()
    READER = args.reader
    unittest.main(argv=[sys.argv[0], *remaining])
