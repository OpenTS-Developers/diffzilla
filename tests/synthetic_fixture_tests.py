"""Independent stdlib-only checks of authored synthetic inputs; NEVER EXECUTE them."""

import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest

from support import synthetic_fixture as fixture
from support.pe_builder import PEImage


EXPECTED_FIELDS = {
    0x1002: ("dir32", 0x2060), 0x1008: ("dir32", 0x2064),
    0x100D: ("rel32", 0x1040), 0x1012: ("dir32", 0x3000),
    0x1041: ("dir32", 0x4000), 0x1047: ("dir32", 0x4040),
    0x1108: ("dir32", 0x1120), 0x1120: ("dir32", 0x1110),
    0x1124: ("dir32", 0x1118), 0x4044: ("dir32", 0x4040),
    0x4048: ("dir32", 0x4000), 0x404C: ("dir32", 0x3000),
    0x4050: ("dir32", 0x1040),
}


class SyntheticFixtureTests(unittest.TestCase):
    def test_pe_geometry_and_identity(self):
        raw = fixture.image_bytes()
        image = PEImage.from_bytes(raw)
        self.assertEqual(len(raw), 0x1000)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "4561df713653306572cf2dd84d2b7bc5f849a514efbbebf94caa54a289c92c24")
        self.assertEqual((image.base, image.size, image.header_size), (0x400000, 0x7000, 0x400))
        self.assertEqual(struct.unpack_from("<II", raw, 0x98 + 32), (0x1000, 0x200))
        expected = [(0x1000, 0x400, 0x400, 0x400), (0x2000, 0x200, 0x800, 0x200),
                    (0x3000, 0x200, 0xA00, 0x200), (0x4000, 0x300, 0xC00, 0x200),
                    (0x5000, 0x100, 0, 0), (0x6000, 0x200, 0xE00, 0x200)]
        self.assertEqual([(s.rva, s.virtual_size, s.raw_offset, s.raw_size) for s in image.sections], expected)
        for rva, virtual, offset, size in expected:
            self.assertEqual(rva % 0x1000, 0)
            self.assertEqual(offset % 0x200, 0)
            self.assertEqual(size % 0x200, 0)
            self.assertLessEqual(rva + max(virtual, size), image.size)
            self.assertLessEqual(offset + size, len(raw))
        for start in (0x4200, 0x5000):
            with self.assertRaisesRegex(ValueError, "raw-backed"):
                image.read_rva(start, 4)
        self.assertEqual(image.read_rva(0x4080, 16), bytes(16))

    def test_original_assembly_data_and_fixup_oracle(self):
        image = PEImage.from_bytes(fixture.image_bytes())
        self.assertEqual(image.read_rva(0x1000, 0x17), bytes.fromhex(
            "ff 15 60 20 40 00 ff 15 64 20 40 00 e8 2f 00 00 00 b8 00 30 40 00 c3"))
        self.assertEqual(image.read_rva(0x1040, 12), bytes.fromhex("a1 00 40 40 00 03 05 40 40 40 00 c3"))
        self.assertEqual(image.read_rva(0x1100, 12), bytes.fromhex("83 f8 01 77 09 ff 24 85 20 11 40 00"))
        for rva in (0x1016, 0x104B, 0x110E, 0x1110, 0x1118):
            self.assertEqual(image.read_rva(rva, 1), b"\xC3")
        self.assertEqual(image.read_rva(0x1017, 0x29), b"\xCC" * 0x29)
        self.assertEqual(struct.unpack("<16I", image.read_rva(0x4000, 64)), tuple(range(16)))
        self.assertEqual(struct.unpack("<I", image.read_rva(0x4040, 4))[0], 7)
        self.assertEqual(image.read_rva(0x3000, 32), b"Synthetic diffzilla demo.\0".ljust(32, b"\0"))
        for source, (kind, target) in EXPECTED_FIELDS.items():
            value = struct.unpack("<i" if kind == "rel32" else "<I", image.read_rva(source, 4))[0]
            observed = source + 4 + value if kind == "rel32" else value - image.base
            self.assertEqual(observed, target)
        self.assertEqual(set(image.base_fixups()), {(source, 3) for source, (kind, _) in EXPECTED_FIELDS.items()
                                                  if kind == "dir32"})
        self.assertEqual((image.reloc_rva, image.reloc_size), (0x6000, 0x28))
        self.assertEqual(struct.unpack("<I", image.read_rva(0x4054, 4))[0], 0x404008)
        self.assertNotIn((0x4054, 3), set(image.base_fixups()))
        facts = fixture.facts()
        self.assertEqual({row["source"]: (row["kind"], row["target"]) for row in facts["references"]}, EXPECTED_FIELDS)
        self.assertEqual(facts["functions"]["switch"]["end"], 0x1128)
        self.assertEqual((facts["true_fields"]["0x1108"]["anchor"],
                          facts["true_fields"]["0x1108"]["addend"]), (0x1100, 0x20))
        self.assertTrue(all(row["anchor"] + row["addend"] == row["target"]
                            for row in facts["references"]))
        symbol_keys = set(facts["functions"]) | set(facts["objects"]) | {row["key"] for row in facts["imports"]}
        self.assertTrue(all(row["target_key"] in symbol_keys for row in facts["references"]))
        json.dumps(facts, allow_nan=False)
        facts["functions"]["main"]["rva"] = 0
        self.assertEqual(fixture.facts()["functions"]["main"]["rva"], 0x1000)

    def test_import_directory_and_iat(self):
        raw = fixture.image_bytes()
        image = PEImage.from_bytes(raw)
        self.assertEqual(struct.unpack_from("<II", raw, 0x98 + 104), (0x2000, 0x3C))
        self.assertEqual(struct.unpack_from("<II", raw, 0x98 + 192), (0x2060, 0x18))
        self.assertEqual(struct.unpack("<5I", image.read_rva(0x2000, 20)), (0x2040, 0, 0, 0x20A0, 0x2060))
        self.assertEqual(struct.unpack("<5I", image.read_rva(0x2014, 20)), (0x2050, 0, 0, 0x20B0, 0x2070))
        self.assertEqual(image.read_rva(0x2028, 20), bytes(20))
        for start in (0x2040, 0x2060):
            self.assertEqual(struct.unpack("<3I", image.read_rva(start, 12)), (0x2080, 0x2090, 0))
        for start in (0x2050, 0x2070):
            self.assertEqual(struct.unpack("<2I", image.read_rva(start, 8)), (0x80000017, 0))
        for start, name in ((0x2082, b"GetStdHandle\0"), (0x2092, b"ExitProcess\0"),
                            (0x20A0, b"KERNEL32.dll\0"), (0x20B0, b"WSOCK32.dll\0")):
            self.assertEqual(image.read_rva(start, len(name)), name)


    def test_minimal_authored_coff(self):
        raw = fixture.comparison_object()
        self.assertEqual(struct.unpack_from("<HHIIIHH", raw), (0x14C, 1, 0, 64, 3, 0, 0))
        name, virtual, address, size, pointer, relocs, lines, nreloc, nlines, flags = struct.unpack_from("<8sIIIIIIHHI", raw, 20)
        self.assertEqual((name, virtual, address, size, pointer, relocs, lines, nreloc, nlines, flags),
                         (b".text\0\0\0", 0, 0, 1, 60, 0, 0, 0, 0, 0x60100020))
        self.assertEqual(raw[60:61], b"\xC3")
        self.assertEqual(struct.unpack_from("<IIIhHBB", raw, 100), (0, 4, 0, 1, 0x20, 2, 0))
        string_size = struct.unpack_from("<I", raw, 118)[0]
        self.assertEqual(118 + string_size, len(raw))
        self.assertEqual(raw[122:], b"_demo_main\0")



def native_geometry_model():
    """A coherent native relationship graph, not a packaged snapshot."""
    oracle = fixture.facts()
    value = {"manifest": {"schema_version": 1, "image": {
        "sha256": oracle["image_sha256"], "image_base": oracle["image_base"],
        "image_size": oracle["image_size"], "format": "pe32", "machine": "i386"}},
        "modules": [{"id": name, "name": name, "object_path": name.lower() + ".obj"}
                    for name in ("Workshop", "Storage", "Empty")],
        "types": {"array-type": {"name": "Workshop DWORD array", "kind": "opaque", "size": 0x40}},
        **{family: [] for family in ("contribs", "symbols", "relocs", "sections", "sources", "aliases", "evidence", "ranges", "diagnostics")}}
    allocations = {**oracle["functions"], **oracle["objects"]}
    specs = {**allocations, **{row["key"]: row for row in oracle["imports"]}}
    for key, spec in specs.items():
        owned = key in allocations
        value["symbols"].append({"id": "symbol-" + key, "name": spec["name"], "rva": hex(spec["rva"]),
            "contribution": "storage-" + key if owned else "", "binding": "external",
            "kind": "function" if key in oracle["functions"] else "data",
            "size": "0x40" if key == "array" else "0x4" if not owned else "",
            "display_name": "", "type": "array-type" if key == "array" else ""})
        if owned:
            value["contribs"].append({"id": "storage-" + key, "module": "Workshop" if key in oracle["functions"] else "Storage",
                "rva": hex(spec["rva"]), "size": hex(spec["size"]), "kind": spec["kind"], "alignment": "0x4", "comdat": ""})
    value["contribs"].append({"id": "spare", "module": "Storage", "rva": "0x4080", "size": "0x10",
                                "kind": "data", "alignment": "0x4", "comdat": ""})
    for spec in oracle["references"]:
        allocation = next(key for key, row in allocations.items()
                          if row["rva"] <= spec["source"] and spec["source"] + 4 <= row["end"])
        binding, addend = "symbol-" + spec["target_key"], spec["addend"]
        if spec["source"] == 0x4044:
            binding, addend = "symbol-array", 0x40
        elif spec["source"] == 0x4048:
            binding, addend = "symbol-next", -0x40
        elif spec["source"] == 0x1108:
            binding, addend = "anchor:storage-switch", 0x20
        value["relocs"].append({"id": "reference-" + hex(spec["source"]), "source": hex(spec["source"]),
            "kind": spec["kind"], "target": binding, "addend": str(addend), "observed_target": hex(spec["target"]),
            "contribution": "storage-" + allocation, "state": "accepted"})
    value["relocs"].append({"id": "numeric", "source": "0x4054", "kind": "dir32", "target": "symbol-array",
        "addend": "8", "observed_target": "0x4008", "contribution": "storage-magic", "state": "rejected"})
    return value


class NativeModelTests(unittest.TestCase):
    def test_valid_graph_and_identity_aware_bindings(self):
        import copy
        from support.native_model import assert_reviewed, reference_at, semantic_inventory
        value = native_geometry_model()
        assert_reviewed(value, fixture.facts(), rebound=True)
        baseline = semantic_inventory(value)
        for source, binding, addend in ((0x4044, "symbol-next", 0), (0x1108, "symbol-switch", 0x20),
                                        (0x4048, "symbol-next", 0x40)):
            with self.subTest(source=source):
                changed = copy.deepcopy(value)
                row = reference_at(changed, source)
                row["target"], row["addend"] = binding, str(addend)
                self.assertNotEqual(semantic_inventory(changed), baseline)
                with self.assertRaisesRegex(AssertionError, "identity/anchor AND signed addend"):
                    assert_reviewed(changed, fixture.facts(), rebound=True)

    def test_observations_and_complete_source_ownership(self):
        import copy
        from support.native_model import assert_reviewed, reference_at
        value = native_geometry_model()
        assert_reviewed(value, fixture.facts(), rebound=True)
        for key, cell in (("observed_target", "0x4000"), ("contribution", "storage-next"), ("state", "unresolved")):
            changed = copy.deepcopy(value)
            reference_at(changed, 0x4044)[key] = cell
            with self.subTest(key=key), self.assertRaises(AssertionError):
                assert_reviewed(changed, fixture.facts(), rebound=True)

    def test_entity_inventory_retains_ids_and_auxiliary_proof(self):
        import copy
        from support.native_model import entity_inventory
        value = native_geometry_model()
        baseline = entity_inventory(value)
        numeric = copy.deepcopy(value)
        numeric["relocs"][0]["addend"] = hex(int(numeric["relocs"][0]["addend"], 0))
        self.assertEqual(entity_inventory(numeric), baseline)
        for family, row in (("sources", {"id": "source", "sha256": "a" * 64, "records": "0x1"}),
                            ("aliases", {"id": "alias", "symbol": "symbol-array", "name": "prior-array", "record": "1"}),
                            ("evidence", {"id": "evidence", "kind": "note", "detail": "retained"})):
            changed = copy.deepcopy(value)
            changed[family].append(row)
            self.assertNotEqual(entity_inventory(changed), baseline)
        changed = copy.deepcopy(value)
        changed["relocs"][0]["id"] = "different-reference"
        self.assertNotEqual(entity_inventory(changed), baseline)

    def test_bounded_reader_rejects_noncanonical_metadata(self):
        from support.native_model import canonical_bytes
        with tempfile.TemporaryDirectory(prefix="synthetic-reader-") as temporary:
            root = Path(temporary)
            (root / "sections.csv").write_bytes(b"id,name,start,end\n")
            for raw in (b"x" * 4097, b"x\0y\n", b"x\r\ny\n", b"\xff\n"):
                (root / "project.toml").write_bytes(raw)
                with self.subTest(raw=raw[:5]), self.assertRaises((ValueError, UnicodeError)):
                    canonical_bytes(root)
            (root / "project.toml").write_bytes(b"schema_version = 1\n")
            (root / "foreign.toml").write_bytes(b"foreign = true\n")
            with self.assertRaisesRegex(ValueError, "Unrecognized native metadata"):
                canonical_bytes(root)
            (root / "foreign.toml").unlink()
            local = root / ".local"
            local.mkdir()
            (local / "private.toml").write_bytes(b"not metadata\n")
            self.assertEqual(set(canonical_bytes(root)), {"project.toml", "sections.csv"})

    def test_reader_rejects_duplicate_entity_ids_and_preserves_relationships(self):
        from support.native_model import model, owner, target
        files = {"project.toml": b'format = "diffzilla-project"\nrevision = 2\n', "sections.csv": b"id,name,start,end\n",
                 "symbols/test.csv": b"id,name\nsame,first\nsame,second\n"}
        with self.assertRaisesRegex(ValueError, "Duplicate symbols identity"):
            model(None, files)
        value = native_geometry_model()
        self.assertEqual(owner(value, "storage-switch"), ("Workshop", 0x1100, 0x28, "code"))
        self.assertEqual(target(value, "anchor:storage-switch"), ("anchor", "Workshop", 0x1100, 0x28, "code"))
        self.assertEqual(target(value, "symbol-switch"), ("symbol", "_demo_switch", 0x1100))
        for invalid in ("missing", "anchor:missing"):
            with self.assertRaisesRegex(ValueError, "Dangling"):
                target(value, invalid)


if __name__ == "__main__":
    unittest.main()
