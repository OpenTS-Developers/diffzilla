"""Synthetic object-order regressions and package manifest refusals; no native image is executed."""

import json
import struct
import tempfile
import unittest
from pathlib import Path

from fold_export_workflow import refresh, rewrite, v
from native_workflow import HEADERS, source_image, write_csv


MAIN, FOREIGN = "z-main", "a-foreign"
CONTRIBUTIONS = {
    "z-early": (MAIN, "early", 0x1000, 16),
    "a-later": (MAIN, "later", 0x1020, 16),
    "m-foreign": (FOREIGN, "foreign", 0x1010, 16),
}
# Equal-address definitions use ID ties. An undefined function, a local
# function and data sit between the first two external function definitions.
SYMBOLS = {
    "z-first": ("_early", "z-early", 0x1000, "external", "function", 4),
    "t-local": ("_local", "z-early", 0x1004, "local", "function", 2),
    "u-data": ("_word", "z-early", 0x1008, "external", "data", None),
    "0-foreign": ("_foreign", "m-foreign", 0x1010, "external", "function", 4),
    "a-second": ("_later", "a-later", 0x1020, "external", "function", 4),
    "b-tie": ("_alias", "a-later", 0x1020, "external", "function", 4),
    "c-unsized": ("_nosize", "a-later", 0x1024, "external", "function", None),
}
# The writer orders sections and symbols by original address; ID order is the wrong order a
# self-consistent package can still claim.
SECTION_ORDER = {"id": ["a-later", "z-early"], "address": ["z-early", "a-later"]}
SYMBOL_ORDER = {
    "id": ["0-foreign", "a-second", "b-tie", "c-unsized", "t-local", "u-data", "z-first"],
    "address": ["z-first", "t-local", "u-data", "0-foreign", "a-second", "b-tie", "c-unsized"],
}


def write_rows(path, rows, header=None):
    write_csv(path, header or list(rows[0]), [[r[k] for k in (header or list(rows[0]))] for r in rows])


def native_fixture(root):
    project, image_path = root / "native", root / "original.exe"
    project.mkdir()
    (project / "modules").mkdir()
    image = bytearray(source_image())
    struct.pack_into("<I", image, 0x208, 0x401010)
    image_path.write_bytes(image)
    (project / "project.toml").write_text(
        'format = "diffzilla-project"\nrevision = 2\nfiles = []\nid = "order-project"\n[image]\nid = "order-image"\n'
        f'sha256 = "{v.sha256(image)}"\nimage_base = 0x400000\nimage_size = 0x3000\n'
        'format = "pe32"\nmachine = "i386"\n', encoding="utf-8")
    for uid in (MAIN, FOREIGN):
        (project / "modules" / (uid + ".toml")).write_text(
            f'id = "{uid}"\nname = "{uid}"\nobject_path = "{uid}.obj"\n', encoding="utf-8")
    write_csv(project / "sections.csv", HEADERS["sections"],
              [[sid, "." + sid, hex(at), hex(at + size)]
               for _, sid, at, size in CONTRIBUTIONS.values()])
    write_csv(project / "contribs" / "records.csv", HEADERS["contribs"],
              [[cid, uid, sid, str(at), hex(size), "code", "1", "false", ""]
               for cid, (uid, sid, at, size) in CONTRIBUTIONS.items()])
    write_csv(project / "symbols" / "records.csv", HEADERS["symbols"],
              [[i, name, "", cid, hex(at), binding, kind, str(size) if size else "", "", "", ""]
               for i, (name, cid, at, binding, kind, size) in SYMBOLS.items()])
    write_csv(project / "relocs" / "records.csv", HEADERS["relocs"],
              [["ref", "z-early", "0x1008", "dir32", "0-foreign", "0", "0x1010", "accepted", ""]])
    return project, image_path


def object_bytes(image, sections, symbols):
    """Write literal COFF records for the supplied sequence, independently of the verifier."""
    indices = {sid: k for k, sid in enumerate(sections, 1)}
    raw_indices, cursor = {}, 2 * len(sections)
    for i in symbols:
        _, cid, _, binding, kind, size = SYMBOLS[i]
        raw_indices[i] = cursor
        cursor += 1 + bool(cid in indices and binding == "external" and kind == "function" and size)
    data = bytearray(20 + 40 * len(sections))
    storage = {}
    for k, cid in enumerate(sections):
        _, sid, at, size = CONTRIBUTIONS[cid]
        data.extend(bytes(v.align4(len(data)) - len(data)))
        raw = len(data)
        payload = bytearray(image.read(at, size))
        reloc = cid == "z-early"
        if reloc:
            struct.pack_into("<i", payload, 8, 0)
        data.extend(payload)
        relocs = 0
        if reloc:
            data.extend(bytes(v.align4(len(data)) - len(data)))
            relocs = len(data)
            data.extend(struct.pack("<IIH", 8, raw_indices["0-foreign"], 6))
        struct.pack_into("<8sIIIIIIHHI", data, 20 + k * 40, ("." + sid).encode(),
                         0, 0, size, raw, relocs, 0, int(reloc), 0, 0x60100020)
        storage[cid] = raw
    data.extend(bytes(v.align4(len(data)) - len(data)))
    pointer = len(data)
    for cid in sections:
        _, sid, _, size = CONTRIBUTIONS[cid]
        data.extend(struct.pack("<8sIhHBB", ("." + sid).encode(), 0, indices[cid], 0, 3, 1))
        data.extend(struct.pack("<IHHIhBBH", size, int(cid == "z-early"), 0, 0, 0, 0, 0, 0))
    for position, i in enumerate(symbols):
        name, cid, at, binding, kind, size = SYMBOLS[i]
        defined = cid in indices
        auxiliary = bool(defined and binding == "external" and kind == "function" and size)
        data.extend(struct.pack("<8sIhHBB", name.encode(), at - CONTRIBUTIONS[cid][2] if defined else 0,
                                indices.get(cid, 0), 0x20 if kind == "function" else 0,
                                3 if binding == "local" else 2, int(auxiliary)))
        if auxiliary:
            following = next((raw_indices[k] for k in symbols[position + 1:]
                              if SYMBOLS[k][1] in indices and SYMBOLS[k][3:5] == ("external", "function")), 0)
            data.extend(struct.pack("<IIIIH", 0, size, 0, following, 0))
    data.extend(struct.pack("<I", 4))
    struct.pack_into("<HHIIIHH", data, 0, 0x14c, len(sections), 0, pointer, cursor, 0, 0)
    return bytes(data), indices, raw_indices, storage


def package_fixture(root, project, image_path, section_order="address", symbol_order="address"):
    package = root / "export"
    (package / "objects").mkdir(parents=True)
    image = v.Pe(image_path.read_bytes())
    units, contributions, details, joins, refs = [], [], [], [], []
    for uid in (FOREIGN, MAIN):
        sections = SECTION_ORDER[section_order] if uid == MAIN else ["m-foreign"]
        symbols = SYMBOL_ORDER[symbol_order] if uid == MAIN else ["0-foreign"]
        data, indices, raw_indices, storage = object_bytes(image, sections, symbols)
        relative = "objects/" + uid + ".obj"
        (package / relative).write_bytes(data)
        digest = v.sha256(data)
        units.append(dict(id=uid, name=uid, module=uid, translation_unit="", source_view="", status="exported",
                          object_path=relative, sha256=digest, rebuilt_path="", rebuilt_sha256="", errors="0", warnings="0"))
        for cid in sections:
            module, sid, at, size = CONTRIBUTIONS[cid]
            contributions.append(dict(unit=uid, id=cid, module=module, section=sid, kind="code", alignment="1",
                                      object_path=relative, canonical_contribution=cid, group="", member="", emission="",
                                      verification_digest="", rva=hex(at), size=str(size), emitted_alignment="1",
                                      object_section=str(indices[cid]), raw_offset=str(storage[cid])))
        for i in symbols:
            name, cid, at, binding, kind, size = SYMBOLS[i]
            section = indices.get(cid, 0)
            offset = at - CONTRIBUTIONS[cid][2] if section else 0
            details.append(dict(unit=uid, id=i, name=name, display_name="", kind=kind, binding=binding,
                                contribution=cid, module=CONTRIBUTIONS[cid][0], type="", catalog="", provenance="",
                                canonical_symbol=i, group="", member="", emission="", rva=hex(at),
                                file_offset=str(image.file_offset(at)), size=str(size) if size else "",
                                definition_section=str(section), definition_offset=str(offset), absolute_value=""))
            joins.append(dict(unit=uid, symbol=i, role="reference", object_sha256=digest,
                              symbol_index=str(raw_indices[i]), section_index=str(section), offset=str(offset)))
        if uid == MAIN:
            refs.append(dict(unit=uid, id="ref", reference="ref", section="z-early", kind="dir32",
                             target_symbol="0-foreign", target_section="", source_member="", source_emission="", choice="",
                             target_member="", object_path=relative, object_sha256=digest, provenance="", offset="8",
                             addend="0", original_source="0x1008", original_destination="0x1010", original_addend="0",
                             target_symbol_index=str(raw_indices["0-foreign"]),
                             original_absolute_destination="", observed_absolute_value=""))
    for rows in (contributions, details):
        rows.sort(key=lambda r: (int(r["rva"], 0), r["unit"], r["id"]))
    for family, rows in (("units", units), ("contributions", contributions), ("symbols", details),
                         ("object-symbols", joins), ("relocations", refs)):
        write_rows(package / (family + ".csv"), rows)
    manifest = dict(format="diffzilla-package", revision=2,
                    export_mode="physical", project_id="order-project", image_id="order-image",
                    image_sha256=v.sha256(image_path.read_bytes()), image_base=image.base,
                    image_format="pe32", machine="i386", mapping_digest=v.project_digest(project, True),
                    exporter_version="0.4.0", export_scope="project", units=2, exported=2, blocked=0, empty=0,
                    checks=["project_structure", "dependency_closure", "image_identity", "file_backing", "coff_validation"],
                    comparison_unit_selection="all",
                    selected_unit_digest=v.sha256("".join(i + "\n" for i in (FOREIGN, MAIN)).encode()),
                    emission_selection="all", selected_emissions=0, selected_emission_digest=v.sha256(b""),
                    export_id="pending")
    (package / "export.toml").write_text("".join(f"{k} = {json.dumps(value)}\n" for k, value in manifest.items()),
                                         encoding="utf-8", newline="\n")
    refresh(package)
    return package


class CoffOrderVerifierTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="coff-order-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.project, self.image = native_fixture(self.root)

    def make_package(self, **options):
        return package_fixture(self.root, self.project, self.image, **options)

    def check(self, package):
        for uid in (MAIN, FOREIGN):
            report, _ = v.verify(self.project, package, self.image, uid)
            self.assertEqual(report["status"], "passed")

    def test_csv_parts_follow_numeric_sequence(self):
        for suffix, name in (("", "first"), ("-1", "second"), ("-2", "third"), ("-10", "eleventh")):
            write_csv(self.root / ("symbols" + suffix + ".csv"), ["id"], [[name]])
        self.assertEqual([row["id"] for row in v.rows_at(self.root, "symbols")],
                         ["first", "second", "third", "eleventh"])

    def test_native_address_order_and_auxiliary_successors(self):
        package = self.make_package()
        self.check(package)
        self.assertEqual([r["id"] for r in v.rows_at(package, "units")], [FOREIGN, MAIN])
        self.assertEqual([r["id"] for r in v.rows_at(package, "contributions")], ["z-early", "m-foreign", "a-later"])
        self.assertEqual([(r["id"], r["unit"]) for r in v.rows_at(package, "symbols")],
                         [("z-first", MAIN), ("t-local", MAIN), ("u-data", MAIN), ("0-foreign", FOREIGN),
                          ("0-foreign", MAIN), ("a-second", MAIN), ("b-tie", MAIN), ("c-unsized", MAIN)])
        raw = v.Coff((package / "objects" / (MAIN + ".obj")).read_bytes())
        self.assertEqual([(r["symbol"], int(r["symbol_index"])) for r in v.rows_at(package, "object-symbols") if r["unit"] == MAIN],
                         [(i, s["index"]) for i, s in zip(SYMBOL_ORDER["address"], raw.symbols[2:])])
        self.assertEqual(struct.unpack("<IIIIH", raw.symbol("_early")["aux"][0]),
                         (0, 4, 0, raw.symbol("_later")["index"], 0))
        self.assertEqual(struct.unpack("<IIIIH", raw.symbol("_alias")["aux"][0])[3], raw.symbol("_nosize")["index"])

    def rewrite_manifest(self, package, change):
        manifest = package / "export.toml"
        manifest.write_text(change(manifest.read_text(encoding="utf-8")), encoding="utf-8", newline="\n")
        refresh(package)

    def test_older_package_is_refused_with_reexport_advice(self):
        package = self.make_package()
        self.rewrite_manifest(package, lambda text: text.replace(
            'format = "diffzilla-package"\nrevision = 2\n', "schema_version = 3\ncoff_writer_version = 8\n", 1))
        with self.assertRaisesRegex(ValueError, "Package from an older version: export it again with this one"):
            self.check(package)

    def test_format_and_revision_must_open_the_manifest(self):
        package = self.make_package()
        self.check(package)
        self.rewrite_manifest(package, lambda text: text.replace(
            'format = "diffzilla-package"\nrevision = 2\n', 'revision = 2\nformat = "diffzilla-package"\n', 1))
        with self.assertRaisesRegex(ValueError, "first two manifest lines"):
            self.check(package)

    def test_unknown_revision_and_stale_version_keys_are_refused(self):
        for label, change, message in (
                ("revision", lambda text: text.replace("revision = 2\n", "revision = 3\n", 1), "revision 2 manifest"),
                ("older-revision", lambda text: text.replace("revision = 2\n", "revision = 1\n", 1),
                 "Package from an older version: export it again with this one"),
                ("stale-key", lambda text: text.replace("revision = 2\n", "revision = 2\nfunction_storage_version = 2\n", 1),
                 "unknown function_storage_version")):
            with self.subTest(label=label):
                package = package_fixture(self.root / label, self.project, self.image)
                self.rewrite_manifest(package, change)
                with self.assertRaisesRegex(ValueError, message):
                    self.check(package)

    def test_header_only_annotation_table_is_refused(self):
        package = self.make_package()
        columns = ["unit", "evidence", "function", "role", "symbol", "rva", "size", "executable_size", "owner_size",
                   "comparison_size", "dependency_digest", "index_domains", "indirect_calls"]
        (package / "function-comparison-storage-v1.csv").write_text(",".join(columns) + "\n", encoding="utf-8", newline="\n")
        refresh(package)
        with self.assertRaisesRegex(ValueError, "No empty comparison ownership table"):
            self.check(package)

    def test_self_consistent_id_section_order_is_rejected(self):
        package = self.make_package(section_order="id")
        with self.assertRaisesRegex(ValueError, "Raw section storage/extent/alignment"):
            self.check(package)

    def test_self_consistent_id_symbol_order_is_rejected(self):
        package = self.make_package(symbol_order="id")
        with self.assertRaisesRegex(ValueError, "Raw definition linkage/extent slots"):
            self.check(package)

    def test_wrong_section_index_claim_is_not_authority(self):
        package = self.make_package()
        rewrite(package, "contributions", lambda rows: [r.update(object_section="2") for r in rows if r["id"] == "z-early"])
        refresh(package)
        with self.assertRaisesRegex(ValueError, "Numeric section origin object_section"):
            self.check(package)

    def test_auxiliary_index_claim_is_rejected(self):
        package = self.make_package()
        rewrite(package, "object-symbols", lambda rows: [r.update(symbol_index="5") for r in rows
                                                       if r["unit"] == MAIN and r["symbol"] == "z-first"])
        refresh(package)
        with self.assertRaisesRegex(ValueError, "Exact raw symbol join"):
            self.check(package)

    def test_lexical_function_successor_is_rejected(self):
        package = self.make_package()
        path = package / "objects" / (MAIN + ".obj")
        data = bytearray(path.read_bytes())
        raw = v.Coff(bytes(data))
        struct.pack_into("<I", data, raw.symbol_pointer + raw.symbol("_early")["index"] * 18 + 30, 0)
        path.write_bytes(data)
        refresh(package)
        with self.assertRaisesRegex(ValueError, "Function auxiliary size/next primary index"):
            self.check(package)

    def test_generated_section_slots_must_stay_first_in_section_order(self):
        package = self.make_package()
        path = package / "objects" / (MAIN + ".obj")
        data = bytearray(path.read_bytes())
        pointer = v.Coff(bytes(data)).symbol_pointer
        first, second = data[pointer:pointer + 36], data[pointer + 36:pointer + 72]
        data[pointer:pointer + 72] = second + first
        path.write_bytes(data)
        refresh(package)
        with self.assertRaisesRegex(ValueError, "Generated section slots precede explicit symbols"):
            self.check(package)


if __name__ == "__main__":
    unittest.main()
