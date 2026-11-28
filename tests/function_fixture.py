"""Source-generated equivalent of discovery_fixture.hpp's switch PE; never executed."""

import hashlib
import struct

from native_workflow import HEADERS, MODULE, project_format, read_rows, write_csv
from verify_coff import Coff


COLLECTION_FIELDS = {
    "executable": {"start_rva", "end_rva"}, "alignment": {"start_rva", "end_rva"},
    "tables": {"index", "start_rva", "end_rva", "dispatch_rva", "destination_count", "confirmed"},
    "table_destinations": {"table_index", "destination_index", "target_rva"},
    "edges": {"source_rva", "target_rva", "kind"}, "exits": {"source_rva", "target_rva", "kind"},
    "detached": {"target_rva"}, "reused": {"target_rva"}, "frontier": {"target_rva"},
    "diagnostics": {"message"},
}
LIMIT_CEILINGS = {"bytes": 65536, "instructions": 16384, "blocks": 16384, "edges": 32768,
                  "queue": 8192, "table_entries": 4096, "tables": 64, "results": 65536, "proof_steps": 262144}
REVIEW = {"name": "_switch_reviewed", "module": MODULE, "section": "l-text", "binding": "external"}
INFO_FIELDS = {"proposal", "source", "project_id", "source_handle", "source_generation", "base_digest",
               "input_digest", "image_sha256", "entry_rva", "primary", "existing_owner", "limits", "complete",
               "safe_layout", "membership_ambiguous", "limited", "analyzed_bytes", "blocks", "counts"}


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def switch_image(code_after_table=False):
    # Transcribed from SyntheticPe::build(imports=false) plus testing::switch_bytes.
    image = bytearray(0xa00)
    pe, optional = 0x80, 0x98
    struct.pack_into("<H", image, 0, 0x5a4d)
    struct.pack_into("<I", image, 0x3c, pe)
    struct.pack_into("<IHHIIIHH", image, pe, 0x4550, 0x14c, 3, 0, 0, 0, 224, 0x102)
    struct.pack_into("<H", image, optional, 0x10b)
    for offset, value in ((16, 0x1000), (28, 0x400000), (32, 0x1000), (36, 0x200),
                          (56, 0x4000), (60, 0x200), (92, 16)):
        struct.pack_into("<I", image, optional + offset, value)
    for index, (name, size, rva, raw, flags) in enumerate((
            (b".text", 0x200, 0x1000, 0x200, 0x60000020),
            (b".rdata", 0x400, 0x2000, 0x400, 0x40000040),
            (b".data", 0x200, 0x3000, 0x800, 0xc0000040))):
        struct.pack_into("<8sIIIIIIHHI", image, optional + 224 + index * 40,
                         name, size, rva, size, raw, 0, 0, 0, 0, flags)
    image[0x200:0x400] = b"\xcc" * 0x200
    image[0x800:0xa00] = b"\x5a" * 0x200
    image[0x200:0x208] = bytes.fromhex("83 f8 01 77 09 ff 24 85")
    struct.pack_into("<I", image, 0x208, 0x401020)
    for offset in (0x20e, 0x210, 0x218):
        image[offset] = 0xc3
    if code_after_table:
        image[0x228] = image[0x230] = 0xc3
    struct.pack_into("<II", image, 0x220, 0x401028 if code_after_table else 0x401010,
                     0x401030 if code_after_table else 0x401018)
    return bytes(image)


def detached_image(short_edge=False):
    # Same short/REL32 detached-root fixture used by query_tests.cpp.
    image = bytearray(switch_image())
    image[0x200:0x400] = b"\xcc" * 0x200
    image[0x200] = 0xc3
    image[0x220] = 0xeb if short_edge else 0xe9
    if short_edge:
        image[0x221] = 0xde
    else:
        struct.pack_into("<I", image, 0x221, 0xffffffdb)
    return bytes(image)


def switch_project(directory, image):
    directory.mkdir()
    (directory / "modules").mkdir()
    (directory / "project.toml").write_text(
        'format = "diffzilla-project"\nrevision = 2\nfiles = []\nid = "discovery-project"\nname = "Discovery fixture"\n'
        '[image]\nid = "image"\nname = "fixture.exe"\n'
        f'sha256 = "{hashlib.sha256(image).hexdigest()}"\nimage_base = 0x400000\nimage_size = 0x4000\n'
        'format = "pe32"\nmachine = "i386"\n', encoding="utf-8", newline="\n")
    (directory / "modules/main.toml").write_text(
        f'id = "{MODULE}"\nname = "module"\nobject_path = "module.obj"\n', encoding="utf-8", newline="\n")
    write_csv(directory / "sections.csv", HEADERS["sections"], [["l-text", ".text", "0x1000", "0x1200"]])
    write_csv(directory / "contribs/00001000-00002000.csv", HEADERS["contribs"], [])
    write_csv(directory / "symbols/00001000-00002000.csv", HEADERS["symbols"], [])
    write_csv(directory / "relocs/00001000-00002000.csv", HEADERS["relocs"], [])
    write_csv(directory / "sources.csv", HEADERS["sources"], [])
    project_format.relist(directory)


def info_checks(info, image, source="saved_view"):
    require(set(info) == INFO_FIELDS, "Discovery compact info fields differ from the fixed contract")
    require(info["source"] == source and info["image_sha256"] == hashlib.sha256(image).hexdigest(),
            "Discovery source or image identity changed")
    require(info["entry_rva"] == "0x1000" and info["primary"] == {"start_rva": "0x1000", "end_rva": "0x1028"},
            "Native switch primary extent changed")
    require(info["complete"] and info["safe_layout"] and not info["limited"] and not info["membership_ambiguous"],
            "Native bounded switch proof flags changed")
    require(set(info["counts"]) == set(COLLECTION_FIELDS) and set(info["limits"]) == set(LIMIT_CEILINGS),
            "Compact info lost evidence counters or effective limits")
    require(all(isinstance(value, str) and value.startswith("0x") for value in (
        info["source_generation"], info["entry_rva"], info["analyzed_bytes"], info["blocks"],
        *info["counts"].values(), *info["limits"].values())), "Wide quantities must use hex output strings")


def evidence_checks(info, collection, page, limit):
    require(set(page) == {"total", "offset", "entries", "next_offset"}, "Function page envelope changed")
    require(page["total"] == info["counts"][collection] and len(page["entries"]) <= limit,
            "Immutable page total or bound changed")
    for row in page["entries"]:
        require(set(row) == COLLECTION_FIELDS[collection], "Function evidence is not a direct closed row")
        for key, value in row.items():
            if key not in {"confirmed", "message", "kind"} and value is not None:
                require(isinstance(value, str) and value.startswith("0x"), "Evidence quantity is not lossless hex")
        require(not any(isinstance(value, (dict, list)) for value in row.values()), "Evidence embeds unbounded vectors")


def switch_evidence(rows):
    require(rows["tables"] == [{"index": "0x0", "start_rva": "0x1020", "end_rva": "0x1028",
        "dispatch_rva": "0x1005", "destination_count": "0x2", "confirmed": True}], "Native switch table facts changed")
    require(rows["table_destinations"] == [
        {"table_index": "0x0", "destination_index": "0x0", "target_rva": "0x1010"},
        {"table_index": "0x0", "destination_index": "0x1", "target_rva": "0x1018"}], "Flattened destinations changed")
    require(not rows["detached"] and not rows["frontier"], "Complete inline switch unexpectedly has detached/frontier roots")


def promotion_checks(result):
    draft, definition, operation = result["draft"], result["definition"], result["operation"]
    require(draft["dirty"] and len(draft["undo"]) == 1 and operation["changed"] and definition["changed"],
            "Promotion did not adopt one atomic changed group")
    created = [identity for effect in operation["effects"] for identity in effect["created_ids"]]
    require(definition["contribution_id"] in created and definition["symbol_id"] in created and len(set(created)) >= 5,
            "Promotion effects omitted primary identities or three scan references")


def switch_references(rows, contribution, expected_state="accepted"):
    references = [row["reference"] for row in rows]
    require(len(references) == 3, "Promotion lost inline dispatch/table relocations")
    expected = {0x1008: 0x1020, 0x1020: 0x1010, 0x1024: 0x1018}
    require({int(row["source"], 0): int(row["observed_target"], 0) for row in references} == expected,
            "Native original reference fields/observations differ from source-generated switch")
    require(all(row["contribution"] == contribution and row["kind"] == "dir32" and row["state"] == expected_state
                for row in references), "Promotion changed reference ownership/type or auto-accepted evidence")
    return references


def verify_switch_package(verifier, project, package, image_path):
    report, object_path = verifier.verify(project, package, image_path, MODULE)
    require(report["status"] == "passed", "Independent package verification failed")
    coff = Coff(object_path)
    coff.check_layout()
    require(len(coff.sections) == 1 and coff.sections[0]["size"] == 0x28, "Export split code and inline table allocations")
    section = coff.sections[0]
    payload = bytearray(coff.payload(section))
    original = bytearray(image_path.read_bytes()[0x200:0x228])
    relocs = coff.relocations(section)
    require(set(relocs) == {8, 0x20, 0x24}, "Raw COFF omitted native switch pointer fields")
    expected_targets = {8: 0x20, 0x20: 0x10, 0x24: 0x18}
    for offset, (kind, target, addend) in relocs.items():
        symbol = coff.symbol(target)
        require(kind == 6 and symbol["section"] == 1 and symbol["value"] + addend == expected_targets[offset],
                "Raw COFF relocation does not reconstruct the inline target")
        payload[offset:offset + 4] = original[offset:offset + 4] = bytes(4)
    require(payload == original, "Export changed non-relocated code/table bytes")
    symbol = coff.symbol(REVIEW["name"])
    require(symbol["value"] == 0 and symbol["section"] == 1 and symbol["type"] == 0x20,
            "Reviewed native function symbol was not emitted at its entry")
    contributions = read_rows(package / "contributions.csv")
    require(len(contributions) == 1 and contributions[0]["kind"] == "code" and int(contributions[0]["size"], 0) == 0x28,
            "Package lost combined inline storage ownership")
    return report
