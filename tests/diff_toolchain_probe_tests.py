"""Checks for the source-generated historical diff corpus and probe helpers."""

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from probe_diff_toolchain import SOURCE, difference_ranges, environment, inspect_object


HERE = Path(__file__).resolve().parent / "fixtures" / "diff-toolchain"
TOOLS = Path(__file__).resolve().parents[1] / "tools"


def lf_sha256(path):
    # Generators are pinned by their LF form, so CRLF working copies still match.
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def validate(summary):
    assert summary["schema"] == 1
    assert summary["profile"] in {"msvc5", "msvc6"}
    assert summary["debug_link_changed"]
    assert summary["z7_nondebug_sections_equal"] is False
    for name, digest in summary["source_hashes"].items():
        assert hashlib.sha256((SOURCE / name).read_bytes()).hexdigest() == digest, name
    variants = summary["variants"]
    for name in ("od", "o1", "o2", "z7", "zd", "pooled", "zi"):
        v = variants[name]
        aliases = [w for w in v["weak"] if w["name"] == "??_EBase@@UAEPAXI@Z"]
        assert len(aliases) == 1 and aliases[0]["search"] == 2
        assert aliases[0]["fallback_name"] == "??_GBase@@UAEPAXI@Z"
        assert "??_GBase@@UAEPAXI@Z" in v["deleting_destructor_definitions"]
        assert v["except_list_relocations"] > 0
    assert not variants["array"]["weak"]
    assert "??_EBase@@UAEPAXI@Z" in variants["array"]["deleting_destructor_definitions"]
    assert any(n.startswith("$SG") for n in variants["od"]["literal_names"])
    for name in ("o1", "o2", "pooled"):
        assert any(n.startswith("??_C@") for n in variants[name]["literal_names"])
    assert [".debug$T", "02000000"] in variants["z7"]["debug_signatures"]
    assert variants["zd"]["line_records"] > 0
    assert 7 in variants["o2"]["relocation_types"]  # DIR32NB, including .debug$F
    assert any("ABS" in s and "00000000" in s for s in summary["crt"]["except_list"])
    assert bytes.fromhex(summary["pdb_prefix_hex"]).startswith(b"Microsoft C/C++ program database 2.00")
    if summary["profile"] == "msvc5":
        assert not variants["o2"]["literal_payloads"]
        assert any(n.startswith("$T") for n in variants["o2"]["literal_names"])
    else:
        assert variants["o2"]["literal_payloads"]["__real@8@3fffa000000000000000"] == "000000000000f43f"
        assert variants["o2"]["literal_payloads"]["__real@4@3fffa000000000000000"] == "0000a03f"
    return summary["profile"]


def validate_grouped(summary):
    """Grouped-section facts derived from a collector observation run."""
    assert summary["schema"] == 1 and summary["profile"] in {"msvc5", "msvc6"}
    for name, digest in summary["source_hashes"].items():
        assert hashlib.sha256((SOURCE / name).read_bytes()).hexdigest() == digest, name
    # Bound to the deriver that produced it.
    assert summary["deriver_sha256"] == lf_sha256(TOOLS / "probe_grouped_sections.py")
    variants = summary["variants"]
    assert set(variants) == {"od", "o1", "o2", "z7", "zd", "array", "pooled", "zi"}
    for name, grouped in variants.items():
        # One writable four-byte initializer slot per object, pointing at its $E initializer.
        slots = [s for s in grouped if s["name"] == ".CRT$XCU"]
        assert len(slots) == 1, (name, slots)
        assert (slots[0]["size"], slots[0]["alignment"], slots[0]["flags"], slots[0]["selection"]) == (4, 4, 0xC0300040, 0)
        assert len(slots[0]["relocation_targets"]) == 1 and slots[0]["relocation_targets"][0].startswith("_$E")
        rtti = [s for s in grouped if s["name"] == ".rdata$r"]
        assert rtti and all(s["selection"] == 2 for s in rtti), (name, rtti)
        assert {s["size"] for s in rtti} == {24, 5, 16, 20}, (name, rtti)
        exception = {s["name"]: s for s in grouped if s["name"] in (".text$x", ".xdata$x")}
        assert bool(exception) == (name == "array"), (name, exception)
    handler = variants["array"]
    assert [s["selection"] for s in handler if s["name"] in (".text$x", ".xdata$x")] == [5, 5]
    assert "___CxxFrameHandler" in next(s for s in handler if s["name"] == ".text$x")["relocation_targets"]
    return summary["profile"]


def validate_lines(summary):
    """COFF line facts derived from the collector's /Zd object."""
    assert summary["schema"] == 1 and summary["profile"] in {"msvc5", "msvc6"}
    for name, digest in summary["source_hashes"].items():
        assert hashlib.sha256((SOURCE / name).read_bytes()).hexdigest() == digest, name
    assert summary["deriver_sha256"] == lf_sha256(TOOLS / "probe_lines.py")
    facts = summary["objects"]["zd"]
    functions = {f["name"]: f for f in facts["functions"]}
    assert facts["line_records"] == sum(len(f["lines"]) for f in functions.values()) == 21
    source = (SOURCE / "probe.cpp").read_text(encoding="utf-8").splitlines()
    for function in functions.values():
        # Each function starts at its .bf line, and every line is inside the body.
        lines = function["lines"]
        assert lines[0] == [0, function["base_line"]], function
        assert all(0 <= offset < function["size"] and line >= function["base_line"] for offset, line in lines)
    for name, line in (("??1Base@@UAE@XZ", 11), ("?read_storage@@YAHXZ", 45), ("?seh_probe@@YAHPAH@Z", 36)):
        assert functions[name]["base_line"] == line and source[line - 1].strip(), name
    # The __try body, the handler and the closing brace each start a record.
    assert [line for _, line in functions["?seh_probe@@YAHPAH@Z"]["lines"]] == [36, 37, 39, 38, 39]
    return summary["profile"]


def validate_codeview(summary):
    """CodeView facts derived from the collector's /Z7 and /Zi objects."""
    assert summary["schema"] == 1 and summary["profile"] in {"msvc5", "msvc6"}
    for name, digest in summary["source_hashes"].items():
        assert hashlib.sha256((SOURCE / name).read_bytes()).hexdigest() == digest, name
    assert summary["deriver_sha256"] == lf_sha256(TOOLS / "probe_codeview.py")
    z7, zi = summary["objects"]["z7"], summary["objects"]["zi"]
    for facts in (z7, zi):
        # A signature-2 root .debug$S, then associative ones that start with a record.
        assert facts["debug_s"][0]["signature"] == 2 and all(s["signature"] is None for s in facts["debug_s"][1:])
        assert facts["debug_t"]["signature"] == 2
        assert set(facts["debug_s"][0]["kinds"]) >= {"0x1007", "0x1008"}  # S_LDATA32_ST, S_GDATA32_ST
    # /Z7 carries object-local CodeView 5 types; /Zi names a PDB type server.
    assert "type_server" not in z7["debug_t"] and z7["debug_t"]["kinds"]["0x1005"] >= 1
    assert zi["debug_t"] == {"kinds": {"0x0016": 1}, "signature": 2, "type_server": True}
    sizes = {r["name"]: r["size"] for r in z7["data"]}
    assert (sizes["record"], sizes["named_ratio"], sizes["global_instance"], sizes["bss_value"]) == (16, 8, 4, 4), sizes
    record = next(r for r in z7["data"] if r["name"]=="record")
    assert record["layout"] == dict(aggregate=True,complete=True,fields=[
        dict(name="tag",offset=0,size=1),dict(name="count",offset=4,size=4),dict(name="ratio",offset=8,size=8)])
    # Every data record names its COFF definition through a SECREL relocation.
    assert all(r["coff_symbol"] for r in z7["data"] + zi["data"])
    # Without the PDB only primitive types have sizes.
    assert {r["name"]: r["size"] for r in zi["data"]}["record"] is None
    return summary["profile"]


class ProbeTests(unittest.TestCase):
    def test_difference_intervals_are_half_open(self):
        self.assertEqual(difference_ranges(b"abc", b"axc"), [[1, 2]])
        self.assertEqual(difference_ranges(b"abc", b"abcd"), [[3, 4]])
        self.assertEqual(difference_ranges(b"", b""), [])
        self.assertEqual(difference_ranges(b"aaa", b"bbb"), [[0, 3]])

    def test_environment_does_not_change_caller(self):
        before = os.environ.copy()
        result = environment([Path("compiler-bin")])
        self.assertEqual(dict(os.environ), before)
        for key in result:
            self.assertNotIn(key.upper(), {"CL", "_CL_", "LINK", "_LINK_", "LIB", "INCLUDE", "LIBPATH"})
        self.assertTrue(result["PATH"].startswith("compiler-bin" + os.pathsep))

    def test_pinned_evidence_and_negative_control(self):
        paths = sorted(HERE.glob("*-observed.json"))
        self.assertEqual(len(paths), 2, "Historical evidence fixtures missing")
        for path in paths:
            summary = json.loads(path.read_text(encoding="utf-8"))
            validate(summary)
            corrupted = copy.deepcopy(summary)
            corrupted["variants"]["od"]["weak"][0]["search"] = 3
            with self.assertRaises(AssertionError):
                validate(corrupted)

    def test_pinned_grouped_sections_and_negative_control(self):
        paths = sorted(HERE.glob("*-grouped.json"))
        self.assertEqual(len(paths), 2, "Grouped-section evidence fixtures missing")
        for path in paths:
            summary = json.loads(path.read_text(encoding="utf-8"))
            validate_grouped(summary)
            corrupted = copy.deepcopy(summary)
            slot = next(g for g in corrupted["variants"]["o2"] if g["name"] == ".CRT$XCU")
            slot["name"] = ".CRT$XCA"  # A different suffix changes initializer order.
            with self.assertRaises(AssertionError):
                validate_grouped(corrupted)

    def test_pinned_codeview_and_negative_control(self):
        paths = sorted(HERE.glob("*-codeview.json"))
        self.assertEqual(len(paths), 2, "CodeView evidence fixtures missing")
        self.assertEqual({validate_codeview(json.loads(p.read_text(encoding="utf-8"))) for p in paths},
                         {"msvc5", "msvc6"})
        corrupted = json.loads(paths[0].read_text(encoding="utf-8"))
        next(r for r in corrupted["objects"]["z7"]["data"] if r["name"] == "record")["size"] = 12
        with self.assertRaises(AssertionError):
            validate_codeview(corrupted)

    def test_pinned_lines_and_negative_control(self):
        paths = sorted(HERE.glob("*-lines.json"))
        self.assertEqual(len(paths), 2, "Line evidence fixtures missing")
        self.assertEqual({validate_lines(json.loads(p.read_text(encoding="utf-8"))) for p in paths},
                         {"msvc5", "msvc6"})
        corrupted = json.loads(paths[0].read_text(encoding="utf-8"))
        next(f for f in corrupted["objects"]["zd"]["functions"] if f["name"] == "?seh_probe@@YAHPAH@Z")["base_line"] = 35
        with self.assertRaises(AssertionError):
            validate_lines(corrupted)

    def test_switch_labels_and_source_hash(self):
        directory = HERE.parent / "diff-coff-storage"
        summary = json.loads((directory / "vc6-observed.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["schema"], 1)
        self.assertEqual(summary["profile"], "msvc6")
        self.assertEqual(hashlib.sha256((directory / "switch.c").read_bytes()).hexdigest(), summary["source_sha256"])
        for variant, size, table, padding in (("o2", 112, 88, "8bff"), ("od", 141, 117, "")):
            facts = summary["variants"][variant]
            self.assertEqual((facts["size"], facts["table_offset"], facts["padding_hex"]), (size, table, padding))
            self.assertEqual(table + 6 * 4, size)
            self.assertEqual(facts["selection"], 1)
            labels = {row["name"]: row for row in facts["labels"]}
            self.assertEqual(len(labels), 7)
            self.assertTrue(all(row["storage"] == 6 for row in labels.values()))
            local = [row for row in facts["relocations"] if row["kind"] == 6]
            self.assertEqual(len(local), 7)
            self.assertTrue(all(row["target"] in labels for row in local))
            self.assertEqual([row["offset"] for row in local[1:]], list(range(table, size, 4)))
            self.assertEqual({row["target"] for row in facts["relocations"] if row["kind"] == 20},
                             {"_arm" + str(n) for n in range(6)})

    def test_empty_coff(self):
        import struct
        raw = struct.pack("<HHIIIHHI", 0x14c, 0, 0, 20, 0, 0, 0, 4)
        result = inspect_object(raw)
        self.assertEqual(result["sections"], [])
        self.assertEqual(result["symbols"], [])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", type=Path)
    args, rest = parser.parse_known_args()
    if args.evidence:
        summary = json.loads(args.evidence.read_text(encoding="utf-8"))
        print("validated", (validate_grouped if "deriver_sha256" in summary else validate)(summary))
    else:
        unittest.main(argv=[sys.argv[0], *rest])
