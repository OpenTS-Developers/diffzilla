"""Portable gates for the recorded legacy COMDAT link observations (plan 6.10)."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from coff_reader import CoffObject
import probe_comdat_link as probe

HERE = ROOT / "tests/fixtures/diff-toolchain/comdat-link"
BANNERS = {"vc5": "5.00.7022", "vc5-sp3": "5.10.7303", "vc6": "6.00.8447"}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def objects():
    result = {}
    for kind in ("code", "data"):
        result[kind + "-caller.obj"] = probe.caller(kind)
        for form in probe.SELECTIONS:
            for marker, label in ((probe.FIRST, "first"), (probe.SECOND, "second")):
                result[f"{kind}-{form}-{label}.obj"] = probe.definition(kind, form, marker)
        for marker, label in ((probe.FIRST, "first"), (probe.SECOND, "second")):
            result[f"{kind}-any-{label}-long.obj"] = probe.definition(kind, "any", marker, 12)
    return result


def validate(name, observed):
    assert observed["schema"] == 1 and observed["profile"] == ("msvc6" if name == "vc6" else "msvc5")
    assert observed["generated_images_executed"] is False
    lf = (ROOT / "tools/probe_comdat_link.py").read_bytes().replace(b"\r\n", b"\n")
    assert observed["collector_sha256"] == digest(lf)
    assert BANNERS[name] in observed["linker_banner"][0], observed["linker_banner"]
    assert observed["source_sha256"] == digest(probe.SOURCE.encode("ascii"))
    assert observed["objects"] == {key: digest(value) for key, value in sorted(objects().items())}
    # The compiler marks out-of-line inline functions and pooled literals ANY,
    # and ordinary /Gy functions NODUPLICATES.
    for variant, literal in (("gy", ".data"), ("gf", ".rdata")):
        shapes = observed["compiled"][variant]["shapes"]
        assert shapes["inline"] == {"section": ".text", "comdat": True, "selection": 2}
        assert shapes["function"] == shapes["text"] == {"section": ".text", "comdat": True, "selection": 1}
        assert shapes["literal"] == {"section": literal, "comdat": True, "selection": 2}
    cases = observed["cases"]
    assert len(cases) == 22 and len({c["case"] for c in cases}) == 22
    for case in cases:
        both_any = case["first"].startswith("any") and case["second"].startswith("any")
        if both_any:
            # Any sizes resolve to the first copy in link order.
            assert case["exit"] == 0 and case["chosen"] == "first" and not case["diagnostics"], case
        else:
            # A plain or NODUPLICATES definition never coexists with another copy.
            assert case["exit"] != 0 and "LNK2005" in case["diagnostics"] and "chosen" not in case, case


class ComdatLinkObservations(unittest.TestCase):
    def test_recorded_linkers(self):
        self.assertEqual({p.name for p in HERE.glob("*.json")}, {n + "-observed.json" for n in BANNERS})
        for name in BANNERS:
            with self.subTest(linker=name):
                validate(name, json.loads((HERE / (name + "-observed.json")).read_text(encoding="utf-8")))

    def test_synthetic_objects_parse(self):
        for name, data in objects().items():
            with self.subTest(object=name):
                obj = CoffObject(data)
                self.assertEqual(obj.sections[0].comdat, "-any-" in name or "-nodup-" in name)

    def test_marker_reader_refuses_unknown_bodies(self):
        with self.assertRaises(ValueError):
            probe.chosen(b"MZ" + bytes(62))


if __name__ == "__main__":
    unittest.main()
