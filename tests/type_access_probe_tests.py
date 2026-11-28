"""Portable checks of synthetic VC5/VC6 file-access observations.

No compiler, tracing SDK, or generated executable is required by this test.
These records are evidence of observed limitations, never freshness receipts.
"""
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/type-access-tracing"
sys.path.insert(0, str(ROOT / "tools"))
from probe_type_accesses import canonical, relative_access


def validate(facts):
    assert facts["schema"] == 1
    assert facts["profile"] in {"msvc5", "msvc6"}
    assert facts["compiler_version"] == {"msvc5": "11.00.7022", "msvc6": "12.00.8168"}[facts["profile"]]
    for key, name in (("collector_sha256", "probe_type_accesses.py"),
                      ("host_source_sha256", "type_access_probe_host.cs")):
        assert facts[key] == hashlib.sha256((ROOT / "tools" / name).read_bytes()).hexdigest()
    for name, digest in facts["source_hashes"].items():
        assert digest == hashlib.sha256((FIXTURES / name).read_bytes()).hexdigest()
    assert set(facts["source_hashes"]) == {"unit.cpp", "selected.h", "nested.h", "shadow.h", "missing.cpp", "unused.h"}
    assert set(facts["sdk_hashes"]) == {"BuildXL.Processes.dll", "BuildXL.Utilities.Core.dll", "BuildXL.Native.dll",
                                      "x64/BuildXLNatives.dll", "x64/DetoursServices.dll", "x86/DetoursServices.dll"}
    for digest in [facts["compiler_sha256"], facts["host_compiler_sha256"], *facts["sdk_hashes"].values()]:
        assert isinstance(digest, str) and len(digest) == 64 and int(digest, 16) >= 0
    for key in ("dependency_coverage_established", "compiler_support_coverage_established", "current_type_provenance_established"):
        assert facts[key] is False
    assert facts["normalized_coff_unchanged"] is True
    assert facts["unchanged_positive_inputs_before_shadow"] is True
    traces = facts["traces"]
    assert set(traces) == {"baseline", "shadow", "missing", "no_counter", "lost_message", "enumeration"}
    for name, trace in traces.items():
        assert trace["transport_confirmed"] is False
        assert trace["timed_out"] is False and trace["killed"] is False and trace["injection_failed"] is False
        assert trace["message_failure"] is None and trace["surviving_children"] == 0
        assert trace["spoofed_line_name_observed"] is False
        assert trace["exit"] != 0 if name == "missing" else trace["exit"] == 0
        for key in ("reads", "failed", "enumerations"):
            assert trace[key] == sorted(set(trace[key]))
            assert all((p == "@WORK" or p.startswith("@WORK/")) and "\\" not in p and ":" not in p
                       for p in trace[key])
    baseline = traces["baseline"]
    assert baseline["semaphore"] is True and baseline["messages"] == 0 and baseline["confirmed"] < 0
    assert {"@WORK/unit.cpp", "@WORK/search-second/selected.h", "@WORK/search-second/nested.h"} <= set(baseline["reads"])
    assert "@WORK/search-first/selected.h" in baseline["failed"]
    assert "@WORK/search-first/unused.h" not in baseline["reads"]
    assert "c1xx.dll" in baseline["successful_read_names"]
    assert "cl.exe" in baseline["process_names"]
    if facts["profile"] == "msvc5":
        assert "c2.exe" in baseline["process_names"]
    else:
        assert "c2.dll" in baseline["successful_read_names"]
    assert baseline["object_extent"] == 4 and traces["shadow"]["object_extent"] == 8
    assert "@WORK/search-first/selected.h" in traces["shadow"]["reads"]
    assert any(name.endswith("/definitely-missing.h") for name in traces["missing"]["failed"])
    assert traces["no_counter"]["semaphore"] is False
    assert traces["no_counter"]["messages"] == traces["no_counter"]["confirmed"] == 0
    assert traces["lost_message"]["semaphore"] is True and traces["lost_message"]["confirmed"] > 0
    assert "@WORK/search-first" in traces["enumeration"]["enumerations"]
    support = "mspdb50.dll" if facts["profile"] == "msvc5" else "mspdb60.dll"
    assert support in facts["compiler_imports"]
    assert facts["startup_support_reads"] == {support: False}
    assert support not in baseline["successful_read_names"]


class AccessObservations(unittest.TestCase):
    def setUp(self):
        self.facts = [json.loads((FIXTURES / (profile + "-observed.json")).read_text(encoding="utf-8"))
                      for profile in ("msvc5", "msvc6")]

    def test_observed_compilers(self):
        for facts in self.facts:
            with self.subTest(profile=facts["profile"]):
                validate(facts)

    def test_no_coverage_authority(self):
        for key in ("dependency_coverage_established", "compiler_support_coverage_established", "current_type_provenance_established"):
            changed = copy.deepcopy(self.facts[0])
            changed[key] = True
            with self.subTest(claim=key), self.assertRaises(AssertionError):
                validate(changed)

    def test_no_counter_is_not_confirmation(self):
        changed = copy.deepcopy(self.facts[0])
        changed["traces"]["no_counter"]["transport_confirmed"] = True
        with self.assertRaises(AssertionError):
            validate(changed)

    def test_no_silent_counter_relaxation(self):
        for name in ("baseline", "lost_message"):
            changed = copy.deepcopy(self.facts[0])
            changed["traces"][name]["confirmed"] = 0
            with self.subTest(control=name), self.assertRaises(AssertionError):
                validate(changed)

    def test_positive_only_manifest_misses_shadow(self):
        changed = copy.deepcopy(self.facts[0])
        changed["traces"]["baseline"]["failed"].remove("@WORK/search-first/selected.h")
        with self.assertRaises(AssertionError):
            validate(changed)
        changed = copy.deepcopy(self.facts[0])
        changed["traces"]["shadow"]["object_extent"] = 4
        with self.assertRaises(AssertionError):
            validate(changed)

    def test_no_spoofed_or_missing_support_evidence(self):
        changed = copy.deepcopy(self.facts[0])
        changed["traces"]["baseline"]["spoofed_line_name_observed"] = True
        with self.assertRaises(AssertionError):
            validate(changed)
        changed = copy.deepcopy(self.facts[0])
        changed["startup_support_reads"]["mspdb50.dll"] = True
        with self.assertRaises(AssertionError):
            validate(changed)

    def test_native_prefixes_and_root_boundaries(self):
        self.assertEqual(canonical(r"\??\C:\Work\A.H"), r"c:\work\a.h")
        self.assertEqual(canonical(r"\\?\C:\Work\A.H"), r"c:\work\a.h")
        self.assertEqual(relative_access(r"C:\Work\unit.cpp", r"c:\work"), "@WORK/unit.cpp")
        self.assertIsNone(relative_access(r"C:\Work-other\unit.cpp", r"c:\work"))


if __name__ == "__main__":
    unittest.main()
