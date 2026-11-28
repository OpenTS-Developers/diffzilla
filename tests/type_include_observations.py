"""Validate portable dependency-reporting observations; no compiler required."""
import copy
import hashlib
import json
from pathlib import Path
import re
import unittest

ROOT=Path(__file__).resolve().parents[1]
HERE=ROOT/"tests/fixtures/type-build-includes"

def validate(data):
    assert data["schema"]==1 and data["profile"] in {"msvc5","msvc6"}
    assert data["deriver_sha256"]==hashlib.sha256((ROOT/"tools/probe_type_includes.py").read_bytes()).hexdigest()
    assert re.fullmatch("[0-9a-f]{64}",data["compiler_sha256"])
    for name,digest in data["source_hashes"].items():
        assert digest==hashlib.sha256((HERE/name).read_bytes()).hexdigest()
    trials=data["trials"]
    assert all(v["exit"]==0 for v in trials.values())
    assert trials["show-includes"]["ignored_show_includes"] and not trials["help"]["show_includes_in_help"]
    assert trials["help"]["version"]=={"msvc5":"11.00.7022","msvc6":"12.00.8168"}[data["profile"]]
    assert trials["preprocess"]["paths"]==["unit.cpp","first.h","second.h","first.h","unit.cpp"]
    assert "reported-not-read.h" in trials["line-override"]["paths"]
    assert not data["reported_override_exists"] and data["dependency_coverage_established"] is False

class Observations(unittest.TestCase):
    def test_recorded_profiles(self):
        paths=sorted(HERE.glob("*-observed.json"))
        self.assertEqual(len(paths),2)
        for path in paths:validate(json.loads(path.read_text(encoding="utf-8")))
    def test_false_coverage_is_refused(self):
        data=json.loads((HERE/"msvc5-observed.json").read_text(encoding="utf-8"))
        bad=copy.deepcopy(data);bad["dependency_coverage_established"]=True
        with self.assertRaises(AssertionError):validate(bad)
        bad=copy.deepcopy(data);bad["trials"]["show-includes"]["ignored_show_includes"]=False
        with self.assertRaises(AssertionError):validate(bad)

if __name__=="__main__":unittest.main()
