"""Check portable compiler-output sharing facts without running a compiler."""
import copy
import hashlib
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "tests/fixtures/type-output-handles"
MODES = {"none", "attributes-deny-delete", "attributes-deny-write", "attributes-all-share",
         "delete-all-share", "read-all-share", "read-deny-delete", "read-deny-write", "two-read-handles"}

def validate(data):
    assert data["schema"] == 1 and data["profile"] in {"msvc5", "msvc6"}
    assert data["compiler_version"] == {"msvc5": "11.00.7022", "msvc6": "12.00.8168"}[data["profile"]]
    assert data["deriver_sha256"] == hashlib.sha256((ROOT / "tools/probe_type_outputs.py").read_bytes()).hexdigest()
    assert data["source_sha256"] == hashlib.sha256((HERE / "unit.cpp").read_bytes()).hexdigest()
    assert re.fullmatch("[0-9a-f]{64}", data["compiler_sha256"])
    assert data["compiler_sha256"] == json.loads(
        (ROOT / "tests/fixtures/type-build-includes" / (data["profile"] + "-observed.json")).read_text(
            encoding="utf-8"))["compiler_sha256"]
    assert data["files"] == ["types.obj", "types.pdb", "types.pch", "browse.sbr", "listing.asm"]
    assert set(data["trials"]) == MODES
    for name, trial in data["trials"].items():
        success = name not in {"delete-all-share", "read-deny-write"}
        assert trial["exit"] == (0 if success else 2)
        assert trial["object_is_i386"] is success
        assert trial["identities_preserved"] == [True] * 5
        assert trial["placeholder_untouched"] == ([False, True, True, False, False] if success else [True] * 5)
        assert trial["delete_access_allowed_during_pin"] is (
            name not in {"read-deny-delete", "read-deny-write", "two-read-handles"})
        assert trial["write_access_allowed_during_pin"] is (name != "read-deny-write")
        if name == "two-read-handles":
            assert trial["cleanup_reopen"] == [dict(reopened=True, marked_delete=True)] * 5
            assert trial["cleanup_removed_originals"] is True
        else:
            assert trial["cleanup_reopen"] is None
    assert data["directory_trials"] == {
        "attributes": dict(delete_access_allowed_during_pin=True, child_rename_allowed_during_pin=True),
        "read": dict(delete_access_allowed_during_pin=False, child_rename_allowed_during_pin=False),
        "read-write-shared": dict(delete_access_allowed_during_pin=False, child_rename_allowed_during_pin=True)}
    assert data["complete_output_isolation_established"] is False

class Observations(unittest.TestCase):
    def test_profiles(self):
        paths = sorted(HERE.glob("*-observed.json"))
        self.assertEqual(len(paths), 2)
        for path in paths:
            validate(json.loads(path.read_text(encoding="utf-8")))

    def test_false_sharing_and_isolation_claims(self):
        data = json.loads((HERE / "msvc5-observed.json").read_text(encoding="utf-8"))
        changes = (
            ("complete_output_isolation_established",),
            ("trials", "attributes-deny-delete", "delete_access_allowed_during_pin"),
            ("trials", "read-deny-delete", "delete_access_allowed_during_pin"),
            ("trials", "two-read-handles", "cleanup_removed_originals"),
            ("directory_trials", "attributes", "delete_access_allowed_during_pin"),
            ("directory_trials", "read", "delete_access_allowed_during_pin"),
            ("directory_trials", "read-write-shared", "child_rename_allowed_during_pin"),
        )
        for keys in changes:
            bad = copy.deepcopy(data)
            at = bad
            for key in keys[:-1]:
                at = at[key]
            at[keys[-1]] = not at[keys[-1]]
            with self.assertRaises(AssertionError):
                validate(bad)

if __name__ == "__main__":
    unittest.main()
