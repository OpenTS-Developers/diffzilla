"""Independently replay compiler lifecycle graphs; replica publication stays gated."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from replicated_compiler_review_workflow import review_source, refuses
from replicated_lifecycle_replay_tests import KEYS
from verify_replicated_data import Budget, DataReplay, Native
from verify_replicated_lifecycle import LifecycleReplay
from verify_replicated_payload import PayloadReplay
from verify_export import Pe
import verify_post_link as post_link
import verify_export as v

CASES = dict.fromkeys(("equal", "changed-call", "changed-slot", "changed-storage", "changed-data",
                      "unobserved-raw", "outside-removed", "numeric", "absolute-zero", "native-storage",
                      "unknown-header", "data-old-only", "data-current-only", "data-matched"), True)
CASES.update(dict.fromkeys(("outside-added", "stale-observation", "wrong-call", "weak-changed", "memory",
                           "absolute-stale", "wrong-slot", "stale-slot"), False))
CASES.update({"unknown-code": None, "unknown-node": None})


def replay(directory):
    name = directory.name
    claims = json.loads((directory / "capture.json").read_text(encoding="utf-8"))
    model = Native(directory / "project")
    raw = Pe(post_link.read_source(directory / "original.exe"))
    image, package = review_source(model, raw, claims["compiler_patch_set_sha256"])
    assert claims["data_ready"] is True
    if name != "equal":
        refuses(lambda: post_link.compiler_image(v, model.manifest, package, model.tables, raw), "post-link-proof-basis")
    data = DataReplay(model, image, "group")
    payload = PayloadReplay(data)
    assert payload.payload_equivalent
    if name == "unobserved-raw":
        assert payload.original_fields_consistent
        field = next(f for f in data.fields if f["row"]["id"] == "this-b")
        assert field["observed"] is None and field["compiler_observed"] == (0x3020, False)
        assert field["row"]["observed_target"] == ""
    if CASES[name] is None:
        assert claims["lifecycle"] is None
        refuses(lambda: LifecycleReplay(data, payload=payload), "unknown preimage")
        return
    proof = LifecycleReplay(data, payload=payload)
    actual = proof.summary()
    native = claims["lifecycle"]
    assert native["closed"] == actual["closed"] == CASES[name], name
    for key in KEYS + ("compiler_patch_set_sha256", "original_runtime"):
        assert native[key] == actual[key], (name, key, native[key], actual[key])
    assert not actual["runtime_complete"] and not actual["policy_checked"]
    for node in actual["nodes"]:
        if node["backed"] and node["extent"] and node["hash"]:
            at = raw.file_offset(node["rva"], node["size"])
            if at is not None:
                assert node["hash"] == hashlib.sha256(image.read(node["rva"], node["size"])).hexdigest()
    if name == "changed-slot":
        from verify_replicated_records import ReplicaRecords
        altered = copy.deepcopy(model); altered.budget = Budget()
        altered.tables["relocs"]["slot-b"]["target"] = "init-a"
        refuses(lambda: ReplicaRecords(altered), "slot/declared parent")
        provenance = copy.deepcopy(model); provenance.budget = Budget()
        provenance.tables["relocs"]["slot-b"]["provenance"] = "source:1"
        changed = LifecycleReplay(DataReplay(provenance, image, "group")).summary()
        assert changed["closed"] and changed["digest"] != actual["digest"]
        altered = copy.deepcopy(model); altered.budget = Budget()
        altered.manifest["required_features"].pop("post-link-patches")
        refuses(lambda: ReplicaRecords(altered), "slot/declared parent")
    if name == "unobserved-raw":
        altered = copy.deepcopy(model); altered.budget = Budget()
        altered.tables["relocs"]["this-b"]["observed_target"] = "0"
        other = DataReplay(altered, image, "group")
        assert not PayloadReplay(other).original_fields_consistent
        assert not LifecycleReplay(other).summary()["closed"]
    if name == "changed-call":
        edge = next(e for e in actual["edges"] if e["ref"] == "call-b")
        assert edge["destination"] == 0x10a0 and edge["original_destination"] == 0x1040
        assert edge["consistent"]
        # A correct restored call cannot excuse a fabricated original observation.
        altered = copy.deepcopy(model)
        altered.budget = Budget()
        altered.tables["relocs"]["call-b"]["observed_target"] = "0x10a0"
        assert not LifecycleReplay(DataReplay(altered, image, "group")).summary()["closed"]
    audit = actual["original_runtime"]
    if name == "outside-removed":
        assert audit["scope_checked"] and not audit["omissions_compatible"]
        assert {"role-helper-b", "role-dtor-b"} <= set(audit["retained_roles"])
        assert any(e["source_function"] == "outside" and e["kind"] == 1 and e["strong"] and not e["ref"]
                   for e in audit["edges"])
    if name == "outside-added":
        assert audit["scope_checked"] and audit["omissions_compatible"]
        assert any(e["source_function"] == "outside" and e["kind"] == 1 and e["strong"] and not e["ref"]
                   for e in actual["edges"])
    if name == "outside-removed":
        assert not any(e["source_function"] == "outside" and e["kind"] == 1 for e in actual["edges"])
    if name in ("data-old-only", "data-current-only", "data-matched"):
        from verify_replicated_policy import PolicyDependencies
        from verify_replicated_roles import RoleComparisons
        from verify_replicated_aliases import AliasPlacements
        from verify_replicated_weak_data import WeakDataContexts
        from verify_replicated_admission import PolicyAdmission
        selection = PolicyDependencies(proof,"single",[("role-"+kind+"-a","role-"+kind+"-b")
            for kind in ("init","helper","dtor","storage","slot")])
        roles = RoleComparisons(selection)
        aliases = AliasPlacements(data,"single",[])
        weak = WeakDataContexts(proof,selection,aliases,roles)
        decision = PolicyAdmission(weak,dict(address_identity=True,initialization=True,destruction=True,runtime_scope=True))
        if name == "data-matched":
            assert decision.admitted,decision.problems
            assert audit["nonhome_data_uses"] and not audit["unrouted_data_uses"]
        else:
            assert not decision.admitted
            assert bool(audit["unrouted_data_uses"]) == (name == "data-old-only")
            assert any(("original nonhome data" if name == "data-old-only" else "decoded compiler data") in p for p in decision.problems)
    if name == "native-storage":
        assert not audit["scope_checked"] and not audit["omissions_compatible"]
    if name in ("absolute-zero", "absolute-stale"):
        edge = next(e for e in actual["edges"] if e["ref"] == "absolute")
        assert edge["fixed"] and edge["destination"] == 0
        assert edge["original_fixed"] and edge["original_destination"] == 4
        assert edge["consistent"] == (name == "absolute-zero")
    if name == "native-storage":
        node = next(n for n in actual["nodes"] if "native-helper" in n["roles"])
        assert node["decoded"]
    print(name + ": native/independent compiler lifecycle graph and retained publication gate checked", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-compiler-lifecycle-") as parent:
        root = Path(parent) / "cases"
        result = subprocess.run([str(args.driver.resolve(strict=True)), "--compiler-work-dir", str(root)],
                                capture_output=True, text=True, encoding="utf-8", errors="strict", timeout=180)
        assert result.returncode == 0, (result.stdout, result.stderr)
        assert {p.name for p in root.iterdir()} == set(CASES)
        for path in sorted(root.iterdir()):
            replay(path)


if __name__ == "__main__":
    main()
