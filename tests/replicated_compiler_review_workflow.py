"""Replay replica compiler data proposals without granting publication authority.

The source factory captures the admitted non-replica base. Full saved replica
rows are then used by review predicates only. The production publication gate
must still refuse changed/unknown replica preimages.
"""
import argparse
import copy
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from verify_replicated_data import DataReplay, Native, Budget
from verify_replicated_payload import PayloadReplay
from verify_export import Pe
import verify_export as v
import verify_post_link as post_link

# Expected behavior comes from these independently authored cases, not native
# summaries. Unknown required reads must refuse, never substitute raw bytes.
CASES = {name: (True, True) for name in
         ("equal", "changed", "unknown-header", "dir32", "rel32", "self", "literal", "absolute-zero", "weak-dir32", "numeric-consumer")}
CASES.update({name: (False, True) for name in ("different", "rejected", "named", "literal-wrong")})
CASES.update({name: (True, False) for name in ("stale-observation", "wrong-word", "compiler-consumer")})
CASES.update({name: None for name in ("unknown-payload", "unknown-field")})


def refuses(operation, text):
    try:
        operation()
    except ValueError as error:
        assert text in str(error), str(error)
        return
    raise AssertionError("Independent replay accepted invalid input: " + text)


def review_source(model, raw, capture):
    # Deliberate proposal construction, as in the weak predicate corpus. Do not
    # weaken compiler_image's full-project gate or advertise this as publication.
    base = dict(model.tables)
    base["evidence"] = {key: row for key, row in model.tables["evidence"].items()
                        if not row["kind"].startswith("replicated-")}
    package = dict(post_link_patch_set_sha256=capture)
    return post_link.compiler_image(v, model.manifest, package, base, raw), package


def replay(directory):
    name = directory.name
    claims = json.loads((directory / "capture.json").read_text(encoding="utf-8"))
    model = Native(directory / "project")
    raw = Pe(post_link.read_source(directory / "original.exe"))
    image, package = review_source(model, raw, claims["compiler_patch_set_sha256"])
    if name not in ("equal", "named"):
        refuses(lambda: post_link.compiler_image(v, model.manifest, package, model.tables, raw),
                "post-link-proof-basis")
    else:
        post_link.compiler_image(v, model.manifest, package, model.tables, raw)
    refuses(lambda: DataReplay(copy.deepcopy(model), raw, "group"), "verified compiler capture")
    if CASES[name] is None:
        assert claims["review"] is None
        refuses(lambda: PayloadReplay(DataReplay(model, image, "group")), "unknown preimage")
        return
    data = DataReplay(model, image, "group")
    payload = PayloadReplay(data)
    expected = CASES[name]
    assert (payload.payload_equivalent, payload.original_fields_consistent) == expected, name
    native = claims["review"]
    assert (native["payload_equal"], native["fields_consistent"]) == expected, name
    assert data.digest == native["digest"], (name, data.digest, native["digest"])
    assert image.post_link_patch_set_sha256 == native["compiler_patch_set_sha256"]
    assert payload.payload_bytes == native["payload_bytes"]
    for row in native["copies"]:
        other = payload.copies[row["id"]]
        for key in ("raw", "normalized", "symbolic", "numeric", "valid", "backed", "unique"):
            assert row[key] == other[key], (name, row["id"], key, row[key], other[key])
    by_id = {field["row"]["id"]: field for field in data.fields}
    for field in native["fields"]:
        other = by_id[field["id"]]
        for key in ("observed", "compiler_observed", "intended"):
            value = other[key]
            assert field[key] == (None if value is None else value[0]), (name, key)
        assert field["consistent"] == payload.fields[field["id"]]["consistent"]
        assert field["symbolic"] == payload.fields[field["id"]]["symbolic"]
        at = raw.file_offset(field["source"], 4)
        assert field["word"] == struct.unpack_from("<I", raw.data, at)[0]
        assert field["compiler_word"] == struct.unpack("<I", image.read(field["source"], 4))[0]
    if name in ("numeric-consumer", "compiler-consumer"):
        assert len(data.fields) == 1 and data.fields[0]["targets"] == ["copy-a"]
        assert not native["ordinary_routable"] and not payload.fields["incoming"]["symbolic"]
    if name == "dir32":
        assert native["fields"][0]["observed"] == 0x2001
        assert native["fields"][0]["compiler_observed"] == 0x2002
        altered = copy.deepcopy(model)
        altered.budget = Budget()
        for row in altered.tables["evidence"].values():
            if row["kind"] == "post-link-patch-v1":
                row["record"] = "2"
        assert DataReplay(altered, image, "group").digest != data.digest
        # Metadata that agrees with the restored word must not erase a stale
        # original observation; a correct compiler field alone is insufficient.
        altered = copy.deepcopy(model)
        altered.budget = Budget()
        altered.tables["relocs"]["incoming"]["observed_target"] = "0x2002"
        assert not PayloadReplay(DataReplay(altered, image, "group")).original_fields_consistent
    print(name + ": native/independent compiler review and retained publication gate checked", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-replica-compiler-review-") as parent:
        root = Path(parent) / "cases"
        result = subprocess.run([str(args.driver.resolve(strict=True)), "--compiler-work-dir", str(root)],
                                capture_output=True, text=True, encoding="utf-8", errors="strict", timeout=180)
        assert result.returncode == 0, (result.stdout, result.stderr)
        assert {path.name for path in root.iterdir()} == set(CASES)
        for path in sorted(root.iterdir()):
            replay(path)


if __name__ == "__main__":
    main()
