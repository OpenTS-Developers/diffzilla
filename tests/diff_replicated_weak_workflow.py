
"""Reconstruct conditional weak-data object contracts from native records and raw COFF."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import tomllib
from diff_replicated_object_workflow import coff
from replicated_package_inventory import check_inventory_controls
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "tools"))
import project_format  # noqa: E402  (derived schema and features, as the tool reads them)


def rows(p, pattern):
    return [r for f in sorted(p.glob(pattern))
            for r in csv.DictReader(io.StringIO(f.read_text(encoding="utf-8")))]


def verify(p, unit, data):
    metadata = project_format.derived_manifest(p)
    image = (p / "original.exe").read_bytes()
    assert metadata["image"]["sha256"] == hashlib.sha256(image).hexdigest()
    native = {r["id"]: r for r in rows(p, "symbols/*.csv")}
    evidence = {r["id"]: r for r in rows(p, "evidence/*.csv")}
    decl = evidence["weak"]
    weak = json.loads(decl["detail"])
    group = json.loads(evidence["group"]["detail"])
    review = next(r for r in evidence.values() if r["kind"] == "replicated-policy-review-v1")
    detail = json.loads(review["detail"])
    aliases = {d["alias"]: (r, d) for r in evidence.values() if r["kind"] == "replicated-policy-alias-v1"
               for d in [json.loads(r["detail"])]}
    choice = dict(detail, group="group", pairs=[])
    if aliases:
        choice["aliases"] = sorted([d["alias"], d["copy"], d["linkage"]] for _, d in aliases.values())
    source = next(r for r in rows(p, "sources*.csv") if r["id"] == review["source"])
    blob = json.dumps(choice, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    assert source["sha256"] == hashlib.sha256(blob).hexdigest()
    assert detail["image_sha256"] == metadata["image"]["sha256"] and group["policy"] == "single"
    fallback_id = decl["entity"]
    fallback_name = native[fallback_id]["name"]
    main = group["linkage"]
    target_name = aliases[fallback_id][1]["linkage"] if fallback_id in aliases else main
    assert target_name == fallback_name
    home_rva = int(native["copy-a"]["rva"], 0)
    delta = int(native[fallback_id]["rva"], 0) - int(native["copy-b"]["rva"], 0)
    sections, symbols = coff(data)
    assert len(sections) == 1
    if unit == "a":
        expected = {main} | {d["linkage"] for _, d in aliases.values()}
        assert set(symbols) == expected
        assert symbols[main]["section"] == 1 and symbols[main]["value"] == 0
        assert symbols[fallback_name]["section"] == 1 and symbols[fallback_name]["value"] == delta
        assert all(s["storage"] == 2 and s["kind"] == 0 and s["auxiliary"] == 0 for s in symbols.values())
        s = sections[0]
        owners = rows(p, "contribs/*.csv")
        owner = next(r for r in owners if r["id"] == "data-a")
        assert s["size"] == 4 and not s["fields"]
        if owner["kind"] == "bss":
            assert s["payload"] == 0 and s["attrs"] == 0xc0300080
        else:
            pe = struct.unpack_from("<I", image, 0x3c)[0]
            count = struct.unpack_from("<H", image, pe + 6)[0]
            opt = struct.unpack_from("<H", image, pe + 20)[0]
            spans = [struct.unpack_from("<IIII", image, pe + 24 + opt + 40 * i + 8) for i in range(count)]
            at = [raw + home_rva - rva for virtual, rva, size, raw in spans
                  if rva <= home_rva and home_rva + 4 <= rva + size]
            assert len(at) == 1 and s["attrs"] == 0x40300040
            assert data[s["payload"]:s["payload"] + 4] == image[at[0]:at[0] + 4]
        return sections, symbols
    assert unit == "b"
    projections = [json.loads(r["detail"]) for r in evidence.values() if r["kind"] == "weak-reference-v1"]
    unused = not projections
    expected = {"Entry", weak["name"], fallback_name} | ({main} if unused else set())
    assert set(symbols) == expected
    primary, fallback = symbols[weak["name"]], symbols[fallback_name]
    assert primary["storage"] == 105 and primary["section"] == primary["value"] == primary["kind"] == 0
    assert primary["auxiliary"] == 1 and fallback["storage"] == 2
    assert fallback["section"] == fallback["value"] == fallback["auxiliary"] == 0
    table = struct.unpack_from("<I", data, 8)[0]
    target, search = struct.unpack_from("<II", primary["aux"])
    assert target == (fallback["offset"] - table) // 18 and search == weak["search"]
    assert primary["aux"][8:] == b"\0" * 10
    section = sections[0]
    assert section["name"] == ".text" and section["size"] == 7 and section["attrs"] == 0x60100020
    addend = 0 if unused else projections[0]["addend"]
    assert section["fields"] == [(2, main if unused else weak["name"], 6)]
    assert data[section["payload"]:section["payload"] + 7] == b"\xd9\x05" + struct.pack("<I", addend & 0xffffffff) + b"\xc3"
    reference = next(r for r in rows(p, "relocs/*.csv") if r["id"] == "load")
    assert reference["target"] == "copy-b" and int(reference["addend"], 0) == 0
    assert struct.unpack_from("<I", image, 0x202)[0] == metadata["image"]["image_base"] + int(reference["observed_target"], 0)
    return sections, symbols



def verify_context(p, unit, data):
    metadata = project_format.derived_manifest(p)
    image = (p / "original.exe").read_bytes()
    assert hashlib.sha256(image).hexdigest() == metadata["image"]["sha256"]
    evidence = {r["id"]: r for r in rows(p, "evidence/*.csv")}
    native = {r["id"]: r for r in rows(p, "symbols/*.csv")}
    group_detail = json.loads(evidence["group"]["detail"])
    review = next(r for r in evidence.values() if r["kind"] == "replicated-policy-review-v1")
    choice = dict(json.loads(review["detail"]), group="group", pairs=[])
    placements = [json.loads(r["detail"]) for r in evidence.values() if r["kind"] == "replicated-policy-alias-v1"]
    choice["aliases"] = sorted([d["alias"], d["copy"], d["linkage"]] for d in placements)
    source = next(r for r in rows(p, "sources*.csv") if r["id"] == review["source"])
    blob = json.dumps(choice, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    assert hashlib.sha256(blob).hexdigest() == source["sha256"]
    if unit == "b":
        sections, symbols = coff(data)
        assert not sections and not symbols
        return sections, symbols
    if unit == "a":
        sections, symbols = coff(data)
        assert len(sections) == 1 and set(symbols) == {group_detail["linkage"], "_Fallback"}
        for name, offset in ((group_detail["linkage"], 0), ("_Fallback", 1)):
            s = symbols[name]
            assert (s["value"], s["section"], s["storage"], s["kind"], s["auxiliary"]) == (offset, 1, 2, 0, 0)
        section = sections[0]
        assert section["size"] == 4 and section["attrs"] == 0x40300040 and not section["fields"]
        home = native[evidence[group_detail["home"]]["entity"]]
        home_rva = int(home["rva"], 0)
        pe = struct.unpack_from("<I", image, 0x3c)[0]
        count = struct.unpack_from("<H", image, pe + 6)[0]
        opt = struct.unpack_from("<H", image, pe + 20)[0]
        spans = [struct.unpack_from("<IIII", image, pe + 24 + opt + 40 * i + 8) for i in range(count)]
        offsets = [raw + home_rva - rva for virtual, rva, size, raw in spans if rva <= home_rva and home_rva + 4 <= rva + size]
        assert len(offsets) == 1
        assert data[section["payload"]:section["payload"] + 4] == image[offsets[0]:offsets[0] + 4]
        return sections, symbols
    members = {r["id"]: r for r in rows(p, "fold-members/*.csv")}
    emissions = [r for r in rows(p, "fold-emissions/*.csv") if r["unit"] == unit and r["enabled"] == "true"]
    assert len(emissions) == 1
    emission = emissions[0]
    member = members[emission["member"]]
    group = next(r for r in rows(p, "fold-groups/*.csv") if r["id"] == member["group"])
    assert member["declaration"] == "verified" and len(group["verification_digest"]) == 64
    assert group["body"] == "entry" and int(group["start"], 0) == 0x1000 and int(group["size"], 0) == 7
    declarations = {r["id"]: (r, json.loads(r["detail"])) for r in evidence.values()
                    if r["kind"] == "weak-external-v1" and json.loads(r["detail"])["unit"] == unit}
    projections = [json.loads(r["detail"]) for r in evidence.values()
                   if r["kind"] == "weak-reference-v1" and r["entity"] == "load"
                   and json.loads(r["detail"])["declaration"] in declarations]
    ordinary = [json.loads(r["detail"]) for r in evidence.values()
                if r["kind"] == "weak-reference-v2" and r["entity"] == "load"
                and json.loads(r["detail"])["unit"] == unit
                and json.loads(r["detail"])["context"] == "emission"
                and json.loads(r["detail"])["source"] == emission["id"]]
    assert len(ordinary) <= 1
    if ordinary:
        assert ordinary[0]["expression"] == "ordinary"
        target, addend = "_SharedData", 0
    else:
        exact = [d for d in projections if d["context"] == "emission" and d["source"] == emission["id"]]
        selected = exact if exact else [d for d in projections if d["context"] == "member" and d["source"] == member["id"]]
        assert len(selected) == 1
        target, addend = declarations[selected[0]["declaration"]][1]["name"], selected[0]["addend"]
    sections, symbols = coff(data)
    assert len(sections) == 1
    section = sections[0]
    assert section["name"] == ".text" and section["size"] == 7 and section["attrs"] == 0x60100020
    fallback_names = {native[r["entity"]]["name"] for r, d in declarations.values()}
    expected = {member["name"]} | fallback_names | {d["name"] for r, d in declarations.values()}
    if ordinary: expected.add("_SharedData")
    assert set(symbols) == expected
    code = symbols[member["name"]]
    assert (code["section"], code["value"], code["storage"], code["kind"], code["auxiliary"]) == (1, 0, 2, 0x20, 1)
    assert struct.unpack_from("<I", code["aux"], 4)[0] == 7
    table = struct.unpack_from("<I", data, 8)[0]
    for r, d in declarations.values():
        primary = symbols[d["name"]]
        fallback = symbols[native[r["entity"]]["name"]]
        assert (primary["section"], primary["value"], primary["storage"], primary["kind"], primary["auxiliary"]) == (0, 0, 105, 0, 1)
        assert (fallback["section"], fallback["value"], fallback["storage"], fallback["kind"], fallback["auxiliary"]) == (0, 0, 2, 0, 0)
        index, search = struct.unpack_from("<II", primary["aux"])
        assert index == (fallback["offset"] - table) // 18 and search == d["search"]
        assert primary["aux"][8:] == b"\0" * 10
    assert section["fields"] == [(2, target, 6)]
    assert data[section["payload"]:section["payload"] + 7] == b"\xd9\x05" + struct.pack("<I", addend & 0xffffffff) + b"\xc3"
    reference = next(r for r in rows(p, "relocs/*.csv") if r["id"] == "load")
    assert reference["target"] == "copy-b" and int(reference["addend"], 0) == 0
    assert struct.unpack_from("<I", image, 0x202)[0] == metadata["image"]["image_base"] + int(reference["observed_target"], 0)
    return sections, symbols


def run(command, success=True, code=None):
    r = subprocess.run(list(map(str, command)), capture_output=True, text=True, encoding="utf-8", timeout=240)
    passed = r.returncode == code if code is not None else (r.returncode == 0) == success
    assert passed, (command, r.returncode, r.stdout, r.stderr)
    return r


def blocked(stdout):
    """A unit line whose status is blocked, as "  Folded callers  blocked   1 errors"."""
    return re.search(r"^  .*  blocked  ", stdout, re.M) is not None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    checks = controls = gates = inventory_controls = 0
    with tempfile.TemporaryDirectory(prefix="diffzilla-replica-weak-") as parent:
        root = Path(parent) / "case"
        run([args.driver.resolve(), "--work-dir", root])
        for name in ("alias", "unused", "direct", "bss", "coalesced", "root", "search3"):
            p = root / name
            inventory_controls += check_inventory_controls(p)
            for unit in ("a", "b"):
                data = (p / (unit + ".obj")).read_bytes()
                sections, symbols = verify(p, unit, data)
                checks += 1
                variants = []
                if unit == "a":
                    chosen = symbols[next(r["name"] for r in rows(p, "symbols/*.csv") if r["id"] == "copy-b")] if name == "direct" else symbols["_SharedData"]
                    bad = bytearray(data)
                    struct.pack_into("<I", bad, chosen["offset"] + 8, chosen["value"] + 1)
                    variants.append(bad)
                else:
                    primary = symbols["_WeakData"]
                    target, search = struct.unpack_from("<II", primary["aux"])
                    table = struct.unpack_from("<I", data, 8)[0]
                    for offset, value in ((primary["offset"] + 18, (primary["offset"] - table) // 18),
                                          (primary["offset"] + 22, 3 if search == 2 else 2)):
                        bad = bytearray(data)
                        struct.pack_into("<I", bad, offset, value)
                        variants.append(bad)
                    bad = bytearray(data); bad[primary["offset"] + 16] = 2; variants.append(bad)
                    bad = bytearray(data); bad[sections[0]["payload"] + 2] ^= 1; variants.append(bad)
                    fallback = next(s for s in symbols.values() if s["offset"] == table + 18 * target)
                    bad = bytearray(data); struct.pack_into("<I", bad, fallback["offset"] + 8, 1); variants.append(bad)
                for bad in variants:
                    try: verify(p, unit, bad)
                    except AssertionError: controls += 1
                    else: raise AssertionError("Contradictory weak contract accepted")
            for mode in ("physical", "unfolded"):
                destination = root.parent / "packets" / (name+"-"+mode)
                r = run([args.cli.resolve(), "export", p, "--image", p / "original.exe", "--all",
                         "--mode", mode, "--out", destination], code=3)
                # Every module exported; bytes no module claims stay out of every object.
                assert "Not complete:" in r.stdout and not blocked(r.stdout), r.stdout
                manifest = tomllib.loads((destination/"export.toml").read_text(encoding="utf-8"))
                assert manifest["revision"]==2 and any(destination.glob("replicated-groups-v1*.csv"))
                gates += 1
        for name in ("context-member", "context-emission", "context-ordinary", "context-disabled", "context-override"):
            p = root / name
            inventory_controls += check_inventory_controls(p)
            for unit in ("a", "b", "c-one", "c-two"):
                data = (p / (unit + ".obj")).read_bytes()
                sections, symbols = verify_context(p, unit, data)
                checks += 1
                variants = []
                if unit == "a":
                    bad = bytearray(data)
                    struct.pack_into("<I", bad, symbols["_Fallback"]["offset"] + 8, 2)
                    variants.append(bad)
                elif unit.startswith("c-"):
                    primary = next(s for s in symbols.values() if s["storage"] == 105)
                    table = struct.unpack_from("<I", data, 8)[0]
                    target, search = struct.unpack_from("<II", primary["aux"])
                    alternate = (primary["offset"] - table) // 18 if name == "context-ordinary" and unit == "c-one" else target
                    for offset, value in ((primary["offset"] + 18, (primary["offset"] - table) // 18),
                                          (primary["offset"] + 22, 3 if search == 2 else 2),
                                          (sections[0]["relocs"] + 4, alternate)):
                        bad = bytearray(data)
                        struct.pack_into("<I", bad, offset, value)
                        variants.append(bad)
                    bad = bytearray(data); bad[primary["offset"] + 16] = 2; variants.append(bad)
                    bad = bytearray(data); bad[sections[0]["payload"] + 2] ^= 1; variants.append(bad)
                for bad in variants:
                    try: verify_context(p, unit, bad)
                    except AssertionError: controls += 1
                    else: raise AssertionError("Contradictory copied-source contract accepted")
            for mode in ("physical", "unfolded"):
                destination = root.parent / "packets" / (name+"-"+mode)
                r = run([args.cli.resolve(), "export", p, "--image", p / "original.exe", "--all",
                         "--mode", mode, "--out", destination], code=3)
                # Physical mode blocks the folded callers; unfolded exports every module. Both leave bytes no
                # module claims out of every object. Objects keep every copy in its real module (Model D, D25), so
                # where the mapping has one unit read another module's local copy, that unit is blocked: only the
                # policy, not an object, can say the home is meant.
                ordinary = name == "context-ordinary"
                assert "Not complete:" in r.stdout and blocked(r.stdout) == (mode == "physical" or ordinary), r.stdout
                assert not ordinary or mode == "physical" or "[external-local-symbol]" in r.stdout, r.stdout
                manifest = tomllib.loads((destination/"export.toml").read_text(encoding="utf-8"))
                assert manifest["revision"]==2 and any(destination.glob("replicated-groups-v1*.csv"))
                gates += 1
    assert (checks, controls, gates) == (34, 97, 24), (checks, controls, gates)
    print(f"Replicated weak data: {checks} raw reconstructions, {controls} contradictions, "
          f"{gates} package outcomes and {inventory_controls} inventory contradictions passed")


if __name__ == "__main__":
    main()
