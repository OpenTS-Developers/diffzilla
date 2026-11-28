"""Reconstruct synthetic policy comparisons from original PE and native mapping records."""
import argparse
import copy
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile


def rows(project, pattern):
    return [row for path in sorted(project.glob(pattern))
            for row in csv.DictReader(io.StringIO(path.read_text(encoding="utf-8")))]


def verify(directory, report, mode):
    image = (directory / "original.exe").read_bytes()
    assert hashlib.sha256(image).hexdigest() == report["image"]
    pe = struct.unpack_from("<I", image, 0x3c)[0]
    count = struct.unpack_from("<H", image, pe + 6)[0]
    optional = struct.unpack_from("<H", image, pe + 20)[0]
    base = struct.unpack_from("<I", image, pe + 24 + 28)[0]
    sections = [struct.unpack_from("<IIII", image, pe + 24 + optional + n * 40 + 8) for n in range(count)]

    def at(rva, size):
        matches = [raw + rva - start for virtual, start, length, raw in sections
                   if start <= rva < start + length and size <= start + length - rva]
        assert len(matches) == 1
        return matches[0]

    project = directory / "project"
    symbols = {r["id"]: r for r in rows(project, "symbols/*.csv")}
    fields = rows(project, "relocs/*.csv")
    evidence = {r["id"]: r for r in rows(project, "evidence/*.csv")}
    roles = {key: (r, json.loads(r["detail"])) for key, r in evidence.items()
             if r["kind"] == "replicated-role-v1"}
    group = json.loads(evidence["group"]["detail"])
    home_copy = group["home"]
    home_symbol = evidence[home_copy]["entity"]
    copies = [r for r in evidence.values() if r["kind"] == "replicated-copy-v1"
              and json.loads(r["detail"])["group"] == "group"]
    canonical = {r["entity"]: home_symbol for r in copies}
    pairs = report["comparisons"]
    member_ids = set()

    def identify(key, value):
        assert key not in canonical or canonical[key] == value
        canonical[key] = value

    for pair in pairs:
        h, hd = roles[pair["home"]]
        m, md = roles[pair["member"]]
        assert hd["copy"] == home_copy and md["copy"] != home_copy and hd["role"] == md["role"]
        assert pair["member"] not in member_ids
        member_ids.add(pair["member"])
        if hd["entity_kind"] == "symbol":
            identify(h["entity"], h["entity"])
            identify(m["entity"], h["entity"])
    pairing = {p["member"]: p["home"] for p in pairs}
    for pair in pairs:
        hd = roles[pair["home"]][1]
        md = roles[pair["member"]][1]
        assert bool(hd["parent"]) == bool(md["parent"])
        if hd["parent"]:
            assert pairing[md["parent"]] == hd["parent"]
    missing = {key for key, (_, d) in roles.items() if d["copy"] != home_copy} - member_ids
    assert set(report["unpaired"]) == missing and report["paired"] == (not missing)

    def payload(role_id, normalize):
        row, detail = roles[role_id]
        if detail["entity_kind"] == "reference":
            reference = next(r for r in fields if r["id"] == row["entity"])
            begin, size = int(reference["source"], 0), 4
        else:
            symbol = symbols[row["entity"]]
            begin, size = int(symbol["rva"], 0), int(symbol["size"], 0)
            for r in evidence.values():
                if r["entity"] == row["entity"] and r["kind"] in ("function-owned-switch-storage-v2", "function-owned-comparison-storage-v1"):
                    size = int(json.loads(r["detail"])["storage_end"], 0) - begin
        data = image[at(begin, size):at(begin, size) + size]
        selected = sorted((r for r in fields if begin <= int(r["source"], 0) < begin + size),
                          key=lambda r: int(r["source"], 0))
        result = []
        symbolic = set()
        cursor = 0
        for ref in selected:
            offset = int(ref["source"], 0) - begin
            assert offset >= cursor and offset + 4 <= size
            if ref["state"] != "accepted":
                continue
            target = symbols[ref["target"]]
            word = struct.unpack_from("<I", data, offset)[0]
            actual = int(ref["source"], 0) + 4 + struct.unpack("<i", struct.pack("<I", word))[0] if ref["kind"] == "rel32" else word - base
            assert actual == int(target["rva"], 0) + int(ref["addend"], 0)
            identity = canonical.get(ref["target"], ref["target"]) if normalize else target["name"]
            result.extend([("bytes", data[cursor:offset]), ("field", ref["kind"], identity, int(ref["addend"], 0))])
            symbolic.add("native:" + identity if normalize else identity)
            cursor = offset + 4
        result.append(("bytes", data[cursor:]))
        return result, symbolic

    for pair in pairs:
        expected = payload(pair["home"], True)[0] == payload(pair["member"], True)[0]
        # These fixtures have identical instruction layouts. Positional symbolic
        # reconstruction is independent of the production decoder/alignment.
        if mode == "weak" and pair["member"] == "role-helper-b":
            assert not pair["complete"] and not pair["equal"]
        else:
            assert pair["complete"] and pair["equal"] == expected
            assert (pair["score"] == 100) == expected
        for key, role_id in (("left", pair["home"]), ("right", pair["member"])):
            expected_symbols = payload(role_id, True)[1]
            if roles[role_id][1]["role"] not in ("initializer", "initializer-helper", "destructor", "destructor-helper"):
                # Positional data rows display bytes; symbolic field decisions
                # are checked above through independent payload reconstruction.
                expected_symbols = set()
            actual_symbols = {token[0] for row in pair["rows"] for token in row[key]
                              if token[0].startswith("native:")}
            assert actual_symbols == expected_symbols, (mode, role_id, actual_symbols, expected_symbols)
    single = mode != "per-unit"
    assert report["identity"] == single
    roots = [d for _, d in roles.values() if d["copy"] != home_copy]
    assert report["initializers"] == (sum(d["role"] == "initializer" for d in roots) if single else 0)
    assert report["destructors"] == (sum(d["role"] == "destructor" for d in roots) if single else 0)
    assert report["slots"] == (sum(d["role"] == "initializer-slot" for d in roots) if single else 0)
    has_home = any(d["copy"] == home_copy and d["role"] == "initializer" for _, d in roles.values())
    assert report["all_initializers"] == (single and bool(report["initializers"]) and not has_home)
    assert group["verification_digest"] == ""
    assert report["data_equal"]
    if mode == "changed":
        assert not report["equal"]
    elif mode in ("plain", "per-unit", "native-storage"):
        assert report["complete"] and report["equal"]
        helper = next(p for p in pairs if p["member"] == "role-helper-b")
        assert helper["raw"] < 100 and helper["score"] == 100
    elif mode == "no-home":
        assert not pairs and not report["complete"] and report["all_initializers"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-policy-") as parent:
        root = Path(parent) / "case"
        result = subprocess.run([str(args.driver.resolve()), "--work-dir", str(root)], capture_output=True,
                                text=True, encoding="utf-8", timeout=180)
        assert result.returncode == 0, (result.returncode, result.stdout, result.stderr)
        controls = 0
        for mode in ("plain", "changed", "numeric", "weak", "native-storage", "no-home", "per-unit"):
            directory = root / mode
            report = json.loads((directory / "policy.json").read_text(encoding="utf-8"))
            verify(directory, report, mode)
            bad = copy.deepcopy(report)
            bad["identity"] = not bad["identity"]
            try:
                verify(directory, bad, mode)
            except AssertionError:
                controls += 1
            else:
                raise AssertionError("Incorrect policy consequence accepted")
            if report["comparisons"]:
                bad = copy.deepcopy(report)
                first = bad["comparisons"][0]
                first["equal"] = not first["equal"]
                try:
                    verify(directory, bad, mode)
                except AssertionError:
                    controls += 1
                else:
                    raise AssertionError("Incorrect correspondence equality accepted")
        assert controls == 13
    print("Policy comparison: 7 independent symbolic-byte/consequence reconstructions and 13 contradiction controls passed")


if __name__ == "__main__":
    main()
