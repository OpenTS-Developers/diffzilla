"""Reconstruct scoped synthetic routing from saved native records and PE fields.

This is a fixture oracle for target intent, scopes and conditional fallback
arithmetic. It does not certify general lifecycle closure or authorize emission.
"""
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

from replicated_compiler_review_workflow import review_source
from verify_replicated_data import Native, DataReplay
from verify_replicated_lifecycle import LifecycleReplay
from verify_export import Pe


def records(project, pattern):
    return [row for path in sorted(project.glob(pattern))
            for row in csv.DictReader(io.StringIO(path.read_text(encoding="utf-8")))]


def verify(directory, report):
    project = directory / "project"
    image = (directory / "original.exe").read_bytes()
    assert hashlib.sha256(image).hexdigest() == report["image"]
    compiler = None
    original_audit = None
    if directory.name.startswith("compiler-"):
        model = Native(project)
        compiler, _ = review_source(model, Pe(image), report["compiler_patch_set_sha256"])
        original_audit = LifecycleReplay(DataReplay(model,compiler,"group")).summary()["original_runtime"]
    else:
        assert report["compiler_patch_set_sha256"] == ""
    pe = struct.unpack_from("<I", image, 0x3c)[0]
    count = struct.unpack_from("<H", image, pe + 6)[0]
    optional = struct.unpack_from("<H", image, pe + 20)[0]
    base = struct.unpack_from("<I", image, pe + 24 + 28)[0]
    sections = [struct.unpack_from("<IIII", image, pe + 24 + optional + i * 40 + 8)
                for i in range(count)]

    def at(rva, size=4):
        matches = [raw + rva - start for virtual, start, length, raw in sections
                   if start <= rva < start + length and size <= start + length - rva]
        assert len(matches) == 1
        return matches[0]

    symbols = {r["id"]: r for r in records(project, "symbols/*.csv")}
    owners = {r["id"]: r for r in records(project, "contribs/*.csv")}
    refs = {r["id"]: r for r in records(project, "relocs/*.csv")}
    evidence = {r["id"]: r for r in records(project, "evidence/*.csv")}
    details = {key: json.loads(r["detail"]) for key, r in evidence.items()
               if r["kind"].startswith(("replicated-", "weak-"))}
    group = details["group"]
    home = symbols[evidence[group["home"]]["entity"]]
    copies = {key: r["entity"] for key, r in evidence.items() if r["kind"] == "replicated-copy-v1"}
    roles = {key: r for key, r in evidence.items() if r["kind"] == "replicated-role-v1"}
    member_to_home = {}
    for key, r in roles.items():
        if details[key]["copy"] == group["home"] or details[key]["entity_kind"] != "symbol":
            continue
        h = [evidence[k]["entity"] for k in roles
             if details[k]["copy"] == group["home"] and details[k]["role"] == details[key]["role"]]
        assert len(h) == 1
        member_to_home[r["entity"]] = (h[0], key)
    canonical = {v: home["id"] for v in copies.values()}
    canonical.update({k: v[0] for k, v in member_to_home.items()})
    folds = {r["id"]: r for r in records(project, "fold-groups/*.csv")}
    members = {r["id"]: r for r in records(project, "fold-members/*.csv")}
    emissions = {r["id"]: r for r in records(project, "fold-emissions/*.csv")}
    choices = records(project, "fold-choices/*.csv")
    declarations = {key: r for key, r in evidence.items() if r["kind"] == "weak-external-v1"}

    def weak_decision(ref, context, source):
        # An explicit ordinary decision suppresses inherited weak defaults.
        scopes = [(context, source)]
        if context == "emission":
            scopes.append(("member", emissions[source]["member"]))
        for scope, selected in scopes:
            matching = [key for key, r in evidence.items()
                        if r["entity"] == ref["id"] and r["kind"].startswith("weak-reference-")
                        and (details[key]["context"], details[key]["source"]) == (scope, selected)]
            assert len(matching) <= 1
            if matching:
                key = matching[0]
                return ("", key) if details[key].get("expression") == "ordinary" else (key, "")
        return "", ""

    def native(target, addend=0):
        if target in members:
            row = members[target]
            start = int(folds[row["group"]]["start"], 0)
            kind = "member"
        else:
            row = symbols[target]
            start = int(row["rva"], 0)
            kind = "symbol"
        return dict(kind=kind, target=target, group="", home="", copy="", role="", name=row["name"],
                    anchor=start, absolute=False, addend=addend, alias_offset=0,
                    function=kind == "member" or row["kind"] == "function", external=row["binding"] == "external")

    def payload(target):
        row = symbols[target]
        begin, size = int(row["rva"], 0), int(row["size"], 0)
        raw = compiler.read(begin,size) if compiler else image[at(begin, size):at(begin, size) + size]
        items, cursor = [], 0
        for ref in sorted(refs.values(), key=lambda r: int(r["source"], 0)):
            pos = int(ref["source"], 0) - begin
            if not (0 <= pos < size) or ref["state"] != "accepted":
                continue
            assert cursor <= pos and pos + 4 <= size
            projection, ordinary = weak_decision(ref, "canonical", "")
            identity = canonical.get(ref["target"], ref["target"])
            addend = int(ref["addend"], 0)
            if projection:
                declaration = details[details[projection]["declaration"]]
                identity = ("weak", declaration["name"], declaration["search"])
                addend = details[projection]["addend"]
            items.extend([raw[cursor:pos], (ref["kind"], identity, addend)])
            cursor = pos + 4
        items.append(raw[cursor:])
        return items

    per_unit = directory.name == "per-unit"
    assert report["policy"] == ("per-unit" if per_unit else "single")
    assert report["group"] == "group" and report["mode"] == "unfolded"
    assert report["references_resolved"] and report["declarations_resolved"]
    assert group["verification_digest"] == ""
    all_right = {k for k, r in refs.items() if owners[r["contribution"]]["module"] == "right"}
    if report["context"] == "member":
        assert report["source"] == "helper-m" and report["unit"] == "right-tu"
        source_group = folds[members[report["source"]]["group"]]
        begin, size = int(source_group["start"], 0), int(source_group["size"], 0)
        ids = {k for k, r in refs.items() if begin <= int(r["source"], 0) < begin + size}
        expected = {(k, "member", "helper-m") for k in ids} | {(k, "emission", "helper-copy") for k in ids}
        assert report["source_proof"] and report["source_size"] == size
        assert report["source_name"] == members[report["source"]]["name"]
    elif directory.name == "retained":
        expected = {("outside-link", "canonical", "")}
    else:
        expected = {(key, "canonical", "") for key in all_right}
        for emission in emissions.values():
            if emission["enabled"] == "true":
                g = folds[members[emission["member"]]["group"]]
                begin, size = int(g["start"], 0), int(g["size"], 0)
                expected = {k for k in expected if not begin <= int(refs[k[0]]["source"], 0) < begin + size}
        assert not report["source_proof"]
    assert {(r["id"], r["context"], r["source"]) for r in report["references"]} == expected
    assert len(report["references"]) == len(expected)

    def route(before, weak, reference="", declaration=""):
        after = copy.deepcopy(before)
        target = before["target"]
        copy_id = next((k for k, v in copies.items() if v == target), "")
        alias = False
        if not copy_id:
            matching = [c for c in report["choices"] if
                        (c["declaration"] == declaration and declaration or
                         c["reference"] == reference and reference)]
            if matching:
                assert len(matching) == 1
                copy_id = matching[0]["copy"]
                alias = True
        if per_unit:
            return after
        if copy_id:
            original = symbols[copies[copy_id]]
            delta = before["anchor"] - int(original["rva"], 0)
            after.update(kind="group", target="group", group="group", home=group["home"], copy=copy_id,
                         name=group["linkage"], anchor=int(home["rva"], 0), external=True, function=False)
            if weak and alias:
                assert 0 <= delta < int(original["size"], 0)
                after.update(kind="group-alias", target=target, name=before["name"],
                             anchor=int(home["rva"], 0) + delta, alias_offset=delta)
            else:
                after["addend"] += delta
            return after
        if target in member_to_home:
            home_id, role_id = member_to_home[target]
            # The folded fixtures require contextual lifecycle emission. Native
            # roles remain retained; this oracle does not invent that layout.
            interior = any(r["target"] == target and int(r["addend"], 0) for r in refs.values()
                           if r["state"] == "accepted")
            equal = payload(target) == payload(home_id)
            if (not folds and not interior and equal and not before["addend"] and
                    (original_audit is None or original_audit["scope_checked"] and
                     role_id not in original_audit["retained_roles"])):
                after = native(home_id)
                home_role = next(k for k in roles if evidence[k]["entity"] == home_id)
                after.update(kind="role", group="group", role=home_role, copy=group["home"])
            else:
                assert role_id in report["retained_roles"]
        return after

    for row in report["references"]:
        ref = refs[row["id"]]
        offset = at(int(ref["source"], 0))
        word = struct.unpack_from("<I", image, offset)[0]
        current = struct.unpack("<I",compiler.read(int(ref["source"],0),4))[0] if compiler else word
        assert row["file_offset"] == offset and row["word"] == word and row["consistent"]
        assert row["compiler_word"] == current
        assert row["active"] == (row["context"] != "emission" or emissions[row["source"]]["enabled"] == "true")
        assert row["future"] == (row["context"] == "member")
        if ref["state"] == "rejected":
            assert row["status"] == "numeric" and row["before"] is None and row["after"] is None and not row["weak"]
            continue
        projection, ordinary = weak_decision(ref, row["context"], row["source"])
        assert row["projection"] == projection and row["ordinary"] == ordinary
        declaration = details[projection]["declaration"] if projection else ""
        assert row["declaration"] == declaration and row["weak"] == bool(projection)
        if projection:
            d = details[declaration]
            assert (row["weak_name"], row["search"]) == (d["name"], d["search"])
            before = native(evidence[declaration]["entity"], details[projection]["addend"])
        else:
            assert row["weak_name"] == "" and row["search"] == 0
            choice = next((c for c in choices if c["reference"] == ref["id"] and
                           (c["context"], c["source"]) == (row["context"], row["source"])), None)
            before = native(ref["target"], int(ref["addend"], 0))
            if choice:
                old_destination = before["anchor"] + before["addend"]
                before = native(choice["target_member"])
                before["addend"] = old_destination - before["anchor"]
            assert row["choice"] == (choice["id"] if choice else "")
        assert row["before"] == before
        def destination(value):
            return (int(ref["source"],0)+4+struct.unpack("<i",struct.pack("<I",value))[0]
                    if ref["kind"] == "rel32" else value-base)
        assert destination(current) == before["anchor"] + before["addend"]
        if ref["observed_target"]:
            assert destination(word) == int(ref["observed_target"],0)
        expected_after = route(before, bool(projection), ref["id"], declaration)
        assert row["after"] == expected_after, (directory.name, ref["id"], row["after"], expected_after)
        assert row["status"] == ("preserved" if expected_after == before else "redirected")
        if projection:
            assert expected_after["addend"] == before["addend"]
            # Strong replacement of the weak primary must retain its addend.
            assert 0x9000 + expected_after["addend"] == 0x9000 + before["addend"]

    assert {r["id"] for r in report["declarations"]} == set(declarations)
    for row in report["declarations"]:
        before = native(evidence[row["id"]]["entity"])
        after = route(before, True, declaration=row["id"])
        assert row["before"] == before and row["after"] == after
        assert row["status"] == ("preserved" if before == after else "redirected")
    if per_unit:
        assert set(report["retained_roles"]) == set(roles)


def run(command, success=True):
    result = subprocess.run([str(c) for c in command], capture_output=True,
                            text=True, encoding="utf-8", timeout=240)
    assert (result.returncode == 0) == success, (result.returncode, result.stdout, result.stderr)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    controls = gates = 0
    with tempfile.TemporaryDirectory(prefix="diffzilla-routing-") as parent:
        root = Path(parent) / "case"
        run([args.driver.resolve(), "--work-dir", root])
        for directory in sorted(root.iterdir()):
            report = json.loads((directory / "routing.json").read_text(encoding="utf-8"))
            verify(directory, report)
            variants = []
            bad = copy.deepcopy(report)
            bad["references"].pop()
            variants.append(bad)
            bad = copy.deepcopy(report)
            bad["references"][0]["active"] = not bad["references"][0]["active"]
            variants.append(bad)
            bad = copy.deepcopy(report)
            chosen = next(row for row in bad["references"] if row["after"])
            chosen["after"]["addend"] += 1
            variants.append(bad)
            for bad in variants:
                try:
                    verify(directory, bad)
                except AssertionError:
                    controls += 1
                else:
                    raise AssertionError("Contradictory routing trace accepted")
            before = {p.relative_to(directory / "project"): p.read_bytes()
                      for p in (directory / "project").rglob("*") if p.is_file()}
            for mode in ("physical", "unfolded"):
                out = directory / ("export-" + mode)
                result = subprocess.run([str(c) for c in (args.cli.resolve(), "export", directory / "project", "--image",
                                         directory / "original.exe", "--all", "--mode", mode, "--out", out)],
                                        capture_output=True, text=True, encoding="utf-8", timeout=240)
                # A recorded group never stops an export (Model D, D25); a post-link proof it lacks still does.
                if "post-link-proof-basis" in result.stdout + result.stderr:
                    assert result.returncode not in (0, 3) and not out.exists(), (result.returncode, result.stdout)
                else:
                    assert result.returncode in (0, 3) and (out / "export.toml").exists(), (result.returncode,
                                                                                             result.stdout, result.stderr)
                gates += 1
            after = {p.relative_to(directory / "project"): p.read_bytes()
                     for p in (directory / "project").rglob("*") if p.is_file()}
            assert before == after
    assert controls == 48 and gates == 32
    print(f"Scoped routing: 16 native/PE reconstructions, {controls} contradictions and {gates} output gates passed")


if __name__ == "__main__":
    main()
