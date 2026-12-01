"""Check independent replica dependency proofs against saved native inputs.

Native drivers generate fixtures and expected digests only. The verifier reads
the saved mapping and original image; generated images are never executed.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from verify_replicated_data import Budget, DataReplay, Native, check_stored_data, load_image, num, object_record, real_bytes, strict_json
from verify_export import Pe

OBJECTS = ("single", "per-unit", "bss", "partial", "signed", "char", "real", "legacy-real", "unused",
           "alias", "alias-signed", "alias-outside", "alias-real", "alias-bss", "alias-partial",
           "alias-unused", "per-unit-alias", "alias-coalesced", "alias-coalesced-bss",
           "alias-coalesced-nohome", "alias-coalesced-real", "alias-root", "alias-root-real",
           "alias-coalesced-home-last")
WEAK = ("alias", "unused", "direct", "bss", "coalesced", "root", "search3", "context-member",
        "context-emission", "context-ordinary", "context-disabled", "context-override")


def refuse(call, message=None):
    try:
        call()
    except (ValueError, KeyError, UnicodeError):
        return
    raise AssertionError(message or "Contradictory input was accepted")


def run(command, expected=0):
    result = subprocess.run(list(map(str, command)), capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=180)
    assert result.returncode == expected, (command, result.returncode, result.stdout, result.stderr)
    return result


def snapshot(root):
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob("*") if p.is_file()}


def fresh(model):
    result = copy.deepcopy(model)
    result.budget = Budget()
    return result


def evidence(model, identity, key, value):
    row = model.tables["evidence"][identity]
    detail = json.loads(row["detail"])
    detail[key] = value
    row["detail"] = json.dumps(detail, ensure_ascii=False, separators=(",", ":"))
    for path, header, rows in model.documents:
        if path.startswith("evidence/"):
            for cells in rows:
                if cells[0] == identity:
                    cells[header.index("detail")] = row["detail"]


def source_label(model, identity, label, column="label"):
    model.tables["sources"][identity][column] = label
    for path, header, rows in model.documents:
        if path == "sources.csv":
            for cells in rows:
                if cells[0] == identity:
                    cells[header.index(column)] = label


def replay(model, image):
    return DataReplay(model, image, "group")


def dependency_controls(raw, symbolic, saved, alias):
    count = 0
    m, image = raw
    base = replay(fresh(m), image)
    expected = base.digest
    # Generation 2 leaves out names; generation 1, which older records store, frames them.
    for rename in (lambda x: x.manifest.update(name="Changed project"),
                   lambda x: x.tables["symbols"]["a"].update(name="_different")):
        edited = fresh(m)
        rename(edited)
        renamed = replay(edited, image)
        assert renamed.digest == expected and renamed.digest_v1 != base.digest_v1
        count += 1
    unrelated_owner = fresh(m)
    unrelated_owner.tables["contribs"]["far"] = dict(unrelated_owner.tables["contribs"]["data-b"],
        id="far", rva="0x7000", size="0x4")
    far = replay(unrelated_owner, image)
    assert far.digest == expected and far.digest_v1 != base.digest_v1
    count += 1
    changes = (
        lambda x: x.manifest.update(toolchain={"compiler": "msvc6"}),
        lambda x: x.manifest["required_features"].update(toolchain=1),
        lambda x: x.tables["symbols"]["entry"].update(size="0x5"),
        lambda x: x.tables["contribs"]["data-b"].update(size="0x11"),
        lambda x: x.tables["relocs"]["incoming"].update(addend="-1"),
        lambda x: x.tables["relocs"]["incoming"].update(_line=99),
        lambda x: x.tables["relocs"]["incoming"].update(state="rejected"),
        lambda x: x.tables["relocs"]["incoming"].update(observed_target="0x2002"),
    )
    for change in changes:
        edited = fresh(m)
        change(edited)
        changed = replay(edited, image)
        assert changed.digest != expected and changed.digest_v1 != base.digest_v1
        count += 1
    typed = fresh(m)
    typed.tables["symbols"]["a"]["type"] = "opaque"
    typed.types["opaque"] = {"name": "Opaque", "size": 8, "alignment": 4, "bundle": "types/layout.toml"}
    first = replay(fresh(typed), image).digest
    typed.types["opaque"]["alignment"] = 8
    assert replay(typed, image).digest != first
    count += 1
    unrelated = fresh(m)
    unrelated.tables["symbols"]["unrelated"] = dict(unrelated.tables["symbols"]["a"],
        id="unrelated", name="_Unrelated", rva="0x2080", size="0x4")
    assert replay(unrelated, image).digest == expected
    count += 1
    marker = fresh(m)
    evidence(marker, "group", "verification_digest", "a"*64)
    assert replay(marker, image).digest == expected
    count += 1
    shuffled = fresh(m)
    shuffled.tables = {k: dict(reversed(list(v.items()))) for k, v in shuffled.tables.items()}
    shuffled.documents.reverse()
    for _, _, rows in shuffled.documents:
        rows.reverse()
    assert replay(shuffled, image).digest == expected
    count += 1
    s, simage = symbolic
    sfirst = replay(fresh(s), simage).digest
    moved = fresh(s)
    moved.tables["relocs"]["self-a"]["target"] = "b"
    assert replay(moved, simage).digest != sfirst
    count += 1
    am, ai = alias
    ar = replay(fresh(am), ai)
    assert ar.aliases
    for column, value in (("name", "_OtherAlias"), ("rva", "0x2001")):
        edit = fresh(am)
        edit.tables["symbols"][ar.aliases[0][0]["id"]][column] = value
        result = replay(edit, ai)
        assert result.digest_v1 != ar.digest_v1 and (result.digest == ar.digest) == (column == "name")
        count += 1
    sm, si = saved
    sr = replay(fresh(sm), si)
    detail = check_stored_data(sr)
    review = next(row for row in sm.tables["evidence"].values()
                  if row["kind"] == "replicated-policy-review-v1")
    generated = fresh(sm)
    source_label(generated, review["source"], "Different review receipt label")
    assert replay(fresh(generated), si).digest == sr.digest
    count += 1
    # The same source becomes relevant if native mapping provenance uses it.
    shared = fresh(generated)
    copy_id = replay(fresh(shared), si).copies[0]["symbol"]["id"]
    shared.tables["symbols"][copy_id]["provenance"] = review["source"] + ":1"
    shared_first = replay(fresh(shared), si)
    relabeled = fresh(shared)
    source_label(relabeled, review["source"], "Changed shared source")
    relabeled = replay(relabeled, si)
    assert relabeled.digest_v1 != shared_first.digest_v1 and relabeled.digest == shared_first.digest
    source_label(shared, review["source"], "f"*64, "sha256")
    assert replay(shared, si).digest != shared_first.digest
    count += 1
    forged = fresh(sm)
    evidence(forged, review["id"], "data_digest", "0"*64)
    forged_replay = replay(forged, si)
    assert forged_replay.digest == sr.digest
    refuse(lambda: check_stored_data(forged_replay))
    count += 1
    # A record written by 0.4.1 and earlier stores the first generation, which still verifies.
    first = fresh(sm)
    evidence(first, review["id"], "data_digest", sr.digest_v1)
    first_replay = replay(first, si)
    check_stored_data(first_replay)
    assert first_replay.stored_generation == 1 and sr.digest_v1 != sr.digest
    count += 1
    bad_image = bytearray(si.data)
    bad_image[-1] ^= 1
    refuse(lambda: replay(fresh(sm), Pe(bytes(bad_image))))
    count += 1
    assert detail["data_digest"] == sr.digest
    return count


def parser_controls(root, source, image):
    count = 0
    for text in ('{"x":1,"x":2}', '{"x":NaN}', "["*10+"0"+"]"*10, '{"x":"\\u0001"}'):
        refuse(lambda text=text: strict_json(text))
        count += 1
    for version in (True, 1.0, 2):
        refuse(lambda version=version: object_record(
            {"id": "bad", "detail": json.dumps({"version": version})}, ("version",)))
        count += 1
    for value in ([], {}, 1.5, True, 1):
        refuse(lambda value=value: object_record(
            {"id": "bad", "detail": json.dumps({"version": 1, "label": value})}, ("version","label")))
        count += 1
    for value in (True, 1, "1.0", "0x", "-0x10000000000000000", "1"*33):
        refuse(lambda value=value: num(value))
        count += 1
    for value in (True, -1, 1.0):
        refuse(lambda value=value: Budget(visits=value))
        count += 1
    for operation in ("step", "retain"):
        for value in (-1, True, 1.0):
            refuse(lambda operation=operation, value=value: getattr(Budget(), operation)(value))
            count += 1
    budget = Budget()
    baseline = DataReplay(Native(source, budget), image, "group").digest
    used_work = 4000000-budget.work_left
    used_bytes = 512*1024*1024-budget.bytes_left
    assert DataReplay(Native(source, Budget(used_work, used_bytes)), image, "group").digest == baseline
    for work, size in ((used_work-1, used_bytes), (used_work, used_bytes-1), (0, used_bytes)):
        refuse(lambda work=work,size=size: DataReplay(Native(source, Budget(work, size)), image, "group"))
        count += 1
    class ExpensiveImage:
        data, base, size = image.data, image.base, image.size
        sections = range(900)
        def file_offset(self, source, width):
            raise AssertionError("Unadmitted PE section scan")
    refuse(lambda: DataReplay(Native(source, Budget(visits=1500)), ExpensiveImage(), "group"))
    count += 1
    empty = root/"empty.exe"
    empty.write_bytes(b"")
    refuse(lambda: load_image(empty, Pe))
    count += 1
    nested = root/"nested-toml"
    shutil.copytree(source,nested)
    (nested/"types").mkdir(exist_ok=True)
    (nested/"types"/"nested.toml").write_text("x="+"["*20+"0"+"]"*20,encoding="utf-8")
    refuse(lambda: Native(nested))
    count += 1
    bad = Native(source)
    bad.tables["relocs"]["incoming"]["kind"] = "unsupported"
    refuse(lambda: DataReplay(bad,image,"group"))
    count += 1
    settings = root / "settings"
    shutil.copytree(source, settings)
    (settings/"diff.toml").write_text('schema_version = 1\n', encoding="utf-8")
    (settings/"diff").mkdir()
    (settings/"diff"/"pairs.csv").write_text("Not mapping metadata\n", encoding="utf-8")
    before = snapshot(settings)
    assert DataReplay(Native(settings), image, "group").digest == baseline
    assert snapshot(settings) == before
    count += 1
    huge = root / "oversize"
    shutil.copytree(source, huge)
    (huge/"sources.csv").write_bytes(b"x"*(512*1024+1))
    refuse(lambda: Native(huge))
    count += 1
    line = root / "long-line"
    shutil.copytree(source, line)
    (line/"sources.csv").write_bytes(b"x"*4097+b"\n")
    refuse(lambda: Native(line))
    count += 1
    malformed = root / "malformed-csv"
    shutil.copytree(source, malformed)
    (malformed/"sources.csv").write_text('id,label,sha256,records\n"unterminated',encoding="utf-8")
    refuse(lambda: Native(malformed))
    count += 1
    for name, expected in (
        ("__real@3fa00000", bytes.fromhex("0000a03f")),
        ("__real@3ff4000000000000", bytes.fromhex("000000000000f43f")),
        ("__real@4@3fffa000000000000000", bytes.fromhex("0000a03f")),
        ("__real@8@3fffa000000000000000", bytes.fromhex("000000000000f43f")),
        ("__real@80000000", bytes.fromhex("00000080")),
        ("__real@4@80000000000000000000", bytes.fromhex("00000080")),
        ("NamedFloat", None), ("__real@unrelated", None),
        ("__real@4@7fff8000000000000000", None)):
        assert real_bytes(name) == expected, name
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("review", "objects", "weak", "adoption"):
        parser.add_argument("--"+key, type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-independent-replica-data-") as directory:
        root = Path(directory)
        for key in ("review", "objects", "weak", "adoption"):
            run([getattr(args, key).resolve(), "--work-dir", root/key])
        before = snapshot(root)
        raw = []
        captures = 0
        for case in ("raw", "symbolic"):
            p = root/"review"/case
            m, image = Native(p/"project"), Pe((p/"original.exe").read_bytes())
            result = replay(m, image)
            expected = json.loads((p/"review.json").read_text(encoding="utf-8"))
            assert result.digest == expected["digest"]
            assert {f["row"]["id"] for f in result.fields} == {f["id"] for f in expected["fields"]}
            assert {s["id"] for s,_ in result.aliases} == {s["symbol"]["id"] for s in expected["aliases"]}
            raw.append((m, image))
            captures += 1
        saved = {}
        for family, names in (("objects", OBJECTS), ("weak", WEAK)):
            for case in names:
                p = root/family/case
                m, image = Native(p), Pe((p/"original.exe").read_bytes())
                check_stored_data(replay(m, image))
                saved[(family,case)] = (m,image)
                captures += 1
        for case in ("project", "no-home", "native", "aliases"):
            m = Native(root/"adoption"/case)
            image = Pe((root/"adoption"/(case+".exe")).read_bytes())
            check_stored_data(replay(m,image))
            captures += 1
        assert snapshot(root) == before, "Independent replay changed its inputs"
        controls = dependency_controls(*raw, saved[("objects","single")], saved[("objects","alias")])
        controls += parser_controls(root, root/"review"/"raw"/"project", raw[0][1])
        # CLI is a data-component report, never an approval of lifecycle or policy.
        tool = Path(__file__).resolve().parents[1]/"tools"/"verify_replicated_data.py"
        p = root/"objects"/"single"
        result = run([sys.executable, "-B", tool, "--project", p, "--image", p/"original.exe",
                      "--group", "group", "--check-stored"])
        report = json.loads(result.stdout)
        assert report["stored_data_current"] and not report["lifecycle_checked"] and not report["policy_checked"]
        assert captures == 42, captures
    print(f"Independent replica data: {captures} reconstructed dependency digests, {controls} mutation/admission controls passed")


if __name__ == "__main__":
    main()
