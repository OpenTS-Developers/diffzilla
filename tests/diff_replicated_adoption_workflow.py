"""Independently reconstruct stored policy choices/provenance and check output gates."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib
import sys as _sys
_sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import project_format  # noqa: E402  (derived schema and features, as the tool reads them)


def family(project, pattern):
    return [row for path in sorted(project.glob(pattern))
            for row in csv.DictReader(io.StringIO(path.read_text(encoding="utf-8")))]


def verify(project, image, expected_policy, expected_pairs, expected_aliases=0):
    manifest = project_format.derived_manifest(project)
    assert manifest["schema_version"] == 3 and manifest["required_features"]["replicated-definitions"] == 1
    evidence = {row["id"]: row for row in family(project, "evidence/*.csv")}
    sources = {row["id"]: row for row in family(project, "sources*.csv")}
    records = [row for row in evidence.values() if row["kind"] == "replicated-policy-review-v1"]
    assert len(records) == 1
    record = records[0]
    detail = json.loads(record["detail"])
    expected_keys = {"version", "home", "policy", "linkage", "image_sha256", "data_digest", "lifecycle_digest",
                     "comparison_digest", "address_identity", "initialization", "destruction", "runtime_scope",
                     "nonhome_initializers", "nonhome_destructors", "nonhome_slots", "suppress_all_initializers"}
    assert set(detail) == expected_keys and detail["version"] == 1 and type(detail["version"]) is int
    assert detail["policy"] == expected_policy
    group = json.loads(evidence[record["entity"]]["detail"])
    assert detail["home"] == group["home"] and detail["linkage"] == group["linkage"]
    assert group["policy"] == detail["policy"] and group["verification_digest"] == ""
    assert detail["image_sha256"] == hashlib.sha256(image.read_bytes()).hexdigest()
    for key in ("image_sha256", "data_digest", "lifecycle_digest", "comparison_digest"):
        assert len(detail[key]) == 64 and all(c in "0123456789abcdef" for c in detail[key])
    for key in ("address_identity", "initialization", "destruction", "runtime_scope", "suppress_all_initializers"):
        assert type(detail[key]) is bool
    roles = {key: json.loads(row["detail"]) for key, row in evidence.items() if row["kind"] == "replicated-role-v1"}
    pairs = [row for row in evidence.values() if row["kind"] == "replicated-policy-pair-v1" and row["entity"] == record["id"]]
    assert len(pairs) == expected_pairs
    by_member = {}
    choices = []
    for row in pairs:
        pair = json.loads(row["detail"])
        assert set(pair) == {"version", "home", "member", "copy"} and pair["version"] == 1
        h, m = roles[pair["home"]], roles[pair["member"]]
        assert h["copy"] == detail["home"] and m["copy"] == pair["copy"] != detail["home"]
        assert h["role"] == m["role"] and h["entity_kind"] == m["entity_kind"]
        assert pair["member"] not in by_member
        by_member[pair["member"]] = pair["home"]
        assert row["source"] == record["source"] and row["record"] == record["record"] == "1"
        choices.append([pair["home"], pair["member"], pair["copy"]])
    for row in pairs:
        pair = json.loads(row["detail"])
        h, m = roles[pair["home"]], roles[pair["member"]]
        assert bool(h["parent"]) == bool(m["parent"])
        if h["parent"]:
            assert by_member[m["parent"]] == h["parent"]
    nonhome = [d for d in roles.values() if d["copy"] != detail["home"]]
    single = expected_policy == "single"
    assert detail["nonhome_initializers"] == (sum(r["role"] == "initializer" for r in nonhome) if single else 0)
    assert detail["nonhome_destructors"] == (sum(r["role"] == "destructor" for r in nonhome) if single else 0)
    assert detail["nonhome_slots"] == (sum(r["role"] == "initializer-slot" for r in nonhome) if single else 0)
    has_home_init = any(r["copy"] == detail["home"] and r["role"] == "initializer" for r in roles.values())
    assert detail["suppress_all_initializers"] == (single and bool(detail["nonhome_initializers"]) and not has_home_init)
    choice = dict(detail)
    choice["group"] = record["entity"]
    choice["pairs"] = sorted(choices)
    aliases = [row for row in evidence.values()
               if row["kind"] == "replicated-policy-alias-v1" and row["entity"] == record["id"]]
    assert len(aliases) == expected_aliases
    alias_choices = []
    for row in aliases:
        alias = json.loads(row["detail"])
        assert set(alias) == {"version", "alias", "copy", "linkage"}
        assert type(alias["version"]) is int and alias["version"] == 1
        assert row["source"] == record["source"] and row["record"] == "1"
        alias_choices.append([alias["alias"], alias["copy"], alias["linkage"]])
    if aliases:
        choice["aliases"] = sorted(alias_choices)
    serialized = json.dumps(choice, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    source = sources[record["source"]]
    assert source["records"] == "1" and source["sha256"] == hashlib.sha256(serialized).hexdigest()
    symbols = {row["id"]: row for row in family(project, "symbols/*.csv")}
    if expected_aliases:
        assert expected_aliases == 2 and {a[0] for a in alias_choices} == {"alias-a", "alias-b"}
        assert symbols["alias-a"]["name"] == "_LocalA" and symbols["alias-b"]["name"] == "_LocalB"
        assert symbols["alias-a"]["binding"] == symbols["alias-b"]["binding"] == "local"
        assert sorted(alias_choices) == [["alias-a", "member-a", "_PlacedA"], ["alias-b", "member-b", "_FinalB"]]
        copies = {row["id"]: row for row in evidence.values() if row["kind"] == "replicated-copy-v1"}
        home = symbols[copies[detail["home"]]["entity"]]
        for native, copy_id, linkage in alias_choices:
            original = symbols[native]
            base = symbols[copies[copy_id]["entity"]]
            delta = int(original["rva"], 0) - int(base["rva"], 0)
            assert delta == 1 and int(original["size"], 0) == 2
            assert 0 <= delta and delta + int(original["size"], 0) <= int(home["size"], 0)
        refs = family(project, "relocs/*.csv")
        assert len(refs) == 1 and refs[0]["target"] == "alias-b" and int(refs[0]["addend"], 0) == 1
        assert int(refs[0]["observed_target"], 0) == 0x2122
        pe = image.read_bytes()
        assert int.from_bytes(pe[0x202:0x206], "little") == 0x402122
    else:
        assert symbols["a"]["name"] == "_payload$S186" and symbols["b"]["name"] == "_payload"
        assert symbols["a"]["binding"] == symbols["b"]["binding"] == "local"
    return evidence


def run(args, success=True, code=None):
    result = subprocess.run(list(map(str, args)), capture_output=True, text=True, encoding="utf-8", timeout=180)
    passed = result.returncode == code if code is not None else (result.returncode == 0) == success
    assert passed, (args, result.returncode, result.stdout, result.stderr)
    return result


def exported(result):
    """Every module exported; bytes no module claims stay out of every object, so the export exits 3."""
    assert result.returncode == 3 and "Not complete:" in result.stdout, (result.returncode, result.stdout)
    assert not re.search(r"^  .*  blocked  ", result.stdout, re.M), result.stdout


def claim_feature(project, version):
    """Store a replicated-definitions claim in project.toml, which revision 2 refuses."""
    path = project / "project.toml"
    text = path.read_text(encoding="utf-8")
    assert "required_features" not in text
    path.write_text(text + "\n[required_features]\nreplicated-definitions = " + version + "\n",
                    encoding="utf-8", newline="\n")


def original_files(project):
    return {p.relative_to(project).as_posix(): p.read_bytes() for p in project.rglob("*")
            if p.is_file() and ".local" not in p.relative_to(project).parts}


def service_retention(executable, root, cli, name="project", symbol_id="a"):
    from service_rpc_workflow import Client, apply, commit, draft_params, symbol
    project = root / ("service-retention-" + name)
    shutil.copytree(root / name, project, ignore=shutil.ignore_patterns(".local"))
    before = original_files(project)
    saved_reviews = {path: data for path, data in before.items()
                     if path.startswith("evidence/") or path == "sources.csv"}
    with Client(executable.resolve(), root) as client:
        opened = client.call("project.open", {"path": str(project), "image": str(root / (name + ".exe"))})
        draft = client.call("draft.begin", {"snapshot": opened["snapshot"]["snapshot"]})
        original = symbol(client, draft_params(draft), symbol_id)
        draft, _ = apply(client, draft, [{"op": "symbol", "id": symbol_id, "display_name": "Reviewed service label"}])
        assert symbol(client, draft_params(draft), symbol_id)["display_name"] == "Reviewed service label"
        draft = client.call("draft.undo", draft_params(draft))
        assert not draft["dirty"] and symbol(client, draft_params(draft), symbol_id) == original
        draft = client.call("draft.redo", draft_params(draft))
        assert symbol(client, draft_params(draft), symbol_id)["display_name"] == "Reviewed service label"
        assert original_files(project) == before, "Dirty service history wrote canonical files"
        result = commit(client, opened["project"], draft, "replicated-policy-retention")
        assert result["status"] == "committed"
    after = original_files(project)
    assert {path: after[path] for path in saved_reviews} == saved_reviews, "Service edit lost review/source records"
    assert before != after
    verify(project, root / (name + ".exe"), "single" if name == "aliases" else "per-unit",
           0 if name == "aliases" else 5, 2 if name == "aliases" else 0)
    run([cli.resolve(), "check", project])
    print("Service policy retention: applied edit, Undo/Redo and explicit commit preserved reviewed knowledge")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--service", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-adoption-") as directory:
        root = Path(directory) / "case"
        run([args.driver.resolve(), "--work-dir", root])
        for name, mode, count in (("project", "per-unit", 5), ("no-home", "single", 0), ("native", "single", 7)):
            project, image = root / name, root / (name + ".exe")
            verify(project, image, mode, count)
            before = original_files(project)
            run([args.cli.resolve(), "check", project])
            for output_mode in ("physical", "unfolded"):
                destination = root / ("export-" + name + "-" + output_mode)
                # Objects keep every copy in its real module, so no policy stops an export (Model D, D25). A policy
                # that can't be applied travels with no package, and the export says why.
                result = run([args.cli.resolve(), "export", project, "--image", image, "--all",
                              "--mode", output_mode, "--out", destination], False, 3)
                exported(result)
                packet = tomllib.loads((destination/"export.toml").read_text(encoding="utf-8"))
                assert packet["format"]=="diffzilla-package" and packet["revision"]==2
                carried = any(destination.glob("replicated-groups-v1*.csv"))
                warned = "Warning: This package has no applied replicated policy" in result.stdout
                assert carried != warned and carried == (name != "native"), (name, result.stdout, result.stderr)
            assert original_files(project) == before, "Read-only checks changed saved review knowledge"
        # The digest of a review has the compiler in it, so another compiler makes the policy stale.
        changed, image = root / "changed-compiler", root / "project.exe"
        shutil.copytree(root / "project", changed, ignore=shutil.ignore_patterns(".local"))
        note = "replicated definitions out of date: 1."
        assert note in run([args.cli.resolve(), "set-compiler", changed, "--compiler", "msvc6"]).stdout
        assert note not in run([args.cli.resolve(), "set-compiler", changed, "--compiler", "msvc6"]).stdout
        assert ": stale" in run([args.cli.resolve(), "replicated", changed, "--image", image, "--all"]).stdout
        run([args.cli.resolve(), "replicated", changed, "--image", image, "--all", "--readopt"])
        assert "No recorded policy is stale" in run([args.cli.resolve(), "replicated", changed, "--image", image, "--all"]).stdout
        verify(root / "aliases", root / "aliases.exe", "single", 0, 2)
        before = original_files(root / "aliases")
        run([args.cli.resolve(), "check", root / "aliases"])
        for output_mode in ("physical", "unfolded"):
            destination = root / ("blocked-aliases-" + output_mode)
            exported(run([args.cli.resolve(), "export", root / "aliases", "--image", root / "aliases.exe", "--all",
                          "--mode", output_mode, "--out", destination], code=3))
            packet = tomllib.loads((destination/"export.toml").read_text(encoding="utf-8"))
            assert packet["format"]=="diffzilla-package" and packet["revision"]==2 and any(destination.glob("replicated-groups-v1*.csv"))
        assert original_files(root / "aliases") == before
        # Closed feature-3 records: no guessed alias identities or silent admission
        # by older readers. Stale well-formed choices remain data, not authority.
        for case in ("downgrade", "unknown-feature", "float-version", "unknown-key", "duplicate", "missing-review"):
            bad = root / ("aliases-" + case)
            shutil.copytree(root / "aliases", bad, ignore=shutil.ignore_patterns(".local"))
            if case in ("downgrade", "unknown-feature"):
                # Features are derived from records; a stored claim of any version is refused.
                claim_feature(bad, "2" if case == "downgrade" else "4")
            else:
                changed = False
                for path in bad.glob("evidence/*.csv"):
                    rows = list(csv.reader(io.StringIO(path.read_text(encoding="utf-8"))))
                    for row in list(rows[1:]):
                        if row[1] != "replicated-policy-alias-v1":
                            continue
                        detail = json.loads(row[5])
                        if case == "float-version":
                            detail["version"] = 1.0
                        elif case == "unknown-key":
                            detail["program"] = "cmd.exe"
                        elif case == "missing-review":
                            row[2] = "absent-review"
                        else:
                            extra = row.copy()
                            extra[0] += "-duplicate"
                            rows.append(extra)
                        row[5] = json.dumps(detail, separators=(",", ":"))
                        changed = True
                    with path.open("w", encoding="utf-8", newline="") as output:
                        csv.writer(output, lineterminator="\n").writerows(rows)
                assert changed
            run([args.cli.resolve(), "check", bad], False)
        if args.service:
            service_retention(args.service, root, args.cli)
            service_retention(args.service, root, args.cli, "aliases", "alias-a")
        # Downgrading storage knowledge and malformed acknowledgement booleans
        # must fail native reload; a stored checksum alone grants no capability.
        for name in ("project", "no-home", "native"):
            for case in ("downgrade", "boolean"):
                bad = root / (name + "-" + case)
                shutil.copytree(root / name, bad, ignore=shutil.ignore_patterns(".local"))
                if case == "downgrade":
                    claim_feature(bad, "1")
                else:
                    changed = False
                    for path in bad.glob("evidence/*.csv"):
                        rows = list(csv.reader(io.StringIO(path.read_text(encoding="utf-8"))))
                        for row in rows[1:]:
                            if row[1] == "replicated-policy-review-v1":
                                detail = json.loads(row[5])
                                detail["runtime_scope"] = 1
                                row[5] = json.dumps(detail, separators=(",", ":"))
                                changed = True
                        with path.open("w", encoding="utf-8", newline="") as output:
                            csv.writer(output, lineterminator="\n").writerows(rows)
                    assert changed
                run([args.cli.resolve(), "check", bad], False)
    print("Policy adoption: 4 independent choice/provenance reconstructions, 12 malformed-storage controls and 8 output-gate refusals passed")


if __name__ == "__main__":
    main()
