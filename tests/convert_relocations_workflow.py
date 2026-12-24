"""Explicit conversion of synthetic legacy relocations through the real CLI."""
import argparse
import hashlib
import re
import subprocess
import tempfile
import tomllib
from pathlib import Path

from native_workflow import source_image, project_fixture, read_rows, write_csv, HEADERS, RELOC_FILE, snapshot, derived_id
import project_format
from verify_replicated_data import toml_record


def run(cli, *args):
    return subprocess.run([str(cli), *map(str, args)], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=60)


def workflow(cli, parent):
    parent.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="convert-relocations-", dir=parent))
    image = root / "original.exe"
    image.write_bytes(source_image())
    project = root / "project"
    project_fixture(project, source_image())
    rows = [[row[key] for key in HEADERS["relocs"]] for row in read_rows(project / RELOC_FILE)]
    scanner = derived_id(hashlib.sha256(source_image()).hexdigest(), "source", "scan")
    rows[0][7] = "unresolved"
    rows[0][8] = scanner + ":1"
    write_csv(project / RELOC_FILE, HEADERS["relocs"], rows)
    write_csv(project / "relocs/00002000-00003000.csv", HEADERS["relocs"], [
        ["legacy-data", "c-array", "0x2000", "dir32", "s-array", "0", "0x2000", "unresolved", scanner + ":2"],
        ["legacy-ownerless", "", "0x2048", "dir32", "", "0", "", "unresolved", scanner + ":3"],
        ["manual", "c-array", "0x2008", "dir32", "", "0", "", "unresolved", ""],
        ["flagged-decision", "c-array", "0x200c", "dir32", "gone", "0", "", "unresolved", scanner + ":4"],
        ["accepted-dangling", "c-array", "0x2010", "dir32", "gone", "0", "", "accepted", ""],
    ])
    write_csv(project / "sources.csv", HEADERS["sources"], [[scanner, "Synthetic scan", hashlib.sha256(source_image()).hexdigest(), "4"]])
    write_csv(project / "evidence/idrange-00000000-100000000.csv", HEADERS["evidence"], [
        ["proof-data", "scan", "legacy-data", scanner, "2", "Synthetic data word"],
        ["proof-ownerless", "scan", "legacy-ownerless", scanner, "3", "Synthetic ownerless word"],
    ])
    project_format.relist(project)
    before = snapshot(project)
    opened = run(cli, "inspect", project)
    assert opened.returncode == 0, opened.stderr
    digest = next(line.removeprefix("Mapping snapshot ") for line in opened.stdout.splitlines()
                  if line.startswith("Mapping snapshot "))
    request = root / "edit.toml"
    request.write_text('schema_version=1\ndescription="Synthetic edit"\nbase_digest="' + digest
                       + '"\n[[edit]]\nop="symbol"\nid="s-entry"\ndisplay_name="Reviewed"\n', encoding="utf-8", newline="\n")
    refusal = "This project has 5 undecided relocations from an older version. Convert them first: diffzilla convert-relocations PROJECT"
    for args in [
        ["edit", project, "--changes", request],
        ["edit", project, "--changes", request, "--preview"],
        ["scan", project, "--image", image, "--module", "module-main", "--preview"],
        ["rebind", project, "--reloc", "r-external", "--to", "s-array"],
        ["set-compiler", project, "--compiler", "msvc6"],
        ["repack", project, "--out", root / "repacked"],
        ["recover", project],
        ["fold-verify", project, "--image", image, "--group", "synthetic-fold", "--expected-digest", "0" * 64],
        ["export", project, "--image", image, "--module", "module-main", "--out", root / "exported"],
    ]:
        result = run(cli, *args)
        assert result.returncode != 0 and "Error: " + refusal in result.stderr, (args, result.stdout, result.stderr)
        assert snapshot(project) == before, "Refused write changed the mapping"
    assert "convert-relocations" in opened.stderr, "Opening an old project did not report the conversion"
    preview = run(cli, "convert-relocations", project, "--preview")
    assert preview.returncode == 0 and all(text in preview.stdout for text in
        ("1 scanner proposals in code", "1 scanner proposals in data", "1 scanner proposals without an owner",
         "1 hand-added undecided", "1 previously flagged", "2 existing relocations without targets", "Preview only")), (preview.stdout, preview.stderr)
    assert snapshot(project) == before, "Conversion preview saved the mapping"
    converted = run(cli, "convert-relocations", project)
    assert converted.returncode == 0, (converted.stdout, converted.stderr)
    assert project_format.read_manifest(project).get("relocation_targets_version") == 1
    receipt = next(line.removeprefix("Saved change ") for line in converted.stdout.splitlines()
                   if line.startswith("Saved change "))
    references = list(project_format.family_rows(project, "relocs"))
    assert not any(row["state"] == "unresolved" for row in references)
    assert next(row for row in references if row["id"] == "r-external")["state"] == "accepted"
    assert not any(row["id"] in ("legacy-data", "legacy-ownerless") for row in references)
    for identity in ("manual", "flagged-decision", "accepted-dangling"):
        record = next(row for row in references if row["id"] == identity)
        assert record["state"] == "accepted"
        if identity != "manual":
            assert record["target"] == "gone"
    assert not list(project_format.family_rows(project, "evidence")), "Removed scan evidence was retained"
    manifest = project / "project.toml"
    marked = manifest.read_bytes()
    for invalid in (b"2", b"true", b'"1"'):
        manifest.write_bytes(marked.replace(b"relocation_targets_version = 1", b"relocation_targets_version = " + invalid))
        for parse in (lambda: project_format.read_manifest(project),
                      lambda: toml_record("project", tomllib.loads(manifest.read_text(encoding="utf-8")))):
            try:
                parse()
            except ValueError as error:
                assert "unsupported relocation_targets_version" in str(error), error
            else:
                raise AssertionError(f"Manifest reader accepted invalid relocation version: {invalid!r}")
        if invalid == b"2":
            too_new = run(cli, "inspect", project)
            assert too_new.returncode == 1 and too_new.stderr.strip() == (
                "Error: project.toml: Relocations without targets need a newer diffzilla"
            ), (too_new.stdout, too_new.stderr)
    manifest.write_bytes(marked)
    toml_record("project", project_format.read_manifest(project))
    undone = run(cli, "undo", project, "--change", receipt)
    assert undone.returncode == 0 and snapshot(project) == before, (undone.stdout, undone.stderr)
    assert "convert-relocations" in run(cli, "edit", project, "--changes", request).stderr
    # A hand-added field outside every allocation must have an explicit repair path.
    write_csv(project / "relocs/00002000-00003000.csv", HEADERS["relocs"], [
        [row[key] for key in HEADERS["relocs"]] for row in read_rows(project / "relocs/00002000-00003000.csv")
    ] + [["manual-orphan", "", "0x2050", "dir32", "", "0", "", "unresolved", ""],
         ["manual-peer", "", "0x2054", "dir32", "", "0", "", "unresolved", ""]])
    project_format.relist(project)
    blocked = snapshot(project)
    for preview_only in (True, False):
        result = run(cli, "convert-relocations", project, *(["--preview"] if preview_only else []))
        assert result.returncode != 0 and "manual-orphan" in result.stderr, (result.stdout, result.stderr)
        assert "diffzilla edit PROJECT --changes REQUEST.toml" in result.stderr, result.stderr
        assert 'id = ["manual-orphan", "manual-peer"]' in result.stderr and 'state = "rejected"' in result.stderr, result.stderr
        assert "2 relocations" in result.stderr, result.stderr
        assert snapshot(project) == blocked, "Failed conversion changed the mapping"
    # The refusal supplies a complete request that the user can run as printed.
    recipe = "schema_version = 1\n" + result.stderr.split("schema_version = 1\n", 1)[1].split("\nRun ", 1)[0] + "\n"
    request.write_text(recipe, encoding="utf-8", newline="\n")
    preview = run(cli, "edit", project, "--changes", request, "--preview")
    assert preview.returncode == 0 and snapshot(project) == blocked, (preview.stdout, preview.stderr)
    opened = run(cli, "inspect", project)
    digest = next(line.removeprefix("Mapping snapshot ") for line in opened.stdout.splitlines()
                  if line.startswith("Mapping snapshot "))
    header = 'schema_version=1\ndescription="Strike out hand-added fields without owners"\nbase_digest="' + digest + '"\n'
    decide = '[[edit]]\nop="decide"\nid=["manual-orphan","manual-peer","manual-orphan"]\nstate="rejected"\n'
    for invalid in (
        decide + '[[edit]]\nop="symbol"\nid="s-entry"\ndisplay_name="Unreviewed"\n',
        decide.replace('"manual-peer"', '"not-a-record"'),
        decide.replace('"manual-peer"', '"accepted-dangling"'),
        decide.replace('state="rejected"', 'state="accepted"'),
    ):
        request.write_text(header + invalid, encoding="utf-8", newline="\n")
        result = run(cli, "edit", project, "--changes", request)
        assert result.returncode != 0 and "convert-relocations" in result.stderr, (result.stdout, result.stderr)
        assert snapshot(project) == blocked, "Invalid repair partially changed the mapping"
    request.write_text(header + decide, encoding="utf-8", newline="\n")
    preview = run(cli, "edit", project, "--changes", request, "--preview")
    assert preview.returncode == 0 and snapshot(project) == blocked, (preview.stdout, preview.stderr)
    repair = run(cli, "edit", project, "--changes", request)
    assert repair.returncode == 0, (repair.stdout, repair.stderr)
    repaired = snapshot(project)
    references = list(project_format.family_rows(project, "relocs"))
    for identity in ("manual-orphan", "manual-peer"):
        assert next(row for row in references if row["id"] == identity)["state"] == "rejected"
    converted = run(cli, "convert-relocations", project)
    assert converted.returncode == 0, (converted.stdout, converted.stderr)
    assert not any(row["state"] == "unresolved" for row in project_format.family_rows(project, "relocs"))
    receipt = next(line.removeprefix("Saved change ") for line in converted.stdout.splitlines()
                   if line.startswith("Saved change "))
    undone = run(cli, "undo", project, "--change", receipt)
    assert undone.returncode == 0 and snapshot(project) == repaired, (undone.stdout, undone.stderr)
    print("Legacy opens are unchanged; eight writes refuse; conversion, exact Undo and explicit ownerless repairs pass.")


def with_claim(cli, parent):
    root = Path(tempfile.mkdtemp(prefix="convert-claimed-", dir=parent))
    image = root / "original.exe"
    image.write_bytes(source_image())
    project = root / "project"
    project_fixture(project, source_image())
    digest = re.search(r"Mapping snapshot ([a-f0-9]+)", run(cli, "inspect", project).stdout)[1]
    request = root / "claim.toml"
    request.write_text(f'schema_version = 1\ndescription = "Claim"\nbase_digest = "{digest}"\n'
                       '[[edit]]\nop = "claim"\nid = "open"\nadd = true\nsection = "l-text"\nstart = 0x1040\nend = 0x1044\n'
                       'content = "zero-bss"\nreason = "Unknown bytes"\n', encoding="utf-8", newline="\n")
    claimed = run(cli, "edit", project, "--changes", request, "--image", image)
    assert claimed.returncode == 0, (claimed.stdout, claimed.stderr)
    rows = [[row[key] for key in HEADERS["relocs"]] for row in read_rows(project / RELOC_FILE)]
    rows[0][7] = "unresolved"
    write_csv(project / RELOC_FILE, HEADERS["relocs"], rows)
    project_format.relist(project)
    before = snapshot(project)
    refused = run(cli, "convert-relocations", project)
    assert refused.returncode == 1 and "requires the verified original image. Give --image EXE." in refused.stderr, (refused.stdout, refused.stderr)
    assert snapshot(project) == before, "A refused conversion changed the mapping"
    converted = run(cli, "convert-relocations", project, "--image", image)
    assert converted.returncode == 0 and "Saved change" in converted.stdout, (converted.stdout, converted.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    args = parser.parse_args()
    workflow(args.cli, args.work_dir)
    with_claim(args.cli, args.work_dir)
