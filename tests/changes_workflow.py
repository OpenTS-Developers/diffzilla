"""Exercise grouped native edits, receipts and undo through fresh CLI processes."""
import argparse
import json
import re
import tempfile
from pathlib import Path

from native_workflow import project_fixture, source_image, snapshot, digest_snapshot, invoke, read_rows, RELOC_FILE, MODULE


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def receipt(output):
    match = re.search(r"^Saved change ([0-9a-f]{64})$", output, re.MULTILINE)
    check(match, "CLI did not return a durable change ID")
    return match.group(1)


def request(path, files, edits, description="Group edit"):
    path.write_text('schema_version = 1\ndescription = ' + json.dumps(description)
                    + '\nbase_digest = "' + digest_snapshot(files) + '"\n' + edits,
                    encoding="utf-8", newline="\n")


def scenario(cli, root):
    project = root / "проект"
    image = source_image()
    project_fixture(project, image)
    image_path = root / "source.exe"
    image_path.write_bytes(image)
    original = snapshot(project)
    changes = root / "changes.toml"
    request(changes, original, '''
[[edit]]
op = "contribution"
id = "c-array"
size = 0x50
[[edit]]
op = "contribution"
id = "c-next"
remove = true
[[edit]]
op = "symbol"
id = "s-next"
contribution = "c-array"
[[edit]]
op = "rebind"
id = "r-array-end"
to = "s-array"
[[edit]]
op = "type"
id = "t-array"
size = 0x50
bundle = "types/новые.toml"
''')
    preview = invoke(cli, "edit", project, "--changes", changes, "--preview")
    check("Preview only" in preview and "entity c-array" in preview and "entity s-next" in preview,
          "Preview did not report affected entities")
    check(snapshot(project) == original, "Preview changed canonical files")
    first = receipt(invoke(cli, "edit", project, "--changes", changes))
    edited = snapshot(project)
    check(edited != original, "Group edit did not save")
    check(any(row["id"] == "s-next" and row["contribution"] == "c-array"
              for path in (project / "symbols").glob("*.csv") for row in read_rows(path)), "Grouped owner change was lost")
    reference = next(row for row in read_rows(project / RELOC_FILE) if row["id"] == "r-array-end")
    check(reference["target"] == "s-array" and int(reference["addend"], 0) == 0x40, "Rebind did not preserve one-past intent")
    invoke(cli, "check", project, "--module", MODULE, "--image", image_path)
    output = invoke(cli, "edit", project, "--changes", changes, expected=1)
    check("stale" in output, "Stale request was not diagnosed")
    check(snapshot(project) == edited, "Stale request changed files")
    undo = receipt(invoke(cli, "undo", project, "--change", first))
    check(snapshot(project) == original, "Durable undo did not restore exact original metadata bytes")
    redone = receipt(invoke(cli, "undo", project, "--change", undo))
    check(snapshot(project) == edited, "Reversing undo did not redo the grouped change")
    check(redone == first, "Identical redo did not reuse its content-derived receipt")
    request(changes, edited, '''
[[edit]]
op = "symbol"
id = "s-array"
name = "temporary"
[[edit]]
op = "contribution"
id = "c-text"
module = "missing"
''')
    invoke(cli, "edit", project, "--changes", changes, expected=1)
    check(snapshot(project) == edited, "Invalid grouped edit partially saved")
    request(changes, edited, '''
[[edit]]
op = "symbol"
id = "s-array"
name = "_array"
''')
    check("No changes" in invoke(cli, "edit", project, "--changes", changes), "No-op created a new change")
    check("No recovery needed" in invoke(cli, "recover", project), "Clean project recovery status is wrong")
    second = receipt(invoke(cli, "rebind", project, "--reloc", "r-array-end", "--to", "c-array"))
    invoke(cli, "undo", project, "--change", second)
    check(snapshot(project) == edited, "Narrow row save did not participate in durable undo")
    # A claim in the section of the relocation needs the original, and the message says how to give it.
    request(changes, edited, '''
[[edit]]
op = "claim"
id = "unknown-bytes"
add = true
section = "l-text"
start = 0x1040
end = 0x1044
content = "zero-bss"
reason = "Unknown bytes"
''')
    receipt(invoke(cli, "edit", project, "--changes", changes, "--image", image_path))
    # Without this key, a rebind saves more than the relocation's row, and that edit checks the claims.
    manifest = project / "project.toml"
    marked = manifest.read_bytes()
    manifest.write_bytes(marked.replace(b"relocation_targets_version = 1\n", b""))
    check(manifest.read_bytes() != marked, "The fixture has no version of its relocation targets")
    claimed = snapshot(project)
    rebind = ("rebind", project, "--reloc", "r-array-end", "--to", "c-array")
    refused = invoke(cli, *rebind, expected=1)
    check("requires the verified original image. Give --image EXE." in refused, "The refusal does not say how to give the original")
    check(snapshot(project) == claimed, "A refused rebind changed files")
    receipt(invoke(cli, *rebind, "--image", image_path))
    check(snapshot(project) != claimed, "A rebind with the original did not save")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    args = parser.parse_args()
    args.work_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="grouped-workflow-", dir=args.work_dir.resolve()) as directory:
        scenario(args.cli.resolve(), Path(directory))
    print("Grouped CLI preview/save/reopen/undo/redo/stale/rebind checks passed. No image was executed.")


if __name__ == "__main__":
    main()
