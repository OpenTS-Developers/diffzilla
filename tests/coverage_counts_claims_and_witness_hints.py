"""Verify annotation coverage and native witness hints without executing the PE."""
import argparse
import csv
import json
from pathlib import Path
import re
import subprocess
import tempfile

from support.synthetic_fixture import image_bytes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    cli = parser.parse_args().cli.resolve()
    with tempfile.TemporaryDirectory(prefix="diffzilla-claim-coverage-") as directory:
        root = Path(directory)
        image = root / "fixture.exe"
        image.write_bytes(image_bytes())
        project = root / "project"

        def run(*args, ok=True):
            done = subprocess.run([str(cli), *map(str, args)], capture_output=True, text=True,
                                  encoding="utf-8", timeout=60)
            assert (done.returncode == 0) == ok, (args, done.stdout, done.stderr)
            return done.stdout if ok else done.stderr

        run("new", project, "--image", image, "--name", "Coverage claims")
        with (project / "sections.csv").open(encoding="utf-8", newline="") as stream:
            section = {row["name"]: row["id"] for row in csv.DictReader(stream)}

        def edit(*operations, ok=True, preview=False, original=True):
            digest = re.search(r"Mapping snapshot ([a-f0-9]+)", run("inspect", project))[1]
            lines = ['schema_version = 1', 'description = "Review coverage"', f'base_digest = "{digest}"']
            for operation in operations:
                lines.extend(("", "[[edit]]", *(f"{key} = {json.dumps(value)}" for key, value in operation.items())))
            request = root / "edit.toml"
            request.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
            args = ["edit", project, "--changes", request]
            if original:
                args.extend(("--image", image))
            if preview:
                args.append("--preview")
            return run(*args, ok=ok)

        def claim(id, name, start, end, content):
            return dict(op="claim", id=id, add=True, section=section[name], start=start, end=end,
                        content=content, reason="Unresolved bytes")

        def grade(id, axis, value, kind="claim", **fields):
            return dict(op="grade", subject_kind=kind, subject=id, axis=axis, grade=value, basis="Reviewed", **fields)

        def coverage(*args):
            return json.loads(run("coverage", project, "--image", image, "--json", *args))

        before = coverage()
        src_hash = "a" * 64
        witness = dict(witness_kind="retained-allocation", witness_key=json.dumps(["allocation", "coff", src_hash, 1]))
        initialized = claim("initialized", ".data", 0x4000, 0x4010, "nonzero-initialized")
        zero = claim("zero", ".data", 0x41F8, 0x4208, "zero-bss")
        bss = claim("bss", ".bss", 0x5050, 0x5060, "zero-bss")

        no_image = edit(zero, ok=False, original=False)
        assert "verified original image" in no_image, no_image
        wrong_content = edit(claim("wrong", ".data", 0x4000, 0x4010, "zero-bss"), ok=False)
        assert "disagree" in wrong_content, wrong_content
        occupied = edit(claim("import", ".idata", 0x2000, 0x2014, "nonzero-initialized"), ok=False)
        assert "PE imports" in occupied, occupied

        edit(dict(op="module", id="module", add=True, name="Sample", object_path="sample.obj"),
             dict(op="source", id="coff", add=True, label="Independent COFF", sha256=src_hash, records=1),
             dict(op="contribution", id="allocation", add=True, module="module", section=section[".data"],
                  rva=0x4000, size=16, kind="data", provenance="coff:1"),
             dict(op="contribution", id="overlap", add=True, module="module", section=section[".data"],
                  rva=0x4040, size=8, kind="data"),
             dict(op="symbol", id="symbol-a", add=True, name="_one", kind="data",
                  contribution="overlap", rva=0x4040, binding="external", size=4),
             dict(op="symbol", id="symbol-b", add=True, name="_two", kind="data",
                  contribution="overlap", rva=0x4040, binding="external", size=4),
             dict(op="symbol", id="descriptor", add=True, name="_descriptor", kind="data",
                  rva=0x2000, binding="external", size=20),
             initialized, zero, bss,
             grade("initialized", "extent", "inferred", **witness),
             grade("initialized", "identity", "inferred"),
             grade("zero", "extent", "attested", witness_kind="rebuilt-object", witness_key="missing.obj"),
             grade("symbol-a", "identity", "attested", kind="symbol"),
             grade("symbol-b", "identity", "inferred", kind="symbol"),
             grade("descriptor", "extent", "inferred", kind="symbol", witness_kind="pe-record",
                   witness_key=json.dumps(["import", 0x2000, 0x2014])))
        ranges = root / "ranges.json"
        after = coverage("--ranges", ranges)
        assert after["schema_version"] == 2
        rows = {row["section"]: row for row in after["sections"]}
        data = rows[".data"]
        assert data["bytes"]["unidentified-initialized"] == 16 and data["bytes"]["unidentified-zero-bss"] == 16
        assert rows[".bss"]["bytes"]["unidentified-zero-bss"] == 16
        assert data["bytes"]["symbol"] == 4
        assert data["grades"]["symbol"]["identity"] == {"attested": 0, "inferred": 0, "ungraded": 4}
        assert data["grades"]["unidentified-initialized"]["identity"]["inferred"] == 16
        assert data["grades"]["unidentified-zero-bss"]["extent"]["attested"] == 16
        assert data["hint_counts"]["extent"] == {"upgrade_available": 1, "witness_lost": 0}
        assert rows[".idata"]["hint_counts"]["extent"]["upgrade_available"] == 1
        assert "upgrade available" not in run("inspect", project, "--symbol", "descriptor")
        assert "upgrade available" in run("inspect", project, "--symbol", "descriptor", "--image", image)
        assert "claim initialized" in run("inspect", project, "--grade", "inferred", "--axis", "identity")
        assert "claim zero" not in run("inspect", project, "--grade", "inferred", "--axis", "identity")
        gap_report = json.loads(ranges.read_text(encoding="utf-8"))
        assert gap_report["schema_version"] == 1
        assert all(not (row["section"] == ".data" and row["start_rva"] < 0x4208 and row["end_rva"] > 0x41F8)
                   for row in gap_report["ranges"])
        assert before["sections"] != after["sections"]
        edit(grade("initialized", "extent", "attested", **witness),
             dict(op="contribution", id="allocation", provenance=""))
        data = next(row for row in coverage()["sections"] if row["section"] == ".data")
        assert data["hint_counts"]["extent"] == {"upgrade_available": 0, "witness_lost": 1}
        assert data["grades"]["unidentified-initialized"]["extent"]["attested"] == 16


if __name__ == "__main__":
    main()
