"""Exercise a vftable whose first owned byte precedes its COFF linkage."""
import argparse
import csv
import json
import re
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import common_symbols_workflow as common
from support.synthetic_fixture import image_bytes

VERIFIER = None


def object_bytes(target=b"??_R4A", lead=True, rival=False, offset=0):
    count = 5 if rival else 4
    raw = bytes.fromhex("78563412")
    if lead:
        raw = b"\0" * 4 + raw
    relocs = struct.pack("<IIH", offset, 3, 6) if lead else b""
    symbols_at = 60 + len(raw) + len(relocs)
    flags = 0x40301040 if lead else 0x40300040
    obj = struct.pack("<HHIIIHH", 0x14C, 1, 0, symbols_at, count, 0, 0)
    obj += struct.pack("<8sIIIIIIHHI", b".rdata", 0, 0, len(raw), 60,
                       60 + len(raw) if lead else 0, 0, int(lead), 0, flags)
    obj += raw + relocs
    obj += struct.pack("<8sIhHBB", b".rdata", 0, 1, 0, 3, 1)
    obj += struct.pack("<IHHIhB3x", len(raw), int(lead), 0, 0, 0, 2 if lead else 0)
    obj += struct.pack("<8sIhHBB", b"??_7A", 4 if lead else 0, 1, 0, 2, 0)
    obj += struct.pack("<8sIhHBB", target, 0, 0, 0, 2, 0)
    if rival:
        obj += struct.pack("<8sIhHBB", b"_other", 0, 1, 0, 2, 0)
    return obj + struct.pack("<I", 4)


def retail(highlow=True, stripped=False):
    """The synthetic image with ??_7A at 0x3044 and its locator word at 0x3040."""
    contents = bytearray(image_bytes())
    if highlow:
        existing = struct.unpack_from("<I", contents, 0x98 + 96 + 5 * 8 + 4)[0]
        struct.pack_into("<IIHH", contents, 0xE00 + existing, 0x3000, 12, 0x3040, 0)
        struct.pack_into("<I", contents, 0x98 + 96 + 5 * 8 + 4, existing + 12)
    if stripped:
        # IMAGE_FILE_RELOCS_STRIPPED: no HIGHLOW can be required.
        characteristics = struct.unpack_from("<H", contents, 0x80 + 22)[0]
        struct.pack_into("<H", contents, 0x80 + 22, characteristics | 1)
    struct.pack_into("<III", contents, 0xA40, 0x403060, 0x12345678, 0)
    struct.pack_into("<I", contents, 0xA60, 0xAABBCCDD)
    return bytes(contents)


class Case:
    def __init__(self, cli, root, name, contents):
        self.cli, self.root = cli, root / name
        self.root.mkdir()
        self.image = self.root / "retail.exe"
        self.image.write_bytes(contents)
        self.project = self.root / "project"
        self.run("new", self.project, "--image", self.image, "--name", "Vftable")
        with (self.project / "sections.csv").open(encoding="utf-8", newline="") as stream:
            section = next(row["id"] for row in csv.DictReader(stream) if row["name"] == ".rdata")
        self.edit(dict(op="module", id="module", add=True, name="Example", object_path="table.obj"),
                  dict(op="contribution", id="table-owner", add=True, module="module", section=section,
                       rva=0x3040, size=8, kind="rodata", comdat=True),
                  dict(op="contribution", id="locator-owner", add=True, module="module", section=section,
                       rva=0x3060, size=4, kind="rodata"),
                  dict(op="symbol", id="vft", add=True, name="??_7A", kind="data",
                       contribution="table-owner", rva=0x3044, size=4, binding="external"),
                  dict(op="symbol", id="locator", add=True, name="??_R4A", kind="data",
                       contribution="locator-owner", rva=0x3060, size=4, binding="external"))
        self.manifest = self.project / "project.toml"

    def call(self, *args):
        return subprocess.run([str(self.cli), *map(str, args)], capture_output=True, text=True,
                              encoding="utf-8", timeout=60)

    def run(self, *args, ok=True):
        done = self.call(*args)
        assert (done.returncode == 0) == ok, (args, done.stdout, done.stderr)
        return done.stdout if ok else done.stderr

    def edit(self, *operations, ok=True):
        digest = re.search(r"Mapping snapshot ([a-f0-9]+)", self.run("inspect", self.project))[1]
        lines = ["schema_version = 1", 'description = "Review symbols"', f'base_digest = "{digest}"']
        for op in operations:
            lines.extend(("", "[[edit]]", *(f"{key} = {json.dumps(value)}" for key, value in op.items())))
        request = self.root / "edit.toml"
        request.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        return self.run("edit", self.project, "--changes", request, "--image", self.image, ok=ok)

    def preview(self, *objects):
        return json.loads(self.run("symbol-leads", self.project, "--image", self.image, *objects, "--preview"))

    def apply(self, proposal, ok=True):
        plan = self.root / "reviewed.json"
        plan.write_text(json.dumps(proposal), encoding="utf-8")
        return self.run("symbol-leads", self.project, "--image", self.image, "--apply", "--plan", plan, ok=ok)

    def coverage(self):
        result = json.loads(self.run("coverage", self.project, "--image", self.image, "--json"))
        return next(row["bytes"]["symbol"] for row in result["sections"] if row["section"] == ".rdata")


def relocated_image_with_witness(cli, root):
    case = Case(cli, root, "relocated", retail())
    project, manifest = case.project, case.manifest
    assert "symbol_lead_version" not in manifest.read_text(encoding="utf-8")
    original = case.root / "table.obj"
    original.write_bytes(object_bytes())
    initial = case.coverage()
    proposal = case.preview("--objects", case.root)
    assert (proposal["candidates"], proposal["witnessed"], proposal["blocked"]) == (1, 1, {})
    assert proposal["image_relocations"] == "present"
    assert proposal["rows"][0]["witness"]["offset"] == 0
    proposal["selected"] = proposal["rows"]
    original.write_bytes(object_bytes(target=b"??_R4B"))
    problem = case.apply(proposal, ok=False)
    assert "stale" in problem, problem
    original.write_bytes(object_bytes())
    case.apply(proposal)
    assert case.coverage() == initial + 4
    assert case.preview("--objects", case.root)["already_recorded"] == 1
    assert "symbol_lead_version = 1" in manifest.read_text(encoding="utf-8")
    shards = list((project / "symbols").glob("*.csv"))
    assert all(path.read_text(encoding="utf-8").splitlines()[0].endswith(",lead") for path in shards)
    problem = case.edit(dict(op="symbol", id="vft", lead=0x3045), ok=False)
    assert "lead" in problem, problem
    assert case.coverage() == initial + 4
    saved = manifest.read_text(encoding="utf-8")
    manifest.write_text(saved.replace("symbol_lead_version = 1", "symbol_lead_version = 2"),
                        encoding="utf-8", newline="\n")
    assert "newer diffzilla" in case.run("inspect", project, ok=False)
    manifest.write_text(saved, encoding="utf-8", newline="\n")

    # The leading DIR32 compares with the mapped locator reference, so all eight bytes match.
    compared = json.loads(case.run("diff", project, "--image", case.image, "--symbol", "vft",
                                   "--rebuilt-object", original, "--format", "json"))
    assert (compared["target_bytes"], compared["base_bytes"], compared["strict_percent"]) == (8, 8, 100.0), compared
    # The locator has no rebuilt definition, so the report gate fails; the vftable row is still scored.
    report = json.loads(case.call("diff", project, "--image", case.image, "--all",
                                  "--rebuilt-root", case.root, "--format", "json").stdout)
    rows = [row for row in report["symbols"] if row.get("symbol_id") == "vft"]
    assert rows and (rows[0]["target_rva"], rows[0]["target_bytes"], rows[0]["base_bytes"]) == (0x3040, 8, 8), rows
    assert rows[0]["state"] == "exact" and rows[0]["strict_percent"] == 100.0, rows
    assert rows[0]["data_measures"]["equal_relocation_bytes"] == 4, rows

    package = case.root / "package"
    exported = case.call("export", project, "--image", case.image, "--out", package, "--all",
                         "--rebuilt-root", case.root)
    assert "Exported 1 of 1 modules" in exported.stdout, (exported.stdout, exported.stderr)
    assert "symbol_lead_version = 1" in (package / "export.toml").read_text(encoding="utf-8")
    leads = list(package.rglob("symbol-lead-v1*.csv"))
    assert leads and leads[0].read_text(encoding="utf-8").splitlines()[1].endswith(",0x4"), leads
    verified = subprocess.run([sys.executable, "-B", VERIFIER, "--project", project, "--export", package,
                               "--image", case.image, "--module", "module"], capture_output=True, text=True)
    assert verified.returncode == 0, (verified.stdout, verified.stderr)

    # The verifier takes the leads from the project, so a package that agrees with itself is not enough.
    def value(rows):
        rows[0]["lead"] = "0x8"

    def other_symbol(rows):
        rows[0]["symbol"] = "locator"

    def without_table(copy):
        (copy / "symbol-lead-v1.csv").unlink()
        text = (copy / "export.toml").read_text(encoding="utf-8")
        (copy / "export.toml").write_text(text.replace("symbol_lead_version = 1\n", ""), encoding="utf-8", newline="\n")

    for name, change in (("value", common.table("symbol-lead-v1.csv", value)),
                         ("symbol", common.table("symbol-lead-v1.csv", other_symbol)), ("table", without_table)):
        broken = common.changed(case, package, "bad-lead-" + name, change)
        refused = subprocess.run([sys.executable, "-B", VERIFIER, "--project", project, "--export", broken,
                                  "--image", case.image, "--module", "module"], capture_output=True, text=True)
        assert refused.returncode != 0 and "Symbol leads" in refused.stderr, (name, refused.stdout, refused.stderr)
    packaged = case.call("diff", "-", "--target", f"package:{package}", "--unit", "module", "--symbol", "vft",
                         "--rebuilt-object", original, "--format", "json")
    assert packaged.returncode == 0, (packaged.stdout, packaged.stderr)
    packaged = json.loads(packaged.stdout)
    assert (packaged["target_bytes"], packaged["base_bytes"], packaged["strict_percent"]) == (8, 8, 100.0), packaged

    original.write_bytes(object_bytes(lead=False))
    missing = case.call("diff", project, "--image", case.image, "--symbol", "vft", "--rebuilt-object", original,
                        "--format", "json")
    assert "missing a verified symbol prefix" in missing.stdout + missing.stderr
    case.edit(dict(op="symbol", id="vft", lead=0))
    assert case.coverage() == initial
    assert "symbol_lead_version" not in manifest.read_text(encoding="utf-8")
    assert all(not path.read_text(encoding="utf-8").splitlines()[0].endswith(",lead") for path in shards)


def relocated_image_without_highlow(cli, root):
    case = Case(cli, root, "unrelocated-slot", retail(highlow=False))
    (case.root / "table.obj").write_bytes(object_bytes())
    proposal = case.preview("--objects", case.root)
    assert proposal["candidates"] == 1 and proposal["witnessed"] == 1, proposal
    assert proposal["blocked"] == {"missing-image-relocation": 1}, proposal
    assert proposal["rows"][0]["operations"] == []
    proposal["selected"] = proposal["rows"]
    assert "blocked" in case.apply(proposal, ok=False)


def stripped_image_without_witness(cli, root):
    case = Case(cli, root, "stripped", retail(highlow=False, stripped=True))
    initial = case.coverage()
    proposal = case.preview()
    assert proposal["image_relocations"] == "stripped", proposal
    assert (proposal["candidates"], proposal["witnessed"], proposal["blocked"]) == (1, 0, {}), proposal
    row = proposal["rows"][0]
    assert row["witness"] is None and row["start"] == 0x3040 and row["locator_id"] == "locator", row
    assert [op["op"] for op in row["operations"]] == ["symbol", "relocation"], row
    # An unwitnessed row applies only because it was selected. The preview as it was printed selects nothing.
    for selected in ({}, {"selected": []}):
        refusal = case.apply(proposal | selected, ok=False)
        assert "The plan selects no rows" in refusal and "json" not in refusal, refusal
    proposal["selected"] = [row]
    case.apply(proposal)
    assert case.coverage() == initial + 4


def symbol_places_of_a_watcom_project(cli, root):
    """The verifier takes the named places from the project too, not only from the package."""
    folder = root / "places"
    folder.mkdir()
    case = common.Case(cli, folder)
    case.run("set-compiler", case.project, "--compiler", "watcom10.6")
    # A name without an address can make another one ambiguous, so the package has it too.
    case.edit(dict(op="symbol", id="nowhere", add=True, name="_nowhere", kind="data", binding="external"))
    package = case.export("package")
    case.verify(package)
    places = common.rows(package / "symbol-places-v1.csv")
    assert places[-1]["name"] == "_nowhere" and places[-1]["rva"] == "" and all(row["rva"] for row in places[:-1]), places

    def renamed(rows):
        rows[0]["name"] = "_other"

    def removed(rows):
        rows.pop()

    for name, change in (("renamed", renamed), ("removed", removed)):
        broken = common.changed(case, package, name, common.table("symbol-places-v1.csv", change))
        assert "Symbol places" in case.verify(broken, ok=False), name


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--verifier", type=Path, required=True)
    args = parser.parse_args()
    cli = args.cli.resolve()
    global VERIFIER
    VERIFIER = args.verifier.resolve()
    with tempfile.TemporaryDirectory(prefix="diffzilla-symbol-leads-") as directory:
        root = Path(directory)
        relocated_image_with_witness(cli, root)
        relocated_image_without_highlow(cli, root)
        stripped_image_without_witness(cli, root)
        symbol_places_of_a_watcom_project(cli, root)


if __name__ == "__main__":
    main()
