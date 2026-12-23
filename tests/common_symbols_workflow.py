"""Mark an allocation as COMMON, export it, and check the package with every independent verifier."""
import argparse
import csv
import io
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

from support.synthetic_fixture import image_bytes

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import verify_export
import verify_replicated_data

COMMONS = "common-symbols-v1.csv"
# COMMON symbols by address, and their sizes. LINK allocates them from the last one in the symbol table to the first.
SYMBOLS = {"zeta": ("_zeta", 0x5010, 8), "alpha": ("_alpha", 0x5018, 4), "mid": ("_mid", 0x5020, 16)}


def retail():
    """The synthetic image, whose helper reads _zeta + 4 and _mid + 8 instead of two .data symbols."""
    image = bytearray(image_bytes())
    struct.pack_into("<I", image, 0x441, 0x405014)
    struct.pack_into("<I", image, 0x447, 0x405028)
    return bytes(image)


class Case:
    def __init__(self, cli, root, image=None):
        self.cli, self.root = cli, root
        self.image, self.project = root / "retail.exe", root / "project"
        self.image.write_bytes(image or retail())
        self.run("new", self.project, "--image", self.image, "--name", "Common")
        with (self.project / "sections.csv").open(encoding="utf-8", newline="") as stream:
            sections = {row["name"]: row["id"] for row in csv.DictReader(stream)}
        self.edit(dict(op="module", id="code", add=True, name="Code", object_path="code.obj"),
                  dict(op="module", id="filler", add=True, name="Filler", object_path="filler.obj"),
                  dict(op="contribution", id="helper-owner", add=True, module="code", section=sections[".text"],
                       rva=0x1040, size=12, kind="code"),
                  dict(op="contribution", id="storage", add=True, module="code", section=sections[".bss"],
                       rva=0x5010, size=0x20, kind="bss"),
                  dict(op="contribution", id="gap", add=True, module="filler", section=sections[".bss"],
                       rva=0x5030, size=0x10, kind="bss"),
                  dict(op="contribution", id="table", add=True, module="filler", section=sections[".data"],
                       rva=0x4040, size=4, kind="data"),
                  dict(op="symbol", id="helper", add=True, name="_helper", kind="function", contribution="helper-owner",
                       rva=0x1040, size=12, binding="external"),
                  *(dict(op="symbol", id=key, add=True, name=name, kind="data", contribution="storage", rva=rva, size=size,
                         binding="external") for key, (name, rva, size) in SYMBOLS.items()),
                  dict(op="relocation", id="use-zeta", add=True, contribution="helper-owner", source=0x1041, kind="dir32",
                       target="zeta", addend=4, observed_target=0x5014, state="accepted"),
                  dict(op="relocation", id="use-mid", add=True, contribution="helper-owner", source=0x1047, kind="dir32",
                       target="mid", addend=8, observed_target=0x5028, state="accepted"))

    def run(self, *args, code=0):
        done = subprocess.run([str(self.cli), *map(str, args)], capture_output=True, text=True, encoding="utf-8", timeout=60)
        assert done.returncode == code, (args, done.returncode, done.stdout, done.stderr)
        return done.stdout + done.stderr

    def edit(self, *operations):
        digest = re.search(r"Mapping snapshot ([a-f0-9]+)", self.run("inspect", self.project))[1]
        lines = ["schema_version = 1", 'description = "Map COMMON symbols"', f'base_digest = "{digest}"']
        for op in operations:
            lines.extend(("", "[[edit]]", *(f"{key} = {json.dumps(value)}" for key, value in op.items())))
        request = self.root / "edit.toml"
        request.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        self.run("edit", self.project, "--changes", request, "--image", self.image)

    def export(self, name):
        package = self.root / name
        # Most of the image has no module, so the status is 3 although every module is exported.
        assert "Exported 2 of 2 modules" in self.run("export", self.project, "--image", self.image, "--out", package, "--all", code=3)
        return package

    def verify(self, package, module="code", ok=True):
        done = subprocess.run([sys.executable, "-B", str(ROOT / "tools/verify_export.py"), "--project", str(self.project),
                               "--export", str(package), "--image", str(self.image), "--module", module],
                              capture_output=True, text=True, encoding="utf-8", timeout=60)
        assert (done.returncode == 0) == ok, (package, done.stdout, done.stderr)
        return json.loads(done.stdout) if ok else done.stderr


def rows(path):
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def object_path(package, unit):
    return package / next(row["object_path"] for row in rows(package / "units.csv") if row["id"] == unit)


def commons(contents):
    """Every COMMON symbol of an object in symbol table order: external, section 0, and the size as the value."""
    table, count = struct.unpack_from("<II", contents, 8)
    index, found = 0, []
    while index < count:
        name, value, section, _, storage, auxiliary = struct.unpack_from("<8sIhHBB", contents, table + 18 * index)
        if storage == 2 and section == 0 and value:
            found.append((name.rstrip(b"\0").decode("ascii"), value))
        index += 1 + auxiliary
    return found


def changed(case, package, name, change):
    """A copy of the package that the change broke, with a correct export ID."""
    copy = case.root / name
    shutil.copytree(package, copy)
    change(copy)
    manifest = copy / "export.toml"
    text = manifest.read_text(encoding="utf-8")
    text = text[:text.rindex("export_id = ")]
    manifest.write_text(text + f'export_id = "{verify_export.export_digest(copy)}"\n', encoding="utf-8", newline="\n")
    return copy


def table(file, change):
    def apply(package):
        values = rows(package / file)
        header = list(values[0])
        change(values)
        output = io.StringIO(newline="")
        writer = csv.DictWriter(output, fieldnames=header, lineterminator="\n")
        writer.writeheader()
        writer.writerows(values)
        (package / file).write_text(output.getvalue(), encoding="utf-8", newline="\n")
    return apply


def workflow(cli, root):
    case = Case(cli, root)
    before = case.export("before")
    assert not (before / COMMONS).exists() and not commons(object_path(before, "code").read_bytes())
    case.verify(before)

    # Marking the allocation makes the filler after it a warning, and the warning gives the size that covers it.
    case.edit(dict(op="contribution", id="storage", common=True))
    case.edit(dict(op="relocation", id="saved", add=True, contribution="table", source=0x4040, kind="dir32",
                   target="anchor:gap", addend=0, state="rejected"))
    warning = case.run("check", case.project, "--image", case.image, "--module", "filler")
    assert "struck-out" in warning and "set the size of" not in warning, warning
    case.edit(dict(op="relocation", id="saved", remove=True))
    assert "common-filler" in case.run("check", case.project, "--image", case.image, "--module", "filler")
    case.edit(dict(op="contribution", id="gap", remove=True), dict(op="contribution", id="storage", size=0x30))
    for module in ("code", "filler"):
        assert "common" not in case.run("check", case.project, "--image", case.image, "--module", module)

    package = case.export("package")
    assert commons(object_path(package, "code").read_bytes()) == [("_mid", 16), ("_alpha", 4), ("_zeta", 8)]
    assert {row["symbol"] for row in rows(package / COMMONS)} == set(SYMBOLS)
    counts = case.verify(package)["counts"]
    assert (counts["owned_definitions"], counts["undefined_symbols"], counts["bss_sections"]) == (4, 0, 0), counts
    case.verify(package, "filler")

    def split(copy, suffix):
        path = copy / COMMONS
        lines = path.read_text(encoding="utf-8").splitlines(True)
        path.write_text("".join(lines[:2]), encoding="utf-8", newline="\n")
        path.with_stem(path.stem + suffix).write_text(lines[0] + "".join(lines[2:]), encoding="utf-8", newline="\n")

    case.verify(changed(case, package, "parts", lambda copy: split(copy, "-1")))
    for suffix in ("-2", "-01", "-0", "-extra"):
        refusal = case.verify(changed(case, package, "part" + suffix, lambda copy: split(copy, suffix)), ok=False)
        assert "COMMON symbol table parts" in refusal, refusal

    def missing_base(copy):
        path = copy / COMMONS
        path.rename(path.with_stem(path.stem + "-1"))

    assert "COMMON symbol table parts" in case.verify(changed(case, package, "missing-base", missing_base), ok=False)

    def smaller(values):
        for row in values:
            row["allocation_size"] = "0x20"

    def missing(values):
        values.pop()

    def other_size(values):
        for row in values:
            if row["id"] == "zeta":
                row["size"] = "0x4"

    for name, change, message in (("smaller", table(COMMONS, smaller), "Exact COMMON allocations"),
                                  ("missing", table(COMMONS, missing), "Exact COMMON allocations"),
                                  ("other-size", table("symbols.csv", other_size), "Export symbol size"),
                                  ("no-table", lambda copy: (copy / COMMONS).unlink(), "COMMON symbol table")):
        refusal = case.verify(changed(case, package, name, change), ok=False)
        assert message in refusal, (name, refusal)

    # The version and the whole table are checked for every module, also for one without a COMMON symbol.
    def version(value):
        def apply(copy):
            path = copy / "export.toml"
            text = path.read_text(encoding="utf-8")
            assert "common_symbol_version = 1\n" in text
            path.write_text(text.replace("common_symbol_version = 1\n", f"common_symbol_version = {value}\n"),
                            encoding="utf-8", newline="\n")
        return apply

    def header(copy):
        path = copy / COMMONS
        path.write_text(path.read_text(encoding="utf-8").replace("allocation_size", "size", 1), encoding="utf-8", newline="\n")

    for name, change, message in (("version-true", version("true"), "manifest version"),
                                  ("version-real", version("1.0"), "manifest version"),
                                  ("header", header, "COMMON symbol table header"),
                                  ("empty", lambda copy: (copy / COMMONS).write_text(
                                      (copy / COMMONS).read_text(encoding="utf-8").splitlines(True)[0],
                                      encoding="utf-8", newline="\n"), "No empty COMMON symbol table"),
                                  ("duplicate", table(COMMONS, lambda values: values.append(dict(values[0]))), "Duplicate COMMON"),
                                  ("unknown-unit", table(COMMONS, lambda values: values.append(dict(values[0], unit="nobody"))),
                                   "unknown object")):
        refusal = case.verify(changed(case, package, name, change), "filler", ok=False)
        assert message in refusal, (name, refusal)

    # The replicated-data reader takes the COMMON column only together with its key.
    read = verify_replicated_data.Native(case.project)
    assert read.tables["contribs"]["storage"]["common"] == "true"
    unmarked = root / "unmarked"
    shutil.copytree(case.project, unmarked, ignore=shutil.ignore_patterns(".local"))
    manifest = unmarked / "project.toml"
    text = manifest.read_text(encoding="utf-8")
    assert "common_allocation_version = 1\n" in text
    manifest.write_text(text.replace("common_allocation_version = 1\n", ""), encoding="utf-8", newline="\n")
    try:
        verify_replicated_data.Native(unmarked)
    except ValueError:
        pass
    else:
        raise AssertionError("The replicated-data reader took a COMMON allocation without its key")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-common-symbols-") as directory:
        workflow(args.cli.resolve(), Path(directory))


if __name__ == "__main__":
    main()
