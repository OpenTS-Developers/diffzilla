"""Map a compiled fixture from its own build outputs and verify every module.

The build inputs are known, so the derived project is an answer key: it must
survive native validation, export byte-identically and reproduce every
original relocation field. That is what makes a later ground-up mapping of an unknown binary measurable.

Python 3.11 standard library only. No image or object is executed.
"""

import argparse
import json
import struct
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

import ground_truth_fixture as builder

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import coff_reader as coff
import verify_export as verifier
import verify_export_suite as suite
import project_format

DERIVE = Path(__file__).resolve().parents[1] / "tools" / "derive_ground_truth.py"
PROFILE = Path(__file__).resolve().parent / "profiles" / "ground-truth.toml"

require = verifier.require
equal = verifier.equal


def derive(image, map_path, objects, out, report=None):
    command = [sys.executable, "-B", DERIVE, "--image", image, "--map", map_path,
               "--objects", *objects, "--out", out, "--name", "ground truth"]
    if report:
        command += ["--report", report]
    return json.loads(builder.run(command, out.parent))


def check_image(fixture):
    """The fixture must keep the shape the real target has."""
    data = fixture.image.read_bytes()
    image = verifier.Pe(data)
    pe = image.unpack("<I", 0x3C)[0]
    equal(image.base, 0x400000, "Fixed image base")
    require(image.unpack("<H", pe + 22)[0] & 0x0001, "Relocations must be stripped")
    equal(image.unpack("<II", pe + 24 + 96 + 5 * 8)[0:2], (0, 0), "Base relocation directory must be empty")
    names = []
    for index in range(image.unpack("<H", pe + 6)[0]):
        raw = image.unpack("<8s", pe + 24 + image.unpack("<H", pe + 20)[0] + 40 * index)[0]
        names.append(raw.split(b"\0", 1)[0].decode("ascii"))
    equal(names, [".text", ".rdata", ".data"], "Three merged sections like the real target")
    text, rdata, sdata = image.sections
    require(sdata[1] > sdata[3], "Uninitialized storage must extend the writable section")
    require(text[3] and rdata[3], "Code and read-only data must be file-backed")
    return image


def check_imports(report):
    libraries = {row["dll"] for row in report["imports"]}
    equal(libraries, {"KERNEL32.dll", "WSOCK32.dll", "WINMM.dll"}, "Three imported libraries")
    ordinals = [row for row in report["imports"] if row["entry"].startswith("ordinal ")]
    named = [row for row in report["imports"] if not row["entry"].startswith("ordinal ")]
    equal({row["dll"] for row in ordinals}, {"WSOCK32.dll"}, "Only the socket library imports by ordinal")
    require(len(named) >= 5, "Named imports are present")
    equal(len(report["imports"]), 7, "Every imported function reaches the address table")


class AnswerKey:
    def __init__(self, project):
        self.sections = {row["id"]: row for row in verifier.fixed_rows(project / "sections.csv")}
        self.contributions = {row["id"]: row for row in verifier.rows_at(project, "contribs", True)}
        self.symbols = {row["id"]: row for row in verifier.rows_at(project, "symbols", True)}
        self.references = verifier.rows_at(project, "relocs", True)
        self.modules = {path.stem: tomllib.loads(path.read_text(encoding="utf-8"))
                        for path in sorted((project / "modules").glob("*.toml"))}

    def module_of(self, symbol):
        contribution = self.contributions.get(symbol["contribution"])
        return contribution["module"] if contribution else ""

    def named(self, name):
        matches = [row for row in self.symbols.values() if row["name"] == name]
        equal(len(matches), 1, "Exactly one symbol named " + name)
        return matches[0]

    def section_of(self, symbol):
        contribution = self.contributions.get(symbol["contribution"])
        if contribution:
            return self.sections[contribution["section"]]["name"]
        rva = verifier.integer(symbol["rva"])
        matches = [row["name"] for row in self.sections.values()
                   if verifier.integer(row["start"]) <= rva < verifier.integer(row["end"])]
        equal(len(matches), 1, "Exactly one logical section holds " + symbol["name"])
        return matches[0]

    def reference_at(self, name, offset=0):
        symbol = self.named(name)
        source = verifier.integer(symbol["rva"]) + offset
        matches = [row for row in self.references if verifier.integer(row["source"]) == source]
        equal(len(matches), 1, f"Exactly one reference at {name}+{offset:#x}")
        return matches[0]


def check_answer_key(key, image):
    equal(sorted(row["name"] for row in key.modules.values()),
          ["commands", "entry", "tables", "wsock"], "One module per translation unit")
    require(all(row["comdat"] == "false" for row in key.contributions.values()),
            "COMDAT selection is evidence, never an exported contribution flag")
    unknown = [row for row in key.contributions.values() if not row["alignment"]]
    equal(len(unknown), 1, "Only the common allocation has no recovered alignment")
    equal(unknown[0]["kind"], "bss", "The unaligned allocation is the common symbol's storage")
    states = {row["state"] for row in key.references}
    equal(states, {"accepted"}, "Every derived reference is accepted")

    helper = key.named("_helper")
    equal((helper["binding"], helper["kind"], key.module_of(helper)),
          ("local", "function", "module-commands"), "Static function stays local to its module")
    jump = key.named("$LN13")
    run_commands = key.named("_run_commands")
    equal((jump["binding"], jump["contribution"]), ("local", run_commands["contribution"]),
          "The jump table is a local label inside its function's allocation")
    require(verifier.integer(jump["rva"]) > verifier.integer(run_commands["rva"]),
            "The jump table follows the code it belongs to")

    table_entries = [row for row in key.references
                     if row["target"] == run_commands["id"] and verifier.integer(row["addend"]) > 0]
    equal(len(table_entries), 7, "Each interior case label binds to the function plus its offset")
    require(all(row["kind"] == "dir32" for row in table_entries), "Jump table entries are absolute")

    scratch = key.named("_g_scratch")
    equal((scratch["binding"], verifier.integer(scratch["size"]), key.module_of(scratch)),
          ("external", 0x1000, "module-entry"), "Common storage keeps its size and owner")
    equal(key.contributions[scratch["contribution"]]["kind"], "bss", "Common storage is uninitialized")
    equal(key.reference_at("_g_scratch_ptr")["target"], scratch["id"],
          "An initialized pointer reaches uninitialized storage")

    local_bss = key.named("_s_last_socket")
    equal((local_bss["binding"], key.module_of(local_bss)), ("local", "module-wsock"),
          "A static uninitialized variable stays local")
    equal(key.contributions[local_bss["contribution"]]["kind"], "bss", "Its allocation is uninitialized")

    one_past = key.reference_at("_g_table_end")
    equal((verifier.integer(one_past["addend"]), one_past["target"]),
          (0x20, key.named("_g_table")["id"]), "A one-past pointer binds to the array it ends")
    equal(key.module_of(key.named("_g_table")), "module-tables", "The array lives in another module")

    for name in ("__imp__GetStdHandle@4", "__imp__socket@12", "__imp__timeGetTime@0"):
        imported = key.named(name)
        equal(imported["contribution"], "", "An import address slot is defined outside every module")
        equal(key.section_of(imported), ".idata$5", "Import slots live in the address table")
    thunk = key.named("_Sleep@4")
    equal((thunk["kind"], thunk["contribution"]), ("function", ""), "An import thunk is an external function")
    equal(key.section_of(thunk), ".text$mn", "The thunk the linker generated lives in code")

    literal = [row for row in key.symbols.values() if "shared?5literal" in row["name"]]
    equal(len(literal), 1, "The duplicated literal survives once")
    equal(key.module_of(literal[0]), "module-entry", "The first object in link order keeps it")
    borrowed = [row for row in key.references if row["target"] == literal[0]["id"]
                and key.contributions[row["contribution"]]["module"] == "module-commands"]
    equal(len(borrowed), 1, "The other module references the retained definition")

    calls = [row for row in key.references if row["kind"] == "rel32"
             and key.contributions[row["contribution"]]["module"] == "module-entry"]
    equal(sorted(key.symbols[row["target"]]["name"] for row in calls),
          ["_Sleep@4", "_run_commands", "_wsock_probe"], "Entry calls across modules and into a thunk")
    equal(verifier.integer(key.named("_entry")["rva"]), verifier.integer(image_entry(image)),
          "The image entry point is the mapped entry symbol")


def check_seeding(cli, fixture, key, report, out):
    """Seeding the same image must reach the answer key's import slots."""
    builder.run([cli, "new", out, "--image", fixture.image], out.parent)
    builder.run([cli, "seed", out, "--image", fixture.image], out.parent)
    checked = builder.run([cli, "check", out, "--image", fixture.image], out.parent)
    require(checked.rstrip().endswith("0 errors, 0 warnings"), "A seeded project is not clean: " + checked)

    seeded = AnswerKey(out)
    table = [row for row in seeded.sections.values() if row["name"] == ".idata$5"]
    expected = [row for row in key.sections.values() if row["name"] == ".idata$5"]
    equal(len(table), 1, "Seeding produced no import address table section")
    equal((table[0]["start"], table[0]["end"]), (expected[0]["start"], expected[0]["end"]),
          "Seeding and the answer key disagree on the table extent")
    equal(len(seeded.symbols), len(report["imports"]), "Every import must reach the seeded project")

    ordinals = {verifier.integer(row["iat_rva"]) for row in report["imports"]
                if row["entry"].startswith("ordinal ")}
    known = {verifier.integer(row["rva"]): row for row in key.symbols.values()
             if not row["contribution"] and row["rva"]}
    shared = 0
    for row in seeded.symbols.values():
        rva = verifier.integer(row["rva"])
        equal((row["contribution"], row["binding"], row["kind"]), ("", "external", "data"),
              "A seeded import is not an unowned external")
        if rva not in known:
            continue
        shared += 1
        if rva in ordinals:
            require(row["name"].startswith("__imp__WSOCK32_"),
                    "An ordinal import lost its library and number: " + row["name"])
        else:
            equal(row["name"], known[rva]["name"], "Seeding named an import differently from the object")
    equal(shared, len(known) - 1, "The import thunk should be the only external outside the table")
    equal(len(ordinals), 2, "The fixture must import by ordinal as well as by name")


def check_sweep(cli, fixture, key, out):
    """A sweep of the seeded project must propose the answer key's own function."""
    entry = key.named("_entry")
    contribution = key.contributions[entry["contribution"]]
    start = verifier.integer(contribution["rva"])
    end = start + verifier.integer(contribution["size"])
    swept = builder.run([cli, "sweep", out, "--image", fixture.image, "--rva", hex(start)], out.parent)
    require(f"Sweep {start:#x}..{end:#x}" in swept,
            f"A sweep proposed a different extent than the compiler's own function: {swept}")
    require("Ends at an unconditional transfer" in swept, "The proposal did not end at a return: " + swept)


def check_discovery_and_relocated_switch(cli, fixture, key, project, exported, seeded):
    """Use freshly compiled object/map evidence, then move the full COFF section."""
    function = key.named("_run_commands")
    owner = key.contributions[function["contribution"]]
    start = verifier.integer(owner["rva"])
    end = start + verifier.integer(owner["size"])
    table = key.named("$LN13")
    table_rva = verifier.integer(table["rva"])
    result = builder.run([cli, "discover-function", seeded, "--image", fixture.image,
                          "--rva", hex(start)], seeded.parent)
    require(f"Primary RVA {start:#x}..{end:#x}" in result,
            "Unowned discovery differs from the compiled allocation: " + result)
    require(f"Confirmed DWORD table {table_rva:#x}..{end:#x}; 7 entries" in result,
            "Compiled inline table was not confirmed: " + result)
    require("verified inline layout" in result, "Compiler layout contains an unverified gap: " + result)
    require("0x" in result and "instructions" in result, "Discovery inspection is empty")
    # Independent object section/local-symbol oracle; RVAs are never constants.
    original = coff.CoffObject(next(p for p in fixture.objects if p.stem == "commands").read_bytes(), "commands")
    original_function = next(s for s in original.symbols if s.name == "_run_commands" and s.section > 0)
    original_section = original.sections[original_function.section - 1]
    equal(original_section.size - original_function.value, end - start, "Object allocation extent")
    local_table = next(s for s in original.symbols if s.name == "$LN13" and s.section == original_function.section)
    equal(local_table.value - original_function.value, table_rva - start, "Object local table offset")
    obj = coff.CoffObject(exported["commands"].read_bytes(), "exported commands")
    emitted_function = next(s for s in obj.symbols if s.name == "_run_commands" and s.section > 0)
    section = obj.sections[emitted_function.section - 1]
    equal(section.kind, "code", "Inline table remains in Code storage")
    equal(section.size, end - start, "The entire code/table allocation is one COFF section")
    equal(emitted_function.value, 0, "Function starts at its allocation entry")
    # Give every section a different synthetic base; these are data calculations.
    bases = {s.index: 0x610000 + s.index * 0x10000 for s in obj.sections}
    external = {s.index: 0x910000 + s.index * 0x100 for s in obj.symbols if s.section == 0}
    relocated = bytearray(obj.payload(section))
    rows = {verifier.integer(r["source"]): r for r in key.references if r["contribution"] == owner["id"]}
    dir32_fields = {}
    for offset, symbol_index, encoding in section.relocations:
        target = obj.by_index[symbol_index]
        target_va = bases[target.section] + target.value if target.section > 0 else external[target.index]
        encoded = struct.unpack_from("<I", relocated, offset)[0]
        if encoding == coff.DIR32:
            value = target_va + encoded
            dir32_fields[offset] = (target, encoded, value)
        elif encoding == coff.REL32:
            value = target_va + encoded - (bases[section.index] + offset + 4)
        else:
            raise AssertionError("Unexpected switch relocation encoding")
        struct.pack_into("<I", relocated, offset, value & 0xffffffff)
    table_offset = table_rva - start
    for i in range(7):
        offset = table_offset + i * 4
        require(offset in dir32_fields, f"Missing moved table DIR32 at {offset:#x}")
        target, addend, value = dir32_fields[offset]
        equal(target.section, section.index, "Case entry moves with the original Code/table section")
        row = rows[start + offset]
        equal(addend + target.value, verifier.integer(row["addend"]), "Exact compiler case addend")
        equal(value, bases[section.index] + verifier.integer(row["addend"]), "Moved case target")
        equal(struct.unpack_from("<I", relocated, offset)[0], value, "Relocated table bytes")
    dispatch = [offset for offset, (target, addend, _) in dir32_fields.items()
                if offset < table_offset and target.section == section.index
                and target.value + addend == table_offset]
    equal(len(dispatch), 1, "Exactly one dispatch table-address DIR32")
    equal(struct.unpack_from("<I", relocated, dispatch[0])[0], bases[section.index] + table_offset,
          "Dispatch points at the table after a different-base relocation")


def mapping_digest(cli, project):
    for line in builder.run([cli, "inspect", project], project.parent).splitlines():
        if line.startswith("Mapping snapshot "):
            return line.split()[-1]
    raise AssertionError("inspect printed no mapping digest")


def check_scan(cli, fixture, key, project, exported, out):
    """Scanning the answer key's own allocations must recover its references."""
    shutil.copytree(project, out)
    shutil.rmtree(out / "relocs")
    project_format.relist(out)
    names = sorted(row["name"] for row in key.modules.values())
    for name in names:
        report = builder.run([cli, "scan", out, "--image", fixture.image, "--module", name], out.parent)
        require("Saved change" in report or "No changes" in report, f"Scanning {name} failed: {report}")

    scanned = AnswerKey(out)
    address = {row["id"]: verifier.integer(row["rva"]) for row in scanned.symbols.values() if row["rva"]}
    for row in scanned.contributions.values():
        address["anchor:" + row["id"]] = verifier.integer(row["rva"])

    def destination(row):
        return address[row["target"]] + verifier.integer(row["addend"]) if row["target"] else None

    code = [(verifier.integer(c["rva"]), verifier.integer(c["rva"]) + verifier.integer(c["size"]))
            for c in scanned.contributions.values() if c["kind"] == "code"]
    expected = {verifier.integer(row["source"]): row for row in key.references
                if any(a <= verifier.integer(row["source"]) < b for a, b in code)}
    found = {verifier.integer(row["source"]): row for row in scanned.references}
    rebound = []
    for source in sorted(set(expected) & set(found)):
        equal(found[source]["kind"], expected[source]["kind"], f"Encoding discovered at {source:#x}")
        equal(destination(found[source]), destination(expected[source]),
              f"Destination discovered at {source:#x}")
        if found[source]["target"] != expected[source]["target"]:
            rebound.append(source)
    missed = sorted(set(expected) - set(found))
    invented = sorted(set(found) - set(expected))
    equal(missed, [], "Every reference in the answer key is discovered")
    magic = verifier.integer(key.named("_g_magic")["rva"])
    equal(invented, [], "Data pointer hints must not be stored by scanning")
    require(len(rebound) <= 1, f"More anchors differ from the objects than the one-past pointer: {rebound}")

    request = out.parent / "decisions.toml"
    body = []
    for row in key.references:
        source = verifier.integer(row["source"])
        if source in expected:
            continue
        body.append('[[edit]]\nop = "relocation"\nadd = true\n' + "\n".join(
            f'{k} = {json.dumps(v)}' for k, v in {"id": row["id"], "contribution": row["contribution"],
                "source": source, "kind": row["kind"], "target": row["target"], "addend": verifier.integer(row["addend"]),
                "observed_target": verifier.integer(row["observed_target"]), "state": "accepted"}.items()) + "\n")
    request.write_text('schema_version = 1\ndescription = "Decide discovered references"\n'
                       f'base_digest = "{mapping_digest(cli, out)}"\n' + "\n".join(body),
                       encoding="utf-8", newline="\n")
    builder.run([cli, "edit", out, "--changes", request], out.parent)
    for source in rebound:
        builder.run([cli, "rebind", out, "--reloc", found[source]["id"],
                     "--to", expected[source]["target"]], out.parent)

    for name in names:
        checked = builder.run([cli, "check", out, "--module", name, "--image", fixture.image], out.parent)
        require("0 errors" in checked, f"A decided module is not clean: {checked}")
        directory = out.parent / ("scan-export-" + name)
        builder.run([cli, "export", out, "--module", name, "--image", fixture.image,
                     "--out", directory], out.parent)
        equal((directory / "objects" / (name + ".obj")).read_bytes(), exported[name].read_bytes(),
              f"The object exported from discovered references differs for {name}")
    return {"discovered": len(found), "recovered": len(expected), "false_positives": len(invented),
            "missed": len(missed), "manual_rebinds": len(rebound)}


def image_entry(image):
    return image.unpack("<I", image.unpack("<I", 0x3C)[0] + 24 + 16)[0]


def write_profile(path, report):
    text = PROFILE.read_text(encoding="utf-8")
    for name, detail in report["modules"].items():
        counts = dict(detail["counts"])
        counts.pop("initialized_bytes")
        rendered = ", ".join(f"{key} = {value}" for key, value in sorted(counts.items()))
        text = text.replace(f'name = "{name}"\nexpected = "pass"\n',
                            f'name = "{name}"\nexpected = "pass"\ncounts = {{ {rendered} }}\n')
    path.write_text(text, encoding="utf-8", newline="\n")
    equal(len(suite.read_profile(path)), 4, "Four audited modules")


def run_workflow(arguments, root):
    fixture = builder.build_fixture(arguments.cl, arguments.lib, arguments.link, root / "build")
    image = check_image(fixture)
    project = root / "project"
    report = derive(fixture.image, fixture.map, fixture.objects, project, root / "derivation.json")
    check_imports(report)
    equal(report["discarded_sections"], ["commands.obj:.rdata"],
          "Only the duplicated string COMDAT is discarded")
    require(report["skipped_sections"], "Linker-only sections are recorded as skipped")

    repeated = root / "repeated"
    derive(fixture.image, fixture.map, fixture.objects, repeated)
    equal(verifier.project_digest(repeated), verifier.project_digest(project),
          "Derivation is deterministic")

    result = suite.run_cli(arguments.cli, ["check", project, "--image", fixture.image])
    equal(result.returncode, 0, "Derived project has no semantic errors: " + result.stdout)
    require("0 errors" in result.stdout, "Check reports no errors")

    key = AnswerKey(project)
    check_answer_key(key, image)

    profile = root / "profile.toml"
    write_profile(profile, report)
    gate = suite.run_suite(arguments.cli, project, fixture.image, profile, root / "gate",
                           fixture.image.parent, whole_project=True)
    equal(gate["status"], "passed", "Native gate: " + json.dumps(gate["modules"]))
    equal(gate["verification_scope"], "native", "The gate reports native scope")
    equal(gate["counts"], {"passed": 4, "expected_block": 0, "failed": 0}, "Every module exports")
    equal(gate["package_counts"], {"exported": 4, "blocked": 0, "empty": 0},
          "One package holds every module of the project")
    for entry in gate["modules"]:
        equal(entry["repeated_packages_identical"], True, "Repeated export packages are identical")
        equal(entry["counts"]["bindings_differing_from_image"], 0,
              "A derived binding never differs from the image")

    objects = {}
    for entry in gate["modules"]:
        exported = root / "gate" / "export" / "objects" / f"{entry['name']}.obj"
        builder.run([arguments.dumpbin, "/nologo", "/headers", "/symbols", "/relocations", exported], root)
        object_sections = coff.CoffObject(exported.read_bytes(), exported.name).sections
        equal(len(object_sections), entry["counts"]["sections"], "One object section per contribution")
        objects[entry["name"]] = exported

    check_seeding(arguments.cli, fixture, key, report, root / "seeded")
    check_sweep(arguments.cli, fixture, key, root / "seeded")
    check_discovery_and_relocated_switch(arguments.cli, fixture, key, project, objects, root / "seeded")
    discovery = check_scan(arguments.cli, fixture, key, project, objects, root / "scanned")

    explicit = suite.run_cli(sys.executable, ["-B", verifier.__file__, "--project", project,
                                              "--export", root / "gate" / "export",
                                              "--image", fixture.image, "--module", gate["modules"][0]["name"]])
    equal(explicit.returncode, 0, "Verifier command line accepts a project with no legacy metadata")
    return gate, discovery


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("cl", "lib", "link", "dumpbin", "cli", "work-dir"):
        parser.add_argument("--" + name, type=Path, required=True)
    arguments = parser.parse_args()
    arguments.work_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ground-truth-", dir=arguments.work_dir.resolve()) as temporary:
        gate, discovery = run_workflow(arguments, Path(temporary))
    modules = ", ".join(f"{entry['name']} ({entry['counts']['sections']} sections, "
                        f"{entry['counts']['relocations']} relocations)" for entry in gate["modules"])
    print("Ground-truth mapping verified for " + modules + ", and seeding reached the same import slots and "
          f"function extent. Scanning proposed {discovery['discovered']} references, recovered all "
          f"{discovery['recovered']} in the answer key with {discovery['false_positives']} false positive and "
          f"{discovery['manual_rebinds']} manual rebinding, and exported the same objects. "
          "No image or object was executed.")


if __name__ == "__main__":
    main()
