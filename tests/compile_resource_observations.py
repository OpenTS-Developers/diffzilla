"""Verify pinned VC5/VC6 PCH and writable-output observations without those tools."""
import copy
import json
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import probe_compile_resources as probe

HERE = ROOT / "tests/fixtures/diff-toolchain/resources"


def require(value, message):
    if not value:
        raise AssertionError(message)


def row(extra=(), objects=None, status=0, diagnostics=()):
    if objects is None:
        objects = {"obj/use.obj": {"pch_value": 41}}
    return status, list(diagnostics), {**{name: None for name in extra}, **objects}


def expectations(profile):
    stem = "vc50" if profile == "msvc5" else "vc60"
    creator = {"obj/create.obj": {"pch_creator": 41}}
    pair = {**creator, "obj/use.obj": {"pch_value": 41}}
    cpp = {"obj/use.obj": {"cpp_value": 41}}
    cpp_pair = {"obj/create.obj": {"cpp_creator": 41}, **cpp}
    explicit = [row(["pch/shared.pch"], creator), row(["pch/shared.pch"], pair)]
    stale = [*explicit, row(["pch/shared.pch"], {**pair, "obj/fresh.obj": {"pch_value": 97}})]
    return {
        "plain": [row()],
        "explicit-pch": explicit,
        "default-pch": [row(["pch.pch"], creator), row(["pch.pch"], pair)],
        "missing-pch": [row(objects={}, status=2, diagnostics=["C1083"])],
        "stale-header": stale,
        "stale-nested-header": stale,
        "disable-pch-last": [row(objects={}, status=2, diagnostics=["C1083", "D4002"])],
        "disable-pch-first": [row(objects={}, status=2, diagnostics=["C1083", "D4002"])],
        "create-and-use": [row(["pch/shared.pch"], creator)],
        "use-and-create": [row(["pch/shared.pch"], creator)],
        "repeated-pch-path": [row(["pch/second.pch"], creator, diagnostics=["D4025"]),
                              row(["pch/second.pch"], pair)],
        "pch-path-without-extension": explicit,
        "repeated-object-path": [row(objects={"obj/second.obj": {"pch_value": 41}}, diagnostics=["D4025"])],
        "default-object": [row(objects={"use.obj": {"pch_value": 41}})],
        "object-directory": [row()],
        "multiple-sources-directory": [row(objects={"obj/use.obj": {"pch_value": 41},
                                                     "obj/other.obj": {"other_value": 41}})],
        "multiple-sources-file": [row(objects={}, status=2, diagnostics=["D2036"])],
        "explicit-pdb": [row(["pdb/shared.pdb"]),
                         row(["pdb/shared.pdb"], {"obj/use.obj": {"pch_value": 41},
                                                 "obj/other.obj": {"other_value": 41}})],
        "default-pdb": [row([stem + ".pdb"])],
        "pdb-path-without-extension": [row(["pdb/shared.pdb"])],
        "z7-explicit-pdb": [row()],
        "explicit-browse": [row(["sbr/use.sbr"])],
        "local-browse": [row(["sbr/use.sbr"])],
        "default-browse": [row(["use.sbr"])],
        "explicit-listing": [row(["asm/use.asm"])],
        "directory-listing": [row(["asm/use.asm"])],
        "forced-include": [row(objects={"obj/forced.obj": {"forced_value": 41}})],
        "pch-debug": [row(["pch/shared.pch", "pdb/shared.pdb"], creator),
                      row(["pch/shared.pch", "pdb/shared.pdb"], pair)],
        "environment-output-order": [row(["pdb/suffix.pdb"], diagnostics=["D4025"])],
        "automatic-pch": [
            row(["pch/shared.pch"]),
            row(["pch/shared.pch"], {"obj/use.obj": {"pch_value": 41}, "obj/other.obj": {"other_value": 41}}),
            row(["pch/shared.pch"], {"obj/use.obj": {"pch_value": 97}, "obj/other.obj": {"other_value": 41}})],
        "automatic-nested-change": [row(["pch/shared.pch"]),
                                    row(["pch/shared.pch"], {"obj/use.obj": {"pch_value": 97}})],
        "automatic-default": [row([stem + ".pch"])],
        "incremental-code": [row(["pdb/shared.idb"] if profile == "msvc5" else [], cpp)],
        "minimal-rebuild": [row(["pdb/shared.idb", "pdb/shared.pdb"], cpp),
                            row(["pdb/shared.idb", "pdb/shared.pdb"], {"obj/use.obj": {"cpp_value": 97}})],
        "incremental-pch": [
            row(["pch/shared.pch", "pdb/shared.idb", "pdb/shared.pdb"], {"obj/create.obj": {"cpp_creator": 41}}),
            row(["pch/shared.pch", "pdb/shared.idb", "pdb/shared.pdb"], cpp_pair)],
        "preprocess-file": [row(["use.i"], {})],
        "preprocess-stdout": [row(objects={})],
        "syntax-only": [row(objects={})],
        "listing-path-without-enable": [row(["asm/use.asm"])],
        "browse-directory": [row(["sbr/use.sbr"])],
        "pdb-directory": [row(["pdb/" + stem + ".pdb"])],
        "pch-directory": [row(["pch/" + stem + ".pch"], creator)],
    }


def validate(summary, profile):
    require(type(summary["schema"]) is int and summary["schema"] == 1, "Wrong schema")
    require(summary["profile"] == profile and profile in {"msvc5", "msvc6"}, "Wrong profile")
    require(summary["generated_outputs_executed"] is False, "Generated outputs must never run")
    require(summary["ansi_codepage"] == 1251, "Pinned observations require ACP 1251")
    require(summary["compiler_version"] == ("11.00.7022" if profile == "msvc5" else "12.00.8168") + " for 80x86",
            "Wrong compiler build")
    require(summary["collector_sha256"] == probe.sha(Path(probe.__file__).read_bytes()), "Collector changed")
    require(summary["coff_reader_sha256"] == probe.sha((ROOT / "tools/coff_reader.py").read_bytes()), "Reader changed")
    require(summary["source_hashes"] == {name: probe.sha((HERE / name).read_bytes()) for name in probe.SOURCES},
            "Synthetic inputs changed")
    parent = json.loads((HERE.parent / ("vc5-observed.json" if profile == "msvc5" else "vc6-observed.json"))
                        .read_text(encoding="utf-8"))
    tools = {name.upper(): value for name, value in parent["tool_hashes"].items()}
    backend = "C2.EXE" if profile == "msvc5" else "C2.DLL"
    require(set(summary["tool_hashes"]) == {"CL.EXE", "C1.DLL", "C1XX.DLL", backend}, "Missing compiler component")
    require(all(tools[name] == value for name, value in summary["tool_hashes"].items()), "Compiler components changed")
    definitions = probe.cases()
    expected = expectations(profile)
    require(len(definitions) == len(expected) == 42, "Missing controlled case")
    require([case["id"] for case in summary["cases"]] == [name for name, _ in definitions], "Missing/reordered case")
    by_name = {case["id"]: case["steps"] for case in summary["cases"]}
    for case, (name, specs) in zip(summary["cases"], definitions):
        require(len(case["steps"]) == len(specs) == len(expected[name]), "Missing step: " + name)
        before = {}
        for index, (actual, spec, wanted) in enumerate(zip(case["steps"], specs, expected[name])):
            label = name + ":" + str(index)
            require(actual["specification"] == spec, "Probe command/input changed: " + label)
            facts = {file: data.get("values") for file, data in actual["files"].items()}
            require((actual["exit_code"], actual["diagnostics"], facts) == wanted,
                    "Observed compiler behavior changed: " + label)
            for file, data in actual["files"].items():
                require(not any(part in {"", ".", ".."} for part in file.split("/")) and
                        re.fullmatch(r"[a-z0-9_./-]+", file), "Nonportable output name")
                require(type(data["bytes"]) is int and data["bytes"] > 0, "Empty/truncated compiler output")
                require(re.fullmatch(r"[0-9a-f]{64}", data["sha256"]), "Invalid output hash")
            require(actual["changed"] == [file for file, data in actual["files"].items() if before.get(file) != data],
                    "Incorrect changed-output evidence: " + label)
            require(actual["removed"] == sorted(set(before) - set(actual["files"])), "Incorrect removed output")
            before = actual["files"]
    for name in ("explicit-pch", "default-pch", "stale-header", "stale-nested-header",
                 "pch-path-without-extension", "pch-debug", "incremental-pch"):
        require(not any(file.endswith(".pch") for file in by_name[name][1]["changed"]),
                "PCH consumer unexpectedly rewrote its PCH: " + name)
    for name, index in (("automatic-pch", 2), ("automatic-nested-change", 1)):
        require("pch/shared.pch" in by_name[name][index]["changed"], "Automatic PCH failed to refresh")
    for name in ("explicit-pdb", "pch-debug", "minimal-rebuild", "incremental-pch"):
        require("pdb/shared.pdb" in by_name[name][1]["changed"], "Shared PDB was not updated")
    return summary


class ResourceObservationTests(unittest.TestCase):
    def load(self, profile):
        return json.loads((HERE / ("vc5-observed.json" if profile == "msvc5" else "vc6-observed.json"))
                          .read_text(encoding="utf-8"))

    def test_pinned_compiler_behavior(self):
        for profile in ("msvc5", "msvc6"):
            with self.subTest(profile=profile):
                validate(self.load(profile), profile)

    def test_negative_controls(self):
        for profile in ("msvc5", "msvc6"):
            original = self.load(profile)
            validate(original, profile)
            variants = []
            for key, value in (("schema", True), ("profile", "other"), ("generated_outputs_executed", True),
                               ("ansi_codepage", 65001), ("compiler_version", "modern"),
                               ("collector_sha256", "0" * 64), ("source_hashes", {})):
                bad = copy.deepcopy(original)
                bad[key] = value
                variants.append((key, bad))
            bad = copy.deepcopy(original)
            bad["cases"].pop()
            variants.append(("missing case", bad))
            for case_id, mutate in (
                ("stale-header", lambda rows: rows[1]["files"]["obj/use.obj"]["values"].update(pch_value=97)),
                ("disable-pch-last", lambda rows: rows[0].update(exit_code=0)),
                ("minimal-rebuild", lambda rows: rows[0]["files"].pop("pdb/shared.idb")),
                ("automatic-pch", lambda rows: rows[2]["changed"].remove("pch/shared.pch")),
            ):
                bad = copy.deepcopy(original)
                mutate(next(case["steps"] for case in bad["cases"] if case["id"] == case_id))
                variants.append((case_id, bad))
            for name, bad in variants:
                with self.subTest(profile=profile, change=name):
                    with self.assertRaises(AssertionError):
                        validate(bad, profile)


if __name__ == "__main__":
    unittest.main()
