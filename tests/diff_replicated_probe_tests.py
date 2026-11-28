"""Portable checks for exact, source-generated replicated-definition observations."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from probe_replicated_definitions import SOURCE, collect

HERE = SOURCE
OPTIONS = ("od", "o2", "od-default", "o2-default")


def need(condition, message):
    if not condition:
        raise AssertionError(message)


def variable(case, token):
    rows = [r for r in case["variables"] if token in r["name"]]
    need(len(rows) == 1, (token, rows))
    return rows[0]


def reachable(case, root):
    # This fixture's /Gy cases have one definition per retained code section.
    # Never assign a shared section's relocation list to each function in it.
    functions = {}
    for section in case["function_sections"]:
        if len(section["definitions"]) != 1:
            continue
        name = section["definitions"][0]["name"]
        need(name not in functions, ("ambiguous fixture function", name))
        functions[name] = [r["target"] for r in section["section_relocations"]]
    visited, pending = set(), [root]
    while pending:
        name = pending.pop()
        if name in visited:
            continue
        need(len(visited) < 4096, "fixture graph overflow")
        visited.add(name)
        pending.extend(functions.get(name, []))
    return visited


def validate(data):
    need(data["schema_version"] == 1 and data["profile"] in ("msvc5", "msvc6"), "profile/schema")
    need(len(data["cases"]) == 24, "missing compile case")
    need(set(data["source_hashes"]) == {"replicated.hpp", "a.cpp", "b.cpp", "home.cpp"}, "missing source fingerprint")
    for name, expected in data["source_hashes"].items():
        need(hashlib.sha256((SOURCE / name).read_bytes()).hexdigest() == expected, ("changed source", name))
    for key, path in (("collector_sha256", ROOT / "tools/probe_replicated_definitions.py"),
                      ("coff_reader_sha256", ROOT / "tools/coff_reader.py"),
                      ("helper_sha256", ROOT / "tools/probe_diff_toolchain.py")):
        need(hashlib.sha256(path.read_bytes()).hexdigest() == data[key], ("changed helper", key))
    need("CL.EXE" in data["tool_hashes"], "missing compiler fingerprint")
    for option in OPTIONS:
        for unit in ("a", "b", "home"):
            before = data["cases"][f"per-unit-{option}-{unit}"]
            after = data["cases"][f"single-{option}-{unit}"]
            for token, prefix in (("replica_scalar", "000000000000f43f"),
                                  ("replica_blob", "41004200ff000000")):
                local, external = variable(before, token), variable(after, token)
                need(local["storage"] == 3 and local["section"] > 0, ("missing private copy", option, unit, token))
                need(local["payload_prefix"].startswith(prefix), ("wrong initialized bytes", option, token))
                need(external["storage"] == 2 and external["name"] != local["name"], "linkage not explicit")
                need(external["section"] > 0 if unit == "home" else external["section"] == 0, "wrong definition unit")
                if unit == "home":
                    need(external["payload_prefix"].startswith(prefix), "home payload changed")
            payload = variable(before, "replica_payload")
            need(payload["section_kind"] == "bss" and payload["payload_prefix"] is None, "invented initialized class bytes")
            need(variable(after, "replica_payload")["storage"] == 2, "missing external class")
            scalar = variable(before, "replica_scalar")
            need(scalar["available_section_tail"] >= 16 and scalar["established_object_extent"] is None,
                 "section tail became an object extent")
            for record in before["variables"] + after["variables"]:
                need(record["established_object_extent"] is None, "unproved object size")
            roots_before = [r for section in before["crt"] for r in section["relocations"]]
            roots_after = [r for section in after["crt"] for r in section["relocations"]]
            need(len(roots_before) == (1 if unit == "home" else 2), "missing original registration")
            need(len(roots_after) == 1, "unrelated registration lost")
            need(all(r["type"] == 6 and r["same_offset_function_candidates"] for r in roots_before + roots_after),
                 "CRT target coordinate unavailable")
            if option not in ("od", "o2"):
                continue
            replica_name = payload["name"]
            closures = [reachable(before, r["same_offset_function_candidates"][0]) for r in roots_before]
            need(sum(replica_name in c for c in closures) == 1, "replica initializer association lost")
            need(all("_atexit" in c for c in closures), "destructor registration not accounted for")
            if unit != "home":
                unrelated = variable(before, "unrelated_payload_" + unit)["name"]
                need(sum(unrelated in c for c in closures) == 1, "unrelated initializer association lost")
                old = reachable(before, "_$E4")
                new = reachable(after, "_$E4")
                current_unrelated = variable(after, "unrelated_payload_" + unit)["name"]
                need(replica_name in old and current_unrelated in new, "helper reuse counterexample missing")
                need(not any("replica_payload" in name for name in new), "single control retained replica initialization")
    return data


class ReplicaProbeTests(unittest.TestCase):
    def recorded(self, profile):
        return json.loads((HERE / (profile + "-observed.json")).read_text(encoding="utf-8"))

    def test_exact_recorded_compilers_and_sources(self):
        for profile in ("msvc5", "msvc6"):
            with self.subTest(profile=profile):
                value = validate(self.recorded(profile))
                version = "11.00.7022" if profile == "msvc5" else "12.00.8168"
                self.assertIn(version, value["compiler_banner"][0])

    def test_default_packaging_is_observed_not_assumed(self):
        for profile in ("msvc5", "msvc6"):
            cases = self.recorded(profile)["cases"]
            plain = cases["per-unit-od-default-a"]["function_sections"]
            self.assertTrue(any(len(s["definitions"]) > 1 for s in plain))
            optimized = cases["per-unit-o2-default-a"]["function_sections"]
            self.assertTrue(optimized and all(len(s["definitions"]) <= 1 for s in optimized))

    def test_corruptions_do_not_pass_as_equivalent_copies(self):
        original = self.recorded("msvc6")
        controls = []
        changed = copy.deepcopy(original)
        changed["source_hashes"]["replicated.hpp"] = "0" * 64
        controls.append(changed)
        changed = copy.deepcopy(original)
        variable(changed["cases"]["per-unit-o2-a"], "replica_scalar")["established_object_extent"] = 16
        controls.append(changed)
        changed = copy.deepcopy(original)
        variable(changed["cases"]["per-unit-o2-a"], "replica_payload")["payload_prefix"] = ""
        controls.append(changed)
        changed = copy.deepcopy(original)
        changed["cases"]["per-unit-o2-a"]["crt"][0]["relocations"].pop()
        controls.append(changed)
        changed = copy.deepcopy(original)
        case = changed["cases"]["per-unit-o2-a"]
        replica = variable(case, "replica_payload")["name"]
        unrelated = variable(case, "unrelated_payload_a")["name"]
        for section in case["function_sections"]:
            for relocation in section["section_relocations"]:
                if relocation["target"] == replica:
                    relocation["target"] = unrelated
        controls.append(changed)
        for index, case in enumerate(controls):
            with self.subTest(control=index), self.assertRaises(AssertionError):
                validate(case)

    def test_refuses_existing_output_before_running_a_tool(self):
        with tempfile.TemporaryDirectory(prefix="diffzilla-replica-probe-refusal-") as directory:
            with self.assertRaises(FileExistsError):
                collect(Path("never-run-cl.exe"), Path("never-run-dumpbin.exe"), [], Path(directory), "control")


if __name__ == "__main__":
    unittest.main()
