"""Prove the guards that keep a test from disappearing or passing while proving nothing.

Builds a small project through the real registration helper, then damages it in each way the guards exist for.
"""
import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
CMAKE = CTEST = GENERATOR = PLATFORM = PYTHON = None

PROJECT = """cmake_minimum_required(VERSION 3.25)
project(guards LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
include(CTest)
function(diffzilla_warnings target)
endfunction()
include("{root}/cmake/DiffzillaTests.cmake")
option(SAMPLE_BAD_LIST "" OFF)
option(SAMPLE_NOTHING_REGISTERED "" OFF)
option(SAMPLE_CASE_REMOVED "" OFF)
set(sample_defines "")
foreach(name IN ITEMS SAMPLE_BAD_LIST SAMPLE_NOTHING_REGISTERED SAMPLE_CASE_REMOVED)
    if(${{name}})
        list(APPEND sample_defines ${{name}}=1)
    endif()
endforeach()
diffzilla_add_test(sample SOURCES "{root}/tests/test_case_sample.cpp" INCLUDES "{root}/tests" DEFINES ${{sample_defines}} LABELS spec)
diffzilla_add_test(alone TARGET diffzilla_alone_tests SOURCES "{root}/tests/test_case_sample.cpp" INCLUDES "{root}/tests" ONE_ENTRY)
diffzilla_add_workflow(inventory_probe probe.py)
diffzilla_finish_tests()
"""


class Project:
    """A configured and built copy of the guard project, in one temporary folder per test class."""

    def __init__(self, root):
        self.root = pathlib.Path(root)
        self.build_dir = self.root / "b"
        (self.root / "tests").mkdir(parents=True)
        (self.root / "CMakeLists.txt").write_text(PROJECT.format(root=ROOT.as_posix()), encoding="utf-8")
        (self.root / "probe.py").write_text("", encoding="utf-8")

    def configure(self, **options):
        command = [CMAKE, "-S", str(self.root), "-B", str(self.build_dir), "-G", GENERATOR]
        if PLATFORM:
            command += ["-A", PLATFORM]
        command += [f"-DPython3_EXECUTABLE={PYTHON}", f"-DPYTHON={PYTHON}"]
        for name in ("SAMPLE_BAD_LIST", "SAMPLE_NOTHING_REGISTERED", "SAMPLE_CASE_REMOVED"):
            command.append(f"-D{name}={'ON' if options.get(name) else 'OFF'}")
        done = subprocess.run(command, capture_output=True, text=True)
        assert done.returncode == 0, done.stdout + done.stderr

    def build(self):
        return subprocess.run([CMAKE, "--build", str(self.build_dir), "--config", "Release"], capture_output=True, text=True)

    def gaps(self, *rows):
        (self.root / "tests" / "known_gaps.tsv").write_text("".join(row + "\n" for row in rows), encoding="utf-8")

    def ctest(self, *arguments):
        return subprocess.run([CTEST, "--test-dir", str(self.build_dir), "-C", "Release", *arguments], capture_output=True, text=True)

    def names(self):
        out = self.ctest("--show-only=json-v1")
        return [test["name"] for test in json.loads(out.stdout)["tests"]]

    def tests(self):
        out = self.ctest("--show-only=json-v1")
        return {test["name"]: test for test in json.loads(out.stdout)["tests"]}

    def outcome(self, name):
        """The exit code of ctest and everything it said for exactly one test."""
        done = self.ctest("-R", "^" + name.replace(".", "[.]") + "$", "--output-on-failure", "--no-tests=error")
        return done.returncode, done.stdout + done.stderr


class Guards(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp(prefix="diffzilla-registration-")
        cls.project = Project(cls.folder)
        cls.project.configure()
        built = cls.project.build()
        assert built.returncode == 0, built.stdout + built.stderr
        cls.sample = cls.project.build_dir / "Release" / "diffzilla_sample_tests.exe"

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.folder, ignore_errors=True)

    def setUp(self):
        self.project.gaps()

    def run_sample(self, *arguments, **environment):
        env = {**os.environ, **environment}
        return subprocess.run([str(self.sample), *arguments], capture_output=True, text=True, env=env)

    # The program's side of the protocol.
    def test_list_names_every_case(self):
        listed = self.run_sample("--list").stdout.split()
        self.assertEqual(listed[0], "passes")
        self.assertIn("checks_twice", listed)

    def test_run_all_reports_every_failure_and_keeps_going(self):
        done = self.run_sample()
        self.assertEqual(done.returncode, 1)
        for text in ("The known reason", "Another reason", "made no checks"):
            self.assertIn(text, done.stderr)
        self.assertIn("PASS checks_twice", done.stdout)
        self.assertIn(" failed, ", done.stdout)

    def test_a_failure_says_where(self):
        self.assertIn("test_case_sample.cpp", self.run_sample("--case", "fails_for_another_reason").stderr)

    def test_a_case_with_no_checks_fails(self):
        self.assertEqual(self.run_sample("--case", "checks_nothing").returncode, 1)
        self.assertEqual(self.run_sample("--case", "waives_its_checks").returncode, 0)

    def test_a_skip_exits_77(self):
        self.assertEqual(self.run_sample("--case", "skips").returncode, 77)

    def test_unknown_input_is_refused(self):
        self.assertEqual(self.run_sample("--case", "no_such_case").returncode, 2)
        self.assertEqual(self.run_sample("--nonsense").returncode, 2)

    def test_a_program_keeps_its_own_modes(self):
        marker = pathlib.Path(self.folder) / "marker.txt"
        self.assertEqual(self.run_sample("--marker", str(marker)).returncode, 0)
        self.assertEqual(marker.read_text(encoding="utf-8"), "own mode\n")

    def test_a_check_can_be_forced_to_fail(self):
        self.assertEqual(self.run_sample("--case", "checks_twice").returncode, 0)
        for position in ("1", "2"):
            self.assertEqual(self.run_sample("--case", "checks_twice", DIFFZILLA_TEST_FAIL_CHECK=position).returncode, 1)

    # What ctest does with it.
    def test_each_case_is_its_own_test(self):
        names = self.project.names()
        self.assertIn("sample.passes", names)
        self.assertIn("sample.checks_twice", names)
        self.assertIn("alone", names, "ONE_ENTRY keeps the plain name")
        self.assertNotIn("alone.passes", names)
        self.assertEqual(self.project.outcome("sample.passes")[0], 0)
        self.assertNotEqual(self.project.outcome("sample.fails_for_another_reason")[0], 0)

    def test_a_skip_shows_as_skipped(self):
        code, text = self.project.outcome("sample.skips")
        self.assertEqual(code, 0)
        self.assertIn("Skipped", text)

    def test_nothing_selected_is_an_error(self):
        self.assertEqual(self.project.ctest("-R", "^nothing_like_this$", "--no-tests=error").returncode, 8)

    def test_labels_select_cases(self):
        out = self.project.ctest("-N", "-L", "spec").stdout
        self.assertIn("sample.passes", out)
        self.assertNotIn(" alone", out)

    # Known gaps, as tests/known_gaps.tsv describes them.
    def gap(self, case, text="The known reason", rule="B-7"):
        return "\t".join([rule, "sample." + case, text, "docs/decisions/x.md", "Fixture row."])

    def test_a_known_gap_stays_green_and_is_labelled(self):
        self.project.gaps(self.gap("fails_with_a_known_reason"))
        code, _ = self.project.outcome("sample.fails_with_a_known_reason")
        self.assertEqual(code, 0)
        self.assertIn("sample.fails_with_a_known_reason", self.project.ctest("-N", "-L", "known-gap").stdout)
        self.assertIn("sample.fails_with_a_known_reason", self.project.ctest("-N", "-L", "rule:B-7").stdout)

    def test_a_closed_gap_goes_red(self):
        self.project.gaps(self.gap("passes"))
        code, text = self.project.outcome("sample.passes")
        self.assertNotEqual(code, 0)
        self.assertIn("GAP CLOSED", text)

    def test_the_wrong_failure_goes_red(self):
        self.project.gaps(self.gap("fails_for_another_reason"))
        code, text = self.project.outcome("sample.fails_for_another_reason")
        self.assertNotEqual(code, 0)
        self.assertIn("WRONG FAILURE", text)

    def test_a_row_for_a_missing_case_goes_red(self):
        self.project.gaps(self.gap("no_longer_here"))
        names = [name for name in self.project.names() if name.startswith("known_gaps.STALE")]
        self.assertEqual(len(names), 1, names)
        self.assertNotEqual(self.project.outcome(names[0])[0], 0)

    def test_a_row_missing_a_field_goes_red(self):
        self.project.gaps("B-7\tsample.passes\tOnly three fields")
        names = [name for name in self.project.names() if name.startswith("known_gaps.BAD_ROW")]
        self.assertEqual(len(names), 1, names)
        self.assertNotEqual(self.project.outcome(names[0])[0], 0)

    # The inventory.
    def inventory(self, rows, *arguments):
        path = pathlib.Path(self.folder) / "inventory.tsv"
        path.write_text("# test\tconfigurations\tgroup\n" + "".join(row + "\n" for row in rows), encoding="utf-8")
        return subprocess.run([PYTHON, "-I", str(ROOT / "tools" / "check_test_inventory.py"), "--ctest", CTEST,
                               "--build-dir", str(self.project.build_dir), "--config", "Release", "--inventory", str(path),
                               *arguments], capture_output=True, text=True), path

    def rows(self, group="core"):
        return [f"{name}\t*\t{group}" for name in self.project.names()]

    def test_inventory_accepts_what_is_there(self):
        self.assertEqual(self.inventory(self.rows())[0].returncode, 0)

    def test_inventory_catches_a_vanished_test(self):
        done, _ = self.inventory(self.rows() + ["sample.was_removed\t*\tcore"])
        self.assertEqual(done.returncode, 1)
        self.assertIn("VANISHED sample.was_removed", done.stdout)

    def test_inventory_catches_a_new_test(self):
        done, _ = self.inventory(self.rows()[1:])
        self.assertEqual(done.returncode, 1)
        self.assertIn("NEW ", done.stdout)

    def test_inventory_leaves_a_disabled_group_alone(self):
        rows = self.rows() + ["optional.only_with_a_feature\t*\tgui"]
        self.assertEqual(self.inventory(rows)[0].returncode, 0)
        self.assertEqual(self.inventory(rows, "--enable", "gui")[0].returncode, 1)

    def test_inventory_knows_configurations(self):
        rows = self.rows() + ["debug.only\tDebug\tcore"]
        self.assertEqual(self.inventory(rows)[0].returncode, 0)

    def test_inventory_update_writes_the_difference(self):
        done, path = self.inventory(self.rows()[1:] + ["sample.was_removed\t*\tcore"], "--update")
        self.assertEqual(done.returncode, 0)
        text = path.read_text(encoding="utf-8")
        self.assertNotIn("sample.was_removed", text)
        self.assertIn(self.project.names()[0], text)


class Damage(unittest.TestCase):
    """Each of these rebuilds, so they share one project and restore it."""

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp(prefix="diffzilla-registration-damage-")
        cls.project = Project(cls.folder)
        cls.project.configure()
        built = cls.project.build()
        assert built.returncode == 0, built.stdout + built.stderr

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_a_failed_listing_fails_the_build_and_shows_red(self):
        self.project.configure(SAMPLE_BAD_LIST=True)
        built = self.project.build()
        self.assertNotEqual(built.returncode, 0, "The build ignored a failed listing")
        self.assertIn("Test discovery failed for sample", built.stdout + built.stderr)
        names = [name for name in self.project.names() if name.startswith("sample.")]
        self.assertEqual(names, ["sample.NOT_DISCOVERED__build_it_or_read_the_build_log"])
        self.assertNotEqual(self.project.outcome(names[0])[0], 0)
        # Building again doesn't call it up to date.
        self.assertNotEqual(self.project.build().returncode, 0)

    def test_a_program_with_no_cases_fails_the_build(self):
        self.project.configure(SAMPLE_NOTHING_REGISTERED=True)
        built = self.project.build()
        self.assertNotEqual(built.returncode, 0)
        names = [name for name in self.project.names() if name.startswith("sample.")]
        self.assertEqual(names, ["sample.NOT_DISCOVERED__build_it_or_read_the_build_log"])

    def test_a_removed_case_leaves_the_list_and_the_inventory_sees_it(self):
        self.project.configure()
        self.assertEqual(self.project.build().returncode, 0)
        before = self.project.names()
        self.assertIn("sample.passes_until_removed", before)
        inventory = pathlib.Path(self.folder) / "inventory.tsv"
        inventory.write_text("".join(f"{name}\t*\tcore\n" for name in before), encoding="utf-8")
        self.project.configure(SAMPLE_CASE_REMOVED=True)
        self.assertEqual(self.project.build().returncode, 0)
        self.assertNotIn("sample.passes_until_removed", self.project.names())
        done = subprocess.run([PYTHON, "-I", str(ROOT / "tools" / "check_test_inventory.py"), "--ctest", CTEST,
                               "--build-dir", str(self.project.build_dir), "--config", "Release",
                               "--inventory", str(inventory)], capture_output=True, text=True)
        self.assertEqual(done.returncode, 1)
        self.assertIn("VANISHED sample.passes_until_removed", done.stdout)

    def test_no_configuration_says_so_once(self):
        self.project.configure()
        out = subprocess.run([CTEST, "--test-dir", str(self.project.build_dir), "-N"], capture_output=True, text=True).stdout
        self.assertIn("diffzilla_needs_a_configuration", out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cmake", required=True)
    parser.add_argument("--ctest", required=True)
    parser.add_argument("--generator", required=True)
    parser.add_argument("--platform", default="")
    known, rest = parser.parse_known_args()
    CMAKE, CTEST, GENERATOR, PLATFORM, PYTHON = known.cmake, known.ctest, known.generator, known.platform, sys.executable
    unittest.main(argv=[sys.argv[0], *rest], verbosity=2)
