"""Exercise the representative-suite runner on a project built with the native CLI."""
import argparse
import json
import shutil
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

from support.export_fixture import build, contribution_starting
from support.native_model import model

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import native_files
import project_format
import verify_export_suite as suite

CLI = None
WORK = None


def snapshot(project):
    """The manifest and every mapping file it lists."""
    return {name: (project / name).read_bytes() for name in ["project.toml", *project_format.project_files(project)]}


class SuiteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.built = tempfile.TemporaryDirectory(prefix="suite-fixture-", dir=WORK)
        # A REL32 addend of -4 matches the image, so only the field at 0x100C differs from it.
        runner = build(CLI, Path(cls.built.name) / "workspace", "sample", -4)
        cls.source, cls.source_image = runner.project, runner.image
        value = model(runner.project)
        cls.parent = contribution_starting(value, 0x1080)["id"]

    @classmethod
    def tearDownClass(cls):
        cls.built.cleanup()

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="suite-", dir=WORK)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.project = self.root / "project"
        shutil.copytree(self.source, self.project, ignore=shutil.ignore_patterns(".local"))
        self.image = self.root / "fixture.exe"
        shutil.copyfile(self.source_image, self.image)
        self.before = snapshot(self.project)
        self.profile = self.root / "profile.toml"
        self.profile.write_text(f'''schema_version = 1
[[module]]
name = "sample"
expected = "pass"
counts = {{ sections = 3, relocations = 5, bindings_differing_from_image = 1 }}
[[module]]
name = "unrelated"
expected = "blocked"
errors = ["overlapping-contributions {self.parent}"]
''', encoding="utf-8")

    def run_gate(self, name="results"):
        return suite.run_suite(CLI, self.project, self.image, self.profile, self.root / name)

    def test_positive_and_exact_negative_gate_are_repeatable(self):
        first = self.run_gate()
        self.assertEqual(first["status"], "passed")
        self.assertEqual(first["counts"], {"passed": 1, "expected_block": 1, "failed": 0})
        self.assertFalse((self.root / "results/02/export").exists())
        self.assertEqual(first, self.run_gate("repeated"))
        self.assertEqual(self.before, snapshot(self.project))
        with self.assertRaisesRegex(ValueError, "must be new"):
            self.run_gate()

    def test_unexpected_blocker_is_failure(self):
        self.profile.write_text(self.profile.read_text(encoding="utf-8").replace(
            "overlapping-contributions", "unexpected-code"), encoding="utf-8")
        report = self.run_gate()
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["modules"][1]["status"], "failed")
        self.assertIn("Exact expected blocking diagnostics", report["modules"][1]["error"])
        self.assertFalse((self.root / "results/02/export").exists())

    def add_global_blocker(self):
        # An edit request can only remove a stored diagnostic, so this one is written to the files directly.
        header = native_files.HEADERS["diagnostics"].split(",")
        rows = [[row[key] for key in header] for row in project_format.family_rows(self.project, "diagnostics")]
        rows.append(["error", "zz-global", "", "", "Additional project-wide failure"])
        for path in project_format.family_files(self.project, "diagnostics"):
            path.unlink()
        for name, data in native_files.auxiliary_files("diagnostics", rows).items():
            (self.project / name).parent.mkdir(parents=True, exist_ok=True)
            (self.project / name).write_bytes(data)
        project_format.relist(self.project)
        blocked = self.profile.read_text(encoding="utf-8").split('[[module]]\nname = "unrelated"', 1)[1]
        self.profile.write_text('schema_version = 1\n[[module]]\nname = "unrelated"' + blocked, encoding="utf-8")

    def test_extra_global_blocker_is_not_silently_ignored(self):
        self.add_global_blocker()
        report = self.run_gate()
        self.assertEqual(report["status"], "failed")
        self.assertIn("Exact expected blocking diagnostics", report["modules"][0]["error"])
        self.assertIn("zz-global", report["modules"][0]["error"])

    def test_expected_global_blocker_uses_code_without_entity(self):
        self.add_global_blocker()
        self.profile.write_text(self.profile.read_text(encoding="utf-8").replace(
            "errors = [", 'errors = ["zz-global", '), encoding="utf-8")
        report = self.run_gate()
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["modules"][0]["status"], "expected_block")
        self.assertIn("zz-global", report["modules"][0]["errors"])

    def test_audited_count_drift_fails(self):
        self.profile.write_text(self.profile.read_text(encoding="utf-8").replace(
            "relocations = 5", "relocations = 6"), encoding="utf-8")
        report = self.run_gate()
        self.assertEqual(report["status"], "failed")
        self.assertIn("Audited count relocations", report["modules"][0]["error"])

    def test_unexpected_success_is_failure(self):
        self.profile.write_text('''schema_version = 1
[[module]]
name = "sample"
expected = "blocked"
errors = ["made-up-error absent"]
''', encoding="utf-8")
        report = self.run_gate()
        self.assertEqual(report["status"], "failed")
        self.assertIn("Expected rejected export", report["modules"][0]["error"])

    def test_reports_native_scope(self):
        report = self.run_gate("native")
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["verification_scope"], "native")
        self.assertEqual(report["modules"][1]["status"], "expected_block")
        detail = json.loads((self.root / "native/01/verification.json").read_text(encoding="utf-8"))
        self.assertEqual(detail["verification_scope"], "native")

    def test_profile_refuses_a_scope_key(self):
        original = self.profile.read_text(encoding="utf-8")
        selected = 'name = "sample"\nexpected = "pass"'
        scoped = self.root / "scoped.toml"
        scoped.write_text(original.replace(selected, selected + '\nscope = "native"'), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Unknown suite case key"):
            suite.run_suite(CLI, self.project, self.image, scoped, self.root / "scoped-results")
        self.assertFalse((self.root / "scoped-results").exists())

    def test_whole_project_export_audits_every_case_from_one_package(self):
        report = suite.run_suite(CLI, self.project, self.image, self.profile,
                                 self.root / "whole", whole_project=True)
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["counts"], {"passed": 1, "expected_block": 1, "failed": 0})
        self.assertEqual(report["package_counts"]["blocked"], 1)
        self.assertEqual(len(report["export_id"]), 64)
        units = {row["id"]: row for row in suite.verifier.rows_at(self.root / "whole/export", "units")}
        self.assertEqual({row["status"] for row in units.values()}, {"exported", "blocked"})
        self.assertFalse((self.root / "whole/01/export").exists())
        self.assertTrue((self.root / "whole/01/verification.json").is_file())

    def test_whole_project_export_reports_an_unexpected_block(self):
        self.profile.write_text("""schema_version = 1
[[module]]
name = "unrelated"
expected = "pass"
""", encoding="utf-8")
        report = suite.run_suite(CLI, self.project, self.image, self.profile,
                                 self.root / "whole", whole_project=True)
        self.assertEqual(report["status"], "failed")
        self.assertIn("Expected an exported unit", report["modules"][0]["error"])

    def test_rebuilt_objects_are_copied(self):
        rebuilt = self.root / "rebuilt"
        rebuilt.mkdir()
        stub = bytes([0x4C, 0x01]) + bytes(18)
        (rebuilt / "sample.obj").write_bytes(stub)
        report = suite.run_suite(CLI, self.project, self.image, self.profile,
                                 self.root / "results", rebuilt)
        self.assertEqual(report["status"], "passed")
        self.assertEqual((self.root / "results/01/export/rebuilt/sample.obj").read_bytes(), stub)

    def test_missing_required_rebuilt_object_is_failure(self):
        rebuilt = self.root / "rebuilt"
        rebuilt.mkdir()
        report = suite.run_suite(CLI, self.project, self.image, self.profile,
                                 self.root / "results", rebuilt)
        self.assertEqual(report["status"], "failed")
        self.assertIn("Required rebuilt object is missing", report["modules"][0]["error"])
        self.assertFalse((self.root / "results/01/export").exists())

    def test_mixed_verified_snapshots_fail(self):
        original_verify = suite.verifier.verify
        for key in ("mapping_digest", "image_sha256"):
            def changed_digest(*args):
                report, reference = original_verify(*args)
                report[key] = "0" * 64
                return report, reference
            with mock.patch.object(suite.verifier, "verify", side_effect=changed_digest):
                report = self.run_gate(key)
            self.assertEqual(report["status"], "failed")
            self.assertIn("initial", report["modules"][0]["error"])

    def test_lexical_symlink_output_is_rejected_before_resolution(self):
        out = self.root / "results"
        original_is_symlink = Path.is_symlink
        def is_symlink(path):
            return path == out or original_is_symlink(path)
        with mock.patch.object(Path, "is_symlink", is_symlink):
            with self.assertRaisesRegex(ValueError, "must be new"):
                self.run_gate()
        self.assertFalse(out.exists())

    def test_paths_and_profile_preconditions(self):
        for name in ("../escape.obj", "/absolute.obj", "C:/absolute.obj", "a\\b.obj"):
            with self.assertRaisesRegex(ValueError, "Unsafe"):
                suite.relative_path(self.root, name)
        with self.assertRaisesRegex(ValueError, "outside input"):
            suite.run_suite(CLI, self.project, self.image, self.profile, self.project / "results")
        self.assertFalse((self.project / "results").exists())
        self.profile.write_text(self.profile.read_text(encoding="utf-8").replace(
            'name = "unrelated"', 'name = "sample"'), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "unique"):
            self.run_gate()
        self.assertFalse((self.root / "results").exists())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    args = parser.parse_args()
    CLI, WORK = args.cli.resolve(), args.work_dir.resolve()
    WORK.mkdir(parents=True, exist_ok=True)
    unittest.main(argv=[sys.argv[0]])
