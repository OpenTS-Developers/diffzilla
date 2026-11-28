"""Fenced paths, bounded input reads, metadata shards and new-directory publication in tools/native_files.py."""
import csv
import errno
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import native_files  # noqa: E402


def table(files, name):
    result = []
    for path, data in sorted(files.items()):
        if path == name + ".csv" or path.startswith(name + "/"):
            result.extend(csv.DictReader(io.StringIO(data.decode("utf-8"))))
    return result


class NativeFilesTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="diffzilla-native-files-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.inputs = self.root / "inputs"
        self.inputs.mkdir()
        (self.inputs / "config.json").write_bytes(b'{"projects": []}\n')
        (self.inputs / "symbols.csv").write_bytes(b"0x401000,_entry,32,false\n")
        self.files = {"project.toml": b'format = "diffzilla-project"\n', "sections.csv": b"id,name,start,end\n"}

    def directory_link(self, link, target):
        try:
            os.symlink(target, link, target_is_directory=True)
        except OSError:
            if os.name != "nt":
                self.skipTest("Directory links are unavailable")
            result = subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(link), str(target)],
                                    capture_output=True, timeout=10)
            if result.returncode:
                self.skipTest("Directory symlinks and junctions are unavailable")
        self.addCleanup(self.remove_link, link)

    @staticmethod
    def remove_link(link):
        if os.path.lexists(link):
            try:
                link.unlink()
            except (IsADirectoryError, PermissionError):
                link.rmdir()

    def test_limits_can_only_be_lowered(self):
        for overrides in ({"files": 0}, {"files": 65}, {"depth": 65}, {"records": True},
                          {"file_bytes": native_files.INPUT_LIMITS["file_bytes"] + 1}):
            with self.subTest(overrides=overrides), self.assertRaisesRegex(ValueError, "between"):
                native_files.Limits(**overrides)
        with self.assertRaisesRegex(ValueError, "Unknown input limit"):
            native_files.Limits(unknown=1)
        limits = native_files.Limits(files=2, depth=3)
        self.assertEqual((limits.files, limits.depth, limits.records),
                         (2, 3, native_files.INPUT_LIMITS["records"]))

    def test_bounded_reads_reject_sparse_oversize_before_open(self):
        hostile = self.root / "oversized.json"
        with hostile.open("wb") as stream:
            stream.truncate(native_files.INPUT_LIMITS["file_bytes"] + 1)
        with mock.patch.object(native_files.os, "open", side_effect=AssertionError("must not read oversized file")):
            with self.assertRaisesRegex(ValueError, "byte budget"):
                native_files.InputReader().read(hostile)
        reader = native_files.InputReader(native_files.Limits(total_bytes=5, file_bytes=5))
        first, second = self.root / "first", self.root / "second"
        first.write_bytes(b"1234")
        second.write_bytes(b"12")
        self.assertEqual(reader.read(first), b"1234")
        self.assertEqual(reader.read(first), b"1234")  # cached bytes are not recharged
        with self.assertRaisesRegex(ValueError, "byte budget"):
            reader.read(second)
        counted = native_files.InputReader(native_files.Limits(files=1))
        counted.read(first)
        with self.assertRaisesRegex(ValueError, "file count"):
            counted.read(second)

    def test_json_duplicate_nonfinite_and_depth_refusals(self):
        malformed = ['{"projects": [], "projects": []}', '{"projects":[], "unused":NaN}',
                     '{"projects":[], "unused":Infinity}', '{"projects":[], "unused":-Infinity}',
                     '{"projects":[], "unused":1e9999}', "[" * 65 + "0" + "]" * 65]
        for text in malformed:
            with self.subTest(text=text[:40]), self.assertRaises(ValueError):
                native_files.InputReader().json(text.encode())
        self.assertEqual(native_files.InputReader().json(("[" * 64 + "0" + "]" * 64).encode()),
                         json.loads("[" * 64 + "0" + "]" * 64))
        # Brackets and escaped quotes inside strings do not affect depth.
        reader = native_files.InputReader(native_files.Limits(depth=1))
        value = {"text": '[{\\"' * 100}
        self.assertEqual(reader.json(json.dumps(value).encode()), value)
        for data in (b"[0,0,0]", b'{"a":0,"b":0}'):
            with mock.patch.object(native_files.json, "loads", side_effect=AssertionError("must not parse over-budget JSON")):
                with self.assertRaisesRegex(ValueError, "record budget"):
                    native_files.InputReader(native_files.Limits(records=3)).json(data)

    def test_csv_record_budget(self):
        reader = native_files.InputReader(native_files.Limits(records=2))
        with self.assertRaisesRegex(ValueError, "record budget"):
            reader.csv(b"a\nb\nc\n")
        self.assertEqual(native_files.InputReader().csv(b"\xef\xbb\xbfa,b\nc,d\n"), [["a", "b"], ["c", "d"]])

    def test_publication_never_replaces_competing_empty_directory(self):
        if os.name != "nt" and not sys.platform.startswith("linux"):
            self.skipTest("Actual atomic no-replace publication is unsupported on this platform")
        output = self.root / "competing"
        publish = native_files.publish_new_directory
        def competitor(temporary, destination):
            destination.mkdir()
            return publish(temporary, destination)
        with mock.patch.object(native_files, "publish_new_directory", side_effect=competitor):
            with self.assertRaises(FileExistsError):
                native_files.write_new_project(self.files, output)
        self.assertTrue(output.is_dir())
        self.assertEqual(list(output.iterdir()), [])
        self.assertFalse(list(self.root.glob(".competing.stage-*")))

    def test_publication_writes_exact_files_once(self):
        output = self.root / "native"
        files = dict(self.files, **{"contribs/00000000-00040000.csv": b"id\n"})
        native_files.write_new_project(files, output)
        actual = {path.relative_to(output).as_posix(): path.read_bytes() for path in output.rglob("*") if path.is_file()}
        self.assertEqual(actual, files)
        with self.assertRaises(FileExistsError):
            native_files.write_new_project(files, output)
        with self.assertRaisesRegex(ValueError, "parent directory must already exist"):
            native_files.write_new_project(files, self.root / "missing-parent" / "native")
        self.assertFalse(list(self.root.glob(".native.stage-*")))

    def test_linux_publication_flags_errors_and_unsupported_fail_closed(self):
        operation = mock.Mock(return_value=0)
        library = type("LibC", (), {"renameat2": operation})()
        with mock.patch.object(native_files.ctypes, "CDLL", return_value=library):
            native_files.linux_publish_noreplace("stage", "out")
            operation.assert_called_once_with(-100, b"stage", -100, b"out", 1)
            operation.return_value = -1
            with mock.patch.object(native_files.ctypes, "get_errno", return_value=errno.EEXIST):
                with self.assertRaises(FileExistsError):
                    native_files.linux_publish_noreplace("stage", "out")
            with mock.patch.object(native_files.ctypes, "get_errno", return_value=errno.ENOSYS):
                with self.assertRaises(OSError):
                    native_files.linux_publish_noreplace("stage", "out")
        with mock.patch.object(native_files.ctypes, "CDLL", return_value=object()):
            with self.assertRaisesRegex(ValueError, "requires Linux renameat2"):
                native_files.linux_publish_noreplace("stage", "out")
        with mock.patch.object(native_files.os, "name", "posix"), mock.patch.object(native_files.sys, "platform", "darwin"), \
                mock.patch.object(native_files.os, "rename", side_effect=AssertionError("unsafe fallback must not run")):
            with self.assertRaisesRegex(ValueError, "supported only"):
                native_files.publish_new_directory("stage", "out")

    def test_linked_input_ancestor_output_and_cleanup_refuse(self):
        link = self.root / "linked"
        self.directory_link(link, self.inputs)
        with self.assertRaisesRegex(ValueError, "Link/reparse"):
            native_files.InputReader().read(link / "config.json")
        with self.assertRaisesRegex(ValueError, "Link/reparse"):
            native_files.write_new_project(self.files, link / "native")
        self.assertFalse((self.inputs / "native").exists())
        stage = self.root / "stage"
        stage.mkdir()
        nested = stage / "redirected"
        self.directory_link(nested, self.inputs)
        with mock.patch.object(native_files.shutil, "rmtree", side_effect=AssertionError("must not delete linked stage")):
            with self.assertRaisesRegex(ValueError, "Link/reparse"):
                native_files.cleanup_stage(stage)
        self.assertEqual((self.inputs / "config.json").read_bytes(), b'{"projects": []}\n')

    def test_direct_input_file_symlinks_are_refused_before_read(self):
        link = self.root / "linked-input.csv"
        try:
            os.symlink(self.inputs / "symbols.csv", link)
        except OSError:
            self.skipTest("File symlinks are unavailable; junction/reparse cases run separately")
        self.addCleanup(self.remove_link, link)
        with mock.patch.object(native_files.os, "open", side_effect=AssertionError("must not open linked input")):
            with self.assertRaisesRegex(ValueError, "Link/reparse"):
                native_files.InputReader().read(link)

    def test_input_child_reparse_and_dangling_destinations_refuse(self):
        # This covers platforms without symlink privileges as well as real junction tests.
        target = self.inputs / "symbols.csv"
        original_lstat = Path.lstat
        def reparse(path, *args, **kwargs):
            info = original_lstat(path, *args, **kwargs)
            if path == target:
                return type("ReparseStat", (), {"st_mode": info.st_mode, "st_file_attributes": 0x400})()
            return info
        with mock.patch.object(Path, "lstat", reparse):
            with self.assertRaisesRegex(ValueError, "Link/reparse"):
                native_files.InputReader().read(target)
        dangling = self.root / "dangling"
        try:
            os.symlink(self.root / "never-created", dangling)
        except OSError:
            return  # Reparse logic above and junction test still run.
        self.addCleanup(self.remove_link, dangling)
        with self.assertRaisesRegex(ValueError, "Link/reparse"):
            native_files.write_new_project(self.files, dangling)
        self.assertFalse((self.root / "never-created").exists())

    def test_publication_rechecks_destination_and_retains_stage_fence(self):
        output = self.root / "native"
        def preflight():
            output.mkdir()
        with self.assertRaises(FileExistsError):
            native_files.write_new_project(self.files, output, preflight=preflight)
        self.assertEqual(list(output.iterdir()), [])
        self.assertFalse(list(self.root.glob(".native.stage-*")))
        output.rmdir()
        for name in ("../escaped", "/absolute", "a//b", "a\\b", "C:/drive", ""):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "Unsafe generated"):
                native_files.write_new_project({name: b"no"}, output)
        self.assertFalse((self.root / "escaped").exists())
        self.assertFalse(output.exists())

    def test_portable_object_paths_reject_windows_devices_and_invalid_components(self):
        invalid = ["", "/absolute", "C:/absolute", "a//b", "./unit", "../unit", "a/./b", "a/../b",
                   "a./unit", "a /unit", "a\\..\\unit", "name:stream", "name<part", "name>part",
                   'name"part', "name|part", "name?part", "name*part", "name\x00part", "name\tpart",
                   "name\npart", "name\rpart", "name\x1fpart", "con", "PRN", "AuX", "NUL",
                   "conin$", "ConOut$", "nested/NUL.ext", "CON/log", "COM0", "com9", "LPT0", "lpt9"]
        for name in invalid:
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError, "Unsafe module path"):
                    native_files.object_path(name)
        for name, expected in (("engine\\данные\\測試", "engine/данные/測試.obj"),
                               ("com10/unit", "com10/unit.obj"), ("Null", "Null.obj")):
            self.assertEqual(native_files.object_path(name), expected)

    def test_dense_shards_split_only_over_budget(self):
        small = [[f"record-{index}", "module", "section", hex(0x1000 + index), "0x1", "data", "", "false", ""] for index in range(5)]
        self.assertEqual(list(native_files.dense_files("contribs", small, 3)), ["contribs/00000000-00040000.csv"])
        rows = [[f"record-{index}", "module", "section", hex(0x1000 + index), "0x1", "data", "", "false", "p" * 900] for index in range(1000)]
        outside = ["outside", "module", "section", "0x40100", "0x1", "data", "", "false", ""]
        files = native_files.dense_files("contribs", rows + [outside], 3)
        self.assertNotIn("contribs/00000000-00040000.csv", files)
        self.assertIn("contribs/00040000-00080000.csv", files)
        self.assertEqual(len(files), 3)
        self.assertEqual(sum(len(list(csv.reader(io.StringIO(data.decode())))) - 1 for data in files.values()), 1001)
        self.assertTrue(all(len(data) <= 524288 for data in files.values()))
        compact = [[f"record-{index}", "module", "section", hex(0x1000 + index), "0x1", "data", "", "false", ""] for index in range(5000)]
        files = native_files.dense_files("contribs", compact, 3)
        self.assertEqual(len(files), 2)
        counts = [len(list(csv.reader(io.StringIO(data.decode())))) - 1 for data in files.values()]
        self.assertEqual(sorted(counts), [904, 4096])
        with self.assertRaisesRegex(ValueError, "64 KiB"):
            native_files.csv_bytes(["id"], [["x" * 65537]])
        with self.assertRaisesRegex(ValueError, "line breaks"):
            native_files.csv_bytes(["id"], [["a\nb"]])

    def test_auxiliary_hash_intervals_remain_coarse_and_preserve_keys(self):
        rows = [[f"id-{index:04d}", "kind", "", "source", "1", "detail"] for index in range(2000)]
        files = native_files.auxiliary_files("evidence", rows)
        self.assertEqual(list(files), ["evidence/idrange-00000000-100000000.csv"])
        self.assertEqual(len(table(files, "evidence")), 2000)
        self.assertEqual([row["id"] for row in table(files, "evidence")], sorted(row[0] for row in rows))
        rows = [[f"id-{index:04d}", "kind", "", "source", "1", "d" * 900] for index in range(900)]
        files = native_files.auxiliary_files("evidence", rows)
        self.assertEqual(len(files), 2)
        self.assertEqual(len(table(files, "evidence")), 900)
        for path, data in files.items():
            start, end = [int(value, 16) for value in Path(path).stem.removeprefix("idrange-").split("-")]
            records = list(csv.DictReader(io.StringIO(data.decode())))
            self.assertLessEqual(len(data), 524288)
            for record in records:
                key = int(hashlib.sha256(record["id"].encode()).hexdigest()[:8], 16)
                self.assertTrue(start <= key < end)
        diagnostics = [["warning", "code", "", "module", f"record {index}, " + "d" * 900] for index in range(900)]
        files = native_files.auxiliary_files("diagnostics", diagnostics)
        self.assertEqual(len(files), 2)
        self.assertEqual(len(table(files, "diagnostics")), 900)
        for path, data in files.items():
            start, end = [int(value, 16) for value in Path(path).stem.removeprefix("idrange-").split("-")]
            for record in list(csv.reader(io.StringIO(data.decode())))[1:]:
                encoded = io.StringIO(newline="")
                csv.writer(encoded, lineterminator="\n").writerow(record)
                key = int(hashlib.sha256(encoded.getvalue().encode()).hexdigest()[:8], 16)
                self.assertTrue(start <= key < end)


if __name__ == "__main__":
    unittest.main()
