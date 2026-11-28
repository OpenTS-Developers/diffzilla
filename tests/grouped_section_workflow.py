"""Reviewed grouped COFF section names: format, edits, export, verification and diff.

Builds an authored synthetic PE project, names one allocation .data$XCU and
checks the native records, the package marker, the emitted long section name,
independent verification and placement findings. The PE is never executed.
"""
import argparse
import copy
import csv
import hashlib
import io
import json
from pathlib import Path
import sys as _sys
_sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import project_format  # noqa: E402  (derived schema and features, as the tool reads them)
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
import verify_grouped_sections as grouped
import verify_export
from replicated_package_workflow import rehash
from support.synthetic_fixture import image_bytes

GROUPED = ".data$XCU"


class Case:
    def __init__(self, cli, root):
        self.cli, self.root = cli, root
        self.image = root / "image.exe"
        self.image.write_bytes(image_bytes())

    def run(self, *arguments, ok=True, code=None):
        result = subprocess.run([str(self.cli), *map(str, arguments)], capture_output=True, text=True,
                                encoding="utf-8", timeout=120)
        passed = result.returncode == code if code is not None else (result.returncode == 0) == ok
        assert passed, (arguments, result.returncode, result.stdout[-600:], result.stderr[-600:])
        return result

    def digest(self, project):
        lines = self.run("inspect", project).stdout.splitlines()
        return next(line.split()[-1] for line in lines if line.startswith("Mapping snapshot"))

    def edit(self, project, operations, ok=True):
        text = f'schema_version = 1\ndescription = "grouped"\nbase_digest = "{self.digest(project)}"\n'
        for operation in operations:
            text += "\n[[edit]]\n" + "".join(f"{key} = {json.dumps(value)}\n" if not isinstance(value, int) or
                                              isinstance(value, bool) else f"{key} = {value}\n"
                                              for key, value in operation.items())
        text = text.replace("= True\n", "= true\n")
        request = self.root / "request.toml"
        request.write_text(text, encoding="utf-8", newline="\n")
        return self.run("edit", project, "--changes", request, ok=ok)

    def project(self, name):
        project = self.root / name
        self.run("new", project, "--image", self.image)
        self.run("seed", project, "--image", self.image)
        sections = {r["name"]: r["id"] for r in csv.DictReader(io.StringIO((project / "sections.csv").read_text()))}
        self.source = next(csv.DictReader(io.StringIO((project / "sources.csv").read_text())))["id"]
        self.edit(project, [
            {"op": "module", "id": "init", "add": True, "name": "Init", "object_path": "init.obj"},
            {"op": "contribution", "id": "slot", "add": True, "module": "init", "section": sections[".data"],
             "rva": 0x4054, "size": 4, "kind": "data", "alignment": 4},
            {"op": "symbol", "id": "slot-symbol", "add": True, "name": "_slot", "contribution": "slot",
             "rva": 0x4054, "binding": "external", "kind": "data", "size": 4}])
        return project

    def group(self, project, name=GROUPED, ok=True, **extra):
        operation = {"op": "grouped-section", "id": "slot-group", "add": True, "contribution": "slot", "name": name,
                     "provenance": self.source + ":1", **extra}
        return self.edit(project, [operation], ok=ok)

    def export(self, project, out):
        # Every module is exported; bytes no module claims stay out of every object and exit 3.
        result = self.run("export", project, "--image", self.image, "--all", "--out", out, code=3)
        assert "Not complete:" in result.stdout and " blocked" not in result.stdout, result.stdout
        return out

    def diff(self, project, root, code):
        result = self.run("diff", project, "--image", self.image, "--all", "--rebuilt-root", root, "--format", "json",
                          code=code)
        rows = json.loads(result.stdout)["symbols"]
        assert len(rows) == 1, rows
        return rows[0]


def files(project):
    return {p.relative_to(project).as_posix(): p.read_bytes() for p in project.rglob("*")
            if p.is_file() and ".local" not in p.relative_to(project).parts}


def section_names(path):
    data = path.read_bytes()
    count, = struct.unpack_from("<H", data, 2)
    table, symbols = struct.unpack_from("<II", data, 8)
    strings = table + 18 * symbols
    names = []
    for index in range(count):
        raw = data[20 + 40 * index:28 + 40 * index].rstrip(b"\0").decode("ascii")
        if raw.startswith("/"):
            at = strings + int(raw[1:])
            raw = data[at:data.index(b"\0", at)].decode("ascii")
        names.append(raw)
    return names


def retarget(package, change):
    """Change the object, keep its declared hash consistent, and rehash the package."""
    obj = package / "objects" / "init.obj"
    data = bytearray(obj.read_bytes())
    change(data)
    obj.write_bytes(bytes(data))
    units = (package / "units.csv").read_text(encoding="utf-8")
    old = next(csv.DictReader(io.StringIO(units)))["sha256"]
    (package / "units.csv").write_text(units.replace(old, hashlib.sha256(data).hexdigest()), encoding="utf-8",
                                       newline="")
    rehash(package)


def verify(case, project, package):
    report, _ = verify_export.verify(project, package, case.image, "Init")
    assert report["status"] == "passed", report
    return report


def refused(case, project, package):
    try:
        verify_export.verify(project, package, case.image, "Init")
    except (AssertionError, ValueError, KeyError) as error:
        return str(error)
    raise AssertionError(("Corrupted grouped package accepted", package))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-grouped-") as directory:
        case = Case(args.cli.resolve(), Path(directory))
        plain = case.project("plain")
        plain_package = case.export(plain, case.root / "plain-package")
        assert "grouped_section_names" not in (plain_package / "export.toml").read_text()
        assert section_names(plain_package / "objects" / "init.obj") == [".data"]
        verify(case, plain, plain_package)
        controls = 0

        project = case.project("project")
        before = files(project)
        # Invalid names and dependencies refuse without changing the mapping.
        for name, extra in ((".text$x", {}), (".data", {}), (".data$", {}), ("$XCU", {}), ("/4", {}),
                            (".data$X CU", {}), (".data$" + "X" * 64, {}),
                            (GROUPED, {"contribution": "missing"}), (GROUPED, {"provenance": "bad"})):
            result = case.group(project, name, ok=False, **extra)
            assert files(project) == before, (name, extra)
            controls += 1
        case.group(project)
        manifest = project_format.derived_manifest(project)
        assert manifest["schema_version"] == 3 and manifest["required_features"].get("grouped-section-names") == 1, manifest
        rows = [r for p in sorted(project.glob("evidence/*.csv"))
                for r in csv.DictReader(io.StringIO(p.read_text(encoding="utf-8")))]
        record = next(r for r in rows if r["kind"] == "grouped-section-v1")
        assert (record["id"], record["entity"], json.loads(record["detail"])) == \
            ("slot-group", "slot", {"version": 1, "name": GROUPED}), record
        # One name per contribution, and removal only removes grouped records.
        result = case.edit(project, [{"op": "grouped-section", "id": "second", "add": True, "contribution": "slot",
                                      "name": ".data$XCA", "provenance": case.source + ":1"}], ok=False)
        assert "already has a grouped section name" in result.stderr + result.stdout
        other = next(r for r in rows if r["kind"] != "grouped-section-v1")["id"]
        result = case.edit(project, [{"op": "grouped-section", "id": other, "remove": True}], ok=False)
        assert "record kind differs" in result.stderr + result.stdout
        controls += 2

        package = case.export(project, case.root / "package")
        assert "grouped_section_names = true\n" in (package / "export.toml").read_text()
        assert section_names(package / "objects" / "init.obj") == [GROUPED]
        verify(case, project, package)
        # The native reader accepts the marker and checks the package against its own object.
        result = case.run("diff", "-", "--target", f"package:{package}", "--all", "--rebuilt-root", package,
                          "--image", case.image, code=0)
        assert "100.00% strict" in result.stdout, result.stdout
        # Independent refusals of rehashed packages.
        for label, change in (
                ("marker-missing", lambda p: (p / "export.toml").write_text(
                    (p / "export.toml").read_text().replace("grouped_section_names = true\n", ""), newline="\n")),
                ("marker-false", lambda p: (p / "export.toml").write_text(
                    (p / "export.toml").read_text().replace("grouped_section_names = true", "grouped_section_names = false"),
                    newline="\n"))):
            out = case.root / label
            shutil.copytree(package, out)
            change(out)
            rehash(out)
            refused(case, project, out)
            # Without the project, a missing marker reads as an ordinary package;
            # the native reader refuses only an unsupported version.
            if label == "marker-version":
                case.run("diff", "-", "--target", f"package:{out}", "--all", "--rebuilt-root", out,
                         "--image", case.image, ok=False)
            controls += 1
        for label, suffix in (("suffix", b"XCA"), ("ungrouped", None)):
            out = case.root / label
            shutil.copytree(package, out)

            def change(data, suffix=suffix):
                table, symbols = struct.unpack_from("<II", data, 8)
                at = data.index(GROUPED.encode() + b"\0", table + 18 * symbols)
                if suffix:
                    data[at + 6:at + 9] = suffix
                else:  # A short inline name replaces the long-name reference.
                    data[20:28] = b".data\0\0\0"
            retarget(out, change)
            message = refused(case, project, out)
            assert "Raw section" in message or "section" in message.lower(), message
            controls += 1
        # A stored feature table and a newer manifest revision fail closed on reload.
        for label, transform in (("feature", lambda s: s + "\n[required_features]\ngrouped-section-names = 1\n"),
                                 ("revision", lambda s: s.replace("revision = 2\n", "revision = 3\n"))):
            bad = case.root / label
            shutil.copytree(project, bad, ignore=shutil.ignore_patterns(".local"))
            (bad / "project.toml").write_text(transform((bad / "project.toml").read_text()), newline="\n")
            case.run("check", bad, ok=False)
            controls += 1
        bad = case.root / "kind-v2"
        shutil.copytree(project, bad, ignore=shutil.ignore_patterns(".local"))
        for path in bad.glob("evidence/*.csv"):
            path.write_text(path.read_text(encoding="utf-8").replace("grouped-section-v1", "grouped-section-v2"),
                            encoding="utf-8", newline="")
        case.run("check", bad, ok=False)
        controls += 1

        # Independent reader controls over in-memory records.
        manifest = {"schema_version": 3, "required_features": {"grouped-section-names": 1}}
        contributions = {"slot": {"section": "s"}}
        sections = {"s": {"name": ".data"}}
        good = {"id": "g", "kind": "grouped-section-v1", "entity": "slot", "source": "x", "record": "1",
                "detail": json.dumps({"version": 1, "name": GROUPED})}
        assert grouped.grouped_names(manifest, {"g": good}, contributions, sections) == {"slot": GROUPED}
        for mutate in (lambda r: r.update(detail=json.dumps({"version": 1, "name": ".text$x"})),
                       lambda r: r.update(detail='{"version":1,"name":".data$XCU","name":".data$XCA"}'),
                       lambda r: r.update(detail=json.dumps({"version": 2, "name": GROUPED})),
                       lambda r: r.update(kind="grouped-section-v2"),
                       lambda r: r.update(entity="missing"),
                       lambda r: r.update(source="")):
            row = copy.deepcopy(good)
            mutate(row)
            try:
                grouped.grouped_names(manifest, {"g": row}, contributions, sections)
            except (ValueError, KeyError):
                controls += 1
                continue
            raise AssertionError(("Invalid grouped record accepted", row))
        try:
            grouped.grouped_names({"schema_version": 3, "required_features": {}}, {"g": good}, contributions, sections)
            raise AssertionError("Record without feature accepted")
        except ValueError:
            controls += 1

        # Placement: reviewed differences are findings; unreviewed ones are advice.
        row = case.diff(project, package / "objects", 0)
        assert row["placement_matches"] and not row["diagnostics"] and row["strict_percent"] == 100.0, row
        row = case.diff(project, plain_package / "objects", 3)
        assert not row["placement_matches"], row
        assert row["diagnostics"] == [f"Grouped section differs: mapping emits {GROUPED}, rebuilt uses .data"], row
        row = case.diff(plain, package / "objects", 0)
        assert row["placement_matches"] and not row["diagnostics"], row
        assert any(f"mapping emits .data, rebuilt uses {GROUPED}" in a for a in row["annotations"]), row
        controls += 3
        # Removing the record restores the logical name; with no record left, no feature is derived.
        case.edit(project, [{"op": "grouped-section", "id": "slot-group", "remove": True}])
        assert "grouped-section-names" not in project_format.derived_manifest(project)["required_features"]
        repackaged = case.export(project, case.root / "removed")
        assert section_names(repackaged / "objects" / "init.obj") == [".data"]
        verify(case, project, repackaged)
        # With the record and its feature gone, the slot is unreviewed again, as in the plain project:
        # the grouped rebuilt name is advice, not a finding.
        row = case.diff(project, package / "objects", 0)
        assert row["placement_matches"] and not row["diagnostics"], row
        assert any(f"mapping emits .data, rebuilt uses {GROUPED}" in a for a in row["annotations"]), row
        controls += 1
    print(f"Grouped sections: exact records, long-name export, marker and placement checks; {controls} controls passed")


if __name__ == "__main__":
    main()
