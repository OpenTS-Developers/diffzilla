"""Weak declarations and the references that name them, recorded through an edit request.

The native weak fixture's project has one weak declaration and one reference that names it. They are taken
out, recorded again with `weak-declaration` and `weak-reference` operations, and must then be the same
records, export the same package and verify independently. Requests that would change where the reference
lands, name an unknown field or leave a reference without its declaration are refused and change nothing.
"""
import argparse
import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import verify_export  # noqa: E402

WEAK = ("weak-external-v1", "weak-reference-v1")


class Case:
    def __init__(self, cli, root, project, image):
        self.cli, self.root, self.project, self.image = cli, root, project, image

    def run(self, *arguments, ok=True, code=None):
        result = subprocess.run([str(self.cli), *map(str, arguments)], capture_output=True, text=True,
                                encoding="utf-8", timeout=120)
        passed = result.returncode == code if code is not None else (result.returncode == 0) == ok
        assert passed, (arguments, result.returncode, result.stdout[-800:], result.stderr[-800:])
        return result

    def digest(self):
        lines = self.run("inspect", self.project).stdout.splitlines()
        return next(line.split()[-1] for line in lines if line.startswith("Mapping snapshot"))

    def edit(self, operations, ok=True):
        text = f'schema_version = 1\ndescription = "weak"\nbase_digest = "{self.digest()}"\n'
        for operation in operations:
            text += "\n[[edit]]\n"
            for key, value in operation.items():
                text += f"{key} = {'true' if value is True else value if isinstance(value, int) else json.dumps(value)}\n"
        request = self.root / "request.toml"
        request.write_text(text, encoding="utf-8", newline="\n")
        return self.run("edit", self.project, "--changes", request, ok=ok)

    def export(self, name):
        out = self.root / name
        # Every module is exported; bytes no module claims stay out of every object and exit 3.
        result = self.run("export", self.project, "--image", self.image, "--all", "--out", out, code=3)
        assert "Not complete:" in result.stdout and " blocked" not in result.stdout, result.stdout
        return out


def evidence(project):
    return {row["id"]: row for path in sorted((project / "evidence").glob("*.csv"))
            for row in csv.DictReader(path.read_text(encoding="utf-8").splitlines())}


def strip_weak(project):
    for path in sorted((project / "evidence").glob("*.csv")):
        with path.open(encoding="utf-8", newline="") as stream:
            reader = csv.DictReader(stream)
            header, rows = reader.fieldnames, list(reader)
        with path.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=header, lineterminator="\n")
            writer.writeheader()
            writer.writerows(row for row in rows if row["kind"] not in WEAK)


def files(project):
    return {p.relative_to(project).as_posix(): p.read_bytes() for p in project.rglob("*")
            if p.is_file() and ".local" not in p.relative_to(project).parts}


def objects(package):
    return {p.relative_to(package).as_posix(): p.read_bytes() for p in (package / "objects").rglob("*") if p.is_file()}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-weak-edit-") as temporary:
        root = Path(temporary)
        work = root / "case"
        subprocess.run([str(args.driver.resolve()), "--work-dir", str(work)], check=True, timeout=60)
        case = Case(args.cli.resolve(), root, work / "project", work / "original.exe")
        recorded = {i: r for i, r in evidence(case.project).items() if r["kind"] in WEAK}
        declaration = next(r for r in recorded.values() if r["kind"] == "weak-external-v1")
        reference = next(r for r in recorded.values() if r["kind"] == "weak-reference-v1")
        d, p = json.loads(declaration["detail"]), json.loads(reference["detail"])
        assert p["declaration"] == declaration["id"]
        before_package = case.export("before")

        strip_weak(case.project)
        stripped = files(case.project)
        source = declaration["source"]
        declare = {"op": "weak-declaration", "id": declaration["id"], "add": True, "unit_kind": d["unit_kind"],
                   "unit": d["unit"], "name": d["name"], "fallback": declaration["entity"],
                   "fallback_kind": d["fallback_kind"], "search": d["search"],
                   "provenance": f"{source}:{declaration['record']}"}
        name = {"op": "weak-reference", "id": reference["id"], "add": True, "reference": reference["entity"],
                "declaration": declaration["id"], "context": p["context"], "addend": p["addend"],
                "provenance": f"{reference['source']}:{reference['record']}"}
        if p["source"]:
            name["source"] = p["source"]

        # Refusals change nothing.
        refusals = [
            [declare, {**name, "addend": p["addend"] + 1}],          # lands somewhere else
            [name],                                                   # names a declaration that is not there
            [{**declare, "search": 4}],                               # no such search mode
            [{**declare, "fallback_kind": "section"}],
            [{**declare, "detail": "{}"}],                            # unknown field
            [{**name, "addend": 1 << 31}],                            # outside signed 32 bits
            [{k: v for k, v in declare.items() if k != "name"}],      # missing name
            [{**declare, "provenance": source}],                      # provenance without a record
        ]
        for operations in refusals:
            case.edit(operations, ok=False)
            assert files(case.project) == stripped, operations

        case.edit([declare, name])
        after = {i: r for i, r in evidence(case.project).items() if r["kind"] in WEAK}
        assert set(after) == set(recorded)
        for i, row in after.items():
            assert {k: v for k, v in row.items() if k != "detail"} == \
                {k: v for k, v in recorded[i].items() if k != "detail"}, (row, recorded[i])
            assert json.loads(row["detail"]) == json.loads(recorded[i]["detail"]), (row, recorded[i])

        after_package = case.export("after")
        assert objects(after_package) == objects(before_package)
        packet = tomllib.loads((after_package / "export.toml").read_text(encoding="utf-8"))
        assert packet["revision"] == 2 and (after_package / "weak-externals-v1.csv").is_file(), packet
        report, _ = verify_export.verify(case.project, after_package, case.image, d["unit"])
        assert report["status"] == "passed" and report["weak_contracts"] == {
            "declarations": 1, "projected_references": 1, "ordinary_overrides": 0, "link_resolution": "not_run"}, report

        # A declaration a reference still names cannot go alone; both can go together.
        with_weak = files(case.project)
        case.edit([{"op": "weak-declaration", "id": declaration["id"], "remove": True}], ok=False)
        assert files(case.project) == with_weak
        case.edit([{"op": "weak-reference", "id": reference["id"], "remove": True},
                   {"op": "weak-declaration", "id": declaration["id"], "remove": True}])
        assert not any(r["kind"] in WEAK for r in evidence(case.project).values())
    print("weak_edit_request_workflow: records, export, verification and refusals passed")


if __name__ == "__main__":
    main()
