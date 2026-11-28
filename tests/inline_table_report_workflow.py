"""Aggregate reports treat inline jump tables as part of their function.

Maps the authored synthetic switch function with its inline two-entry table as
a separate local data label, exports it, and compares the mapping with that
export: the table is a view of the function and the function matches, also
after renaming the label so the rebuilt label is no longer paired. The PE is
never executed.
"""
import argparse
import json
import struct
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from support.synthetic_fixture import image_bytes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    cli = args.cli.resolve()
    with tempfile.TemporaryDirectory(prefix="diffzilla-inline-table-") as directory:
        root = Path(directory)
        image = root / "image.exe"
        image.write_bytes(image_bytes())

        def run(*arguments, ok=True, code=None):
            result = subprocess.run([str(cli), *map(str, arguments)], capture_output=True, text=True,
                                    encoding="utf-8", timeout=120)
            passed = result.returncode == code if code is not None else (result.returncode == 0) == ok
            assert passed, (arguments, result.returncode, result.stdout[-800:], result.stderr[-800:])
            return result

        def export(project, out):
            # Every module is exported; bytes no module claims stay out of every object and exit 3.
            result = run("export", project, "--image", image, "--all", "--out", out, code=3)
            assert "Not complete:" in result.stdout and " blocked" not in result.stdout, result.stdout

        def edit(operations):
            digest = next(line.split()[-1] for line in run("inspect", project).stdout.splitlines()
                          if line.startswith("Mapping snapshot"))
            text = f'schema_version = 1\ndescription = "inline table"\nbase_digest = "{digest}"\n'
            for operation in operations:
                text += "\n[[edit]]\n" + "".join(
                    f"{k} = {'true' if v is True else v if isinstance(v, int) and not isinstance(v, bool) else json.dumps(v)}\n"
                    for k, v in operation.items())
            request = root / "request.toml"
            request.write_text(text, encoding="utf-8", newline="\n")
            run("edit", project, "--changes", request)

        def report(objects):
            value = json.loads(run("diff", project, "--image", image, "--all", "--rebuilt-root", objects,
                                   "--format", "json").stdout)
            return value, {row["name"]: row for row in value["symbols"]}

        project = root / "project"
        run("new", project, "--image", image)
        text = next(line for line in (project / "sections.csv").read_text().splitlines() if ",.text," in line)
        edit([{"op": "module", "id": "m", "add": True, "name": "Switch", "object_path": "switch.obj"},
              {"op": "contribution", "id": "c", "add": True, "module": "m", "section": text.split(",")[0],
               "rva": 0x1100, "size": 0x28, "kind": "code", "alignment": 16},
              {"op": "symbol", "id": "f", "add": True, "name": "_demo_switch", "contribution": "c", "rva": 0x1100,
               "binding": "external", "kind": "function", "size": 0x28},
              {"op": "symbol", "id": "t", "add": True, "name": "dwTable", "contribution": "c", "rva": 0x1120,
               "binding": "local", "kind": "data", "size": 8},
              {"op": "relocation", "id": "r0", "add": True, "contribution": "c", "source": 0x1108, "kind": "dir32",
               "target": "t", "addend": 0, "observed_target": 0x1120, "state": "accepted"},
              {"op": "relocation", "id": "r1", "add": True, "contribution": "c", "source": 0x1120, "kind": "dir32",
               "target": "f", "addend": 0x10, "observed_target": 0x1110, "state": "accepted"},
              {"op": "relocation", "id": "r2", "add": True, "contribution": "c", "source": 0x1124, "kind": "dir32",
               "target": "f", "addend": 0x18, "observed_target": 0x1118, "state": "accepted"}])
        # Like a MASM procedure, the rebuilt function carries no size, so neither
        # side declares the table as a storage range; the mapping keeps its size.
        edit([{"op": "symbol", "id": "f", "clear": ["size"]}])
        package = root / "package"
        export(project, package)
        edit([{"op": "symbol", "id": "f", "size": 0x28}])

        value, rows = report(package / "objects")
        assert value["summary"]["strict_percent"] == 100.0 and value["summary"]["analysis_complete"], value["summary"]
        assert rows["_demo_switch"]["strict_percent"] == 100.0 and rows["_demo_switch"]["disposition"] == "included"
        assert rows["dwTable"]["disposition"] == "view" and rows["dwTable"]["owner_id"] == "f", rows["dwTable"]
        assert not any(row.get("base_only") for row in value["symbols"]), value["symbols"]

        # Under an IDA-style name the rebuilt label stays unpaired, yet it is still
        # part of the function rather than an unclassified rebuilt definition.
        edit([{"op": "symbol", "id": "t", "name": "jpt_401105"}])
        value, rows = report(package / "objects")
        assert value["summary"]["strict_percent"] == 100.0 and value["summary"]["analysis_complete"], value["summary"]
        assert rows["jpt_401105"]["disposition"] == "view", rows["jpt_401105"]
        assert "dwTable" not in rows and not any(row.get("base_only") for row in value["symbols"]), sorted(rows)
        # A function-debug marker (class 101) inside the function is neither a
        # rebuilt definition nor the end of the function. It keeps the label's
        # value, so the relocation naming it still has the same destination.
        markers = root / "markers"
        markers.mkdir()
        data = bytearray((package / "objects" / "switch.obj").read_bytes())
        table, count = struct.unpack_from("<II", data, 8)
        at = next(table + 18 * i for i in range(count) if data[table + 18 * i:table + 18 * i + 8] == b"dwTable\0")
        data[at:at + 8] = b".lf\0\0\0\0\0"
        data[at + 16] = 101
        (markers / "switch.obj").write_bytes(bytes(data))
        value, rows = report(markers)
        assert ".lf" not in rows and value["summary"]["analysis_complete"], sorted(rows)
        assert rows["_demo_switch"]["strict_percent"] == 100.0, rows["_demo_switch"]
        # The table entries compare by function-relative destination under either name.
        single = run("diff", project, "--image", image, "--rebuilt-object", package / "objects" / "switch.obj",
                     "--symbol", "f").stdout
        assert "100.00% strict" in single and "jmp dword ptr [eax*4+jpt_401105] | " in single, single
    print("Inline table reports: view disposition, function match and unpaired rebuilt labels passed")


if __name__ == "__main__":
    main()
