"""Create fresh private synthetic projects through the native CLI.

Only the supplied mapper executable runs. Every edit/import is freshly guarded,
previews do not publish, and no failed or ambiguous mutation is retried.
"""

import hashlib
import json
import re
import subprocess
from pathlib import Path

from .synthetic_fixture import facts, image_bytes, comparison_object
from .native_model import (by_name, canonical_bytes, contribution_at, entity_inventory, model, number,
                        reference_at, section_at, assert_imported, assert_export_proof)
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from native_files import InputReader, Limits, fenced_path

MODULES = {"Workshop": "synthetic-module-workshop", "Storage": "synthetic-module-storage", "Empty": "synthetic-module-empty"}
TYPE_ID = "synthetic-type-array"


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")


def toml_request(digest, operations, description):
    text = f"schema_version = 1\ndescription = {json.dumps(description)}\nbase_digest = {json.dumps(digest)}\n"
    for operation in operations:
        text += "\n[[edit]]\n"
        for key, value in operation.items():
            text += key + " = " + json.dumps(value, ensure_ascii=False, allow_nan=False) + "\n"
    return text.encode("utf-8")


class Runner:
    def __init__(self, cli, workspace, project_name="project"):
        self.cli = fenced_path(Path(cli))
        if not self.cli.is_file() or self.cli.stat().st_size > 64 * 1024 * 1024:
            raise ValueError("Supply a bounded regular native mapper CLI")
        binary = InputReader(Limits(file_bytes=64 * 1024 * 1024, total_bytes=64 * 1024 * 1024)).read(self.cli)
        if hashlib.sha256(binary).hexdigest() == facts()["image_sha256"]:
            raise ValueError("The synthetic PE is NEVER executable input to the runner")
        self.workspace = fenced_path(Path(workspace))
        self.project = self.workspace / project_name
        self.image = self.workspace / "image" / "workshop.exe"
        self.requests = self.workspace / ("requests" if project_name == "project" else project_name + "-requests")
        self.requests.mkdir(exist_ok=True)
        self.steps = []
        self.sequence = 0
        version = self.run("--version").stdout.strip()
        if not version.startswith("diffzilla "):
            raise ValueError("The supplied tool is not the native mapper CLI")
        self.version = version

    def run(self, *arguments, expected=0):
        allowed = {expected} if isinstance(expected, int) else set(expected)
        result = subprocess.run([str(self.cli), *map(str, arguments)], cwd=self.workspace,
                                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        shown = [str(argument).replace(str(self.workspace), "WORK") for argument in arguments]
        stdout = result.stdout.replace(str(self.workspace), "WORK")
        stderr = result.stderr.replace(str(self.workspace), "WORK")
        self.steps.append({"command": ["diffzilla", *shown], "exit_code": result.returncode,
                           "expected_exit_codes": sorted(allowed), "stdout": stdout, "stderr": stderr})
        if result.returncode not in allowed:
            raise ValueError(f"Native CLI refused {shown!r}: exit {result.returncode}\n{result.stdout}\n{result.stderr}")
        return result

    def export(self, *arguments):
        """Export that must write every module: exit 0, or 3 only for bytes no module claims."""
        result = self.run("export", *arguments, expected={0, 3})
        blocked = re.search(r"\([1-9][0-9]* blocked", result.stdout)  # The summary prints "(0 blocked" too.
        if result.returncode == 3 and ("Not complete:" not in result.stdout or blocked):
            raise ValueError(f"Export blocked a module or exited 3 without unclaimed gaps\n{result.stdout}\n{result.stderr}")
        return result

    def report(self, *arguments):
        return json.loads(self.run(*arguments, "--json").stdout)

    def digest(self):
        output = self.run("inspect", self.project).stdout
        return next(line.removeprefix("Mapping snapshot ") for line in output.splitlines()
                    if line.startswith("Mapping snapshot "))

    def file(self, stem, raw, extension="toml"):
        self.sequence += 1
        path = self.requests / f"{self.sequence:03}-{stem}.{extension}"
        fenced_path(path, missing=True)
        with path.open("xb") as stream:
            stream.write(raw)
        return path

    def edit(self, operations, description, *, preview=True, expected=0):
        path = self.file(description.lower().replace(" ", "-"),
                         toml_request(self.digest(), operations, description))
        before = canonical_bytes(self.project)
        if preview:
            self.run("edit", self.project, "--changes", path, "--preview", expected=expected)
            if canonical_bytes(self.project) != before:
                raise ValueError("A native edit preview changed canonical metadata")
        result = self.run("edit", self.project, "--changes", path, expected=expected)
        if expected != 0 and canonical_bytes(self.project) != before:
            raise ValueError("A refused edit changed canonical metadata")
        return result

    def guarded(self, arguments, review, stem):
        path = self.file(stem, json_bytes(review), "json")
        before = canonical_bytes(self.project)
        self.report(*arguments, "--review", path, "--prepare")
        preview = self.report(*arguments, "--review", path, "--preview")
        if canonical_bytes(self.project) != before:
            raise ValueError("Reviewed import/assignment preview published metadata")
        committed = self.report(*arguments, "--review", path, "--commit", "--expected-review", preview["review_digest"])
        return committed



def module_operations():
    return [{"op": "module", "id": identity, "add": True, "name": name,
             "object_path": name.lower() + ".obj"} for name, identity in MODULES.items()]


def type_operation():
    return {"op": "type", "id": TYPE_ID, "add": True, "name": "Workshop DWORD array",
            "size": 0x40, "alignment": 4, "bundle": "types/workshop.toml"}


def make_modules(runner):
    runner.edit(module_operations(), "Create test modules")
    value = model(runner.project)
    runner.edit([{"op": "contribution", "id": "synthetic-contrib-spare", "add": True,
        "module": by_name(value["modules"], "Storage")["id"], "section": section_at(value, 0x4080, 0x4090)["id"],
        "rva": 0x4080, "size": 0x10, "kind": "data", "alignment": 4}], "Own spare data")
    runner.edit([type_operation()], "Provide an opaque array type")


def define_functions(runner):
    for spec in facts()["functions"].values():
        runner.run("sweep", runner.project, "--image", runner.image, "--rva", hex(spec["rva"]))
        result = runner.run("discover-function", runner.project, "--image", runner.image, "--rva", hex(spec["rva"]))
        if hex(spec["end"]) not in result.stdout.lower():
            raise ValueError("Native discovery did not report the authored primary end")
    runner.edit([{"op": "symbol", "id": "synthetic-symbol-" + key, "add": True, "name": spec["name"],
                  "rva": spec["rva"], "binding": "external", "kind": "function"}
                 for key, spec in facts()["functions"].items()], "Name ownerless functions")
    own_functions(runner)


def own_functions(runner):
    """Give each named function its Workshop code, then scan that code for references."""
    value = model(runner.project)
    symbols = [by_name(value["symbols"], spec["name"]) for spec in facts()["functions"].values()]
    module = by_name(value["modules"], "Workshop")["id"]
    section = section_at(value, 0x1000, 0x1128)["id"]
    operations = []
    for (key, spec), symbol in zip(facts()["functions"].items(), symbols):
        contribution = "synthetic-contrib-" + key
        operations.extend([
            {"op": "contribution", "id": contribution, "add": True, "module": module, "section": section,
             "rva": spec["rva"], "size": spec["size"], "kind": "code"},
            {"op": "symbol", "id": symbol["id"], "contribution": contribution},
        ])
    runner.edit(operations, "Own the named functions")
    for key in facts()["functions"]:
        runner.run("scan", runner.project, "--image", runner.image, "--contribution", "synthetic-contrib-" + key)
    after = model(runner.project)
    if any(by_name(after["symbols"], row["name"])["id"] != row["id"] for row in symbols):
        raise ValueError("Owning the functions replaced their symbol identities")


def define_data(runner):
    value = model(runner.project)
    storage = by_name(value["modules"], "Storage")["id"]
    operations = []
    for key, spec in facts()["objects"].items():
        contribution = "synthetic-contrib-" + key
        operations.extend([
            {"op": "contribution", "id": contribution, "add": True, "module": storage,
             "section": section_at(value, spec["rva"], spec["end"])["id"], "rva": spec["rva"],
             "size": spec["size"], "kind": spec["kind"], "alignment": 4},
            {"op": "symbol", "id": "synthetic-symbol-" + key, "add": True, "name": spec["name"],
             "rva": spec["rva"], "contribution": contribution, "kind": "data", "binding": "external"},
        ])
    operations.append({"op": "symbol", "id": "synthetic-symbol-array", "size": 0x40, "type": TYPE_ID})
    runner.edit(operations, "Define original data and BSS")


def review_references(runner):
    before = canonical_bytes(runner.project)
    runner.run("scan", runner.project, "--image", runner.image, "--module", "Workshop", "--preview")
    if canonical_bytes(runner.project) != before:
        raise ValueError("Scan preview published metadata")
    for name in ("Workshop", "Storage"):
        runner.run("scan", runner.project, "--image", runner.image, "--module", name)
    # Data fields require an explicit command; a scan only reports possible pointers.
    value = model(runner.project)
    operations = []
    all_specs = {**facts()["functions"], **facts()["objects"], **{r["key"]: r for r in facts()["imports"]}}
    for spec in [*facts()["references"], {"source": 0x4054, "target": 0x4008, "target_key": "array", "kind": "dir32"}]:
        if spec["source"] < 0x4000:
            continue
        owner = next(c for c in value["contribs"] if int(c["rva"], 0) <= spec["source"] and spec["source"] + 4 <= int(c["rva"], 0) + int(c["size"], 0))
        target = all_specs[spec["target_key"]]
        operations.append({"op": "relocation", "id": "synthetic-field-" + hex(spec["source"]), "add": True,
            "contribution": owner["id"], "source": spec["source"], "kind": spec["kind"],
            "target": by_name(value["symbols"], target["name"])["id"], "addend": spec["target"] - target["rva"],
            "observed_target": spec["target"], "state": "rejected" if spec["source"] == 0x4054 else "accepted"})
    runner.edit(operations, "Make data relocations and strike out magic")
    value = model(runner.project)
    # A relocation with no target blocks export until its address has a name.
    field = next(row for row in value["relocs"] if int(row["source"], 0) < 0x4000 and row["target"])
    runner.edit([{"op": "relocation", "id": field["id"], "target": ""}], "Keep a relocation without a target")
    runner.run("export", runner.project, "--image", runner.image, "--module", "Workshop",
               "--out", runner.workspace / "output" / "must-stay-blocked", expected={1, 3})
    if (runner.workspace / "output" / "must-stay-blocked").exists():
        raise ValueError("A relocation without a target unexpectedly exported")
    runner.edit([{"op": "relocation", "id": field["id"], "target": field["target"]}], "Restore the relocation target")
    before = canonical_bytes(runner.project)
    for name in ("Workshop", "Storage"):
        runner.run("scan", runner.project, "--image", runner.image, "--module", name)
    if canonical_bytes(runner.project) != before:
        raise ValueError("Repeat scan rewrote reviewed facts")
    for name in ("Workshop", "Storage"):
        runner.run("check", runner.project, "--image", runner.image, "--module", name)


def rebind(runner):
    value = model(runner.project)
    runner.run("rebind", runner.project, "--reloc", reference_at(value, 0x4044)["id"],
               "--to", by_name(value["symbols"], "_demo_array")["id"])
    runner.run("rebind", runner.project, "--reloc", reference_at(value, 0x4048)["id"],
               "--to", by_name(value["symbols"], "_demo_next")["id"])
    runner.run("rebind", runner.project, "--reloc", reference_at(value, 0x1108)["id"],
               "--to", contribution_at(value, 0x1100, 0x1128)["id"])


def boundaries(runner):
    value = model(runner.project)
    spare = contribution_at(value, 0x4080, 0x4090)
    runner.edit([{"op": "split", "id": spare["id"], "at": 0x4088, "tail": "synthetic-spare-tail"}], "Split spare data")
    runner.edit([{"op": "merge", "id": spare["id"], "with": "synthetic-spare-tail"}], "Merge spare data back")
    pointer_owner = contribution_at(model(runner.project), 0x4044, 0x4054)
    runner.edit([{"op": "split", "id": pointer_owner["id"], "at": 0x4045}],
                "Refuse splitting through a field", expected=1)


def save_history(runner):
    value = model(runner.project)
    symbol = by_name(value["symbols"], "_demo_array")
    changed = runner.edit([{"op": "symbol", "id": symbol["id"], "display_name": "Workshop array"}],
                          "Set readable array display name")
    receipt = next(line.removeprefix("Saved change ") for line in changed.stdout.splitlines()
                   if line.startswith("Saved change "))
    undone = runner.run("undo", runner.project, "--change", receipt)
    if by_name(model(runner.project)["symbols"], "_demo_array")["display_name"] != symbol["display_name"]:
        raise AssertionError("Durable undo did not restore prior display name")
    inverse = next(line.removeprefix("Saved change ") for line in undone.stdout.splitlines()
                   if line.startswith("Saved change "))
    runner.run("undo", runner.project, "--change", inverse)
    if by_name(model(runner.project)["symbols"], "_demo_array")["display_name"] != "Workshop array":
        raise AssertionError("Undo of durable inverse did not restore changed display name")
    runner.run("recover", runner.project)  # Healthy no-op; no simulated crash.
    next_item = by_name(model(runner.project)["symbols"], "_demo_next")
    runner.edit([{"op": "symbol", "id": next_item["id"], "display_name": "Externally reviewed next"}],
                "External writer next display name")


def export_and_verify(runner):
    output = runner.workspace / "output"
    for name in ("Workshop", "Storage"):
        runner.export(runner.project, "--image", runner.image, "--module", name, "--out", output / name.lower())
    for suffix in ("all", "all-repeat"):
        runner.export(runner.project, "--image", runner.image, "--all", "--out", output / suffix)
    from verify_export import verify
    for package, names in ((output / "workshop", ["Workshop"]), (output / "storage", ["Storage"]),
                           (output / "all", ["Workshop", "Storage"])):
        for name in names:
            report, _ = verify(runner.project, package, runner.image, name)
            assert_export_proof(report, name)
    def package_files(directory):
        return {path.relative_to(directory).as_posix(): path.read_bytes()
                for path in sorted(directory.rglob("*")) if path.is_file()}
    if package_files(output / "all") != package_files(output / "all-repeat"):
        raise ValueError("Repeated saved-snapshot exports differ")
    runner.run("repack", runner.project, "--out", output / "repacked")
    if entity_inventory(model(output / "repacked")) != entity_inventory(model(runner.project)):
        raise ValueError("Repack changed identities, values or retained auxiliary proof")



def seed_inputs(workspace):
    """Publish authored input data into a new private directory."""
    workspace = fenced_path(Path(workspace), missing=True)
    workspace.mkdir()
    for directory in ("image", "analysis", "comparison", "output"):
        (workspace / directory).mkdir()
    inputs = [("image/workshop.exe", image_bytes()), ("comparison/synthetic.obj", comparison_object())]
    for relative, raw in inputs:
        with (workspace / relative).open("xb") as stream:
            stream.write(raw)
    return workspace


def initialize(runner):
    runner.run("new", runner.project, "--image", runner.image, "--name", "Synthetic regression")
    before = canonical_bytes(runner.project)
    runner.run("seed", runner.project, "--image", runner.image, "--preview")
    if canonical_bytes(runner.project) != before:
        raise AssertionError("Seeding preview published metadata")
    runner.run("seed", runner.project, "--image", runner.image)
    before = canonical_bytes(runner.project)
    runner.run("seed", runner.project, "--image", runner.image, expected=1)
    if canonical_bytes(runner.project) != before:
        raise AssertionError("Repeat-seed refusal changed metadata")
    make_modules(runner)


def prepare_workspace(cli, workspace, state="Modules"):
    from .native_model import assert_seeded, assert_modules, assert_reviewed
    if state not in ("Modules", "Reviewed", "Ready"):
        raise ValueError("Unknown synthetic state")
    seed_inputs(workspace)
    runner = Runner(cli, workspace)
    initialize(runner)
    value = model(runner.project)
    assert_seeded(value, facts())
    assert_modules(value)
    if state != "Modules":
        define_functions(runner)
        define_data(runner)
        review_references(runner)
        assert_reviewed(model(runner.project), facts())
    if state == "Ready":
        rebind(runner)
        boundaries(runner)
        save_history(runner)
        assert_reviewed(model(runner.project), facts(), rebound=True, history=True)
    return runner


def prepare_discovery(runner):
    """Separate discovery seed, constructed natively rather than snapshot-copied."""
    discovery = Runner(runner.cli, runner.workspace, project_name="discovery-project")
    initialize(discovery)
    return discovery
