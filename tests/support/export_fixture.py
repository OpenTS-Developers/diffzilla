"""A small two-module project for the export verifier and suite tests, built with the native CLI.

The image has one code and one data section. The selected module owns code, data and BSS
allocations with DIR32 and REL32 fields, and one of its references targets an external with no
allocation. A second module owns two overlapping code allocations, so check blocks it with
overlapping-contributions. The PE is never executed.
"""

import copy
import shutil
import struct

from .native_model import by_name, contribution_at, model, section_at
from .native_setup import Runner

BASE = 0x400000
MODULES = {"selected": "fixture-module-selected", "unrelated": "fixture-module-unrelated"}
# Placeholder ID, module, RVA, size, kind. The edit marks the inner allocation's overlap as intended.
CONTRIBUTIONS = (
    ("fixture-code", "selected", 0x1000, 0x50, "code"),
    ("fixture-unrelated", "unrelated", 0x1080, 0x30, "code"),
    ("fixture-inner", "unrelated", 0x1090, 3, "code"),
    ("fixture-data", "selected", 0x2000, 0x20, "data"),
    ("fixture-bss", "selected", 0x3000, 0x10, "bss"),
)
OVERLAPPING = "fixture-inner"
# Name, RVA, owning placeholder (None for an external with no allocation), kind.
SYMBOLS = (
    ("_entry", 0x1000, "fixture-code", "function"),
    ("??_GWidget@@UAEPAXI@Z", 0x1020, "fixture-code", "function"),
    ("_unrelated", 0x1080, "fixture-unrelated", "function"),
    ("_inner", 0x1090, "fixture-inner", "function"),
    ("_array", 0x2000, "fixture-data", "data"),
    ("_scratch", 0x3000, "fixture-bss", "data"),
    ("??_EWidget@@UAEPAXI@Z", 0x1020, None, "function"),
)
# Source, kind, target name, addend; None takes the REL32 addend the caller chooses.
REFERENCES = (
    (0x1004, "dir32", "_array", 6),
    (0x1008, "dir32", "??_EWidget@@UAEPAXI@Z", 0),
    (0x100C, "dir32", "_array", 0),
    (0x1010, "rel32", "??_GWidget@@UAEPAXI@Z", None),
    (0x2004, "dir32", "_scratch", 3),
)


def synthetic_image(matching=False):
    """A PE32 image with .text at 0x1000 and .data at 0x2000, whose file offsets equal their RVAs.

    The fields at 0x100C and 0x1010 differ from the saved targets unless matching is set."""
    data = bytearray(0x3000)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x14C, 2, 0, 0, 0, 224, 0x103)
    optional = 0x98
    struct.pack_into("<H", data, optional, 0x10B)
    struct.pack_into("<I", data, optional + 28, BASE)
    struct.pack_into("<II", data, optional + 32, 0x1000, 0x200)
    struct.pack_into("<II", data, optional + 56, 0x4000, 0x200)
    struct.pack_into("<I", data, optional + 92, 16)
    struct.pack_into("<8sIIIIIIHHI", data, optional + 224, b".text", 0x1000, 0x1000, 0x1000, 0x1000, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", data, optional + 264, b".data", 0x2000, 0x2000, 0x1000, 0x2000, 0, 0, 0, 0, 0xC0000040)
    struct.pack_into("<I", data, 0x1004, BASE + 0x2006)
    struct.pack_into("<I", data, 0x1008, BASE + 0x1020)
    struct.pack_into("<I", data, 0x100C, BASE + (0x2000 if matching else 0x2008))
    struct.pack_into("<i", data, 0x1010, 0x1020 - (0 if matching else 4) - (0x1010 + 4))
    struct.pack_into("<I", data, 0x2004, BASE + 0x3003)
    return bytes(data)


def observed(kind, image, source):
    """The target RVA the image field at source decodes to."""
    field = struct.unpack_from("<I", image, source)[0]
    return (field - BASE) & 0xFFFFFFFF if kind == "dir32" else (source + 4 + field) & 0xFFFFFFFF


def build(cli, workspace, module, rel32_addend, matching=False):
    """Create workspace/project through the CLI and return its Runner; the selected module is named module."""
    workspace.mkdir()
    (workspace / "image").mkdir()
    runner = Runner(cli, workspace)
    runner.image.write_bytes(synthetic_image(matching))
    runner.run("new", runner.project, "--image", runner.image, "--name", "Export fixture")
    runner.edit([{"op": "module", "id": MODULES[key], "add": True, "name": name, "object_path": name + ".obj"}
                 for key, name in (("selected", module), ("unrelated", "unrelated"))], "Create the modules")
    value = model(runner.project)
    operations = []
    for placeholder, key, rva, size, kind in CONTRIBUTIONS:
        operations.append({"op": "contribution", "id": placeholder, "add": True, "module": MODULES[key],
                           "section": section_at(value, rva, rva + size)["id"], "rva": rva, "size": size,
                           "kind": kind, **({"deliberate": True} if placeholder == OVERLAPPING else {})})
    for index, (name, rva, owner, kind) in enumerate(SYMBOLS, 1):
        operations.append({"op": "symbol", "id": f"fixture-symbol-{index}", "add": True, "name": name, "rva": rva,
                           **({"contribution": owner} if owner else {}), "binding": "external", "kind": kind})
    runner.edit(operations, "Allocate code data and BSS")
    value = model(runner.project)
    image = runner.image.read_bytes()
    runner.edit([{"op": "relocation", "id": f"fixture-field-{source:x}", "add": True,
                  "contribution": contribution_at(value, source, source + 4)["id"], "source": source, "kind": kind,
                  "target": by_name(value["symbols"], target)["id"],
                  "addend": rel32_addend if addend is None else addend,
                  "observed_target": observed(kind, image, source), "state": "accepted"}
                 for source, kind, target, addend in REFERENCES], "Record the fields")
    return runner


def contribution_starting(value, rva):
    """The one allocation that starts at rva; the overlapping pair rules out a containment lookup."""
    matches = [row for row in value["contribs"] if int(row["rva"], 0) == rva]
    if len(matches) != 1:
        raise ValueError(f"Expected one allocation at RVA {rva:#x}, found {len(matches)}")
    return matches[0]


def fork(runner, name):
    """A copy of the project at workspace/name, without its local state, with a runner of its own."""
    other = copy.copy(runner)
    other.project = runner.workspace / name
    other.requests = runner.workspace / (name + "-requests")
    other.requests.mkdir()
    shutil.copytree(runner.project, other.project, ignore=shutil.ignore_patterns(".local"))
    return other
