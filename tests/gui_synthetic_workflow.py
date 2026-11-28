"""Exercise real Qt controls on three independent native synthetic projects.

Fixture bytes are analysis data only. Setup creates each state through the CLI;
assertions read the actual GUI saves rather than reconstructing them afterward.
"""

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from support.synthetic_fixture import facts, image_bytes
from support.native_setup import prepare_workspace
from support.native_model import (assert_seeded, assert_modules, assert_functions, assert_imported,
                                  assert_reviewed, by_name, canonical_bytes, contribution_at, model,
                                  reference_at)
from native_files import cleanup_stage, fenced_path


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def run_driver(driver, workspace, output, phase):
    environment = os.environ.copy()
    environment.setdefault("QT_QPA_PLATFORM", "offscreen")
    if os.name == "nt" and environment["QT_QPA_PLATFORM"].startswith("offscreen"):
        fonts = Path(environment.get("WINDIR", "C:/Windows")) / "Fonts"
        if fonts.is_dir():
            environment.setdefault("QT_QPA_FONTDIR", str(fonts))
    environment["QT_SCALE_FACTOR"] = "1"
    command = [str(driver), "--project", str(workspace / "project"),
               "--image", str(workspace / "image/workshop.exe"),
               "--out", str(output), "--phase", phase]
    completed = subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                               errors="replace", env=environment, timeout=180)
    if completed.returncode:
        log = output / f"qt-synthetic-{phase}.txt"
        details = log.read_text(encoding="utf-8", errors="replace") if log.exists() else "(no QtTest log)"
        raise AssertionError(f"Actual Qt phase {phase} failed ({completed.returncode}):\n"
                             f"{completed.stdout}\n{completed.stderr}\n{details}")
    report = json.loads((output / f"gui-synthetic-{phase}.json").read_text(encoding="utf-8"))
    require(report["phase"] == phase and report["actual_qt_controls"]
            and report["original_image_unchanged"], "Driver did not verify the requested real-widget phase")
    require(report["captures"], "Driver produced no window captures")
    for capture in report["captures"]:
        png = (output / capture["file"]).read_bytes()
        require(png[:8] == b"\x89PNG\r\n\x1a\n", "Window capture is not PNG")
        width, height = struct.unpack(">II", png[16:24])
        require((width, height) == (capture["width"], capture["height"])
                and width >= 300 and height >= 200, "Window capture dimensions differ from actual widget")
    return report


def check_saved(cli, workspace, phase):
    # This is a read-only gate on the actual GUI save, not a CLI reconstruction
    # presented as proof that GUI controls worked.
    project = workspace / "project"
    before = canonical_bytes(project)
    completed = subprocess.run([str(cli), "check", str(project), "--image",
                                str(workspace / "image/workshop.exe")],
                               capture_output=True, text=True, encoding="utf-8",
                               errors="replace", timeout=60)
    require(canonical_bytes(project) == before, "Read-only check edited native metadata")
    expected = 0 if phase == "rebind" else 3
    require(completed.returncode == expected,
            f"Unexpected native gate after GUI {phase}: {completed.returncode}\n{completed.stdout}\n{completed.stderr}")
    if expected:
        errors = [line for line in completed.stdout.splitlines() if line.startswith("error ")]
        pending_codes = ("[relocation-without-target]", "[unresolved-reference]", "[code-rel32-edge]",
                         "[code-table-address]", "[code-table-entry]")
        require(errors and all(any(code in line for code in pending_codes) for line in errors),
                "GUI result has errors beyond relocations without targets and unfinished flow review")
    return {"exit_code": completed.returncode, "stdout": completed.stdout,
            "stderr": completed.stderr, "canonical_metadata_unchanged": True}


def verify_phase(before, after, phase):
    oracle = facts()
    if phase == "define":
        assert_seeded(after, oracle)
        assert_modules(after)
        assert_functions(after, oracle)
        require(len(after["symbols"]) == 6 and len(after["contribs"]) == 4, "GUI definition added unrelated entities")
        expected = {spec["source"] for spec in oracle["references"] if spec["source"] < 0x4000 and spec["source"] != 0x1012}
        require({int(row["source"], 0) for row in after["relocs"]} == expected, "GUI definition changed source field set")
    else:
        assert_reviewed(after, oracle, rebound=True)
    if phase == "rebind":
        require(len(after["relocs"]) == 14, "Rebind changed total reference rows")
        changes = {
            0x4044: (by_name(after["symbols"], "_demo_array")["id"], 0x40),
            0x4048: (by_name(after["symbols"], "_demo_next")["id"], -0x40),
            0x1108: ("anchor:" + contribution_at(after, 0x1100, 0x1128)["id"], 0x20),
        }
        for previous in before["relocs"]:
            current = reference_at(after, int(previous["source"], 0))
            source = int(previous["source"], 0)
            expected = dict(previous)
            if source in changes:
                expected["target"], expected["addend"] = changes[source][0], str(changes[source][1])
            # Numeric column formatting is presentation, not a semantic edit.
            for key in ("addend",):
                require(int(current[key], 0) == int(expected[key], 0), "Unexpected saved numeric binding")
            require({key: value for key, value in current.items() if key != "addend"}
                    == {key: value for key, value in expected.items() if key != "addend"},
                    "Rebind changed identity/state/observation or an unrelated reference")
        require(contribution_at(after, 0x4080, 0x4090)["id"]
                == contribution_at(before, 0x4080, 0x4090)["id"], "Split/merge replaced spare allocation identity")
    else:
        expected_count = 8 if phase == "define" else 13
        require(len(after["relocs"]) == expected_count
                and all(row["state"] == ("accepted" if phase == "define" else "rejected") for row in after["relocs"]),
                "Discovery/import did not retain expected relocations without targets")
        for spec in oracle["functions"].values():
            symbol = by_name(after["symbols"], spec["name"])
            owner = contribution_at(after, spec["rva"], spec["end"])
            require(symbol["contribution"] == owner["id"], "Saved function lacks reviewed native owner")


def scenario(cli, driver, directory):
    require(driver.is_file() and cli.is_file(), "Supply existing Qt driver and native mapper CLI")
    require(hashlib.sha256(driver.read_bytes()).hexdigest() != facts()["image_sha256"]
            and hashlib.sha256(cli.read_bytes()).hexdigest() != facts()["image_sha256"],
            "Synthetic PE must NEVER be selected as an executable tool")
    reports = []
    for phase, state in (("rebind", "Reviewed"), ("define", "Modules")):
        workspace = directory / (phase + "-workspace")
        runner = prepare_workspace(cli, workspace, state)
        image = workspace / "image/workshop.exe"
        original_image = image.read_bytes()
        before = model(workspace / "project")
        output = directory / (phase + "-widgets")
        report = run_driver(driver, workspace, output, phase)
        verify_phase(before, model(workspace / "project"), phase)
        report["native_gate"] = check_saved(cli, workspace, phase)
        reports.append(report)
        require(image.read_bytes() == original_image == image_bytes(), "Qt workflow altered authored image bytes")
    report = {"format": "diffzilla-gui-synthetic-workflow", "version": 1,
              "scope": "Actual Qt controls and independent saved-native assertions in two fresh private states.",
              "phases": reports, "generated_pe_executed": False,
              "not_verified": ["actual IDA producer/database", "compiler agreement"]}
    with (directory / "gui-synthetic-workflow.json").open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, default=Path(tempfile.gettempdir()))
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()
    parent = fenced_path(args.work_dir, missing=True)
    parent.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="gui-synthetic-", dir=parent))
    try:
        scenario(fenced_path(args.cli), fenced_path(args.driver), directory)
    except BaseException:
        print(f"GUI synthetic failure artifacts: {directory}", flush=True)
        raise
    print("GUI synthetic passed: actual rebind, Save/Undo/Redo, split/merge/refusal, and discovery controls.")
    if args.keep:
        print(f"GUI synthetic proof: {directory}")
    else:
        cleanup_stage(directory)


if __name__ == "__main__":
    main()
