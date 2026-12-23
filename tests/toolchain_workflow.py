"""The compiler of a project and the variables of a build, through the real CLI."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path

from native_workflow import source_image


def run(cli, *args):
    return subprocess.run([str(cli), *map(str, args)], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=60)


def compiler(cli, root):
    image = root / "original.exe"
    image.write_bytes(source_image())
    project = root / "project"
    assert run(cli, "new", project, "--image", image).returncode == 0
    manifest = project / "project.toml"
    plain = manifest.read_bytes()
    preview = run(cli, "set-compiler", project, "--compiler", "watcom10.6", "--preview")
    assert preview.returncode == 0 and "Preview only" in preview.stdout, preview.stderr
    assert manifest.read_bytes() == plain, "A preview changed the project"
    changed = run(cli, "set-compiler", project, "--compiler", "watcom10.6")
    assert changed.returncode == 0, changed.stderr
    text = manifest.read_text(encoding="utf-8")
    assert "toolchain_version = 2" in text and "compiler = 'watcom10.6'" in text, text
    again = run(cli, "set-compiler", project, "--compiler", "watcom10.6")
    assert again.returncode == 0 and "No changes" in again.stdout, (again.stdout, again.stderr)
    refused = run(cli, "set-compiler", project, "--compiler", "watcom11.0")
    assert refused.returncode == 1 and "Unknown compiler watcom11.0" in refused.stderr, refused.stderr
    assert run(cli, "set-compiler", project).returncode == 2
    change = next(line.removeprefix("Saved change ") for line in changed.stdout.splitlines() if line.startswith("Saved change "))
    undone = run(cli, "undo", project, "--change", change)
    assert undone.returncode == 0, undone.stderr
    assert manifest.read_bytes() == plain, "Undo did not restore the project"


def environment(cli, root):
    install = root / "WATCOM"
    refused = run(cli, "toolchain-env", install, "--profile", "watcom10.5")
    assert refused.returncode == 1 and "wpp386.exe" in refused.stderr, refused.stderr
    (install / "binnt").mkdir(parents=True)
    (install / "binnt" / "wpp386.exe").write_bytes(b"x")
    shown = run(cli, "toolchain-env", install, "--profile", "watcom10.5", "--format", "json")
    assert shown.returncode == 0, shown.stderr
    report = json.loads(shown.stdout)
    assert report["profile"] == "watcom10.5" and report["source"] == "watcom10-layout-v1", report
    values = {item["name"]: item for item in report["variables"]}
    assert list(values) == ["WATCOM", "EDPATH", "PATH", "INCLUDE"], list(values)
    assert [Path(entry["path"]) for entry in values["INCLUDE"]["entries"]] == [install / "h", install / "h" / "nt"]
    assert values["PATH"]["append_inherited"] and values["PATH"]["entries"][0]["exists"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", type=Path, required=True)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="toolchain-workflow-") as folder:
        compiler(options.cli, Path(folder).resolve())
        environment(options.cli, Path(folder).resolve())
    print("Project compiler and build environment passed")
