"""The compiler of a project and the variables of a build, through the real CLI."""
import argparse
import json
import struct
import subprocess
import tempfile
from pathlib import Path

from common_symbols_workflow import Case, retail, rows
from native_workflow import source_image
from verify_export import Pe
from verify_replicated_data import Budget
from verify_replicated_payload import ImageGeometry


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


def wlink_image():
    """The synthetic image with the section table of Watcom's linker: every virtual size is 0, and .bss has a raw size
    but no place in the file."""
    image = bytearray(retail())
    pe = struct.unpack_from("<I", image, 0x3C)[0]
    count, optional = struct.unpack_from("<H", image, pe + 6)[0], struct.unpack_from("<H", image, pe + 20)[0]
    for at in range(pe + 24 + optional, pe + 24 + optional + 40 * count, 40):
        virtual, _, size, raw = struct.unpack_from("<IIII", image, at + 8)
        struct.pack_into("<I", image, at + 8, 0)
        if not size:
            struct.pack_into("<II", image, at + 16, (virtual + 0x1FF) & ~0x1FF, 0)
    return bytes(image)


def verifiers(cli, root):
    """The independent verifiers accept the exports of a Watcom project."""
    for compiler_id, image in (("watcom10.5", wlink_image()), ("watcom10.6", wlink_image()), ("msvc6", retail())):
        folder = root / compiler_id
        folder.mkdir()
        case = Case(cli, folder, image)
        case.run("set-compiler", case.project, "--compiler", compiler_id)
        package = case.export("package")
        symbols = {row["name"]: row for row in rows(package / "symbols.csv")}
        assert symbols["_zeta"]["rva"] == "0x5010" and not symbols["_zeta"]["file_offset"], symbols["_zeta"]
        case.verify(package)
        case.verify(package, "filler")
        geometry = ImageGeometry(Pe(image), Budget())
        assert geometry.containing(0x5010, 4)[2] == 0x5000, "The .bss section has bytes in the file"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", type=Path, required=True)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="toolchain-workflow-") as folder:
        compiler(options.cli, Path(folder).resolve())
        environment(options.cli, Path(folder).resolve())
        verifiers(options.cli.resolve(), Path(folder).resolve())
    print("Project compiler and build environment passed")
