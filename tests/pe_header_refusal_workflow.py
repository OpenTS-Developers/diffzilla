"""Check that the CLI's new command refuses malformed PE32 headers and creates no project.

These are the header and section-backing conditions that tests/image_tests.cpp does not reach
with its own fixture. The image is never executed.
"""

import argparse
import struct
import subprocess
import tempfile
from pathlib import Path

from support.export_fixture import synthetic_image

OPTIONAL = 0x98
TEXT = OPTIONAL + 224
# Name, four-byte fields to write, and the refusal the parser gives.
CASES = (
    ("zero-headers", [(OPTIONAL + 60, 0)], "invalid image or header extent"),
    ("unaligned-headers", [(OPTIONAL + 60, 0x201)], "invalid image or header extent"),
    ("headers-outside-image", [(OPTIONAL + 60, 0x5000)], "invalid image or header extent"),
    ("file-alignment-too-small", [(OPTIONAL + 36, 0x100)], "unsupported or inconsistent PE alignment"),
    ("inconsistent-small-alignment", [(OPTIONAL + 32, 0x200), (OPTIONAL + 36, 0x100)],
     "unsupported or inconsistent PE alignment"),
    ("unaligned-section-rva", [(TEXT + 12, 0x1001)], "section RVA or extent is outside the image"),
    ("unaligned-raw-offset", [(TEXT + 20, 0x1004)], "invalid section file backing"),
)


def new(cli, project, image):
    return subprocess.run([str(cli), "new", str(project), "--image", str(image)], capture_output=True,
                          text=True, encoding="utf-8", errors="replace", timeout=60)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    args = parser.parse_args()
    args.work_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="pe-headers-", dir=args.work_dir.resolve()) as temporary:
        root = Path(temporary)
        image = root / "control.exe"
        image.write_bytes(synthetic_image())
        accepted = new(args.cli, root / "control", image)
        if accepted.returncode != 0 or not (root / "control" / "project.toml").is_file():
            raise AssertionError(f"The unchanged image was refused:\n{accepted.stdout}\n{accepted.stderr}")
        failures = []
        for name, edits, message in CASES:
            raw = bytearray(synthetic_image())
            for offset, value in edits:
                struct.pack_into("<I", raw, offset, value)
            image = root / (name + ".exe")
            image.write_bytes(raw)
            project = root / name
            result = new(args.cli, project, image)
            if result.returncode != 1 or message not in result.stderr or project.exists():
                failures.append(f"{name}: exit {result.returncode}, project created {project.exists()}\n"
                                f"{result.stdout}{result.stderr}")
        if failures:
            raise AssertionError("Malformed headers were not refused as expected:\n" + "\n".join(failures))
    print(f"new refused {len(CASES)} malformed PE32 headers without creating a project. No image was executed.")


if __name__ == "__main__":
    main()
