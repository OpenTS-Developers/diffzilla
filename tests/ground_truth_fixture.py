"""Build the ground-truth fixture: compile, import-library, and link it.

The sources are freestanding and the link uses no CRT or Windows SDK, so the
Microsoft tools run from absolute paths with no developer environment. The
linked image is mapping input and comparison data; it is never executed.
"""

import os
import subprocess
from pathlib import Path

SOURCES = ("entry", "commands", "wsock", "tables")
LIBRARIES = ("kernel32", "wsock32", "winmm")
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "ground-truth"

COMPILE = ("/nologo", "/c", "/X", "/TC", "/W4", "/Od", "/Oy-", "/GS-", "/Gy", "/Gw", "/GF",
           "/Zl", "/arch:IA32")
LINK = ("/nologo", "/machine:x86", "/nodefaultlib", "/entry:entry", "/subsystem:console",
        "/fixed", "/base:0x400000", "/dynamicbase:no", "/incremental:no",
        "/opt:noref", "/opt:noicf", "/safeseh:no")
# The compiler reads these when they are set, which would make a build depend on
# the surrounding shell instead of these arguments.
IGNORED_ENVIRONMENT = ("CL", "_CL_", "INCLUDE", "LIB", "LINK", "_LINK_")


class Fixture:
    def __init__(self, directory):
        self.directory = directory
        self.image = directory / "fixture.exe"
        self.map = directory / "fixture.map"
        self.objects = [directory / (name + ".obj") for name in SOURCES]


def run(command, directory):
    environment = {key: value for key, value in os.environ.items() if key not in IGNORED_ENVIRONMENT}
    result = subprocess.run([str(value) for value in command], capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=180,
                            cwd=str(directory), env=environment)
    if result.returncode:
        raise AssertionError(f"Command failed ({result.returncode}): {command[0]}\n"
                             f"{result.stdout}\n{result.stderr}")
    return result.stdout


def build_fixture(cl, lib, link, directory):
    """Compile, archive and link the fixture into a new directory."""
    directory = Path(directory)
    directory.mkdir(parents=True)
    fixture = Fixture(directory)
    for name in SOURCES:
        run([cl, *COMPILE, f"/Fo{directory / (name + '.obj')}", FIXTURES / (name + ".c")], directory)
    for name in LIBRARIES:
        run([lib, "/nologo", "/machine:x86", f"/def:{FIXTURES / (name + '.def')}",
             f"/out:{directory / (name + '.lib')}"], directory)
    run([link, *LINK, f"/map:{fixture.map}", f"/out:{fixture.image}", *fixture.objects,
         *[directory / (name + ".lib") for name in LIBRARIES]], directory)
    for path in [fixture.image, fixture.map, *fixture.objects]:
        if not path.is_file():
            raise AssertionError(f"Fixture build produced no {path.name}")
    return fixture
