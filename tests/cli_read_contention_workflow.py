"""Read-only commands take turns on the project lock instead of refusing, up to a limit, and writes never wait."""
import argparse
import json
import msvcrt
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from support.synthetic_fixture import image_bytes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    cli = args.cli.resolve()
    with tempfile.TemporaryDirectory(prefix="diffzilla-contention-") as directory:
        root = Path(directory)
        image = root / "image.exe"
        image.write_bytes(image_bytes())
        project = root / "project"

        def command(*arguments):
            return [str(cli), *map(str, arguments)]

        def run(*arguments):
            return subprocess.run(command(*arguments), capture_output=True, text=True, encoding="utf-8", timeout=120)

        created = run("new", project, "--image", image, "--name", "Contention")
        assert created.returncode == 0, created.stderr

        # Many readers at once: each one waits its turn.
        for _ in range(3):
            readers = [subprocess.Popen(command("inspect", project), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        text=True, encoding="utf-8") for _ in range(12)]
            results = [(reader.communicate(timeout=120), reader.returncode) for reader in readers]
            for (out, error), code in results:
                assert code == 0, error

        locks = list(project.glob(".local/**/lock"))
        assert len(locks) == 1, locks

        with open(locks[0], "r+b") as held:
            msvcrt.locking(held.fileno(), msvcrt.LK_NBLCK, 1)
            # A short hold, as another process's transaction: the reader waits it out.
            release = threading.Timer(1.0, lambda: (held.seek(0), msvcrt.locking(held.fileno(), msvcrt.LK_UNLCK, 1)))
            start = time.monotonic()
            release.start()
            ranges = root / "ranges.json"
            done = run("coverage", project, "--image", image, "--section", ".bss", "--json", "--ranges", ranges)
            release.join()
            assert done.returncode == 0, done.stderr
            assert time.monotonic() - start >= 0.9, "The reader didn't wait for the lock"
            report = json.loads(done.stdout)
            assert report["schema"] == "diffzilla.native-coverage", report
            section, = report["sections"]
            assert section["section"] == ".bss" and section["bytes"]["unmapped"] == section["virtual_size"] == 0x100
            gaps = json.loads(ranges.read_text(encoding="utf-8"))
            assert gaps["ranges"] == [{"section": ".bss", "start_rva": 0x5000, "end_rva": 0x5100,
                                       "contribution": None, "before": None, "after": None}]
            refused = run("coverage", project, "--image", image, "--ranges", ranges)
            assert refused.returncode != 0 and json.loads(ranges.read_text(encoding="utf-8")) == gaps

            # A hold that doesn't end: the reader gives up and says why.
            held.seek(0)
            msvcrt.locking(held.fileno(), msvcrt.LK_NBLCK, 1)
            start = time.monotonic()
            done = run("inspect", project)
            waited = time.monotonic() - start
            assert done.returncode != 0 and "project is busy" in done.stderr, (done.returncode, done.stderr)
            assert 3 < waited < 30, waited

            # A write refuses at once, so nothing stands in line to change a project.
            start = time.monotonic()
            done = run("recover", project)
            assert done.returncode != 0 and "project is busy" in done.stderr, (done.returncode, done.stderr)
            assert time.monotonic() - start < 2.5, "A write stood in line"
            held.seek(0)
            msvcrt.locking(held.fileno(), msvcrt.LK_UNLCK, 1)
        assert run("inspect", project).returncode == 0
    print("Read contention workflow passed")


if __name__ == "__main__":
    main()
