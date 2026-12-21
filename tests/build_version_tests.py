"""Exercise the build script outside the source tree, including a linked worktree."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import uuid


def main(cmake):
    if not shutil.which("git"):
        print("Skipping build version tests because Git is unavailable")
        sys.exit(77)
    script = Path(__file__).resolve().parents[1] / "cmake" / "BuildInfo.cmake"
    root = Path(tempfile.gettempdir()) / f"diffzilla-version-{uuid.uuid4()}"
    root.mkdir()
    try:
        repo = root / "source tree"
        repo.mkdir()
        output = root / "build" / "info.hpp"

        def git(*args):
            return subprocess.check_output(
                ["git", "-C", repo, "-c", "user.name=Test", "-c", "user.email=test@example.org",
                 "-c", "commit.gpgSign=false", "-c", "tag.gpgSign=false", *args], text=True).strip()

        def check(expected, commit="", source=repo, env=None, release=False):
            subprocess.run([cmake, f"-DSOURCE_DIR={source}", "-DVERSION=0.4.4",
                            f"-DDIFFZILLA_RELEASE_BUILD={'ON' if release else 'OFF'}",
                            f"-DOUTPUT={output}", "-P", script], cwd=root, env=env, check=True)
            lines = output.read_text().splitlines()
            assert lines[0] == f'constexpr char version_text[] = "0.4.4{expected}";', lines
            assert lines[1] == f'constexpr char full_commit[] = "{commit}";', lines

        git("init")
        tracked = repo / "tracked"
        tracked.write_text("first")
        git("add", "tracked")
        git("commit", "-m", "First")
        first = git("rev-parse", "HEAD")
        archive = repo / "archive"
        archive.mkdir()
        check("", source=archive)
        check("", env={**os.environ, "PATH": ""})
        check(f" ({first[:8]})", first)
        git("tag", "v0.4.2")
        git("commit", "--allow-empty", "-m", "Previous release")
        git("tag", "-a", "v0.4.3", "-m", "Previous release")
        git("commit", "--allow-empty", "-m", "Development")
        head = git("rev-parse", "HEAD")
        short = head[:8]
        check(f"-dev.1 ({short})", head)
        check("", head, release=True)
        tracked.write_text("second")
        check(f"-dev.1 ({short}, modified)", head)
        check(f"-dev.1 ({short}, modified)", head, release=True)
        git("add", "tracked")
        git("tag", "-a", "v0.4.4", "-m", "Release")
        check(f" ({short}, modified)", head)
        linked = root / "linked"
        git("worktree", "add", "--detach", str(linked), "HEAD")
        (linked / "untracked").touch()
        check("", head, linked)
        os.utime(output, (1000000000, 1000000000))
        before = output.stat().st_mtime_ns
        check("", head, linked)
        assert output.stat().st_mtime_ns == before
        git("commit", "-m", "After release")
        head = git("rev-parse", "HEAD")
        check(f"+1 ({head[:8]})", head)
        tracked.write_text("third")
        check(f"+1 ({head[:8]}, modified)", head)
        # Model a depth-one checkout without a transport or a remote.
        git("tag", "-d", "v0.4.2", "v0.4.3", "v0.4.4")
        (repo / ".git" / "shallow").write_bytes(f"{head}\n".encode())
        check(f" ({head[:8]}, modified)", head)
        check(f" ({head[:8]}, modified)", head, release=True)
        tracked.write_text("second")
        check(f" ({head[:8]})", head)
        check("", head, release=True)
    finally:
        # Git objects can be read-only on Windows.
        def retry(function, path, error):
            os.chmod(path, 0o600)
            function(path)

        shutil.rmtree(root, onerror=retry)


if __name__ == "__main__":
    main(sys.argv[1])
