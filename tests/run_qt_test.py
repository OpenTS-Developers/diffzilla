"""Capture QtTest's file logger so Windows CTest failures include assertions."""
import argparse
import locale
import sys
from pathlib import Path
import subprocess


def read_log(path):
    content = path.read_bytes()
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError:
        # Qt's Windows text logger can use the machine's local code page.
        return content.decode(locale.getencoding(), errors="replace")


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test", type=Path, required=True)
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument("--case", action="append", default=[], help="Run a named QtTest function; repeat as needed.")
    args = parser.parse_args()
    args.log.parent.mkdir(parents=True, exist_ok=True)
    result = subprocess.run([str(args.test), *args.case, "-o", str(args.log) + ",txt"],
                            capture_output=True, text=True, encoding="utf-8", errors="replace")
    if result.returncode:
        print(result.stdout, end="")
        print(result.stderr, end="")
        if args.log.exists():
            print(read_log(args.log))
        return 1
    if args.log.exists():
        for line in read_log(args.log).splitlines():
            if line.startswith("Totals:"):
                print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
