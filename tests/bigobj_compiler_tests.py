"""Compile one i386 source with and without /bigobj and require equal reader models."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

# COMDAT functions and data, an associative static guard, string literals,
# a selectany variable and an absolute symbol through a section-relative fixup.
SOURCE = r"""
extern "C" int external_value;
__declspec(selectany) int chosen = 7;
template <class T> T twice(T value) { return value + value; }
inline const char* label() { return "bigobj label"; }
struct Counter { int n; Counter() : n(3) {} int next() { return ++n; } };
int shared() { static Counter counter; return counter.next(); }
static int helper(int x) { return x * external_value; }
extern "C" int entry(int x)
{
    return twice(x) + twice<short>(static_cast<short>(x)) + helper(x) + shared() + chosen + label()[0];
}
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cl", required=True)
    parser.add_argument("--reader", required=True)
    parser.add_argument("--work-dir", required=True)
    args = parser.parse_args()
    work = Path(args.work_dir)
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    (work / "unit.cpp").write_text(SOURCE, encoding="ascii")
    env = dict(os.environ)
    # A cross-host x86 compiler loads its DLLs from the host directory.
    host = Path(args.cl).resolve().parent.parent / Path(args.cl).resolve().parent.parent.name.replace("Host", "")
    env["PATH"] = str(host) + os.pathsep + env.get("PATH", "")
    # Both compilations write the same path: .debug$S records the object name.
    for name, flags in (("ordinary", []), ("big", ["/bigobj"])):
        subprocess.run([args.cl, "/nologo", "/c", "/O2", "/Gy", "/Zl", "/GS-", "/EHsc", *flags,
                        "/Founit.obj", "unit.cpp"], cwd=work, env=env, check=True, stdout=subprocess.DEVNULL)
        (work / "unit.obj").replace(work / (name + ".obj"))
    ordinary, big = work / "ordinary.obj", work / "big.obj"
    head = big.read_bytes()[:8]
    if head[:4] != b"\x00\x00\xff\xff" or head[4] < 2:
        sys.exit("/bigobj did not produce a bigobj header")
    subprocess.run([args.reader, "--same", str(ordinary), str(big)], check=True)


if __name__ == "__main__":
    main()
