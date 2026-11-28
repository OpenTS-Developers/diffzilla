"""Compare what CTest would run with the checked-in list, so that no test can vanish in silence.

  check_test_inventory.py --ctest CTEST --build-dir DIR --config C --inventory FILE [--enable GROUP ...] [--update]

Rows: test name, then the configurations it exists in ("*" for all), then its group ("core" is always on).
A name that is missing or new is a failure. --update rewrites the file, and the diff shows what changed.
"""
import argparse
import json
import pathlib
import subprocess
import sys


def actual(ctest, build_dir, config):
    out = subprocess.run([ctest, "--test-dir", build_dir, "-C", config, "--show-only=json-v1"],
                         capture_output=True, text=True, check=True)
    tests = json.loads(out.stdout)["tests"]
    return {test["name"] for test in tests}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ctest", required=True)
    parser.add_argument("--build-dir", required=True)
    parser.add_argument("--config", required=True)
    parser.add_argument("--inventory", type=pathlib.Path, required=True)
    parser.add_argument("--enable", action="append", default=["core"])
    parser.add_argument("--update", action="store_true")
    parser.add_argument("--new-group", default="core", help="the group --update gives a new row")
    args = parser.parse_args()
    rows = {}
    if args.inventory.exists():
        for line in args.inventory.read_text(encoding="utf-8").splitlines():
            if line and not line.startswith("#"):
                name, configs, group = line.split("\t")
                rows[name] = (configs, group)
    found = actual(args.ctest, args.build_dir, args.config)
    expected = {name for name, (configs, group) in rows.items()
                if group in args.enable and (configs == "*" or args.config in configs.split(","))}
    if args.update:
        for name in sorted(expected - found):
            del rows[name]
        for name in found - set(rows):
            rows[name] = ("*", args.new_group)
        args.inventory.write_text("# test\tconfigurations\tgroup\n" + "".join(
            f"{name}\t{configs}\t{group}\n" for name, (configs, group) in sorted(rows.items())), encoding="utf-8")
        print(f"{len(rows)} rows written")
        return 0
    missing, new = sorted(expected - found), sorted(found - expected)
    for name in missing:
        print(f"VANISHED {name}")
    for name in new:
        print(f"NEW {name}")
    if missing or new:
        print("If this is intended, run this script with --update and commit the diff.")
        return 1
    print(f"{len(found)} tests match the inventory")
    return 0


sys.exit(main())
