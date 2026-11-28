"""Scale budgets on LARGE (model C, D13): 500 modules, 40,000 symbols, about 100,000 references.

Generates LARGE, then measures through the mapping service how long it takes to open, apply a rename and
undo it, and through the CLI how long one-module edit takes to save. Medians of five runs are checked
against the budgets. A loaded or shared machine relaxes them with DIFFZILLA_TIMING_GATE_SCALE.

Measured once on the owner's machine (2026-11-06): open 478 ms, rename 48 ms, undo 50 ms, save 830 ms.
"""
import argparse
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# Milliseconds, from the model's starting table.
BUDGETS = {"open_project": 10000, "apply_rename": 100, "undo": 200, "save": 1000}


def scale():
    value = os.environ.get("DIFFZILLA_TIMING_GATE_SCALE", "1")
    number = float(value)
    if not number >= 1:
        raise SystemExit("DIFFZILLA_TIMING_GATE_SCALE must be at least 1")
    return number


def run(command, **kwargs):
    result = subprocess.run(command, capture_output=True, text=True, **kwargs)
    if result.returncode != 0:
        raise SystemExit(f"{command[0]} failed ({result.returncode}):\n{result.stdout}\n{result.stderr}")
    return result.stdout


def timed(command):
    start = time.perf_counter()
    output = run(command)
    return (time.perf_counter() - start) * 1000, output


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixture", required=True)
    parser.add_argument("--benchmark", required=True)
    parser.add_argument("--cli", required=True)
    args = parser.parse_args()
    factor = scale()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory) / "large"
        run([args.fixture, "--out", str(root), "--modules", "500", "--functions", "64", "--data", "16", "--fields", "3"])
        project, image = root / "project", root / "scale.exe"
        measured = {}
        lines = run([args.benchmark, str(project), str(image), "5"]).splitlines()
        for line in lines:
            if line.startswith("{"):
                row = json.loads(line)
                measured.setdefault(row["operation"], []).append(row["ms"])
        # Saving one module: the time an edit takes beyond loading the project, which inspect alone does.
        request = Path(directory) / "rename.toml"
        saves = []
        for attempt in range(5):
            load, inspected = timed([args.cli, "inspect", str(project)])
            snapshot = next(line.split()[-1] for line in inspected.splitlines() if line.startswith("Mapping snapshot"))
            name = f"_f0_0_renamed{attempt}"
            request.write_text(f'schema_version = 1\ndescription = "Rename one symbol"\nbase_digest = "{snapshot}"\n'
                               f'[[edit]]\nop = "symbol"\nid = "_f0_0"\nname = "{name}"\n', encoding="utf-8", newline="\n")
            total, _ = timed([args.cli, "edit", str(project), "--changes", str(request)])
            saves.append(max(0.0, total - load))
        measured["save"] = saves
    failures = []
    report = {}
    for operation, budget in BUDGETS.items():
        median = statistics.median(measured[operation])
        report[operation] = {"median_ms": round(median, 1), "budget_ms": budget * factor}
        if median > budget * factor:
            failures.append(f"{operation}: median {median:.0f} ms over the {budget * factor:.0f} ms budget")
    print(json.dumps({"schema": "diffzilla.scale-budgets", "fixture": "LARGE", "scale": factor, "operations": report}))
    for failure in failures:
        print(failure, file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
