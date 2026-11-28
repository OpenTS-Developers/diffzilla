"""Run generated native scaling workloads sequentially and retain their evidence."""

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import time


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(repository, *arguments):
    result = subprocess.run(["git", "-C", str(repository), *arguments], capture_output=True,
                            text=True, encoding="utf-8", errors="replace", check=False)
    return {"returncode": result.returncode, "stdout": result.stdout, "stderr": result.stderr}


def cases(args):
    if args.suite == "gui":
        yield "gui-project", {}, False
    elif args.suite == "addresses":
        for count in args.counts:
            yield f"symbols-{count}", {"references": 10000, "symbols": count, "contributions": 625, "modules": 10}, False
    elif args.suite == "decisions":
        for count in args.counts:
            for selected in (1, 256, 4096):
                yield f"references-{count}-selected-{selected}", {
                    "references": count, "symbols": 1000, "contributions": min(count, 625),
                    "modules": 10, "bulk": selected}, False
    elif args.suite == "axes":
        # Hold the other dimensions fixed. No persistence/export in this suite:
        # their complete workflow is measured separately by the scale suite.
        base = {"references": 100000, "symbols": 10000, "contributions": 1000, "modules": 64}
        axes = {"references": (10000, 100000, 1000000), "symbols": (1000, 10000, 100000),
                "contributions": (100, 1000, 10000), "modules": (1, 64, 256)}
        for axis, values in axes.items():
            for value in values:
                yield f"axis-{axis}-{value}", {**base, axis: value}, False
    else:
        for count in args.counts:
            yield f"references-{count}", {"references": count, "symbols": max(1, count // 10),
                                        "contributions": max(1, count // 16),
                                        "modules": min(256, max(1, count // 1000))}, args.suite == "scale"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", type=Path, required=True)
    parser.add_argument("--source-receipt", type=Path, help="Compiled-source SHA-256 receipt for archived/frozen executables")
    parser.add_argument("--build-cache", type=Path, help="Explicit CMakeCache.txt instead of inferring it from the executable path")
    parser.add_argument("--output", type=Path, required=True, help="New evidence directory with an existing parent")
    parser.add_argument("--counts", type=int, nargs="+", default=[10000, 100000, 1000000])
    parser.add_argument("--iterations", type=int, default=9)
    parser.add_argument("--timeout", type=float, default=600)
    parser.add_argument("--suite", choices=("scale", "axes", "gui", "inspection", "preview", "decisions", "addresses"), default="scale")
    parser.add_argument("--project", type=Path, help="Existing generated project for the GUI suite")
    parser.add_argument("--image", type=Path, help="Inert generated image for the GUI suite")
    parser.add_argument("--gui-reads", action="store_true", help="Include generated navigation/inspection GUI workflows")
    parser.add_argument("--gui-edits", action="store_true", help="Include generated module rename/undo/redo workflows without saving")
    parser.add_argument("--gui-preview", action="store_true", help="Include a generated reference rebind preview without adoption")
    parser.add_argument("--gui-pages", action="store_true", help="Include real symbol catalog next/previous page buttons")
    parser.add_argument("--gui-long-tasks", action="store_true", help="Include navigation/check contention and mapping-check/discovery cancellation")
    parser.add_argument("--gui-metadata", action="store_true", help="Measure metadata reconciliation/navigation and mutation cancellation")
    parser.add_argument("--gui-registration", choices=("navigate", "cancel"), help="Act during initial watch registration")
    parser.add_argument("--registration-fraction", type=float, default=0.75)
    parser.add_argument("--history-steps", type=int, default=0,
                        help="Retained symbol insertions in scale cases; 0 disables")
    args = parser.parse_args()
    if (not 1 <= args.iterations <= 1000 or args.timeout <= 0
            or any(not 1 <= count <= 1000000 for count in args.counts)
            or len(set(args.counts)) != len(args.counts) or not 0 <= args.history_steps <= 1000
            or (args.suite != "scale" and args.history_steps)):
        parser.error("Iterations/counts must be positive and bounded, counts unique, timeout positive")
    if args.suite == "gui" and (args.project is None or args.image is None):
        parser.error("GUI suite requires --project and --image")
    if (args.gui_reads or args.gui_edits or args.gui_preview or args.gui_pages or args.gui_long_tasks or args.gui_metadata or args.gui_registration) and args.suite != "gui":
        parser.error("GUI workflow flags require --suite gui")
    if not 0 < args.registration_fraction <= 1:
        parser.error("Registration fraction must be in (0,1]")
    if args.history_steps and args.suite != "scale":
        parser.error("--history-steps requires the scale suite")
    if args.suite == "preview" and any(count < 20 for count in args.counts):
        parser.error("Preview scale cases require at least 20 references and two generated data symbols")
    executable = args.executable.resolve(strict=True)
    executable_hash = digest(executable)
    cache = args.build_cache.resolve(strict=True) if args.build_cache else executable.parent.parent / "CMakeCache.txt"
    compiled_receipt = None
    compiled_sources = None
    if args.source_receipt:
        try:
            if args.source_receipt.stat().st_size > 1024 * 1024:
                raise ValueError("source receipt exceeds 1 MiB")
            compiled_receipt = json.loads(args.source_receipt.read_text(encoding="utf-8"))
            if not isinstance(compiled_receipt, dict): raise ValueError("source receipt must be an object")
            compiled_sources = compiled_receipt.get("source_sha256", compiled_receipt)
            if not isinstance(compiled_sources, dict) or not compiled_sources: raise ValueError("source hash table is empty")
            for name, value in compiled_sources.items():
                if (not isinstance(name, str) or not name or name.startswith("/") or "\\" in name or ":" in name
                        or ".." in name.split("/") or not isinstance(value, str) or len(value) != 64
                        or any(c not in "0123456789abcdef" for c in value)):
                    raise ValueError("source hash entries must be portable relative paths and lowercase SHA-256 values")
            if "executable_sha256" in compiled_receipt and compiled_receipt["executable_sha256"] != executable_hash:
                raise ValueError("source receipt executable hash does not match")
            if "cmake_cache_sha256" in compiled_receipt and (not cache.is_file() or compiled_receipt["cmake_cache_sha256"] != digest(cache)):
                raise ValueError("source receipt build-cache hash does not match; supply --build-cache")
        except (OSError, ValueError, TypeError) as error:
            parser.error(str(error))
    repository = Path(__file__).resolve().parent.parent
    output = args.output.resolve()
    output.mkdir()
    sources = {}
    for directory in ("src", "include", "tests", "tools"):
        for path in sorted((repository / directory).rglob("*")):
            if path.is_file() and path.suffix in (".cpp", ".hpp", ".inc", ".py"):
                sources[path.relative_to(repository).as_posix()] = digest(path)
    sources["CMakeLists.txt"] = digest(repository / "CMakeLists.txt")
    installed_kib = ctypes.c_ulonglong()
    physical_bytes = None
    if os.name == "nt" and ctypes.windll.kernel32.GetPhysicallyInstalledSystemMemory(ctypes.byref(installed_kib)):
        physical_bytes = installed_kib.value * 1024
    metadata = {
        "format": "diffzilla-performance-evidence-v1", "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "platform": platform.platform(), "processor": platform.processor(), "logical_processors": os.cpu_count(),
        "physical_memory_bytes": physical_bytes, "python": platform.python_version(),
        "executable": str(executable), "executable_sha256": executable_hash,
        "git_head": git(repository, "rev-parse", "HEAD"), "git_status": git(repository, "status", "--short"),
        "source_sha256": sources, "iterations": args.iterations, "timeout_seconds": args.timeout,
        "suite": args.suite, "history_steps": args.history_steps,
        "gui_reads": args.gui_reads,
        "gui_edits": args.gui_edits,
        "gui_preview": args.gui_preview,
        "gui_pages": args.gui_pages,
        "gui_long_tasks": args.gui_long_tasks,
        "gui_metadata": args.gui_metadata,
        "gui_registration": args.gui_registration, "registration_fraction": args.registration_fraction,
        "scope": "Native operations and process memory; optional allocation-counter executable; excludes GUI delivery/paint",
        "cases": [],
    }
    if compiled_sources is not None:
        metadata["runner_checkout_source_sha256"] = sources
        metadata["source_sha256"] = compiled_sources
        metadata["compiled_source_receipt"] = str(args.source_receipt.resolve())
        metadata["compiled_source_receipt_sha256"] = digest(args.source_receipt)
        metadata["compiled_source_base"] = compiled_receipt.get("base_revision")
    metadata["build_cache_origin"] = "explicit" if args.build_cache else "inferred"
    if cache.is_file():
        metadata["cmake_cache_sha256"] = digest(cache)
        (output / "CMakeCache.txt").write_bytes(cache.read_bytes())
    summary_path = output / "summary.json"
    if args.suite == "gui":
        metadata["fixture_sha256"] = {path.relative_to(args.project).as_posix(): digest(path)
                                     for path in sorted(args.project.rglob("*")) if path.is_file()}
        metadata["image_sha256"] = digest(args.image)
        metadata["scope"] = "GUI input/model/Qt paint latency, dispatch phases and timer intervals; excludes compositor/display"
    summary_path.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    incomplete = False
    for name, dimensions, persistence in cases(args):
        command = [str(executable)]
        for option, value in dimensions.items():
            command.extend((f"--{option}", str(value)))
        command.extend(("--iterations", str(args.iterations)))
        if args.suite in ("inspection", "preview", "decisions", "addresses"):
            command.extend(("--focus", args.suite))
        if args.suite == "gui":
            command.extend(("--project", str(args.project.resolve(strict=True)), "--image", str(args.image.resolve(strict=True))))
            if args.gui_reads:
                command.append("--reads")
            if args.gui_edits:
                command.append("--edits")
            if args.gui_preview:
                command.append("--preview")
            if args.gui_pages:
                command.append("--pages")
            if args.gui_long_tasks:
                command.append("--long-tasks")
            if args.gui_metadata:
                command.append("--metadata-tasks")
            if args.gui_registration:
                command.extend(("--metadata-registration", args.gui_registration, "--registration-fraction", str(args.registration_fraction)))
        if persistence:
            command.extend(("--work-dir", str(output / name)))
        if args.history_steps:
            command.extend(("--history-steps", str(args.history_steps)))
        case = {"name": name, "dimensions": dimensions, "persistence": persistence, "command": command}
        print(f"Starting {name}", flush=True)
        started = time.monotonic()
        with (output / f"{name}.jsonl").open("w", encoding="utf-8") as stdout, (output / f"{name}.stderr.txt").open("w", encoding="utf-8") as stderr:
            try:
                result = subprocess.run(command, stdout=stdout, stderr=stderr, timeout=args.timeout,
                                        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
                                        check=False)
                case["returncode"] = result.returncode
            except subprocess.TimeoutExpired:
                case["timeout"] = True
        case["elapsed_seconds"] = time.monotonic() - started
        try:
            rows = [json.loads(line) for line in (output / f"{name}.jsonl").read_text(encoding="utf-8").splitlines()]
            case["measurements"] = [row for row in rows if "operation" in row]
            case["observations"] = [row for row in rows if "operation" not in row]
            case["unmeasured"] = [row["operation"] for row in case["measurements"] if row["status"] != "measured"]
        except (ValueError, KeyError) as error:
            case["parse_error"] = str(error)
        case["complete"] = (case.get("returncode") == 0 and bool(case.get("measurements"))
                            and not case.get("unmeasured") and not case.get("parse_error"))
        if args.suite == "gui":
            after = {path.relative_to(args.project).as_posix(): digest(path)
                     for path in sorted(args.project.rglob("*")) if path.is_file()}
            case["fixture_unchanged"] = after == metadata["fixture_sha256"] and digest(args.image) == metadata["image_sha256"]
            case["complete"] &= case["fixture_unchanged"]
        incomplete |= not case["complete"]
        metadata["cases"].append(case)
        summary_path.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
        print(f"Finished {name}: {case['elapsed_seconds']:.2f}s; complete={case['complete']}", flush=True)
    return 2 if incomplete else 0


if __name__ == "__main__":
    raise SystemExit(main())
