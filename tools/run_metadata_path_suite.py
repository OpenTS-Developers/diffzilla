"""Characterize metadata paths with fixed generated records and immutable fixtures.

Copies an existing public synthetic benchmark fixture; never executes its image.
Prehashing/creation warms filesystem caches. This is not a cold-storage benchmark.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time


def manifest(root):
    files, directories = {}, []
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError("Synthetic fixture must not contain symlinks")
        relative = path.relative_to(root).as_posix()
        if path.is_dir(): directories.append(relative)
        elif path.is_file(): files[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
    return {"files": files, "directories": directories}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", type=Path, required=True, help="Generated references-N directory containing project and generated.exe")
    parser.add_argument("--executable", type=Path, required=True)
    parser.add_argument("--source-receipt", type=Path, required=True)
    parser.add_argument("--build-cache", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="New directory with an existing parent")
    parser.add_argument("--extra-directories", nargs="+", type=int, default=[0, 1000, 10000, 32700])
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--iterations", type=int, default=5)
    parser.add_argument("--timeout", type=float, default=600)
    args = parser.parse_args()
    if (not 1 <= args.repetitions <= 100 or not 1 <= args.iterations <= 1000 or args.timeout <= 0
            or len(set(args.extra_directories)) != len(args.extra_directories)
            or any(n < 0 or n > 40000 for n in args.extra_directories)):
        parser.error("Require bounded unique path counts, repetitions/iterations and a positive timeout")
    fixture = args.fixture.resolve(strict=True)
    executable = args.executable.resolve(strict=True)
    image = fixture / "generated.exe"
    if executable == image.resolve(strict=True): parser.error("Generated image is inert data, not a benchmark executable")
    original = manifest(fixture)
    out = args.output.resolve(); out.mkdir()
    receipt = {"format": "diffzilla-metadata-path-evidence-v1", "fixture": str(fixture), "original_manifest": original,
               "scope": "Fixed metadata records; added empty directories; warm filesystem; Qt offscreen excludes compositor/display",
               "repetitions": args.repetitions, "iterations": args.iterations, "cases": []}
    def save(): (out / "paths.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    save()
    runner = Path(__file__).with_name("run_performance_suite.py")
    for count in args.extra_directories:
        case_root = out / f"directories-{count}"; case_root.mkdir()
        shutil.copytree(fixture / "project", case_root / "project")
        shutil.copy2(image, case_root / "generated.exe")
        if count:
            extra = case_root / "project" / "path-axis"; extra.mkdir()
            for index in range(count): (extra / f"empty-{index:05}").mkdir()
        before = manifest(case_root / "project")
        expected = manifest(fixture / "project")
        if before["files"] != expected["files"]: raise RuntimeError("Derived fixture changed metadata records")
        image_hash = hashlib.sha256((case_root / "generated.exe").read_bytes()).hexdigest()
        case = {"extra_directories": count, "project_manifest": before, "image_sha256": image_hash, "runs": []}
        receipt["cases"].append(case); save()
        for repetition in range(args.repetitions):
            output = out / f"run-{count}-{repetition}"
            command = [sys.executable, str(runner), "--executable", str(executable), "--source-receipt", str(args.source_receipt.resolve(strict=True)),
                       "--build-cache", str(args.build_cache.resolve(strict=True)), "--output", str(output), "--suite", "gui", "--gui-metadata",
                       "--project", str(case_root / "project"), "--image", str(case_root / "generated.exe"),
                       "--iterations", str(args.iterations), "--timeout", str(args.timeout)]
            started = time.monotonic()
            with (out / f"run-{count}-{repetition}.log").open("w", encoding="utf-8") as log:
                result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, timeout=args.timeout + 60,
                                        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0, check=False)
            unchanged = before == manifest(case_root / "project") and image_hash == hashlib.sha256((case_root / "generated.exe").read_bytes()).hexdigest()
            case["runs"].append({"repetition": repetition, "returncode": result.returncode, "seconds": time.monotonic()-started,
                                 "fixture_unchanged_including_empty_directories": unchanged})
            save(); print(f"Paths +{count}, repetition {repetition}: rc={result.returncode}, unchanged={unchanged}", flush=True)
            if result.returncode or not unchanged: return result.returncode or 2
    receipt["original_unchanged"] = original == manifest(fixture); save()
    return 0 if receipt["original_unchanged"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
