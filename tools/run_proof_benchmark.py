"""Run the native proof benchmark on a new, guarded private project copy.

This runner copies metadata and records native phases separately from process
CPU/memory. It never changes the source project or executes the image.
"""
import argparse
import ctypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from preview_existing_proof_refresh import inventory, require, sha


def process_sample(process):
    if os.name != 'nt':
        return None
    from ctypes import wintypes as w

    class Memory(ctypes.Structure):
        _fields_ = [('cb', w.DWORD), ('faults', w.DWORD),
                    *[(name, ctypes.c_size_t) for name in ('peak_working', 'working', 'peak_paged', 'paged',
                       'peak_nonpaged', 'nonpaged', 'pagefile', 'peak_pagefile', 'private')]]

    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    psapi = ctypes.WinDLL('psapi', use_last_error=True)
    kernel.GetProcessTimes.argtypes = [w.HANDLE] + [ctypes.POINTER(w.FILETIME)] * 4
    psapi.GetProcessMemoryInfo.argtypes = [w.HANDLE, ctypes.POINTER(Memory), w.DWORD]
    times = [w.FILETIME() for _ in range(4)]
    handle = w.HANDLE(int(process._handle))
    if not kernel.GetProcessTimes(handle, *[ctypes.byref(x) for x in times]):
        return None
    memory = Memory()
    memory.cb = ctypes.sizeof(memory)
    if not psapi.GetProcessMemoryInfo(handle, ctypes.byref(memory), memory.cb):
        return None
    return dict(cpu_s=sum((x.dwHighDateTime << 32) + x.dwLowDateTime for x in times[2:]) / 1e7,
                working_bytes=memory.working, peak_working_bytes=memory.peak_working,
                private_bytes=memory.private, peak_pagefile_bytes=memory.peak_pagefile)


def run(args):
    benchmark = args.benchmark.resolve(strict=True)
    source = args.project.resolve(strict=True)
    image = args.image.resolve(strict=True)
    output = args.output.resolve()
    require(benchmark != image, 'The image is data, not the benchmark executable')
    require(sha(benchmark) == args.benchmark_sha256, 'Benchmark artifact hash differs')
    require(sha(image) == args.image_sha256, 'Original image hash differs')
    require(not output.exists(), 'Output must be a new directory')
    require(not output.is_relative_to(source), 'Private output cannot be inside the original project')
    request = json.loads(args.request.read_text(encoding='utf-8'))
    require(request.get('expected_input_digest') == args.digest, 'Request must guard the captured input digest')
    original = inventory(source)
    output.mkdir(parents=True)
    private = output / 'native'
    private.mkdir()
    for relative in original:
        origin = source / relative
        require(origin.resolve(strict=True).is_relative_to(source), 'Project file escapes its source root')
        destination = private / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(origin, destination)
    require(inventory(private) == original == inventory(source), 'Project changed during private copy')
    request_path = output / 'request.json'
    request_path.write_text(json.dumps(request, indent=2), encoding='utf-8')
    command = [str(benchmark), str(private), str(image), str(request_path)]
    if args.commit:
        command.append('--commit')
    samples = []
    start = time.perf_counter()
    with (output / 'phases.jsonl').open('wb') as stdout, (output / 'stderr.txt').open('wb') as stderr:
        process = subprocess.Popen(command, stdout=stdout, stderr=stderr)
        try:
            while process.poll() is None:
                sample = process_sample(process)
                if sample is not None:
                    samples.append(dict(elapsed_s=time.perf_counter() - start, **sample))
                time.sleep(0.1)
        finally:
            if process.poll() is None:
                # Only this private child is stopped. The private journal remains
                # available for reconciliation; this runner never retries writes.
                process.terminate()
                process.wait(timeout=30)
    unchanged = inventory(source) == original
    receipt = dict(format='diffzilla-proof-performance-v1', command=command, exit_code=process.returncode,
                   wall_s=time.perf_counter() - start, benchmark_sha256=sha(benchmark), runner_sha256=sha(Path(__file__)),
                   image_sha256=sha(image), input_digest=args.digest, source_files=original,
                   source_unchanged=unchanged, private_after_files=inventory(private),
                   process_samples=samples, sample_interval_s=0.1, commit_requested=args.commit,
                   cpu_scope='native child process; excludes approval, copying and verifier',
                   memory_scope='OS process memory; proof counters are separate charged budgets')
    (output / 'receipt.json').write_text(json.dumps(receipt, indent=2), encoding='utf-8')
    require(unchanged, 'Original project changed during benchmark')
    require(receipt['benchmark_sha256'] == args.benchmark_sha256, 'Benchmark changed during measurement')
    require(receipt['image_sha256'] == args.image_sha256, 'Image changed during measurement')
    print(json.dumps(dict(exit_code=process.returncode, receipt=str(output / 'receipt.json'))))
    return process.returncode


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--benchmark', type=Path, required=True)
    parser.add_argument('--benchmark-sha256', required=True)
    parser.add_argument('--project', type=Path, required=True)
    parser.add_argument('--image', type=Path, required=True)
    parser.add_argument('--image-sha256', required=True)
    parser.add_argument('--request', type=Path, required=True)
    parser.add_argument('--digest', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--commit', action='store_true')
    raise SystemExit(run(parser.parse_args()))
