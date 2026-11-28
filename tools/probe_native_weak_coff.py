"""Link native weak COFF controls with an explicit legacy LINK; never run images."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from coff_weak_workflow import inspect, require, u16, u32
from probe_diff_toolchain import environment
from coff_reader import CoffObject

MARKER = b"\xb8\x11\0\0\0\xc3"
DATA = b"\x88\x77\x66\x55"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def provider(function):
    """Independent ordinary definition; no native weak writer is called."""
    payload = MARKER if function else DATA
    section = b".text" if function else b".data"
    label = ("??_GBase@@UAEPAXI@Z" if function else "_GlobalData").encode("ascii")
    strings = struct.pack("<I", 4 + len(label) + 1) + label + b"\0"
    auxiliary = struct.pack("<IHHIhBBH", len(payload), 0, 0, 0, 0, 0, 0, 0)
    symbols = struct.pack("<8sIhHBB", section.ljust(8, b"\0"), 0, 1, 0, 3, 1) + auxiliary
    symbols += struct.pack("<8sIhHBB", struct.pack("<II", 0, 4), 0, 1, 0x20 if function else 0, 2, int(function))
    if function:
        symbols += struct.pack("<II10x", 0, 6)
    header = struct.pack("<HHIIIHH", 0x14C, 1, 0, 60 + len(payload), 3 + int(function), 0, 0)
    allocation = struct.pack("<8sIIIIIIHHI", section.ljust(8, b"\0"), 0, 0, len(payload), 60, 0, 0, 0, 0,
                             0x60100020 if function else 0xC0300040)
    return header + allocation + payload + symbols + strings


def image_result(image, mapping, function):
    require(len(image) <= 1024 * 1024 and image[:2] == b"MZ", "bounded PE image")
    pe = u32(image, 0x3C)
    require(image[pe:pe + 4] == b"PE\0\0" and u16(image, pe + 4) == 0x14C, "PE i386")
    count, optional_size = u16(image, pe + 6), u16(image, pe + 20)
    optional = pe + 24
    require(0 < count <= 16 and optional_size >= 64 and optional + optional_size <= len(image)
            and u16(image, optional) == 0x10B, "PE32 optional header")
    entry, base = u32(image, optional + 16), u32(image, optional + 28)
    require(base == 0x400000, "controlled image base")
    def backing(rva, size):
        matches = []
        for index in range(count):
            at = optional + optional_size + index * 40
            require(at + 40 <= len(image), "section header backing")
            start, raw_size, raw = u32(image, at + 12), u32(image, at + 16), u32(image, at + 20)
            if start <= rva and rva + size <= start + raw_size:
                offset = raw + rva - start
                require(raw and offset + size <= len(image), "section payload backing")
                matches.append(offset)
        require(len(matches) == 1, "unique file-backed RVA")
        return matches[0]
    source = backing(entry, 6)
    require(image[source] == (0xE8 if function else 0xA1) and image[source + 5] == 0xC3, "entry load/call")
    destination = entry + 5 + struct.unpack_from("<i", image, source + 1)[0] if function else u32(image, source + 1) - base
    target = backing(destination, len(MARKER) if function else len(DATA))
    expected = MARKER if function else DATA
    require(image[target:target + len(expected)] == expected, "resolved fallback bytes")
    stamp = re.search(r"Timestamp is ([0-9a-fA-F]+)", mapping)
    require(stamp and int(stamp[1], 16) == u32(image, pe + 8), "same-link MAP timestamp")
    publics = {}
    for match in re.finditer(r"(?m)^\s*[0-9A-Fa-f]{4}:[0-9A-Fa-f]{8}\s+(\S+)\s+([0-9A-Fa-f]{8})(?:\s|$)", mapping):
        publics.setdefault(match[1], []).append(int(match[2], 16))
    name = "??_GBase@@UAEPAXI@Z" if function else "_GlobalData"
    require(publics.get("_entry") == [base + entry] and publics.get(name) == [base + destination], "exact MAP public join")
    return dict(entry_rva=entry, target_rva=destination, field_kind="REL32" if function else "DIR32",
                fallback=name, marker=expected.hex(), source_file_offset=source, target_file_offset=target,
                image_sha256=sha(image))


def counterexamples(image, mapping, function, proof):
    failures = []
    failures.append((image[:64], mapping))
    altered = bytearray(image); altered[proof["source_file_offset"]] ^= 1
    failures.append((altered, mapping))
    altered = bytearray(image); at = proof["source_file_offset"] + 1
    struct.pack_into("<I", altered, at, (u32(altered, at) + 1) & 0xFFFFFFFF)
    failures.append((altered, mapping))
    altered = bytearray(image); altered[proof["target_file_offset"]] ^= 0xFF
    failures.append((altered, mapping))
    failures.append((image, mapping.replace(proof["fallback"], proof["fallback"] + "_wrong")))
    stamp = re.search(r"Timestamp is ([0-9a-fA-F]+)", mapping)
    failures.append((image, mapping[:stamp.start(1)] + f"{(int(stamp[1], 16) + 1) & 0xFFFFFFFF:08x}" + mapping[stamp.end(1):]))
    for data, text in failures:
        try:
            image_result(data, text, function)
        except (ValueError, struct.error, IndexError):
            continue
        raise AssertionError("Corrupt linked-image/MAP control was accepted")
    return len(failures)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--linker", type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, action="append", default=[])
    parser.add_argument("--profile", choices=("msvc5", "msvc6"), required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    for path in (args.driver, args.linker, *args.bin_dir):
        require(path.is_absolute() and path.exists(), "explicit existing tool/runtime paths")
    out = args.out.resolve()
    out.mkdir()
    driver, linker = args.driver.resolve(), args.linker.resolve()
    tools = {"driver": sha(driver.read_bytes()), "linker": sha(linker.read_bytes())}
    sources = ["tools/probe_native_weak_coff.py", "tools/probe_diff_toolchain.py", "tools/coff_reader.py",
               "tests/coff_weak_workflow.py", "tests/coff_weak_tests.cpp", "src/model.cpp", "src/coff.cpp",
               "include/diffzilla/model.hpp", "include/diffzilla/coff.hpp"]
    hashes = {name: sha((ROOT / name).read_bytes()) for name in sources}
    commands = []
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    env = environment(args.bin_dir)
    def run(argv, label):
        require(Path(argv[0]) in (driver, linker), "only trusted host tools may execute")
        result = subprocess.run(list(map(str, argv)), cwd=out, env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=60, creationflags=flags)
        (out / (label + ".log")).write_bytes(result.stdout)
        commands.append(dict(arguments=list(map(str, argv)), cwd=str(out), exit=result.returncode, log=label + ".log"))
        return result
    result = run([driver, "--emit-fixtures", out / "objects"], "native-driver")
    require(result.returncode == 0, "native emitter failed; inspect native-driver.log")
    for function in (False, True):
        data = provider(function)
        CoffObject(data)
        (out / ("provider-function.obj" if function else "provider-data.obj")).write_bytes(data)
    rows, objects = [], {}
    for search in (1, 2, 3):
        for function in (False, True):
            for defined in (False, True):
                label = f"{search}-{'function' if function else 'data'}-{'defined' if defined else 'external'}"
                relative = "objects/" + label + ".obj"
                data = (out / relative).read_bytes()
                inspect(data, search, function, defined)
                objects[relative] = sha(data)
                inputs = [relative]
                if not defined:
                    inputs += ["provider-function.obj" if function else "provider-data.obj"]
                reply = run([linker, "/nodefaultlib", "/entry:entry", "/subsystem:console", "/fixed",
                             "/base:0x400000", "/incremental:no", "/map:" + label + ".map", "/out:" + label + ".exe", *inputs], label)
                row = dict(case=label, search=search, function=function, defined=defined, exit=reply.returncode)
                row["errors"] = sorted(set(re.findall(r"(?:fatal error|error) (LNK\d+)", reply.stdout.decode("ascii", "replace"))))
                if reply.returncode == 0:
                    image = (out / (label + ".exe")).read_bytes()
                    mapping = (out / (label + ".map")).read_text(encoding="ascii")
                    row.update(image_result(image, mapping, function))
                    row["negative_controls"] = counterexamples(image, mapping, function, row)
                    row["map_sha256"] = sha((out / (label + ".map")).read_bytes())
                rows.append(row)
    for function in (False, True):
        name = "provider-function.obj" if function else "provider-data.obj"
        objects[name] = sha((out / name).read_bytes())
    require(hashes == {name: sha((ROOT / name).read_bytes()) for name in sources}, "probe sources changed during collection")
    require(tools == {"driver": sha(driver.read_bytes()), "linker": sha(linker.read_bytes())}, "tool identity changed")
    require(all(sha((out / name).read_bytes()) == digest for name, digest in objects.items()), "linker changed input objects")
    record = dict(schema=1, profile=args.profile, tools=tools, source_sha256=hashes, objects=objects,
                  cases=rows, generated_images_executed=False)
    (out / "observed.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8", newline="\n")
    (out / "commands.json").write_text(json.dumps(commands, indent=2) + "\n", encoding="utf-8", newline="\n")
    require(len(rows) == 12 and all(row["exit"] == 0 for row in rows), "legacy LINK refused controls; inspect observed.json")
    print(json.dumps(dict(profile=args.profile, successful_links=len(rows),
                          negative_controls=sum(row["negative_controls"] for row in rows),
                          generated_images_executed=False, out=str(out))))


if __name__ == "__main__":
    main()
