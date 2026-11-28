"""Derive COFF line-number facts from the P0 probe's /Zd object.

Reads the zd.obj that tools/probe_diff_toolchain.py left in an observation
directory (generated from the repository's probe.cpp, never game code) and
writes portable facts: for each function, its .bf base line and its line
records as function-relative offsets with absolute source lines. The layout
decoded here is the one the native reader relies on: a line-0 entry holds the
function's symbol index, later entries a section offset and a line relative
to the .bf line that the function's auxiliary tag names.
Standard library only; inputs are read as data and nothing is executed.
"""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from coff_reader import CoffObject


def inspect(path):
    data = path.read_bytes()
    obj = CoffObject(data, path.name)
    functions, records = [], 0
    for section in obj.sections:
        header = 20 + section.index * 40 - 40
        pointer, = struct.unpack_from("<I", data, header + 28)
        count, = struct.unpack_from("<H", data, header + 34)
        records += count
        current = None
        for n in range(count):
            address, line = struct.unpack_from("<IH", data, pointer + n * 6)
            if line == 0:
                symbol = obj.by_index[address]
                tag, size, line_pointer, _ = struct.unpack_from("<IIII", symbol.aux[0], 0)
                begin = obj.by_index[tag]
                if begin.name != ".bf" or line_pointer != pointer + n * 6:
                    raise ValueError(f"{symbol.name}: unexpected function auxiliary record")
                base, = struct.unpack_from("<H", begin.aux[0], 4)
                current = {"name": symbol.name, "section": section.name, "size": size, "base_line": base,
                           "lines": [[0, base]], "value": symbol.value}
                functions.append(current)
                continue
            if current is None:
                raise ValueError("line record before its function")
            current["lines"].append([address - current["value"], current["base_line"] + line])
    for function in functions:
        del function["value"]
    return {"sha256": hashlib.sha256(data).hexdigest(), "line_records": records,
            "functions": sorted(functions, key=lambda f: f["name"])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observations", type=Path, required=True, help="probe output directory")
    parser.add_argument("--profile", choices=("msvc5", "msvc6"), required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    source = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "diff-toolchain" / "probe.cpp"
    summary = {"schema": 1, "profile": args.profile,
               "deriver_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
               "source_hashes": {"probe.cpp": hashlib.sha256(source.read_bytes()).hexdigest()},
               "objects": {"zd": inspect(args.observations / "zd.obj")}}
    args.out.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
