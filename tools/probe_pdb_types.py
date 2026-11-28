"""Independently inspect a synthetic VC5/VC6 /Zi object and PDB 2.00.

No compiler or generated image is executed. This is a developer evidence
collector, not an alternative production parser. Portable JSON contains hashes
and type facts; embedded paths and binary file contents are omitted.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess

from coff_reader import CoffObject
from probe_codeview import Types, records


def inspect(obj_path, pdb_path):
    raw = pdb_path.read_bytes()
    assert len(raw) <= 64 * 1024 * 1024
    assert raw[:44] == b"Microsoft C/C++ program database 2.00\r\n\x1aJG\0\0"
    page, fpm, pages, size, obsolete = struct.unpack_from("<IHHII", raw, 44)
    assert page in (1024, 2048, 4096) and pages * page <= len(raw)
    def read_pages(numbers, length):
        assert all(0 <= n < pages for n in numbers)
        result = b"".join(raw[n * page:(n + 1) * page] for n in numbers)[:length]
        assert len(result) == length
        return result
    count = (size + page - 1) // page
    directory = read_pages(struct.unpack_from(f"<{count}H", raw, 60), size)
    streams, = struct.unpack_from("<H", directory)
    sizes = [struct.unpack_from("<II", directory, 4 + n * 8)[0] for n in range(streams)]
    at = 4 + 8 * streams
    payloads = []
    for length in sizes:
        if length == 0xffffffff:
            payloads.append(None)
            continue
        count = (length + page - 1) // page
        payloads.append(read_pages(struct.unpack_from(f"<{count}H", directory, at), length))
        at += count * 2
    assert at == size
    version, signature, age = struct.unpack_from("<III", payloads[1])
    tpi_version, header, first, end, length = struct.unpack_from("<IIIII", payloads[2])
    assert tpi_version == 19961031 and header == 56 and first == 0x1000
    type_raw = payloads[2][header:]
    assert len(type_raw) == length and len(records(type_raw, 0)) == end - first
    types = Types(struct.pack("<I", 2) + type_raw)
    obj = CoffObject(obj_path.read_bytes())
    references = []
    declarations = []
    for section in obj.sections:
        if section.name == ".debug$T":
            items = records(obj.payload(section), 4)
            assert len(items) == 1 and items[0][1] == 0x16
            ref_signature, ref_age = struct.unpack_from("<II", items[0][2])
            assert ref_signature == signature and ref_age <= age
            references.append(dict(signature=ref_signature, age=ref_age))
        if section.name != ".debug$S":
            continue
        data = obj.payload(section)
        start = 4 if data[:4] == struct.pack("<I", 2) else 0
        relocs = {offset: (symbol, kind) for offset, symbol, kind in section.relocations}
        for offset, kind, body in records(data, start):
            if kind not in (0x1007, 0x1008):
                continue
            relocation = relocs.get(offset + 8)
            if not relocation or relocation[1] != 0x0b:
                continue
            index, = struct.unpack_from("<I", body)
            symbol = obj.by_index[relocation[0]].name
            declarations.append(dict(symbol=symbol, type_index=index, size=types.size(index), layout=types.layout(index)))
    assert len(references) == 1
    return dict(schema=1, pdb_sha256=hashlib.sha256(raw).hexdigest(),
                object_sha256=hashlib.sha256(obj_path.read_bytes()).hexdigest(), page_size=page,
                stream_sizes=sizes, info_version=version, signature=signature, age=age,
                tpi_version=tpi_version, first_type=first, end_type=end,
                references=references, data=declarations)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--object", type=Path, required=True)
    parser.add_argument("--pdb", type=Path, required=True)
    parser.add_argument("--reader", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    facts = inspect(args.object, args.pdb)
    if args.reader:
        run = subprocess.run([str(args.reader), "--dump", str(args.object), str(args.pdb)],
                             capture_output=True)
        if run.returncode:
            raise RuntimeError(run.stderr.decode("utf-8", errors="replace"))
        lines = run.stdout.decode("utf-8", errors="replace").splitlines()
        assert f"PDB\t{facts['signature']}\t{facts['age']}\t{facts['pdb_sha256']}" in lines, lines
        assert any(line.startswith("resolved-type-server ") for line in lines), lines
        identity = hashlib.sha256(("diffzilla/object-debug-evidence/v5:" + facts["object_sha256"]
                                   + facts["pdb_sha256"] + str(64 * 1024 * 1024)).encode("ascii")).hexdigest()
        assert f"INPUT\t{identity}" in lines, lines
        facts["comparison_identity"] = identity
        for data in facts["data"]:
            if data["size"] is not None:
                assert any(line.startswith(f"{data['symbol']} {data['size']} ") for line in lines), (data, lines)
            for field in data["layout"]["fields"]:
                assert f"FIELD\t{data['symbol']}\t{field['offset']}\t{field['size']}\t{field['name']}" in lines, (field, lines)
        facts["native_agrees"] = True
    args.out.write_text(json.dumps(facts, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
