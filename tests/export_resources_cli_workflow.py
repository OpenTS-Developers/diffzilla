"""export-resources writes the image's resources as a .res file; checked by an independent .res reader. Never execute images."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from diff_imports_cli_workflow import layout
from diff_resources_cli_workflow import fixture


def records(data):
    """Each (type, name, language, payload) leaf of the PE resource tree, in declared-address order."""
    optional, raw = layout(data)
    root_rva, _ = struct.unpack_from("<II", data, optional + 96 + 16)
    root = raw(root_rva)

    def label(name):
        if not name & 0x80000000:
            return name
        at = root + (name & 0x7fffffff)
        count = struct.unpack_from("<H", data, at)[0]
        return data[at + 2:at + 2 + count * 2].decode("utf-16-le")

    def entries(offset):
        named, ids = struct.unpack_from("<HH", data, root + offset + 12)
        return [struct.unpack_from("<II", data, root + offset + 16 + n * 8) for n in range(named + ids)]

    found = []
    for type_name, names in entries(0):
        for name, languages in entries(names & 0x7fffffff):
            for language, leaf in entries(languages & 0x7fffffff):
                rva, size, _, _ = struct.unpack_from("<4I", data, root + leaf)
                found.append((rva, label(type_name), label(name), language, bytes(data[raw(rva):raw(rva) + size])))
    return [row[1:] for row in sorted(found, key=lambda row: row[0])]


def read_res(data):
    """The records of a 32-bit .res file, after its empty first entry."""
    def label(at):
        if struct.unpack_from("<H", data, at)[0] == 0xffff:
            return struct.unpack_from("<H", data, at + 2)[0], at + 4
        end = at
        while struct.unpack_from("<H", data, end)[0]:
            end += 2
        return data[at:end].decode("utf-16-le"), end + 2

    assert data[:32] == struct.pack("<IIHHHHIHHII", 0, 32, 0xffff, 0, 0xffff, 0, 0, 0, 0, 0, 0)
    at, found = 32, []
    while at < len(data):
        size, header = struct.unpack_from("<II", data, at)
        type_name, next_at = label(at + 8)
        name, next_at = label(next_at)
        next_at = (next_at + 3) & ~3
        _, flags, language, _, _ = struct.unpack_from("<IHHII", data, next_at)
        assert next_at + 16 == at + header and flags == 0x30
        found.append((type_name, name, language, bytes(data[at + header:at + header + size])))
        at = (at + header + size + 3) & ~3
    assert at == len(data)
    return found


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", required=True, type=Path)
    args = parser.parse_args()
    image_data = bytearray(fixture())
    # The fixture's named entry holds an embedded NUL to test the diff; a .res name cannot, so name it plainly.
    optional, raw = layout(image_data)
    struct.pack_into("<H", image_data, raw(0x3000) + 0x144, ord("B"))
    image_data = bytes(image_data)
    with tempfile.TemporaryDirectory(prefix="diffzilla-export-resources-") as temp:
        work = Path(temp)
        image, project, other = work / "original.exe", work / "project", work / "other.exe"
        image.write_bytes(image_data)

        def run(*arguments, expected=0):
            result = subprocess.run([str(args.cli), *map(str, arguments)], capture_output=True,
                                    encoding="utf-8", timeout=60)
            assert result.returncode == expected, (arguments, result.returncode, result.stdout, result.stderr)
            return result

        run("new", project, "--image", image, "--name", "Resource export")
        out, report = work / "resources.res", work / "resources.json"
        result = run("export-resources", project, "--image", image, "--out", out, "--report", report)
        written = out.read_bytes()
        expected = records(image_data)
        assert [row[:3] for row in expected] == [(10, 101, 1033), (10, 302, 1033), (24, "ABZ", 1041)]
        assert read_res(written) == expected
        assert f"Wrote 3 resources ({sum(len(row[3]) for row in expected)} payload bytes)" in result.stdout
        assert hashlib.sha256(written).hexdigest() in result.stdout
        assert "own record order is not known" in result.stdout
        proposal = json.loads(report.read_text(encoding="utf-8"))
        assert proposal["schema"] == "diffzilla.resource-export-proposal" and proposal["order_basis"] == "declared-rva"
        assert proposal["res_sha256"] == hashlib.sha256(written).hexdigest()
        assert proposal["source_image_sha256"] == hashlib.sha256(image_data).hexdigest()
        assert not proposal["original_order_established"] and proposal["record_count"] == 3
        # An existing output is never overwritten.
        run("export-resources", project, "--image", image, "--out", out, expected=1)
        assert out.read_bytes() == written
        # Another image than the project's is refused before anything is written.
        changed = bytearray(image_data)
        changed[raw(0x3180)] ^= 1
        other.write_bytes(changed)
        refused = run("export-resources", project, "--image", other, "--out", work / "other.res", expected=1)
        assert "not this project's" in refused.stderr and not (work / "other.res").exists()
        # Both options are required.
        run("export-resources", project, "--image", image, expected=2)
        assert image.read_bytes() == image_data
    print("export-resources CLI oracle: 6 controls passed")


if __name__ == "__main__":
    main()
