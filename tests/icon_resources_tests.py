"""Stdlib-only checks of the app icon, Qt aliases, and Windows ICO."""

import argparse
import os
from pathlib import Path
import stat
import struct
import sys
import unittest
import xml.etree.ElementTree as ET
import zlib


ROOT = Path(__file__).resolve().parents[1]
ICON_DIR = ROOT / "src/gui/resources/icons"
SIZES = (16, 32, 48, 64, 128, 256)


def read_png(raw):
    """Validate PNG chunks and decode the authored non-interlaced RGBA images."""
    assert raw[:8] == b"\x89PNG\r\n\x1a\n"
    offset, compressed, header = 8, bytearray(), None
    while offset < len(raw):
        length = struct.unpack_from(">I", raw, offset)[0]
        tag = raw[offset + 4:offset + 8]
        data = raw[offset + 8:offset + 8 + length]
        crc = struct.unpack_from(">I", raw, offset + 8 + length)[0]
        assert zlib.crc32(tag + data) == crc
        offset += length + 12
        if tag == b"IHDR":
            header = struct.unpack(">IIBBBBB", data)
        elif tag == b"IDAT":
            compressed.extend(data)
        elif tag == b"IEND":
            assert length == 0 and offset == len(raw)
            break
    else:
        raise AssertionError("Missing PNG IEND")
    width, height, depth, color, compression, filtering, interlace = header
    assert (depth, color, compression, filtering, interlace) == (8, 6, 0, 0, 0)
    stream = zlib.decompress(compressed)
    stride = width * 4
    assert len(stream) == (stride + 1) * height
    rows, previous = [], bytearray(stride)
    for y in range(height):
        offset = y * (stride + 1)
        method = stream[offset]
        assert method in range(5)
        row = bytearray(stream[offset + 1:offset + 1 + stride])
        for x in range(stride):
            left = row[x - 4] if x >= 4 else 0
            above = previous[x]
            upper_left = previous[x - 4] if x >= 4 else 0
            predictor = left + above - upper_left
            paeth = min((left, above, upper_left), key=lambda v: abs(predictor - v))
            row[x] = (row[x] + (0, left, above, (left + above) // 2, paeth)[method]) & 255
        rows.append(row)
        previous = row
    return width, height, rows


def read_pe_icon_resources(path):
    """Read bounded PE32/PE32+ resources; never load or execute the binary."""
    max_bytes = 64 * 1024 * 1024
    with path.open("rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= max_bytes:
            raise ValueError("Expected a regular PE file no larger than 64 MiB")
        raw = stream.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError("PE file grew beyond 64 MiB while reading")

    def take(data, offset, length):
        if offset < 0 or length < 0 or offset + length > len(data):
            raise ValueError("PE structure extends outside its declared bounds")
        return data[offset:offset + length]

    def unpack(fmt, data, offset):
        return struct.unpack(fmt, take(data, offset, struct.calcsize(fmt)))

    if take(raw, 0, 2) != b"MZ":
        raise ValueError("Missing DOS signature")
    nt = unpack("<I", raw, 0x3C)[0]
    if take(raw, nt, 4) != b"PE\0\0":
        raise ValueError("Missing PE signature")
    sections_count = unpack("<H", raw, nt + 6)[0]
    optional_size = unpack("<H", raw, nt + 20)[0]
    optional = take(raw, nt + 24, optional_size)
    magic = unpack("<H", optional, 0)[0]
    if magic not in (0x10B, 0x20B) or not 1 <= sections_count <= 96:
        raise ValueError("Unsupported PE optional header or section count")
    directories_offset = 112 if magic == 0x20B else 96
    if unpack("<I", optional, directories_offset - 4)[0] < 3:
        raise ValueError("Missing resource data directory")
    resource_rva, resource_size = unpack("<II", optional, directories_offset + 16)
    if not resource_rva or resource_size < 16:
        raise ValueError("Missing PE resources")
    section_table = nt + 24 + optional_size
    sections = []
    for index in range(sections_count):
        virtual_size, rva, raw_size, raw_offset = unpack("<IIII", raw, section_table + index * 40 + 8)
        take(raw, section_table + index * 40, 40)
        take(raw, raw_offset, raw_size)
        sections.append((rva, virtual_size, raw_offset, raw_size))

    def rva_bytes(rva, length):
        matches = []
        for start, virtual_size, raw_offset, raw_size in sections:
            delta = rva - start
            if 0 <= delta and delta + length <= max(virtual_size, raw_size):
                if delta + length > raw_size:
                    raise ValueError("Resource RVA points into unbacked virtual data")
                matches.append(take(raw, raw_offset + delta, length))
        if len(matches) != 1:
            raise ValueError("Resource RVA is unmapped or ambiguous")
        return matches[0]

    resources = rva_bytes(resource_rva, resource_size)

    def directory(offset):
        named, numbered = unpack("<HH", resources, offset + 12)
        count = named + numbered
        if count > 256:
            raise ValueError("Too many entries in icon resource directory")
        take(resources, offset, 16 + count * 8)
        entries = {}
        for index in range(count):
            name, target = unpack("<II", resources, offset + 16 + index * 8)
            if name in entries:
                raise ValueError("Duplicate resource directory entry")
            entries[name] = target
        return entries

    result = {3: {}, 14: {}}  # RT_ICON and RT_GROUP_ICON
    root = directory(0)
    seen = {0}
    for resource_type in result:
        target = root.get(resource_type)
        if target is None or not target & 0x80000000:
            raise ValueError("Missing icon resource type directory")
        type_offset = target & 0x7FFFFFFF
        if type_offset in seen:
            raise ValueError("Cyclic or aliased resource directory")
        seen.add(type_offset)
        for name, language_target in directory(type_offset).items():
            if name & 0x80000000 or not language_target & 0x80000000:
                raise ValueError("Expected integer icon ID and language directory")
            language_offset = language_target & 0x7FFFFFFF
            if language_offset in seen:
                raise ValueError("Cyclic or aliased resource directory")
            seen.add(language_offset)
            for language, data_offset in directory(language_offset).items():
                if language & 0x80000000 or data_offset & 0x80000000:
                    raise ValueError("Expected integer language ID and resource data leaf")
                data_rva, length, code_page, reserved = unpack("<IIII", resources, data_offset)
                if reserved or not length or not resource_rva <= data_rva <= resource_rva + resource_size - length:
                    raise ValueError("Icon resource data extends outside resource directory range")
                result[resource_type][name, language] = rva_bytes(data_rva, length)
    return result


class IconResourcesTests(unittest.TestCase):
    def test_png_sizes_and_visible_glyph(self):
        ink, paper, red = (24, 26, 30), (244, 242, 234), (219, 64, 60)
        for size in SIZES:
            with self.subTest(size=size):
                width, height, rows = read_png((ICON_DIR / f"app-{size}.png").read_bytes())
                self.assertEqual((width, height), (size, size))
                self.assertEqual(rows[0][3], 0)  # transparent outside the rounded frame
                # Points on the 512 grid of app.svg: the tile left of <>, the top of the D, and
                # the upper stroke of > (too thin to be solid below 128 px; 16 px has no <>).
                points = [((64, 256), ink), ((160, 112), paper)]
                if size >= 128:
                    points.append(((170, 346), red))
                for (x, y), color in points:
                    column = size * x // 512
                    pixel = rows[size * y // 512][column * 4: column * 4 + 4]
                    self.assertEqual(pixel[3], 255)
                    self.assertTrue(all(abs(a - b) <= 3 for a, b in zip(pixel[:3], color)), (x, y, bytes(pixel)))

    def test_windows_ico_reuses_every_png_exactly(self):
        raw = (ICON_DIR / "app.ico").read_bytes()
        self.assertEqual(struct.unpack_from("<HHH", raw), (0, 1, len(SIZES)))
        end = 6 + len(SIZES) * 16
        for index, size in enumerate(SIZES):
            width, height, colors, reserved, planes, depth, length, offset = struct.unpack_from(
                "<BBBBHHII", raw, 6 + index * 16)
            self.assertEqual((width or 256, height or 256), (size, size))
            self.assertEqual((colors, reserved, planes, depth), (0, 0, 1, 32))
            self.assertEqual(offset, end)
            self.assertEqual(raw[offset:offset + length], (ICON_DIR / f"app-{size}.png").read_bytes())
            end += length
        self.assertEqual(end, len(raw))
        self.assertIn('1 ICON "app.ico"', (ICON_DIR / "app.rc").read_text())

    def test_qt_resource_aliases(self):
        path = ROOT / "src/gui/resources.qrc"
        resources = ET.parse(path).getroot().findall("qresource")
        self.assertEqual(len(resources), 1)
        self.assertEqual(resources[0].get("prefix"), "/diffzilla/icons")
        files = resources[0].findall("file")
        self.assertEqual([node.get("alias") for node in files], [f"app-{s}.png" for s in SIZES])
        for node, size in zip(files, SIZES):
            self.assertEqual((path.parent / node.text).resolve(), (ICON_DIR / f"app-{size}.png").resolve())

    def test_authoring_svg_has_only_original_geometry(self):
        svg = ET.parse(ICON_DIR / "app.svg").getroot()
        self.assertEqual(svg.get("viewBox"), "0 0 512 512")
        self.assertEqual([node.tag.rsplit("}", 1)[-1] for node in svg], ["rect", "path", "g"])
        tile, figure, code = list(svg)
        self.assertEqual((tile.get("fill"), figure.get("fill")), ("#181a1e", "#f4f2ea"))
        self.assertEqual([node.get("stroke") for node in code], ["#f4f2ea", "#db403c"])
        self.assertEqual(svg.findall(".//{http://www.w3.org/2000/svg}image"), [])  # no embedded bitmaps


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--exe", type=Path, help="Inspect built Windows GUI icon resources without executing it")
    options, remaining = parser.parse_known_args()
    if options.exe is not None:
        class BuiltIconResourcesTests(unittest.TestCase):
            def test_built_windows_icon_resources(self):
                resources = read_pe_icon_resources(options.exe)
                icons, groups = resources[3], resources[14]
                self.assertEqual(len(groups), 1)
                self.assertEqual(len(icons), len(SIZES))
                (group_id, language), group = next(iter(groups.items()))
                self.assertEqual(group_id, 1)
                self.assertEqual(struct.unpack_from("<HHH", group), (0, 1, len(SIZES)))
                self.assertEqual(len(group), 6 + 14 * len(SIZES))
                used, dimensions = set(), []
                for index in range(len(SIZES)):
                    width, height, colors, reserved, planes, depth, length, icon_id = struct.unpack_from(
                        "<BBBBHHIH", group, 6 + index * 14)
                    size = width or 256
                    self.assertEqual(height or 256, size)
                    self.assertIn(size, SIZES)
                    self.assertEqual((colors, reserved, planes, depth), (0, 0, 1, 32))
                    key = icon_id, language
                    self.assertNotIn(key, used)
                    used.add(key)
                    payload = (ICON_DIR / f"app-{size}.png").read_bytes()
                    self.assertEqual(length, len(payload))
                    self.assertEqual(icons[key], payload)
                    dimensions.append(size)
                self.assertEqual(sorted(dimensions), list(SIZES))
                self.assertEqual(used, set(icons))

    unittest.main(argv=[sys.argv[0], *remaining])
