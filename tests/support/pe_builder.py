"""Read back the PE32/i386 test images that the fixtures build. NEVER EXECUTE them.

Standard library only. It checks headers, sections and base fixups of bytes in
memory, so tests can prove what a fixture built without the IDA export script.
"""

import hashlib
import re
import struct
from dataclasses import dataclass

MAX_INPUT_BYTES = 256 * 1024 * 1024
MAX_IMAGE_BYTES = 256 * 1024 * 1024
MAX_PE_SECTIONS = 96
U64_MAX = (1 << 64) - 1
_HEX = re.compile(r"0x[0-9a-fA-F]+\Z", re.ASCII)


def quantity(value):
    """Parse an unsigned 64-bit integer or 0x hexadecimal string (never bool/float)."""
    if isinstance(value, str):
        if not _HEX.fullmatch(value):
            raise ValueError("Expected 0x hexadecimal quantity")
        value = int(value, 16)
    if type(value) is not int or not 0 <= value <= U64_MAX:
        raise ValueError("Quantity must be an unsigned 64-bit integer")
    return value


@dataclass(frozen=True)
class Section:
    rva: int
    virtual_size: int
    raw_offset: int
    raw_size: int


@dataclass(frozen=True)
class PEImage:
    """Identity and raw-backed mapping of a PE32 i386 image built by a fixture."""
    sha256: str
    base: int
    size: int
    header_size: int
    sections: tuple
    reloc_rva: int
    reloc_size: int
    _bytes: bytes

    @classmethod
    def from_bytes(cls, payload):
        if memoryview(payload).nbytes > MAX_INPUT_BYTES:
            raise ValueError("Original input exceeds the 256 MiB file limit")
        data = bytes(payload)
        def require(condition, message):
            if not condition:
                raise ValueError(message)
        require(len(data) >= 64 and data[:2] == b"MZ", "Not an MZ image")
        pe = struct.unpack_from("<I", data, 0x3c)[0]
        require(pe <= len(data) - 24 and data[pe:pe + 4] == b"PE\0\0", "Invalid PE header")
        machine, count, _, _, _, optional_size, _ = struct.unpack_from("<HHIIIHH", data, pe + 4)
        require(machine == 0x14c, "Expected i386 machine")
        require(0 < count <= MAX_PE_SECTIONS, "PE section count exceeds the 96-section limit or is empty")
        optional = pe + 24
        require(optional_size >= 96 and optional_size <= len(data) - optional, "Truncated optional header")
        require(struct.unpack_from("<H", data, optional)[0] == 0x10b, "Expected PE32 image")
        base = struct.unpack_from("<I", data, optional + 28)[0]
        size, headers = struct.unpack_from("<II", data, optional + 56)
        require(size > 0 and base + size <= 1 << 32, "Invalid PE32 address range")
        require(size <= MAX_IMAGE_BYTES, "PE image exceeds the 256 MiB virtual-image limit")
        table = optional + optional_size
        require(count > 0 and table + count * 40 <= len(data), "Truncated section table")
        require(table + count * 40 <= headers <= len(data) and headers <= size, "Invalid PE headers size")
        sections = []
        for index in range(count):
            _, virtual, rva, raw_size, raw_offset, _, _, _, _, _ = struct.unpack_from(
                "<8sIIIIIIHHI", data, table + index * 40)
            extent = max(virtual, raw_size)
            require(rva >= headers and rva <= size and extent <= size - rva, "Invalid section virtual range")
            if raw_size:
                require(raw_offset >= headers and raw_offset <= len(data) and raw_size <= len(data) - raw_offset,
                        "Invalid section raw range")
            for previous in sections:
                previous_extent = max(previous.virtual_size, previous.raw_size)
                require(not extent or not previous_extent or rva + extent <= previous.rva or
                        previous.rva + previous_extent <= rva, "Overlapping section virtual ranges")
                require(not raw_size or not previous.raw_size or raw_offset + raw_size <= previous.raw_offset or
                        previous.raw_offset + previous.raw_size <= raw_offset, "Overlapping section raw ranges")
            sections.append(Section(rva, virtual, raw_offset, raw_size))
        directories = struct.unpack_from("<I", data, optional + 92)[0]
        require(directories <= (optional_size - 96) // 8, "Truncated data directories")
        reloc_rva = reloc_size = 0
        if directories > 5:
            reloc_rva, reloc_size = struct.unpack_from("<II", data, optional + 136)
            require(bool(reloc_rva) == bool(reloc_size), "Partial base relocation directory")
        image = cls(hashlib.sha256(data).hexdigest(), base, size, headers, tuple(sections),
                    reloc_rva, reloc_size, data)
        if reloc_size:
            image.read_rva(reloc_rva, reloc_size)
        return image

    def read_rva(self, rva, width):
        rva, width = quantity(rva), quantity(width)
        if width == 0 or rva >= self.size or width > self.size - rva:
            raise ValueError("Original field is outside the image")
        if rva < self.header_size and width <= self.header_size - rva:
            offset = rva
        else:
            matches = [section.raw_offset + rva - section.rva for section in self.sections
                       if section.rva <= rva and rva - section.rva <= section.raw_size and
                       width <= section.raw_size - (rva - section.rva)]
            if len(matches) != 1:
                raise ValueError("Original field is not uniquely raw-backed")
            offset = matches[0]
        return self._bytes[offset:offset + width]

    def base_fixups(self):
        """Yield (field RVA, PE fixup type); ABSOLUTE entries are padding, not fields."""
        if not self.reloc_size:
            return
        directory = self.read_rva(self.reloc_rva, self.reloc_size)
        offset = 0
        while offset < len(directory):
            if len(directory) - offset < 8:
                raise ValueError("Truncated base relocation block")
            page, block_size = struct.unpack_from("<II", directory, offset)
            if block_size < 8 or block_size % 4 or block_size > len(directory) - offset or page % 0x1000:
                raise ValueError("Invalid base relocation block")
            entry_offset = offset + 8
            while entry_offset < offset + block_size:
                entry = struct.unpack_from("<H", directory, entry_offset)[0]
                entry_offset += 2
                kind, displacement = entry >> 12, entry & 0xfff
                if kind:
                    source = page + displacement
                    if source >= self.size:
                        raise ValueError("Base fixup source is outside the image")
                    yield source, kind
                    if kind == 4:  # HIGHADJ consumes a following WORD addend, not a fixup.
                        if entry_offset >= offset + block_size:
                            raise ValueError("Truncated HIGHADJ base fixup pair")
                        entry_offset += 2
            offset += block_size
