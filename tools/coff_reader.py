"""Read i386 COFF objects and MSVC linker maps.

Developer tooling for the ground-truth fixture. Python 3.11 standard library
only. Inputs are read as data; nothing is executed. The independent export
verifier keeps its own stricter reader for generated objects, because that
reader must not share assumptions with the code it checks.
"""

import re
import struct

SECTION_HEADER = struct.Struct("<8sIIIIIIHHI")
SYMBOL_RECORD = struct.Struct("<8sIhHBB")
RELOCATION = struct.Struct("<IIH")
SECTION_AUX = struct.Struct("<IHHIhBBH")

LNK_INFO = 0x00000200
LNK_REMOVE = 0x00000800
LNK_COMDAT = 0x00001000
MEM_DISCARDABLE = 0x02000000
MEM_EXECUTE = 0x20000000
MEM_WRITE = 0x80000000
CNT_CODE = 0x00000020
CNT_INITIALIZED = 0x00000040
CNT_UNINITIALIZED = 0x00000080

DIR32 = 0x06
REL32 = 0x14

STORAGE_EXTERNAL = 2
STORAGE_STATIC = 3
STORAGE_LABEL = 6


def _text(raw):
    return raw.split(b"\0", 1)[0].decode("ascii")


class CoffSection:
    def __init__(self, index, name, size, raw, flags, relocations):
        self.index = index
        self.name = name
        self.size = size
        self.raw = raw
        self.flags = flags
        self.relocations = relocations

    @property
    def alignment(self):
        encoded = (self.flags >> 20) & 0xF
        return 1 << (encoded - 1) if encoded else 1

    @property
    def comdat(self):
        return bool(self.flags & LNK_COMDAT)

    @property
    def uninitialized(self):
        return bool(self.flags & CNT_UNINITIALIZED)

    @property
    def kind(self):
        if self.flags & CNT_CODE or self.flags & MEM_EXECUTE:
            return "code"
        if self.uninitialized:
            return "bss"
        return "data" if self.flags & MEM_WRITE else "rodata"

    @property
    def ignored(self):
        return (not self.size or self.name.startswith(".debug$")
                or bool(self.flags & (LNK_INFO | LNK_REMOVE | MEM_DISCARDABLE)))


class CoffSymbol:
    def __init__(self, index, name, value, section, type_, storage, aux):
        self.index = index
        self.name = name
        self.value = value
        self.section = section
        self.type = type_
        self.storage = storage
        self.aux = aux

    @property
    def absolute(self):
        return self.section == -1

    @property
    def undefined(self):
        return self.section == 0 and not self.value

    @property
    def common(self):
        return self.section == 0 and bool(self.value)

    @property
    def label(self):
        return self.storage == STORAGE_LABEL

    @property
    def function(self):
        return (self.type & 0xF0) == 0x20

    @property
    def binding(self):
        return "local" if self.storage == STORAGE_STATIC else "external"


class CoffObject:
    """One i386 COFF object file, parsed into owned records."""

    def __init__(self, data, name=""):
        self.data = data
        self.name = name
        machine, count, _, symbols_at, symbol_count, optional, _ = struct.unpack_from("<HHIIIHH", data, 0)
        if machine != 0x14C:
            raise ValueError(f"{name or 'object'} is not an i386 COFF object")
        if optional:
            raise ValueError("Object files carry no optional header")
        strings_at = symbols_at + symbol_count * SYMBOL_RECORD.size
        self.strings = data[strings_at:]
        self.sections = []
        for index in range(count):
            raw_name, _, _, size, raw, relocations_at, _, relocation_count, _, flags = \
                SECTION_HEADER.unpack_from(data, 20 + optional + index * SECTION_HEADER.size)
            relocations = [RELOCATION.unpack_from(data, relocations_at + slot * RELOCATION.size)
                           for slot in range(relocation_count)]
            self.sections.append(CoffSection(index + 1, self._name(raw_name), size, raw, flags,
                                             [(offset, symbol, kind) for offset, symbol, kind in relocations]))
        self.symbols = []
        self.by_index = {}
        slot = 0
        while slot < symbol_count:
            raw_name, value, section, type_, storage, aux_count = \
                SYMBOL_RECORD.unpack_from(data, symbols_at + slot * SYMBOL_RECORD.size)
            aux = [data[symbols_at + (slot + 1 + extra) * SYMBOL_RECORD.size:
                        symbols_at + (slot + 2 + extra) * SYMBOL_RECORD.size] for extra in range(aux_count)]
            symbol = CoffSymbol(slot, self._name(raw_name), value, section, type_, storage, aux)
            self.symbols.append(symbol)
            self.by_index[slot] = symbol
            slot += 1 + aux_count

    def _name(self, raw):
        if raw[:4] == b"\0\0\0\0":
            offset = struct.unpack_from("<I", raw, 4)[0]
            return _text(self.strings[offset:])
        if raw[:1] == b"/":
            return _text(self.strings[int(_text(raw)[1:]):])
        return _text(raw)

    def payload(self, section):
        if section.uninitialized or not section.raw:
            return b""
        return self.data[section.raw:section.raw + section.size]

    def section_symbol(self, section):
        """The definition record a COMDAT selection and its auxiliary data live on."""
        for symbol in self.symbols:
            if (symbol.section == section.index and symbol.storage == STORAGE_STATIC
                    and not symbol.value and symbol.name == section.name and len(symbol.aux) == 1):
                return symbol
        return None

    def selection(self, section):
        symbol = self.section_symbol(section)
        return SECTION_AUX.unpack(symbol.aux[0])[5] if symbol else 0

    def defined(self, section):
        """Symbols this section defines, excluding its own definition record."""
        return [symbol for symbol in self.symbols
                if symbol.section == section.index and symbol is not self.section_symbol(section)]


GROUP = re.compile(r"^ ([0-9A-Fa-f]{4}):([0-9A-Fa-f]{8}) ([0-9A-Fa-f]+)H (\S+)\s+(\S+)\s*$")
SYMBOL = re.compile(r"^ ([0-9A-Fa-f]{4}):([0-9A-Fa-f]{8})\s+(\S+)\s+([0-9A-Fa-f]{8})\s*(f)?\s*(\S.*?)?\s*$")
LOAD_ADDRESS = re.compile(r"^ Preferred load address is ([0-9A-Fa-f]+)\s*$")
ENTRY_POINT = re.compile(r"^ entry point at\s+([0-9A-Fa-f]{4}):([0-9A-Fa-f]{8})\s*$")


class MapGroup:
    def __init__(self, section, offset, length, name, storage_class):
        self.section = section
        self.offset = offset
        self.length = length
        self.name = name
        self.storage_class = storage_class


class MapSymbol:
    def __init__(self, section, offset, name, address, function, origin, static):
        self.section = section
        self.offset = offset
        self.name = name
        self.address = address
        self.function = function
        self.origin = origin
        self.static = static


def parse_map(text):
    """Groups, publics, statics, load address and entry point of an MSVC linker map."""
    base = None
    entry = None
    groups = []
    symbols = []
    statics = False
    reading = None
    for line in text.splitlines():
        found = LOAD_ADDRESS.match(line)
        if found:
            base = int(found.group(1), 16)
            continue
        found = ENTRY_POINT.match(line)
        if found:
            entry = (int(found.group(1), 16), int(found.group(2), 16))
            continue
        if line.startswith(" Start ") and "Length" in line:
            reading = "groups"
            continue
        if "Publics by Value" in line:
            reading, statics = "symbols", False
            continue
        if line.strip() == "Static symbols":
            reading, statics = "symbols", True
            continue
        if reading == "groups":
            found = GROUP.match(line)
            if found:
                groups.append(MapGroup(int(found.group(1), 16), int(found.group(2), 16),
                                       int(found.group(3), 16), found.group(4), found.group(5)))
                continue
            if line.strip():
                reading = None
        if reading == "symbols":
            found = SYMBOL.match(line)
            if found:
                symbols.append(MapSymbol(int(found.group(1), 16), int(found.group(2), 16), found.group(3),
                                         int(found.group(4), 16), found.group(5) == "f",
                                         (found.group(6) or "").strip(), statics))
    if base is None:
        raise ValueError("Linker map has no preferred load address")
    return {"base": base, "entry": entry, "groups": groups, "symbols": symbols}
