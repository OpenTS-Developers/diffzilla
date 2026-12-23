#pragma once

#include "diffzilla/task.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <vector>

// Relocatable Object Module Format as the TIS OMF 1.1 specification describes
// it, read as data. This layer knows the format and nothing about comparison:
// it says what a module contains and leaves what is acceptable to its caller.
// Facts: docs/development/omf-objects.md.
namespace diffzilla::omf {

namespace record {
constexpr std::uint8_t theadr = 0x80, lheadr = 0x82, coment = 0x88, modend = 0x8a, modend32 = 0x8b, extdef = 0x8c,
                       pubdef = 0x90, pubdef32 = 0x91, linnum = 0x94, linnum32 = 0x95, lnames = 0x96, segdef = 0x98,
                       segdef32 = 0x99, grpdef = 0x9a, fixupp = 0x9c, fixupp32 = 0x9d, ledata = 0xa0, ledata32 = 0xa1,
                       lidata = 0xa2, lidata32 = 0xa3, comdef = 0xb0, bakpat = 0xb2, bakpat32 = 0xb3, lextdef = 0xb4,
                       lextdef32 = 0xb5, lpubdef = 0xb6, lpubdef32 = 0xb7, lcomdef = 0xb8, cextdef = 0xbc,
                       comdat = 0xc2, comdat32 = 0xc3, linsym = 0xc4, linsym32 = 0xc5, alias = 0xc6, nbkpat = 0xc8,
                       nbkpat32 = 0xc9, llnames = 0xca, vernum = 0xcc, vendext = 0xce;
}
namespace comment {
constexpr std::uint8_t extension = 0xa0, weak_external = 0xa8, lazy_external = 0xa9, processor = 0xaa;
// The first byte of an extension comment. An export says what the linked module publishes, not what the object contains.
constexpr std::uint8_t export_definition = 2;
}
namespace location {
constexpr std::uint8_t low8 = 0, offset16 = 1, base16 = 2, pointer32 = 3, high8 = 4, loader_offset16 = 5, offset32 = 9,
                       pointer48 = 11, loader_offset32 = 13;
}
// SEGDEF's A field.
namespace alignment {
constexpr std::uint8_t absolute = 0, byte = 1, word = 2, paragraph = 3, page = 4, dword = 5;
}

struct Limits {
    std::size_t image_bytes = 0, retained_bytes = 0, segments = 0, symbols = 0, fixups = 0;
};

struct Segment {
    std::string name, class_name;
    std::uint8_t alignment = 0, combination = 0;
    bool use32 = false;
    std::uint64_t length = 0;
    // Empty until a data record names the segment, then exactly length bytes.
    std::vector<std::byte> contents;
};
struct Group {
    std::string name;
    std::vector<std::uint32_t> segments;
};
// Data under one name that the linker takes once, however many modules have it.
struct Comdat {
    std::string name;
    // The segment that says where the data goes and what class it has.
    std::uint32_t segment = 0;
    // The segment's own alignment when unset.
    std::optional<std::uint8_t> alignment;
    std::uint8_t selection = 0;
    bool local = false, data_in_code = false;
    std::vector<std::byte> contents;
};
struct Public {
    std::string name;
    // Without a segment the symbol has a fixed frame and no relocatable home.
    std::optional<std::uint32_t> segment;
    std::uint32_t offset = 0;
    // The number of that fixed frame, in units of 16 bytes.
    std::uint16_t frame = 0;
    bool local = false;
};
struct External {
    std::string name;
    bool local = false;
    // Declared as a COMDAT, which may be a local one.
    bool comdat = false;
    // The size of communal data, which any module may define instead.
    std::optional<std::uint32_t> communal;
};
// What the linker uses when nothing defines the external. A lazy one searches libraries first.
struct WeakDefault {
    std::uint32_t external = 0, fallback = 0; // Zero-based, checked by the reader of the whole module.
    bool lazy = false;
};
struct Line {
    // Index into comdats or segments.
    bool in_comdat = false;
    std::uint32_t container = 0, offset = 0, line = 0;
};
enum class Reference { Segment, Group, External, Location, Target };
struct Fixup {
    // Indices are zero-based into segments, comdats, groups or externals. Only
    // the reader of the whole module can check an external index: a fixup may
    // come before the record that declares its target.
    bool in_comdat = false;
    std::uint32_t container = 0, offset = 0;
    std::uint8_t location = 0;
    // On repeated data, where the field is defined for one iteration of its block.
    bool self_relative = false, repeated = false;
    Reference target_kind = Reference::Segment, frame_kind = Reference::Target;
    std::uint32_t target = 0, frame = 0;
    std::uint32_t displacement = 0;
};
struct Module {
    std::string name;
    std::vector<Segment> segments;
    std::vector<Group> groups;
    std::vector<Comdat> comdats;
    std::vector<Public> publics;
    // Every kind of external record numbers into this one table, in record order.
    std::vector<External> externals;
    std::vector<WeakDefault> weak_defaults;
    std::vector<Fixup> fixups;
    std::vector<Line> lines;
    // Every record type and comment class seen, decoded here or not. A caller
    // refuses what it cannot honour instead of silently losing its meaning.
    std::map<std::uint8_t, std::size_t> records;
    std::set<std::uint8_t> comment_classes, extensions;
    std::size_t retained = 0;
};

// The first byte is enough to route an object: i386 COFF starts with 0x4c,
// bigobj with 0x00 and PE with 0x4d.
bool is_module(std::span<const std::byte> bytes) noexcept;
Module read_module(std::span<const std::byte> bytes, const Limits& limits, const NativeTaskControl* control = nullptr);

} // namespace diffzilla::omf
