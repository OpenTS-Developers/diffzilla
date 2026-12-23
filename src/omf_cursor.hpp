#pragma once

#include "omf_records.hpp"

#include "diffzilla/model.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

// How OMF records are framed and decoded, shared by the readers of modules and of libraries.
namespace diffzilla::omf {
inline void need(bool condition, const char* message)
{
    if (!condition) throw ValidationError(std::string("OMF input: ") + message);
}

struct Cursor {
    std::span<const std::byte> body;
    std::size_t at = 0;

    bool done() const noexcept { return at == body.size(); }
    std::span<const std::byte> take(std::size_t size)
    {
        need(size <= body.size() - at, "truncated record");
        const auto taken = body.subspan(at, size);
        at += size;
        return taken;
    }
    std::uint32_t integer(unsigned width)
    {
        std::uint32_t value = 0;
        const auto bytes = take(width);
        for (unsigned n = 0; n < width; ++n) value |= std::to_integer<std::uint32_t>(bytes[n]) << (n * 8);
        return value;
    }
    std::uint32_t wide_or_narrow(bool wide) { return integer(wide ? 4 : 2); }
    // One byte below 0x80, otherwise two with the high byte first.
    std::uint32_t index()
    {
        const auto first = integer(1);
        return first & 0x80 ? (first & 0x7f) << 8 | integer(1) : first;
    }
    // Borrows the record's bytes.
    std::string_view name()
    {
        const auto text = take(integer(1));
        return {reinterpret_cast<const char*>(text.data()), text.size()};
    }
};

struct Record {
    std::uint8_t type = 0;
    Cursor body;                      // Without the checksum.
    std::span<const std::byte> whole; // With the type, the length and the checksum.
};
// The record at a place, or nothing when it doesn't fit in the bytes.
inline std::optional<Record> record_at(std::span<const std::byte> bytes, std::size_t at)
{
    if (at > bytes.size() || bytes.size() - at < 4) return std::nullopt;
    const std::size_t length = Cursor{bytes.subspan(at + 1, 2)}.integer(2);
    if (!length || length > bytes.size() - at - 3) return std::nullopt;
    return Record{std::to_integer<std::uint8_t>(bytes[at]), {bytes.subspan(at + 3, length - 1)}, bytes.subspan(at, length + 3)};
}
inline void need_checksum(const Record& record)
{
    // A zero checksum byte means the writer did not compute one.
    if (record.whole.back() == std::byte{0}) return;
    unsigned sum = 0;
    for (const auto byte : record.whole) sum += std::to_integer<unsigned>(byte);
    need((sum & 255) == 0, "record checksum is wrong");
}

// Calls found(segment index, name, offset, frame) for each name of a PUBDEF or LPUBDEF. Index 0 means a fixed frame,
// which has a number.
template <class Found> void decode_publics(Cursor& c, bool wide, const Found& found)
{
    c.index(); // The base group says nothing the segment does not.
    const auto segment = c.index();
    const auto frame = segment ? 0 : c.integer(2);
    while (!c.done()) {
        const auto name = c.name();
        const auto offset = c.wide_or_narrow(wide);
        c.index(); // Type index, meaningful only with debug records.
        found(segment, name, offset, static_cast<std::uint16_t>(frame));
    }
}

inline std::uint32_t communal_length(Cursor& c)
{
    const auto first = c.integer(1);
    if (first <= 0x80) return first;
    need(first == 0x81 || first == 0x84 || first == 0x88, "invalid communal length");
    return c.integer(first == 0x81 ? 2 : first == 0x84 ? 3 : 4);
}
// Calls found(name, size) for each name of a COMDEF or LCOMDEF.
template <class Found> void decode_communal(Cursor& c, const Found& found)
{
    while (!c.done()) {
        const auto name = c.name();
        c.index(); // Type index.
        const auto kind = c.integer(1);
        need(kind == 0x61 || kind == 0x62, "unsupported communal data type");
        std::uint64_t size = communal_length(c);
        if (kind == 0x61) size *= communal_length(c); // Far data: a count and an element size.
        found(name, size);
    }
}

// A COMDAT record up to its data, which the cursor is left at.
struct ComdatHead {
    std::uint32_t attributes = 0, alignment = 0, offset = 0;
    bool continuation = false, repeated = false, local = false, data_in_code = false;
    // Unset when the attributes choose a segment instead of the record, and 0 for a fixed frame.
    std::optional<std::uint32_t> segment;
    std::uint32_t name = 0;
};
inline ComdatHead decode_comdat(Cursor& c, bool wide)
{
    ComdatHead out;
    const auto flags = c.integer(1);
    out.continuation = flags & 1;
    out.repeated = flags & 2;
    out.local = flags & 4;
    out.data_in_code = flags & 8;
    out.attributes = c.integer(1);
    out.alignment = c.integer(1);
    out.offset = c.wide_or_narrow(wide);
    c.index(); // Type index.
    if ((out.attributes & 15) == 0) {
        c.index(); // The base group says nothing the segment does not.
        out.segment = c.index();
        if (!*out.segment) c.take(2); // Fixed frame number.
    }
    out.name = c.index();
    return out;
}
} // namespace diffzilla::omf
