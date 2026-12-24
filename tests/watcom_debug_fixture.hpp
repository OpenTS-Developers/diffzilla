#pragma once
#include "synthetic_pe.hpp"
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>
namespace diffzilla::testing
{
// Debug information as Watcom's linkers append it to an executable. The names are the test's own.
struct WatcomSymbol {
    std::uint32_t offset;
    std::uint16_t segment, module;
    std::uint8_t kind; // 1 static, 2 data, 4 code
    std::string name;
};
inline void append(std::vector<std::byte>& out, std::uint32_t value, unsigned width)
{
    for (unsigned n = 0; n < width; ++n)
        out.push_back(static_cast<std::byte>(value >> (n * 8)));
}
inline void append(std::vector<std::byte>& out, std::string_view text)
{
    for (const auto c : text)
        out.push_back(static_cast<std::byte>(c));
}
inline constexpr std::size_t watcom_tables = 4, watcom_modules = watcom_tables + 18; // offsets in the block
inline std::vector<std::byte> watcom_debug_block(const std::vector<std::string>& modules, const std::vector<WatcomSymbol>& symbols)
{
    std::vector<std::byte> listed, named, ranges;
    for (const auto& module : modules) {
        append(listed, std::string(20, '\0'));
        append(listed, static_cast<std::uint32_t>(module.size()), 1);
        append(listed, module);
    }
    for (const auto& symbol : symbols) {
        append(named, symbol.offset, 4);
        append(named, symbol.segment, 2);
        append(named, symbol.module, 2);
        append(named, symbol.kind, 1);
        append(named, static_cast<std::uint32_t>(symbol.name.size()), 1);
        append(named, symbol.name);
    }
    // What WLINK can leave here has a size and a module that mean nothing.
    append(ranges, std::string(12, '\xee'));
    std::vector<std::byte> out;
    append(out, std::string_view("C\0", 2));
    append(out, 1, 2);
    std::uint32_t at = 18;
    append(out, at, 4);
    append(out, at += static_cast<std::uint32_t>(listed.size()), 4);
    append(out, at += static_cast<std::uint32_t>(named.size()), 4);
    append(out, at += static_cast<std::uint32_t>(ranges.size()), 4);
    append(out, 0, 2);
    for (const auto* part : {&listed, &named, &ranges})
        out.insert(out.end(), part->begin(), part->end());
    append(out, 0x8386, 2);
    append(out, 0x0003, 2);
    append(out, 0x0301, 2);
    append(out, 2, 2);
    append(out, 2, 2);
    append(out, static_cast<std::uint32_t>(out.size() + 4), 4);
    return out;
}
struct WatcomFlatSymbol {
    std::uint32_t offset;
    bool code;
    std::string name;
    bool is_static = false;
};
// The DWARF that WLINK 11 writes, in its ELF file: one module, with the linker's own four kinds of entry.
inline constexpr std::string_view wlink_abbreviations("\x01\x11\x01\x03\x08\0\0"
                                                      "\x02\x11\x01\x10\x10\x03\x08\0\0"
                                                      "\x03\x0a\0\x11\x01\x3f\x0c\x03\x08\0\0"
                                                      "\x04\x34\0\x11\x01\x3f\x0c\x03\x08\0\0", 38);
inline std::vector<std::byte> watcom_dwarf_block(std::string_view module, const std::vector<WatcomFlatSymbol>& symbols,
                                                 std::string_view abbreviations = wlink_abbreviations,
                                                 const std::vector<std::uint32_t>& tables = {0})
{
    std::vector<std::byte> unit;
    append(unit, 2, 2);
    append(unit, 0, 4);
    append(unit, 4, 1);
    append(unit, 1, 1);
    append(unit, module);
    append(unit, 0, 1);
    for (const auto& symbol : symbols) {
        append(unit, symbol.code ? 3 : 4, 1);
        append(unit, symbol.offset, 4);
        append(unit, symbol.is_static ? 0 : 1, 1);
        append(unit, symbol.name);
        append(unit, 0, 1);
    }
    append(unit, 0, 1);
    std::vector<std::byte> info;
    // One module for each table offset.
    for (const auto table : tables) {
        put32(unit, 2, table);
        append(info, static_cast<std::uint32_t>(unit.size()), 4);
        info.insert(info.end(), unit.begin(), unit.end());
    }
    constexpr std::string_view names("\0.debug_info\0.debug_abbrev\0.shstrtab\0", 37);
    constexpr std::uint32_t header = 52, row = 40;
    const auto info_at = header, abbrev_at = info_at + static_cast<std::uint32_t>(info.size());
    const auto names_at = abbrev_at + static_cast<std::uint32_t>(abbreviations.size());
    const auto table = names_at + static_cast<std::uint32_t>(names.size());
    std::vector<std::byte> out(header);
    put32(out, 0, 0x464c457f);
    put32(out, 4, 0x00010101);
    put32(out, 32, table);
    put16(out, 46, row);
    put16(out, 48, 4);
    put16(out, 50, 3);
    out.insert(out.end(), info.begin(), info.end());
    append(out, abbreviations);
    append(out, names);
    const auto section = [&](std::uint32_t name, std::uint32_t at, std::size_t size) {
        const auto start = out.size();
        out.resize(start + row);
        put32(out, start, name);
        put32(out, start + 16, at);
        put32(out, start + 20, static_cast<std::uint32_t>(size));
    };
    section(0, 0, 0);
    section(1, info_at, info.size());
    section(13, abbrev_at, abbreviations.size());
    section(27, names_at, names.size());
    append(out, std::string_view("TIS\0\0\0\0\0\0\0\0\0", 12));
    append(out, static_cast<std::uint32_t>(out.size() + 4), 4);
    return out;
}
} // namespace diffzilla::testing
