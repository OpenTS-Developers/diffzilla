#pragma once

// A generated PE32 image for names list tests. Nothing here is executed; the bytes are data.
//
// .text  0x1000..0x1400: 32 calls (E8 rel32) to 32 functions at 0x1200 + 16 * i, each a ret.
// .data  0x2000..0x2200: initialized filler.
// .bss   0x3000..0x23000: room for many data addresses.

#include "synthetic_pe.hpp"

#include <string>

namespace diffzilla::testing {

inline constexpr std::uint32_t names_base = 0x400000;
inline constexpr std::uint32_t names_text = 0x1000, names_data = 0x2000, names_bss = 0x3000;
inline constexpr std::uint32_t names_bss_size = 0x20000;
inline constexpr std::uint32_t names_image_size = names_bss + names_bss_size;
inline constexpr unsigned names_functions = 32;
constexpr std::uint32_t names_function(unsigned index) { return 0x1200 + 16 * index; }

inline std::vector<std::byte> names_list_image()
{
    std::vector<std::byte> bytes(0x800);
    constexpr std::size_t pe = SyntheticPe::pe, optional = SyntheticPe::optional;
    put16(bytes, 0, 0x5a4d);
    put32(bytes, 0x3c, pe);
    put32(bytes, pe, 0x00004550);
    put16(bytes, pe + 4, 0x014c);
    put16(bytes, pe + 6, 3);
    put16(bytes, pe + 20, 224);
    put16(bytes, pe + 22, 0x0102);
    put16(bytes, optional, 0x010b);
    put32(bytes, optional + 16, names_text);
    put32(bytes, optional + 28, names_base);
    put32(bytes, optional + 32, 0x1000);
    put32(bytes, optional + 36, 0x200);
    put32(bytes, optional + 56, names_image_size);
    put32(bytes, optional + 60, 0x200);
    put32(bytes, optional + 92, 16);
    put_section(bytes, 0, ".text", names_text, 0x400, 0x200, 0x400, 0x60000020);
    put_section(bytes, 1, ".data", names_data, 0x200, 0x600, 0x200, 0xc0000040);
    put_section(bytes, 2, ".bss", names_bss, names_bss_size, 0, 0, 0xc0000080);
    for (std::size_t index = 0x200; index < 0x600; ++index) bytes[index] = std::byte{0xcc};
    for (std::size_t index = 0x600; index < 0x800; ++index) bytes[index] = std::byte{0x5a};
    const auto text = [](std::uint32_t rva) { return std::size_t{rva - names_text + 0x200}; };
    for (unsigned i = 0; i < names_functions; ++i) {
        const auto call = names_text + 5 * i;
        bytes.at(text(call)) = std::byte{0xe8};
        put32(bytes, text(call) + 1, names_function(i) - (call + 5));
        bytes.at(text(names_function(i))) = std::byte{0xc3};
    }
    bytes.at(text(names_text + 5 * names_functions)) = std::byte{0xc3};
    return bytes;
}

inline std::string names_hex(std::uint64_t value)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    do { out.insert(out.begin(), digits[value & 15]); value >>= 4; } while (value);
    return "0x" + out;
}

} // namespace diffzilla::testing
