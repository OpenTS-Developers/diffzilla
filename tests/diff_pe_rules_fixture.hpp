#pragma once
#include "synthetic_pe.hpp"
namespace diffzilla::testing
{
inline std::vector<std::byte> pe_rules_fixture()
{
    SyntheticPe source;
    source.imports = false;
    auto b = source.build();
    b.resize(0xa60);
    put32(b, SyntheticPe::section_table + 8, 0x30); // Raw section tail.
    put32(b, SyntheticPe::directories + 2 * 8, 0x2100);
    put32(b, SyntheticPe::directories + 2 * 8 + 4, 0x100);
    put16(b, 0x50e, 2); // Resource root -> two subdirectories -> shared leaf.
    put32(b, 0x510, 1);
    put32(b, 0x514, 0x80000020);
    put32(b, 0x518, 2);
    put32(b, 0x51c, 0x80000040);
    for (std::size_t at : {0x520u, 0x540u}) {
        put16(b, at + 14, 1);
        put32(b, at + 16, 1);
        put32(b, at + 20, 0x80);
    }
    put32(b, 0x580, 0x2380);
    put32(b, 0x584, 4);
    put32(b, SyntheticPe::directories + 6 * 8, 0x2280);
    put32(b, SyntheticPe::directories + 6 * 8 + 4, 56);
    for (std::size_t at : {0x680u, 0x69cu})
        put32(b, at + 12, 2);
    put32(b, 0x680 + 16, 32);
    put32(b, 0x680 + 24, 0xa00); // Unmapped debug file data.
    put32(b, 0x69c + 16, 16);
    put32(b, 0x69c + 20, 0x2300);
    put32(b, 0x69c + 24, 0x700);
    put32(b, SyntheticPe::pe + 12, 0xa20);
    put32(b, SyntheticPe::pe + 16, 2);
    put_text(b, 0xa20, "symbol");
    b[0xa20 + 17] = std::byte{1}; // One primary plus auxiliary.
    put32(b, 0xa44, 4);
    put32(b, SyntheticPe::directories + 4 * 8, 0xa48);
    put32(b, SyntheticPe::directories + 4 * 8 + 4, 24);
    put32(b, 0xa48, 9);
    put16(b, 0xa4c, 0x200);
    put16(b, 0xa4e, 2);
    put32(b, 0xa58, 8);
    put16(b, 0xa5c, 0x200);
    put16(b, 0xa5e, 2);
    constexpr std::uint32_t key = 0x12345678;
    put32(b, 0x40, 0x536e6144 ^ key);
    for (std::size_t at : {0x44u, 0x48u, 0x4cu})
        put32(b, at, key);
    put32(b, 0x50, 0x10203040 ^ key);
    put32(b, 0x54, 3 ^ key);
    put32(b, 0x58, 0x68636952);
    put32(b, 0x5c, key);
    return b;
}
} // namespace diffzilla::testing
