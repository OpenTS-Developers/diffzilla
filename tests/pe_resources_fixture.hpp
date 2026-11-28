#pragma once
#include "synthetic_pe.hpp"
#include <algorithm>
namespace diffzilla::testing
{
inline std::vector<std::byte> pe_resources_fixture()
{
    auto bytes = SyntheticPe{.imports = false}.build();
    constexpr std::uint32_t root = 0x2200;
    const auto at = synthetic_at(root);
    std::fill_n(bytes.begin() + at, 0x200, std::byte{});
    put32(bytes, SyntheticPe::directories + 2 * 8, root);
    put32(bytes, SyntheticPe::directories + 2 * 8 + 4, 0x200);
    const auto dir = [&](std::size_t offset, std::uint16_t named, std::uint16_t ids) {
        put32(bytes, at + offset + 4, 1234);
        put16(bytes, at + offset + 8, 1);
        put16(bytes, at + offset + 10, 2);
        put16(bytes, at + offset + 12, named);
        put16(bytes, at + offset + 14, ids);
    };
    const auto edge = [&](std::size_t offset, std::uint32_t name, std::uint32_t target) {
        put32(bytes, at + offset, name);
        put32(bytes, at + offset + 4, target);
    };
    dir(0, 0, 2);
    edge(16, 10, 0x80000020);
    edge(24, 24, 0x80000040);
    dir(0x20, 0, 2);
    edge(0x30, 101, 0x80000060);
    edge(0x38, 302, 0x80000080);
    dir(0x40, 1, 0);
    edge(0x50, 0x80000140, 0x800000a0);
    dir(0x60, 0, 1);
    edge(0x70, 1033, 0xc0);
    dir(0x80, 0, 1);
    edge(0x90, 1033, 0xd0);
    dir(0xa0, 0, 1);
    edge(0xb0, 1041, 0xe0);
    for (unsigned n = 0; n < 3; ++n) {
        const auto record = at + 0xc0 + n * 16;
        put32(bytes, record, root + 0x180 + n * 16);
        put32(bytes, record + 4, n == 2 ? 6 : 4);
        put32(bytes, record + 8, n == 2 ? 932 : 1252);
    }
    put32(bytes, at + 0xec, 7);
    put16(bytes, at + 0x140, 3);
    put16(bytes, at + 0x142, 'A');
    put16(bytes, at + 0x144, 0);
    put16(bytes, at + 0x146, 'Z');
    const unsigned char payloads[3][6]{
        {0x11, 0x22, 0x33, 0x44, 0, 0}, {0xaa, 0xbb, 0xcc, 0xdd, 0, 0}, {0x77, 0x88, 0x99, 0, 0x12, 0x34}};
    for (unsigned n = 0; n < 3; ++n)
        for (unsigned b = 0; b < (n == 2 ? 6u : 4u); ++b)
            bytes.at(at + 0x180 + n * 16 + b) = std::byte{payloads[n][b]};
    return bytes;
}
} // namespace diffzilla::testing
