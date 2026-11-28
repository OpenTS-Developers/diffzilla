#pragma once
#include "resource_file_fixture.hpp"
#include "pe_resources_fixture.hpp"
namespace diffzilla::testing
{
inline std::vector<std::byte> resource_inputs_image_fixture()
{
    auto bytes = pe_resources_fixture();
    const auto root = synthetic_at(0x2200);
    put16(bytes, root + 14, 1); // One resource type, with three logical names.
    put16(bytes, root + 0x20 + 12, 1);
    put16(bytes, root + 0x20 + 14, 2);
    put32(bytes, root + 0x30, 0x80000140);
    put32(bytes, root + 0x34, 0x800000a0);
    put32(bytes, root + 0x38, 101);
    put32(bytes, root + 0x3c, 0x80000060);
    put32(bytes, root + 0x40, 302);
    put32(bytes, root + 0x44, 0x80000080);
    put32(bytes, root + 0xb0, 1033);
    put16(bytes, root + 0x140, 5);
    const char16_t name[] = u"ALPHA";
    for (unsigned n = 0; n < 5; ++n)
        put16(bytes, root + 0x142 + 2 * n, name[n]);
    put32(bytes, root + 0xc0, 0x2390);
    put32(bytes, root + 0xd0, 0x2380);
    put32(bytes, root + 0xe4, 4);
    const unsigned char values[3][4]{{0x20, 0x30, 0x21, 0x30}, {0x10, 0x10, 0x11, 0x10}, {0x41, 0x41, 0x42, 0x41}};
    for (unsigned n = 0; n < 3; ++n)
        for (unsigned b = 0; b < 4; ++b)
            bytes[root + 0x180 + n * 16 + b] = std::byte{values[n][b]};
    return bytes;
}
} // namespace diffzilla::testing
