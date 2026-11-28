#pragma once
#include "diffzilla/resource_file.hpp"
#include "synthetic_pe.hpp"
namespace diffzilla::testing
{
inline std::vector<std::byte> resource_file_marker()
{
    std::vector<std::byte> bytes(32);
    put32(bytes, 4, 32);
    put16(bytes, 8, 0xffff);
    put16(bytes, 12, 0xffff);
    return bytes;
}
inline void resource_file_record(std::vector<std::byte>& bytes, const PeResourceName& type, const PeResourceName& name,
                                 std::uint16_t language, std::span<const std::byte> payload,
                                 std::span<const std::byte> extra = {})
{
    const auto start = bytes.size();
    bytes.resize(start + 8);
    const auto word = [&](std::uint16_t value) {
        const auto at = bytes.size();
        bytes.resize(at + 2);
        put16(bytes, at, value);
    };
    const auto identifier = [&](const PeResourceName& value) {
        if (!value.named) {
            word(0xffff);
            word(static_cast<std::uint16_t>(value.id));
        } else {
            for (const auto c : value.text)
                word(c);
            word(0);
        }
    };
    identifier(type);
    identifier(name);
    while (bytes.size() & 3)
        bytes.push_back(std::byte{});
    const auto fixed = bytes.size();
    bytes.resize(fixed + 16);
    put32(bytes, fixed, 0x12345678);
    put16(bytes, fixed + 4, 0x30);
    put16(bytes, fixed + 6, language);
    put32(bytes, fixed + 8, 0xabcdef01);
    put32(bytes, fixed + 12, 0x10203040);
    bytes.insert(bytes.end(), extra.begin(), extra.end());
    put32(bytes, start, static_cast<std::uint32_t>(payload.size()));
    put32(bytes, start + 4, static_cast<std::uint32_t>(bytes.size() - start));
    bytes.insert(bytes.end(), payload.begin(), payload.end());
    while (bytes.size() & 3)
        bytes.push_back(std::byte{});
}
inline std::vector<std::byte> resource_file_fixture()
{
    auto bytes = resource_file_marker();
    const std::byte a[]{std::byte{0x20}, std::byte{0x30}, std::byte{0x21}, std::byte{0x30}};
    const std::byte b[]{std::byte{0x10}, std::byte{0x10}, std::byte{0x11}, std::byte{0x10}};
    const std::byte c[]{std::byte{0x41}, std::byte{0x41}, std::byte{0x42}, std::byte{0x41}};
    resource_file_record(bytes, {false, 10, {}}, {false, 302, {}}, 1033, a);
    resource_file_record(bytes, {false, 10, {}}, {false, 101, {}}, 1033, b);
    resource_file_record(bytes, {false, 10, {}}, {true, 0, u"ALPHA"}, 1033, c);
    return bytes;
}
} // namespace diffzilla::testing
