#pragma once
#include "diffzilla/diff_archive.hpp"
#include <algorithm>
#include <stdexcept>

namespace diffzilla::testing {
inline void archive_put(std::vector<std::byte> &bytes, std::size_t at, std::uint32_t value, unsigned width = 4) {
    for (unsigned i = 0; i < width; ++i)
        bytes.at(at + i) = std::byte((value >> (8 * i)) & 255);
}
inline void archive_append(std::vector<std::byte> &bytes, std::string_view name, std::span<const std::byte> payload) {
    if (name.size() > 16)
        throw std::runtime_error("Archive test header name too long");
    std::string header(60, ' ');
    std::copy(name.begin(), name.end(), header.begin());
    const auto size = std::to_string(payload.size());
    std::copy(size.begin(), size.end(), header.begin() + 48);
    header[58] = '`';
    header[59] = '\n';
    const auto h = std::as_bytes(std::span(header.data(), header.size()));
    bytes.insert(bytes.end(), h.begin(), h.end());
    bytes.insert(bytes.end(), payload.begin(), payload.end());
    if (bytes.size() & 1)
        bytes.push_back(std::byte{'\n'});
}
inline std::vector<std::byte> archive_import(std::uint8_t name_type = 3) {
    std::vector<std::byte> bytes(20);
    archive_put(bytes, 2, 0xffff, 2);
    archive_put(bytes, 6, 0x14c, 2);
    archive_put(bytes, 16, 42, 2);
    archive_put(bytes, 18, name_type << 2, 2);
    for (const auto name : {"_Function@8", "fixture.dll"}) {
        for (const char c : std::string_view(name))
            bytes.push_back(std::byte(static_cast<unsigned char>(c)));
        bytes.push_back(std::byte{0});
    }
    archive_put(bytes, 12, static_cast<std::uint32_t>(bytes.size() - 20));
    return bytes;
}
inline std::vector<std::byte> diff_archive_fixture(std::span<const std::byte> object, bool gnu = false) {
    const std::string signature = "!<arch>\n";
    std::vector<std::byte> bytes;
    for (const char c : signature)
        bytes.push_back(std::byte(static_cast<unsigned char>(c)));
    const std::vector<std::byte> first_index(4), second_index(8);
    archive_append(bytes, "/", first_index);
    archive_append(bytes, "/", second_index);
    std::string long_name = "very-long-duplicate-member.obj";
    if (gnu)
        long_name += "/\n";
    else
        long_name.push_back('\0');
    archive_append(bytes, "//", std::as_bytes(std::span(long_name.data(), long_name.size())));
    archive_append(bytes, "/0", object);
    archive_append(bytes, "/0", object);
    archive_append(bytes, "import.obj/", archive_import());
    const std::vector<std::byte> unsupported{std::byte{1}, std::byte{2}, std::byte{3}};
    archive_append(bytes, "opaque/", unsupported);
    return bytes;
}
} // namespace diffzilla::testing
