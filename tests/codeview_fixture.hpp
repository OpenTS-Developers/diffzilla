#pragma once
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace diffzilla::testing::codeview
{
struct Bytes : std::vector<std::byte> {
    void u(std::uint32_t value, unsigned width)
    {
        for (unsigned n = 0; n < width; ++n)
            push_back(std::byte((value >> (8 * n)) & 255));
    }
    void text(std::string_view value)
    {
        for (const char c : value)
            push_back(std::byte(static_cast<unsigned char>(c)));
    }
    void pascal(std::string_view value)
    {
        u(static_cast<std::uint32_t>(value.size()), 1);
        text(value);
    }
};
// One length-prefixed CodeView record; returns the offset of its length field.
inline std::size_t record(Bytes& stream, std::uint16_t kind, const Bytes& body)
{
    const auto at = stream.size();
    stream.u(static_cast<std::uint32_t>(body.size() + 2), 2);
    stream.u(kind, 2);
    stream.insert(stream.end(), body.begin(), body.end());
    return at;
}
struct RawSection {
    std::string name;
    Bytes data;
    std::uint32_t flags;
    std::vector<std::array<std::uint32_t, 3>> relocations; // offset, symbol, type
};
struct RawSymbol {
    std::string name;
    std::uint32_t value;
    std::int16_t section;
    std::uint8_t storage;
    std::uint16_t type = 0;
};
inline std::vector<std::byte> coff(const std::vector<RawSection>& sections, const std::vector<RawSymbol>& symbols)
{
    Bytes out, strings;
    out.u(0x14c, 2);
    out.u(static_cast<std::uint32_t>(sections.size()), 2);
    out.u(0, 4);
    const auto symbols_at_field = out.size();
    out.u(0, 4);
    out.u(static_cast<std::uint32_t>(symbols.size()), 4);
    out.u(0, 2);
    out.u(0, 2);
    std::size_t at = 20 + 40 * sections.size();
    std::vector<std::pair<std::size_t, std::size_t>> placed;
    for (const auto& section : sections) {
        placed.emplace_back(at, at + section.data.size());
        at += section.data.size() + 10 * section.relocations.size();
    }
    for (std::size_t n = 0; n < sections.size(); ++n) {
        const auto& section = sections[n];
        Bytes name;
        name.text(section.name);
        name.resize(8);
        out.insert(out.end(), name.begin(), name.end());
        out.u(0, 4);
        out.u(0, 4);
        out.u(static_cast<std::uint32_t>(section.data.size()), 4);
        out.u(static_cast<std::uint32_t>(placed[n].first), 4);
        out.u(section.relocations.empty() ? 0 : static_cast<std::uint32_t>(placed[n].second), 4);
        out.u(0, 4);
        out.u(static_cast<std::uint32_t>(section.relocations.size()), 2);
        out.u(0, 2);
        out.u(section.flags, 4);
    }
    for (const auto& section : sections) {
        out.insert(out.end(), section.data.begin(), section.data.end());
        for (const auto& [offset, symbol, type] : section.relocations) {
            out.u(offset, 4);
            out.u(symbol, 4);
            out.u(type, 2);
        }
    }
    const auto symbols_at = out.size();
    for (std::size_t n = 0; n < 4; ++n)
        out[symbols_at_field + n] = std::byte((symbols_at >> (8 * n)) & 255);
    for (const auto& symbol : symbols) {
        if (symbol.name.size() <= 8) {
            Bytes name;
            name.text(symbol.name);
            name.resize(8);
            out.insert(out.end(), name.begin(), name.end());
        } else {
            out.u(0, 4);
            out.u(static_cast<std::uint32_t>(4 + strings.size()), 4);
            strings.text(symbol.name);
            strings.u(0, 1);
        }
        out.u(symbol.value, 4);
        out.u(static_cast<std::uint16_t>(symbol.section), 2);
        out.u(symbol.type, 2);
        out.u(symbol.storage, 1);
        out.u(0, 1);
    }
    out.u(static_cast<std::uint32_t>(4 + strings.size()), 4);
    out.insert(out.end(), strings.begin(), strings.end());
    return out;
}
// Convert the two-definition synthetic object into a unique data COMDAT.
// The second definition becomes the section primary + auxiliary record.
inline std::vector<std::byte> unique_data_comdat(std::vector<std::byte> bytes)
{
    const auto get = [&](std::size_t at) {
        std::uint32_t v = 0;
        for (unsigned n = 0; n < 4; ++n)
            v |= std::to_integer<std::uint32_t>(bytes.at(at + n)) << (8 * n);
        return v;
    };
    const auto put = [&](std::size_t at, std::uint32_t value, unsigned width = 4) {
        for (unsigned n = 0; n < width; ++n)
            bytes.at(at + n) = std::byte((value >> (8 * n)) & 255);
    };
    const auto symbols = get(8);
    if (get(12) != 2)
        throw std::runtime_error("COMDAT fixture requires two raw primaries");
    const auto section = symbols + 18;
    std::fill_n(bytes.begin() + section, 18, std::byte{});
    for (unsigned n = 0; n < 5; ++n)
        bytes[section + n] = std::byte(std::string_view(".data")[n]);
    put(section + 12, 1, 2);
    put(section + 16, 3, 1);
    put(section + 17, 1, 1);
    Bytes aux;
    aux.resize(18);
    const auto size = get(20 + 16);
    for (unsigned n = 0; n < 4; ++n)
        aux[n] = std::byte((size >> (8 * n)) & 255);
    aux[14] = std::byte{2};
    bytes.insert(bytes.begin() + symbols + 36, aux.begin(), aux.end());
    put(12, 3);
    put(20 + 36, get(20 + 36) | 0x1000);
    return bytes;
}
} // namespace diffzilla::testing::codeview
