#pragma once
#include "synthetic_pe.hpp"
#include "diffzilla/coff.hpp"
#include <algorithm>
#include <string>
namespace diffzilla::testing
{
// Authored metadata matching the recorded VC5/VC6 descriptor roles. The
// section-class values are characteristics, never symbol byte offsets.
inline std::vector<std::byte> import_descriptor_fixture(std::string dll = "KERNEL32.dll",
                                                        std::string descriptor = "__IMPORT_DESCRIPTOR_KERNEL32",
                                                        bool optional = true)
{
    const std::size_t extra = optional ? 224 : 0, table = 20 + extra, raw2 = table + 80, relocs = raw2 + 20,
                      raw6 = relocs + 30;
    const auto symbols = raw6 + dll.size() + 1, strings_at = symbols + 7 * 18;
    std::vector<std::byte> data(strings_at);
    std::vector<std::byte> strings(4);
    const auto name = [&](std::size_t at, const std::string& value) {
        if (value.size() <= 8) {
            for (std::size_t n = 0; n < value.size(); ++n)
                data.at(at + n) = std::byte(static_cast<unsigned char>(value[n]));
        } else {
            put32(data, at + 4, static_cast<std::uint32_t>(strings.size()));
            for (auto c : value)
                strings.push_back(std::byte(static_cast<unsigned char>(c)));
            strings.push_back(std::byte{});
        }
    };
    put16(data, 0, 0x14c);
    put16(data, 2, 2);
    put32(data, 8, static_cast<std::uint32_t>(symbols));
    put32(data, 12, 7);
    put16(data, 16, static_cast<std::uint16_t>(extra));
    put16(data, 18, 0x100);
    if (optional)
        put16(data, 20, 0x10b);
    name(table, ".idata$2");
    put32(data, table + 16, 20);
    put32(data, table + 20, static_cast<std::uint32_t>(raw2));
    put32(data, table + 24, static_cast<std::uint32_t>(relocs));
    put16(data, table + 32, 3);
    put32(data, table + 36, 0xc0300040);
    name(table + 40, ".idata$6");
    put32(data, table + 56, static_cast<std::uint32_t>(dll.size() + 1));
    put32(data, table + 60, static_cast<std::uint32_t>(raw6));
    put32(data, table + 76, 0xc0200040);
    for (std::size_t n = 0; n < dll.size(); ++n)
        data[raw6 + n] = std::byte(static_cast<unsigned char>(dll[n]));
    const std::uint32_t offsets[]{0, 12, 16}, targets[]{3, 2, 4};
    for (unsigned n = 0; n != 3; ++n) {
        put32(data, relocs + n * 10, offsets[n]);
        put32(data, relocs + n * 10 + 4, targets[n]);
        put16(data, relocs + n * 10 + 8, 7);
    }
    const auto symbol = [&](unsigned index, const std::string& value, std::uint32_t number, unsigned section,
                            unsigned storage) {
        const auto at = symbols + index * 18;
        name(at, value);
        put32(data, at + 8, number);
        put16(data, at + 12, static_cast<std::uint16_t>(section));
        data[at + 16] = std::byte(static_cast<unsigned char>(storage));
    };
    symbol(0, descriptor, 0, 1, 2);
    symbol(1, ".idata$2", 0xc0000040, 1, 104);
    symbol(2, ".idata$6", 0, 2, 3);
    symbol(3, ".idata$4", 0xc0000040, 0, 104);
    symbol(4, ".idata$5", 0xc0000040, 0, 104);
    symbol(5, "__NULL_IMPORT_DESCRIPTOR", 0, 0, 2);
    symbol(6, std::string(1, char(0x7f)) + "KERNEL32_NULL_THUNK_DATA", 0, 0, 2);
    put32(strings, 0, static_cast<std::uint32_t>(strings.size()));
    data.insert(data.end(), strings.begin(), strings.end());
    return data;
}
inline std::vector<std::byte> long_import_fixture(std::string symbol, std::string name,
                                                  std::string descriptor = "__IMPORT_DESCRIPTOR_KERNEL32")
{
    std::vector<std::byte> hint(2);
    for (auto c : name)
        hint.push_back(std::byte(static_cast<unsigned char>(c)));
    hint.push_back(std::byte{});
    auto bytes =
        emit_coff(
            ExportPlan(
                {{"slot", ".idata$5", Rva{0x2000}, 4, SectionKind::Data, InitializedData{std::vector<std::byte>(4)}},
                 {"hint", ".idata$6", Rva{0x3000}, 2, SectionKind::Data, InitializedData{std::move(hint)}}},
                {{"slot", std::move(symbol), SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"slot", 0}},
                 {"hint", "Hint", SymbolBinding::Local, SymbolKind::Data, DefinedSymbol{"hint", 0}},
                 {"descriptor", std::move(descriptor), SymbolBinding::External, SymbolKind::Data,
                  UndefinedSymbol{}}},
                {{"name", "slot", 0, RelocationKind::Dir32, "hint", 0}}))
            .bytes;
    std::uint32_t relocation = 0;
    for (unsigned n = 0; n < 4; ++n)
        relocation |= std::to_integer<std::uint32_t>(bytes.at(44 + n)) << (8 * n);
    testing::put16(bytes, relocation + 8, 7); // Authored DIR32NB hint/name expression.
    return bytes;
}
} // namespace diffzilla::testing
