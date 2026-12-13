#pragma once
#include "synthetic_pe.hpp"
#include "diffzilla/diff_link_objects.hpp"
#include "diffzilla/coff.hpp"
#include <algorithm>
#include <fstream>
namespace diffzilla::testing
{
struct LinkObjectsFixture {
    std::vector<std::byte> coff_bytes;
    std::string map_text;
    PeImage image;
    // Make a named symbol absolute (section number -1), as LINK sees __except_list in the C runtime.
    static void make_absolute(std::vector<std::byte>& bytes, std::string_view name)
    {
        const auto object = diff::parse_coff(bytes);
        const auto absolute = std::ranges::find(object.symbols(), name, &diff::Symbol::name);
        if (absolute == object.symbols().end())
            throw std::runtime_error("ABS fixture symbol missing");
        std::uint32_t table = 0;
        for (unsigned n = 0; n != 4; ++n)
            table |= std::to_integer<std::uint32_t>(bytes[8 + n]) << (n * 8);
        const auto at = table + 18 * absolute->raw_index;
        bytes[at + 12] = bytes[at + 13] = std::byte{0xff};
    }
    // With absolute false, __except_list stays undefined here, as in a real object, and another input defines it.
    static std::vector<std::byte> object_bytes(bool numbered = false, bool absolute = true)
    {
        const std::vector<std::byte> body{std::byte{0xa1}, std::byte{},     std::byte{}, std::byte{}, std::byte{},
                                          std::byte{0xe8}, std::byte{},     std::byte{}, std::byte{}, std::byte{},
                                          std::byte{0x64}, std::byte{0xa1}, std::byte{}, std::byte{}, std::byte{},
                                          std::byte{},     std::byte{0xc3}};
        std::vector<diffzilla::Symbol> symbols{
            {"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 17},
            {"callee", "Callee", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"callee", 0}, 1},
            {"data", numbered ? "$T8" : "Data", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"data", 0}, {}},
            {"bss", "Bss", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"bss", 0}, {}},
            {"absolute", "__except_list", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{}, {}}};
        if (numbered)
            symbols.push_back({"decoy", "$T1", SymbolBinding::Local, SymbolKind::Data, DefinedSymbol{"data", 4}, {}});
        auto bytes =
            emit_coff(
                ExportPlan(
                    {{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}},
                     {"callee", ".call", Rva{0x1100}, 1, SectionKind::Code, InitializedData{{std::byte{0xc3}}}},
                     {"data", ".data", Rva{0x3000}, 1, SectionKind::Data,
                      InitializedData{{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}, std::byte{5},
                                       std::byte{6}, std::byte{7}, std::byte{8}}}},
                     {"bss", ".bss", Rva{0x3200}, 1, SectionKind::Bss, UninitializedData{64}}},
                    std::move(symbols),
                    {{"pointer", "code", 1, RelocationKind::Dir32, "data", numbered ? 0 : 4},
                     {"call", "code", 6, RelocationKind::Rel32, "callee", 0},
                     {"seh", "code", 12, RelocationKind::Dir32, "absolute", 0}}))
                .bytes;
        if (absolute)
            make_absolute(bytes, "__except_list");
        return bytes;
    }
    static PeImage image_bytes()
    {
        SyntheticPe source;
        source.imports = false;
        source.declare_table = false;
        auto bytes = source.build();
        put32(bytes, SyntheticPe::section_table + 2 * 40 + 8, 0x240);
        const auto object = diff::parse_coff(object_bytes());
        for (const auto& s : object.sections()) {
            if (s.name == ".text")
                std::copy(object.bytes(s).begin(), object.bytes(s).end(), bytes.begin() + 0x200);
            if (s.name == ".data")
                std::copy(object.bytes(s).begin(), object.bytes(s).end(), bytes.begin() + 0x800);
        }
        bytes[0x300] = std::byte{0xc3};
        put32(bytes, 0x201, 0x403004);
        put32(bytes, 0x206, 0xf6);
        put32(bytes, 0x20c, 0);
        return parse_pe(std::move(bytes));
    }
    LinkObjectsFixture()
        : coff_bytes(object_bytes()),
          map_text(
              "fixture\n Timestamp is 00000000 (fixture)\n Preferred load address is 00400000\n"
              " Start Length Name Class\n 0001:00000000 00000200H .text CODE\n 0003:00000000 00000240H .data DATA\n"
              " Address Publics by Value Rva+Base Lib:Object\n"
              " 0001:00000000 Entry 00401000 f unit.obj\n 0001:00000100 Callee 00401100 f unit.obj\n"
              " 0003:00000000 Data 00403000 unit.obj\n 0003:00000200 Bss 00403200 unit.obj\n"
              " entry point at 0001:00000000\n Static symbols\n"),
          image(image_bytes())
    {
    }
    diff::LinkObjectInput input(std::string id = "unit", std::string origin = "unit.obj") const
    {
        return {std::move(id), std::move(origin), diff::parse_coff(coff_bytes), {}, {}};
    }
    void write_files(const std::filesystem::path& root) const
    {
        if (!std::filesystem::create_directory(root))
            throw std::runtime_error("Fixture destination must be new");
        const auto write = [](const auto& path, std::span<const std::byte> value) {
            std::ofstream out(path, std::ios::binary);
            out.exceptions(std::ios::badbit | std::ios::failbit);
            out.write(reinterpret_cast<const char*>(value.data()), static_cast<std::streamsize>(value.size()));
        };
        write(root / "unit.obj", coff_bytes);
        write(root / "linked.exe", image.bytes());
        std::ofstream text(root / "linked.map", std::ios::binary);
        text.exceptions(std::ios::badbit | std::ios::failbit);
        text << map_text;
    }
};
} // namespace diffzilla::testing
