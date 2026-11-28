#include "diffzilla/coff.hpp"

#include <algorithm>
#include <array>
#include <functional>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <utility>
#include "test_case.hpp"

namespace {

using namespace diffzilla;

using ::diffzilla::test::require;

template<typename Function>
void rejects(Function&& function, std::string_view expected)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        function();
    } catch (const ValidationError& error) {
        require(std::string_view(error.what()).find(expected) != std::string_view::npos,
                "unexpected validation diagnostic");
        return;
    }
    throw std::runtime_error("expected ValidationError");
}

std::uint16_t u16(const std::vector<std::byte>& bytes, std::size_t offset)
{
    require(offset <= bytes.size() && bytes.size() - offset >= 2, "u16 outside object");
    return static_cast<std::uint16_t>(std::to_integer<unsigned>(bytes[offset])
        | (std::to_integer<unsigned>(bytes[offset + 1]) << 8));
}

std::uint32_t u32(const std::vector<std::byte>& bytes, std::size_t offset)
{
    require(offset <= bytes.size() && bytes.size() - offset >= 4, "u32 outside object");
    std::uint32_t value = 0;
    for (unsigned index = 0; index < 4; ++index) {
        value |= std::to_integer<std::uint32_t>(bytes[offset + index]) << (index * 8);
    }
    return value;
}

std::string short_name(const std::vector<std::byte>& bytes, std::size_t offset)
{
    require(offset <= bytes.size() && bytes.size() - offset >= 8, "name outside object");
    std::string name;
    for (std::size_t index = 0; index < 8 && bytes[offset + index] != std::byte{0}; ++index) {
        name += static_cast<char>(std::to_integer<unsigned char>(bytes[offset + index]));
    }
    return name;
}

std::string string_entry(const std::vector<std::byte>& bytes, std::uint32_t offset)
{
    const auto table = u32(bytes, 8) + static_cast<std::size_t>(u32(bytes, 12)) * 18;
    const auto size = u32(bytes, table);
    require(offset >= 4 && offset < size, "string offset outside table");
    require(table <= bytes.size() && size <= bytes.size() - table, "string table outside object");
    std::string result;
    for (auto position = table + offset; position < table + size; ++position) {
        if (bytes[position] == std::byte{0}) {
            return result;
        }
        result += static_cast<char>(std::to_integer<unsigned char>(bytes[position]));
    }
    throw std::runtime_error("unterminated COFF string");
}

std::string symbol_name_at(const std::vector<std::byte>& bytes, std::uint32_t index)
{
    const auto record = u32(bytes, 8) + static_cast<std::size_t>(index) * 18;
    if (u32(bytes, record) == 0) {
        return string_entry(bytes, u32(bytes, record + 4));
    }
    return short_name(bytes, record);
}

Section initialized(std::string id, std::string name, std::uint32_t rva,
                    std::uint32_t alignment, SectionKind kind, std::size_t size)
{
    return Section{std::move(id), std::move(name), Rva{rva}, alignment, kind,
                   InitializedData{std::vector<std::byte>(size, std::byte{0xa5})}, false};
}

Section bss(std::string id, std::uint32_t rva, std::uint64_t size)
{
    return Section{std::move(id), ".bss", Rva{rva}, 1, SectionKind::Bss,
                   UninitializedData{size}, false};
}

ExportPlan fixture(bool reverse = false)
{
    auto zero = bss("b-bss", 0x2000, 37);
    zero.alignment = 32;
    std::vector<Section> sections{
        initialized("c-tail", ".long_section_name", 0x3000, 4, SectionKind::ReadOnlyData, 3),
        std::move(zero),
        initialized("a-text", ".text", 0x1000, 16, SectionKind::Code, 16),
    };
    std::vector<Symbol> symbols{
        {"d-local", "eight888", SymbolBinding::Local, SymbolKind::Data,
         DefinedSymbol{"c-tail", 1}},
        {"c-external", "external_target_symbol_long", SymbolBinding::External,
         SymbolKind::Function, UndefinedSymbol{}},
        {"b-entry", "_entry", SymbolBinding::External, SymbolKind::Function,
         DefinedSymbol{"a-text", 0}},
        {"a-bss", "long_bss_symbol_name", SymbolBinding::External, SymbolKind::Data,
         DefinedSymbol{"b-bss", 7}},
    };
    std::vector<Relocation> relocations{
        {"third", "a-text", 8, RelocationKind::Rel32, "a-bss", 0},
        {"second", "a-text", 4, RelocationKind::Rel32, "c-external", -4},
        {"first", "a-text", 0, RelocationKind::Dir32, "a-bss", 6},
    };
    if (reverse) {
        std::ranges::reverse(sections);
        std::ranges::reverse(symbols);
        std::ranges::reverse(relocations);
    }
    return ExportPlan{std::move(sections), std::move(symbols), std::move(relocations)};
}

void headers_bss_and_layout()
{
    const auto output = write_coff(fixture());
    require(u16(output, 0) == 0x14c, "wrong machine");
    require(u16(output, 2) == 3, "wrong section count");
    require(u32(output, 4) == 0, "timestamp is not deterministic");
    require(u16(output, 16) == 0 && u16(output, 18) == 0, "unexpected optional header/flags");
    require(short_name(output, 20) == ".text", "sections were not sorted by original RVA");
    require(short_name(output, 60) == ".bss", "BSS not second");
    require(u32(output, 28) == 0 && u32(output, 32) == 0, "nonzero virtual section fields");
    require(u32(output, 56) == 0x60500020u, "code alignment/characteristics");
    require(u32(output, 96) == 0xc0600080u, "BSS alignment/characteristics");
    require(u32(output, 136) == 0x40300040u, "read-only alignment/characteristics");

    require(u32(output, 76) == 37, "BSS logical size was lost");
    require(u32(output, 80) == 0, "BSS has a file payload pointer");
    require(u32(output, 84) == 0 && u16(output, 92) == 0, "BSS has relocations");
    const auto raw = u32(output, 40);
    const auto relocs = u32(output, 44);
    const auto tail = u32(output, 120);
    require(raw == 140 && relocs == 156 && tail == 188, "unexpected payload layout");
    require(u32(output, 8) == 192, "BSS was incorrectly allocated in the file");
    require(output[186] == std::byte{0} && output[187] == std::byte{0}
            && output[191] == std::byte{0}, "file alignment padding is not zero");
    require(output[raw + 12] == std::byte{0xa5} && output[tail] == std::byte{0xa5},
            "nonrelocated bytes changed");
}

void relocation_addends_and_symbol_indices()
{
    const auto output = write_coff(fixture());
    require(u32(output, 12) == 10, "auxiliary symbols missing from symbol count");
    const auto raw = u32(output, 40);
    const auto relocs = u32(output, 44);
    require(u16(output, 52) == 3, "wrong relocation count");
    require(u32(output, raw) == 6, "DIR32 addend not preserved");
    require(u32(output, raw + 4) == 0xfffffffcu, "negative REL32 addend not preserved");
    require(u32(output, raw + 8) == 0, "REL32 addend had an extra PC adjustment");

    const std::array<std::uint32_t, 3> targets{7, 9, 7};
    const std::array<std::uint16_t, 3> kinds{6, 20, 20};
    for (std::size_t index = 0; index < targets.size(); ++index) {
        require(u32(output, relocs + index * 10) == index * 4, "relocations not offset-sorted");
        require(u32(output, relocs + index * 10 + 4) == targets[index],
                "relocation symbol index ignores auxiliary slots");
        require(u16(output, relocs + index * 10 + 8) == kinds[index],
                "incorrect raw relocation kind");
    }
    const auto table = u32(output, 8);
    require(symbol_name_at(output, 0) == ".text" && symbol_name_at(output, 2) == ".bss",
            "section symbols do not precede user symbols");
    require(u16(output, table + 12) == 1 && output[table + 17] == std::byte{1},
            "section symbol definition/aux count wrong");
    require(u32(output, table + 18) == 16 && u16(output, table + 22) == 3,
            "text auxiliary length/relocation count wrong");
    require(u32(output, table + 2 * 18 + 18) == 37, "BSS auxiliary length was lost");
    require(symbol_name_at(output, 6) == "_entry" && symbol_name_at(output, 7) == "long_bss_symbol_name",
            "user symbols not original-RVA-sorted");
    require(u32(output, table + 7 * 18 + 8) == 7
            && u16(output, table + 7 * 18 + 12) == 2, "BSS symbol offset/section wrong");
    require(u16(output, table + 6 * 18 + 14) == 0x20, "defined function type missing");
    require(u16(output, table + 9 * 18 + 12) == 0
            && u32(output, table + 9 * 18 + 8) == 0, "undefined symbol is not undefined");
    require(u16(output, table + 9 * 18 + 14) == 0x20, "undefined function type missing");
    require(output[table + 8 * 18 + 16] == std::byte{3}, "local symbol binding missing");
    require(output[table + 6 * 18 + 16] == std::byte{2}, "external symbol binding missing");
}

void long_names_and_exact_eight_names()
{
    const auto output = write_coff(fixture());
    const auto reference = short_name(output, 100);
    require(reference.starts_with('/'), "long section name not a decimal table reference");
    const auto offset = static_cast<std::uint32_t>(std::stoul(reference.substr(1)));
    require(string_entry(output, offset) == ".long_section_name", "long section name corrupted");
    require(symbol_name_at(output, 4) == ".long_section_name",
            "section symbol must use a symbol name, not a slash reference");
    require(symbol_name_at(output, 9) == "external_target_symbol_long", "long user name corrupted");
    require(symbol_name_at(output, 8) == "eight888", "eight-byte name was truncated");
    const auto string_base = u32(output, 8) + static_cast<std::size_t>(u32(output, 12)) * 18;
    require(string_base + u32(output, string_base) == output.size(),
            "string table size does not cover complete output");
}

void slash_prefixed_section_names()
{
    for (const auto name : {"/4", "/literal"}) {
        const auto section = initialized("section", name, 0x1000, 1, SectionKind::Data, 3);
        const auto output = write_coff(ExportPlan{{section}, {}, {}});
        const auto reference = short_name(output, 20);
        require(reference.starts_with('/'), "slash-prefixed section name is not indirect");
        const auto offset = static_cast<std::uint32_t>(std::stoul(reference.substr(1)));
        require(string_entry(output, offset) == name, "slash-prefixed section name was misread");
        require(symbol_name_at(output, 0) == name, "auxiliary symbol name changed representation");
        const auto raw = u32(output, 40);
        require(u32(output, 36) == 3 && raw != 0, "slash-prefixed section lost its payload");
        for (std::size_t index = 0; index < 3; ++index) {
            require(output[raw + index] == std::byte{0xa5}, "slash-prefixed section bytes changed");
        }
    }
}

void deterministic_and_immutable()
{
    const auto plan = fixture();
    const auto first = write_coff(plan);
    require(first == write_coff(fixture(true)), "input vector order changes output");
    require(first == write_coff(plan), "repeated export changes output");
    for (const auto& section : plan.sections()) {
        if (const auto* data = std::get_if<InitializedData>(&section.storage)) {
            require(std::ranges::all_of(data->bytes, [](auto value) { return value == std::byte{0xa5}; }),
                    "writer mutated input bytes");
        }
    }
    require(plan.relocations()[0].addend == 0 && plan.relocations()[1].addend == -4
            && plan.relocations()[2].addend == 6, "writer mutated input relocations");
}

void all_alignment_encodings()
{
    for (unsigned exponent = 0; exponent <= 13; ++exponent) {
        auto section = initialized("data", ".data", 0, 1u << exponent, SectionKind::Data, 1);
        const auto output = write_coff(ExportPlan{{std::move(section)}, {}, {}});
        require(u32(output, 56) == (0xc0000040u | ((exponent + 1u) << 20)),
                "incorrect COFF alignment encoding");
    }
}

void empty_object_has_string_table()
{
    const auto output = write_coff(ExportPlan{{}, {}, {}});
    require(output.size() == 24 && u16(output, 2) == 0 && u32(output, 12) == 0,
            "empty object has unexpected records");
    require(u32(output, 8) == 20 && u32(output, 20) == 4, "empty string table missing");
}

void unsupported_section_count()
{
    std::vector<Section> sections;
    sections.reserve(32768);
    for (std::uint32_t index = 0; index < 32768; ++index) {
        sections.push_back(bss("section-" + std::to_string(index), index, 1));
    }
    rejects([&] { write_coff(ExportPlan{std::move(sections), {}, {}}); }, "32767");
}

void unsupported_relocation_count()
{
    constexpr std::uint32_t count = 65536;
    auto section = initialized("text", ".text", 0, 1, SectionKind::Code, count * 4);
    Symbol target{"external", "_external", SymbolBinding::External, SymbolKind::Function,
                  UndefinedSymbol{}};
    std::vector<Relocation> relocations;
    relocations.reserve(count);
    for (std::uint32_t index = 0; index < count; ++index) {
        relocations.push_back({"reloc-" + std::to_string(index), "text",
                               static_cast<std::uint64_t>(index) * 4, RelocationKind::Rel32,
                               "external", 0});
    }
    rejects([&] {
        write_coff(ExportPlan{{std::move(section)}, {std::move(target)}, std::move(relocations)});
    }, "65535");
}

void oversized_section_and_name_reference()
{
    auto section = bss("huge", 0, std::uint64_t{1} << 32);
    rejects([&] { write_coff(ExportPlan{{section}, {}, {}}); }, "32-bit");
    auto large_name = bss("a", 0, 0);
    large_name.name = std::string(10'000'000, 'x');
    auto later_name = bss("b", 0, 0);
    later_name.name = "another_long_section_name";
    rejects([&] { write_coff(ExportPlan{{std::move(large_name), std::move(later_name)}, {}, {}}); },
            "seven decimal digits");
}

void validates_before_export()
{
    auto section = bss("bss", 0, 8);
    Symbol target{"target", "_target", SymbolBinding::External, SymbolKind::Data,
                  DefinedSymbol{"bss", 0}};
    Relocation relocation{"bad-source", "bss", 0, RelocationKind::Dir32, "target", 0};
    rejects([&] { write_coff(ExportPlan{{section}, {target}, {relocation}}); }, "BSS");
    section.comdat = true;
    rejects([&] { write_coff(ExportPlan{{section}, {target}, {}}); }, "COMDAT");
    section.comdat = false;
    target.location = CommonSymbol{4};
    rejects([&] { write_coff(ExportPlan{{section}, {target}, {}}); }, "common");
}

// Section 1 is a COMDAT holding _helper and a local label at the same offset;
// section 2 calls _helper from outside.
ExportPlan comdat_plan(std::vector<Symbol> extra = {}, std::vector<Relocation> extra_relocations = {})
{
    auto shared = initialized("shared", ".text", 0x1000, 16, SectionKind::Code, 8);
    shared.comdat = true;
    std::vector<Section> sections{std::move(shared),
                                  initialized("caller", ".text", 0x2000, 16, SectionKind::Code, 8)};
    std::vector<Symbol> symbols{
        {"a-label", "$L100", SymbolBinding::Local, SymbolKind::Data, DefinedSymbol{"shared", 0}},
        {"z-helper", "?helper@@YAHH@Z", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"shared", 0}},
        {"b-entry", "_entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"caller", 0}},
    };
    std::vector<Relocation> relocations{
        {"call", "caller", 1, RelocationKind::Rel32, "z-helper", 0},
        {"inside", "shared", 2, RelocationKind::Dir32, "a-label", 0},
    };
    symbols.insert(symbols.end(), extra.begin(), extra.end());
    relocations.insert(relocations.end(), extra_relocations.begin(), extra_relocations.end());
    return ExportPlan{std::move(sections), std::move(symbols), std::move(relocations)};
}

void comdat_any_sections()
{
    const auto bytes = write_coff(comdat_plan());
    require((u32(bytes, 20 + 36) & 0x1000) != 0 && (u32(bytes, 20 + 40 + 36) & 0x1000) == 0,
            "only the COMDAT section carries IMAGE_SCN_LNK_COMDAT");
    const auto table = u32(bytes, 8);
    const auto selection = [&](std::uint32_t section) {
        return std::to_integer<unsigned>(bytes[table + (2 * section + 1) * 18 + 14]);
    };
    require(selection(0) == 2 && selection(1) == 0, "COMDAT sections use selection ANY");
    // The first symbol after the section records is LINK's COMDAT key.
    require(symbol_name_at(bytes, 4) == "?helper@@YAHH@Z" && u16(bytes, table + 4 * 18 + 12) == 1,
            "COMDAT key precedes the local label at the same address");
    require(symbol_name_at(bytes, 5) == "$L100", "local label follows the COMDAT key");

    const auto refuses = [](ExportPlan plan, std::string_view message) {
        rejects([&] { (void)write_coff(plan); }, message);
    };
    refuses(comdat_plan({{"second", "_second", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"shared", 0}}}),
            "exactly one external symbol");
    refuses(comdat_plan({{"later", "_later", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"shared", 4}}}),
            "exactly one external symbol");
    auto keyless = comdat_plan();
    refuses(ExportPlan{{keyless.sections().begin(), keyless.sections().end()},
                       {keyless.symbols()[0], keyless.symbols()[2]},
                       {keyless.relocations()[1]}},
            "no external symbol at offset 0");
    refuses(comdat_plan({}, {{"outside-label", "caller", 4, RelocationKind::Dir32, "a-label", 0}}),
            "outside reference");
    refuses(comdat_plan({}, {{"outside-section", "caller", 4, RelocationKind::Dir32, {}, 0, "shared"}}),
            "outside reference");
}

} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"comdat_any_sections", comdat_any_sections},
        {"headers_bss_and_layout", headers_bss_and_layout},
        {"relocation_addends_and_symbol_indices", relocation_addends_and_symbol_indices},
        {"long_names_and_exact_eight_names", long_names_and_exact_eight_names},
        {"slash_prefixed_section_names", slash_prefixed_section_names},
        {"deterministic_and_immutable", deterministic_and_immutable},
        {"all_alignment_encodings", all_alignment_encodings},
        {"empty_object_has_string_table", empty_object_has_string_table},
        {"unsupported_section_count", unsupported_section_count},
        {"unsupported_relocation_count", unsupported_relocation_count},
        {"oversized_section_and_name_reference", oversized_section_and_name_reference},
        {"validates_before_export", validates_before_export},
    });
}
