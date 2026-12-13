#pragma once
#include "diff_link_objects_fixture.hpp"
#include "switch_storage_lifecycle_fixture.hpp"
#include "diffzilla/project.hpp"
#include "diffzilla/seed.hpp"
#include "diff_archive_fixture.hpp"
namespace diffzilla::testing
{
// The code references the named scalar plus four. Its name encodes the
// value at the symbol itself, never the bytes at that interior destination.
inline LinkObjectsFixture linked_named_float(std::string_view name, std::uint32_t actual = 0x3f800000u)
{
    LinkObjectsFixture out;
    const auto object = diff::parse_coff(out.coff_bytes);
    const auto symbol = diff::find_definition(object, "Data");
    const auto data = std::ranges::find(object.sections(), ".data", &diff::Section::name);
    if (!symbol || data == object.sections().end())
        throw std::runtime_error("Missing named-float fixture data");
    const auto read32 = [&](std::size_t at) {
        std::uint32_t value = 0;
        for (unsigned n = 0; n != 4; ++n)
            value |= std::to_integer<std::uint32_t>(out.coff_bytes[at + n]) << (n * 8);
        return value;
    };
    const auto table = read32(8), strings = table + read32(12) * 18;
    const auto old_size = read32(strings), at = table + object.symbols()[*symbol].raw_index * 18;
    if (strings + old_size != out.coff_bytes.size())
        throw std::runtime_error("Unexpected fixture string-table placement");
    put32(out.coff_bytes, at, 0);
    put32(out.coff_bytes, at + 4, old_size);
    put32(out.coff_bytes, strings, old_size + static_cast<std::uint32_t>(name.size()) + 1);
    for (const auto c : name)
        out.coff_bytes.push_back(std::byte(static_cast<unsigned char>(c)));
    out.coff_bytes.push_back(std::byte{});
    put32(out.coff_bytes, data->raw_offset, 0x3f800000u);
    const auto point = out.map_text.find(" Data ");
    if (point == std::string::npos)
        throw std::runtime_error("Missing MAP float point");
    out.map_text.replace(point + 1, 4, name);
    auto bytes = std::vector<std::byte>(out.image.bytes().begin(), out.image.bytes().end());
    put32(bytes, 0x800, actual);
    out.image = parse_pe(std::move(bytes));
    return out;
}

// Incremental/import redirects in executable bytes only. The COFF expression
// still names Callee and retains its zero addend.
inline LinkObjectsFixture linked_entry_thunk(bool imported = false)
{
    LinkObjectsFixture out;
    auto bytes = std::vector<std::byte>(out.image.bytes().begin(), out.image.bytes().end());
    put32(bytes, 0x206, 0x1040 - 0x100a);
    if (imported) {
        const auto imports = SyntheticPe{}.build();
        std::copy(imports.begin() + 0x400, imports.begin() + 0x800, bytes.begin() + 0x400);
        for (const auto at : {SyntheticPe::import_directory, SyntheticPe::table_directory})
            std::copy_n(imports.begin() + at, 8, bytes.begin() + at);
        for (const auto at : {0x240, 0x300}) {
            bytes[at] = std::byte{0xff};
            bytes[at + 1] = std::byte{0x25};
            put32(bytes, at + 2, 0x400000 + SyntheticPe::kernel_slots_rva);
        }
        // An undefined function with an opaque auxiliary record. Keep .call
        // present but unanchored, so it supplies no linked body evidence.
        const auto object = diff::parse_coff(out.coff_bytes);
        const auto symbol = diff::find_definition(object, "Callee");
        if (!symbol)
            throw std::runtime_error("Missing thunk fixture target");
        std::uint32_t table = 0;
        for (unsigned n = 0; n != 4; ++n)
            table |= std::to_integer<std::uint32_t>(out.coff_bytes[8 + n]) << (n * 8);
        const auto at = table + object.symbols()[*symbol].raw_index * 18;
        if (out.coff_bytes[at + 17] != std::byte{1})
            throw std::runtime_error("Unexpected thunk fixture function auxiliaries");
        // Zero the obsolete auxiliary; the parser treats undefined auxiliaries
        // as opaque. No definition size or section identity survives.
        put16(out.coff_bytes, at + 12, 0);
        std::fill_n(out.coff_bytes.begin() + at + 18, 18, std::byte{});
    } else {
        bytes[0x240] = std::byte{0xe9};
        put32(bytes, 0x241, 0x1100 - 0x1045);
    }
    out.image = parse_pe(std::move(bytes));
    return out;
}

inline void emit_link_symbol_fixture(const std::filesystem::path& root, std::uint64_t bss_size = 64,
                                     bool original_jump = false)
{
    LinkObjectsFixture linked;
    linked.write_files(root);
    auto bytes = std::vector<std::byte>(linked.image.bytes().begin(), linked.image.bytes().end());
    put32(bytes, SyntheticPe::section_table + 2 * 40 + 8, 0x380);
    std::copy(bytes.begin() + 0x800, bytes.begin() + 0x808, bytes.begin() + 0x900);
    bytes[0x380] = std::byte{0xc3};
    put32(bytes, 0x201, 0x403104);
    put32(bytes, 0x206, original_jump ? 0x1040 - 0x100a : 0x176);
    if (original_jump) {
        bytes[0x240] = std::byte{0xe9};
        put32(bytes, 0x241, 0x1180 - 0x1045);
    }
    const auto original = parse_pe(std::move(bytes));
    auto project = create_project(original, "Linked symbolic fixture", "original.exe");
    project.schema_version = 3;
    project.toolchain = "msvc6";
    project.required_features = {{"toolchain", 1}, {"absolute-references", 1}};
    const auto text = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x1000; });
    const auto data = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x3000; });
    if (text == project.sections.end() || data == project.sections.end())
        throw std::runtime_error("Missing fixture section");
    project.modules = {{"unit", "Unit", "unit.obj", "modules/unit.toml"}};
    project.contributions = {{"entry-code", "unit", text->id, Rva{0x1000}, 17, SectionKind::Code, 1},
                             {"callee-code", "unit", text->id, Rva{0x1180}, 1, SectionKind::Code, 1},
                             {"data-owner", "unit", data->id, Rva{0x3100}, 8, SectionKind::Data, 1},
                             {"bss-owner", "unit", data->id, Rva{0x3300}, 64, SectionKind::Bss, 1}};
    project.symbols = {
        {"entry", "Entry", {}, "entry-code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 17},
        {"callee", "Callee", {}, "callee-code", Rva{0x1180}, SymbolBinding::External, SymbolKind::Function, 1},
        {"data", "Data", {}, "data-owner", Rva{0x3100}, SymbolBinding::External, SymbolKind::Data, 8},
        {"bss", "Bss", {}, "bss-owner", Rva{0x3300}, SymbolBinding::External, SymbolKind::Data, bss_size},
        {"absolute", "__except_list", {}, {}, {}, SymbolBinding::External, SymbolKind::Data}};
    project.symbols.back().absolute_value = 0;
    project.references = {{"pointer", "entry-code", Rva{0x1001}, RelocationKind::Dir32, "data", 4, Rva{0x3104}},
                          {"call", "entry-code", Rva{0x1006}, RelocationKind::Rel32, "callee", 0, Rva{0x1180}},
                          {"seh", "entry-code", Rva{0x100c}, RelocationKind::Dir32, "absolute", 0}};
    project.references.back().observed_absolute_value = 0;
    if (original_jump) project.references.erase(project.references.begin() + 1);
    save_project_new(project, root / "project");
    std::ofstream image(root / "original.exe", std::ios::binary);
    image.exceptions(std::ios::badbit | std::ios::failbit);
    image.write(reinterpret_cast<const char*>(original.bytes().data()),
                static_cast<std::streamsize>(original.bytes().size()));
    std::ofstream manifest(root / "inputs.json", std::ios::binary);
    manifest.exceptions(std::ios::badbit | std::ios::failbit);
    manifest
        << R"({"schema":"diffzilla.link-inputs","schema_version":1,"inputs":[{"id":"unit","map_object":"unit.obj","path":"unit.obj"}]})";
}
// As emit_link_symbol_fixture, but unit.obj only declares __except_list, and crt/LIBC.lib defines it
// as an absolute in exsup.obj, as the VC5 and VC6 C runtime does. The MAP lists exsup.obj by its one
// function, never by the absolute. Nothing but library_paths names the crt folder.
inline void emit_crt_link_fixture(const std::filesystem::path& root)
{
    emit_link_symbol_fixture(root);
    const auto write = [](const std::filesystem::path& file, std::span<const std::byte> value) {
        std::ofstream out(file, std::ios::binary);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out.write(reinterpret_cast<const char*>(value.data()), static_cast<std::streamsize>(value.size()));
    };
    write(root / "unit.obj", LinkObjectsFixture::object_bytes(false, false));
    auto member = emit_coff(ExportPlan(
        {{"code", ".text", Rva{0x1140}, 1, SectionKind::Code, InitializedData{{std::byte{0xc3}}}}},
        {{"handler", "__except_handler3", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 1},
         {"absolute", "__except_list", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{}, {}}},
        {})).bytes;
    LinkObjectsFixture::make_absolute(member, "__except_list");
    std::vector<std::byte> archive;
    for (const char c : std::string_view("!<arch>\n"))
        archive.push_back(std::byte(static_cast<unsigned char>(c)));
    archive_append(archive, "exsup.obj/", member);
    std::filesystem::create_directory(root / "crt");
    write(root / "crt" / "LIBC.lib", archive);
    const LinkObjectsFixture base;
    auto linked = std::vector<std::byte>(base.image.bytes().begin(), base.image.bytes().end());
    linked[0x340] = std::byte{0xc3};
    write(root / "linked.exe", linked);
    auto map = base.map_text;
    const auto callee = map.find(" 0003:00000000 Data");
    if (callee == std::string::npos)
        throw std::runtime_error("Missing MAP data line");
    map.insert(callee, " 0001:00000140 __except_handler3 00401140 f LIBC:exsup.obj\n");
    std::ofstream text(root / "linked.map", std::ios::binary | std::ios::trunc);
    text.exceptions(std::ios::badbit | std::ios::failbit);
    text << map;
}
inline LinkObjectsFixture linked_switch_fixture(bool swapped = false, bool table_label = false, bool unproved_label = false)
{
    LinkObjectsFixture fixture;
    auto bytes = lifecycle_switch_bytes();
    const auto first = swapped ? 22 : 16, second = swapped ? 16 : 22;
    put32(bytes, 0x224, 0x401000 + first);
    put32(bytes, 0x228, 0x401000 + second);
    fixture.image = parse_pe(std::move(bytes));
    std::vector<diffzilla::Symbol> symbols{
        {"function", "_switch", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 34}};
    if (table_label)
        symbols.push_back({"rebuilt-table", "RebuiltTable", SymbolBinding::Local, SymbolKind::Data, DefinedSymbol{"text", 36}, {}});
    if (unproved_label)
        symbols.push_back({"unproved-label", "LocalEntry", SymbolBinding::Local, SymbolKind::Data, DefinedSymbol{"text", 16}, {}});
    fixture.coff_bytes = emit_coff(ExportPlan(
        {{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{fixture.image.read(Rva{0x1000}, 44)}}},
        std::move(symbols),
        {{"dispatch", "text", 12, RelocationKind::Dir32, "function", 36},
         {"entry0", "text", 36, RelocationKind::Dir32, "function", first},
         {"entry1", "text", 40, RelocationKind::Dir32, "function", second}})).bytes;
    fixture.map_text = "fixture\n Timestamp is 00000000 (fixture)\n Preferred load address is 00400000\n"
                       " Start Length Name Class\n 0001:00000000 00000200H .text CODE\n"
                       " Address Publics by Value Rva+Base Lib:Object\n"
                       " 0001:00000000 _switch 00401000 f unit.obj\n entry point at 0001:00000000\n Static symbols\n";
    return fixture;
}
inline PeImage emit_linked_switch_fixture(const std::filesystem::path& root)
{
    auto fixture = linked_switch_fixture();
    fixture.write_files(root);
    return std::move(fixture.image);
}
} // namespace diffzilla::testing
