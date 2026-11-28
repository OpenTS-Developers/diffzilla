#include "diffzilla/coff.hpp"

#include <algorithm>
#include <iostream>
#include <utility>
#include <fstream>
#include <filesystem>
#include "test_case.hpp"

namespace {

using namespace diffzilla;

using ::diffzilla::test::require;

std::uint32_t u32(const std::vector<std::byte>& bytes, std::size_t offset)
{
    std::uint32_t value = 0;
    for (unsigned index = 0; index < 4; ++index) {
        value |= std::to_integer<std::uint32_t>(bytes.at(offset + index)) << (index * 8);
    }
    return value;
}

std::uint16_t u16(const std::vector<std::byte>& bytes, std::size_t offset)
{
    return static_cast<std::uint16_t>(std::to_integer<unsigned>(bytes.at(offset))
        | (std::to_integer<unsigned>(bytes.at(offset + 1)) << 8));
}

ExportPlan fixture(bool reversed = false)
{
    std::vector<Section> sections{
        {"z-data", ".data", Rva{0x2000}, 4, SectionKind::Data, InitializedData{std::vector<std::byte>(8)}},
        {"m-bss", ".bss", Rva{0x3000}, 4, SectionKind::Bss, UninitializedData{12}},
        {"a-text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{std::vector<std::byte>(8, std::byte{0xcc})}},
    };
    std::vector<Symbol> symbols{
        {"z-target", "duplicate_name", SymbolBinding::Local, SymbolKind::Data, DefinedSymbol{"z-data", 4}},
        {"b-alias", "duplicate_name", SymbolBinding::Local, SymbolKind::Data, DefinedSymbol{"z-data", 1}},
        {"a-external", "_external", SymbolBinding::External, SymbolKind::Function, UndefinedSymbol{}},
    };
    std::vector<Relocation> relocations{
        {"field", "a-text", 1, RelocationKind::Rel32, "z-target", -4},
    };
    if (reversed) {
        std::ranges::reverse(sections);
        std::ranges::reverse(symbols);
    }
    return {std::move(sections), std::move(symbols), std::move(relocations)};
}

void records_match_serialization()
{
    const auto artifact = emit_coff(fixture());
    require(artifact.sections.size() == 3 && artifact.symbols.size() == 3,
            "Metadata includes the wrong plan entities");
    const auto symbol_table = u32(artifact.bytes, 8);
    require(u32(artifact.bytes, 12) == 9, "COFF auxiliary records are missing");
    for (std::size_t position = 0; position < artifact.sections.size(); ++position) {
        const auto& record = artifact.sections[position];
        require(record.index == position + 1, "Section index is not the COFF section number");
        require(record.raw_offset == u32(artifact.bytes, 20 + position * 40 + 20),
                "Section raw offset differs from serialized header");
        const auto section_symbol = symbol_table + position * 36;
        require(u16(artifact.bytes, section_symbol + 12) == record.index,
                "Section metadata differs from the section definition");
    }
    require(artifact.sections[0].id == "a-text" && artifact.sections[1].id == "z-data"
            && artifact.sections[2].id == "m-bss", "Metadata lost original section order");
    require(artifact.sections[2].raw_offset == 0, "BSS metadata has a fabricated raw offset");
    for (std::size_t position = 0; position < artifact.symbols.size(); ++position) {
        const auto& record = artifact.symbols[position];
        require(record.index == 6 + position, "Raw symbol index skipped auxiliary slots");
        const auto serialized = symbol_table + record.index * 18;
        require(u32(artifact.bytes, serialized + 8) == record.offset
                && u16(artifact.bytes, serialized + 12) == record.section_index,
                "Symbol metadata differs from the serialized symbol");
    }
    require(artifact.symbols[2] == CoffSymbolRecord{"a-external", 8, 0, 0},
            "Undefined external metadata is not explicit");
    require(artifact.symbols[0] == CoffSymbolRecord{"b-alias", 6, 2, 1}
            && artifact.symbols[1] == CoffSymbolRecord{"z-target", 7, 2, 4},
            "Duplicate linkage names collapsed distinct stable symbol identities");
    const auto relocations = u32(artifact.bytes, 20 + 24);
    require(u32(artifact.bytes, relocations + 4) == artifact.symbols[1].index,
            "Join index does not identify the relocation's actual target");
    require(u32(artifact.bytes, artifact.sections[0].raw_offset + 1) == 0xfffffffcu,
            "Metadata emission changed relocation bytes");
}

void address_order_and_auxiliaries()
{
    std::vector<Section> sections{
        {"a-high", ".data", Rva{0x2000}, 4, SectionKind::Data, InitializedData{std::vector<std::byte>(8, std::byte{0xa5})}},
        {"m-bss", ".bss", Rva{0x3000}, 4, SectionKind::Bss, UninitializedData{8}},
        {"z-low", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{std::vector<std::byte>(32, std::byte{0xa5})}},
    };
    std::vector<Symbol> symbols{
        {"a-last", "last", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"a-high", 4}},
        {"a-unknown", "unknown", SymbolBinding::External, SymbolKind::Function, UndefinedSymbol{}},
        {"b-second", "second", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"z-low", 12}, 4},
        {"m-inline", "inline", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"z-low", 8}},
        {"z-first", "first", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"z-low", 0}, 4},
        {"a-alias", "alias", SymbolBinding::Local, SymbolKind::Data, DefinedSymbol{"z-low", 8}},
        {"t-local", "local", SymbolBinding::Local, SymbolKind::Function, DefinedSymbol{"z-low", 4}, 4},
        {"e-known", "known", SymbolBinding::External, SymbolKind::Function, UndefinedSymbol{Rva{0x1006}}},
        {"n-zero", "zero", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{Rva{0}}},
        {"a-bss", "bss", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"m-bss", 1}},
        {"z-unknown", "unknown2", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{}},
    };
    std::vector<Relocation> relocations{
        {"by-symbol", "z-low", 20, RelocationKind::Dir32, "a-last", 2},
        {"by-section", "z-low", 24, RelocationKind::Dir32, "", 4, "a-high"},
        {"by-external", "z-low", 28, RelocationKind::Rel32, "e-known", -4},
    };
    const ExportPlan plan{sections, symbols, relocations};
    const auto artifact = emit_coff(plan);
    require(artifact.sections[0].id == "z-low" && artifact.sections[1].id == "a-high"
            && artifact.sections[2].id == "m-bss", "Section IDs overrode original addresses");
    const std::vector<CoffSymbolRecord> expected{
        {"n-zero", 6, 0, 0}, {"z-first", 7, 1, 0}, {"t-local", 9, 1, 4}, {"e-known", 10, 0, 0},
        {"a-alias", 11, 1, 8}, {"m-inline", 12, 1, 8}, {"b-second", 13, 1, 12}, {"a-last", 15, 2, 4},
        {"a-bss", 16, 3, 1}, {"a-unknown", 17, 0, 0}, {"z-unknown", 18, 0, 0},
    };
    require(artifact.symbols == expected, "Known addresses, ties, or unknown externals are out of order");
    const auto table = u32(artifact.bytes, 8);
    require(u32(artifact.bytes, 12) == 19, "Address ordering lost auxiliary slots");
    for (const auto& record : artifact.symbols) {
        require(u16(artifact.bytes, table + record.index * 18 + 12) == record.section_index
                && u32(artifact.bytes, table + record.index * 18 + 8) == record.offset,
                "Address-ordered metadata differs from serialization");
    }
    require(u32(artifact.bytes, table + 7 * 18 + 22) == 4
            && u32(artifact.bytes, table + 7 * 18 + 30) == 13,
            "Next function did not skip data, local functions, and undefined externals");
    require(u32(artifact.bytes, table + 13 * 18 + 22) == 4
            && u32(artifact.bytes, table + 13 * 18 + 30) == 0,
            "Last function auxiliary is not terminal");
    const auto raw = artifact.sections[0].raw_offset;
    const auto relocs = u32(artifact.bytes, 20 + 24);
    require(u32(artifact.bytes, relocs + 4) == 15 && u32(artifact.bytes, relocs + 14) == 2
            && u32(artifact.bytes, relocs + 24) == 10, "Reordered symbol/section relocation joins are wrong");
    require(u32(artifact.bytes, raw + 20) == 2 && u32(artifact.bytes, raw + 24) == 4
            && u32(artifact.bytes, raw + 28) == 0xfffffffcu && artifact.bytes[raw + 19] == std::byte{0xa5},
            "Address ordering changed payloads or relocation addends");
    require(artifact.sections[0].raw_offset < artifact.sections[1].raw_offset
            && artifact.sections[2].raw_offset == 0, "Raw payload order or BSS backing is wrong");
    std::ranges::reverse(sections);
    std::ranges::reverse(symbols);
    std::ranges::reverse(relocations);
    const auto reversed = emit_coff(ExportPlan{std::move(sections), std::move(symbols), std::move(relocations)});
    require(artifact.bytes == reversed.bytes && artifact.sections == reversed.sections
            && artifact.symbols == reversed.symbols, "Address ordering depends on input permutation");
    for (const auto& section : plan.sections()) {
        if (const auto* data = std::get_if<InitializedData>(&section.storage)) {
            require(std::ranges::all_of(data->bytes, [](auto byte) { return byte == std::byte{0xa5}; }),
                    "Address ordering mutated source bytes");
        }
    }
}

void deterministic_and_compatible()
{
    const auto plan = fixture();
    const auto first = emit_coff(plan);
    const auto second = emit_coff(fixture(true));
    require(first.bytes == write_coff(plan), "Byte-only writer wrapper changed the object");
    require(first.bytes == second.bytes && first.sections == second.sections
            && first.symbols == second.symbols, "Metadata depends on input vector order");
    const auto empty = emit_coff(ExportPlan{{}, {}, {}});
    require(empty.sections.empty() && empty.symbols.empty() && empty.bytes.size() == 24,
            "Empty object has fabricated metadata");
}

void ordinary_views(const char* output)
{
    std::vector<Section> sections{{"physical", ".data", Rva{0x2000},4,SectionKind::Data,InitializedData{std::vector<std::byte>(80,std::byte{0x55})}},
        {"code", ".text", Rva{0x1000},1,SectionKind::Code,InitializedData{std::vector<std::byte>(8)}}};
    std::vector<Symbol> symbols{{"owner","_owner",SymbolBinding::External,SymbolKind::Data,DefinedSymbol{"physical",0}},
        {"view","_END",SymbolBinding::External,SymbolKind::Data,DefinedSymbol{"physical",60}}};
    ExportPlan plan{sections,symbols,{{"incoming","code",1,RelocationKind::Dir32,"view",0}}};
    CoffDataView view{"evidence","owner","view",Rva{0x2000},Rva{0x203c},80,60,6,std::string(64,'a')};
    // Views travel in the package tables; the object is the one written without them.
    const auto plain=emit_coff(plan);const auto annotated=emit_coff(plan,UINT32_MAX,{&view,1});
    require(u16(annotated.bytes,2)==2 && annotated.sections.size()==2,"a data view added an object section");
    require(annotated.bytes==plain.bytes && annotated.sections==plain.sections && annotated.symbols==plain.symbols,
        "a data view changed the object");
    const auto field=annotated.sections[0].raw_offset+1;require(u32(annotated.bytes,field)==0,"view target changed emitted addend");
    auto bad=view;bad.byte_offset=80;bool refused=false;
    try{(void)emit_coff(plan,UINT32_MAX,{&bad,1});}catch(const ValidationError&){refused=true;}require(refused,"out-of-owner metadata accepted");
    if(output) {
        std::filesystem::create_directories(output);
        {
            std::ofstream f(std::filesystem::path(output)/"native-owner-view.obj",std::ios::binary);
            f.write(reinterpret_cast<const char*>(annotated.bytes.data()),annotated.bytes.size());
        }
        ExportPlan source{sections,{{"owner","_owner",SymbolBinding::External,SymbolKind::Data,DefinedSymbol{"physical",0}}},{}};
        auto data=emit_coff(source);std::ofstream f(std::filesystem::path(output)/"source-owner-only.obj",std::ios::binary);
        f.write(reinterpret_cast<const char*>(data.bytes.data()),data.bytes.size());
    }
}
} // namespace

int main(int argc, char** argv)
{
    if (!::diffzilla::test::runner_arguments(argc, argv)) {
        try {
            if (argc == 2) {
                ordinary_views(argv[1]);
                return 0;
            }
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    return ::diffzilla::test::run(argc, argv, {
        {"records_match_serialization", records_match_serialization},
        {"address_order_and_auxiliaries", address_order_and_auxiliaries},
        {"deterministic_and_compatible", deterministic_and_compatible},
        {"ordinary_views", [] { ordinary_views(nullptr); }},
    });
}
