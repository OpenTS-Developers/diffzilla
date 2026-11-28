#include "diffzilla/model.hpp"

#include <functional>
#include <iostream>
#include <limits>
#include <utility>
#include "test_case.hpp"

using namespace diffzilla;

namespace {

using ::diffzilla::test::require;

template<class Operation>
void rejects(Operation operation, std::string_view expected)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        operation();
    } catch (const ValidationError& error) {
        require(std::string_view(error.what()).find(expected) != std::string_view::npos,
                "validation diagnostic did not identify the expected error");
        return;
    }
    throw std::runtime_error("invalid operation was accepted");
}

struct Inputs {
    std::vector<Section> sections{
        {"array", ".data", Rva{0x1000}, 4, SectionKind::Data,
            InitializedData{std::vector<std::byte>(0x40)}},
        {"next", ".data", Rva{0x1040}, 4, SectionKind::Data,
            InitializedData{std::vector<std::byte>(4)}},
        {"source", ".text", Rva{0x2000}, 1, SectionKind::Code,
            InitializedData{std::vector<std::byte>(4, std::byte{0xcc})}},
    };
    std::vector<Symbol> symbols{
        {"array-base", "array", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"array", 0}},
        {"next-base", "next_item", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"next", 0}},
    };
    std::vector<Relocation> relocations{
        {"pointer", "source", 0, RelocationKind::Dir32, "next-base", 0},
    };
    ExportPlan plan() const { return {sections, symbols, relocations}; }
};

void array_end_rebinding()
{
    Inputs input;
    const auto original = input.plan();
    const auto rebound = rebind_reference(original, "pointer", "array-base");
    require(intended_target(rebound, "pointer").value == 0x1040, "target moved during rebinding");
    require(rebound.relocations()[0].target_symbol_id == "array-base", "wrong anchor retained");
    require(rebound.relocations()[0].addend == 0x40, "one-past addend was not calculated");
    require(original.relocations()[0].target_symbol_id == "next-base", "input plan was modified");
    input.sections[0].name = "changed";
    std::get<InitializedData>(input.sections[2].storage).bytes[0] = std::byte{0};
    require(original.sections()[0].name == ".data", "plan shares mutable source metadata");
    require(std::get<InitializedData>(original.sections()[2].storage).bytes[0] == std::byte{0xcc},
            "plan shares mutable source bytes");
}

void current_target_and_negative_offsets()
{
    Inputs input;
    input.relocations[0].addend = 2;
    const auto changed = rebind_reference(input.plan(), "pointer", "array-base");
    require(changed.relocations()[0].addend == 0x42, "earlier manual target was undone");
    require(intended_target(changed, "pointer").value == 0x1042, "current target was not preserved");
    input.relocations[0].target_symbol_id = "array-base";
    input.relocations[0].addend = 0;
    const auto negative = rebind_reference(input.plan(), "pointer", "next-base");
    require(negative.relocations()[0].addend == -0x40, "negative offset rejected or clamped");
    require(intended_target(negative, "pointer").value == 0x1000, "negative-offset target changed");
}

void external_addresses()
{
    Inputs input;
    input.symbols.push_back({"external", "external", SymbolBinding::External,
                             SymbolKind::Function, UndefinedSymbol{}});
    input.relocations[0].target_symbol_id = "external";
    validate_plan(input.plan());
    rejects([&] { (void)intended_target(input.plan(), "pointer"); }, "unavailable");
    std::get<UndefinedSymbol>(input.symbols.back().location).original_rva = Rva{0x1050};
    const auto rebound = rebind_reference(input.plan(), "pointer", "array-base");
    require(rebound.relocations()[0].addend == 0x50, "known external address not used");
    input.symbols.back().binding = SymbolBinding::Local;
    rejects([&] { validate_plan(input.plan()); }, "external binding");
}

void invalid_identities()
{
    Inputs input;
    input.sections.push_back(input.sections[0]);
    rejects([&] { validate_plan(input.plan()); }, "duplicate stable ID");
    input.sections.pop_back();
    input.symbols.push_back(input.symbols[0]);
    rejects([&] { validate_plan(input.plan()); }, "duplicate stable ID");
    input.symbols.pop_back();
    input.relocations.push_back(input.relocations[0]);
    rejects([&] { validate_plan(input.plan()); }, "duplicate stable ID");
    input.relocations.pop_back();
    input.relocations[0].target_symbol_id = "missing";
    rejects([&] { validate_plan(input.plan()); }, "target symbol ID");
    input.relocations[0].target_symbol_id = "next-base";
    input.relocations[0].source_section_id = "missing";
    rejects([&] { validate_plan(input.plan()); }, "source section ID");
    input.relocations[0].source_section_id = "source";
    rejects([&] { (void)rebind_reference(input.plan(), "missing", "array-base"); }, "relocation ID");
    rejects([&] { (void)rebind_reference(input.plan(), "pointer", "missing"); }, "target symbol ID");
    std::get<DefinedSymbol>(input.symbols[0].location).section_id = "missing";
    rejects([&] { validate_plan(input.plan()); }, "symbol section ID");
}

void field_boundaries()
{
    Inputs input;
    validate_plan(input.plan());
    input.relocations[0].offset = 1;
    rejects([&] { validate_plan(input.plan()); }, "four-byte");
    input.relocations[0].offset = std::numeric_limits<std::uint64_t>::max();
    rejects([&] { validate_plan(input.plan()); }, "four-byte");
    input.relocations[0].offset = 0;
    std::get<InitializedData>(input.sections[2].storage).bytes.resize(8);
    input.relocations.push_back({"second", "source", 2, RelocationKind::Rel32, "array-base", 0});
    rejects([&] { validate_plan(input.plan()); }, "overlapping relocation");
    input.relocations[1].offset = 4;
    validate_plan(input.plan());
}

void storage_validation()
{
    Inputs input;
    input.sections[0].kind = SectionKind::Bss;
    rejects([&] { validate_plan(input.plan()); }, "storage disagree");
    input.sections[0].storage = UninitializedData{0x40};
    validate_plan(input.plan());
    require(section_size(input.sections[0]) == 0x40, "BSS allocation size lost");
    input.relocations[0].source_section_id = "array";
    rejects([&] { validate_plan(input.plan()); }, "sources cannot be in BSS");
    input.relocations[0].source_section_id = "source";
    input.sections[0].comdat = true;
    rejects([&] { validate_plan(input.plan()); }, "COMDAT");
    input.sections[0].comdat = false;
    input.symbols[0].location = CommonSymbol{4};
    rejects([&] { validate_plan(input.plan()); }, "common symbols");
}

void names_flags_and_alignment()
{
    Inputs input;
    input.sections[0].name.clear();
    rejects([&] { validate_plan(input.plan()); }, "nonempty");
    input.sections[0].name = ".data";
    input.symbols[0].name = std::string("x\0y", 3);
    rejects([&] { validate_plan(input.plan()); }, "NUL");
    input.symbols[0].name = "array";
    for (auto bad : {0u, 3u, 16384u}) {
        input.sections[0].alignment = bad;
        rejects([&] { validate_plan(input.plan()); }, "alignment");
    }
    input.sections[0].alignment = 8192;
    validate_plan(input.plan());
    input.sections[0].kind = static_cast<SectionKind>(99);
    rejects([&] { validate_plan(input.plan()); }, "section kind");
    input.sections[0].kind = SectionKind::Data;
    input.symbols[0].kind = static_cast<SymbolKind>(99);
    rejects([&] { validate_plan(input.plan()); }, "symbol kind");
    input.symbols[0].kind = SymbolKind::Data;
    input.symbols[0].binding = static_cast<SymbolBinding>(99);
    rejects([&] { validate_plan(input.plan()); }, "symbol binding");
    input.symbols[0].binding = SymbolBinding::External;
    input.relocations[0].kind = static_cast<RelocationKind>(99);
    rejects([&] { validate_plan(input.plan()); }, "relocation kind");
}

void checked_ranges()
{
    Inputs input;
    input.sections[1].original_rva = Rva{0x103f};
    rejects([&] { validate_plan(input.plan()); }, "overlapping owned");
    input.sections[1].original_rva = Rva{0x1040};
    std::get<DefinedSymbol>(input.symbols[0].location).offset = 0x40;
    validate_plan(input.plan());
    std::get<DefinedSymbol>(input.symbols[0].location).offset = 0x41;
    rejects([&] { validate_plan(input.plan()); }, "symbol offset");
    input.symbols.clear(); input.relocations.clear();
    input.sections = {{"edge", ".bss", Rva{0xfffffffc}, 4, SectionKind::Bss, UninitializedData{4}}};
    validate_plan(input.plan());
    input.symbols = {{"end", "end", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"edge", 4}}};
    rejects([&] { validate_plan(input.plan()); }, "symbol RVA");
    input.symbols.clear();
    input.sections[0].storage = UninitializedData{5};
    rejects([&] { validate_plan(input.plan()); }, "address space");
    input.sections[0].storage = UninitializedData{std::uint64_t{1} << 32};
    rejects([&] { validate_plan(input.plan()); }, "address space");
}

void checked_addends()
{
    Inputs input;
    input.symbols.push_back({"external", "external", SymbolBinding::External,
                            SymbolKind::Data, UndefinedSymbol{}});
    input.relocations[0].target_symbol_id = "external";
    for (auto value : {std::int64_t{std::numeric_limits<std::int32_t>::min()},
                       std::int64_t{std::numeric_limits<std::int32_t>::max()}}) {
        input.relocations[0].addend = value;
        validate_plan(input.plan());
    }
    input.relocations[0].addend = std::int64_t{std::numeric_limits<std::int32_t>::max()} + 1;
    rejects([&] { validate_plan(input.plan()); }, "signed 32-bit");
    input.relocations[0].addend = std::int64_t{std::numeric_limits<std::int32_t>::min()} - 1;
    rejects([&] { validate_plan(input.plan()); }, "signed 32-bit");
    input.relocations[0].target_symbol_id = "array-base";
    input.relocations[0].addend = -0x1001;
    rejects([&] { (void)intended_target(input.plan(), "pointer"); }, "intended target");
    input.relocations[0].addend = 0;
    std::get<UndefinedSymbol>(input.symbols.back().location).original_rva = Rva{0xffffffff};
    rejects([&] { (void)rebind_reference(input.plan(), "pointer", "external"); }, "signed 32-bit");
}

} // namespace

int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"array_end_rebinding", array_end_rebinding},
        {"current_target_and_negative_offsets", current_target_and_negative_offsets},
        {"external_addresses", external_addresses},
        {"invalid_identities", invalid_identities},
        {"field_boundaries", field_boundaries},
        {"storage_validation", storage_validation},
        {"names_flags_and_alignment", names_flags_and_alignment},
        {"checked_ranges", checked_ranges},
        {"checked_addends", checked_addends},
    });
}
