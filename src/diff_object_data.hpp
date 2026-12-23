#pragma once

#include "diffzilla/diff.hpp"
#include "table_leads.hpp"
#include <functional>

namespace diffzilla::diff {
// Watcom puts the jump tables of an inline or template function in a COMDAT with this and the function's name.
inline constexpr std::string_view comdat_tables_prefix = ".PREFIX_DATA.";
struct ObjectData {
    std::vector<std::byte> bytes;
    // Section contents a format does not store contiguously in its file. When
    // used, every Section::raw_offset indexes this and not the input file.
    std::vector<std::byte> section_image;
    bool sections_in_file = true;
    std::vector<Section> sections;
    std::vector<Symbol> symbols;
    std::vector<std::vector<IncomingAddress>> incoming;
    // Per section, by value and then symbol index: its symbols other than
    // section symbols, and its functions.
    std::vector<std::vector<std::uint32_t>> section_symbols, section_functions, section_boundaries;
    // Per section, by offset: the indexes of its relocations that have a type.
    std::vector<std::vector<std::uint32_t>> relocations_by_offset;
    // Per section. Empty when no function has jump tables in front of it. `identity` is then not the hash.
    std::vector<detail::TableLeads> table_leads;
    JumpTables jump_tables = JumpTables::InFunction;
    std::string hash, identity;
    std::size_t retained = 0, symbol_table = 0, symbol_record = 18;
    bool bigobj = false;
    DebugTypes debug_types;
};

// Fills everything a format decides: bytes, section_image, sections and symbols.
// parse_coff derives the rest from those, the same way for every format.
std::shared_ptr<ObjectData> read_omf_object(std::span<const std::byte> bytes, const Limits& limits,
                                            const NativeTaskControl* control, std::size_t& charged);

// Whether following the defaults of weak externals ever comes back to the same symbol.
bool cyclic_weak_externals(std::span<const Symbol> symbols, const NativeTaskControl* control);

// How many symbol records finding symbol extents has looked at on this
// thread, with the relocations that ordering them by offset and the
// relocations and symbols that reading calls without relocations looked at,
// for tests.
std::uint64_t symbol_extent_work() noexcept;
void add_symbol_extent_work(std::size_t records) noexcept;

// Adds a REL32 reference for each call or jump in rebuilt code that has no relocation and lands in the same section,
// outside the symbol, where an object symbol starts or inside the external or function that comes last before it.
// Others, and inputs known to be data, are left numeric.
void name_section_branches(const Object&, std::size_t symbol_index, SymbolInput&, const NativeTaskControl*);
// The same for the original: names gives the place at an address, or nothing.
using BranchPlaceNames = std::function<std::optional<BranchPlace>(std::uint64_t address)>;
void name_branch_places(SymbolInput&, const BranchPlaceNames& names, const NativeTaskControl*);
// The annotation name_section_branches() adds for that many references.
std::string assembled_branch_note(std::size_t count);
} // namespace diffzilla::diff
