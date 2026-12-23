#pragma once
#include "diffzilla/diff.hpp"
#include "format_constants.hpp"
#include <algorithm>

// What a project and an export package both record for the comparison of an operand by its mapped address.
namespace diffzilla::diff
{
// The RVA that a field of the original leads to, if that can be another place than the start of the symbol that is its target.
inline std::optional<std::uint32_t> led_to(const SymbolInput& input, const Reference& reference, std::uint64_t image_base)
{
    if ((reference.type != 6 && reference.type != 20) || reference.width != 4 || reference.state == ReferenceState::Rejected
        || (!reference.addend && !reference.no_name && !reference.target_name.starts_with(stored_format::anchor_prefix)) || reference.offset + 4ull > input.bytes.size()) return {};
    std::uint64_t address = 0;
    for (unsigned n = 0; n < 4; ++n) address |= std::to_integer<std::uint64_t>(input.bytes[reference.offset + n]) << (8 * n);
    if (reference.type == 20) address = (input.address + reference.offset + 4 + address) & 0xffffffff;
    address -= image_base;
    return address <= 0xffffffff ? std::optional(static_cast<std::uint32_t>(address)) : std::nullopt;
}
// Records the last symbol at or before that RVA; see Reference::nearest_start.
inline void set_nearest(Reference& reference, std::string_view name, Rva start, std::uint32_t address, std::uint64_t image_base)
{
    reference.nearest_name = name;
    reference.nearest_start = image_base + start.value;
    if (start.value == address) reference.named_start = name;
}
inline bool defined_static(const Symbol& symbol)
{
    return symbol.storage_class == 3 && symbol.location == Location::Defined && !symbol.section_symbol && !symbol.name.empty();
}
// For a comparison that did not read all your objects, when a static of yours matches a symbol without a module.
inline void note_unchecked_static(SymbolInput& input, const Reference& field)
{
    // Compilers number these names, so other things than the name decide.
    if (numbered_compiler_name(field.target_name) || input.annotations.size() >= 256) return;
    const auto name = field.target_name.substr(0, 256);
    auto note = "No module owns " + name + " in the mapping, and this comparison didn't look for a static of that name in all your other "
        "objects. An image report of the whole objects folder does. If two have one, a match with " + name + " proves nothing until "
        + name + " and the functions that use it have their modules";
    if (std::ranges::find(input.annotations, note) == input.annotations.end()) input.annotations.push_back(std::move(note));
}
// For a comparison that doesn't know whether your object is the one of the module that owns the symbol.
inline void note_unknown_module(SymbolInput& input, const Reference& field)
{
    if (numbered_compiler_name(field.target_name) || input.annotations.size() >= 256) return;
    const auto name = field.target_name.substr(0, 256);
    auto note = "A module owns " + name + " in the mapping, and this comparison doesn't know whether your object is the object of that "
        "module. If it is another one, its static " + name + " is not this symbol. Give the functions that use " + name + " their modules";
    if (std::ranges::find(input.annotations, note) == input.annotations.end()) input.annotations.push_back(std::move(note));
}
} // namespace diffzilla::diff
