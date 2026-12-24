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
// Compilers number some names, so other things than the name decide.
inline void note_static(SymbolInput& input, const Reference& field, std::string note)
{
    if (numbered_compiler_name(field.target_name) || input.annotations.size() >= 256) return;
    if (std::ranges::find(input.annotations, note) == input.annotations.end()) input.annotations.push_back(std::move(note));
}
// For a comparison that did not read all your objects, when a static of yours matches a symbol without a module.
inline void note_unchecked_static(SymbolInput& input, const Reference& field)
{
    const auto name = field.target_name.substr(0, 256);
    note_static(input, field, "No module owns " + name + " in the mapping, and this comparison didn't look for a static of that name in all your other "
        "objects. An image report of the whole objects folder does. If two have one, a match with " + name + " proves nothing until "
        + name + " and the functions that use it have their modules");
}
// When nothing shows whether your static is the one of the module that owns the symbol.
inline void note_unknown_module(SymbolInput& input, const Reference& field)
{
    const auto name = field.target_name.substr(0, 256);
    note_static(input, field, "A module owns " + name + " in the mapping, and nothing shows whether the static " + name + " of your object is "
        "that one or another one with the same name. If the functions that use " + name + " have their modules, this is certain");
}
// See SymbolInput::shared_copy. Such a function gets no module of its own, so the note has no advice.
inline void note_shared_copy(SymbolInput& input, const Reference& field)
{
    const auto name = field.target_name.substr(0, 256);
    note_static(input, field, "Several objects can have a copy of this symbol, and the linker keeps one. The kept copy uses the static "
        + name + " of its own object, which is not always the " + name + " of your object");
}
} // namespace diffzilla::diff
