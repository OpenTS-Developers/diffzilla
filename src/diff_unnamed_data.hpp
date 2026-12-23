#pragma once
#include "diffzilla/diff.hpp"
#include "diffzilla/image.hpp"
#include <set>
#include <string_view>
#include <utility>

namespace diffzilla::diff
{
// Watcom gives strings and other constants no name: a reference to one is a segment and an offset. The offset says
// nothing about the original, where a string of another length moves everything after it. For each such field of `base`,
// this finds the addresses in `target` that have the same contents, and records them in target.unnamed_matches.
// It does nothing for a compiler that names its constants.
void match_unnamed_data(SymbolInput& target, const SymbolInput& base, const Object& object, const PeImage& image,
                        std::string_view toolchain, const NativeTaskControl* control = nullptr);
// On a comparison of one symbol that matched such constants. An image report does check it.
inline constexpr std::string_view unchecked_order_note = "Only an image report checks that all functions of your object agree on where the constants without a name are";
// The items, as section and offset, that can't all be where these matches say: an item at two addresses, or two items
// of a section in another order than their addresses. Equal contents say nothing about them. Every item of such a pair
// is in the result, because nothing says which one is wrong.
std::set<std::pair<std::uint32_t, std::uint32_t>> disordered_items(std::vector<UnnamedMatch> matches);
} // namespace diffzilla::diff
