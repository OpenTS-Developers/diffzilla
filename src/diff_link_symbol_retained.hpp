#pragma once
#include "diffzilla/diff_link_symbol.hpp"
namespace diffzilla::diff::link_detail
{
// Internal borrowing path. The caller must retain a private immutable owner of
// all placements and PE bytes across callbacks and charge that entire owner.
// Public mutable evidence continues through read_linked_symbol's owning path.
LinkedSymbolCapture read_retained_symbol(const LinkObjectEvidence&, const PeImage&, std::size_t input,
                                         std::size_t symbol, std::size_t unscoped_origins, const Object* type_prototype,
                                         const NativeTaskControl*, std::uint32_t lead = 0);
} // namespace diffzilla::diff::link_detail
