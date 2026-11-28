#pragma once
#include "diffzilla/diff_linked.hpp"
namespace diffzilla::diff::pe_rules
{
// Inputs are already owned and admitted by compare_linked_images.
// At most 16,384 retained ranges/tree nodes per image; shared work budget.
std::array<PeRuleFinding, diff_mask_rule_count> scan_pe_mask_rules(const PeImage&, const LinkedOptions&,
                                                                   std::size_t& work, const NativeTaskControl*);
} // namespace diffzilla::diff::pe_rules
