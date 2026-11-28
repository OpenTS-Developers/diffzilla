#pragma once
#include "diffzilla/model.hpp"
#include <array>

namespace diffzilla
{
// Independent whole-PE reporting exclusions, never export or mapping proof.
enum class DiffMaskRule {
    CoffTimestamp,
    Checksum,
    ResourceTimestamps,
    DebugTimestamps,
    DebugData,
    CoffSymbols,
    RichHeader,
    HeaderSlack,
    SectionPadding,
    Overlay,
    Certificates,
    Count
};
inline constexpr std::size_t diff_mask_rule_count = static_cast<std::size_t>(DiffMaskRule::Count);
struct DiffMaskRules {
    std::array<bool, diff_mask_rule_count> enabled{};
    std::array<bool, diff_mask_rule_count> confirmed_large{};
    bool any() const noexcept;
    bool operator==(const DiffMaskRules&) const = default;
};
std::string_view diff_mask_rule_name(DiffMaskRule) noexcept;
void validate_diff_mask_rules(const DiffMaskRules&);
} // namespace diffzilla
