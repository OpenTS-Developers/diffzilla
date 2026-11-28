#include "diffzilla/diff_mask_rules.hpp"
#include <algorithm>
namespace diffzilla
{
bool DiffMaskRules::any() const noexcept
{
    return std::ranges::any_of(enabled, [](bool value) { return value; });
}
std::string_view diff_mask_rule_name(DiffMaskRule rule) noexcept
{
    constexpr std::array<std::string_view, diff_mask_rule_count> names{
        "coff_timestamp", "checksum",     "resource_timestamps", "debug_timestamps", "debug_data",  "coff_symbols",
        "rich_header",    "header_slack", "section_padding",     "overlay",          "certificates"};
    const auto index = static_cast<std::size_t>(rule);
    return index < names.size() ? names[index] : std::string_view{};
}
void validate_diff_mask_rules(const DiffMaskRules& rules)
{
    for (std::size_t i = 0; i < diff_mask_rule_count; ++i)
        if (rules.confirmed_large[i] && !rules.enabled[i])
            throw ValidationError("PE mask rules: large-range acknowledgment requires an enabled rule");
}
} // namespace diffzilla
