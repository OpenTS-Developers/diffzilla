#pragma once

#include <string_view>

namespace diffzilla::diff {
// The report fields used by score changes, candidate locations, and saved verdicts.
inline constexpr std::string_view image_history_header[] = {
    "schema", "schema_version", "image", "project", "settings",
    "unused_decision_history", "last_complete_unused_object_decisions", "unused_object_decisions"
};
inline constexpr std::string_view image_history_symbol[] = {
    "input", "member_identity", "symbol_id", "pairing_rule", "captured_target_rva",
    "name_sha256", "name", "strict_percent", "locate"
};
inline constexpr std::string_view image_history_input[] = {
    "path", "member_identity", "sha256", "stamp", "figures"
};
} // namespace diffzilla::diff
