#pragma once

#include "diffzilla/diff.hpp"

#include <span>
#include <string>
#include <string_view>

namespace diffzilla::diff
{
struct UnifiedDiffOptions {
    std::string_view target_label = "original", base_label = "rebuilt";
    std::size_t context = 3;
    // Rows whose masked change is equal are context; false uses the raw change.
    bool effective = true;
    // Rows the comparison counted; more than rows.size() notes the truncation.
    std::size_t row_count = 0;
};
// Comparison rows as a unified diff, for issues and chat. Row equality comes
// from the comparison, not from the text, so a moved but equal instruction is
// context. Lines carry no offsets; each hunk header names the target offset.
// The notes of the rows come first, also those of equal rows.
std::string unified_diff(std::span<const Row> rows, const UnifiedDiffOptions& options = {});
} // namespace diffzilla::diff
