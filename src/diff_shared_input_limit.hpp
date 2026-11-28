#pragma once

#include <string_view>

// These diagnostics can reach the per-object report cache as text, including
// after an exception was converted to a diagnostic by an input reader. Every
// producer appends this phrase and the cache looks for it: a unit refused by a
// limit that earlier inputs also drew from is not stored.
#define DIFFZILLA_SHARED_INPUT_LIMIT "; the limit is shared by all inputs"

namespace diffzilla::diff {
inline constexpr std::string_view shared_input_limit_marker = DIFFZILLA_SHARED_INPUT_LIMIT;
}
