#pragma once
#include <string_view>

namespace diffzilla::diff
{
// Diagnostics that leave a comparison incomplete for a reason a reader can act on. The writers use
// these texts and readers classify with incomplete_cause, so rewording one cannot break the other.
namespace incomplete_text
{
inline constexpr std::string_view alignment_limit = "Alignment work limit; positional fallback";
inline constexpr std::string_view storage_incomplete =
    "Separate COFF storage analysis is incomplete: ambiguous code, data, bounds or incoming references";
inline constexpr std::string_view storage_range_evidence =
    "Storage-range information must come from the code input itself; declared ranges were not copied between inputs";
inline constexpr std::string_view folded_preview =
    "Physical preview intersects folded storage; unfolded emission routing is not available in this view";
inline constexpr std::string_view object_unavailable = "Rebuilt object is unavailable";
} // namespace incomplete_text

enum class IncompleteCause { Other, AlignmentLimit, StorageIncomplete, StorageRangeEvidence, FoldedPreview, ObjectUnavailable };

inline IncompleteCause incomplete_cause(std::string_view diagnostic) noexcept
{
    using namespace incomplete_text;
    if (diagnostic.starts_with(alignment_limit)) return IncompleteCause::AlignmentLimit;
    if (diagnostic.starts_with(storage_incomplete)) return IncompleteCause::StorageIncomplete;
    if (diagnostic.starts_with(storage_range_evidence)) return IncompleteCause::StorageRangeEvidence;
    if (diagnostic.starts_with(folded_preview)) return IncompleteCause::FoldedPreview;
    if (diagnostic.starts_with(object_unavailable)) return IncompleteCause::ObjectUnavailable;
    return IncompleteCause::Other;
}
} // namespace diffzilla::diff
