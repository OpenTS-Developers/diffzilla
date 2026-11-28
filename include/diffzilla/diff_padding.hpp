#pragma once
#include "diffzilla/diff_masks.hpp"
#include "diffzilla/task.hpp"
#include <optional>
#include <string>
#include <vector>

namespace diffzilla::diff
{
struct SymbolInput;
enum class PaddingPolicy { Ignore, Report, Objdiff };
std::string_view padding_policy_name(PaddingPolicy);
PaddingPolicy parse_padding_policy(std::string_view);

// Observations only. A zero tail is not an established extent or an exclusion.
// Established ranges come from independently declared storage, never no-op bytes.
struct PaddingEvidence {
    std::vector<MaskSpan> established;
    std::uint64_t established_bytes = 0, established_initialized_bytes = 0, established_nonzero_bytes = 0;
    std::optional<MaskSpan> unconfirmed_tail, probable_zero_tail;
    bool unconfirmed_tail_backed = false, unconfirmed_tail_has_fields = false,
         unconfirmed_tail_fields_uncertain = false;
    std::uint64_t unconfirmed_tail_nonzero_bytes = 0;
    bool operator==(const PaddingEvidence&) const = default;
};
struct PaddingAnalysis {
    PaddingEvidence target, base;
    bool paired_data_scope = false;
    bool empty() const noexcept
    {
        return target.established.empty() && base.established.empty() && !target.unconfirmed_tail &&
               !base.unconfirmed_tail;
    }
    bool operator==(const PaddingAnalysis&) const = default;
};
// Bounded by 64 MiB initialized bytes, 100000 fields and 65536 storage ranges
// per side. Both inputs are consumed before the first progress callback. The
// returned geometry survives caller mutation and never alters inputs or scores.
PaddingAnalysis analyze_padding(const SymbolInput&, const SymbolInput&, const NativeTaskControl* = nullptr);
std::string format_padding_analysis(const PaddingAnalysis&);
} // namespace diffzilla::diff
