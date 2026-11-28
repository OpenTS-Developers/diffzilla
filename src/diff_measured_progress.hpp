#pragma once
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>

namespace diffzilla::diff {
// Size-weighted code progress. Exact bytes belong only to confirmed functions.
// Image mode includes all named program functions; the unit report retains its
// measured scope and keeps unscored functions beside it.
struct MeasuredProgress {
    std::uint64_t code_bytes = 0, exact_bytes = 0;
    double matched_bytes = 0;
    std::size_t functions = 0, functions_full = 0, confirmed = 0, not_settled = 0, bytes_match = 0, differing = 0, unscored = 0;
    MeasuredProgress& operator+=(const MeasuredProgress& other) noexcept
    {
        code_bytes += other.code_bytes;
        exact_bytes += other.exact_bytes;
        matched_bytes += other.matched_bytes;
        functions += other.functions;
        functions_full += other.functions_full;
        confirmed += other.confirmed;
        not_settled += other.not_settled;
        bytes_match += other.bytes_match;
        differing += other.differing;
        unscored += other.unscored;
        return *this;
    }
    std::optional<double> match_percent() const noexcept
    {
        if (!code_bytes) return std::nullopt;
        return std::min(100.0, 100 * matched_bytes / static_cast<double>(code_bytes));
    }
    std::optional<double> exact_percent() const noexcept
    {
        if (!code_bytes) return std::nullopt;
        return 100 * static_cast<double>(exact_bytes) / static_cast<double>(code_bytes);
    }
};
} // namespace diffzilla::diff
