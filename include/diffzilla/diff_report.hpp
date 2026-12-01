#pragma once
#include "diffzilla/diff.hpp"
#include <array>
#include <limits>
#include <map>

namespace diffzilla::diff {
inline constexpr unsigned unit_report_version = 5;
enum class ReportKind { Code, Data, Padding };
enum class ReportDisposition { Included, Ignored, Library, View, Optional };
// Omitted: a replicated member an adopted Single policy leaves out of this unit. Its bytes stay in the unit's
// total, in their own count, and are neither matched nor charged to the score.
// DiscardedDuplicate: a rebuilt copy of a COMDAT whose name the mapping gives to another module (Model B, B48).
// NotInOriginal: a rebuilt definition a diff/own.csv mark says the original never had. Both stay listed, in their
// own count with their bytes, and are neither a finding nor part of the denominator.
enum class ReportState { Exact, ValueDiff, RelocationDiff, SizeDiff, ExtentUnconfirmed, PlacementOnly, Incomplete, TargetOnly, BaseOnly, PaddingOnly, Omitted, BytesMatch, DiscardedDuplicate, NotInOriginal };
std::string_view report_state_name(ReportState);
struct ReportRange {
    std::uint64_t start=0,size=0;
    bool operator==(const ReportRange&)const=default;
};
// Measurements are captured values, not mutation/export capabilities. Coordinate
// spaces identify the original image, a virtual data tail, or an object section.
// All original-image ranges must share a space even across units and aliases.
struct ReportSample {
    StableId id,unit,module,section,owner;
    ReportKind kind=ReportKind::Code;
    ReportDisposition disposition=ReportDisposition::Included;
    ReportState state=ReportState::Incomplete;
    bool count_symbol=true,analysis_complete=false,extent_confirmed=false,placement_matches=false;
    std::optional<double> strict_percent,code_only_percent;
    // Scores above describe the complete symbol. Data with a base-only tail
    // supplies target densities separately so that the tail is charged once.
    std::optional<double> target_strict_percent,target_code_only_percent;
    std::uint64_t target_bytes=0,base_bytes=0;
    std::string target_space,base_only_space;
    std::vector<ReportRange> target_ranges,base_only_ranges;
    bool probable_padding=false,ignore_padding_findings=false;
};
// The conditions an exact scope must meet that this one fails, each in words with its values: "analysis
// incomplete", "strict is 97.5, not 100", "target_bytes 10 and base_bytes 12 differ", and so on. Empty when the
// scope is not marked exact or meets them all.
std::vector<std::string> unproven_exact_conditions(const ReportSample&);
// The state the documented order gives a scope whose exact mark failed: incomplete, extent-unconfirmed,
// size-diff, value-diff, then placement-only.
ReportState unproven_exact_state(const ReportSample&);
struct ReportCategory {
    std::uint64_t target_bytes=0,base_only_bytes=0,matched_bytes=0,omitted_bytes=0;
    long double strict_weight=0,code_only_weight=0;
};
struct ReportTotals {
    ReportCategory code,data;
    std::uint64_t padding_bytes=0,probable_padding_bytes=0,conflicting_bytes=0,denominator=0;
    // Rebuilt bytes of discarded COMDAT copies and of rows marked not in the original; never in the denominator.
    std::uint64_t discarded_duplicate_bytes=0,not_in_original_bytes=0;
    std::size_t included_scopes=0,symbols=0,matched_symbols=0,zero_size_symbols=0;
    std::array<std::size_t,14> states{};
    std::array<std::size_t,5> dispositions{};
    std::array<std::size_t,5> buckets{}; // 100, >=90, >=50, <50, missing/unknown
    std::optional<double> strict_percent,code_only_percent;
    bool analysis_complete=false,extent_confirmed=false,fully_matched=false;
    // Included scopes that differ, are placed elsewhere, are unfinished or have no counterpart, plus conflicting
    // bytes: anything here makes diff exit 3. An unconfirmed extent that otherwise matches is not one.
    std::size_t findings=0;
};
struct ReportLimits {
    // A project's report is as large as the project. Tests lower these to reach the refusals.
    std::size_t samples=std::numeric_limits<std::size_t>::max(),ranges=std::numeric_limits<std::size_t>::max();
    std::size_t retained_bytes=std::numeric_limits<std::size_t>::max();
};
// Fuzzy weights use the worst complete contributor at every shared byte.
// Unanalyzed/missing scopes carry zero weight; uncertain extents cannot count
// as fully matched. Data base-only bytes enter the denominator; code extras
// remain explicit findings without adding a target code weight. A scope marked
// exact that fails unproven_exact_conditions is refused with its unit, its ID and
// the conditions; report writers change its state first.
ReportTotals aggregate_report(std::span<const ReportSample>,ReportLimits={},const NativeTaskControl* =nullptr);
// Exclusions are absolute ranges in the corresponding captured sample spaces.
// Densities describe only remaining target bytes; data tails retain zero weight.
struct ReportMaskSample {
    StableId unit,id;
    std::vector<ReportRange> target_exclusions,base_only_exclusions;
    std::optional<double> target_strict_percent,target_code_only_percent;
};
struct MaskedReportTotals {
    ReportTotals raw,effective;
    std::uint64_t target_excluded_bytes=0,base_only_excluded_bytes=0;
    std::uint64_t scoped_target_excluded_bytes=0,scoped_base_only_excluded_bytes=0;
    // Removing target coverage can expose existing base coverage in the same
    // domain. Such bytes were not removed; target/base precedence still holds.
    std::uint64_t base_only_uncovered_bytes=0;
};
// Raw logical states/counts remain raw in both totals. Effective byte weights
// and coverage omit exclusions; masks never establish a new exact scope or
// repair an invalid/missing input, extent, placement or ownership conflict.
MaskedReportTotals aggregate_masked_report(std::span<const ReportSample>,std::span<const ReportMaskSample>,
    ReportLimits={},const NativeTaskControl* =nullptr);
} // namespace diffzilla::diff
