#pragma once
#include "diff_measured_progress.hpp"
#include "json.hpp"
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace diffzilla::diff {
// Per-symbol score changes between two saved-project native reports
// (diffzilla.diff-report schemas 2 and 3) of the same project and original image, such as
// the reports written before and after a build. Symbols pair by report entry ID.
enum class ScoreChange { NewlyExact, LostExact, Improved, Regressed, Added, Removed };
std::string_view score_change_name(ScoreChange) noexcept;
struct ScoreDelta {
    ScoreChange change = ScoreChange::Improved;
    std::string id, unit_id, name, before_state, after_state;
    std::optional<double> before_strict, after_strict, before_code_only, after_code_only;
};
struct ScoreDeltas {
    // Report identities that differ although the reports pair: changed criteria,
    // mapping or scope make some deltas reflect more than the build.
    std::vector<std::string> context_changes;
    std::size_t newly_exact = 0, lost_exact = 0, improved = 0, regressed = 0, added = 0, removed = 0,
                unchanged = 0, row_count = 0;
    std::vector<ScoreDelta> rows; // canonical change order, then entry ID; bounded by row_limit
    bool rows_complete() const noexcept { return rows.size() == row_count; }
};
// The worst report entry of each project symbol ID: aliases, folded copies and
// units each have their own entry. A missing score is worse than any score. The
// state is "exact" only when every entry is exact, else the worst inexact entry's.
struct SymbolScore {
    std::optional<double> strict, code_only;
    std::string state;
    std::size_t entries = 0;
};
std::map<std::string, SymbolScore> symbol_scores(const nlohmann::json& report);
struct Result;
std::string difference_summary(const Result&);

// Unit progress per module from a report's unit rows: plain sums of logical
// symbol and unit counts, so no score is averaged across units.
struct ModuleProgress {
    std::size_t units = 0, complete_units = 0, symbols = 0, matched_symbols = 0;
};
std::map<std::string, ModuleProgress> module_progress(const nlohmann::json& report);
// One report unit row for an overview. Code percent is weighted by target code
// bytes; data percent by target plus base-only data bytes (plan 7.2). States:
// library, not-built (no object was read), matched, incomplete or differs.
void add_measured_row(MeasuredProgress&, const nlohmann::json& row);
nlohmann::json measured_json(const MeasuredProgress&);
std::string measured_text(const MeasuredProgress&);
// Writes `measured` into a saved-project report and each of its unit rows, and returns the
// total, which leaves out library units as decompilation progress does.
MeasuredProgress add_measured_progress(nlohmann::json& report);
struct UnitOverview {
    std::string id, name, module_id, state, object_path;
    // How the bytes got here, when that wasn't an object. Such a unit isn't waiting to be built.
    std::string origin;
    // Where the unit starts in the original: its first mapped code, or any mapped symbol if it has no code.
    std::optional<std::uint32_t> first_rva;
    MeasuredProgress measured;
    std::optional<double> strict, code, data;
    std::uint64_t code_bytes = 0, data_bytes = 0;
    std::size_t symbols = 0, matched_symbols = 0, diagnostics = 0;
};
std::vector<UnitOverview> unit_overview(const nlohmann::json& report);
// Refuses reports of other schemas, modes, projects or original images.
ScoreDeltas score_deltas(const nlohmann::json& previous, const nlohmann::json& current, std::size_t row_limit = 8192);
} // namespace diffzilla::diff
