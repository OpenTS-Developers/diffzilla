#include "diff_score_deltas.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/diff_report.hpp"
#include "diffzilla/model.hpp"

#include <algorithm>
#include <map>

namespace diffzilla::diff {
namespace {
using Json = nlohmann::json;
void need(bool value, const char* message)
{
    if (!value) throw ValidationError(message);
}
std::optional<double> score(const Json& row, const char* field)
{
    const auto value = row.find(field);
    if (value == row.end() || value->is_null()) return std::nullopt;
    need(value->is_number(), "native report score is not a number");
    return value->get<double>();
}
std::string text(const Json& row, const char* field)
{
    const auto value = row.find(field);
    return value != row.end() && value->is_string() ? value->get<std::string>() : std::string{};
}
std::map<std::string, const Json*> symbols(const Json& report)
{
    need(report.is_object() && report.value("schema", std::string{}) == "diffzilla.diff-report"
             && (report.value("schema_version", 0) == 2 || report.value("schema_version", 0) == 3 ||
                 report.value("schema_version", 0) == 4 || report.value("schema_version", 0) == unit_report_version)
             && report.value("source", std::string{}) == "saved",
         "score deltas need saved-project native reports (diffzilla.diff-report schemas 2, 3, 4 and 5)");
    const auto rows = report.find("symbols");
    need(rows != report.end() && rows->is_array(), "native report has no symbol rows");
    // Entry IDs are unique within a unit. A base-only entry's ID is a rebuilt symbol
    // index that moves when the object changes, so it pairs by rebuilt name, with an
    // occurrence number for repeated names.
    std::map<std::string, const Json*> out;
    std::map<std::string, std::size_t> occurrences;
    for (const auto& row : *rows) {
        need(row.is_object() && row.contains("id") && row.at("id").is_string(), "native report symbol row has no ID");
        auto id = row.at("id").get<std::string>();
        if (id.starts_with("base:")) {
            id = "base-name:" + text(row, "name");
            if (const auto n = occurrences[text(row, "unit_id") + '\x1f' + id]++) id += '#' + std::to_string(n);
        }
        need(out.emplace(text(row, "unit_id") + '\x1f' + id, &row).second, "native report repeats a symbol row ID");
    }
    return out;
}
const Json& at(const Json& report, std::initializer_list<const char*> path)
{
    static const Json missing;
    const Json* value = &report;
    for (const auto* key : path) {
        if (!value->is_object() || !value->contains(key)) return missing;
        value = &value->at(key);
    }
    return *value;
}
// A missing score sorts below every score, so a row that gains one improves.
int compare(const std::optional<double>& a, const std::optional<double>& b)
{
    if (a == b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    return *a < *b ? -1 : 1;
}
} // namespace

std::string_view score_change_name(ScoreChange change) noexcept
{
    switch (change) {
    case ScoreChange::NewlyExact: return "newly-exact";
    case ScoreChange::LostExact: return "lost-exact";
    case ScoreChange::Improved: return "improved";
    case ScoreChange::Regressed: return "regressed";
    case ScoreChange::Added: return "added";
    case ScoreChange::Removed: return "removed";
    }
    return "unknown";
}

std::map<std::string, SymbolScore> symbol_scores(const Json& report)
{
    struct Worst {
        SymbolScore score;
        std::optional<double> inexact_strict, inexact_code_only;
        bool inexact = false;
    };
    const auto worse = [](const std::optional<double>& a, const std::optional<double>& b, const std::optional<double>& c,
                          const std::optional<double>& d) {
        const auto order = compare(a, c);
        return order < 0 || (!order && compare(b, d) < 0);
    };
    std::map<std::string, Worst> worst;
    for (const auto& [id, row] : symbols(report)) {
        const auto symbol = text(*row, "symbol_id");
        if (symbol.empty()) continue;
        auto& w = worst[symbol];
        const auto strict = score(*row, "strict_percent"), code_only = score(*row, "code_only_percent");
        const auto state = text(*row, "state");
        if (!w.score.entries++ || worse(strict, code_only, w.score.strict, w.score.code_only)) {
            w.score.strict = strict;
            w.score.code_only = code_only;
        }
        if (state == "exact") {
            if (!w.inexact) w.score.state = state;
        } else if (!w.inexact || worse(strict, code_only, w.inexact_strict, w.inexact_code_only)) {
            w.inexact = true;
            w.inexact_strict = strict;
            w.inexact_code_only = code_only;
            w.score.state = state;
        }
    }
    std::map<std::string, SymbolScore> out;
    for (auto& [symbol, w] : worst) out.emplace(symbol, std::move(w.score));
    return out;
}

std::map<std::string, ModuleProgress> module_progress(const Json& report)
{
    (void)symbols(report);
    const auto rows = report.find("units");
    need(rows != report.end() && rows->is_array(), "native report has no unit rows");
    const auto count = [](const Json& summary, const char* field) {
        const auto value = summary.find(field);
        need(value != summary.end() && value->is_number_unsigned(), "native report unit summary has no symbol counts");
        return value->get<std::size_t>();
    };
    std::map<std::string, ModuleProgress> out;
    for (const auto& row : *rows) {
        need(row.is_object() && row.contains("summary") && row.at("summary").is_object(),
             "native report unit row has no summary");
        auto& progress = out[text(row, "module_id")];
        ++progress.units;
        progress.complete_units += row.value("comparison_complete", false) ? 1 : 0;
        // Owner progress counts generated symbols with their owner; reports
        // without it fall back to the logical-symbol counts.
        if (const auto owner = row.find("progress"); owner != row.end() && owner->is_object()) {
            progress.symbols += count(*owner, "symbols");
            progress.matched_symbols += count(*owner, "fully_matched_symbols");
        } else {
            progress.symbols += count(row.at("summary"), "logical_symbols");
            progress.matched_symbols += count(row.at("summary"), "fully_matched_logical_symbols");
        }
    }
    return out;
}

std::string difference_summary(const Result& result)
{
    const auto& value = scored_result(result);
    if (!value.complete) return "Comparison unfinished";
    if (!value.placement_matches) return "Section differs";
    const auto total = value.name_differences + value.instruction_differences;
    if (total) {
        auto text = std::to_string(total) + (total == 1 ? " difference: " : " differences: ");
        if (value.name_differences)
            text += std::to_string(value.name_differences) + (value.name_differences == 1 ? " name" : " names");
        if (value.instruction_differences) {
            if (value.name_differences) text += ", ";
            text += std::to_string(value.instruction_differences) + (value.instruction_differences == 1 ? " instruction" : " instructions");
        }
        return text;
    }
    if (value.data_statistics) {
        const auto bytes = value.scored_data ? value.scored_data->compared_bytes : value.compared_bytes;
        const auto equal = value.scored_data ? value.scored_data->equal_bytes
            : value.data_statistics->equal_value_bytes + value.data_statistics->equal_relocation_bytes + value.data_statistics->equal_reserved_bytes;
        if (bytes > equal) return std::to_string(bytes - equal) + (bytes - equal == 1 ? " byte differs" : " bytes differ");
    }
    if (value.strict_percent < 100) return "Data differs";
    if (value.bytes_match_size_unknown) return "Bytes match (size unknown)";
    if (!value.extent_confirmed) return "Size unconfirmed";
    return "Exact";
}

void add_measured_row(MeasuredProgress& progress, const Json& row)
{
    const auto text_of = [&](const char* field) {
        const auto value = row.find(field);
        return value != row.end() && value->is_string() ? value->get<std::string>() : std::string{};
    };
    if (text_of("kind") != "code") return;
    if (const auto counted = row.find("count_symbol"); counted != row.end() && counted->is_boolean() && !counted->get<bool>()) return;
    if (const auto disposition = text_of("disposition"); !disposition.empty() && disposition != "included") return;
    // Rebuilt definitions with no original counterpart are not progress on the original.
    const auto state = text_of("state");
    // Neither is an omitted replicated member: by design it has no rebuilt counterpart.
    if (state == "base-only" || state == "unpaired" || state == "omitted") return;
    const auto number = [&](const char* field) -> std::optional<double> {
        const auto value = row.find(field);
        return value != row.end() && value->is_number() ? std::optional{value->get<double>()} : std::nullopt;
    };
    // A function the rebuilt object doesn't define has no score to measure, and is plainly not done.
    const auto score = state == "target-only" ? std::optional{0.0} : number("strict_percent");
    const auto bytes = number("target_bytes");
    if (!score || !bytes || *bytes <= 0) {
        ++progress.unscored;
        return;
    }
    progress.code_bytes += static_cast<std::uint64_t>(*bytes);
    progress.matched_bytes += *score * *bytes / 100;
    if (*score >= 100 && (state == "matched" || state == "exact")) progress.exact_bytes += static_cast<std::uint64_t>(*bytes);
    // A cleanup links paired is code the compiler wrote, and isn't one of the functions to do.
    if (text_of("pairing_rule") == "link") return;
    ++progress.functions;
    progress.functions_full += *score >= 100;
    if (state == "matched" || state == "exact") ++progress.confirmed;
    else if (state == "bytes-match") ++progress.bytes_match;
    else if (state == "extent-unconfirmed" || state == "incomplete") ++progress.not_settled;
    else ++progress.differing;
}
Json measured_json(const MeasuredProgress& progress)
{
    const auto percent = [](const std::optional<double>& value) { return value ? Json(*value) : Json(nullptr); };
    return {{"match_percent", percent(progress.match_percent())},
            {"exact_code_percent", percent(progress.exact_percent())},
            {"code_bytes", progress.code_bytes},
            {"exact_code_bytes", progress.exact_bytes},
            {"functions", progress.functions},
            {"functions_at_100", progress.functions_full},
            {"confirmed", progress.confirmed},
            {"functions_exact", progress.confirmed},
            {"not_settled", progress.not_settled},
            {"bytes_match", progress.bytes_match},
            {"differing", progress.differing},
            {"unscored", progress.unscored}};
}
std::string measured_text(const MeasuredProgress& progress)
{
    const auto percent = [](const std::optional<double>& value) { return value ? format_percent(*value) + "%" : std::string("n/a"); };
    auto text = "Code " + percent(progress.match_percent()) + "; exact " + percent(progress.exact_percent()) + "; "
        + std::to_string(progress.functions_full) + " of " + std::to_string(progress.functions) + " functions; "
        + std::to_string(progress.confirmed) + " confirmed; " + std::to_string(progress.not_settled) + " not settled";
    if (progress.bytes_match) text += "; " + std::to_string(progress.bytes_match) + " bytes match (size unknown)";
    if (progress.differing) text += "; " + std::to_string(progress.differing) + " differing";
    if (progress.unscored) text += "; " + std::to_string(progress.unscored) + " with no score";
    return text;
}
namespace {
std::map<std::string, MeasuredProgress> measured_by_unit(const Json& report)
{
    std::map<std::string, MeasuredProgress> units;
    if (const auto rows = report.find("symbols"); rows != report.end() && rows->is_array())
        for (const auto& row : *rows)
            if (row.is_object() && row.contains("unit_id") && row.at("unit_id").is_string())
                add_measured_row(units[row.at("unit_id").get<std::string>()], row);
    return units;
}
}
MeasuredProgress add_measured_progress(Json& report)
{
    const auto units = measured_by_unit(report);
    MeasuredProgress total;
    if (const auto rows = report.find("units"); rows != report.end() && rows->is_array())
        for (auto& row : *rows)
            if (row.is_object() && row.contains("id") && row.at("id").is_string()) {
                const auto unit = units.find(row.at("id").get<std::string>());
                const auto measured = unit == units.end() ? MeasuredProgress{} : unit->second;
                row["measured"] = measured_json(measured);
                if (!row.contains("library") || row.at("library").is_null()) total += measured;
            }
    report["measured"] = measured_json(total);
    return total;
}

std::vector<UnitOverview> unit_overview(const Json& report)
{
    (void)symbols(report);
    const auto measured = measured_by_unit(report);
    struct FirstAddress { std::optional<std::uint32_t> code, any; };
    std::map<std::string, FirstAddress> first;
    if (const auto all = report.find("symbols"); all != report.end() && all->is_array())
        for (const auto& row : *all) {
            if (!row.is_object() || !row.contains("unit_id") || !row.at("unit_id").is_string()) continue;
            const auto rva = row.find("target_rva");
            if (rva == row.end() || !rva->is_number_unsigned()) continue;
            const auto value = rva->get<std::uint32_t>();
            auto& address = first[row.at("unit_id").get<std::string>()];
            if (!address.any || value < *address.any) address.any = value;
            if (row.value("kind", std::string{}) == "code" && (!address.code || value < *address.code)) address.code = value;
        }
    const auto rows = report.find("units");
    need(rows != report.end() && rows->is_array(), "native report has no unit rows");
    const auto number = [](const Json& object, const char* field) -> const Json& {
        const auto value = object.find(field);
        need(value != object.end() && value->is_number(), "native report unit summary is incomplete");
        return *value;
    };
    std::vector<UnitOverview> out;
    for (const auto& row : *rows) {
        need(row.is_object() && row.contains("summary") && row.at("summary").is_object(),
             "native report unit row has no summary");
        const auto& summary = row.at("summary");
        need(summary.contains("code") && summary.at("code").is_object() && summary.contains("data")
                 && summary.at("data").is_object(),
             "native report unit summary is incomplete");
        const auto& code = summary.at("code");
        const auto& data = summary.at("data");
        UnitOverview u;
        u.id = text(row, "id");
        u.name = text(row, "name");
        u.module_id = text(row, "module_id");
        if (const auto path = row.find("object_path"); path != row.end() && path->is_string()) u.object_path = path->get<std::string>();
        if (const auto found = first.find(u.id); found != first.end()) u.first_rva = found->second.code ? found->second.code : found->second.any;
        if (const auto found = measured.find(u.id); found != measured.end()) u.measured = found->second;
        u.strict = score(summary, "strict_percent");
        u.code_bytes = number(code, "target_bytes").get<std::uint64_t>();
        u.data_bytes = number(data, "target_bytes").get<std::uint64_t>();
        const auto data_denominator = u.data_bytes + number(data, "base_only_bytes").get<std::uint64_t>();
        if (u.code_bytes) u.code = 100 * number(code, "strict_weight").get<double>() / static_cast<double>(u.code_bytes);
        if (data_denominator)
            u.data = 100 * number(data, "strict_weight").get<double>() / static_cast<double>(data_denominator);
        if (const auto owner = row.find("progress"); owner != row.end() && owner->is_object()) {
            u.symbols = number(*owner, "symbols").get<std::size_t>();
            u.matched_symbols = number(*owner, "fully_matched_symbols").get<std::size_t>();
        } else {
            u.symbols = number(summary, "logical_symbols").get<std::size_t>();
            u.matched_symbols = number(summary, "fully_matched_logical_symbols").get<std::size_t>();
        }
        u.diagnostics = row.contains("diagnostics") && row.at("diagnostics").is_array() ? row.at("diagnostics").size() : 0;
        const bool library = row.contains("library") && !row.at("library").is_null();
        const bool built = row.contains("object_sha256") && row.at("object_sha256").is_string();
        if (const auto origin = row.find("origin"); origin != row.end() && origin->is_string()) u.origin = origin->get<std::string>();
        u.state = library                                   ? "library"
                  : !built && !u.origin.empty()             ? u.origin
                  : !built                                  ? "not-built"
                  : row.value("comparison_complete", false) ? "matched"
                  : !summary.value("analysis_complete", false) ? "incomplete"
                                                               : "differs";
        out.push_back(std::move(u));
    }
    return out;
}

ScoreDeltas score_deltas(const Json& previous, const Json& current, std::size_t row_limit)
{
    need(row_limit <= 100000, "score delta row limit exceeds 100000");
    const auto before = symbols(previous), after = symbols(current);
    need(previous.value("mode", std::string{}) == current.value("mode", std::string{}),
         "score deltas need reports of the same mode");
    need(at(previous, {"project", "id"}) == at(current, {"project", "id"}), "score deltas need reports of one project");
    need(at(previous, {"image", "sha256"}) == at(current, {"image", "sha256"}),
         "score deltas need reports of one original image");
    ScoreDeltas out;
    const auto context = [&](const char* name, std::initializer_list<const char*> path) {
        if (at(previous, path) != at(current, path)) out.context_changes.emplace_back(name);
    };
    context("mapping", {"project", "mapping_digest"});
    context("criteria", {"settings_sha256"});
    context("scope", {"scope"});
    context("toolchain", {"project", "toolchain"});
    std::vector<ScoreDelta> rows;
    const auto add = [&](ScoreChange change, const std::string& id, const Json* a, const Json* b) {
        ScoreDelta d;
        d.change = change;
        (void)id;
        const auto& source = b ? *b : *a;
        d.id = text(source, "id");
        d.unit_id = text(source, "unit_id");
        d.name = text(source, "name");
        if (a) {
            d.before_state = text(*a, "state");
            d.before_strict = score(*a, "strict_percent");
            d.before_code_only = score(*a, "code_only_percent");
        }
        if (b) {
            d.after_state = text(*b, "state");
            d.after_strict = score(*b, "strict_percent");
            d.after_code_only = score(*b, "code_only_percent");
        }
        ++(change == ScoreChange::NewlyExact  ? out.newly_exact
           : change == ScoreChange::LostExact ? out.lost_exact
           : change == ScoreChange::Improved  ? out.improved
           : change == ScoreChange::Regressed ? out.regressed
           : change == ScoreChange::Added     ? out.added
                                              : out.removed);
        rows.push_back(std::move(d));
    };
    for (const auto& [id, a] : before) {
        const auto found = after.find(id);
        if (found == after.end()) {
            add(ScoreChange::Removed, id, a, nullptr);
            continue;
        }
        const auto* b = found->second;
        const bool was = text(*a, "state") == "exact", is = text(*b, "state") == "exact";
        auto order = compare(score(*a, "strict_percent"), score(*b, "strict_percent"));
        if (!order) order = compare(score(*a, "code_only_percent"), score(*b, "code_only_percent"));
        if (!was && is) add(ScoreChange::NewlyExact, id, a, b);
        else if (was && !is) add(ScoreChange::LostExact, id, a, b);
        else if (order < 0) add(ScoreChange::Improved, id, a, b);
        else if (order > 0) add(ScoreChange::Regressed, id, a, b);
        else ++out.unchanged;
    }
    for (const auto& [id, b] : after)
        if (!before.contains(id)) add(ScoreChange::Added, id, nullptr, b);
    std::ranges::stable_sort(rows, {}, [](const ScoreDelta& d) { return static_cast<int>(d.change); });
    out.row_count = rows.size();
    if (rows.size() > row_limit) rows.resize(row_limit);
    out.rows = std::move(rows);
    return out;
}
} // namespace diffzilla::diff
