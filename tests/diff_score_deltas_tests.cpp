#include "diffzilla/diff.hpp"
#include "../src/diff_score_deltas.hpp"
#include "diffzilla/model.hpp"

#include <cmath>
#include <functional>
#include <iostream>
#include "test_case.hpp"

namespace {
using Json = nlohmann::json;
namespace d = diffzilla::diff;
using ::diffzilla::test::require;
void refuses(const std::function<void()>& f)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try { f(); } catch (const diffzilla::ValidationError&) { return; }
    throw std::runtime_error("Unpairable reports were compared");
}
Json symbol(std::string id, std::string state, Json strict, Json code_only = nullptr)
{
    return {{"id", id}, {"unit_id", "unit"}, {"name", "_" + id}, {"state", state},
            {"strict_percent", strict}, {"code_only_percent", code_only.is_null() ? strict : code_only}};
}
Json report(Json symbols)
{
    return {{"schema", "diffzilla.diff-report"}, {"schema_version", 2}, {"source", "saved"}, {"mode", "unit"},
            {"project", {{"id", "project"}, {"mapping_digest", "m1"}, {"toolchain", "msvc6"}}},
            {"image", {{"sha256", "image"}}}, {"settings_sha256", "s1"}, {"scope", {{"all_units", true}}},
            {"symbols", std::move(symbols)}};
}
void tests()
{
    const auto before = report({symbol("a", "value-diff", 80.0), symbol("b", "exact", 100.0),
                                symbol("c", "value-diff", 50.0), symbol("d", "value-diff", 70.0),
                                symbol("e", "incomplete", nullptr), symbol("f", "value-diff", 60.0, 40.0),
                                symbol("g", "value-diff", 10.0), symbol("removed", "exact", 100.0)});
    const auto after = report({symbol("a", "exact", 100.0), symbol("b", "extent-unconfirmed", 100.0),
                               symbol("c", "value-diff", 75.0), symbol("d", "value-diff", 65.0),
                               symbol("e", "value-diff", 5.0), symbol("f", "value-diff", 60.0, 45.0),
                               symbol("g", "value-diff", 10.0), symbol("added", "value-diff", 1.0)});
    auto previous_schema = before; previous_schema["schema_version"] = 2;
    auto current_schema = after; current_schema["schema_version"] = 5;
    require(d::score_deltas(previous_schema, current_schema).lost_exact == 1,
            "Historical reports should still be usable for score deltas");
    previous_schema["schema_version"] = 3;
    require(d::score_deltas(previous_schema, current_schema).lost_exact == 1,
            "Previous bytes-match reports should still be usable for score deltas");
    previous_schema["schema_version"] = 4;
    require(d::score_deltas(previous_schema,current_schema).lost_exact == 1,"Previous figure reports should remain usable for row score deltas");
    const auto deltas = d::score_deltas(before, after);
    require(deltas.newly_exact == 1 && deltas.lost_exact == 1 && deltas.improved == 3 && deltas.regressed == 1
                && deltas.added == 1 && deltas.removed == 1 && deltas.unchanged == 1 && deltas.row_count == 8
                && deltas.rows_complete() && deltas.context_changes.empty(),
            "Score delta counts are wrong");
    // Canonical order: change kind, then entry ID.
    std::vector<std::string> order;
    for (const auto& row : deltas.rows) order.push_back(row.id);
    require(order == std::vector<std::string>{"a", "b", "c", "e", "f", "d", "added", "removed"},
            "Score delta rows are not in canonical order");
    require(deltas.rows[3].change == d::ScoreChange::Improved && !deltas.rows[3].before_strict
                && deltas.rows[3].after_strict == 5.0,
            "A newly scored symbol did not improve");
    require(deltas.rows[4].before_code_only == 40.0 && deltas.rows[4].after_code_only == 45.0,
            "An equal strict score did not fall back to the code-only score");
    require(deltas.rows[7].change == d::ScoreChange::Removed && deltas.rows[7].before_state == "exact"
                && deltas.rows[7].after_state.empty(),
            "A removed symbol lost its previous state");
    const auto bounded = d::score_deltas(before, after, 2);
    require(bounded.rows.size() == 2 && bounded.row_count == 8 && !bounded.rows_complete() && bounded.improved == 3,
            "A row limit changed the counts");
    require(d::score_deltas(before, before).unchanged == 8 && d::score_deltas(before, before).rows.empty(),
            "Identical reports reported changes");

    auto changed = after;
    changed["settings_sha256"] = "s2";
    changed["project"]["mapping_digest"] = "m2";
    require(d::score_deltas(before, changed).context_changes == std::vector<std::string>{"mapping", "criteria"},
            "Changed report context was not reported");
    auto other = after;
    other["image"]["sha256"] = "other";
    refuses([&] { d::score_deltas(before, other); });
    other = after;
    other["project"]["id"] = "other";
    refuses([&] { d::score_deltas(before, other); });
    other = after;
    other["mode"] = "linked";
    refuses([&] { d::score_deltas(before, other); });
    other = after;
    other["schema_version"] = 1;
    refuses([&] { d::score_deltas(before, other); });
    other = after;
    other["source"] = "package";
    refuses([&] { d::score_deltas(before, other); });
    other = after;
    other["symbols"].push_back(symbol("a", "exact", 100.0));
    refuses([&] { d::score_deltas(before, other); });
    other = after;
    other["symbols"][0]["strict_percent"] = "100";
    refuses([&] { d::score_deltas(before, other); });
    refuses([&] { d::score_deltas(before, after, 100001); });
    require(d::score_change_name(d::ScoreChange::NewlyExact) == "newly-exact", "Change names changed");

    // Entry IDs repeat across units, and base-only entries pair by rebuilt name
    // because their symbol index moves between builds.
    const auto base = [](std::string unit, std::string id, std::string name, std::string state, double strict) {
        auto row = symbol(id, state, strict);
        row["unit_id"] = unit;
        row["name"] = name;
        return row;
    };
    const auto units_before = report({base("u1", "base:5", "??_C@hello", "base-only", 0.0),
                                      base("u2", "base:5", "??_C@world", "base-only", 0.0),
                                      base("u2", "base:9", "??_C@world", "base-only", 0.0)});
    const auto units_after = report({base("u1", "base:7", "??_C@hello", "base-only", 0.0),
                                     base("u2", "base:3", "??_C@world", "base-only", 0.0),
                                     base("u2", "base:4", "??_C@world", "base-only", 0.0)});
    const auto renumbered = d::score_deltas(units_before, units_after);
    require(renumbered.unchanged == 3 && renumbered.rows.empty(), "Renumbered base-only entries did not pair");
    auto grown = units_after;
    grown["symbols"].push_back(base("u2", "base:8", "??_C@world", "base-only", 0.0));
    const auto added = d::score_deltas(units_before, grown);
    require(added.added == 1 && added.rows[0].id == "base:8" && added.rows[0].unit_id == "u2",
            "A repeated base-only name did not add one entry");

    // Each project symbol keeps its worst entry; entries without a symbol ID are skipped.
    auto aliased = symbol("one", "exact", 100.0);
    aliased["symbol_id"] = "s";
    auto copy = symbol("two", "value-diff", 90.0);
    copy["symbol_id"] = "s";
    auto third = symbol("three", "extent-unconfirmed", 100.0);
    third["symbol_id"] = "s";
    auto alone = symbol("four", "exact", 100.0);
    alone["symbol_id"] = "t";
    const auto scores = d::symbol_scores(report({aliased, copy, third, alone, symbol("five", "exact", 100.0)}));
    require(scores.size() == 2 && scores.at("s").entries == 3 && scores.at("s").strict == 90.0
                && scores.at("s").state == "value-diff" && scores.at("t").state == "exact"
                && scores.at("t").strict == 100.0,
            "Symbol scores did not keep the worst entry");

    auto units = report(Json::array());
    const auto unit = [](std::string module, bool complete, std::size_t symbols, std::size_t matched) {
        return Json{{"id", module + "-unit"}, {"module_id", module}, {"comparison_complete", complete},
                    {"summary", {{"logical_symbols", symbols}, {"fully_matched_logical_symbols", matched}}}};
    };
    units["units"] = Json::array({unit("m", true, 3, 3), unit("m", false, 5, 1), unit("n", false, 2, 0)});
    const auto progress = d::module_progress(units);
    require(progress.size() == 2 && progress.at("m").units == 2 && progress.at("m").complete_units == 1
                && progress.at("m").symbols == 8 && progress.at("m").matched_symbols == 4
                && progress.at("n").matched_symbols == 0,
            "Module progress sums are wrong");
    // Owner progress, which counts generated symbols with their owner, wins.
    auto owned = units;
    owned["units"][1]["progress"] = {{"symbols", 4u}, {"fully_matched_symbols", 0u}, {"generated_with_owner", 1u}};
    const auto folded = d::module_progress(owned);
    require(folded.at("m").symbols == 7 && folded.at("m").matched_symbols == 3,
            "Module progress ignored owner progress");
    const auto category = [](double target, double base_only, double weight) {
        return Json{{"target_bytes", target}, {"base_only_bytes", base_only}, {"strict_weight", weight}};
    };
    for (auto& row : units["units"]) {
        row["summary"]["code"] = category(10, 0, 5);
        row["summary"]["data"] = category(6, 2, 4);
        row["summary"]["strict_percent"] = 56.25;
        row["summary"]["analysis_complete"] = true;
        row["object_sha256"] = "object";
    }
    units["units"][1]["comparison_complete"] = false;
    units["units"][2]["object_sha256"] = nullptr;
    units["units"][2]["summary"]["data"] = category(0, 0, 0);
    const auto overview = d::unit_overview(units);
    require(overview.size() == 3 && overview[0].state == "matched" && overview[1].state == "differs"
                && overview[2].state == "not-built" && overview[0].code == 50.0 && overview[0].data == 50.0
                && !overview[2].data && overview[0].symbols == 3 && overview[0].matched_symbols == 3
                && overview[0].strict == 56.25,
            "Unit overview rows are wrong");
    units["units"][2]["origin"] = "linker";
    require(d::unit_overview(units)[2].state == "linker" && d::unit_overview(units)[2].origin == "linker",
            "A unit no object made still reads as waiting to be built");
    units["units"][2].erase("origin");
    units["units"][0]["library"] = {{"archive", "lib.lib"}};
    units["units"][1]["summary"]["analysis_complete"] = false;
    require(d::unit_overview(units)[0].state == "library" && d::unit_overview(units)[1].state == "incomplete",
            "Unit overview states are wrong");
    units["units"][0]["summary"].erase("logical_symbols");
    refuses([&] { d::module_progress(units); });
    refuses([&] { d::unit_overview(units); });
    units.erase("units");
    refuses([&] { d::module_progress(units); });
}
void difference_counts_do_not_need_display_rows()
{
    d::SymbolInput original; original.name="Function"; original.storage=d::Storage::Code;
    original.extent_source=d::ExtentSource::Mapping;
    for(const auto byte:{0xa1,0,0,0,0,0xa1,0,0,0,0,0xc3})original.bytes.push_back(std::byte(byte));
    original.size=original.bytes.size();
    d::Reference first;first.offset=1;first.type=6;first.target_name="First";
    auto second=first;second.offset=6;second.target_name="Second";original.references={first,second};
    auto rebuilt=original;rebuilt.references[0].target_name="NewFirst";rebuilt.references[1].target_name="NewSecond";
    rebuilt.bytes.back()=std::byte{0x90};
    d::CompareOptions options;options.row_limit=0;
    const auto result=d::compare(original,rebuilt,options);
    require(result.complete && result.rows.empty() && result.row_count==3 && result.name_differences==2
        && result.instruction_differences==1,"Full difference counts depend on retained rows");
    require(d::difference_summary(result)=="3 differences: 2 names, 1 instruction","Difference summary lost its literal counts");
}
void measured_progress()
{
    const auto row = [](const char* unit, const char* kind, const char* state, nlohmann::json strict, nlohmann::json bytes) {
        return nlohmann::json{{"unit_id", unit}, {"kind", kind}, {"state", state}, {"strict_percent", std::move(strict)}, {"target_bytes", std::move(bytes)}};
    };
    nlohmann::json report{{"symbols", nlohmann::json::array({
        row("a", "code", "exact", 100.0, 100),                // Confirmed.
        row("a", "code", "extent-unconfirmed", 100.0, 100),   // At 100%, not settled.
        row("a", "code", "incomplete", 50.0, 200),            // A measured score counts, and isn't settled.
        row("a", "code", "value-diff", 75.0, 100),
        row("a", "code", "target-only", nullptr, 100),        // Not built: plainly not done.
        row("a", "code", "incomplete", nullptr, nullptr),     // Nothing to measure: apart, not zero.
        row("a", "code", "base-only", 0.0, 0),                // No original to make progress on.
        row("a", "data", "exact", 100.0, 1000),               // Code only.
        row("lib", "code", "exact", 100.0, 500),
        row("b", "code", "unpaired", nullptr, nullptr)})},
        {"units", nlohmann::json::array({
            {{"id", "a"}}, {{"id", "lib"}, {"library", {{"archive", "x.lib"}}}}, {{"id", "empty"}, {"library", nullptr}}})}};
    d::MeasuredProgress matching;
    d::add_measured_row(matching, row("a", "code", "bytes-match", 100.0, 4));
    const auto matching_json = d::measured_json(matching);
    require(matching_json.value("bytes_match", 0) == 1 && matching.confirmed == 0 && matching.not_settled == 0,
            "Bytes match needs its own measured count");
    // A cleanup links paired is code, and isn't one of the functions to do.
    d::MeasuredProgress cleanup;
    d::add_measured_row(cleanup, nlohmann::json{{"kind", "code"}, {"state", "exact"}, {"strict_percent", 100.0}, {"target_bytes", 50}, {"pairing_rule", "link"}});
    require(!cleanup.functions && !cleanup.functions_full && !cleanup.confirmed && cleanup.code_bytes == 50 && cleanup.exact_bytes == 50, "A linked cleanup counted as a function");
    const auto total = d::add_measured_progress(report);
    require(total.functions == 5 && total.functions_full == 2 && total.code_bytes == 600 && total.exact_bytes == 100
                && total.confirmed == 1 && total.not_settled == 2 && total.unscored == 1,
            "Measured progress counted the wrong rows");
    const auto partition = d::measured_json(total);
    require(partition.at("functions").get<unsigned>() == partition.at("confirmed").get<unsigned>() +
                partition.at("not_settled").get<unsigned>() + partition.at("bytes_match").get<unsigned>() +
                partition.at("differing").get<unsigned>(), "Every measured function must have exactly one count");
    // 100 + 100 + 100 + 75 + 0 of 600 bytes.
    require(*total.match_percent() == 62.5 && std::abs(*total.exact_percent() - 100.0 / 6) < 1e-9, "Measured percentages are wrong");
    require(report["measured"]["functions_at_100"] == 2 && report["measured"]["not_settled"] == 2 && report["measured"]["exact_code_bytes"] == 100,
            "Measured JSON is wrong");
    require(report["units"][1]["measured"]["functions"] == 1 && report["units"][2]["measured"]["match_percent"].is_null(),
            "A unit's measured figures are wrong");
    require(d::measured_text(total) == "Code 62.50%; exact 16.67%; 2 of 5 functions; 1 confirmed; 2 not settled; 2 differing; 1 with no score",
            "Measured text is wrong");
    require(!d::MeasuredProgress{}.match_percent() && !d::MeasuredProgress{}.exact_percent(), "No functions gave a percentage");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"difference_counts_do_not_need_display_rows", difference_counts_do_not_need_display_rows},
        {"measured_progress", measured_progress},
        {"tests", tests},
    });
}
