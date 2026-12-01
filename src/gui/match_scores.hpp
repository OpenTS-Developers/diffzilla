#pragma once
#include "diff_numbered_links.hpp"
#include "json.hpp"
#include "listing_models.hpp"
#include <QSet>

namespace diffzilla::gui {
// The text of a row whose exact mark failed the exact check, or an empty string.
inline QString report_row_unproven(const nlohmann::json& row)
{
    const auto found = row.find("unproven_exact");
    if (found == row.end() || !found->is_object()) return {};
    const auto text = found->find("text");
    return text != found->end() && text->is_string() ? QString::fromStdString(text->get<std::string>()) : QString{};
}
inline MatchScore report_row_score(const nlohmann::json& row)
{
    const auto strict = row.find("strict_percent");
    return {strict != row.end() && strict->is_number() ? std::optional(strict->get<double>()) : std::nullopt,
            !row.value("analysis_complete", false) ? QStringLiteral("incomplete")
            : row.value("state", std::string{}) == "bytes-match" ? QStringLiteral("bytes-match")
            : !row.value("extent_confirmed", false) ? QStringLiteral("extent-unconfirmed")
                                                    : QString::fromStdString(row.value("state", std::string{})),
            report_row_unproven(row)};
}
// The worst row of a name in a unit sets its score, and a row that could not settle its
// comparison keeps the name uncertain. Range rows only break a definition's row down.
inline void read_report_symbol_scores(const nlohmann::json& report, ReportSymbolScores& scores)
{
    QHash<QString, QString> unit_names;
    if (const auto rows = report.find("units"); rows != report.end() && rows->is_array())
        for (const auto& row : *rows) {
            const auto id = QString::fromStdString(row.value("id", std::string{}));
            unit_names.insert(id, QString::fromStdString(row.value("name", std::string{})));
            if (const auto links = row.find("numbered_links"); links != row.end() && links->is_array())
                for (const auto& link : *links)
                    scores.units[id].rebuilt_names.emplace(link.value("name", std::string{}), link.value("base_name", std::string{}));
        }
    const auto rows = report.find("symbols");
    if (rows == report.end() || !rows->is_array()) return;
    // A mapped symbol with the same name as the one in your object pairs by that name, whatever pairs with it under another.
    QHash<QString, QSet<QString>> same_names;
    for (const auto& row : *rows) {
        if (row.value("derived", false)) continue;
        const auto key = QString::fromStdString(row.value("base_name", row.value("name", std::string{})));
        if (key.isEmpty()) continue;
        const auto unit_id = QString::fromStdString(row.value("unit_id", std::string{}));
        auto& unit = scores.units[unit_id];
        const auto state = row.value("state", std::string{});
        // Nothing says which rebuilt definition this is, which is what the list's own section is for.
        if (row.value("numbered_unpaired", false)) {
            if (row.value("disposition", std::string{}) != "view")
                unit.original_only.push_back({key, QString::fromStdString(row.value("symbol_id", std::string{}))});
            continue;
        }
        const auto rule = row.value("pairing_rule", std::string{});
        const auto symbol_id = QString::fromStdString(row.value("symbol_id", std::string{}));
        const auto name = row.find("name");
        const bool same_name = name != row.end() && name->is_string() && QString::fromStdString(name->get<std::string>()) == key;
        if (same_name) same_names[unit_id].insert(key);
        if (rule == "link") unit.linked.insert(key, symbol_id);
        else if (!rule.empty() && !symbol_id.isEmpty() && name != row.end() && name->is_string()) {
            const auto index = row.find("base_symbol_index");
            ReportPair pair{symbol_id, QString::fromStdString(rule),
                            index != row.end() && index->is_number_unsigned() ? std::optional(index->get<std::size_t>()) : std::nullopt};
            // The first row of a name counts. A later one would replace it in report order, which means nothing.
            auto& pairs = same_name ? unit.named : unit.renamed;
            if (!pairs.contains(key)) pairs.insert(key, std::move(pair));
        }
        // A discarded COMDAT copy and a row marked not in the original have no score either, and never make
        // this unit the name's owner.
        if (state == "base-only" || state == "discarded-duplicate" || state == "not-in-original") {
            if (!unit.by_name.contains(key)) unit.by_name.insert(key, MatchScore{std::nullopt, QString::fromStdString(state)});
            if (const auto link = row.find("linked"); link != row.end() && link->is_object())
                unit.elsewhere.insert(key, LinkedElsewhere{link->value("rva", std::uint32_t{}),
                                                           QString::fromStdString(link->value("symbol_name", std::string{}))});
            continue;
        }
        const auto score = report_row_score(row);
        if (state == "target-only") {
            // A view is part of its owner, so nothing is missing because the object has no such name.
            if (row.value("disposition", std::string{}) != "view")
                unit.original_only.push_back({key, QString::fromStdString(row.value("symbol_id", std::string{}))});
        } else if (const auto found = unit.by_name.find(key);
                   found == unit.by_name.end() || found->state == QLatin1String("base-only") ||
                   found->state == QLatin1String("discarded-duplicate") || found->state == QLatin1String("not-in-original")) {
            unit.by_name.insert(key, score);
        } else {
            if (found->strict && (!score.strict || *score.strict < *found->strict)) found->strict = score.strict;
            if (!match_state_uncertain(found->state)) found->state = score.state;
            if (found->unproven.isEmpty()) found->unproven = score.unproven;
        }
        // A number means nothing outside its own object, so another unit's row isn't this definition.
        if (diff::bare_numbered_name(key.toStdString())) continue;
        // A paired row says more than one that found nothing to compare with.
        if (const auto owner = scores.owners.find(key); owner == scores.owners.end() || (!owner->score.strict && score.strict))
            scores.owners.insert(key, MappedOwner{unit_id, unit_names.value(unit_id, unit_id), score});
    }
    for (auto unit = same_names.cbegin(); unit != same_names.cend(); ++unit)
        for (const auto& key : *unit) scores.units[unit.key()].renamed.remove(key);
}
} // namespace diffzilla::gui
