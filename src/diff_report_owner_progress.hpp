#pragma once
#include "diffzilla/diff_report.hpp"
#include "diffzilla/generated_roles.hpp"
#include "diffzilla/task.hpp"
#include <map>
#include <span>
#include <string>
#include <vector>

namespace diffzilla::diff::report_detail
{
// Progress counts a generated symbol with its owner (plan 7.2). Within one
// unit, a counted row whose recorded owner, followed through owners that are
// generated themselves, has a counted row of its own folds into the furthest
// such row: it no longer counts as a symbol, and the owner's row is matched only
// when every row it stands for is. A generated symbol whose owner has no counted
// row in the unit counts on its own; a symbol and its owner share a translation
// unit, so units are folded separately and their sums are the report's.
struct OwnerProgress {
    std::size_t symbols = 0, matched_symbols = 0, generated_with_owner = 0;
};
template <class Entry>
OwnerProgress owner_progress(std::span<const Entry> entries, const GeneratedRoles& roles,
                             const NativeTaskControl* control)
{
    const auto symbol_of = [](const Entry& entry) -> std::string {
        const auto id = entry.value.find("symbol_id");
        return id != entry.value.end() && id->is_string() ? id->template get<std::string>() : std::string{};
    };
    const auto counted = [](const Entry& entry) {
        return entry.sample.disposition == ReportDisposition::Included && entry.sample.count_symbol;
    };
    std::map<std::string, std::size_t, std::less<>> rows;
    for (std::size_t i = 0; i < entries.size(); ++i)
        if (counted(entries[i]))
            if (const auto symbol = symbol_of(entries[i]); !symbol.empty())
                rows.emplace(symbol, i);
    // The row each counted row is credited to, and whether all its rows match.
    std::vector<std::size_t> credit(entries.size());
    std::vector<char> matched(entries.size(), 0);
    for (std::size_t i = 0; i < entries.size(); ++i) {
        detail::task_checkpoint(control);
        credit[i] = i;
        if (!counted(entries[i]))
            continue;
        matched[i] = entries[i].sample.state == ReportState::Exact;
        auto symbol = symbol_of(entries[i]);
        for (std::size_t depth = 0; depth < 8; ++depth) {
            const auto role = roles.roles.find(symbol);
            if (role == roles.roles.end() || role->second.owner.empty() || role->second.owner == symbol)
                break;
            symbol = role->second.owner;
            if (const auto row = rows.find(symbol); row != rows.end() && row->second != i)
                credit[i] = row->second; // The furthest owner with a row takes the credit.
        }
    }
    for (std::size_t i = 0; i < entries.size(); ++i)
        if (counted(entries[i]) && credit[i] != i && !matched[i] && (entries[i].sample.state != ReportState::BytesMatch || !entries[i].sample.placement_matches))
            matched[credit[i]] = 0;
    OwnerProgress out;
    for (std::size_t i = 0; i < entries.size(); ++i) {
        if (!counted(entries[i]))
            continue;
        if (credit[i] != i) {
            ++out.generated_with_owner;
            continue;
        }
        ++out.symbols;
        out.matched_symbols += matched[i];
    }
    return out;
}
} // namespace diffzilla::diff::report_detail
