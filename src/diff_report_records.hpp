#pragma once
#include "diff_records_json.hpp"
#include "diff_report_capture.hpp"

namespace diffzilla::diff::report_detail
{
inline void coff_tail_geometry(Entry& entry, const Symbol& symbol, std::string_view object_domain,
                               std::uint64_t address, bool image_space = false)
{
    if (entry.sample.base_only_ranges.empty())
        return;
    entry.sample.base_only_space = image_space ? std::string(object_domain)
                                               : std::string(object_domain) + ":" +
                                                     (symbol.section ? std::to_string(*symbol.section)
                                                                     : "common:" + std::to_string(symbol.raw_index));
    // measured() uses projection-relative tail coordinates. Convert both
    // raw coverage and its masks to the independently captured backing domain.
    for (auto& range : entry.sample.base_only_ranges)
        range.start += address;
    if (entry.mask)
        for (auto& range : entry.mask->base_only_exclusions)
            range.start += address;
    Json ranges = Json::array();
    for (const auto& range : entry.sample.base_only_ranges)
        ranges.push_back({{"offset", range.start}, {"size", range.size}});
    entry.value["base_only_coordinates"] = {{"space", entry.sample.base_only_space}, {"ranges", std::move(ranges)}};
}
inline void record_scopes(Capture& capture, const ComparisonUnit& unit, Entry& entry,
                          const DataRecordComparison& scoped, const Symbol& base_symbol, const CompareOptions& opts,
                          std::string_view object_domain, bool image_space = false)
{
    auto unsplit = entry;
    const auto begin = capture.entries.size();
    const bool previous_padding = capture.padding_active;
    try {
        const auto& pair = scoped.inputs;
        const bool record = pair.record_view_available();
        entry.value["data_scope"] = record ? "record" : "allocation";
        entry.value["data_record_scope"] = data_record_comparison_json(scoped, record ? "record" : "allocation");
        auto target = record ? pair.target().record_input(capture.control) : pair.target().allocation();
        auto base = record ? pair.base().record_input(capture.control) : pair.base().allocation();
        const auto& result = record ? scoped.record : scoped.allocation;
        if (result.data_statistics)
            entry.sample.kind = ReportKind::Data;
        capture.measured(entry, target, base, result);
        coff_tail_geometry(entry, base_symbol, object_domain, image_space ? base.address : base_symbol.value,
                           image_space);
        if (!result.data_statistics)
            capture.owned_ranges(unit, target, base, entry, &opts);
        if (!record || !scoped.trailing)
            return;
        auto left = pair.target().trailing_input(capture.control), right = pair.base().trailing_input(capture.control);
        const auto empty = [](const DataRecordScope& side) {
            SymbolInput out;
            out.storage = side.allocation().storage;
            out.extent_source = ExtentSource::Inferred;
            out.address = side.allocation().address + side.comparison_size();
            out.pending_masks = side.allocation().pending_masks;
            out.section_name = side.allocation().section_name;
            out.grouped_sections_reviewed = side.allocation().grouped_sections_reviewed;
            return out;
        };
        const auto left_empty = empty(pair.target()), right_empty = empty(pair.base());
        const auto& a = left ? *left : left_empty;
        const auto& b = right ? *right : right_empty;
        auto context = capture.initial(unit, entry.sample.id + ":unclassified-allocation", {}, target.name,
                                       entry.sample.section, entry.sample.owner, ReportKind::Data);
        context.sample.count_symbol = false;
        context.sample.disposition = entry.sample.disposition;
        context.value["derived"] = true;
        context.value["definition_id"] = entry.sample.id;
        context.value["data_scope"] = "unclassified-allocation";
        context.value["unclassified"] = true;
        context.value["mask_parent_offsets"] = {{"target", pair.target().comparison_size()},
                                                {"base", pair.base().comparison_size()}};
        capture.measured(context, a, b, *scoped.trailing);
        coff_tail_geometry(context, base_symbol, object_domain,
                           (image_space ? pair.base().allocation().address : std::uint64_t(base_symbol.value)) +
                               pair.base().comparison_size(),
                           image_space);
        capture.append(std::move(context)); // The primary remains last for pairing claims.
    } catch (...) {
        capture.discard_after(begin);
        capture.padding_active = previous_padding;
        entry = std::move(unsplit);
        throw;
    }
}
} // namespace diffzilla::diff::report_detail
