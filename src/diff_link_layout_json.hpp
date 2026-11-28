#pragma once
#include "diffzilla/diff_link_layout.hpp"
#include "json.hpp"
namespace diffzilla::diff
{
inline nlohmann::json linked_layout_location_json(std::optional<std::uint32_t> rva, std::uint64_t size,
                                                  ExtentSource source, bool geometry_available = true)
{
    using Json = nlohmann::json;
    return {{"rva", rva ? Json(*rva) : Json(nullptr)},
            {"declared_bytes", size},
            {"extent_source", static_cast<int>(geometry_available ? source : ExtentSource::Unknown)},
            {"declared_extent_source", static_cast<int>(source)}};
}
// Internal report projection: correspondence comes from the native selector and
// collision checks. Geometry is captured before record/padding score slicing.
inline nlohmann::json apply_linked_layout(std::span<nlohmann::json*> records, std::string_view scope,
                                          const NativeTaskControl* control)
{
    using Json = nlohmann::json;
    const auto location = [](const Json& value) {
        LinkedLayoutLocation result;
        if (!value.is_object())
            return result;
        if (value.contains("rva") && !value.at("rva").is_null())
            result.rva = value.at("rva").get<std::uint32_t>();
        if (value.contains("declared_bytes") && !value.at("declared_bytes").is_null())
            result.size = value.at("declared_bytes").get<std::uint64_t>();
        result.extent_source = static_cast<ExtentSource>(value.value("extent_source", 0));
        return result;
    };
    std::vector<LinkedLayoutSample> samples;
    samples.reserve(records.size());
    for (const auto* value : records) {
        detail::task_checkpoint(control);
        LinkedLayoutSample sample;
        if (value->value("count_symbol", false) && value->contains("linked_layout")) {
            const auto& layout = value->at("linked_layout");
            sample.target = location(layout.value("target", Json(nullptr)));
            sample.base = location(layout.value("base", Json(nullptr)));
            sample.paired = value->contains("base_symbol_index") && !value->value("pairing_conflict", false) &&
                            layout.contains("target") && layout.contains("base");
        }
        samples.push_back(sample);
    }
    const auto report = compare_linked_layout(samples, {}, control);
    std::size_t moved = 0, resized = 0;
    const auto optional = [](const auto& value) { return value ? Json(*value) : Json(nullptr); };
    for (std::size_t n = 0; n < records.size(); ++n) {
        detail::task_checkpoint(control);
        auto& record = *records[n];
        if (!record.value("count_symbol", false)) {
            record.erase("linked_layout");
            continue;
        }
        if (!record.contains("linked_layout"))
            continue;
        auto& layout = record.at("linked_layout");
        const auto& row = report.rows[n];
        moved += row.rva_delta && *row.rva_delta != 0;
        resized += row.declared_size_delta && *row.declared_size_delta != 0;
        layout["paired"] = row.observed.paired;
        layout["rva_delta"] = optional(row.rva_delta);
        layout["declared_size_delta"] = optional(row.declared_size_delta);
        layout["size_equal"] = optional(row.size_equal);
        layout["relative_order"] = {{"scope", scope},
                                    {"inverted", optional(row.order_inverted)},
                                    {"start_ties_changed", optional(row.start_ties_changed)},
                                    {"target_start_group", optional(row.target_start_group)},
                                    {"base_start_group", optional(row.base_start_group)}};
    }
    return {{"coordinate", "rva"},
            {"order_scope", scope},
            {"delta_direction", "base-minus-target"},
            {"compared_order_rows", report.compared_order_rows},
            {"moved_rows", moved},
            {"declared_size_changed_rows", resized},
            {"inverted_rows", report.inverted_rows},
            {"start_ties_changed_rows", report.ties_changed_rows},
            {"whole_program_order", false},
            {"link_input_order", false},
            {"affects_scores", false}};
}
} // namespace diffzilla::diff
