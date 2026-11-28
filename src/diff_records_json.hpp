#pragma once
#include "diffzilla/diff_records.hpp"
#include "json.hpp"
namespace diffzilla::diff
{
inline nlohmann::json data_record_scope_json(const DataRecordScope& scope)
{
    using Json = nlohmann::json;
    const auto kind = scope.kind();
    const auto fixed = scope.fixed_size();
    return {{"state", record_scope_state_name(scope.state())},
            {"profile", scope.profile().empty() ? Json(nullptr) : Json(scope.profile())},
            {"kind", kind ? Json(generated_kind_id(*kind)) : Json(nullptr)},
            {"profile_record_bytes", fixed ? Json(*fixed) : Json(nullptr)},
            {"codeview_object_bytes", scope.declared_type_size() ? Json(*scope.declared_type_size()) : Json(nullptr)},
            {"allocation_bytes", scope.allocation().size},
            {"backed_allocation_bytes", scope.allocation().bytes.size()},
            {"comparison_bytes", scope.comparison_size()},
            {"trailing_offset", scope.comparison_size()},
            {"unclassified_trailing_bytes", scope.trailing_size()},
            {"allocation_extent_source", static_cast<int>(scope.allocation().extent_source)},
            {"comparison_extent_source", static_cast<int>(scope.comparison_source())},
            {"all_bytes_retained", true},
            {"changes_mapping", false},
            {"explanation", scope.explanation()}};
}
inline nlohmann::json data_record_comparison_json(const DataRecordComparison& comparison,
                                                  std::string_view selected = "record")
{
    using Json = nlohmann::json;
    const auto number = [](const std::optional<double>& value) { return value ? Json(*value) : Json(nullptr); };
    const auto measures = [&](const Result& value) {
        const auto& score = scored_result(value);
        Json out{{"strict_percent", number(strict_score(value))},
                 {"code_only_percent", number(code_only_score(value))},
                 {"raw_strict_percent", value.strict_percent},
                 {"raw_code_only_percent", value.code_only_percent},
                 {"complete", score.complete},
                 {"extent_confirmed", score.extent_confirmed},
                 {"placement_matches", score.placement_matches},
                 {"mapping_causes", score.established_causes},
                 {"row_count", score.row_count},
                 {"rows_complete", score.rows_complete()}};
        if (score.data_statistics)
            out.update({{"target_bytes", score.data_statistics->target_bytes},
                        {"base_bytes", score.data_statistics->base_bytes},
                        {"state", data_state_name(score.data_statistics->state)},
                        {"equal_value_bytes", score.data_statistics->equal_value_bytes},
                        {"fields", score.data_statistics->fields},
                        {"equal_fields", score.data_statistics->equal_fields}});
        return out;
    };
    return {{"version", data_record_scope_version},
            {"selected_scope", selected},
            {"record_view_available", comparison.inputs.record_view_available()},
            {"target", data_record_scope_json(comparison.inputs.target())},
            {"base", data_record_scope_json(comparison.inputs.base())},
            {"allocation_comparison", measures(comparison.allocation)},
            {"record_comparison", measures(comparison.record)},
            {"unclassified_comparison", comparison.trailing ? measures(*comparison.trailing) : Json(nullptr)},
            {"allocation_padding_inference", false},
            {"trailing_padding_inference", false}};
}
} // namespace diffzilla::diff
