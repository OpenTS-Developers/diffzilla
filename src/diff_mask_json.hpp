#pragma once
#include "diff_project.hpp"
#include "json.hpp"
namespace diffzilla::diff::report_detail
{
inline nlohmann::json score_json(const std::optional<double>& value)
{
    return value ? nlohmann::json(*value) : nlohmann::json(nullptr);
}
inline nlohmann::json mask_assessment_json(const diff::MaskAssessment& a)
{
    return {{"offset", a.span.offset},
            {"size", a.span.size},
            {"analyzed_bytes", a.analyzed_bytes},
            {"different_bytes", a.different_bytes},
            {"unknown_bytes", a.unknown_bytes},
            {"state", diff::mask_use_state_name(a.state)}};
}
inline nlohmann::json mask_binding_json(const diff::ProjectMaskBinding& binding, bool definitions_enabled = true,
                                        bool compact = false)
{
    using Json = nlohmann::json;
    Json definitions = Json::array();
    for (const auto& m : binding.decisions)
        if (definitions_enabled)
            definitions.push_back({{"id", m.id},
                                   {"image_sha256", m.image_sha256},
                                   {"unit", m.unit},
                                   {"location", diff_mask_location_name(m.location)},
                                   {"symbol", m.symbol},
                                   {"offset", m.offset},
                                   {"size", m.size},
                                   {"side", diff_mask_side_name(m.side)},
                                   {"kind", diff_mask_kind_name(m.kind)},
                                   {"note", m.note},
                                   {"patch", m.patch},
                                   {"confirmed_large", m.confirmed_large}});
    const auto resolution = [compact](const diff::MaskResolution& r) {
        Json applied = Json::array(), findings = Json::array(), spans = Json::array(), kinds = Json::object();
        for (const auto& a : r.applied)
            applied.push_back({{"id", a.decision.id}, {"offset", a.span.offset}, {"size", a.span.size}});
        for (const auto& f : r.findings)
            if (!compact || f.state == diff::MaskResolutionState::Applied)
                findings.push_back({{"id", f.id},
                                    {"state", diff::mask_resolution_state_name(f.state)},
                                    {"applied_bytes", f.applied_bytes},
                                    {"clipped", f.clipped},
                                    {"anchor_extent_known", f.anchor_extent_known}});
        for (const auto& span : r.spans)
            spans.push_back({{"offset", span.offset}, {"size", span.size}});
        for (unsigned i = 0; i < r.bytes_by_kind.size(); ++i)
            kinds[diff_mask_kind_name(static_cast<DiffMaskKind>(i))] = r.bytes_by_kind[i];
        return Json{{"masked_bytes", r.masked_bytes},
                    {"bytes_by_kind", kinds},
                    {"applied", applied},
                    {"findings", findings},
                    {"spans", spans}};
    };
    Json usefulness = Json::array();
    for (const auto& [id, f] : binding.usefulness)
        if (!compact || f.state != diff::MaskDecisionState::NotApplied)
            usefulness.push_back({{"id", id},
                                  {"state", diff::mask_decision_state_name(f.state)},
                                  {"target_covers_decision", f.target_covers_decision},
                                  {"base_covers_decision", f.base_covers_decision},
                                  {"target", f.target ? mask_assessment_json(*f.target) : Json(nullptr)},
                                  {"base", f.base ? mask_assessment_json(*f.base) : Json(nullptr)}});
    return {{"usefulness", usefulness},
            {"schema_version", 1},
            {"enabled", binding.enabled},
            {"configured_enabled", binding.configured_enabled},
            {"configuration_digest", binding.configuration_digest},
            {"configuration_digest_contract", "sha256-framed-native-files-v1"},
            {"target_file_offsets", binding.target_file_offsets},
            {"base_file_offsets", binding.base_file_offsets},
            {"base_file_offset", binding.base_file_offset ? Json(*binding.base_file_offset) : Json(nullptr)},
            {"base_input_sha256", binding.base_input_sha256.empty() ? Json(nullptr) : Json(binding.base_input_sha256)},
            {"base_member_identity",
             binding.base_member_identity.empty() ? Json(nullptr) : Json(binding.base_member_identity)},
            {"base_rva", false},
            {"definitions", definitions},
            {"target", resolution(binding.target)},
            {"base", resolution(binding.base)}};
}
inline nlohmann::json masked_measures_json(const std::optional<diff::MaskedMeasures>& value)
{
    using Json = nlohmann::json;
    if (!value)
        return nullptr;
    const auto& m = *value;
    const auto ranges = [](const auto& input) {
        Json result = Json::array();
        for (const auto& r : input)
            result.push_back({{"offset", r.offset}, {"size", r.size}});
        return result;
    };
    Json code = nullptr;
    if (m.code_statistics) {
        const auto& c = *m.code_statistics;
        code = {{"target_bytes", c.target_bytes},
                {"base_bytes", c.base_bytes},
                {"target_instructions", c.target_instructions},
                {"base_instructions", c.base_instructions},
                {"penalty", c.penalty},
                {"maximum_penalty", c.maximum_penalty},
                {"strict_percent", c.strict_percent},
                {"code_only_percent", c.code_only_percent}};
    }
    const auto assessments = [](const auto& input) {
        Json result = Json::array();
        for (const auto& a : input)
            result.push_back(mask_assessment_json(a));
        return result;
    };
    return {{"target_assessments", assessments(m.target_assessments)},
            {"base_assessments", assessments(m.base_assessments)},
            {"strict_percent", score_json(m.strict_percent)},
            {"code_only_percent", score_json(m.code_only_percent)},
            {"target_masked_bytes", m.target_masked_bytes},
            {"base_masked_bytes", m.base_masked_bytes},
            {"equal_bytes", m.equal_bytes},
            {"compared_bytes", m.compared_bytes},
            {"penalty", m.penalty},
            {"maximum_penalty", m.maximum_penalty},
            {"mapping_causes", m.established_causes},
            {"excluded_fields", m.excluded_fields},
            {"code_statistics", code},
            {"target_excluded", ranges(m.target_excluded)},
            {"base_excluded", ranges(m.base_excluded)}};
}
} // namespace diffzilla::diff::report_detail
