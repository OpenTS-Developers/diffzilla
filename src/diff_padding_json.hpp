#pragma once
#include "diffzilla/diff_padding.hpp"
#include "json.hpp"
namespace diffzilla::diff
{
inline nlohmann::json padding_analysis_json(const std::optional<PaddingAnalysis>& analysis, bool applied = false)
{
    using Json = nlohmann::json;
    if (!analysis)
        return nullptr;
    const auto span = [](const std::optional<MaskSpan>& value) -> Json {
        return value ? Json{{"offset", value->offset}, {"size", value->size}} : Json(nullptr);
    };
    const auto side = [&](const PaddingEvidence& evidence) {
        Json established = Json::array();
        for (const auto& range : evidence.established)
            established.push_back({{"offset", range.offset}, {"size", range.size}});
        return Json{{"established", established},
                    {"established_bytes", evidence.established_bytes},
                    {"established_initialized_bytes", evidence.established_initialized_bytes},
                    {"established_nonzero_bytes", evidence.established_nonzero_bytes},
                    {"unconfirmed_tail", span(evidence.unconfirmed_tail)},
                    {"probable_zero_tail", span(evidence.probable_zero_tail)},
                    {"unconfirmed_tail_backed", evidence.unconfirmed_tail_backed},
                    {"unconfirmed_tail_has_fields", evidence.unconfirmed_tail_has_fields},
                    {"unconfirmed_tail_fields_uncertain", evidence.unconfirmed_tail_fields_uncertain},
                    {"unconfirmed_tail_nonzero_bytes", evidence.unconfirmed_tail_nonzero_bytes}};
    };
    return {{"paired_data_scope", analysis->paired_data_scope},
            {"affects_scores", applied},
            {"target", side(analysis->target)},
            {"base", side(analysis->base)}};
}
} // namespace diffzilla::diff
