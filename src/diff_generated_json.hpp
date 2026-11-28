#pragma once
#include "diffzilla/diff_generated.hpp"
#include "json.hpp"
namespace diffzilla::diff
{
inline nlohmann::json generated_name_hint_json(std::string_view name, std::string_view profile = {})
{
    using Json = nlohmann::json;
    const auto hint = inspect_generated_symbol(name, profile);
    if (!hint)
        return nullptr;
    return Json{{"kind", generated_kind_id(hint->kind)},
                {"basis", "raw-name-pattern"},
                {"profile", hint->profile_specific ? Json(profile) : Json(nullptr)},
                {"record_size_hint", hint->record_bytes ? Json(*hint->record_bytes) : Json(nullptr)},
                {"owner_resolved", false},
                {"affects_pairing", false},
                {"affects_extent", false},
                {"affects_scores", false}};
}
} // namespace diffzilla::diff
