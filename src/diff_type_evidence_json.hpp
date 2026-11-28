#pragma once
#include "diffzilla/diff.hpp"
#include "json.hpp"
namespace diffzilla::diff
{
inline nlohmann::json type_evidence_json(const Object& object)
{
    using Json = nlohmann::json;
    const auto& t = object.debug_types();
    return {{"source", debug_type_source_name(t.source)},
            {"requested_signature", t.type_server_signature ? Json(*t.type_server_signature) : Json(nullptr)},
            {"requested_age", t.type_server_age ? Json(*t.type_server_age) : Json(nullptr)},
            {"pdb_sha256", t.type_server_sha256.empty() ? Json(nullptr) : Json(t.type_server_sha256)}};
}
} // namespace diffzilla::diff
