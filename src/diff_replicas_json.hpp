#pragma once
#include "diff_replicas.hpp"
#include "json.hpp"
namespace diffzilla::diff
{
inline nlohmann::json replica_limits_json(const ReplicaLimits& limits = {})
{
    return {{"work", limits.work},
            {"indexed_symbols", limits.indexed_symbols},
            {"cached_names", limits.cached_names},
            {"members_per_name", limits.members_per_name},
            {"member_bytes", limits.member_bytes},
            {"total_bytes", limits.total_bytes},
            {"retained_bytes", limits.retained_bytes},
            {"triggers", limits.triggers}};
}
inline nlohmann::json replica_discovery_json(const ReplicaDiscovery& discovery)
{
    using Json = nlohmann::json;
    Json candidates = Json::array();
    for (const auto& candidate : discovery.candidates) {
        Json members = Json::array(), triggers = Json::array();
        for (const auto& member : candidate.members)
            members.push_back({{"symbol_id", member.symbol},
                               {"module_id", member.module},
                               {"owner_id", member.owner},
                               {"type_id", member.type},
                               {"rva", member.rva},
                               {"size", member.size},
                               {"extent_source", static_cast<int>(member.extent_source)},
                               {"symbolic_fields", member.symbolic_fields},
                               {"numeric_rejections", member.numeric_rejections}});
        for (const auto& trigger : candidate.triggers)
            triggers.push_back({{"member_id", trigger.member},
                                {"reference_id", trigger.reference},
                                {"offset", trigger.offset},
                                {"width", trigger.width},
                                {"selected_definition", trigger.selected_definition}});
        candidates.push_back(
            {{"id", candidate.id},
             {"name", candidate.name},
             {"content_sha256", candidate.content_sha256},
             {"evidence", "exact raw name and equal initial bytes in distinct modules and physical ranges"},
             {"members", std::move(members)},
             {"triggers", std::move(triggers)},
             {"external_symbol_index", candidate.external_symbol ? Json(*candidate.external_symbol) : Json(nullptr)},
             {"suggested_policy", candidate.external_symbol ? Json("single") : Json(nullptr)},
             {"review_required",
              {"source identity", "ownership", "relocations", "interior references",
               "initializers/destructors/CRT slots", "home and export policy"}}});
    }
    return {{"version", replica_discovery_version},
            {"status", replica_search_status_name(discovery.status)},
            {"limits", replica_limits_json(discovery.limits)},
            {"complete", discovery.complete()},
            {"skipped_members", discovery.skipped_members},
            {"reviewed", false},
            {"changes_mapping", false},
            {"changes_scores", false},
            {"changes_export", false},
            {"candidates", std::move(candidates)}};
}
} // namespace diffzilla::diff
