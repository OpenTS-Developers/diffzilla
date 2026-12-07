#pragma once
#include "diff_project.hpp"
#include "diff_replicated_object.hpp"
#include "replicated_export_projection.hpp"
#include <set>
// The adopted replicated policy as comparison applies it. Export carries the same facts in a package, so this
// lives with the project, below both comparison and export.
namespace diffzilla::diff
{
struct ReplicaPreparationStats {
    std::uint64_t preparations = 0, nanoseconds = 0;
    std::size_t retained_bytes = 0;
    std::uint64_t input_digest_ns = 0;
    std::uint64_t groups_prepared = 0, groups_reused = 0;
    std::uint64_t data_ns = 0, lifecycle_ns = 0, policy_ns = 0;
};
ReplicaPreparationStats replica_preparation_stats() noexcept;

inline std::string replica_label(const std::string& group, const std::string& unit, bool omitted)
{
    if (omitted) return "Single policy " + group + ", home " + unit;
    return "Group " + group + " is Single, but " + unit + "'s object has its own copy, so " + unit +
           " compares it as recorded";
}
// Read before projection can replace an identity or suppress a definition.
struct ReplicaRouteRead {
    enum class Kind { Definition, Target, Weak };
    Kind kind;
    std::string id, unit;
    auto operator<=>(const ReplicaRouteRead&) const = default;
};
struct ProjectReplicaRoutes {
    struct Input {
        std::string mapping, spellings;
        ReplicatedRouteReads reads;
        bool all_spellings = false;
    };
    struct UnitCuts {
        std::vector<std::size_t> copies, roles;
    };
    struct Summary {
        std::vector<ReplicatedObjectGroup> groups;
        std::vector<ReplicatedCopy> copies;
        std::vector<ReplicatedStaleGroup> stale;
    };
    std::shared_ptr<const Input> input;
    std::string image_sha256;
    detail::ReplicatedExportRules rules;
    std::map<StableId, Storage, std::less<>> home_storage;
    Summary summary;
    std::shared_ptr<const std::map<StableId, std::string, std::less<>>> stale_notes;
    std::map<StableId, UnitCuts, std::less<>> cuts_by_unit;
    bool retained = false;
    bool matches(const ProjectReadView&, const PeImage&) const noexcept;
    void index_cuts();
};
const detail::ReplicatedExportAlias* replica_alias(const ProjectReplicaRoutes& routes, std::string_view id);
const detail::ReplicatedExportDefinition* replica_definition(const ProjectReplicaRoutes& routes, std::string_view id);
// A placed alias has its own definition only as the representative output of a
// non-root name, in the home unit; every other alias coalesces into an output.
bool replica_alias_output(const detail::ReplicatedExportAlias& alias);
bool replica_alias_defined(const detail::ReplicatedExportAlias& alias, std::string_view unit);
ReplicaTarget replica_target(const ProjectReplicaRoutes& routes, const detail::ReplicatedExportAlias* alias,
                             const detail::ReplicatedExportDefinition* definition);
// The Single groups whose copy a unit's rebuilt object keeps (Model D, D14(b)): the object defines a static symbol of
// the group's name, and the unit holds an omitted copy of it. By group, its name.
std::map<StableId, std::string, std::less<>> replica_kept_groups(const ProjectReplicaRoutes& routes, std::string_view unit,
                                                                 const Object& object);
// The routes without these groups: a unit that keeps a copy compares that group as recorded.
ProjectReplicaRoutes replica_routes_without(const ProjectReplicaRoutes& routes,
                                            const std::map<StableId, std::string, std::less<>>& groups);
// The Single group a name is the linkage of, and its home unit (D14(a) and (c)).
const detail::ReplicatedExportDefinition* replica_group_named(const ProjectReplicaRoutes& routes, std::string_view name);
// The rows of a group whose recorded policy is stale, each with its note: the policy is not applied, so the row
// compares as recorded until the group is reviewed again (Model D, D10 and D20). By symbol or reference ID.
std::map<StableId, std::string, std::less<>> replica_stale_notes(const ProjectReplicaRoutes& routes);
} // namespace diffzilla::diff
