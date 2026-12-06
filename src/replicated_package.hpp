#pragma once
#include "diffzilla/project.hpp"
#include <map>
namespace diffzilla::diff
{
struct ProjectReplicaRoutes;
}
namespace diffzilla::detail
{
using ReplicaPackageRow = std::vector<std::string>;
using ReplicaPackageTables = std::map<std::string, std::vector<ReplicaPackageRow>>;
const std::map<std::string, ReplicaPackageRow>& replica_package_headers();
// One exported unit and its definitions: each package symbol ID with the original symbol it lowers.
struct ReplicaPackageUnit {
    StableId unit;
    std::vector<std::pair<StableId, StableId>> symbols;
};
// The adopted policy as a package carries it. Objects keep every copy in its real module (Model D, D25), so these
// tables say what the policy changes in a comparison: where a reference to a copy goes, which rows are omitted, and
// which definitions the comparison leaves out. A package report applies them as the unit report does.
ReplicaPackageTables replica_package_tables(const ProjectReadView&, const diff::ProjectReplicaRoutes&, ExportMode,
                                            const std::vector<ReplicaPackageUnit>& exported,
                                            const NativeTaskControl* = nullptr);
} // namespace diffzilla::detail
