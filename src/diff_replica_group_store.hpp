#pragma once
#include <chrono>
#include "diff_replicated_object.hpp"
#include "replicated_export_projection.hpp"

namespace diffzilla::diff
{
struct PreparedReplicaGroup {
    ReplicatedObjectSummary summary;
    detail::ReplicatedExportRules rules;
    ReplicatedRouteReads reads;
    std::map<StableId, std::string, std::less<>> other_inputs;
};

class ReplicaGroupStore {
public:
    ReplicaGroupStore(const ProjectReadView&, const PeImage&, ExportMode, const NativeTaskControl*);
    std::string key(const ReplicatedDefinitions&, std::string_view group) const;
    std::optional<PreparedReplicaGroup> load(std::string_view key, const ReplicatedDefinitions&);
    void save(std::string_view key, const PreparedReplicaGroup&);
    void prune() const;

private:
    const ProjectReadView& model_;
    const NativeTaskControl* control_;
    std::filesystem::path directory_;
    std::string shared_input_;
    std::vector<const ProjectSymbol*> group_symbols_;
};

const std::string& replica_group_build_identity();

enum class ReplicaGroupStage { Data, Lifecycle, Policy };
void record_replica_group_stage(ReplicaGroupStage, std::chrono::steady_clock::duration) noexcept;
void record_replica_group_preparation(bool reused) noexcept;
}
