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
    std::size_t unscoped_instructions = 0;
    std::optional<ReplicatedStaleGroup> changed_scan;
    std::map<std::string, std::string, std::less<>> changed_scan_facts;
};

class ReplicaGroupStore {
public:
    ReplicaGroupStore(const ProjectReadView&, const PeImage&, ExportMode, const NativeTaskControl*);
    void prepare(const ReplicatedDefinitions&);
    bool has_scoped_scan() const noexcept { return !scan_input_.empty(); }
    std::size_t scoped_instructions() const noexcept { return scoped_instructions_; }
    std::string key(const ReplicatedDefinitions&, std::string_view group) const;
    std::optional<PreparedReplicaGroup> load(std::string_view key, const ReplicatedDefinitions&);
    void save(std::string_view key, const PreparedReplicaGroup&);
    void prune() const;

private:
    const ProjectReadView& model_;
    const PeImage& image_;
    ExportMode mode_;
    const NativeTaskControl* control_;
    std::filesystem::path directory_;
    std::string shared_input_, scan_input_;
    std::size_t scoped_instructions_ = 0;
    std::map<StableId, std::string, std::less<>> function_inputs_;
    std::vector<const ProjectSymbol*> group_symbols_;
};

const std::string& replica_group_build_identity();

enum class ReplicaGroupStage { Data, Lifecycle, Policy };
void record_replica_group_stage(ReplicaGroupStage, std::chrono::steady_clock::duration) noexcept;
void record_replica_group_preparation(bool reused) noexcept;
}
