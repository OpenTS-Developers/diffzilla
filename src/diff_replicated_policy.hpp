#pragma once
#include "diff_replicated_lifecycle.hpp"
#include "diffzilla/diff.hpp"
#include <set>
namespace diffzilla::diff
{
struct ReplicatedRolePair {
    StableId home, member;
    bool operator==(const ReplicatedRolePair&) const = default;
};
struct ReplicatedPolicyRequest {
    ReplicatedPolicy policy = ReplicatedPolicy::PerUnit;
    std::vector<ReplicatedRolePair> pairs;
};
struct ReplicatedRoleDifference {
    std::vector<Row> rows;
    std::vector<std::string> diagnostics;
    std::size_t row_count = 0;
    std::uint64_t penalty = 0, maximum_penalty = 0;
    double strict_percent = 0;
    bool complete = false, extent_confirmed = false, equivalent = false;
};
struct ReplicatedRoleComparison {
    ReplicatedRolePair pair;
    StableId copy;
    ReplicatedRoleKind kind = ReplicatedRoleKind::Initializer;
    ReplicatedRoleDifference raw, corresponding;
};
struct ReplicatedPolicyReviewLimits {
    std::size_t visits = 8000000, retained_bytes = 128 * 1024 * 1024;
    std::size_t pairs = 65536, fields = 100000, input_bytes = 16 * 1024 * 1024, storage_owners = 64;
};
struct ReplicatedPolicyReviewSummary {
    StableId group;
    ReplicatedPolicy policy = ReplicatedPolicy::PerUnit;
    // dependency_digest chains the generation 2 data and lifecycle digests; dependency_digest_v1 chains generation 1.
    std::string image_sha256, dependency_digest, dependency_digest_v1, compiler_patch_set_sha256;
    std::vector<ReplicatedRoleComparison> comparisons;
    std::vector<StableId> unpaired_roles;
    std::size_t declared_nonhome_initializers = 0, declared_nonhome_destructors = 0, declared_nonhome_slots = 0;
    std::size_t visits = 0, retained_bytes = 0, input_bytes = 0;
    std::size_t native_proof_steps = 0, native_proof_staging_peak = 0, native_proof_retained = 0;
    bool changes_data_identity = false, suppresses_all_declared_initializers = false;
    bool payload_equivalent = false, ordinary_consumers_routable = false, known_consumer_closed = false;
    bool all_declared_roles_paired = false, comparisons_complete = false, corresponding_roles_equal = false;
    bool original_runtime_checked = true, original_role_omissions_compatible = true;
    std::size_t original_nonhome_data_uses = 0, unrouted_compiler_data_uses = 0;
    // Selected-source comparisons and proposed consequences only. No policy
    // acknowledgement, runtime equivalence, verification marker or output grant.
};
struct ReplicatedDataDigests {
    std::string current, legacy;
    bool payload_equivalent;
};
using ReplicatedReviewDataMemo = std::map<StableId, ReplicatedDataDigests, std::less<>>;

struct ReplicatedPolicyReviewData;
class ReplicatedPolicyReview
{
  public:
    ReplicatedPolicyReview(const ReplicatedPolicyReview&) noexcept = default;
    ReplicatedPolicyReview& operator=(const ReplicatedPolicyReview&) noexcept = default;
    const ReplicatedPolicyReviewSummary& summary() const noexcept;
    // Keep aliases, unknown coverage, indirect transfers and original decisions
    // available to the reviewer beside the selected-role comparison results.
    const ReplicatedDataReviewSummary& data_summary() const noexcept;
    const ReplicatedLifecycleReviewSummary& lifecycle_summary() const noexcept;
    bool is_current(const ProjectReadView&, const PeImage&) const noexcept;
    // Same immutable source used by data/lifecycle review; absent without post-link knowledge.
    const std::shared_ptr<const PostLinkPatchSet>& compiler_bytes() const noexcept;

  private:
    explicit ReplicatedPolicyReview(std::shared_ptr<const ReplicatedPolicyReviewData> d) : data_(std::move(d)) {}
    std::shared_ptr<const ReplicatedPolicyReviewData> data_;
    friend ReplicatedPolicyReview review_replicated_policy(ProjectReadView, std::shared_ptr<const PeImage>,
                                                           ReplicatedDataReview, ReplicatedLifecycleReview,
                                                           ReplicatedPolicyRequest, ReplicatedPolicyReviewLimits,
                                                           const NativeTaskControl*,
                                                           std::set<StableId, std::less<>>*,
                                                           ReplicatedReviewDataMemo*);
};
ReplicatedPolicyReview review_replicated_policy(ProjectReadView, std::shared_ptr<const PeImage>, ReplicatedDataReview,
                                                ReplicatedLifecycleReview, ReplicatedPolicyRequest,
                                                ReplicatedPolicyReviewLimits = {}, const NativeTaskControl* = nullptr,
                                                std::set<StableId, std::less<>>* named_symbols = nullptr,
                                                ReplicatedReviewDataMemo* same_revision_data = nullptr);
} // namespace diffzilla::diff
