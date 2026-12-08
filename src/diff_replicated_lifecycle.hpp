#pragma once
#include "diff_replicated_review.hpp"
#include <set>
namespace diffzilla::diff
{
enum class ReplicatedLifecycleNodeKind { Function, Storage, Slot };
enum class ReplicatedLifecycleEdgeKind { Field, Call, Branch, Memory, Immediate };
struct ReplicatedLifecycleNode {
    ReplicatedLifecycleNodeKind kind = ReplicatedLifecycleNodeKind::Function;
    StableId owner;
    Rva start;
    std::uint64_t size = 0;
    std::vector<StableId> roles, copies, other_roles, aliases;
    std::string payload_sha256;
    bool extent_confirmed = false, backed = false, unique_owner = false;
    bool decoded = false, shared = false, contextual = false, image_root = false;
    // Candidate for further review only. Never an emission/omission capability.
    bool nonhome_candidate = false, retained_by_known_use = false;
};
struct ReplicatedLifecycleRoleFact {
    ReplicatedRole original;
    std::size_t node = 0;
    bool relationship_observed = false;
};
struct ReplicatedLifecycleEdge {
    ReplicatedLifecycleEdgeKind kind = ReplicatedLifecycleEdgeKind::Field;
    Rva source;
    std::uint8_t width = 0;
    std::optional<Rva> instruction;
    std::optional<ProjectReference> original;
    // Destination belongs to the chosen byte source. Original observations
    // remain separate when a compiler capture is used.
    std::optional<TargetValue> destination, original_destination;
    std::vector<std::size_t> source_nodes, target_nodes;
    std::vector<StableId> target_copies;
    // Accepted native symbol/anchor expressions need definitions even when a
    // signed addend resolves outside those definitions' physical spans.
    // These are linkage dependencies, never observed execution/use paths.
    std::vector<std::size_t> symbolic_target_nodes;
    std::vector<StableId> symbolic_target_copies;
    std::vector<StableId> symbolic_target_owners; // Exact contribution-anchor dependencies.
    StableId source_function;
    bool strong = false, consistent = false, contextual = false, indexed = false;
    bool writes = false; // A decoded memory operand the instruction writes.
};
struct ReplicatedLifecycleReviewLimits {
    std::size_t visits = 16000000, retained_bytes = 128 * 1024 * 1024;
    std::size_t nodes = 4096, edges = 100000, functions = 100000, instructions = 1000000;
    std::size_t function_bytes = 65536, total_code_bytes = 16 * 1024 * 1024, storage_owners = 64;
};
struct ReplicatedOriginalRuntimeAudit {
    std::string dependency_digest, dependency_digest_v1;
    std::vector<ReplicatedLifecycleNode> nodes;
    std::vector<ReplicatedLifecycleEdge> edges;
    std::vector<Diagnostic> diagnostics;
    std::vector<StableId> retained_roles;
    // Raw edge ordinals with retained sources and nonhome data destinations.
    // These require routing evidence, never automatic reopening of decisions.
    std::vector<std::size_t> nonhome_data_uses, unrouted_data_uses;
    std::size_t visits = 0, retained_bytes = 0, instructions = 0, functions_scanned = 0, unscanned_functions = 0;
    std::size_t indirect_transfers = 0;
    std::uint64_t code_bytes = 0, unscanned_executable_bytes = 0;
    bool scope_checked = false, role_omissions_compatible = false;
    // Declared/decoded scope only; no claim about every runtime use or output.
};
struct ReplicatedLifecycleReviewSummary {
    StableId group;
    // dependency_digest is generation 2, which leaves out function names, role names and the allocations of
    // functions outside the group; dependency_digest_v1 is the first formula, which older records store.
    std::string image_sha256, dependency_digest, dependency_digest_v1, compiler_patch_set_sha256;
    std::vector<ReplicatedLifecycleNode> nodes;
    std::vector<ReplicatedLifecycleRoleFact> roles;
    std::vector<ReplicatedLifecycleEdge> edges;
    std::vector<Diagnostic> diagnostics;
    std::optional<ReplicatedOriginalRuntimeAudit> original_runtime;
    std::size_t visits = 0, retained_bytes = 0, instructions = 0, functions_scanned = 0, unscanned_functions = 0;
    std::size_t indirect_transfers = 0, address_hints = 0, unparsed_image_roots = 0;
    std::size_t native_proof_steps = 0, native_proof_staging_peak = 0, native_proof_retained = 0;
    std::uint64_t code_bytes = 0, unscanned_executable_bytes = 0;
    bool data_payload_equivalent = false, home_has_initializer = false, nonhome_has_initializer = false;
    bool declared_relationships_observed = false, known_consumer_closed = false;
    // No decoded instruction outside a copy's own initializer writes that copy.
    bool copies_constant = false;
    // Every copy without an initializer of its own is read by some group's initializer.
    bool constants_read = false;
    // Each member's initializer, destructor and slots lie in its copy's module, and a recorded slot reaches each initializer.
    bool parts_in_place = false;
    // Known mapping/decoder consumers only. No assertion about all runtime uses,
    // lifecycle completeness, source equivalence, policy adoption or output.
};
struct ReplicatedLifecycleReviewData;
class ReplicatedLifecycleReview
{
  public:
    ReplicatedLifecycleReview(const ReplicatedLifecycleReview&) noexcept = default;
    ReplicatedLifecycleReview& operator=(const ReplicatedLifecycleReview&) noexcept = default;
    const ReplicatedLifecycleReviewSummary& summary() const noexcept;
    bool is_current(const ProjectReadView&, const PeImage&) const noexcept;

  private:
    explicit ReplicatedLifecycleReview(std::shared_ptr<const ReplicatedLifecycleReviewData> d) : data_(std::move(d)) {}
    std::shared_ptr<const ReplicatedLifecycleReviewData> data_;
    friend ReplicatedLifecycleReview review_replicated_lifecycle(ProjectReadView, std::shared_ptr<const PeImage>,
                                                                 ReplicatedDataReview, ReplicatedLifecycleReviewLimits,
                                                                 const NativeTaskControl*,
                                                                 std::set<StableId, std::less<>>*);
};
ReplicatedLifecycleReview review_replicated_lifecycle(ProjectReadView, std::shared_ptr<const PeImage>,
                                                      ReplicatedDataReview, ReplicatedLifecycleReviewLimits = {},
                                                      const NativeTaskControl* = nullptr,
                                                      std::set<StableId, std::less<>>* named_symbols = nullptr);
} // namespace diffzilla::diff
