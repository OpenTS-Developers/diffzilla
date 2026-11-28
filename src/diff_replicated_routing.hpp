#pragma once
#include "diff_replicated_policy.hpp"
#include "diff_weak_context.hpp"
namespace diffzilla::diff
{
enum class ReplicatedRouteTargetKind { Symbol, Anchor, Fixed, Member, Group, GroupAlias, Role };
struct ReplicatedRouteTarget {
    ReplicatedRouteTargetKind kind = ReplicatedRouteTargetKind::Symbol;
    StableId target, group, home_copy, copy, role;
    std::string name;
    TargetValue original_anchor;
    std::int64_t addend = 0, alias_offset = 0;
    SymbolKind symbol_kind = SymbolKind::Data;
    SymbolBinding binding = SymbolBinding::Local;
    bool operator==(const ReplicatedRouteTarget&) const = default;
};
enum class ReplicatedRouteStatus { Preserved, Redirected, Numeric, Unresolved, NeedsChoice, Unavailable };
struct ReplicatedRouteChoice {
    // Exactly one selector. A weak fallback choice belongs to the declaration,
    // since all its references share the same conditional fallback.
    StableId reference, declaration, copy;
    FoldSourceContext context = FoldSourceContext::Canonical;
    StableId source;
};
struct ReplicatedRoutingRequest {
    StableId unit;
    ExportMode mode = ExportMode::Unfolded;
    FoldSourceContext context = FoldSourceContext::Canonical;
    StableId source;
    std::vector<ReplicatedRouteChoice> choices;
};
struct ReplicatedReferenceRoute {
    WeakDecisionEffect selected;
    std::optional<ReplicatedRouteTarget> before, after;
    // Original word and compiler word remain separate; neither is a symbol address.
    std::optional<std::uint32_t> file_offset, word, compiler_word;
    std::vector<StableId> candidate_copies;
    ReplicatedRouteStatus status = ReplicatedRouteStatus::Unavailable;
    std::string reason;
    // Original observations agree with raw words and selected intent agrees with compiler words.
    bool original_consistent = false, weak_fallback = false;
};
struct ReplicatedWeakRoute {
    WeakExternalDeclaration original;
    ReplicatedRouteTarget before;
    std::optional<ReplicatedRouteTarget> after;
    std::vector<StableId> candidate_copies;
    ReplicatedRouteStatus status = ReplicatedRouteStatus::Unavailable;
    std::string reason;
};
struct ReplicatedRoutingLimits {
    std::size_t visits = 8000000, retained_bytes = 128 * 1024 * 1024, fields = 65536, choices = 4096;
};
struct ReplicatedRoutingSummary {
    StableId group, unit, source;
    ReplicatedPolicy policy = ReplicatedPolicy::PerUnit;
    ExportMode mode = ExportMode::Unfolded;
    FoldSourceContext context = FoldSourceContext::Canonical;
    std::string image_sha256, dependency_digest, source_name, compiler_patch_set_sha256;
    std::uint64_t source_proof_bytes = 0;
    bool source_proof_checked = false;
    std::vector<ReplicatedReferenceRoute> references;
    std::vector<ReplicatedWeakRoute> declarations;
    std::vector<StableId> retained_roles;
    std::size_t visits = 0, retained_bytes = 0;
    bool references_resolved = false, declarations_resolved = false;
    // Scoped symbolic routing facts only. This neither places definitions nor
    // omits bytes/roles, proves lifecycle closure, or grants output authority.
};
struct ReplicatedRoutingData;
class ReplicatedRoutingReview
{
  public:
    ReplicatedRoutingReview(const ReplicatedRoutingReview&) noexcept = default;
    ReplicatedRoutingReview& operator=(const ReplicatedRoutingReview&) noexcept = default;
    const ReplicatedRoutingSummary& summary() const noexcept;
    bool is_current(const ProjectReadView&, const PeImage&) const noexcept;

  private:
    explicit ReplicatedRoutingReview(std::shared_ptr<const ReplicatedRoutingData> data) : data_(std::move(data)) {}
    std::shared_ptr<const ReplicatedRoutingData> data_;
    friend ReplicatedRoutingReview review_replicated_routing(ProjectReadView, std::shared_ptr<const PeImage>,
                                                             ReplicatedPolicyReview, ReplicatedRoutingRequest,
                                                             ReplicatedRoutingLimits, const NativeTaskControl*);
};
ReplicatedRoutingReview review_replicated_routing(ProjectReadView, std::shared_ptr<const PeImage>,
                                                  ReplicatedPolicyReview, ReplicatedRoutingRequest,
                                                  ReplicatedRoutingLimits = {}, const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
