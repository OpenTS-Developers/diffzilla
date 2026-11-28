#pragma once
#include "diff_replicated_routing.hpp"
#include <span>
namespace diffzilla::diff
{
struct ReplicatedAliasDisposition;
struct ReplicatedWeakDataDeclaration {
    StableId group;
    WeakExternalDeclaration original;
    ReplicatedRouteTarget projected;
};
struct ReplicatedWeakDataReference {
    StableId group, reference, declaration, projection;
    WeakUnitKind unit_kind = WeakUnitKind::Module;
    StableId unit;
    Rva source;
    std::uint32_t original_destination = 0;
    std::int64_t original_addend = 0, emitted_addend = 0;
    FoldSourceContext context = FoldSourceContext::Canonical;
    StableId context_source;
    bool active = true, future_default = false;
};
struct ReplicatedWeakDataSource {
    StableId group, unit, source;
    WeakUnitKind unit_kind = WeakUnitKind::Module;
    FoldSourceContext context = FoldSourceContext::Canonical;
    std::string routing_digest;
    std::uint64_t proof_bytes = 0;
    bool proof_checked = false;
};
struct ReplicatedWeakDataContext {
    WeakDecisionEffect selected;
    ReplicatedRouteTarget projected;
};

struct ReplicatedWeakDataLimits {
    std::size_t visits = 8000000, retained_bytes = 128 * 1024 * 1024;
};
struct ReplicatedWeakDataSummary {
    std::vector<ReplicatedWeakDataDeclaration> declarations;
    std::vector<ReplicatedWeakDataReference> references;
    std::vector<ReplicatedWeakDataSource> sources;
    std::vector<ReplicatedWeakDataContext> contexts;
    std::size_t visits = 0, retained_bytes = 0;
};
// Exact native declarations/projections plus saved alias choices. This is not
// linker resolution, copied-data payload normalization or an output capability.
// Source reviews retain member inheritance, ordinary suppression and disabled occurrences.
ReplicatedWeakDataSummary review_replicated_weak_data(ProjectReadView, std::shared_ptr<const PeImage>,
                                                      const ReplicatedPolicyReview&,
                                                      std::span<const ReplicatedAliasDisposition>,
                                                      ReplicatedWeakDataLimits = {},
                                                      const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
