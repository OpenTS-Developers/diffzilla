#pragma once
#include "diffzilla/project_read.hpp"
#include "diffzilla/weak.hpp"
#include "reference_intent.hpp"
#include <span>
#include <string_view>

namespace diffzilla::detail
{
class WeakDecisionIndex;
}
namespace diffzilla::diff
{
struct WeakDecisionExpression {
    // No weak projection means ordinary canonical/folded intent. A nonempty
    // ordinary_override distinguishes an explicit decision from absence.
    // Neither case claims a final linked destination.
    StableId projection, declaration, fallback;
    std::string weak_name, fallback_name;
    WeakFallbackKind fallback_kind = WeakFallbackKind::Symbol;
    std::int64_t addend = 0;
    std::uint32_t search = 0;
    StableId ordinary_override;
    FoldSourceContext decision_context = FoldSourceContext::Canonical;
    StableId decision_source;
    friend bool operator==(const WeakDecisionExpression&, const WeakDecisionExpression&) = default;
};
struct WeakDecisionEffect {
    StableId unit, source;
    WeakUnitKind unit_kind = WeakUnitKind::Module;
    FoldSourceContext context = FoldSourceContext::Canonical;
    ProjectReference original;
    std::optional<FoldReferenceChoice> ordinary_choice;
    WeakDecisionExpression before, after;
    std::optional<detail::ReferenceIntent> before_intent, after_intent;
    // An inconsistent BEFORE expression can be the reason for the repair.
    // Preserve its problem for review rather than blocking corrective edits.
    std::string before_intent_problem, after_intent_problem;
    bool active = true;
    // A member-default row covers inheritance by future occurrences in this unit.
    bool future_default = false;
    bool effective_decision_changes = false;
};
// Exact scoped decisions to review. Member scopes also enumerate every existing
// occurrence and retain a separate row for future inheritance.
struct WeakDecisionScope {
    // Borrowed only during review; the resulting effects own their fields.
    std::string_view reference, unit, source;
    WeakUnitKind unit_kind = WeakUnitKind::Module;
    FoldSourceContext context = FoldSourceContext::Canonical;
};
struct WeakContextReview {
    std::vector<WeakDecisionEffect> effects;
    std::size_t retained_bytes = 0, visits = 0;
};
struct WeakContextReviewLimits {
    std::size_t visits = 4000000, retained_bytes = 64 * 1024 * 1024, effects = 65536;
};
// Inputs are immutable retained captures. No model mutation or linked result is
// implied. A failed/cancelled bounded review returns no partial capability.
WeakContextReview review_weak_contexts(const ProjectReadView&, const detail::WeakDecisionIndex& before,
                                       const detail::WeakDecisionIndex& after, std::span<const WeakDecisionScope>,
                                       const NativeTaskControl* = nullptr, WeakContextReviewLimits = {});
} // namespace diffzilla::diff
