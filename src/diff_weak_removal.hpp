#pragma once
#include "diff_weak_context.hpp"
#include "diffzilla/project_read.hpp"
#include "diffzilla/weak.hpp"

namespace diffzilla::detail
{
class RevisionEditor;
}
namespace diffzilla::diff
{
enum class WeakRemovalKind { Projection, Declaration, OrdinaryOverride };
struct WeakRemovalRequest {
    WeakRemovalKind kind = WeakRemovalKind::Projection;
    StableId id;
    bool cascade_dependents = false;
};
using WeakRemovalExpression = WeakDecisionExpression;
using WeakRemovalEffect = WeakDecisionEffect;
struct WeakRemovalSummary {
    WeakRemovalRequest request;
    std::vector<StableId> removed_projections, removed_declarations, removed_ordinary_overrides;
    std::vector<WeakExternalDeclaration> removed_declaration_records;
    std::vector<WeakReferenceProjection> removed_projection_records;
    std::vector<WeakOrdinaryOverride> removed_ordinary_records;
    std::vector<WeakRemovalEffect> effects;
    std::vector<StableId> refreshed_proofs, cleared_proofs;
    std::size_t retained_bytes = 0;
    // Provenance sources and the feature gate are intentionally retained.
};
struct WeakRemovalData;
class WeakRemoval
{
  public:
    WeakRemoval(const WeakRemoval&) = default;
    WeakRemoval& operator=(const WeakRemoval&) = default;
    const WeakRemovalSummary& summary() const noexcept;

  private:
    explicit WeakRemoval(std::shared_ptr<const WeakRemovalData> data) : data_(std::move(data)) {}
    std::shared_ptr<const WeakRemovalData> data_;
    friend WeakRemoval prepare_weak_removal(ProjectReadView, std::shared_ptr<const PeImage>, WeakRemovalRequest,
                                            const NativeTaskControl*);
    friend bool apply_weak_removal(detail::RevisionEditor&, const WeakRemoval&, std::shared_ptr<const PeImage>,
                                   const NativeTaskControl*);
};
WeakRemoval prepare_weak_removal(ProjectReadView, std::shared_ptr<const PeImage>, WeakRemovalRequest,
                                 const NativeTaskControl* = nullptr);
bool apply_weak_removal(detail::RevisionEditor&, const WeakRemoval&, std::shared_ptr<const PeImage>,
                        const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
