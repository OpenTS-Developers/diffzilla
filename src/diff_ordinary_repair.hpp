#pragma once
#include "diff_weak_context.hpp"

namespace diffzilla::detail
{
class RevisionEditor;
}
namespace diffzilla::diff
{
struct OrdinaryRepairRequest {
    StableId unit, reference;
    FoldSourceContext context = FoldSourceContext::Canonical;
    StableId source;
};
struct OrdinaryScopeChoice {
    FoldSourceContext context = FoldSourceContext::Canonical;
    StableId source;
    std::string name;
    bool enabled = true;
};
struct OrdinaryScopeChoices {
    std::vector<OrdinaryScopeChoice> choices;
    std::size_t retained_bytes = 0;
};
// Owned browsing facts, not authority to mutate. Exact IDs only; no image or
// rebuilt object is needed to inspect existing canonical/member/occurrence scopes.
OrdinaryScopeChoices ordinary_reference_scopes(ProjectReadView, StableId unit, StableId reference,
                                               const NativeTaskControl* = nullptr);
struct OrdinaryRepairSummary {
    OrdinaryRepairRequest request;
    WeakUnitKind unit_kind = WeakUnitKind::Module;
    StableId ordinary, evidence_source;
    ProjectReference original;
    std::string image_sha256;
    std::uint32_t file_offset = 0, original_word = 0, intended_value = 0;
    bool absolute = false, changed = false, adds_project_feature = false;
    std::optional<WeakReferenceProjection> replaced_projection;
    std::optional<WeakExternalDeclaration> retained_declaration;
    std::optional<WeakOrdinaryOverride> existing_ordinary;
    std::vector<WeakDecisionEffect> effects;
    std::vector<StableId> refreshed_proofs, cleared_proofs;
    std::size_t retained_bytes = 0;
};
struct OrdinaryRepairData;
// Explicit mapping intent backed by the exact original field. It does not prove
// the original compiler's expression, inspect a build output, or resolve a link.
class OrdinaryRepair
{
  public:
    OrdinaryRepair(const OrdinaryRepair&) = default;
    OrdinaryRepair& operator=(const OrdinaryRepair&) = default;
    const OrdinaryRepairSummary& summary() const noexcept;

  private:
    explicit OrdinaryRepair(std::shared_ptr<const OrdinaryRepairData> data) : data_(std::move(data)) {}
    std::shared_ptr<const OrdinaryRepairData> data_;
    friend OrdinaryRepair prepare_ordinary_repair(ProjectReadView, std::shared_ptr<const PeImage>,
                                                  OrdinaryRepairRequest, const NativeTaskControl*);
    friend bool apply_ordinary_repair(detail::RevisionEditor&, const OrdinaryRepair&, std::shared_ptr<const PeImage>,
                                      const NativeTaskControl*);
};
OrdinaryRepair prepare_ordinary_repair(ProjectReadView, std::shared_ptr<const PeImage>, OrdinaryRepairRequest,
                                       const NativeTaskControl* = nullptr);
bool apply_ordinary_repair(detail::RevisionEditor&, const OrdinaryRepair&, std::shared_ptr<const PeImage>,
                           const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
