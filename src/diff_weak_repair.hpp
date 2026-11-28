#pragma once
#include "diff_project.hpp"
#include "diff_weak_context.hpp"
#include "diffzilla/weak.hpp"

namespace diffzilla::detail
{
class RevisionEditor;
}
namespace diffzilla::diff
{
struct WeakRepairRequest {
    StableId selector, unit, reference, fallback;
    std::size_t base_symbol = 0;
    std::uint32_t base_offset = 0;
    // Empty uses the physical canonical field or this exact emitted occurrence.
    std::optional<FoldSourceContext> context;
};
struct WeakRepairSummary {
    StableId unit, reference, fallback, declaration, projection, source, original_target;
    std::string before_expression;
    FoldSourceContext context = FoldSourceContext::Canonical;
    StableId context_id;
    std::string weak_name, fallback_name, object_sha256;
    std::uint32_t original_source = 0, original_destination = 0, base_offset = 0, search = 0;
    std::uint32_t weak_raw_index = 0, fallback_raw_index = 0;
    std::int64_t original_addend = 0, projected_addend = 0;
    std::size_t affected_projections = 0;
    bool changed = false, creates_declaration = false, creates_projection = false, changes_declaration = false;
    std::vector<StableId> refreshed_proofs, cleared_proofs;
    bool adds_project_feature = false;
    std::optional<WeakOrdinaryOverride> replaced_ordinary;
    std::vector<WeakDecisionEffect> effects;
    std::size_t retained_bytes = 0;
};
struct WeakRepairData;
// An exact retained-input review, not a mutable operation list. No filesystem
// access, save, build or whole-link resolution is authorized by this capability.
class WeakRepair
{
  public:
    WeakRepair(const WeakRepair&) = default;
    WeakRepair& operator=(const WeakRepair&) = default;
    const WeakRepairSummary& summary() const noexcept;

  private:
    explicit WeakRepair(std::shared_ptr<const WeakRepairData> data) : data_(std::move(data)) {}
    std::shared_ptr<const WeakRepairData> data_;
    friend WeakRepair prepare_weak_repair(ProjectReadView, std::shared_ptr<const PeImage>, Object, WeakRepairRequest,
                                          const NativeTaskControl*);
    friend bool apply_weak_repair(detail::RevisionEditor&, const WeakRepair&, std::shared_ptr<const PeImage>, Object,
                                  const NativeTaskControl*);
};
WeakRepair prepare_weak_repair(ProjectReadView, std::shared_ptr<const PeImage>, Object, WeakRepairRequest,
                               const NativeTaskControl* = nullptr);
bool apply_weak_repair(detail::RevisionEditor&, const WeakRepair&, std::shared_ptr<const PeImage>, Object,
                       const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
