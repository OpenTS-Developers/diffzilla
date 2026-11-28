#pragma once
#include "diff_weak_context.hpp"
#include "diffzilla/diff_weak_declarations.hpp"
namespace diffzilla::detail
{
class RevisionEditor;
}
namespace diffzilla::diff
{
struct WeakDeclarationRepairRequest {
    StableId unit;
    // Empty creates a declaration; update requires its exact existing ID.
    StableId declaration, fallback;
    // Primary index into Object::symbols(), not a raw auxiliary-table slot.
    std::size_t base_primary = 0;
};
struct WeakDeclarationFieldFact {
    ProjectReference reference;
    std::uint32_t file_offset = 0, word = 0, destination = 0;
};
struct WeakDeclarationRepairSummary {
    StableId unit, source;
    WeakUnitKind unit_kind = WeakUnitKind::Module;
    std::optional<WeakExternalDeclaration> before;
    WeakExternalDeclaration after;
    WeakReferenceContract captured;
    std::string object_sha256;
    std::uint64_t primary_offset = 0;
    std::uint32_t primary_raw_index = 0, fallback_raw_index = 0;
    bool changed = false, adds_project_feature = false;
    std::size_t affected_projections = 0, retained_bytes = 0;
    std::vector<WeakDeclarationFieldFact> fields;
    std::vector<WeakDecisionEffect> effects;
    std::vector<StableId> refreshed_proofs, cleared_proofs;
};
struct WeakDeclarationRepairData;
// A sealed per-record mapping review. It neither imports an entire object nor
// claims original compiler intent, unconditional addresses or link resolution.
class WeakDeclarationRepair
{
  public:
    WeakDeclarationRepair(const WeakDeclarationRepair&) = default;
    WeakDeclarationRepair& operator=(const WeakDeclarationRepair&) = default;
    const WeakDeclarationRepairSummary& summary() const noexcept;

  private:
    explicit WeakDeclarationRepair(std::shared_ptr<const WeakDeclarationRepairData> d) : data_(std::move(d)) {}
    std::shared_ptr<const WeakDeclarationRepairData> data_;
    friend WeakDeclarationRepair prepare_weak_declaration_repair(ProjectReadView, std::shared_ptr<const PeImage>,
                                                                 Object, WeakDeclarationRepairRequest,
                                                                 const NativeTaskControl*);
    friend bool apply_weak_declaration_repair(detail::RevisionEditor&, const WeakDeclarationRepair&,
                                              std::shared_ptr<const PeImage>, Object, const NativeTaskControl*);
};
WeakDeclarationRepair prepare_weak_declaration_repair(ProjectReadView, std::shared_ptr<const PeImage>, Object,
                                                      WeakDeclarationRepairRequest, const NativeTaskControl* = nullptr);
bool apply_weak_declaration_repair(detail::RevisionEditor&, const WeakDeclarationRepair&,
                                   std::shared_ptr<const PeImage>, Object, const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
