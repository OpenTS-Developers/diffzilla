#pragma once
#include "diffzilla/operations.hpp"
#include "diffzilla/project_read.hpp"
namespace diffzilla::detail
{
class RevisionEditor;
struct SwitchProofBudget;
struct OrdinaryDataViewReproofBefore;
struct SourceClassificationReproofBefore;
} // namespace diffzilla::detail
namespace diffzilla::diff
{
struct WeakEditPlan {
    std::vector<Operation> operations;
    std::vector<std::pair<StableId, std::string>> fold_seals;
    std::vector<StableId> refreshed_proofs, cleared_proofs;
};
struct WeakEditBefore {
    std::shared_ptr<const detail::OrdinaryDataViewReproofBefore> ordinary;
    std::shared_ptr<const detail::SourceClassificationReproofBefore> classifications;
};
// Explicit bounded reviews share the same image-backed proof predicates and
// adoption path. This helper does not authorize a filesystem write or build.
WeakEditBefore capture_weak_edit_before(const Project&, const PeImage&, detail::SwitchProofBudget&);
void execute_weak_edit(Project&, std::vector<Operation>&, std::vector<Operation>, const PeImage&,
                       const NativeTaskControl*);
void refresh_weak_edit_proofs(const Project&, Project&, const PeImage&, WeakEditPlan&, detail::SwitchProofBudget&,
                              const WeakEditBefore&);
bool apply_weak_edit_plan(detail::RevisionEditor&, const WeakEditPlan&, std::shared_ptr<const PeImage>, std::string,
                          const NativeTaskControl*);
} // namespace diffzilla::diff
