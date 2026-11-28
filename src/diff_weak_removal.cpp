#include "diff_weak_removal.hpp"
#include "review_work.hpp"
#include "weak_compiler_bytes.hpp"
#include "diff_weak_edit.hpp"
#include "diffzilla/allocation.hpp"
#include "project_read_access.hpp"
#include "revision_editor.hpp"
#include "switch_storage_budget.hpp"
#include "weak_decision_index.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <tuple>

namespace diffzilla::diff
{
struct WeakRemovalData : WeakEditPlan {
    ProjectReadView before;
    std::shared_ptr<const PeImage> image;
    WeakRemovalSummary summary;
    WeakRemovalData(ProjectReadView p, std::shared_ptr<const PeImage> i) : before(std::move(p)), image(std::move(i)) {}
};
namespace
{
void need(bool value, std::string_view why)
{
    if (!value)
        throw ValidationError("Weak removal: " + std::string(why));
}
bool image_matches(const ProjectReadView& p, const PeImage& image)
{
    return p.image().sha256 == image.sha256() && p.image().image_base == image.image_base() &&
           p.image().image_size == image.image_size();
}
struct Budget {
    const NativeTaskControl* control;
    WeakRemovalSummary& summary;
    std::size_t work = 0, work_limit = 4000000;
    void step()
    {
        detail::task_checkpoint(control);
        need(++work <= work_limit, "context review work limit exceeded");
    }
    void charge(std::size_t bytes)
    {
        constexpr std::size_t limit = 64ull * 1024 * 1024;
        need(bytes <= limit && summary.retained_bytes <= limit - bytes, "The review exceeded its memory limit");
        summary.retained_bytes += bytes;
    }
};

} // namespace
const WeakRemovalSummary& WeakRemoval::summary() const noexcept { return data_->summary; }
WeakRemoval prepare_weak_removal(ProjectReadView model, std::shared_ptr<const PeImage> image,
                                 WeakRemovalRequest request, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(model.valid() && model.structurally_validated() && image && image_matches(model, *image),
         "requires a revision and its verified original image");
    need(!request.id.empty(), "requires a matching stored decision ID");
    need(request.kind == WeakRemovalKind::Projection || request.kind == WeakRemovalKind::Declaration ||
             request.kind == WeakRemovalKind::OrdinaryOverride,
         "unknown removal kind");
    need(!request.cascade_dependents || request.kind == WeakRemovalKind::Declaration,
         "cascade applies only to a declaration removal");
    auto data = std::make_shared<WeakRemovalData>(model, image);
    auto& summary = data->summary;
    summary.request = std::move(request);
    Budget review{control, summary};
    review.work_limit = detail::review_work_limit(model);
    const detail::WeakDecisionIndex old_decisions(detail::weak_externals_for_context(model, *image, {}, 128u * 1024 * 1024, control), control);
    const auto& weak = old_decisions.model();
    if (summary.request.kind == WeakRemovalKind::Projection) {
        const auto at = std::ranges::find(weak.projections, summary.request.id, &WeakReferenceProjection::id);
        need(at != weak.projections.end(), "no projection with that ID");
        summary.removed_projections.push_back(at->id);
    } else if (summary.request.kind == WeakRemovalKind::OrdinaryOverride) {
        const auto at = std::ranges::find(weak.ordinary_overrides, summary.request.id, &WeakOrdinaryOverride::id);
        need(at != weak.ordinary_overrides.end(), "no not-weak decision with that ID");
        summary.removed_ordinary_overrides.push_back(at->id);
    } else {
        const auto at = std::ranges::find(weak.declarations, summary.request.id, &WeakExternalDeclaration::id);
        need(at != weak.declarations.end(), "no declaration with that ID");
        summary.removed_declarations.push_back(at->id);
        for (const auto& p : weak.projections) {
            review.step();
            if (p.declaration_id == at->id)
                summary.removed_projections.push_back(p.id);
        }
        need(summary.removed_projections.empty() || summary.request.cascade_dependents,
             "declaration still has projections; review dependent removal");
    }
    const std::set<StableId> removed_projections(summary.removed_projections.begin(),
                                                 summary.removed_projections.end());
    const std::set<StableId> removed_declarations(summary.removed_declarations.begin(),
                                                  summary.removed_declarations.end());
    for (const auto& p : weak.projections) {
        review.step();
        if (!removed_projections.contains(p.id))
            continue;
        review.charge(sizeof(p) + p.id.size() + p.reference_id.size() + p.declaration_id.size() + p.source_id.size() +
                      p.provenance.size());
        summary.removed_projection_records.push_back(p);
    }
    for (const auto& d : weak.declarations) {
        review.step();
        if (!removed_declarations.contains(d.id))
            continue;
        review.charge(sizeof(d) + d.id.size() + d.unit_id.size() + d.module_id.size() + d.name.size() +
                      d.fallback_id.size() + d.fallback_name.size() + d.provenance.size());
        summary.removed_declaration_records.push_back(d);
    }
    for (const auto& ordinary : weak.ordinary_overrides) {
        review.step();
        if (std::ranges::find(summary.removed_ordinary_overrides, ordinary.id) ==
            summary.removed_ordinary_overrides.end())
            continue;
        review.charge(sizeof(ordinary) + ordinary.id.size() + ordinary.reference_id.size() + ordinary.unit_id.size() +
                      ordinary.module_id.size() + ordinary.source_id.size() + ordinary.provenance.size());
        summary.removed_ordinary_records.push_back(ordinary);
    }
    Project before = model.materialize();
    detail::SwitchProofBudget budget;
    budget.control = control;
    detail::ScopedSwitchProofBudget scope(budget);
    const auto proof_before = capture_weak_edit_before(before, *image, budget);
    Project after = before;
    std::vector<Operation> removals;
    for (const auto& id : summary.removed_projections) {
        review.step();
        review.charge(sizeof(StableId) + id.size());
        removals.emplace_back(MetadataOperation{MetadataKind::Evidence, id, EditMode::Remove, {}});
    }
    for (const auto& id : summary.removed_ordinary_overrides) {
        review.step();
        review.charge(sizeof(StableId) + id.size());
        removals.emplace_back(MetadataOperation{MetadataKind::Evidence, id, EditMode::Remove, {}});
    }
    for (const auto& id : summary.removed_declarations) {
        review.step();
        review.charge(sizeof(StableId) + id.size());
        removals.emplace_back(MetadataOperation{MetadataKind::Evidence, id, EditMode::Remove, {}});
    }
    execute_weak_edit(after, data->operations, std::move(removals), *image, control);
    const detail::WeakDecisionIndex next_decisions(detail::weak_externals_for_context(after, *image, {}, 128u * 1024 * 1024, control), control);
    std::vector<WeakDecisionScope> scopes;
    std::map<std::string_view, const WeakExternalDeclaration*> declarations;
    for (const auto& declaration : weak.declarations) {
        review.step();
        declarations.emplace(declaration.id, &declaration);
    }
    for (const auto& projection : summary.removed_projection_records) {
        review.step();
        const auto& declaration = *declarations.at(projection.declaration_id);
        scopes.push_back({projection.reference_id, declaration.unit_id, projection.source_id, declaration.unit_kind,
                          projection.context});
    }
    for (const auto& ordinary : summary.removed_ordinary_records) {
        review.step();
        scopes.push_back(
            {ordinary.reference_id, ordinary.unit_id, ordinary.source_id, ordinary.unit_kind, ordinary.context});
    }
    auto contexts = review_weak_contexts(model, old_decisions, next_decisions, scopes, control);
    review.charge(contexts.retained_bytes);
    summary.effects = std::move(contexts.effects);
    refresh_weak_edit_proofs(before, after, *image, *data, budget, proof_before);
    summary.refreshed_proofs = data->refreshed_proofs;
    summary.cleared_proofs = data->cleared_proofs;
    invalidate_fold_verification(after);
    detail::validate_structure(after, control);
    detail::task_progress(control, "weak-removal-ready", 1, 1);
    return WeakRemoval(std::move(data));
}
bool apply_weak_removal(detail::RevisionEditor& editor, const WeakRemoval& removal,
                        std::shared_ptr<const PeImage> image, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto data = removal.data_;
    need(detail::ProjectReadAccess::same_source(editor.draft(), data->before),
         "reviewed revision is stale; prepare a new review");
    need(image && image_matches(editor.draft(), *image) && image->sha256() == data->image->sha256(),
         "reviewed original image changed");
    return apply_weak_edit_plan(editor, *data, std::move(image), "Remove reviewed weak decisions", control);
}
} // namespace diffzilla::diff
