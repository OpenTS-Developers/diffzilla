#include "diff_weak_edit.hpp"
#include "data_view.hpp"
#include "diffzilla/allocation.hpp"
#include "json.hpp"
#include "operations_execution.hpp"
#include "revision_editor.hpp"
#include "source_classification.hpp"
#include "switch_storage_budget.hpp"
#include "switch_storage_v2.hpp"
#include <algorithm>
#include <set>
namespace diffzilla::diff
{
namespace
{
using Json = nlohmann::json;
void need(bool value, std::string_view why)
{
    if (!value)
        throw ValidationError("Weak edit: " + std::string(why));
}
} // namespace
void execute_weak_edit(Project& p, std::vector<Operation>& all, std::vector<Operation> next, const PeImage& image,
                       const NativeTaskControl* control)
{
    (void)detail::execute_operation_sequence(p, next, &image, control);
    all.insert(all.end(), std::make_move_iterator(next.begin()), std::make_move_iterator(next.end()));
}
void refresh_weak_edit_proofs(const Project& before, Project& after, const PeImage& image, WeakEditPlan& data,
                              detail::SwitchProofBudget& budget, const WeakEditBefore& prepared)
{
    const auto& ordinary = prepared.ordinary;
    const auto& classifications = prepared.classifications;
    std::vector<detail::SwitchReproofRoot> views, classes, switches;
    for (const auto& table : before.extra_tables)
        if (table.path.starts_with("evidence/"))
            for (const auto& row : table.rows) {
                budget.step();
                if (row.size() != 6)
                    continue;
                auto* list =
                    row[1] == "ordinary-data-view-v1"                ? &views
                    : row[1] == "reference-source-classification-v1" ? &classes
                    : row[1] == "function-owned-switch-storage-v2" || row[1] == "function-owned-comparison-storage-v1"
                        ? &switches
                        : nullptr;
                if (!list)
                    continue;
                need(list->size() < 64, "Too many records to recheck");
                auto descriptor = Json::parse(row[5]);
                need(descriptor.is_object() && descriptor.contains("dependency_digest"),
                     "The saved verification record has no digest");
                descriptor["dependency_digest"] = "";
                list->push_back({row[2], row[0], descriptor.dump()});
            }
    const auto adopt = [&](detail::SwitchReproofResult result) {
        std::set<StableId> affected(result.affected_evidence_ids.begin(), result.affected_evidence_ids.end());
        std::vector<Operation> updates;
        for (const auto& update : result.updates)
            if (affected.contains(update.evidence_id)) {
                updates.emplace_back(MetadataOperation{
                    MetadataKind::Evidence, update.evidence_id, EditMode::Update, {{"detail", update.detail}}});
                data.refreshed_proofs.push_back(update.evidence_id);
            }
        execute_weak_edit(after, data.operations, std::move(updates), image, budget.control);
    };
    if (!classes.empty()) {
        detail::ScopedSwitchProofStaging temp(budget);
        need(bool(classifications), "Classification before the edit has not been verified");
        adopt(
            detail::reprove_reference_source_classifications(before, after, image, *classifications, classes, budget));
    }
    if (!views.empty()) {
        detail::ScopedSwitchProofStaging temp(budget);
        need(bool(ordinary), "The data view before the edit has not been verified");
        adopt(detail::reprove_ordinary_data_views(before, after, image, *ordinary, views, budget));
    }
    if (!switches.empty()) {
        detail::ScopedSwitchProofStaging temp(budget);
        adopt(detail::reprove_switch_storage_v2(before, after, image, switches, budget));
    }
    validate_switch_storage_adoption(before, after, &image, budget.control);
    need(before.fold_groups.size() <= 4096, "fold verification record roster exceeds review bound");
    std::size_t affected_folds = 0;
    for (const auto& old : before.fold_groups)
        if (!old.verification_digest.empty()) {
            detail::task_checkpoint(budget.control);
            auto& group = *std::ranges::find(after.fold_groups, old.id, &FoldGroup::id);
            const auto old_digest = fold_dependency_digest(before, old.id);
            const bool revoked = std::ranges::any_of(before.fold_members, [&](const auto& m) {
                return m.group_id == old.id && m.declaration != DeclarationStatus::Verified;
            });
            if (old.verification_digest != old_digest || revoked) {
                group.verification_digest.clear();
                data.cleared_proofs.push_back(group.id);
                continue;
            }
            const auto digest = fold_dependency_digest(after, group.id);
            if (digest == group.verification_digest)
                continue;
            need(++affected_folds <= 64, "affected fold verification record limit exceeded");
            const auto before_proof = preview_fold_verification(before, image, old.id, budget.control);
            need(before_proof.valid && before_proof.dependency_digest == old.verification_digest,
                 "affected fold seal is stale; verify it before repair");
            const auto proof = preview_fold_verification(after, image, group.id, budget.control);
            need(proof.valid && proof.dependency_digest == digest, "reviewed fold verification record failed after projection");
            group.verification_digest = digest;
            data.fold_seals.emplace_back(group.id, digest);
            data.refreshed_proofs.push_back(group.id);
        }
}

WeakEditBefore capture_weak_edit_before(const Project& before, const PeImage& image, detail::SwitchProofBudget& budget)
{
    detail::enable_switch_proof_reuse(budget, image);
    (void)function_switch_storage(before, &image, {}, budget.control);
    WeakEditBefore result;
    if (before.required_features.contains("ordinary-data-view"))
        result.ordinary = detail::capture_ordinary_data_view_reproof_before(before, image, budget.control);
    if (before.required_features.contains("reference-source-classification"))
        result.classifications = detail::capture_source_classification_reproof_before(before, image, budget.control);
    return result;
}
void execute_weak_edit_plan(Project& candidate, const WeakEditPlan& plan, const PeImage* image,
                            const NativeTaskControl* control)
{
    const Project before = candidate;
    (void)detail::execute_operation_sequence(candidate, plan.operations, image, control);
    for (const auto& [id, digest] : plan.fold_seals) {
        auto at = std::ranges::find(candidate.fold_groups, id, &FoldGroup::id);
        need(at != candidate.fold_groups.end() && fold_dependency_digest(candidate, id) == digest,
             "reviewed fold dependency changed");
        at->verification_digest = digest;
    }
    validate_switch_storage_adoption(before, candidate, image, control);
}
bool apply_weak_edit_plan(detail::RevisionEditor& editor, const WeakEditPlan& plan,
                          std::shared_ptr<const PeImage> image, std::string label, const NativeTaskControl* control)
{
    const WeakEditPlan* plans[] = {&plan};
    return apply_weak_edit_plans(editor, plans, std::move(image), std::move(label), control);
}
bool apply_weak_edit_plans(detail::RevisionEditor& editor, std::span<const WeakEditPlan* const> plans,
                           std::shared_ptr<const PeImage> image, std::string label, const NativeTaskControl* control)
{
    detail::SwitchProofBudget budget;
    budget.control = control;
    detail::ScopedSwitchProofBudget proof_scope(budget);
    return editor.apply(
        std::move(label),
        [&](Project& candidate) {
            for (const auto* plan : plans)
                execute_weak_edit_plan(candidate, *plan, image.get(), control);
        },
        control, image.get());
}
} // namespace diffzilla::diff
