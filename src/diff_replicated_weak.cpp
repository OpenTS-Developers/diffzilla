#include "diff_replicated_weak.hpp"
#include "weak_compiler_bytes.hpp"
#include "diff_replicated_adoption.hpp"
#include "project_read_access.hpp"
#include "review_work.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <tuple>
namespace diffzilla::diff
{
namespace
{
void need(bool yes, std::string_view why)
{
    if (!yes)
        throw ValidationError("Replicated weak data: " + std::string(why));
}
struct Budget {
    ReplicatedWeakDataSummary& out;
    ReplicatedWeakDataLimits limits;
    const NativeTaskControl* control;
    void step(std::size_t n = 1)
    {
        detail::task_checkpoint(control);
        if (n > limits.visits - out.visits)
            throw ExportLimitError("Replicated weak data work limit exceeded");
        out.visits += n;
    }
    void charge(std::size_t n)
    {
        if (n > limits.retained_bytes - out.retained_bytes)
            throw ExportLimitError("Replicated weak data memory limit exceeded");
        out.retained_bytes += n;
    }
};
} // namespace
ReplicatedWeakDataSummary review_replicated_weak_data(ProjectReadView model, std::shared_ptr<const PeImage> image,
                                                      const ReplicatedPolicyReview& policy,
                                                      std::span<const ReplicatedAliasDisposition> aliases,
                                                      ReplicatedWeakDataLimits limits, const NativeTaskControl* control)
{
    need(image && policy.is_current(model, *image), "policy revision/image is stale");
    const ReplicatedWeakDataLimits defaults;
    const auto rows = detail::mapping_rows(detail::ProjectReadFields(model));
    limits.visits = detail::scaled_visit_limit(limits.visits, defaults.visits, rows);
    limits.retained_bytes = detail::scaled_byte_limit(limits.retained_bytes, defaults.retained_bytes, rows);
    ReplicatedWeakDataSummary out;
    Budget budget{out, limits, control};
    budget.step();
    if (policy.summary().policy != ReplicatedPolicy::Single || !model.required_features().contains("weak-externals"))
        return out;
    NativeTaskControl quiet;
    if (control)
        quiet.stop_token = control->stop_token;
    WeakModelLimits wl;
    wl.visited_records = std::min(wl.visited_records, limits.visits - out.visits);
    wl.retained_bytes = std::min(wl.retained_bytes, limits.retained_bytes - out.retained_bytes);
    const auto weak = detail::weak_externals_for_context(model, *image, wl, wl.retained_bytes, &quiet);
    budget.step(weak.visited_records);
    budget.charge(weak.retained_bytes);
    const auto& data = policy.data_summary();
    std::map<std::string_view, const ReplicatedAliasDisposition*> placed;
    std::map<std::string_view, std::vector<const ReplicatedDataCopy*>> copies;
    for (const auto& a : aliases) {
        budget.step();
        budget.charge(256);
        placed.emplace(a.choice.alias, &a);
    }
    for (const auto& c : data.copies) {
        budget.step();
        budget.charge(256);
        copies[c.original.symbol].push_back(&c);
    }
    using Scope = std::pair<WeakUnitKind, StableId>;
    std::map<Scope, std::vector<const WeakExternalDeclaration*>> scopes;
    std::set<StableId> affected;
    for (const auto& d : weak.declarations) {
        budget.step();
        if (d.fallback_kind != WeakFallbackKind::Symbol)
            continue;
        const auto alias = placed.find(d.fallback_id);
        const auto direct = copies.find(d.fallback_id);
        if (alias == placed.end() && direct == copies.end())
            continue;
        need(d.kind == SymbolKind::Data, "A shared-data fallback must still refer to data");
        const auto& name = alias == placed.end() ? data.group.linkage_name : alias->second->choice.linkage;
        need(d.fallback_name == name, "data placement must leave weak fallback linkage unchanged");
        if (direct != copies.end())
            need(direct->second.size() == 1, "weak data fallback needs a unique saved copy");
        budget.charge(512 + d.id.size() + d.unit_id.size());
        scopes[{d.unit_kind, d.unit_id}].push_back(&d);
        affected.insert(d.id);
    }
    // Index once: field/declaration joins must not bypass the work budget
    // through a repeated linear scan of the complete retained review.
    std::map<std::string_view, bool> copied_fields;
    for (const auto& field : data.fields) {
        budget.step();
        budget.charge(128);
        copied_fields.emplace(field.original.id, !field.source_copies.empty());
    }
    for (const auto& p : weak.projections) {
        budget.step();
        if (affected.contains(p.declaration_id)) {
            const auto field = copied_fields.find(p.reference_id);
            need(field == copied_fields.end() || !field->second,
                 "conditional fields inside copied data need symbolic payload review");
        }
    }
    for (const auto& [scope, declarations] : scopes) {
        budget.step();
        using SourceKey = std::pair<FoldSourceContext, StableId>;
        std::set<SourceKey> sources{{FoldSourceContext::Canonical, {}}};
        std::set<StableId> wanted, reference_ids, captured;
        for (const auto* d : declarations) {
            budget.step();
            budget.charge(256 + d->id.size());
            wanted.insert(d->id);
        }
        for (const auto& p : weak.projections) {
            budget.step();
            if (!wanted.contains(p.declaration_id))
                continue;
            budget.charge(512 + p.reference_id.size() + p.source_id.size());
            reference_ids.insert(p.reference_id);
            sources.emplace(p.context, p.source_id);
        }
        using ContextKey = std::tuple<StableId, FoldSourceContext, StableId>;
        std::map<ContextKey, std::size_t> retained;
        std::map<StableId, ReplicatedRouteTarget> fallback_targets;
        for (const auto& [context, source] : sources) {
            budget.step();
            ReplicatedRoutingRequest request;
            request.unit = scope.second;
            request.mode = ExportMode::Unfolded;
            request.context = context;
            request.source = source;
            for (const auto* d : declarations) {
                budget.step();
                if (const auto a = placed.find(d->fallback_id); a != placed.end())
                    request.choices.push_back({{}, d->id, a->second->choice.copy, FoldSourceContext::Canonical, {}});
            }
            ReplicatedRoutingLimits rl;
            rl.visits = std::min(rl.visits, limits.visits - out.visits);
            rl.retained_bytes = std::min(rl.retained_bytes, limits.retained_bytes - out.retained_bytes);
            const auto routed = review_replicated_routing(model, image, policy, std::move(request), rl, &quiet);
            const auto& s = routed.summary();
            budget.step(s.visits);
            budget.charge(s.retained_bytes);
            budget.charge(s.retained_bytes); // All retained context copies, charged once per source review.
            need(context == FoldSourceContext::Canonical || (s.source_proof_checked && s.source_proof_bytes),
                 "copied source needs its current verified original body");
            budget.charge(1024 + scope.second.size() + source.size() + data.group.id.size());
            out.sources.push_back({data.group.id, scope.second, source, scope.first, context, s.dependency_digest,
                                   s.source_proof_bytes, s.source_proof_checked});
            std::map<std::string_view, const ReplicatedWeakRoute*> routed_declarations;
            for (const auto& declaration : s.declarations) {
                budget.step();
                budget.charge(128);
                routed_declarations.emplace(declaration.original.id, &declaration);
            }
            for (const auto* d : declarations) {
                budget.step();
                const auto at = routed_declarations.find(d->id);
                need(at != routed_declarations.end() && at->second->after &&
                         at->second->status == ReplicatedRouteStatus::Redirected,
                     "No fallback was selected for this use of the weak declaration");
                const auto& after = *at->second->after;
                need(after.name == d->fallback_name && after.symbol_kind == SymbolKind::Data &&
                         after.binding == SymbolBinding::External && after.addend == 0 &&
                         (after.kind == ReplicatedRouteTargetKind::Group ||
                          after.kind == ReplicatedRouteTargetKind::GroupAlias),
                     "weak fallback contract changed during routing");
                if (const auto previous = fallback_targets.find(d->id); previous != fallback_targets.end()) {
                    need(previous->second == after, "source scopes disagree on a declaration-wide fallback");
                    continue;
                }
                budget.charge(12 * (sizeof(ReplicatedWeakDataDeclaration) + d->id.size() + d->name.size() +
                                    d->fallback_id.size() + d->fallback_name.size() + d->unit_id.size() +
                                    after.target.size() + after.group.size() + after.copy.size() +
                                    after.home_copy.size() + after.name.size() + d->provenance.size() + 256));
                fallback_targets.emplace(d->id, after);
                out.declarations.push_back({data.group.id, *d, after});
            }
            for (const auto& row : s.references) {
                budget.step();
                const auto& selected = row.selected;
                if (!reference_ids.contains(selected.original.id))
                    continue;
                need(row.original_consistent && row.after && row.before && selected.before_intent &&
                         (row.status == ReplicatedRouteStatus::Redirected ||
                          row.status == ReplicatedRouteStatus::Preserved) &&
                         selected.unit_kind == scope.first && selected.unit == scope.second,
                     "The weak source field has no matching route for this use");
                const auto field = copied_fields.find(selected.original.id);
                need(field != copied_fields.end() && !field->second,
                     "conditional fields inside copied data need symbolic payload review");
                ContextKey key{selected.original.id, selected.context, selected.source};
                if (const auto duplicate = retained.find(key); duplicate != retained.end()) {
                    const auto& previous = out.contexts[duplicate->second];
                    need(previous.selected.before == selected.before &&
                             previous.selected.before_intent == selected.before_intent &&
                             previous.selected.active == selected.active &&
                             previous.selected.future_default == selected.future_default &&
                             previous.projected == *row.after,
                         "repeated source review changed effective inheritance");
                    continue;
                }
                budget.charge(512 + selected.original.id.size() + selected.source.size());
                retained.emplace(std::move(key), out.contexts.size());
                out.contexts.push_back({selected, *row.after});
                if (!row.weak_fallback || !wanted.contains(selected.before.declaration))
                    continue; // Explicit ordinary/unaffected overrides remain visible.
                const auto& intent = *selected.before_intent;
                need(intent.kind == detail::ReferenceIntentKind::Weak && row.after->addend == intent.addend &&
                         row.status == ReplicatedRouteStatus::Redirected,
                     "weak primary addend changed during data routing");
                budget.charge(8 * (sizeof(ReplicatedWeakDataReference) + data.group.id.size() +
                                   selected.original.id.size() + intent.declaration.size() + intent.projection.size() +
                                   scope.second.size() + selected.source.size() + 256));
                out.references.push_back({data.group.id, selected.original.id, intent.declaration, intent.projection,
                                          scope.first, scope.second, selected.original.source,
                                          intent.original_destination, selected.original.addend, intent.addend,
                                          selected.context, selected.source, selected.active, selected.future_default});
                captured.insert(intent.projection);
            }
        }
        for (const auto& p : weak.projections) {
            budget.step();
            if (wanted.contains(p.declaration_id))
                need(captured.contains(p.id), "weak projection is outside supported source backing");
        }
    }
    detail::task_progress(control, "replicated-weak-data-ready", 1, 1);
    detail::task_checkpoint(control);
    need(policy.is_current(model, *image), "original image changed during weak data review");
    return out;
}
} // namespace diffzilla::diff
