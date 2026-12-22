#include "diff_weak_context.hpp"
#include "diffzilla/allocation.hpp"
#include "weak_decision_index.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <tuple>
namespace diffzilla::diff
{
namespace
{
void need(bool value, std::string_view why)
{
    if (!value)
        throw ValidationError("Weak context review: " + std::string(why));
}
struct Budget {
    const NativeTaskControl* control;
    WeakContextReview& summary;
    WeakContextReviewLimits limits;
    std::size_t work = 0;
    void step()
    {
        detail::task_checkpoint(control);
        need(++work <= limits.visits, "context review work limit exceeded");
    }
    void charge(std::size_t bytes)
    {
        const auto limit = limits.retained_bytes;
        need(bytes <= limit && summary.retained_bytes <= limit - bytes, "The review exceeded its memory limit");
        summary.retained_bytes += bytes;
    }
};
using ProjectionKey = std::tuple<std::string_view, WeakUnitKind, std::string_view, FoldSourceContext, std::string_view>;
struct WeakIndex {
    const detail::WeakDecisionIndex& decisions;
    std::map<std::string_view, const WeakExternalDeclaration*> declarations;
    WeakIndex(const detail::WeakDecisionIndex& index, Budget& budget) : decisions(index)
    {
        for (const auto& d : index.model().declarations) {
            budget.step();
            budget.charge(128);
            declarations.emplace(d.id, &d);
        }
    }
    WeakDecisionExpression expression(std::string_view ref, WeakUnitKind kind, std::string_view unit,
                                      FoldSourceContext context, std::string_view source, const FoldEmission* emission,
                                      Budget& budget) const
    {
        budget.step();
        const auto selected =
            emission ? decisions.select(kind, unit, ref, emission) : decisions.exact(kind, unit, ref, context, source);
        WeakDecisionExpression result;
        if (const auto* ordinary = selected.ordinary) {
            result.ordinary_override = ordinary->id;
            result.decision_context = ordinary->context;
            result.decision_source = ordinary->source_id;
        } else if (const auto* projection = selected.weak) {
            const auto& d = *declarations.at(projection->declaration_id);
            result.projection = projection->id;
            result.declaration = d.id;
            result.fallback = d.fallback_id;
            result.weak_name = d.name;
            result.fallback_name = d.fallback_name;
            result.fallback_kind = d.fallback_kind;
            result.addend = projection->addend;
            result.search = d.search;
            result.decision_context = projection->context;
            result.decision_source = projection->source_id;
        }
        return result;
    }
};
std::size_t expression_bytes(const WeakDecisionExpression& e)
{
    return e.projection.size() + e.declaration.size() + e.fallback.size() + e.weak_name.size() +
           e.fallback_name.size() + e.ordinary_override.size() + e.decision_source.size();
}
std::size_t reference_bytes(const ProjectReference& r)
{
    return r.id.size() + r.contribution_id.size() + r.target_id.size() + r.alias_id.size() + r.provenance.size() + r.file.size();
}
void capture_effects(const ProjectReadView& model, const detail::WeakDecisionIndex& before,
                     const detail::WeakDecisionIndex& after, std::span<const WeakDecisionScope> scopes,
                     WeakContextReview& summary, Budget& budget)
{
    const WeakIndex old(before, budget), next(after, budget);
    std::set<std::string_view> selected_references;
    for (const auto& selected : scopes) {
        budget.step();
        budget.charge(96);
        selected_references.insert(selected.reference);
    }
    std::map<std::string_view, const ProjectReference*> references;
    for (const auto& r : model.references()) {
        budget.step();
        if (selected_references.contains(r.id)) {
            budget.charge(128);
            references.emplace(r.id, &r);
        }
    }
    std::map<std::string_view, const FoldEmission*> emissions;
    std::map<std::pair<std::string_view, std::string_view>, std::vector<const FoldEmission*>> members;
    std::set<std::string_view> wanted_emissions;
    std::set<std::pair<std::string_view, std::string_view>> wanted_member_scopes;
    for (const auto& selected : scopes) {
        budget.step();
        if (selected.context == FoldSourceContext::Emission) {
            budget.charge(96);
            wanted_emissions.insert(selected.source);
        } else if (selected.context == FoldSourceContext::Member) {
            budget.charge(128);
            wanted_member_scopes.emplace(selected.unit, selected.source);
        }
    }
    if (!wanted_emissions.empty() || !wanted_member_scopes.empty())
        for (const auto& e : model.fold_emissions()) {
            budget.step();
            const bool expanded = wanted_member_scopes.contains({e.unit_id, e.member_id});
            if (wanted_emissions.contains(e.id) || expanded) {
                budget.charge(128);
                emissions.emplace(e.id, &e);
                if (expanded) {
                    budget.charge(192);
                    members[{e.unit_id, e.member_id}].push_back(&e);
                }
            }
        }
    using ChoiceKey = std::tuple<std::string_view, std::string_view, FoldSourceContext, std::string_view>;
    std::map<ChoiceKey, const FoldReferenceChoice*> choices;
    for (const auto& c : model.fold_choices()) {
        budget.step();
        if (selected_references.contains(c.reference_id)) {
            budget.charge(128);
            choices.emplace(ChoiceKey{c.reference_id, c.unit_id, c.context, c.source_id}, &c);
        }
    }
    std::map<std::string_view, const ProjectSymbol*> symbols;
    std::map<std::string_view, const Contribution*> owners;
    std::map<std::string_view, const FoldMember*> logical_members;
    std::map<std::string_view, const FoldGroup*> groups;
    std::set<std::string_view> wanted_symbols, wanted_owners, wanted_members, wanted_groups;
    const auto want = [&](auto& ids, std::string_view id) {
        budget.step();
        budget.charge(96);
        ids.insert(id);
    };
    for (const auto& [id, row] : references) {
        if (row->target_id.starts_with("anchor:"))
            want(wanted_owners, std::string_view(row->target_id).substr(7));
        else
            want(wanted_symbols, row->target_id);
    }
    for (const auto& [key, row] : choices)
        want(wanted_members, row->target_member_id);
    const auto index = [&](const auto& rows, const auto& wanted, auto& result) {
        const auto add = [&](const auto& row) {
            budget.charge(128);
            result.emplace(row.id, &row);
        };
        if (rows.has_id_index()) {
            for (auto id : wanted) {
                budget.step();
                if (const auto* row = rows.find_id(id))
                    add(*row);
            }
        } else
            for (const auto& row : rows) {
                budget.step();
                if (wanted.contains(row.id))
                    add(row);
            }
    };
    index(model.symbols(), wanted_symbols, symbols);
    index(model.contributions(), wanted_owners, owners);
    index(model.fold_members(), wanted_members, logical_members);
    for (const auto& [id, row] : logical_members)
        want(wanted_groups, row->group_id);
    index(model.fold_groups(), wanted_groups, groups);
    const auto get = [](const auto& rows, std::string_view id) {
        const auto at = rows.find(id);
        need(at != rows.end(), "A relocation decision used by this review is missing");
        return at->second;
    };
    std::set<ProjectionKey> visited;
    const auto add = [&](std::string_view reference, WeakUnitKind kind, std::string_view unit,
                         FoldSourceContext context, std::string_view source, const FoldEmission* emission) {
        budget.step();
        const ProjectionKey key{reference, kind, unit, context, source};
        if (visited.contains(key))
            return;
        need(summary.effects.size() < budget.limits.effects, "context review effect count exceeded");
        budget.charge(192);
        visited.insert(key);
        WeakDecisionEffect effect;
        effect.unit = unit;
        effect.unit_kind = kind;
        effect.context = context;
        effect.source = source;
        const auto r = references.find(reference);
        need(r != references.end(), "The relocation is no longer in the mapping");
        effect.original = *r->second;
        effect.before = old.expression(reference, kind, unit, context, source, emission, budget);
        effect.after = next.expression(reference, kind, unit, context, source, emission, budget);
        effect.active = !emission || emission->enabled;
        effect.future_default = context == FoldSourceContext::Member;
        effect.effective_decision_changes = effect.before != effect.after;
        auto c = choices.find({reference, unit, context, source});
        if (c == choices.end() && emission)
            c = choices.find({reference, unit, FoldSourceContext::Member, emission->member_id});
        if (c != choices.end())
            effect.ordinary_choice = *c->second;
        const auto intent = [&](const WeakIndex& selected, std::optional<detail::ReferenceIntent>& result,
                                std::string& problem) {
            budget.step();
            try {
                const auto& original = effect.original;
                TargetValue anchor;
                if (original.target_id.starts_with("anchor:"))
                    anchor = TargetValue{get(owners, std::string_view(original.target_id).substr(7))->rva};
                else {
                    const auto* target = get(symbols, original.target_id);
                    need(target->absolute_value || target->rva, "original target has no known value");
                    anchor =
                        target->absolute_value ? TargetValue{*target->absolute_value, true} : TargetValue{*target->rva};
                }
                const auto decision = emission ? selected.decisions.select(kind, unit, reference, emission)
                                               : selected.decisions.exact(kind, unit, reference, context, source);
                const auto* choice = effect.ordinary_choice ? &*effect.ordinary_choice : nullptr;
                const auto* member = choice ? get(logical_members, choice->target_member_id) : nullptr;
                const auto* group = member ? get(groups, member->group_id) : nullptr;
                const auto* declaration =
                    decision.weak ? selected.declarations.at(decision.weak->declaration_id) : nullptr;
                result = detail::resolve_reference_intent(original, anchor, choice, member, group, decision.weak,
                                                          declaration);
            } catch (const ValidationError& error) {
                problem = error.what();
            }
        };
        intent(old, effect.before_intent, effect.before_intent_problem);
        intent(next, effect.after_intent, effect.after_intent_problem);
        effect.effective_decision_changes |=
            effect.before_intent != effect.after_intent || effect.before_intent_problem != effect.after_intent_problem;
        const auto intent_bytes = [](const auto& value) {
            if (!value)
                return std::size_t{0};
            const auto& v = *value;
            return v.target.size() + v.choice.size() + v.projection.size() + v.declaration.size() + v.fallback.size() +
                   v.name.size() + v.fallback_name.size();
        };
        std::size_t bytes = sizeof(WeakDecisionEffect) + effect.unit.size() + effect.source.size() +
                            reference_bytes(effect.original) + expression_bytes(effect.before) +
                            expression_bytes(effect.after) + intent_bytes(effect.before_intent) +
                            intent_bytes(effect.after_intent) + effect.before_intent_problem.size() +
                            effect.after_intent_problem.size();
        if (effect.ordinary_choice) {
            const auto& v = *effect.ordinary_choice;
            bytes += v.id.size() + v.reference_id.size() + v.unit_id.size() + v.source_id.size() +
                     v.target_member_id.size() + v.evidence_id.size() + v.provenance.size();
        }
        budget.charge(bytes);
        summary.effects.push_back(std::move(effect));
    };
    const auto expand = [&](std::string_view reference, WeakUnitKind kind, std::string_view unit,
                            FoldSourceContext context, std::string_view source) {
        budget.step();
        if (context == FoldSourceContext::Emission) {
            const auto e = emissions.find(source);
            need(e != emissions.end(), "reviewed emission disappeared");
            add(reference, kind, unit, context, source, e->second);
        } else {
            add(reference, kind, unit, context, source, nullptr);
            if (context == FoldSourceContext::Member) {
                const auto at = members.find({unit, source});
                if (at != members.end())
                    for (const auto* e : at->second) {
                        budget.step();
                        add(reference, kind, unit, FoldSourceContext::Emission, e->id, e);
                    }
            }
        }
    };
    for (const auto& selected : scopes) {
        budget.step();
        expand(selected.reference, selected.unit_kind, selected.unit, selected.context, selected.source);
    }
}
} // namespace
WeakContextReview review_weak_contexts(const ProjectReadView& model, const detail::WeakDecisionIndex& before,
                                       const detail::WeakDecisionIndex& after,
                                       std::span<const WeakDecisionScope> scopes, const NativeTaskControl* control,
                                       WeakContextReviewLimits limits)
{
    detail::task_checkpoint(control);
    need(scopes.size() <= 65536, "selected context count exceeded");
    WeakContextReview result;
    if (scopes.empty())
        return result;
    const WeakContextReviewLimits defaults;
    limits.visits = std::min(limits.visits, defaults.visits);
    limits.retained_bytes = std::min(limits.retained_bytes, defaults.retained_bytes);
    limits.effects = std::min(limits.effects, defaults.effects);
    Budget budget{control, result, limits};
    capture_effects(model, before, after, scopes, result, budget);
    result.visits = budget.work;
    detail::task_checkpoint(control);
    return result;
}
} // namespace diffzilla::diff
