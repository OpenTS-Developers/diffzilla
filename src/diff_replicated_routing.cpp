#include "diff_replicated_routing.hpp"
#include "weak_compiler_bytes.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diffzilla/metadata.hpp"
#include "json.hpp"
#include "project_read_access.hpp"
#include "replicated_image_index.hpp"
#include "weak_decision_index.hpp"
#include "format_constants.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <tuple>
namespace diffzilla::diff
{
struct ReplicatedRoutingData {
    ProjectReadView model;
    std::shared_ptr<const PeImage> image;
    ReplicatedPolicyReview policy;
    ReplicatedRoutingRequest request;
    ReplicatedRoutingSummary summary;
    ReplicatedRoutingData(ProjectReadView m, std::shared_ptr<const PeImage> i, ReplicatedPolicyReview p,
                          ReplicatedRoutingRequest r)
        : model(std::move(m)), image(std::move(i)), policy(std::move(p)), request(std::move(r))
    {
    }
};
namespace
{
using Json = nlohmann::json;
using Key = std::tuple<bool, std::string_view, FoldSourceContext, std::string_view>;
void need(bool yes, std::string_view why)
{
    if (!yes)
        throw ValidationError("Replicated routing: " + std::string(why));
}
bool resolved(ReplicatedRouteStatus s)
{
    return s == ReplicatedRouteStatus::Preserved || s == ReplicatedRouteStatus::Redirected ||
           s == ReplicatedRouteStatus::Numeric;
}
struct Change {
    std::optional<ReplicatedRouteTarget> after;
    std::vector<StableId> candidates;
    ReplicatedRouteStatus status = ReplicatedRouteStatus::Preserved;
    std::string reason;
};
struct Context {
    ReplicatedRoutingData& data;
    ReplicatedRoutingLimits limits;
    const NativeTaskControl* control;
    NativeTaskControl quiet;
    std::optional<review_detail::ReplicatedImageIndex> image_index;
    std::map<StableId, const ReplicatedDataCopy*> copies;
    std::map<StableId, std::vector<const ReplicatedDataCopy*>> symbols;
    std::map<StableId, const ReplicatedDataAlias*> aliases;
    std::map<Key, const ReplicatedRouteChoice*> choices;
    std::set<Key> used;
    std::set<StableId, std::less<>> retained;
    using EntityKey = std::pair<ReplicatedRouteTargetKind, StableId>;
    struct RoleMap {
        const ReplicatedRole* home;
        const ReplicatedRole* member;
        bool eligible;
    };
    std::map<EntityKey, RoleMap> roles;
    ComparisonUnit unit;
    WeakUnitKind unit_kind = WeakUnitKind::Module;
    const FoldGroup* source_group = nullptr;
    const FoldEmission* source_emission = nullptr;
    std::vector<const FoldGroup*> cuts;
    const ReplicatedDataCopy* home = nullptr;
    bool owns_layout = false;
    std::optional<std::string> linkage_problem;
    auto& out() { return data.summary; }
    const auto& mapping() { return data.model; }
    const auto& original() { return data.policy.data_summary(); }
    const auto& life() { return data.policy.lifecycle_summary(); }
    const auto& compiler() const { return data.policy.compiler_bytes(); }
    std::vector<std::byte> bytes(Rva at, std::size_t size)
    {
        step(); charge(4 * size + 512);
        if (!compiler()) return data.image->read(at, size);
        PostLinkLimits read_limits;
        read_limits.read_bytes = size;
        read_limits.working_bytes = std::min(read_limits.working_bytes, limits.retained_bytes - out().retained_bytes);
        return read_pre_link(*data.image, *compiler(), PostLinkLocation::Rva, at.value, size, read_limits, &quiet).bytes;
    }
    bool original_role_candidate(std::size_t node)
    {
        const auto& audit = life().original_runtime;
        return !audit || (audit->scope_checked && audit->nodes.at(node).nonhome_candidate);
    }
    void step(std::size_t n = 1)
    {
        detail::task_checkpoint(control);
        if (n > limits.visits - out().visits)
            throw ExportLimitError("Replicated routing work limit exceeded");
        out().visits += n;
    }
    void charge(std::size_t n)
    {
        if (n > limits.retained_bytes - out().retained_bytes)
            throw ExportLimitError("Replicated routing memory limit exceeded");
        out().retained_bytes += n;
    }
    void text(std::string_view s)
    {
        need(s.size() <= 4096, "text exceeds routing field limit");
        charge(4 * s.size() + 64);
    }
    template <class T> const T& get(const ProjectRecords<T>& rows, std::string_view id)
    {
        step();
        if (rows.has_id_index()) {
            if (const auto* row = rows.find_id(id))
                return *row;
        } else
            for (const auto& row : rows) {
                step();
                if (row.id == id)
                    return row;
            }
        throw ValidationError("Replicated routing: missing mapping dependency: " + std::string(id));
    }
    void retain(std::string_view id)
    {
        step();
        if (!retained.contains(id)) {
            text(id);
            charge(128);
            retained.emplace(id);
        }
    }
    TargetValue anchor(const ProjectReference& r)
    {
        if (r.target_id.starts_with("anchor:"))
            return get(mapping().contributions(), std::string_view(r.target_id).substr(7)).rva;
        const auto& s = get(mapping().symbols(), r.target_id);
        need(s.absolute_value || s.rva, "original target has no known value");
        return s.absolute_value ? TargetValue{*s.absolute_value, true} : TargetValue{*s.rva};
    }
    const ReplicatedRouteChoice* choice(const Key& key)
    {
        step();
        const auto at = choices.find(key);
        if (at == choices.end())
            return nullptr;
        used.insert(key);
        return at->second;
    }
    ReplicatedRouteTarget native(ReplicatedRouteTargetKind kind, std::string_view id, TargetValue value,
                                 std::int64_t addend)
    {
        ReplicatedRouteTarget result;
        result.kind = kind;
        text(id);
        result.target = id;
        result.original_anchor = value;
        result.addend = addend;
        if (kind == ReplicatedRouteTargetKind::Member) {
            const auto& m = get(mapping().fold_members(), id);
            text(m.name);
            result.name = m.name;
            result.symbol_kind = SymbolKind::Function;
            result.binding = m.binding;
        } else if (kind == ReplicatedRouteTargetKind::Anchor) {
            result.name = stored_format::anchor_prefix + std::string(id.substr(7));
            result.binding = SymbolBinding::External;
            text(result.name);
        } else {
            const auto& s = get(mapping().symbols(), id);
            text(s.name);
            result.name = s.name;
            result.symbol_kind = s.kind;
            result.binding = s.binding;
        }
        return result;
    }
    ReplicatedRouteTarget intent(const detail::ReferenceIntent& v)
    {
        if (v.kind == detail::ReferenceIntentKind::Weak)
            return native(v.fallback_kind == WeakFallbackKind::Member ? ReplicatedRouteTargetKind::Member
                                                                      : ReplicatedRouteTargetKind::Symbol,
                          v.fallback, v.target_anchor, v.addend);
        if (v.kind == detail::ReferenceIntentKind::LogicalMember)
            return native(ReplicatedRouteTargetKind::Member, v.target, v.target_anchor, v.addend);
        return native(v.target_anchor.absolute          ? ReplicatedRouteTargetKind::Fixed
                      : v.target.starts_with("anchor:") ? ReplicatedRouteTargetKind::Anchor
                                                        : ReplicatedRouteTargetKind::Symbol,
                      v.target, v.target_anchor, v.addend);
    }
};
const ReplicatedLifecycleRoleFact& role(Context& c, std::string_view id)
{
    for (const auto& r : c.life().roles) {
        c.step();
        if (r.original.id == id)
            return r;
    }
    throw ValidationError("Replicated routing: policy role disappeared");
}
Context::EntityKey entity(Context& c, const ReplicatedRole& r)
{
    if (r.entity_kind == ReplicatedEntityKind::Emission)
        return {ReplicatedRouteTargetKind::Member, c.get(c.mapping().fold_emissions(), r.entity).member_id};
    return {ReplicatedRouteTargetKind::Symbol, r.entity};
}
void prepare(Context& c)
{
    c.step();
    c.charge(sizeof(ReplicatedRoutingData));
    c.step(3 * (c.mapping().comparison_units().size() + c.mapping().modules().size() + 1));
    for (auto value : {std::string_view(c.data.request.unit), std::string_view(c.data.request.source),
                       std::string_view(c.original().group.id), std::string_view(c.original().group.linkage_name)})
        c.text(value);
    c.unit = resolve_comparison_unit(c.mapping(), c.data.request.unit);
    need(c.unit.id == c.data.request.unit, "Select the comparison object or module by ID");
    c.owns_layout = c.data.request.mode == ExportMode::Physical || comparison_unit_owns_layout(c.mapping(), c.unit);
    for (const auto& u : c.mapping().comparison_units()) {
        c.step();
        if (u.id == c.unit.id)
            c.unit_kind = WeakUnitKind::Unit;
    }
    need((c.data.request.context == FoldSourceContext::Canonical) == c.data.request.source.empty(),
         "Leave the source blank for the mapping. Supply a source ID for a member or occurrence");
    need(c.data.request.mode == ExportMode::Unfolded || c.data.request.mode == ExportMode::Physical,
         "unknown output mode");
    need(c.data.request.mode != ExportMode::Physical || c.data.request.context == FoldSourceContext::Canonical,
         "physical routing has no copied-source context");
    if (c.control)
        c.quiet.stop_token = c.control->stop_token;
    c.image_index.emplace(*c.data.image, c);
    for (const auto& copy : c.original().copies) {
        c.step();
        c.charge(256);
        c.copies.emplace(copy.original.id, &copy);
        c.symbols[copy.original.symbol].push_back(&copy);
        if (copy.original.id == c.original().group.home_copy)
            c.home = &copy;
    }
    need(c.home, "home copy is missing");
    for (const auto& alias : c.original().aliases) {
        c.step();
        c.charge(128);
        c.aliases.emplace(alias.symbol.id, &alias);
    }
    for (const auto& comparison : c.data.policy.summary().comparisons) {
        c.step();
        const auto& h = role(c, comparison.pair.home);
        const auto& m = role(c, comparison.pair.member);
        if (m.original.entity_kind == ReplicatedEntityKind::Reference)
            continue;
        need(m.node < c.life().nodes.size(), "role node is missing");
        const bool eligible = c.life().nodes[m.node].nonhome_candidate && c.original_role_candidate(m.node) &&
                              comparison.corresponding.complete &&
                              comparison.corresponding.extent_confirmed && comparison.corresponding.equivalent;
        const auto key = entity(c, m.original);
        const auto at = c.roles.find(key);
        need(at == c.roles.end() || entity(c, *at->second.home) == entity(c, h.original), "conflicting role targets");
        c.charge(256);
        c.roles[key] = {&h.original, &m.original, eligible};
        if (!eligible)
            c.retain(m.original.id);
    }
    for (const auto& fact : c.life().roles) {
        c.step();
        need(fact.node < c.life().nodes.size(), "role node is missing");
        if (c.data.policy.summary().policy == ReplicatedPolicy::PerUnit ||
            fact.original.copy == c.original().group.home_copy || !c.life().nodes[fact.node].nonhome_candidate ||
            !c.original_role_candidate(fact.node))
            c.retain(fact.original.id);
    }
    for (const auto& choice : c.data.request.choices) {
        c.step();
        c.charge(256);
        for (auto value : {std::string_view(choice.reference), std::string_view(choice.declaration),
                           std::string_view(choice.copy), std::string_view(choice.source)})
            c.text(value);
        need(choice.reference.empty() != choice.declaration.empty(),
             "Choose exactly one of a relocation or a weak declaration");
        need(c.copies.contains(choice.copy), "alias choice refers to another group's copy");
        if (!choice.declaration.empty())
            need(choice.context == FoldSourceContext::Canonical && choice.source.empty(),
                 "a weak fallback choice is unit-wide");
        need(c.choices
                 .emplace(Key{!choice.declaration.empty(),
                              choice.declaration.empty() ? choice.reference : choice.declaration, choice.context,
                              choice.source},
                          &choice)
                 .second,
             "duplicate scoped alias choice");
    }
    if (c.data.request.context != FoldSourceContext::Canonical) {
        need(c.unit_kind == WeakUnitKind::Unit, "Choose an object for the copied source");
        const FoldMember* member = nullptr;
        if (c.data.request.context == FoldSourceContext::Emission) {
            c.source_emission = &c.get(c.mapping().fold_emissions(), c.data.request.source);
            need(c.source_emission->unit_id == c.unit.id, "source occurrence belongs to another unit");
            member = &c.get(c.mapping().fold_members(), c.source_emission->member_id);
        } else {
            need(c.data.request.context == FoldSourceContext::Member, "unknown source context");
            member = &c.get(c.mapping().fold_members(), c.data.request.source);
            bool found = false;
            for (const auto& e : c.mapping().fold_emissions()) {
                c.step();
                found |= e.unit_id == c.unit.id && e.member_id == member->id;
            }
            need(found, "member has no occurrence in this unit");
        }
        c.text(member->name);
        c.out().source_name = member->name;
        c.source_group = &c.get(c.mapping().fold_groups(), member->group_id);
        need(member->declaration == DeclarationStatus::Verified, "source declaration requires review");
        const auto proof = preview_fold_verification(c.mapping(), *c.data.image, c.source_group->id, &c.quiet);
        need(proof.valid && proof.dependency_digest == c.source_group->verification_digest, "The source has changed since verification. Review it again");
        c.out().source_proof_checked = true;
        c.out().source_proof_bytes = c.source_group->size;
    } else if (c.data.request.mode == ExportMode::Unfolded && c.owns_layout) {
        std::set<StableId> ids;
        for (const auto& e : c.mapping().fold_emissions())
            if (e.enabled) {
                c.step();
                ids.insert(c.get(c.mapping().fold_members(), e.member_id).group_id);
            }
        for (const auto& id : ids) {
            const auto& g = c.get(c.mapping().fold_groups(), id);
            if (c.get(c.mapping().contributions(), g.contribution_id).module_id == c.unit.module_id) {
                c.charge(32);
                c.cuts.push_back(&g);
            }
        }
    }
}
std::string value_name(Context& c, std::string_view name, const ReplicatedDataCopy& copy, Rva at,
                       std::optional<std::uint64_t> size)
{
    if (!name.starts_with("__real@"))
        return {};
    const auto value = parse_real_literal_name(name);
    const auto home = parse_real_literal_name(copy.original.raw_name);
    if (value.status != RealNameStatus::Value || home.status != RealNameStatus::Value || value.width != home.width ||
        !std::equal(value.bytes().begin(), value.bytes().end(), home.bytes().begin()) || !size ||
        *size != value.width || copy.original.storage == SectionKind::Bss)
        return "Value-named alias/linkage has no matching confirmed literal domain";
    const auto file = c.image_index->file_offset(at, value.width, c);
    if (!file) return "Value name has incomplete physical backing";
    const auto payload = c.bytes(at, value.width);
    if (!std::equal(value.bytes().begin(), value.bytes().end(), payload.begin()))
        return "Value name disagrees with the selected byte source";
    return {};
}
Change transform(Context& c, const ReplicatedRouteTarget& before, const Key& key, bool weak)
{
    Change result;
    result.after = before;
    if (c.data.policy.summary().policy == ReplicatedPolicy::PerUnit)
        return result;
    const auto direct = c.symbols.find(before.target);
    const ReplicatedDataCopy* copy = nullptr;
    bool alias = false;
    if (before.kind == ReplicatedRouteTargetKind::Symbol && direct != c.symbols.end()) {
        for (const auto* item : direct->second) {
            c.step();
            result.candidates.push_back(item->original.id);
        }
        copy = direct->second.front();
    } else if (before.kind == ReplicatedRouteTargetKind::Symbol && c.aliases.contains(before.target)) {
        alias = true;
        const auto& a = *c.aliases.at(before.target);
        result.candidates = a.copies;
        if (const auto* chosen = c.choice(key)) {
            need(std::ranges::find(a.copies, chosen->copy) != a.copies.end(),
                 "The selected placement is for a different alias in the mapping");
            copy = c.copies.at(chosen->copy);
        }
    } else if (before.kind == ReplicatedRouteTargetKind::Anchor) {
        alias = true;
        for (const auto& [id, item] : c.copies) {
            c.step();
            if (before.target == "anchor:" + item->original.owner)
                result.candidates.push_back(id);
        }
        if (!result.candidates.empty())
            if (const auto* chosen = c.choice(key)) {
                need(std::ranges::find(result.candidates, chosen->copy) != result.candidates.end(),
                     "anchor choice belongs to another owner");
                copy = c.copies.at(chosen->copy);
                need(copy->size.has_value(), "anchor routing needs a confirmed extent");
                const auto dest = std::int64_t(before.original_anchor.value) + before.addend;
                need(dest >= copy->original.start.value &&
                         dest <= std::int64_t(copy->original.start.value) + static_cast<std::int64_t>(*copy->size),
                     "anchor choice does not cover the original destination, including its one-past boundary");
            }
    }
    if (alias && !copy) {
        if (result.candidates.empty())
            return result;
        result.after.reset();
        result.status = ReplicatedRouteStatus::NeedsChoice;
        result.reason = "Choose which copy this native alias/anchor refers to";
        return result;
    }
    if (alias && before.kind == ReplicatedRouteTargetKind::Symbol && before.symbol_kind != SymbolKind::Data) {
        result.after.reset();
        result.status = ReplicatedRouteStatus::Unavailable;
        result.reason = "A data-alias route requires a stored data symbol";
        return result;
    }
    if (copy) {
        if (!c.original().payload_equivalent || !copy->payload_valid || !copy->size || !c.home->payload_valid ||
            !c.home->size) {
            result.after.reset();
            result.status = ReplicatedRouteStatus::Unavailable;
            result.reason = "Copies need confirmed equivalent payload/geometry";
            return result;
        }
        if (!c.linkage_problem)
            c.linkage_problem =
                value_name(c, c.original().group.linkage_name, *c.home, c.home->original.start, c.home->size);
        auto problem = *c.linkage_problem;
        if (problem.empty() && alias)
            problem = value_name(c, before.name, *copy, Rva{before.original_anchor.value},
                                 before.kind == ReplicatedRouteTargetKind::Symbol
                                     ? c.get(c.mapping().symbols(), before.target).size
                                     : std::nullopt);
        if (!problem.empty()) {
            result.after.reset();
            result.status = ReplicatedRouteStatus::Unavailable;
            result.reason = std::move(problem);
            return result;
        }
        auto after = before;
        after.kind = ReplicatedRouteTargetKind::Group;
        after.target = c.original().group.id;
        after.group = c.original().group.id;
        after.home_copy = c.home->original.id;
        after.copy = alias ? copy->original.id : result.candidates.size() == 1 ? result.candidates.front() : StableId{};
        after.name = c.original().group.linkage_name;
        after.symbol_kind = SymbolKind::Data;
        after.binding = SymbolBinding::External;
        after.original_anchor = TargetValue{c.home->original.start};
        const auto delta = std::int64_t(before.original_anchor.value) - copy->original.start.value;
        if (weak && alias) {
            need(before.kind == ReplicatedRouteTargetKind::Symbol && delta >= 0 && std::uint64_t(delta) < *copy->size,
                 "weak alias needs a confirmed interior named definition");
            after.kind = ReplicatedRouteTargetKind::GroupAlias;
            after.target = before.target;
            after.name = before.name;
            after.alias_offset = delta;
            after.original_anchor = TargetValue{Rva{c.home->original.start.value + static_cast<std::uint32_t>(delta)}};
            // The auxiliary fallback has no addend. Preserve the weak primary's
            // relocation addend and represent an alias definition at the offset.
            after.addend = before.addend;
        } else
            after.addend = before.addend + delta;
        if (after.addend < INT32_MIN || after.addend > INT32_MAX) {
            result.after.reset();
            result.status = ReplicatedRouteStatus::Unavailable;
            result.reason = "Routed i386 addend is not representable";
            return result;
        }
        result.after = std::move(after);
        result.status = ReplicatedRouteStatus::Redirected;
        return result;
    }
    const auto role = c.roles.find({before.kind, before.target});
    if (role != c.roles.end()) {
        if (!role->second.eligible || before.addend) {
            c.retain(role->second.member->id);
            result.reason = "Retain lifecycle definition for known use or unreviewed interior offset";
        } else {
            const auto& h = *role->second.home;
            const auto id = entity(c, h);
            auto after = c.native(id.first, id.second, TargetValue{h.start}, 0);
            after.group = c.original().group.id;
            after.kind = ReplicatedRouteTargetKind::Role;
            after.target = id.second;
            after.role = h.id;
            after.copy = h.copy;
            after.name = h.raw_name;
            after.original_anchor = TargetValue{h.start};
            result.after = std::move(after);
            result.status = ReplicatedRouteStatus::Redirected;
        }
    }
    return result;
}
bool relevant(Context& c, const WeakExternalDeclaration& d)
{
    if (d.fallback_kind == WeakFallbackKind::Symbol)
        return c.symbols.contains(d.fallback_id) || c.aliases.contains(d.fallback_id) ||
               c.roles.contains({ReplicatedRouteTargetKind::Symbol, d.fallback_id});
    return c.roles.contains({ReplicatedRouteTargetKind::Member, d.fallback_id});
}
bool selected(Context& c, const ProjectReference& r)
{
    if (c.source_group)
        return r.contribution_id == c.source_group->contribution_id &&
               r.source.value < std::uint64_t(c.source_group->start.value) + c.source_group->size &&
               std::uint64_t(r.source.value) + 4 > c.source_group->start.value;
    if (c.get(c.mapping().contributions(), r.contribution_id).module_id != c.unit.module_id)
        return false;
    if (c.data.request.mode == ExportMode::Physical)
        return true;
    if (!c.owns_layout)
        return false;
    for (const auto* g : c.cuts) {
        c.step();
        if (r.source.value < std::uint64_t(g->start.value) + g->size &&
            std::uint64_t(r.source.value) + 4 > g->start.value)
            return false;
    }
    return true;
}
void capture(Context& c)
{
    WeakModelLimits weak_limits;
    weak_limits.visited_records = std::min(weak_limits.visited_records, c.limits.visits - c.out().visits);
    weak_limits.retained_bytes = std::min(weak_limits.retained_bytes, c.limits.retained_bytes - c.out().retained_bytes);
    auto weak = c.compiler()
        ? detail::weak_externals_with_bytes(c.mapping(), *c.data.image, c.compiler(), weak_limits,
                                            weak_limits.retained_bytes, &c.quiet)
        : detail::weak_externals_for_context(c.mapping(), *c.data.image, weak_limits, weak_limits.retained_bytes, &c.quiet);
    if (c.compiler()) c.out().compiler_patch_set_sha256 = c.compiler()->sha256();
    c.step(weak.visited_records);
    c.step(weak.declarations.size() + weak.projections.size() + weak.ordinary_overrides.size());
    const detail::WeakDecisionIndex decisions(std::move(weak), &c.quiet);
    c.charge(decisions.retained_bytes());
    std::map<StableId, const WeakExternalDeclaration*> declarations;
    std::set<StableId> required, affected;
    const auto want = [&](std::string_view id) {
        c.step();
        c.charge(128);
        required.emplace(id);
    };
    for (const auto& f : c.original().fields)
        want(f.original.id);
    for (const auto& edge : c.life().edges) {
        c.step();
        if (edge.original)
            want(edge.original->id);
    }
    for (const auto& d : decisions.model().declarations) {
        c.step();
        c.charge(128);
        declarations.emplace(d.id, &d);
        if (d.unit_kind == c.unit_kind && d.unit_id == c.unit.id && relevant(c, d))
            affected.insert(d.id);
    }
    for (const auto& p : decisions.model().projections) {
        c.step();
        if (affected.contains(p.declaration_id))
            want(p.reference_id);
    }
    std::vector<const ProjectReference*> fields;
    std::vector<WeakDecisionScope> scopes;
    for (const auto& r : c.mapping().references()) {
        c.step();
        if (!required.contains(r.id) || !selected(c, r))
            continue;
        need(fields.size() < c.limits.fields, "selected field count exceeded");
        c.charge(256);
        fields.push_back(&r);
        if (r.state == diffzilla::ReferenceState::Accepted)
            scopes.push_back({r.id, c.unit.id, c.data.request.source, c.unit_kind, c.data.request.context});
    }
    WeakContextReviewLimits limits;
    limits.visits = std::min(limits.visits, c.limits.visits - c.out().visits);
    limits.retained_bytes = std::min(limits.retained_bytes, c.limits.retained_bytes - c.out().retained_bytes);
    limits.effects = std::min(limits.effects, c.limits.fields);
    auto contexts = review_weak_contexts(c.mapping(), decisions, decisions, scopes, &c.quiet, limits);
    c.step(contexts.visits);
    c.charge(contexts.retained_bytes);
    if (c.data.request.mode == ExportMode::Physical)
        for (auto& e : contexts.effects) {
            c.step();
            e.ordinary_choice.reset();
            e.before_intent.reset();
            e.after_intent.reset();
            e.before_intent_problem.clear();
            e.after_intent_problem.clear();
            try {
                const auto decision =
                    decisions.exact(c.unit_kind, c.unit.id, e.original.id, FoldSourceContext::Canonical, {});
                e.before_intent = detail::resolve_reference_intent(
                    e.original, c.anchor(e.original), nullptr, nullptr, nullptr, decision.weak,
                    decision.weak ? declarations.at(decision.weak->declaration_id) : nullptr);
                e.after_intent = e.before_intent;
            } catch (const ValidationError& error) {
                e.before_intent_problem = e.after_intent_problem = error.what();
            }
        }
    for (const auto& e : contexts.effects) {
        c.step();
        if (!e.before.declaration.empty())
            affected.insert(e.before.declaration);
    }
    std::map<StableId, const ReplicatedWeakRoute*> routed_declarations;
    for (const auto& id : affected) {
        c.step();
        const auto& d = *declarations.at(id);
        need(d.unit_kind == c.unit_kind && d.unit_id == c.unit.id, "selected weak declaration changed unit");
        ReplicatedWeakRoute row;
        row.original = d;
        row.before = c.native(d.fallback_kind == WeakFallbackKind::Member ? ReplicatedRouteTargetKind::Member
                                                                          : ReplicatedRouteTargetKind::Symbol,
                              d.fallback_id, TargetValue{d.fallback_rva}, 0);
        auto change = transform(c, row.before, {true, d.id, FoldSourceContext::Canonical, {}}, true);
        row.after = std::move(change.after);
        row.candidate_copies = std::move(change.candidates);
        row.status = change.status;
        row.reason = std::move(change.reason);
        c.charge(4 * sizeof(row) + 2048);
        c.out().declarations.push_back(std::move(row));
    }
    for (const auto& row : c.out().declarations)
        routed_declarations.emplace(row.original.id, &row);
    const auto append = [&](WeakDecisionEffect e) {
        c.step();
        need(c.out().references.size() < c.limits.fields, "expanded source-context count exceeded");
        ReplicatedReferenceRoute row;
        row.selected = std::move(e);
        const auto& r = row.selected.original;
        row.file_offset = c.image_index->file_offset(r.source, 4, c);
        if (row.file_offset) {
            std::uint32_t bits = 0;
            for (unsigned n = 0; n < 4; ++n)
                bits |= std::to_integer<std::uint32_t>(c.data.image->bytes()[*row.file_offset + n]) << (8 * n);
            row.word = bits;
            if (c.compiler()) {
                const auto selected = c.bytes(r.source, 4);
                bits = 0;
                for (unsigned n = 0; n < 4; ++n)
                    bits |= std::to_integer<std::uint32_t>(selected[n]) << (8 * n);
            }
            row.compiler_word = bits;
        }
        const auto& owner = c.get(c.mapping().contributions(), r.contribution_id);
        const bool backing =
            row.word.has_value() && owner.kind != SectionKind::Bss && r.source.value >= owner.rva.value &&
            std::uint64_t(r.source.value) + 4 <= std::uint64_t(owner.rva.value) + owner.size &&
            (!c.source_group ||
             (r.source.value >= c.source_group->start.value &&
              std::uint64_t(r.source.value) + 4 <= std::uint64_t(c.source_group->start.value) + c.source_group->size));
        if (r.state == diffzilla::ReferenceState::Rejected) {
            row.status = ReplicatedRouteStatus::Numeric;
            row.original_consistent = backing;
            if (!backing)
                row.reason = "Numeric field has incomplete original backing";
        } else if (r.state == diffzilla::ReferenceState::Unresolved) {
            row.status = ReplicatedRouteStatus::Unresolved;
            row.reason = "Original field has no accepted symbolic decision";
        } else if (!backing || !row.selected.before_intent) {
            row.status = ReplicatedRouteStatus::Unavailable;
            row.reason = !backing ? "Original field has incomplete backing" : row.selected.before_intent_problem;
        } else {
            const auto& intent = *row.selected.before_intent;
            const auto actual =
                r.kind == RelocationKind::Dir32
                    ? std::int64_t(*row.compiler_word) - (intent.target_anchor.absolute ? 0 : c.data.image->image_base())
                    : std::int64_t(r.source.value) + 4 + static_cast<std::int32_t>(*row.compiler_word);
            const auto observed = r.kind == RelocationKind::Dir32
                ? std::int64_t(*row.word) - (intent.target_anchor.absolute ? 0 : c.data.image->image_base())
                : std::int64_t(r.source.value) + 4 + static_cast<std::int32_t>(*row.word);
            row.original_consistent =
                actual >= 0 && actual <= UINT32_MAX && actual == intent.original_destination &&
                (!r.observed_target || (!intent.target_anchor.absolute && r.observed_target->value == observed)) &&
                (!r.observed_absolute_value || (intent.target_anchor.absolute && *r.observed_absolute_value == observed));
            row.before = c.intent(intent);
            if (!row.original_consistent) {
                row.reason = "Original observation or compiler field disagrees with accepted intent";
                row.status = ReplicatedRouteStatus::Unavailable;
            } else if (intent.kind == detail::ReferenceIntentKind::Weak) {
                row.weak_fallback = true;
                const auto& d = *routed_declarations.at(intent.declaration);
                row.after = d.after;
                if (row.after)
                    row.after->addend = intent.addend;
                row.status = d.status;
                row.reason = d.reason;
                row.candidate_copies = d.candidate_copies;
            } else {
                auto change =
                    transform(c, *row.before, {false, r.id, row.selected.context, row.selected.source}, false);
                row.after = std::move(change.after);
                row.status = change.status;
                row.reason = std::move(change.reason);
                row.candidate_copies = std::move(change.candidates);
            }
        }
        c.charge(4 * sizeof(row) + 2048);
        c.text(row.reason);
        c.out().references.push_back(std::move(row));
    };
    for (auto& e : contexts.effects)
        append(std::move(e));
    for (const auto* r : fields)
        if (r->state != diffzilla::ReferenceState::Accepted) {
            WeakDecisionEffect e;
            e.unit = c.unit.id;
            e.unit_kind = c.unit_kind;
            e.original = *r;
            e.context = c.data.request.context;
            e.source = c.data.request.source;
            e.active = !c.source_emission || c.source_emission->enabled;
            e.future_default = e.context == FoldSourceContext::Member;
            append(e);
            if (e.future_default)
                for (const auto& item : c.mapping().fold_emissions()) {
                    c.step();
                    if (item.unit_id == c.unit.id && item.member_id == c.data.request.source) {
                        e.context = FoldSourceContext::Emission;
                        e.source = item.id;
                        e.active = item.enabled;
                        e.future_default = false;
                        append(e);
                    }
                }
        }
    need(c.used.size() == c.choices.size(), "a scoped alias choice is stale, redundant or belongs to another context");
    std::size_t levels = 0;
    for (auto n = c.out().references.size(); n > 1; n >>= 1)
        ++levels;
    c.step(levels * c.out().references.size());
    std::ranges::sort(c.out().references, [](const auto& a, const auto& b) {
        return std::tie(a.selected.original.id, a.selected.context, a.selected.source) <
               std::tie(b.selected.original.id, b.selected.context, b.selected.source);
    });
    c.out().references_resolved = true;
    c.out().declarations_resolved = true;
    for (const auto& row : c.out().references)
        c.out().references_resolved &= resolved(row.status) && row.original_consistent;
    for (const auto& row : c.out().declarations)
        c.out().declarations_resolved &= resolved(row.status) && row.after.has_value();
    c.out().retained_roles.assign(c.retained.begin(), c.retained.end());
}
Json target(const std::optional<ReplicatedRouteTarget>& t)
{
    if (!t)
        return nullptr;
    return Json::array({int(t->kind), t->target, t->group, t->home_copy, t->copy, t->role, t->name,
                        t->original_anchor.value, t->original_anchor.absolute, t->addend, t->alias_offset,
                        int(t->symbol_kind), int(t->binding)});
}
void frame_value(Context& c, const Json& value, std::string& out)
{
    c.step();
    const auto append = [&](std::string_view bytes) {
        c.charge(2 * (bytes.size() + 64));
        out.append(bytes);
    };
    if (value.is_string()) {
        const auto& bytes = value.get_ref<const std::string&>();
        append("s" + std::to_string(bytes.size()) + ":");
        append(bytes);
    } else if (value.is_array()) {
        append("a" + std::to_string(value.size()) + ":");
        for (const auto& item : value)
            frame_value(c, item, out);
    } else if (value.is_object()) {
        append("o" + std::to_string(value.size()) + ":");
        for (auto at = value.begin(); at != value.end(); ++at) {
            append("s" + std::to_string(at.key().size()) + ":");
            append(at.key());
            frame_value(c, at.value(), out);
        }
    } else {
        append("j");
        append(value.dump());
        append(";");
    }
}
void metadata_dependencies(Context& c, Json& j)
{
    std::set<StableId> evidence, sources;
    const auto want = [&](auto& ids, std::string_view id) {
        c.step();
        if (!id.empty()) {
            c.text(id);
            c.charge(128);
            ids.emplace(id);
        }
    };
    const auto provenance = [&](std::string_view value) {
        const auto colon = value.rfind(':');
        if (colon != value.npos)
            want(sources, value.substr(0, colon));
    };
    for (const auto& row : c.out().references) {
        c.step();
        want(evidence, row.selected.before.projection);
        want(evidence, row.selected.before.ordinary_override);
        provenance(row.selected.original.provenance);
        if (row.selected.ordinary_choice)
            want(evidence, row.selected.ordinary_choice->evidence_id);
    }
    for (const auto& row : c.out().declarations) {
        c.step();
        want(evidence, row.original.id);
        provenance(row.original.provenance);
    }
    if (c.source_group)
        want(evidence, c.source_group->evidence_id);
    using Entry = std::pair<std::string_view, const std::vector<std::string>*>;
    std::vector<Entry> selected;
    for (const auto& table : c.mapping().extra_tables()) {
        c.step();
        if (table.header != metadata_schema(MetadataKind::Evidence).header)
            continue;
        for (const auto& row : table.rows) {
            c.step();
            if (!evidence.contains(row[0]))
                continue;
            for (const auto& text : row)
                c.text(text);
            c.charge(512);
            selected.push_back({"evidence", &row});
            want(sources, row[3]);
        }
    }
    for (const auto& table : c.mapping().extra_tables()) {
        c.step();
        if (table.header != metadata_schema(MetadataKind::Source).header)
            continue;
        for (const auto& row : table.rows) {
            c.step();
            if (!sources.contains(row[0]))
                continue;
            for (const auto& text : row)
                c.text(text);
            c.charge(512);
            selected.push_back({"source", &row});
        }
    }
    std::size_t levels = 0;
    for (auto n = selected.size(); n > 1; n >>= 1)
        ++levels;
    c.step(levels * selected.size());
    std::ranges::sort(selected, [](const auto& a, const auto& b) {
        return std::tie(a.first, (*a.second)[0]) < std::tie(b.first, (*b.second)[0]);
    });
    j["metadata"] = Json::array();
    for (const auto& entry : selected) {
        c.step();
        j["metadata"].push_back(Json::array({entry.first, *entry.second}));
    }
}

void digest(Context& c)
{
    Json j = {{"version", 1},
              {"policy_digest", c.data.policy.summary().dependency_digest},
              {"unit", c.out().unit},
              {"mode", int(c.out().mode)},
              {"context", int(c.out().context)},
              {"source", c.out().source},
              {"refs", Json::array()},
              {"decls", Json::array()},
              {"choices", Json::array()},
              {"source_name", c.out().source_name},
              {"retained_roles", c.out().retained_roles},
              {"source_proof", c.source_group ? Json::array({c.source_group->id, c.source_group->verification_digest,
                                                             c.source_group->size})
                                              : Json(nullptr)}};
    if (c.compiler()) j["compiler_patch_set_sha256"] = c.compiler()->sha256();
    for (const auto& row : c.out().references) {
        c.step();
        c.charge(4096);
        const auto& e = row.selected;
        const auto& r = e.original;
        j["refs"].push_back(Json::array({r.id,
                                         r.contribution_id,
                                         r.source.value,
                                         r.file,
                                         r.line,
                                         r.observed_target ? Json(r.observed_target->value) : Json(nullptr),
                                         r.observed_absolute_value ? Json(*r.observed_absolute_value) : Json(nullptr),
                                         r.target_id,
                                         r.addend,
                                         int(r.kind),
                                         int(r.state),
                                         r.provenance,
                                         int(e.context),
                                         e.source,
                                         e.active,
                                         e.future_default,
                                         e.before.projection,
                                         e.before.declaration,
                                         e.before.ordinary_override,
                                         e.before.search,
                                         e.before.weak_name,
                                         e.before.fallback,
                                         e.before.fallback_name,
                                         int(e.before.fallback_kind),
                                         int(e.before.decision_context),
                                         e.before.decision_source,
                                         target(row.before),
                                         target(row.after),
                                         int(row.status),
                                         row.original_consistent,
                                         row.word ? Json(*row.word) : Json(nullptr),
                                         row.reason,
                                         row.candidate_copies}));
        if (c.compiler()) j["refs"].back().push_back(row.compiler_word ? Json(*row.compiler_word) : Json(nullptr));
    }
    for (const auto& row : c.out().declarations) {
        c.step();
        c.charge(4096);
        const auto& d = row.original;
        j["decls"].push_back(Json::array({d.id, d.name, d.fallback_id, d.fallback_name, d.search, d.provenance,
                                          int(d.fallback_kind), int(d.kind), int(d.unit_kind), d.unit_id, d.module_id,
                                          target(row.before), target(row.after), int(row.status), row.reason}));
    }
    for (const auto& [key, v] : c.choices) {
        c.step();
        c.charge(512);
        j["choices"].push_back(Json::array({v->reference, v->declaration, v->copy, int(v->context), v->source}));
    }
    metadata_dependencies(c, j);
    std::string framed;
    frame_value(c, j, framed);
    c.out().dependency_digest = sha256(framed);
}
} // namespace
const ReplicatedRoutingSummary& ReplicatedRoutingReview::summary() const noexcept { return data_->summary; }
bool ReplicatedRoutingReview::is_current(const ProjectReadView& m, const PeImage& image) const noexcept
{
    return detail::ProjectReadAccess::same_source(m, data_->model) && data_->summary.image_sha256 == image.sha256() &&
           data_->policy.is_current(m, image);
}
ReplicatedRoutingReview review_replicated_routing(ProjectReadView m, std::shared_ptr<const PeImage> image,
                                                  ReplicatedPolicyReview policy, ReplicatedRoutingRequest request,
                                                  ReplicatedRoutingLimits limits, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(image && policy.is_current(m, *image), "policy review/original revision/image is stale");
    const ReplicatedRoutingLimits defaults;
    limits.visits = std::min(limits.visits, defaults.visits);
    limits.retained_bytes = std::min(limits.retained_bytes, defaults.retained_bytes);
    limits.fields = std::min(limits.fields, defaults.fields);
    limits.choices = std::min(limits.choices, defaults.choices);
    need(request.choices.size() <= limits.choices, "alias choice count exceeded");
    auto data = std::make_shared<ReplicatedRoutingData>(m, image, policy, std::move(request));
    auto& s = data->summary;
    s.group = policy.summary().group;
    s.policy = policy.summary().policy;
    s.unit = data->request.unit;
    s.mode = data->request.mode;
    s.context = data->request.context;
    s.source = data->request.source;
    s.image_sha256 = image->sha256();
    Context c{*data, limits, control};
    prepare(c);
    capture(c);
    digest(c);
    detail::task_progress(control, "replicated-routing-ready", 1, 1);
    need(policy.is_current(m, *image) && s.image_sha256 == image->sha256(), "original image changed during delivery");
    return ReplicatedRoutingReview(std::move(data));
}
} // namespace diffzilla::diff
