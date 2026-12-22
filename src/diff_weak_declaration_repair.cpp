#include "diff_weak_declaration_repair.hpp"
#include "review_work.hpp"
#include "weak_compiler_bytes.hpp"
#include "export_bytes.hpp"
#include "diff_project_weak.hpp"
#include "diff_weak_edit.hpp"
#include "diff_weak_validation.hpp"
#include "diffzilla/allocation.hpp"
#include "diffzilla/metadata.hpp"
#include "json.hpp"
#include "project_read_access.hpp"
#include "revision_editor.hpp"
#include "switch_storage_budget.hpp"
#include "switch_storage_v2.hpp"
#include "format_constants.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <tuple>
namespace diffzilla::diff
{
using Json = nlohmann::json;
struct WeakDeclarationRepairData : WeakEditPlan {
    ProjectReadView before;
    std::shared_ptr<const PeImage> image;
    Object object;
    WeakDeclarationRepairSummary summary;
    WeakDeclarationRepairData(ProjectReadView p, std::shared_ptr<const PeImage> i, Object o)
        : before(std::move(p)), image(std::move(i)), object(std::move(o))
    {
    }
};
namespace
{
void need(bool yes, std::string_view why)
{
    if (!yes)
        throw ValidationError("Weak declaration review: " + std::string(why));
}
struct Budget {
    const NativeTaskControl* control;
    std::size_t visits = 0, bytes = 0, work_limit = 4000000;
    void step()
    {
        detail::task_checkpoint(control);
        need(++visits <= work_limit, "review work limit exceeded");
    }
    void charge(std::size_t n)
    {
        constexpr auto limit = 64ull * 1024 * 1024;
        need(n <= limit && bytes <= limit - n, "review memory limit exceeded");
        bytes += n;
    }
};
template <class T> const T& get(const ProjectRecords<T>& rows, std::string_view id, Budget& b)
{
    if (rows.has_id_index()) {
        b.step();
        if (const auto* r = rows.find_id(id))
            return *r;
    } else
        for (const auto& r : rows) {
            b.step();
            if (r.id == id)
                return r;
        }
    throw ValidationError("Weak declaration review: missing dependency: " + std::string(id));
}
bool matches(const ProjectReadView& p, const PeImage& image)
{
    return p.image().sha256 == image.sha256() && p.image().image_base == image.image_base() &&
           p.image().image_size == image.image_size();
}
std::size_t declaration_bytes(const WeakExternalDeclaration& d)
{
    return sizeof(d) + d.id.size() + d.unit_id.size() + d.module_id.size() + d.name.size() + d.fallback_id.size() +
           d.fallback_name.size() + d.provenance.size();
}
std::size_t reference_bytes(const ProjectReference& r)
{
    return sizeof(r) + r.id.size() + r.contribution_id.size() + r.target_id.size() + r.alias_id.size() + r.provenance.size() +
           r.file.size();
}
struct Interval {
    std::uint64_t begin, end, max_end = 0;
    std::string_view id;
};
struct Intervals {
    std::vector<Interval> rows;
    void finish()
    {
        std::ranges::sort(rows, {}, &Interval::begin);
        std::uint64_t high = 0;
        for (auto& r : rows) {
            high = std::max(high, r.end);
            r.max_end = high;
        }
    }
    void unique(std::uint64_t begin, std::uint64_t end, std::string_view id, Budget& b) const
    {
        auto at =
            std::lower_bound(rows.begin(), rows.end(), end, [](const auto& r, auto value) { return r.begin < value; });
        while (at != rows.begin()) {
            --at;
            b.step();
            if (at->max_end <= begin)
                break;
            need(at->end <= begin || at->id == id, "projected source has competing ownership or accepted fields");
        }
    }
};
void original_fields(const ProjectReadView& model, const PeImage& image,
                     const std::shared_ptr<const PostLinkPatchSet>& compiler,
                     std::span<const WeakReferenceProjection* const> projected, WeakDeclarationRepairSummary& s,
                     Budget& b)
{
    if (projected.empty())
        return;
    Intervals owners, fields;
    for (const auto& c : model.contributions()) {
        b.step();
        if (c.size) {
            b.charge(2 * sizeof(Interval));
            owners.rows.push_back({c.rva.value, std::uint64_t(c.rva.value) + c.size, 0, c.id});
        }
    }
    for (const auto& r : model.references()) {
        b.step();
        if (r.state == diffzilla::ReferenceState::Accepted) {
            b.charge(2 * sizeof(Interval));
            fields.rows.push_back({r.source.value, std::uint64_t(r.source.value) + 4, 0, r.id});
        }
    }
    owners.finish();
    fields.finish();
    std::set<std::string_view> seen;
    // Use the native closed storage grammar. Never reinterpret dispatch/table
    // entries as freely editable weak operands.
    std::set<StableId> protected_fields;
    std::set<StableId> owners_with_storage;
    for (const auto& table : model.extra_tables())
        if (table.path.starts_with("evidence/"))
            for (const auto& row : table.rows) {
                b.step();
                if (row.size() != 6 ||
                    (row[1] != "function-owned-switch-storage-v2" &&
                     row[1] != "function-owned-comparison-storage-v1"))
                    continue;
                b.charge(128 + 2 * row[2].size());
                owners_with_storage.insert(row[2]);
                need(owners_with_storage.size() <= 64, "storage owner review limit exceeded");
            }
    detail::SwitchProofBudget storage_budget;
    storage_budget.control = b.control;
    detail::ScopedSwitchProofBudget storage_scope(storage_budget);
    for (const auto& owner : owners_with_storage) {
        b.step();
        const auto checked = detail::function_storage_layout(model, image, owner, b.control);
        need(checked.has_value(), "The declared function storage has no verified layout in the mapping");
        const auto& layout = *checked;
        for (const auto& table : layout.tables) {
            for (const auto& id : table.dispatch_ids) {
                b.step();
                b.charge(128 + 2 * id.size());
                protected_fields.insert(id);
            }
            for (const auto& id : table.entry_ids) {
                b.step();
                b.charge(128 + 2 * id.size());
                protected_fields.insert(id);
            }
        }
        for (const auto& range : layout.ranges)
            for (const auto& id : range.reference_ids) {
                b.step();
                b.charge(128 + 2 * id.size());
                protected_fields.insert(id);
            }
    }
    for (const auto* p : projected) {
        b.step();
        if (!seen.insert(p->reference_id).second)
            continue;
        b.charge(64);
        const auto& r = get(model.references(), p->reference_id, b);
        need(!protected_fields.contains(r.id),
             "A function-owned storage field cannot use a weak projection");
        const auto& owner = get(model.contributions(), r.contribution_id, b);
        need(owner.kind != SectionKind::Bss, "projected source requires initialized original backing");
        need(r.source.value >= owner.rva.value &&
                 std::uint64_t(r.source.value) + 4 <= std::uint64_t(owner.rva.value) + owner.size,
             "projected source crosses its owner");
        owners.unique(r.source.value, std::uint64_t(r.source.value) + 4, r.contribution_id, b);
        fields.unique(r.source.value, std::uint64_t(r.source.value) + 4, r.id, b);
        const auto at = image.file_offset(r.source, 4);
        need(at.has_value(), "projected source lacks complete original backing");
        std::optional<Rva> anchor;
        if (r.target_id.starts_with("anchor:"))
            anchor = get(model.contributions(), std::string_view(r.target_id).substr(7), b).rva;
        else {
            const auto& target = get(model.symbols(), r.target_id, b);
            need(!target.absolute_value, "fixed-value field cannot have an image weak projection");
            anchor = target.rva;
        }
        need(anchor && r.addend >= -std::int64_t(anchor->value) && r.addend <= std::int64_t(UINT32_MAX) - anchor->value,
             "The projected source has no confirmed destination range in the original");
        const auto destination = std::int64_t(anchor->value) + r.addend;
        std::uint32_t word = 0;
        const auto bytes = image.read(r.source, 4);
        for (unsigned n = 0; n < 4; ++n)
            word |= std::to_integer<std::uint32_t>(bytes[n]) << (8 * n);
        const auto chosen = detail::export_bytes(image, compiler, r.source, 4, b.control);
        std::uint32_t compiler_word = 0;
        for (unsigned n = 0; n < 4; ++n)
            compiler_word |= std::to_integer<std::uint32_t>(chosen[n]) << (8 * n);
        const auto destination_of = [&](std::uint32_t value) {
            return r.kind == RelocationKind::Dir32
                ? std::int64_t(value) - image.image_base()
                : std::int64_t(r.source.value) + 4 + static_cast<std::int32_t>(value);
        };
        need(destination_of(compiler_word) == destination &&
                 (!r.observed_target || r.observed_target->value == destination_of(word)) &&
                 !r.observed_absolute_value,
             "original field, observation and saved relocation decision disagree");
        b.charge(4 * reference_bytes(r) + 2 * sizeof(WeakDeclarationFieldFact));
        s.fields.push_back({r, *at, word, static_cast<std::uint32_t>(destination)});
    }
}
void logical_effects(const ProjectReadView& model, const PeImage& image,
                     const std::shared_ptr<const PostLinkPatchSet>& compiler, const WeakDeclarationRepairSummary& s,
                     Budget& b)
{
    for (const auto& e : s.effects) {
        b.step();
        if (e.after.declaration != s.after.id)
            continue;
        const bool changed_fallback =
            e.before.fallback != e.after.fallback || e.before.fallback_kind != e.after.fallback_kind;
        // Active occurrences always obey the native routing rule. A changed
        // latent fallback must also agree with its future/disabled choice.
        if (e.ordinary_choice && ((e.active && !e.future_default) || changed_fallback))
            need(s.after.fallback_kind == WeakFallbackKind::Member &&
                     s.after.fallback_id == e.ordinary_choice->target_member_id,
                 "shared declaration conflicts with a current, future or disabled folded target choice");
        if (e.context == FoldSourceContext::Canonical || e.original.kind != RelocationKind::Rel32)
            continue;
        std::string_view member = e.source;
        if (e.context == FoldSourceContext::Emission)
            member = get(model.fold_emissions(), e.source, b).member_id;
        const auto& group = get(model.fold_groups(), get(model.fold_members(), member, b).group_id, b);
        const auto destination = std::int64_t(s.after.fallback_rva.value) + e.after.addend;
        if (destination >= group.start.value &&
            destination < std::int64_t(group.start.value) + static_cast<std::int64_t>(group.size)) {
            need(e.original.source.value > group.start.value,
                 "A branch within a copy must still point to the same offset in its section");
            need(image.file_offset(Rva{e.original.source.value - 1}, 1).has_value() &&
                     detail::export_bytes(image, compiler, Rva{e.original.source.value - 1}, 1, b.control)[0] == std::byte{0xe8},
                 "A branch within a copy must still point to the same offset in its section");
        }
    }
}
// Check ordinary reference names without requiring a complete export plan.
// Definitions and fallback proofs are checked by the selected-record capture.
void ordinary_names(const ProjectReadView& model, const detail::WeakDecisionIndex& decisions,
                    const ComparisonUnit& unit, const WeakExternalDeclaration& d, Budget& b)
{
    std::set<std::string_view> symbols, members, candidates, aliases;
    // The library aliases with the declaration's name. A relocation that records one refers to that name.
    for (const auto& alias : decisions.model().declarations) {
        b.step();
        if (alias.link_visible && alias.name == d.name) {
            b.charge(64);
            aliases.insert(alias.id);
        }
    }
    const auto refers = [&](const ProjectReference& r) {
        return r.alias_id.empty() ? symbols.contains(r.target_id) : aliases.contains(r.alias_id);
    };
    for (const auto& s : model.symbols()) {
        b.step();
        if (s.name == d.name) {
            b.charge(64);
            symbols.insert(s.id);
        }
    }
    for (const auto& m : model.fold_members()) {
        b.step();
        if (m.name == d.name) {
            b.charge(64);
            members.insert(m.id);
        }
    }
    using Key = std::tuple<std::string_view, FoldSourceContext, std::string_view>;
    std::map<Key, const FoldReferenceChoice*> choices;
    for (const auto& c : model.fold_choices()) {
        b.step();
        if (c.unit_id != unit.id)
            continue;
        b.charge(sizeof(Key) + sizeof(void*) + 64);
        choices.emplace(Key{c.reference_id, c.context, c.source_id}, &c);
        if (members.contains(c.target_member_id)) {
            b.charge(64);
            candidates.insert(c.reference_id);
        }
    }
    const bool anchors = d.name.starts_with(stored_format::anchor_prefix);
    for (const auto& r : model.references()) {
        b.step();
        if (r.state != diffzilla::ReferenceState::Accepted)
            continue;
        if (refers(r) ||
            (anchors && r.target_id.starts_with("anchor:") && d.name == stored_format::anchor_prefix + r.target_id.substr(7))) {
            b.charge(64);
            candidates.insert(r.id);
        }
    }
    if (candidates.empty())
        return;
    std::set<std::string_view> active;
    std::map<std::string_view, std::vector<const FoldEmission*>> copies;
    for (const auto& e : model.fold_emissions()) {
        b.step();
        if (!e.enabled)
            continue;
        const auto& m = get(model.fold_members(), e.member_id, b);
        b.charge(64);
        active.insert(m.group_id);
        if (e.unit_id == unit.id) {
            b.charge(sizeof(void*));
            copies[m.group_id].push_back(&e);
        }
    }
    std::map<std::string_view, std::vector<const FoldGroup*>> groups;
    for (const auto& g : model.fold_groups()) {
        b.step();
        if (active.contains(g.id)) {
            b.charge(sizeof(void*));
            groups[g.contribution_id].push_back(&g);
        }
    }
    for (auto& [id, rows] : groups) {
        (void)id;
        std::ranges::sort(rows, {}, [](const auto* g) { return g->start.value; });
    }
    const auto containing = [&](std::string_view owner, std::uint64_t begin, std::uint64_t end) -> const FoldGroup* {
        const auto at = groups.find(owner);
        if (at == groups.end())
            return nullptr;
        const auto& rows = at->second;
        auto p = std::upper_bound(rows.begin(), rows.end(), begin,
                                  [](auto value, const auto* g) { return value < g->start.value; });
        need(p == rows.end() || end <= (*p)->start.value, "weak name reaches a field crossing a withdrawn source span");
        if (p == rows.begin())
            return nullptr;
        const auto* g = *--p;
        if (begin >= std::uint64_t(g->start.value) + g->size)
            return nullptr;
        need(end <= std::uint64_t(g->start.value) + g->size,
             "weak name reaches a field crossing a withdrawn source span");
        return g;
    };
    const bool owns = comparison_unit_owns_layout(model, unit);
    const auto check = [&](const ProjectReference& r, const FoldEmission* e) {
        b.step();
        if (decisions.select(d.unit_kind, unit.id, r.id, e).weak)
            return;
        const FoldReferenceChoice* choice = nullptr;
        auto at = choices.find({r.id, e ? FoldSourceContext::Emission : FoldSourceContext::Canonical,
                                e ? std::string_view(e->id) : std::string_view{}});
        if (at == choices.end() && e)
            at = choices.find({r.id, FoldSourceContext::Member, e->member_id});
        if (at != choices.end())
            choice = at->second;
        const bool same = choice
                              ? members.contains(choice->target_member_id)
                              : refers(r) || (anchors && r.target_id.starts_with("anchor:") &&
                                                                  d.name == stored_format::anchor_prefix + r.target_id.substr(7));
        need(!same, "a reference that is not weak collides with the selected weak primary; review its projection separately");
    };
    for (const auto& r : model.references()) {
        b.step();
        if (r.state != diffzilla::ReferenceState::Accepted || !candidates.contains(r.id))
            continue;
        const auto& owner = get(model.contributions(), r.contribution_id, b);
        const auto* g = containing(owner.id, r.source.value, std::uint64_t(r.source.value) + 4);
        if (owns && owner.module_id == unit.module_id && !g)
            check(r, nullptr);
        if (g)
            if (const auto at = copies.find(g->id); at != copies.end())
                for (const auto* e : at->second)
                    check(r, e);
        if (anchors && r.target_id.starts_with("anchor:") && d.name == stored_format::anchor_prefix + r.target_id.substr(7)) {
            const auto& anchor = get(model.contributions(), std::string_view(r.target_id).substr(7), b);
            if (owns && anchor.module_id == unit.module_id &&
                !containing(anchor.id, anchor.rva.value, anchor.rva.value))
                need(false, "weak primary collides with an emitted contribution anchor");
        }
    }
}
} // namespace
const WeakDeclarationRepairSummary& WeakDeclarationRepair::summary() const noexcept { return data_->summary; }
WeakDeclarationRepair prepare_weak_declaration_repair(ProjectReadView model, std::shared_ptr<const PeImage> image,
                                                      Object object, WeakDeclarationRepairRequest request,
                                                      const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(model.valid() && model.structurally_validated() && image && matches(model, *image),
         "requires a revision and its verified original image");
    need(object.retained_bytes() <= 256ull * 1024 * 1024, "recorded object exceeds review memory limit");
    Budget b{control};
    b.work_limit = detail::review_work_limit(model);
    const auto unit = resolve_comparison_unit(model, request.unit);
    need(unit.id == request.unit, "Select an object by its comparison-unit ID");
    const auto units = model.comparison_units();
    const auto kind = std::ranges::any_of(units,
                                          [&](const auto& u) {
                                              b.step();
                                              return u.id == unit.id;
                                          })
                          ? WeakUnitKind::Unit
                          : WeakUnitKind::Module;
    const auto record = capture_weak_record(object, request.base_primary, control);
    const auto& raw = object.symbols()[record.primary];
    const auto& fallback = object.symbols()[record.fallback];
    const auto mapped = capture_weak_fallback(model, *image, object, record, request.fallback, control);
    auto context = detail::capture_weak_context(model, *image, {}, 128u * 1024 * 1024, control);
    const detail::WeakDecisionIndex old(std::move(context.model), control);
    const WeakExternalDeclaration* previous = nullptr;
    for (const auto& d : old.model().declarations) {
        b.step();
        if (!request.declaration.empty() && d.id == request.declaration) {
            need(d.unit_kind == kind && d.unit_id == unit.id, "selected declaration belongs to another unit");
            previous = &d;
        }
        if (request.declaration.empty() && d.unit_kind == kind && d.unit_id == unit.id && d.name == raw.name)
            need(false, "a declaration with this name already exists; select its ID to update it");
    }
    need(request.declaration.empty() || previous, "selected declaration ID is missing");
    auto data = std::make_shared<WeakDeclarationRepairData>(model, image, object);
    auto& s = data->summary;
    s.unit = unit.id;
    s.unit_kind = kind;
    s.object_sha256 = object.sha256();
    s.primary_offset = record.primary_offset;
    s.primary_raw_index = raw.raw_index;
    s.fallback_raw_index = fallback.raw_index;
    s.captured = read_weak_contract(object, record.primary);
    s.adds_project_feature = !model.required_features().contains("weak-externals");
    if (previous) {
        s.before = *previous;
        b.charge(4 * declaration_bytes(*previous));
    }
    b.charge(sizeof(WeakDeclarationRepairSummary) +
             4 * (s.unit.size() + s.object_sha256.size() + s.captured.fallback_name.size()));
    s.after = previous ? *previous : WeakExternalDeclaration{};
    s.after.unit_id = unit.id;
    s.after.module_id = unit.module_id;
    s.after.unit_kind = kind;
    s.after.name = raw.name;
    s.after.fallback_id = request.fallback;
    s.after.fallback_kind = mapped.kind;
    s.after.fallback_name = mapped.name;
    s.after.fallback_rva = mapped.rva;
    s.after.search = raw.weak->search;
    s.after.kind =
        mapped.kind == WeakFallbackKind::Member ? SymbolKind::Function : get(model.symbols(), request.fallback, b).kind;
    std::vector<const WeakReferenceProjection*> projections;
    if (previous)
        for (const auto& p : old.model().projections) {
            b.step();
            if (p.declaration_id == previous->id) {
                b.charge(sizeof(void*));
                projections.push_back(&p);
            }
        }
    s.affected_projections = projections.size();
    original_fields(model, *image, context.bytes, projections, s, b);
    std::vector<WeakDecisionScope> scopes;
    for (const auto* p : projections) {
        b.step();
        b.charge(sizeof(WeakDecisionScope));
        scopes.push_back({p->reference_id, unit.id, p->source_id, kind, p->context});
    }
    const bool same = previous && previous->name == s.after.name && previous->fallback_id == s.after.fallback_id &&
                      previous->fallback_kind == s.after.fallback_kind && previous->search == s.after.search;
    if (same) {
        auto contexts = review_weak_contexts(model, old, old, scopes, control);
        b.charge(contexts.retained_bytes);
        s.effects = std::move(contexts.effects);
        Listing listing(model, image.get());
        (void)ProjectWeakDeclarations::prepare(model, control).declaration(previous->id, *image, listing, control);
        validate_weak_declaration_choices(model, old, *previous, control);
        logical_effects(model, *image, context.bytes, s, b);
        ordinary_names(model, old, unit, *previous, b);
        b.charge(4 * declaration_bytes(s.after));
        s.retained_bytes = b.bytes;
        detail::task_progress(control, "weak-declaration-ready", 1, 1);
        return WeakDeclarationRepair(std::move(data));
    }
    Project before = model.materialize();
    detail::SwitchProofBudget proof_budget;
    proof_budget.control = control;
    detail::ScopedSwitchProofBudget proof_scope(proof_budget);
    const auto proof_before = capture_weak_edit_before(before, *image, proof_budget);
    Project after = before;
    std::vector<Operation> edits;
    const std::string label = "Captured i386 COFF bytes (one record per byte)";
    for (const auto& table : before.extra_tables)
        if (table.header == metadata_schema(MetadataKind::Source).header)
            for (const auto& row : table.rows) {
                b.step();
                if (row.size() == 4 && row[1] == label && row[2] == object.sha256() &&
                    row[3] == std::to_string(object.raw_bytes().size()))
                    s.source = row[0];
            }
    if (s.source.empty()) {
        s.source = fresh_id(after, "weak-coff-source", object.sha256());
        edits.emplace_back(MetadataOperation{
            MetadataKind::Source,
            s.source,
            EditMode::Add,
            {{"label", label}, {"sha256", object.sha256()}, {"records", std::to_string(object.raw_bytes().size())}}});
    }
    if (!previous)
        s.after.id = fresh_id(after, "weak-declaration", unit.id + ":" + raw.name);
    const auto details = Json{
        {"version", 1},
        {"unit_kind", kind == WeakUnitKind::Unit ? "unit" : "module"},
        {"unit", unit.id},
        {"name", raw.name},
        {"fallback_kind", mapped.kind == WeakFallbackKind::Member ? "member" : "symbol"},
        {"search",
         s.after.search}}.dump();
    edits.emplace_back(MetadataOperation{MetadataKind::Evidence,
                                         s.after.id,
                                         previous ? EditMode::Update : EditMode::Add,
                                         {{"kind", "weak-external-v1"},
                                          {"entity", request.fallback},
                                          {"source", s.source},
                                          {"record", std::to_string(record.primary_offset + 1)},
                                          {"detail", details}}});
    execute_weak_edit(after, data->operations, std::move(edits), *image, control);
    refresh_weak_edit_proofs(before, after, *image, *data, proof_budget, proof_before);
    s.refreshed_proofs = data->refreshed_proofs;
    s.cleared_proofs = data->cleared_proofs;
    invalidate_fold_verification(after);
    detail::validate_structure(after, control);
    auto ready =
        ProjectReadView::retain(detail::ProjectReadAccess::revision(std::make_shared<const Project>(std::move(after))));
    const detail::WeakDecisionIndex next(detail::weak_externals_for_context(ready, *image, {}, 128u * 1024 * 1024, control), control);
    const auto at = std::ranges::find(next.model().declarations, s.after.id, &WeakExternalDeclaration::id);
    need(at != next.model().declarations.end(), "candidate declaration disappeared");
    s.after = *at;
    auto contexts = review_weak_contexts(model, old, next, scopes, control);
    b.charge(contexts.retained_bytes);
    s.effects = std::move(contexts.effects);
    Listing listing(ready, image.get());
    (void)ProjectWeakDeclarations::prepare(ready, control).declaration(s.after.id, *image, listing, control);
    validate_weak_declaration_choices(ready, next, s.after, control);
    logical_effects(model, *image, context.bytes, s, b);
    ordinary_names(model, next, unit, s.after, b);
    b.charge(4 * declaration_bytes(s.after) + 4 * s.source.size());
    s.changed = true;
    s.retained_bytes = b.bytes;
    detail::task_progress(control, "weak-declaration-ready", 1, 1);
    return WeakDeclarationRepair(std::move(data));
}
bool apply_weak_declaration_repair(detail::RevisionEditor& editor, const WeakDeclarationRepair& review,
                                   std::shared_ptr<const PeImage> image, Object object,
                                   const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto data = review.data_;
    need(detail::ProjectReadAccess::same_source(editor.draft(), data->before),
         "reviewed revision is stale; prepare a new review");
    need(image && matches(editor.draft(), *image) && image->sha256() == data->image->sha256() &&
             object.sha256() == data->object.sha256(),
         "The image or object used for the review changed");
    if (!data->summary.changed)
        return false;
    return apply_weak_edit_plan(editor, *data, std::move(image), "Apply reviewed weak declaration", control);
}
} // namespace diffzilla::diff
