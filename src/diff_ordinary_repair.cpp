#include "diff_ordinary_repair.hpp"
#include "review_work.hpp"
#include "weak_compiler_bytes.hpp"
#include "export_bytes.hpp"
#include "diff_weak_edit.hpp"
#include "diffzilla/allocation.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diffzilla/metadata.hpp"
#include "json.hpp"
#include "project_read_access.hpp"
#include "revision_editor.hpp"
#include "switch_storage_budget.hpp"
#include "weak_decision_index.hpp"
#include <algorithm>
#include <map>
#include <set>
namespace diffzilla::diff
{
using Json = nlohmann::json;
struct OrdinaryRepairData : WeakEditPlan {
    ProjectReadView before;
    std::shared_ptr<const PeImage> image;
    OrdinaryRepairSummary summary;
    OrdinaryRepairData(ProjectReadView p, std::shared_ptr<const PeImage> i) : before(std::move(p)), image(std::move(i))
    {
    }
};
namespace
{
void need(bool value, std::string_view why)
{
    if (!value)
        throw ValidationError("Not-weak decision: " + std::string(why));
}
struct Budget {
    const NativeTaskControl* control;
    std::size_t work = 0, bytes = 0, work_limit = 4000000;
    void step()
    {
        detail::task_checkpoint(control);
        need(++work <= work_limit, "review work limit exceeded");
    }
    void charge(std::size_t n)
    {
        constexpr std::size_t limit = 64ull * 1024 * 1024;
        need(n <= limit && bytes <= limit - n, "review memory limit exceeded");
        bytes += n;
    }
};
template <class T> const T& get(const ProjectRecords<T>& rows, std::string_view id, Budget& budget)
{
    if (rows.has_id_index()) {
        budget.step();
        if (const auto* value = rows.find_id(id))
            return *value;
    } else {
        for (const auto& value : rows) {
            budget.step();
            if (value.id == id)
                return value;
        }
    }
    throw ValidationError("Not-weak decision: missing mapping dependency: " + std::string(id));
}
struct Unit {
    WeakUnitKind kind = WeakUnitKind::Module;
    StableId id, module;
};
Unit exact_unit(const ProjectReadView& model, std::string_view id, Budget& budget)
{
    need(!id.empty(), "requires a matching saved unit ID");
    bool explicit_module = false;
    for (const auto& unit : model.comparison_units()) {
        budget.step();
        if (unit.id == id)
            return {WeakUnitKind::Unit, unit.id, unit.module_id};
        explicit_module |= unit.module_id == id;
    }
    need(!explicit_module, "This module lists comparison objects. Select an object by ID");
    const auto& module = get(model.modules(), id, budget);
    return {WeakUnitKind::Module, module.id, module.id};
}
const ProjectReference& reference(const ProjectReadView& model, std::string_view id, Budget& budget)
{
    need(!id.empty(), "requires a mapped reference ID");
    const auto& ref = get(model.references(), id, budget);
    need(ref.state != diffzilla::ReferenceState::Unresolved,
         "Run diffzilla convert-relocations PROJECT before changing this relocation target.");
    need(ref.state == diffzilla::ReferenceState::Accepted,
         "This relocation is struck out. Use Restore relocation first. In the CLI, run diffzilla edit PROJECT --changes FILE with a listed-ID decide operation and state=accepted.");
    need(ref.kind == RelocationKind::Dir32 || ref.kind == RelocationKind::Rel32, "unsupported source field kind");
    const auto& owner = get(model.contributions(), ref.contribution_id, budget);
    need(ref.source.value >= owner.rva.value &&
             std::uint64_t(ref.source.value) + 4 <= std::uint64_t(owner.rva.value) + owner.size,
         "source field crosses its mapped owner");
    return ref;
}
std::string context_name(FoldSourceContext context)
{
    switch (context) {
    case FoldSourceContext::Canonical:
        return "canonical";
    case FoldSourceContext::Member:
        return "member";
    case FoldSourceContext::Emission:
        return "emission";
    }
    throw ValidationError("Not-weak decision: unknown source context");
}
bool image_matches(const ProjectReadView& model, const PeImage& image)
{
    return model.image().sha256 == image.sha256() && model.image().image_base == image.image_base() &&
           model.image().image_size == image.image_size();
}
void check_names(const ProjectReadView& model, const detail::WeakDecisionIndex& index, const Unit& unit,
                 const OrdinaryRepairSummary& summary, Budget& budget)
{
    std::set<std::string_view> names;
    for (const auto& declaration : index.model().declarations) {
        budget.step();
        if (declaration.unit_kind == unit.kind && declaration.unit_id == unit.id)
            names.insert(declaration.name);
    }
    if (names.empty())
        return;
    for (const auto& effect : summary.effects) {
        budget.step();
        if (effect.after.ordinary_override != summary.ordinary)
            continue;
        std::string_view name;
        if (effect.ordinary_choice)
            name = get(model.fold_members(), effect.ordinary_choice->target_member_id, budget).name;
        else if (!effect.original.target_id.starts_with("anchor:")) {
            name = get(model.symbols(), effect.original.target_id, budget).name;
            // Export writes the library alias that the relocation records, not the target's own name.
            if (!effect.original.alias_id.empty())
                for (const auto& declaration : index.model().declarations) {
                    budget.step();
                    if (declaration.id == effect.original.alias_id)
                        name = declaration.name;
                }
            if (effect.context != FoldSourceContext::Canonical && effect.original.kind == RelocationKind::Rel32) {
                std::string_view member_id = effect.source;
                if (effect.context == FoldSourceContext::Emission)
                    member_id = get(model.fold_emissions(), effect.source, budget).member_id;
                const auto& member = get(model.fold_members(), member_id, budget);
                const auto& group = get(model.fold_groups(), member.group_id, budget);
                if (effect.original.target_id == group.body_symbol_id && summary.intended_value >= group.start.value &&
                    summary.intended_value < std::uint64_t(group.start.value) + group.size)
                    name = member.name;
            }
        }
        need(name.empty() || !names.contains(name),
             "the target is not weak but collides with a weak primary; review the unit declaration separately");
    }
}
void capture_field(const ProjectReadView& model, const PeImage& image, const ProjectReference& ref,
                   const std::shared_ptr<const PostLinkPatchSet>& compiler,
                   OrdinaryRepairSummary& summary, Budget& budget)
{
    const auto& owner = get(model.contributions(), ref.contribution_id, budget);
    need(owner.kind != SectionKind::Bss, "source field requires initialized storage");
    const auto first = std::uint64_t(ref.source.value), last = first + 4;
    for (const auto& candidate : model.contributions()) {
        budget.step();
        if (candidate.id != owner.id && candidate.size && std::uint64_t(candidate.rva.value) < last &&
            std::uint64_t(candidate.rva.value) + candidate.size > first)
            need(false, "source field has competing ownership");
    }
    for (const auto& other : model.references()) {
        budget.step();
        if (other.id != ref.id && other.state == diffzilla::ReferenceState::Accepted &&
            std::uint64_t(other.source.value) < last && std::uint64_t(other.source.value) + 4 > first)
            need(false, "source field has competing accepted references");
    }
    const auto at = image.file_offset(ref.source, 4);
    need(at.has_value(), "source field lacks complete original backing");
    summary.file_offset = *at;
    const auto bytes = image.read(ref.source, 4);
    for (unsigned n = 0; n < 4; ++n)
        summary.original_word |= std::to_integer<std::uint32_t>(bytes[n]) << (8 * n);
    const auto chosen = detail::export_bytes(image, compiler, ref.source, 4, budget.control);
    std::uint32_t compiler_word = 0;
    for (unsigned n = 0; n < 4; ++n)
        compiler_word |= std::to_integer<std::uint32_t>(chosen[n]) << (8 * n);
    std::uint32_t anchor = 0;
    if (ref.target_id.starts_with("anchor:"))
        anchor = get(model.contributions(), std::string_view(ref.target_id).substr(7), budget).rva.value;
    else {
        const auto& target = get(model.symbols(), ref.target_id, budget);
        need(bool(target.rva) != bool(target.absolute_value), "mapped target has no unique coordinate domain");
        summary.absolute = target.absolute_value.has_value();
        anchor = summary.absolute ? *target.absolute_value : target.rva->value;
        const auto literal = parse_real_literal_name(target.name);
        need(literal.status != RealNameStatus::Unsupported,
             "unsupported compiler literal name; value identity requires review");
        if (literal.status == RealNameStatus::Value) {
            need(!summary.absolute && !target.lead && target.kind == SymbolKind::Data &&
                     (!target.size || *target.size >= literal.width),
                 "compiler literal has incompatible storage or extent");
            need(image.file_offset(*target.rva, literal.width).has_value(),
                 "compiler literal lacks initialized original value information");
            need(std::ranges::equal(detail::export_bytes(image, compiler, *target.rva, literal.width, budget.control), literal.bytes()),
                 compiler ? "compiler literal name does not match compiler stored bytes"
                          : "compiler literal name does not match original stored bytes");
            if (!target.contribution_id.empty()) {
                const auto& storage = get(model.contributions(), target.contribution_id, budget);
                need(storage.kind != SectionKind::Bss, "compiler literal needs initialized storage");
                need(target.rva->value >= storage.rva.value && std::uint64_t(target.rva->value) + literal.width <=
                                                                   std::uint64_t(storage.rva.value) + storage.size,
                     "compiler literal exceeds its declared owner");
            }
            for (const auto& field : model.references()) {
                budget.step();
                need(field.state != diffzilla::ReferenceState::Accepted ||
                         std::uint64_t(field.source.value) + 4 <= target.rva->value ||
                         field.source.value >= std::uint64_t(target.rva->value) + literal.width,
                     "compiler literal contains a symbolic field");
            }
        }
    }
    need(ref.addend >= -std::int64_t(anchor) && ref.addend <= std::int64_t(UINT32_MAX) - anchor,
         "mapped destination is outside i386 coordinates");
    const auto destination = std::int64_t(anchor) + ref.addend;
    const auto destination_of = [&](std::uint32_t word) {
        return ref.kind == RelocationKind::Dir32
            ? std::int64_t(word) - (summary.absolute ? 0 : image.image_base())
            : std::int64_t(ref.source.value) + 4 + static_cast<std::int32_t>(word);
    };
    const auto observed = destination_of(summary.original_word);
    need(destination_of(compiler_word) == destination &&
             (!ref.observed_target || (!summary.absolute && ref.observed_target->value == observed)) &&
             (!ref.observed_absolute_value || (summary.absolute && *ref.observed_absolute_value == observed)) &&
             (!summary.absolute || ref.kind == RelocationKind::Dir32),
         "original field, decision in the mapping and observations disagree");
    summary.intended_value = static_cast<std::uint32_t>(destination);
}
} // namespace
OrdinaryScopeChoices ordinary_reference_scopes(ProjectReadView model, StableId unit_id, StableId ref_id,
                                               const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(model.valid() && model.structurally_validated(), "requires a validated mapping");
    Budget budget{control};
    budget.work_limit = detail::review_work_limit(model);
    const auto unit = exact_unit(model, unit_id, budget);
    const auto& ref = reference(model, ref_id, budget);
    const auto& owner = get(model.contributions(), ref.contribution_id, budget);
    OrdinaryScopeChoices result;
    const auto add = [&](FoldSourceContext context, std::string_view source, std::string_view name, bool enabled) {
        budget.step();
        need(result.choices.size() < 65536, "scope choice count exceeded");
        budget.charge(sizeof(OrdinaryScopeChoice) + 128 + source.size() + name.size());
        result.choices.push_back({context, std::string(source), std::string(name), enabled});
    };
    if (owner.module_id == unit.module)
        add(FoldSourceContext::Canonical, {}, "Decision in the mapping (does not affect copied bodies)", true);
    if (unit.kind == WeakUnitKind::Unit) {
        std::set<std::string_view> groups;
        for (const auto& group : model.fold_groups()) {
            budget.step();
            if (group.contribution_id == owner.id && ref.source.value >= group.start.value &&
                std::uint64_t(ref.source.value) + 4 <= std::uint64_t(group.start.value) + group.size)
                groups.insert(group.id);
        }
        std::map<std::string_view, const FoldMember*> members;
        for (const auto& member : model.fold_members()) {
            budget.step();
            if (groups.contains(member.group_id))
                members.emplace(member.id, &member);
        }
        std::set<std::string_view> seen;
        for (const auto& emission : model.fold_emissions()) {
            budget.step();
            if (emission.unit_id != unit.id)
                continue;
            const auto at = members.find(emission.member_id);
            if (at == members.end())
                continue;
            need(seen.insert(emission.member_id).second, "duplicate member occurrence in selected unit");
            add(FoldSourceContext::Member, emission.member_id, at->second->name, emission.enabled);
            add(FoldSourceContext::Emission, emission.id, at->second->name, emission.enabled);
        }
    }
    result.retained_bytes = budget.bytes;
    detail::task_progress(control, "ordinary-scopes-captured", result.choices.size(), result.choices.size());
    return result;
}
const OrdinaryRepairSummary& OrdinaryRepair::summary() const noexcept { return data_->summary; }
OrdinaryRepair prepare_ordinary_repair(ProjectReadView model, std::shared_ptr<const PeImage> image,
                                       OrdinaryRepairRequest request, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(model.valid() && model.structurally_validated() && image && image_matches(model, *image),
         "requires a revision and its verified original image");
    Budget budget{control};
    budget.work_limit = detail::review_work_limit(model);
    const auto unit = exact_unit(model, request.unit, budget);
    const auto& ref = reference(model, request.reference, budget);
    const auto context = context_name(request.context);
    need((request.context == FoldSourceContext::Canonical) == request.source.empty(),
         "Leave the source blank for a mapping field. Supply a source ID for a copied use");
    // Scope admission also covers disabled occurrences and foreign physical owners.
    {
        const auto scopes = ordinary_reference_scopes(model, request.unit, request.reference, control);
        need(std::ranges::any_of(
                 scopes.choices,
                 [&](const auto& item) { return item.context == request.context && item.source == request.source; }),
             "requested scope does not contain this mapped field in the selected unit");
    }
    auto data = std::make_shared<OrdinaryRepairData>(model, image);
    auto& s = data->summary;
    s.request = std::move(request);
    s.unit_kind = unit.kind;
    s.original = ref;
    s.image_sha256 = image->sha256();
    budget.charge(sizeof(OrdinaryRepairSummary) + s.original.id.size() + s.original.contribution_id.size() +
                  s.original.target_id.size() + s.original.alias_id.size() + s.original.provenance.size() + s.original.file.size() +
                  s.request.unit.size() + s.request.reference.size() + s.request.source.size() + s.image_sha256.size());
    auto byte_context = detail::capture_weak_context(model, *image, {}, 128u * 1024 * 1024, control);
    capture_field(model, *image, ref, byte_context.bytes, s, budget);
    const detail::WeakDecisionIndex old_decisions(std::move(byte_context.model), control);
    const auto selected = old_decisions.exact(unit.kind, unit.id, ref.id, s.request.context, s.request.source);
    const WeakDecisionScope scope{ref.id, unit.id, s.request.source, unit.kind, s.request.context};
    if (selected.ordinary) {
        s.ordinary = selected.ordinary->id;
        s.existing_ordinary = *selected.ordinary;
        const auto& existing = *selected.ordinary;
        budget.charge(sizeof(existing) + existing.id.size() + existing.reference_id.size() + existing.unit_id.size() +
                      existing.module_id.size() + existing.source_id.size() + existing.provenance.size());
        auto review = review_weak_contexts(model, old_decisions, old_decisions, {&scope, 1}, control);
        budget.charge(review.retained_bytes);
        s.effects = std::move(review.effects);
        check_names(model, old_decisions, unit, s, budget);
        s.retained_bytes = budget.bytes;
        detail::task_progress(control, "ordinary-repair-ready", 1, 1);
        return OrdinaryRepair(std::move(data));
    }
    if (selected.weak) {
        s.replaced_projection = *selected.weak;
        const auto& weak = old_decisions.model();
        const auto at =
            std::ranges::find(weak.declarations, selected.weak->declaration_id, &WeakExternalDeclaration::id);
        need(at != weak.declarations.end(), "selected weak declaration disappeared");
        s.retained_declaration = *at;
        budget.charge(sizeof(WeakReferenceProjection) + selected.weak->id.size() + selected.weak->reference_id.size() +
                      selected.weak->declaration_id.size() + selected.weak->source_id.size() +
                      selected.weak->provenance.size() + sizeof(WeakExternalDeclaration) + at->id.size() +
                      at->unit_id.size() + at->module_id.size() + at->name.size() + at->fallback_id.size() +
                      at->fallback_name.size() + at->provenance.size());
    }
    Project before = model.materialize();
    detail::SwitchProofBudget proof_budget;
    proof_budget.control = control;
    detail::ScopedSwitchProofBudget proof_scope(proof_budget);
    const auto proof_before = capture_weak_edit_before(before, *image, proof_budget);
    Project after = before;
    std::vector<Operation> edits;
    const std::string label = "Captured original PE bytes (one record per byte)";
    for (const auto& table : before.extra_tables)
        if (table.header == metadata_schema(MetadataKind::Source).header)
            for (const auto& row : table.rows) {
                budget.step();
                if (row.size() == 4 && row[1] == label && row[2] == image->sha256() &&
                    row[3] == std::to_string(image->bytes().size()))
                    s.evidence_source = row[0];
            }
    if (s.evidence_source.empty()) {
        s.evidence_source = fresh_id(after, "ordinary-image-source", image->sha256());
        edits.emplace_back(MetadataOperation{
            MetadataKind::Source,
            s.evidence_source,
            EditMode::Add,
            {{"label", label}, {"sha256", image->sha256()}, {"records", std::to_string(image->bytes().size())}}});
    }
    if (s.replaced_projection)
        edits.emplace_back(MetadataOperation{MetadataKind::Evidence, s.replaced_projection->id, EditMode::Remove, {}});
    s.ordinary = fresh_id(after, "ordinary-reference", unit.id + ":" + context + ":" + s.request.source + ":" + ref.id);
    const auto descriptor = Json{{"version", 2},
                                 {"expression", "ordinary"},
                                 {"unit_kind", unit.kind == WeakUnitKind::Module ? "module" : "unit"},
                                 {"unit", unit.id},
                                 {"context", context},
                                 {"source", s.request.source}}
                                .dump();
    edits.emplace_back(MetadataOperation{MetadataKind::Evidence,
                                         s.ordinary,
                                         EditMode::Add,
                                         {{"kind", "weak-reference-v2"},
                                          {"entity", ref.id},
                                          {"source", s.evidence_source},
                                          {"record", std::to_string(std::uint64_t(s.file_offset) + 1)},
                                          {"detail", descriptor}}});
    execute_weak_edit(after, data->operations, std::move(edits), *image, control);
    const detail::WeakDecisionIndex next(detail::weak_externals_for_context(after, *image, {}, 128u * 1024 * 1024, control), control);
    const auto checked = next.exact(unit.kind, unit.id, ref.id, s.request.context, s.request.source);
    need(checked.ordinary && checked.ordinary->id == s.ordinary && !checked.weak,
         "The proposed change altered a saved relocation decision");
    auto review = review_weak_contexts(model, old_decisions, next, {&scope, 1}, control);
    budget.charge(review.retained_bytes);
    s.effects = std::move(review.effects);
    check_names(model, next, unit, s, budget);
    refresh_weak_edit_proofs(before, after, *image, *data, proof_budget, proof_before);
    s.refreshed_proofs = data->refreshed_proofs;
    s.cleared_proofs = data->cleared_proofs;
    invalidate_fold_verification(after);
    detail::validate_structure(after, control);
    s.changed = true;
    s.adds_project_feature = !model.required_features().contains("weak-externals");
    s.retained_bytes = budget.bytes;
    detail::task_progress(control, "ordinary-repair-ready", 1, 1);
    return OrdinaryRepair(std::move(data));
}
bool apply_ordinary_repair(detail::RevisionEditor& editor, const OrdinaryRepair& review,
                           std::shared_ptr<const PeImage> image, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto data = review.data_;
    need(detail::ProjectReadAccess::same_source(editor.draft(), data->before),
         "reviewed revision is stale; prepare a new review");
    need(image && image_matches(editor.draft(), *image) && image->sha256() == data->image->sha256(),
         "reviewed original image changed");
    if (!data->summary.changed)
        return false;
    return apply_weak_edit_plan(editor, *data, std::move(image), "Apply reviewed not-weak expression", control);
}
} // namespace diffzilla::diff
