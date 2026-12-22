#include "diff_weak_repair.hpp"
#include "diff_project_bytes.hpp"
#include "weak_compiler_bytes.hpp"
#include "export_bytes.hpp"
#include "data_view.hpp"
#include "diff_weak_edit.hpp"
#include "diff_weak_validation.hpp"
#include "diffzilla/allocation.hpp"
#include "diffzilla/diff_literals.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/operations.hpp"
#include "json.hpp"
#include "operations_execution.hpp"
#include "project_read_access.hpp"
#include "revision_editor.hpp"
#include "source_classification.hpp"
#include "switch_storage_budget.hpp"
#include "switch_storage_v2.hpp"
#include "weak_decision_index.hpp"
#include <algorithm>
#include <map>
#include <set>

namespace diffzilla::diff
{
using Json = nlohmann::json;
struct WeakRepairData : WeakEditPlan {
    ProjectReadView before;
    std::shared_ptr<const PeImage> image;
    Object object;
    WeakRepairSummary summary;
    WeakRepairData(ProjectReadView p, std::shared_ptr<const PeImage> i, Object o)
        : before(std::move(p)), image(std::move(i)), object(std::move(o))
    {
    }
};
namespace
{
[[noreturn]] void fail(std::string_view why) { throw ValidationError("Weak repair: " + std::string(why)); }
void need(bool value, std::string_view why)
{
    if (!value)
        fail(why);
}
template <class T> const T& get(const ProjectRecords<T>& rows, std::string_view id)
{
    const auto* value = rows.has_id_index() ? rows.find_id(id) : nullptr;
    if (!rows.has_id_index()) {
        const auto at = std::ranges::find(rows, id, &T::id);
        if (at != rows.end())
            value = &*at;
    }
    if (!value)
        fail("Missing mapping dependency: " + std::string(id));
    return *value;
}
bool image_matches(const ProjectReadView& model, const PeImage& image)
{
    return image.sha256() == model.image().sha256 && image.image_base() == model.image().image_base &&
           image.image_size() == model.image().image_size;
}
std::uint32_t uint(std::span<const std::byte> bytes, std::size_t at, unsigned width)
{
    need(at <= bytes.size() && width <= bytes.size() - at, "The COFF field extends beyond your object");
    std::uint32_t out = 0;
    for (unsigned n = 0; n < width; ++n)
        out |= std::to_integer<std::uint32_t>(bytes[at + n]) << (8 * n);
    return out;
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
    fail("unknown source context");
}

} // namespace
const WeakRepairSummary& WeakRepair::summary() const noexcept { return data_->summary; }

WeakRepair prepare_weak_repair(ProjectReadView model, std::shared_ptr<const PeImage> image, Object object,
                               WeakRepairRequest request, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(model.valid() && model.structurally_validated() && image && image_matches(model, *image),
         "requires a revision and its verified original image");
    auto data = std::make_shared<WeakRepairData>(model, image, object);
    auto& summary = data->summary;
    need(request.base_symbol < object.symbols().size(), "The symbol index is outside your object's symbol table");
    const auto& raw_symbol = object.symbols()[request.base_symbol];
    need(raw_symbol.location == Location::Defined && raw_symbol.section && !raw_symbol.section_symbol,
         "rebuilt side needs a matching defined non-section symbol");
    const auto raw_input = read_rebuilt_symbol(object, request.base_symbol, control);
    need(request.base_offset <= raw_input.size && 4 <= raw_input.size - request.base_offset,
         "rebuilt field crosses its recorded symbol");
    const auto& section = object.sections()[*raw_symbol.section];
    need(section.storage != Storage::Metadata, "metadata sections are not executable/data repair inputs");
    const auto offset = std::uint64_t(raw_symbol.value) + request.base_offset;
    const Relocation* relocation = nullptr;
    for (const auto& r : section.relocations) {
        detail::task_checkpoint(control);
        if (!r.raw_type)
            continue; // IMAGE_REL_I386_ABSOLUTE is a no-op, not a field.
        if (!r.width) {
            // Without a known width, an earlier record cannot prove that its
            // field ends before the selected word. Later fields cannot reach
            // backwards into it.
            need(r.offset >= offset + 4, "A relocation with an unknown width may overlap this field");
            continue;
        }
        if (std::uint64_t(r.offset) + r.width <= offset || r.offset >= offset + 4)
            continue;
        need(!relocation && r.offset == offset && r.width == 4 && r.executable(),
             "The field in your object has overlapping or unsupported relocations");
        relocation = &r;
    }
    need(relocation && relocation->target < object.symbols().size(),
         "Your object has no matching relocation for the selected field");
    const auto captured = capture_weak_record(object, relocation->target, control);
    const auto& raw_weak = object.symbols()[captured.primary];
    const auto& raw_fallback = object.symbols()[captured.fallback];
    const auto bytes = object.raw_bytes();
    const auto primary = captured.primary_offset;
    const auto unit = resolve_comparison_unit(model, request.unit);
    auto context_bytes = detail::capture_weak_context(model, *image, {}, 128u * 1024 * 1024, control);
    const detail::WeakDecisionIndex old_decisions(std::move(context_bytes.model), control);
    const auto& weak = old_decisions.model();
    Listing listing(model, image.get());
    ProjectByteCache compiler_cache(128u * 1024 * 1024);
    const auto target = project_symbol_input(model, *image, listing, request.selector, {}, control, true, unit.id,
                                            {}, nullptr, nullptr, nullptr, &compiler_cache);
    const auto at = std::ranges::find(target.references, request.reference, &Reference::native_id);
    need(at != target.references.end() && at->state == ReferenceState::Accepted,
         "select an existing accepted mapped field; rejected/unresolved fields are not reopened");
    const auto& original = get(model.references(), request.reference);
    need(at->type == relocation->raw_type && at->width == 4, "original and rebuilt relocation types differ");
    need(!at->target_absolute_value && !original.observed_absolute_value,
         "fixed-value references cannot acquire image weak projections");
    need(original.alias_id.empty(), "The relocation has the library alias " + at->recorded_alias +
                                        ". Clear the alias before you make the reference weak");
    if (request.fallback.empty() && at->weak_target && at->native_target.starts_with("weak:")) {
        const auto id = std::string_view(at->native_target).substr(5);
        const auto declaration = std::ranges::find(weak.declarations, id, &WeakExternalDeclaration::id);
        need(declaration != weak.declarations.end(), "current weak declaration is missing");
        request.fallback = declaration->fallback_id;
    }
    const auto mapped = capture_weak_fallback(model, *image, object, captured, request.fallback, control);
    const bool member = mapped.kind == WeakFallbackKind::Member;
    const auto& fallback_name = mapped.name;
    const auto fallback_rva = mapped.rva;
    const auto anchor =
        original.target_id.starts_with("anchor:")
            ? std::optional{get(model.contributions(), std::string_view(original.target_id).substr(7)).rva}
            : get(model.symbols(), original.target_id).rva;
    need(anchor.has_value(), "mapped reference has no image target");
    const auto destination = std::int64_t(anchor->value) + original.addend;
    need(destination >= 0 && destination <= UINT32_MAX &&
             std::int64_t(fallback_rva.value) + relocation->addend == destination,
         "recorded fallback/addend changes the original intended destination");
    const auto field = image->read(original.source, 4);
    const auto raw = uint(field, 0, 4);
    const auto compiler_field = detail::export_bytes(*image, context_bytes.bytes, original.source, 4, control);
    const auto destination_of = [&](std::uint32_t word) {
        return original.kind == RelocationKind::Dir32
            ? std::int64_t(word) - image->image_base()
            : std::int64_t(original.source.value) + 4 + static_cast<std::int32_t>(word);
    };
    need(destination_of(uint(compiler_field, 0, 4)) == destination &&
             (!original.observed_target || original.observed_target->value == destination_of(raw)),
         "original field, observation and saved relocation decision disagree");
    const bool copied = !target.native_emission.empty();
    const auto context = request.context.value_or(copied ? FoldSourceContext::Emission : FoldSourceContext::Canonical);
    need(copied ? (context == FoldSourceContext::Member || context == FoldSourceContext::Emission)
                : context == FoldSourceContext::Canonical,
         "Choose whether to edit the mapping field or a copied use");
    const StableId context_id = context == FoldSourceContext::Emission ? target.native_emission
                                : context == FoldSourceContext::Member ? target.native_member
                                                                       : StableId{};
    const auto units = model.comparison_units();
    const auto scope = std::ranges::any_of(units, [&](const auto& u) { return u.id == unit.id; })
                           ? WeakUnitKind::Unit
                           : WeakUnitKind::Module;
    const WeakExternalDeclaration* declaration = nullptr;
    for (const auto& d : weak.declarations) {
        detail::task_checkpoint(control);
        if (d.unit_kind == scope && d.unit_id == unit.id && d.name == raw_weak.name)
            declaration = &d;
    }
    const auto exact = old_decisions.exact(scope, unit.id, request.reference, context, context_id);
    const auto* projection = exact.weak;
    const auto* ordinary = exact.ordinary;
    if (context == FoldSourceContext::Member)
        need(
            !old_decisions.exact(scope, unit.id, request.reference, FoldSourceContext::Emission, target.native_emission)
                 .present(),
            "This use already has an override. Review the use itself");
    summary.unit = unit.id;
    summary.adds_project_feature = !model.required_features().contains("weak-externals");
    summary.original_target = original.target_id;
    summary.before_expression = at->target_name + " addend " + std::to_string(at->addend);
    if (at->weak_target)
        summary.before_expression +=
            " {weak -> " + at->weak_target->fallback_name + ", search " + std::to_string(at->weak_target->search) + "}";
    if (!at->native_ordinary_override.empty())
        summary.before_expression += " {saved not-weak decision [" + at->native_ordinary_override + "]}";
    summary.reference = request.reference;
    summary.fallback = request.fallback;
    summary.context = context;
    summary.context_id = context_id;
    summary.weak_name = raw_weak.name;
    summary.fallback_name = fallback_name;
    summary.object_sha256 = object.sha256();
    summary.original_source = original.source.value;
    summary.original_destination = static_cast<std::uint32_t>(destination);
    summary.base_offset = request.base_offset;
    summary.search = raw_weak.weak->search;
    summary.weak_raw_index = raw_weak.raw_index;
    summary.fallback_raw_index = raw_fallback.raw_index;
    summary.original_addend = original.addend;
    summary.projected_addend = relocation->addend;
    const bool same_decl =
        declaration && declaration->fallback_id == request.fallback &&
        declaration->fallback_kind == (member ? WeakFallbackKind::Member : WeakFallbackKind::Symbol) &&
        declaration->search == summary.search;
    if (projection && declaration && same_decl && projection->declaration_id == declaration->id &&
        projection->addend == relocation->addend) {
        summary.declaration = declaration->id;
        summary.projection = projection->id;
        detail::task_progress(control, "weak-repair-ready", 1, 1);
        return WeakRepair(std::move(data));
    }
    Project before = model.materialize();
    need(object.retained_bytes() <= 256ull * 1024 * 1024, "The review exceeds the memory available for objects");
    detail::SwitchProofBudget budget;
    budget.control = control;
    detail::ScopedSwitchProofBudget proof_scope(budget);
    const auto proof_before = capture_weak_edit_before(before, *image, budget);
    Project after = before;
    std::vector<Operation> changes;
    const std::string label = "Captured i386 COFF bytes (one record per byte)";
    std::optional<std::string> source;
    for (const auto& table : before.extra_tables)
        if (table.header == metadata_schema(MetadataKind::Source).header)
            for (const auto& row : table.rows)
                if (row.size() == 4 && row[1] == label && row[2] == object.sha256() &&
                    row[3] == std::to_string(bytes.size()))
                    source = row[0];
    if (!source) {
        source = fresh_id(after, "weak-coff-source", object.sha256());
        changes.emplace_back(MetadataOperation{
            MetadataKind::Source,
            *source,
            EditMode::Add,
            {{"label", label}, {"sha256", object.sha256()}, {"records", std::to_string(bytes.size())}}});
    }
    summary.source = *source;
    summary.creates_declaration = !declaration;
    summary.changes_declaration = declaration && !same_decl;
    summary.creates_projection = !projection;
    summary.changed = true;
    summary.declaration =
        declaration ? declaration->id : fresh_id(after, "weak-declaration", unit.id + ":" + raw_weak.name);
    const auto details = Json{
        {"version", 1},
        {"unit_kind", scope == WeakUnitKind::Module ? "module" : "unit"},
        {"unit", unit.id},
        {"name", raw_weak.name},
        {"fallback_kind", member ? "member" : "symbol"},
        {"search",
         summary.search}}.dump();
    if (!same_decl)
        changes.emplace_back(MetadataOperation{MetadataKind::Evidence,
                                               summary.declaration,
                                               declaration ? EditMode::Update : EditMode::Add,
                                               {{"kind", "weak-external-v1"},
                                                {"entity", request.fallback},
                                                {"source", *source},
                                                {"record", std::to_string(primary + 1)},
                                                {"detail", details}}});
    summary.projection =
        projection ? projection->id
                   : fresh_id(after, "weak-projection",
                              unit.id + ":" + context_name(context) + ":" + context_id + ":" + request.reference);
    const auto projected = Json{{"version", 1},
                                {"declaration", summary.declaration},
                                {"context", context_name(context)},
                                {"source", context_id},
                                {"addend", summary.projected_addend}}
                               .dump();
    const auto file_offset = std::uint64_t(section.raw_offset) + offset;
    need(file_offset < bytes.size() && 4 <= bytes.size() - file_offset, "rebuilt field has no complete file backing");
    if (ordinary) {
        summary.replaced_ordinary = *ordinary;
        summary.retained_bytes = sizeof(WeakOrdinaryOverride) + ordinary->id.size() + ordinary->reference_id.size() +
                                 ordinary->unit_id.size() + ordinary->module_id.size() + ordinary->source_id.size() +
                                 ordinary->provenance.size();
        changes.emplace_back(MetadataOperation{MetadataKind::Evidence, ordinary->id, EditMode::Remove, {}});
    }
    changes.emplace_back(MetadataOperation{MetadataKind::Evidence,
                                           summary.projection,
                                           projection ? EditMode::Update : EditMode::Add,
                                           {{"kind", "weak-reference-v1"},
                                            {"entity", request.reference},
                                            {"source", *source},
                                            {"record", std::to_string(file_offset + 1)},
                                            {"detail", projected}}});
    execute_weak_edit(after, data->operations, std::move(changes), *image, control);
    const detail::WeakDecisionIndex next_decisions(detail::weak_externals_for_context(after, *image, {}, 128u * 1024 * 1024, control), control);
    const auto& next = next_decisions.model();
    std::vector<WeakDecisionScope> scopes;
    if (summary.changes_declaration) {
        for (const auto& p : next.projections) {
            detail::task_checkpoint(control);
            if (p.declaration_id == summary.declaration)
                scopes.push_back({p.reference_id, unit.id, p.source_id, scope, p.context});
        }
    } else {
        scopes.push_back({request.reference, unit.id, context_id, scope, context});
    }
    auto contexts = review_weak_contexts(model, old_decisions, next_decisions, scopes, control);
    constexpr std::size_t review_limit = 64ull * 1024 * 1024;
    need(summary.retained_bytes <= review_limit && contexts.retained_bytes <= review_limit - summary.retained_bytes,
         "The review exceeded its memory limit");
    summary.retained_bytes += contexts.retained_bytes;
    summary.effects = std::move(contexts.effects);
    summary.affected_projections = static_cast<std::size_t>(
        std::ranges::count(next.projections, summary.declaration, &WeakReferenceProjection::declaration_id));
    refresh_weak_edit_proofs(before, after, *image, *data, budget, proof_before);
    summary.refreshed_proofs = data->refreshed_proofs;
    summary.cleared_proofs = data->cleared_proofs;
    invalidate_fold_verification(after);
    detail::validate_structure(after, control);
    auto ready =
        ProjectReadView::retain(detail::ProjectReadAccess::revision(std::make_shared<const Project>(std::move(after))));
    Listing ready_listing(ready, image.get());
    const auto preview =
        project_symbol_input(ready, *image, ready_listing, request.selector, {}, control, true, unit.id,
                             {}, nullptr, nullptr, nullptr, &compiler_cache);
    const auto checked = std::ranges::find(preview.references, request.reference, &Reference::native_id);
    need(checked != preview.references.end() && checked->weak_target && checked->target_name == raw_weak.name &&
             checked->addend == relocation->addend && checked->weak_target->search == summary.search &&
             checked->weak_target->fallback_name == fallback_name && !checked->target_address &&
             !checked->target_absolute_value && !checked->target_value_hash && !checked->local_target_offset &&
             checked->native_ordinary_override.empty(),
         "candidate changes the reviewed conditional expression");
    const auto chosen = std::ranges::find(next.declarations, summary.declaration, &WeakExternalDeclaration::id);
    need(chosen != next.declarations.end(), "candidate declaration disappeared");
    validate_weak_declaration_choices(ready, next_decisions, *chosen, control);
    detail::task_progress(control, "weak-repair-ready", 1, 1);
    return WeakRepair(std::move(data));
}
bool apply_weak_repair(detail::RevisionEditor& editor, const WeakRepair& repair, std::shared_ptr<const PeImage> image,
                       Object object, const NativeTaskControl* control)
{
    const auto data = repair.data_;
    detail::task_checkpoint(control);
    need(detail::ProjectReadAccess::same_source(editor.draft(), data->before),
         "reviewed revision is stale; prepare a new review");
    need(image && image_matches(editor.draft(), *image) && image->sha256() == data->image->sha256() &&
             object.sha256() == data->object.sha256(),
         "The image or object used for the review changed");
    if (!data->summary.changed)
        return false;
    return apply_weak_edit_plan(editor, *data, std::move(image), "Apply reviewed weak expression", control);
}
} // namespace diffzilla::diff
