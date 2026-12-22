#include "diffzilla/replicated.hpp"
#include "diffzilla/grouped_sections.hpp"
#include "diffzilla/generated_roles.hpp"
#include "diffzilla/library_modules.hpp"
#include "data_view.hpp"
#include "diffzilla/weak.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/symbol_growth.hpp"
#include "annotation_edits.hpp"
#include "diffzilla/annotations.hpp"
#include "operations_execution.hpp"
#include "reference_rebind.hpp"
#include "editor_execution.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/project_read.hpp"
#include "diffzilla/task.hpp"
#include "switch_storage_v2.hpp"
#include "switch_storage_budget.hpp"
#include "json.hpp"
#include "text_format.hpp"

#include <algorithm>
#include <type_traits>
#include <unordered_set>

namespace diffzilla {
namespace {

[[noreturn]] void fail(std::string_view message)
{
    throw ValidationError("edit request: " + std::string(message));
}

std::string fold_key(std::initializer_list<std::string_view> fields)
{
    std::string key;
    for(const auto field:fields) key+=std::to_string(field.size())+":"+std::string(field);
    return key;
}

// An allocation edit given a claim's ID is refused with the operation that edits claims.
void refuse_claim_id(const Project& project, std::string_view id)
{
    if (std::ranges::any_of(project.contributions, [&](const Contribution& item) { return item.id == id; })) return;
    const auto claims = project_claims(project);
    if (std::ranges::none_of(claims, [&](const Claim& claim) { return claim.id == id; })) return;
    const auto text = std::string(id);
    fail("ID does not exist: " + text + ". " + text + " is a claim, not an allocation. Edit a claim with op = \"claim\", id = \""
        + text + "\" and a new start and end, or with remove = true");
}

void text_value(std::string_view text)
{
    validate_metadata_text(text);
}

void required_text(std::string_view value, std::string_view field)
{
    text_value(value);
    if (value.empty()) fail(std::string(field) + " must be nonempty");
}

template<class T>
void field(T& destination, const std::optional<T>& patch, std::size_t& count)
{
    if (!patch) return;
    if constexpr (std::is_same_v<T, std::string>) text_value(*patch);
    destination = *patch;
    ++count;
}

template<class T>
void field(std::optional<T>& destination, const OptionalPatch<T>& patch, std::size_t& count)
{
    if (const auto* value = std::get_if<T>(&patch)) { destination = *value; ++count; }
    else if (std::holds_alternative<ClearField>(patch)) { destination.reset(); ++count; }
}

std::size_t patch_record(ProjectSymbol& record, const SymbolPatch& patch)
{
    std::size_t count = 0;
    field(record.absolute_value, patch.absolute_value, count);
    field(record.lead, patch.lead, count);
    field(record.name, patch.name, count);
    field(record.display_name, patch.display_name, count);
    field(record.contribution_id, patch.contribution_id, count);
    field(record.rva, patch.rva, count);
    field(record.binding, patch.binding, count);
    field(record.kind, patch.kind, count);
    field(record.size, patch.size, count);
    field(record.type_id, patch.type_id, count);
    field(record.catalog_id, patch.catalog_id, count);
    field(record.provenance, patch.provenance, count);
    field(record.absolute_module_id, patch.absolute_module_id, count);
    return count;
}

std::size_t patch_record(Contribution& record, const ContributionPatch& patch)
{
    std::size_t count = 0;
    field(record.module_id, patch.module_id, count);
    field(record.section_id, patch.section_id, count);
    field(record.rva, patch.rva, count);
    field(record.size, patch.size, count);
    field(record.kind, patch.kind, count);
    field(record.alignment, patch.alignment, count);
    field(record.comdat, patch.comdat, count);
    field(record.common, patch.common, count);
    field(record.provenance, patch.provenance, count);
    return count;
}

std::size_t patch_record(LogicalSection& record, const SectionPatch& patch)
{
    std::size_t count = 0;
    field(record.name, patch.name, count);
    field(record.start, patch.start, count);
    field(record.end, patch.end, count);
    return count;
}

std::size_t patch_record(Module& record, const ModulePatch& patch)
{
    std::size_t count = 0;
    field(record.name, patch.name, count);
    field(record.object_path, patch.object_path, count);
    field(record.origin, patch.origin, count);
    return count;
}

std::size_t patch_record(OpaqueType& record, const TypePatch& patch)
{
    std::size_t count = 0;
    field(record.name, patch.name, count);
    field(record.size, patch.size, count);
    field(record.alignment, patch.alignment, count);
    field(record.bundle, patch.bundle, count);
    return count;
}

std::size_t patch_record(ProjectReference& record, const RelocationPatch& patch)
{
    std::size_t count = 0;
    field(record.contribution_id, patch.contribution_id, count);
    field(record.source, patch.source, count);
    field(record.kind, patch.kind, count);
    // An alias belongs to its target.
    if (!patch.alias_id && patch.target_id && *patch.target_id != record.target_id) record.alias_id.clear();
    field(record.target_id, patch.target_id, count);
    field(record.alias_id, patch.alias_id, count);
    field(record.addend, patch.addend, count);
    field(record.observed_target, patch.observed_target, count);
    field(record.observed_absolute_value, patch.observed_absolute_value, count);
    field(record.state, patch.state, count);
    field(record.provenance, patch.provenance, count);
    return count;
}

void required(bool present, std::string_view name)
{
    if (!present) fail("add requires " + std::string(name));
}
void required_patch(const SymbolPatch& patch)
{
    required(patch.name.has_value(), "name");
    required(patch.binding.has_value(), "binding");
    required(patch.kind.has_value(), "kind");
}
void required_patch(const ContributionPatch& patch)
{
    required(patch.module_id.has_value(), "module");
    required(patch.section_id.has_value(), "section");
    required(patch.rva.has_value(), "rva");
    required(patch.size.has_value(), "size");
    required(patch.kind.has_value(), "kind");
}
void required_patch(const SectionPatch& patch)
{
    required(patch.name.has_value(), "name");
    required(patch.start.has_value(), "start");
    required(patch.end.has_value(), "end");
}
void required_patch(const ModulePatch& patch)
{
    required(patch.name.has_value(), "name");
    required(patch.object_path.has_value(), "object_path");
}
void required_patch(const TypePatch&) {}
void required_patch(const RelocationPatch& patch)
{
    required(patch.contribution_id.has_value(), "contribution");
    required(patch.source.has_value(), "source");
    required(patch.kind.has_value(), "kind");
    required(patch.target_id.has_value(), "target");
    required(patch.addend.has_value(), "addend");
    required(patch.state.has_value(), "state");
}

std::size_t patch_record(FoldGroup& record, const FoldGroupPatch& patch) {
    std::size_t count = 0;
    field(record.body_symbol_id, patch.body_symbol_id, count);
    field(record.contribution_id, patch.contribution_id, count);
    field(record.start, patch.start, count);
    field(record.size, patch.size, count);
    field(record.evidence_id, patch.evidence_id, count);
    field(record.provenance, patch.provenance, count);
    return count;
}
void required_patch(const FoldGroupPatch& patch) {
    required(patch.body_symbol_id.has_value(), "body");
    required(patch.contribution_id.has_value(), "contribution");
    required(patch.start.has_value(), "start");
    required(patch.size.has_value(), "size");
    required(patch.evidence_id.has_value(), "evidence");
    required(patch.provenance.has_value(), "provenance");
}
std::size_t patch_record(FoldMember& record, const FoldMemberPatch& patch) {
    std::size_t count = 0;
    const auto previous = record;
    if (patch.declaration == DeclarationStatus::Verified) fail("verification requires the image-backed fold-verify operation");
    field(record.group_id, patch.group_id, count);
    field(record.declaration_key, patch.declaration_key, count);
    field(record.name, patch.name, count);
    field(record.scope, patch.scope, count);
    field(record.binding, patch.binding, count);
    field(record.size, patch.size, count);
    field(record.name_evidence, patch.name_evidence, count);
    field(record.declaration, patch.declaration, count);
    field(record.evidence_id, patch.evidence_id, count);
    field(record.provenance, patch.provenance, count);
    if (record.declaration == DeclarationStatus::Verified && previous != record)
        record.declaration = DeclarationStatus::Reviewed;
    return count;
}
void required_patch(const FoldMemberPatch& patch) {
    required(patch.group_id.has_value(), "group");
    required(patch.declaration_key.has_value(), "declaration_key");
    required(patch.name.has_value(), "name");
    required(patch.binding.has_value(), "binding");
    required(patch.size.has_value(), "size");
    required(patch.name_evidence.has_value(), "name_evidence");
    required(patch.declaration.has_value(), "declaration");
    required(patch.provenance.has_value(), "provenance");
}
std::size_t patch_record(ComparisonUnit& record, const ComparisonUnitPatch& patch) {
    std::size_t count = 0;
    field(record.module_id, patch.module_id, count);
    field(record.name, patch.name, count);
    field(record.object_path, patch.object_path, count);
    field(record.translation_unit, patch.translation_unit, count);
    field(record.source_view, patch.source_view, count);
    field(record.provenance, patch.provenance, count);
    return count;
}
void required_patch(const ComparisonUnitPatch& patch) {
    required(patch.module_id.has_value(), "module");
    required(patch.name.has_value(), "name");
    required(patch.object_path.has_value(), "object_path");
    required(patch.provenance.has_value(), "provenance");
}
std::size_t patch_record(FoldEmission& record, const FoldEmissionPatch& patch) {
    std::size_t count = 0;
    field(record.member_id, patch.member_id, count);
    field(record.unit_id, patch.unit_id, count);
    field(record.source_view, patch.source_view, count);
    field(record.enabled, patch.enabled, count);
    field(record.required, patch.required, count);
    field(record.provenance, patch.provenance, count);
    return count;
}
void required_patch(const FoldEmissionPatch& patch) {
    required(patch.member_id.has_value(), "member");
    required(patch.unit_id.has_value(), "unit");
    required(patch.provenance.has_value(), "provenance");
}
std::size_t patch_record(FoldReferenceChoice& record, const FoldReferenceChoicePatch& patch) {
    std::size_t count = 0;
    field(record.reference_id, patch.reference_id, count);
    field(record.unit_id, patch.unit_id, count);
    field(record.context, patch.context, count);
    field(record.source_id, patch.source_id, count);
    field(record.target_member_id, patch.target_member_id, count);
    field(record.evidence_id, patch.evidence_id, count);
    field(record.provenance, patch.provenance, count);
    return count;
}
void required_patch(const FoldReferenceChoicePatch& patch) {
    required(patch.reference_id.has_value(), "reference");
    required(patch.unit_id.has_value(), "unit");
    required(patch.context.has_value(), "context");
    required(patch.target_member_id.has_value(), "target_member");
    required(patch.evidence_id.has_value(), "evidence");
    required(patch.provenance.has_value(), "provenance");
}

template<class T, class Op>
OperationEffect record_operation(Project& project, const Op& operation, std::vector<T> Project::* member)
{
    const auto& id = operation.id;
    const bool add = operation.mode == EditMode::Add;
    constexpr bool derives_id = std::is_same_v<T, ProjectSymbol> || std::is_same_v<T, Contribution>;
    if (!add || !derives_id) required_text(id, "id");
    else text_value(id);
    if (operation.mode != EditMode::Add && operation.mode != EditMode::Update && operation.mode != EditMode::Remove)
        fail("unsupported edit mode");
    auto& records = project.*member;
    const auto found = std::ranges::find(records, id, &T::id);
    if (add) {
        if (found != records.end()) fail("add ID already exists: " + id);
        required_patch(operation.patch);
        T record{};
        record.id = id;
        patch_record(record, operation.patch);
        StableId created;
        if constexpr (std::is_same_v<T, ProjectSymbol>) created = create_symbol(project, std::move(record));
        else if constexpr (std::is_same_v<T, Contribution>) created = create_contribution(project, std::move(record));
        else { created = id; records.push_back(std::move(record)); }
        return {{std::move(created)}, 0};
    }
    if (found == records.end()) fail("ID does not exist: " + id);
    if (operation.mode == EditMode::Remove) {
        T probe{};
        if (patch_record(probe, operation.patch)) fail("remove cannot set or clear fields");
        if constexpr (!(std::is_same_v<T, FoldGroup> || std::is_same_v<T, FoldMember> || std::is_same_v<T, ComparisonUnit> || std::is_same_v<T, FoldEmission> || std::is_same_v<T, FoldReferenceChoice>)) release_record(project, id);
        std::erase_if(project.*member, [&](const T& record) { return record.id == id; });
    } else {
        T replacement = *found;
        patch_record(replacement, operation.patch);
        if constexpr (std::is_same_v<T, ProjectSymbol>) update_symbol(project, replacement);
        else if constexpr (std::is_same_v<T, Contribution>) update_contribution(project, replacement);
        else *found = std::move(replacement);
    }
    return {};
}

// Without grow, a symbol that has an allocation may not end past the allocation's end, in the state as this
// operation finds it. The same end the growth planner starts from; a size of 0 and a symbol without an
// address or allocation are not checked. An update that leaves size, address and allocation as they are is
// not checked either, so an older symbol that already runs past its allocation can still be renamed.
void refuse_size_past_allocation(const Project& project, const SymbolOperation& operation)
{
    const auto& patch = operation.patch;
    const auto* size = std::get_if<std::uint64_t>(&patch.size);
    if (!size || *size == 0 || operation.mode == EditMode::Remove) return;
    const ProjectSymbol* current = nullptr;
    if (operation.mode == EditMode::Update) {
        const auto found = std::ranges::find(project.symbols, operation.id, &ProjectSymbol::id);
        if (found == project.symbols.end()) return;
        current = &*found;
    }
    std::optional<Rva> rva = current ? current->rva : std::nullopt;
    if (const auto* value = std::get_if<Rva>(&patch.rva)) rva = *value;
    else if (std::holds_alternative<ClearField>(patch.rva)) rva.reset();
    const auto& allocation_id = patch.contribution_id ? *patch.contribution_id : current ? current->contribution_id : StableId{};
    bool absolute = current && current->absolute_value;
    if (std::holds_alternative<std::uint32_t>(patch.absolute_value)) absolute = true;
    else if (std::holds_alternative<ClearField>(patch.absolute_value)) absolute = false;
    if (!rva || allocation_id.empty() || absolute) return;
    if (current && current->size == *size && current->rva == rva && current->contribution_id == allocation_id) return;
    const auto owner = std::ranges::find(project.contributions, allocation_id, &Contribution::id);
    if (owner == project.contributions.end()) return;
    const auto allocation_end = std::uint64_t{owner->rva.value} + owner->size;
    const auto end = std::uint64_t{rva->value} + *size;
    if (end <= allocation_end) return;
    const auto& name = patch.name ? *patch.name : current ? current->name : std::string{};
    const auto label = name.empty() ? operation.id : name;
    const auto base = std::uint64_t{project.image.image_base};
    fail("Symbol " + (label.empty() ? std::string("(new)") : label) + " would end at VA " + detail::hex(base + end)
        + ", past its allocation " + owner->id + ", which ends at VA " + detail::hex(base + allocation_end)
        + ". Set a smaller size, or add grow = true to grow the allocation.");
}

OperationEffect execute(Project& project, const SymbolOperation& operation, std::vector<StableId>&)
{
    if (!operation.patch.grow) refuse_size_past_allocation(project, operation);
    if (operation.patch.grow) {
        const auto* size = std::get_if<std::uint64_t>(&operation.patch.size);
        if (operation.mode != EditMode::Update || !size) fail("grow needs a symbol update that sets size");
        if (!std::holds_alternative<std::monostate>(operation.patch.rva) || operation.patch.contribution_id || operation.patch.lead)
            fail("grow cannot be combined with rva, contribution or lead");
        const auto growth = plan_symbol_growth(project, operation.id, *size);
        if (growth.blocker) fail("Cannot grow the allocation: " + growth.blocker->reason);
        apply_symbol_growth(project, growth);
    }
    if (std::holds_alternative<std::uint32_t>(operation.patch.absolute_value)) {
        project.schema_version = std::max(3u, project.schema_version);
        project.required_features["absolute-references"] = 1;
    }
    return record_operation(project, operation, &Project::symbols);
}
OperationEffect execute(Project& project, const ContributionOperation& operation, std::vector<StableId>& accepted)
{
    if (operation.deliberate && operation.mode == EditMode::Remove) fail("A remove operation does not accept the deliberate flag");
    if (operation.mode != EditMode::Add) refuse_claim_id(project, operation.id);
    auto effect = record_operation(project, operation, &Project::contributions);
    if (operation.deliberate) accepted.push_back(operation.mode == EditMode::Add ? effect.created_ids[0] : operation.id);
    return effect;
}
OperationEffect execute(Project& project, const SectionOperation& operation, std::vector<StableId>&)
{
    return record_operation(project, operation, &Project::sections);
}
OperationEffect execute(Project& project, const ModuleOperation& operation, std::vector<StableId>&)
{
    return record_operation(project, operation, &Project::modules);
}
OperationEffect execute(Project& project, const TypeOperation& operation, std::vector<StableId>&)
{
    return record_operation(project, operation, &Project::types);
}
OperationEffect execute(Project& project, const RelocationOperation& operation, std::vector<StableId>&)
{
    if (operation.patch.state == ReferenceState::Unresolved)
        fail("Undecided is no longer a state. Restore the relocation or strike it out.");
    if (std::holds_alternative<std::uint32_t>(operation.patch.observed_absolute_value)) {
        project.schema_version = std::max(3u, project.schema_version);
        project.required_features["absolute-references"] = 1;
    }
    return record_operation(project, operation, &Project::references);
}

OperationEffect execute(Project& project, const FoldGroupOperation& input, std::vector<StableId>&) {
    auto operation = input;
    if (operation.mode == EditMode::Add) {
        FoldGroup record;
        patch_record(record, operation.patch);
        if (operation.id.empty()) operation.id = fold_record_id(project, "fold-group", record.body_symbol_id);
        project.schema_version = std::max(2u, project.schema_version);
    }
    return record_operation(project, operation, &Project::fold_groups);
}
OperationEffect execute(Project& project, const FoldMemberOperation& input, std::vector<StableId>&) {
    auto operation = input;
    if (operation.mode == EditMode::Add) {
        FoldMember record;
        patch_record(record, operation.patch);
        if (operation.id.empty()) operation.id = fold_record_id(project, "fold-member", fold_key({record.group_id,record.scope,record.declaration_key}));
        project.schema_version = std::max(2u, project.schema_version);
    }
    return record_operation(project, operation, &Project::fold_members);
}
OperationEffect execute(Project& project, const ComparisonUnitOperation& input, std::vector<StableId>&) {
    auto operation = input;
    if (operation.mode == EditMode::Add) {
        ComparisonUnit record;
        patch_record(record, operation.patch);
        if (operation.id.empty()) operation.id = fold_record_id(project, "comparison-unit", fold_key({record.module_id,record.translation_unit,record.source_view,record.object_path}));
        project.schema_version = std::max(2u, project.schema_version);
    }
    return record_operation(project, operation, &Project::comparison_units);
}
OperationEffect execute(Project& project, const FoldEmissionOperation& input, std::vector<StableId>&) {
    auto operation = input;
    if (operation.mode == EditMode::Add) {
        FoldEmission record;
        patch_record(record, operation.patch);
        if (operation.id.empty()) operation.id = fold_record_id(project, "fold-emission", fold_key({record.member_id,record.unit_id}));
        project.schema_version = std::max(2u, project.schema_version);
    }
    return record_operation(project, operation, &Project::fold_emissions);
}
OperationEffect execute(Project& project, const FoldReferenceChoiceOperation& input, std::vector<StableId>&) {
    auto operation = input;
    if (operation.mode == EditMode::Add) {
        FoldReferenceChoice record;
        patch_record(record, operation.patch);
        if (operation.id.empty()) operation.id = fold_record_id(project, "fold-choice", fold_key({record.reference_id,record.unit_id,std::to_string(static_cast<int>(record.context)),record.source_id}));
        project.schema_version = std::max(2u, project.schema_version);
    }
    return record_operation(project, operation, &Project::fold_choices);
}

OperationEffect execute(Project& project, const RebindOperation& operation, std::vector<StableId>&)
{
    required_text(operation.id, "id");
    required_text(operation.to, "to");
    const auto found = std::ranges::find(project.references, operation.id, &ProjectReference::id);
    if (found == project.references.end()) fail("rebind ID does not exist: " + operation.id);
    detail::require_rebindable_reference(*found);
    const auto selected = std::ranges::find(project.contributions, operation.to, &Contribution::id) != project.contributions.end()
        ? anchor_id(operation.to) : operation.to;
    *found = detail::rebind_reference_record(*found, selected,
        project_symbol_target(project, found->target_id), project_symbol_target(project, selected));
    return {};
}

OperationEffect execute(Project& project, const DecideOperation& operation, std::vector<StableId>&)
{
    const auto& filter = operation.filter;
    for (const auto& id : filter.ids) text_value(id);
    text_value(filter.module_id); text_value(filter.contribution_id); text_value(filter.target_id);
    const bool selected = !filter.module_id.empty() || !filter.contribution_id.empty()
        || !filter.target_id.empty() || filter.kind || filter.begin || filter.end != 0;
    if (filter.ids.empty() && !filter.unbound_only) fail("List relocation IDs, or use unbound_only for relocations without a target.");
    if (!filter.ids.empty() && (selected || filter.unbound_only)) fail("decide takes either an id or a filter");
    if (filter.begin.has_value() != (filter.end != 0)) fail("decide by address needs both start and end");
    return {{}, decide_references(project, filter, operation.state)};
}

OperationEffect execute(Project& project, const SplitOperation& operation, std::vector<StableId>& accepted)
{
    required_text(operation.request.contribution_id, "id");
    text_value(operation.request.tail_id); text_value(operation.request.section_id);
    refuse_claim_id(project, operation.request.contribution_id);
    auto tail = split_contribution(project, operation.request);
    if (operation.deliberate) accepted.insert(accepted.end(), {operation.request.contribution_id, tail});
    return {{std::move(tail)}, 0};
}

OperationEffect execute(Project& project, const SectionSplitOperation& operation, std::vector<StableId>& accepted)
{
    const auto& request = operation.request;
    required_text(request.section_id, "id");
    text_value(request.tail_id); text_value(request.name);
    if (operation.deliberate) {
        for (const auto& contribution : project.contributions) {
            if (contribution.section_id != request.section_id || contribution.size == 0) continue;
            if (contribution.rva.value < request.at.value
                && std::uint64_t{contribution.rva.value} + contribution.size > request.at.value)
                accepted.push_back(contribution.id);
        }
    }
    return {{split_section(project, request)}, 0};
}

OperationEffect execute(Project& project, const MergeOperation& operation, std::vector<StableId>&)
{
    required_text(operation.id, "id"); required_text(operation.next_id, "with");
    refuse_claim_id(project, operation.id); refuse_claim_id(project, operation.next_id);
    merge_contributions(project, operation.id, operation.next_id);
    return {};
}

OperationEffect execute(Project& project, const ResizeOperation& operation, std::vector<StableId>& accepted)
{
    required_text(operation.id, "id");
    if (!operation.start && !operation.end) fail("resize requires start or end");
    refuse_claim_id(project, operation.id);
    const auto found = std::ranges::find(project.contributions, operation.id, &Contribution::id);
    if (found == project.contributions.end()) fail("ID does not exist: " + operation.id);
    auto replacement = *found;
    const auto first = operation.start.value_or(replacement.rva);
    const auto last = operation.end.value_or(std::uint64_t{replacement.rva.value} + replacement.size);
    if (last <= first.value) fail("resize requires an end above its start");
    replacement.rva = first;
    replacement.size = last - first.value;
    update_contribution(project, replacement);
    if (operation.deliberate) accepted.push_back(operation.id);
    return {};
}

OperationEffect execute(Project& project, const RemoveDiagnosticOperation& operation, std::vector<StableId>&)
{
    required_text(operation.code, "code"); text_value(operation.entity_id);
    const auto matches = [&](const Diagnostic& value) {
        return value.code == operation.code && value.entity_id == operation.entity_id;
    };
    if (std::ranges::count_if(project.diagnostics, matches) != 1)
        fail("Removing a diagnostic requires one matching code and entity");
    std::erase_if(project.diagnostics, matches);
    return {};
}

OperationEffect execute(Project& project, const MetadataOperation& operation, std::vector<StableId>&,
                        const NativeTaskControl* control)
{
    required_text(operation.id, "id");
    const auto& schema = metadata_schema(operation.kind);
    for (const auto& [key, value] : operation.fields) {
        if (key == "id" || std::ranges::find(schema.header, key) == schema.header.end()) fail("unknown field: " + key);
        text_value(value);
    }
    CsvDocument* first = nullptr;
    CsvDocument* owner = nullptr;
    std::size_t position = 0;
    for (auto& table : project.extra_tables) {
        detail::task_checkpoint(control);
        if (metadata_kind(table.path) != operation.kind) continue;
        if (table.header != schema.header) fail("unexpected CSV header");
        if (!first) first = &table;
        for (std::size_t index = 0; index < table.rows.size(); ++index) {
            detail::task_checkpoint(control);
            if (table.rows[index].size() != schema.header.size()) fail("wrong CSV column count");
            if (table.rows[index][0] != operation.id) continue;
            if (owner) fail("duplicate stable ID");
            owner = &table; position = index;
        }
    }
    if (operation.mode == EditMode::Remove) {
        // A remove may name the kind it expects, so a typed request cannot
        // delete an unrelated record that shares the ID.
        const auto expected = operation.fields.find("kind");
        if (operation.fields.size() > (expected != operation.fields.end() ? 1u : 0u))
            fail("remove cannot set fields");
        if (!owner) fail("ID does not exist: " + operation.id);
        if (expected != operation.fields.end() && (owner->rows[position].size() < 2 || owner->rows[position][1] != expected->second))
            fail("record kind differs from the requested removal: " + operation.id);
        owner->rows.erase(owner->rows.begin() + position);
        return {};
    }
    const bool add = operation.mode == EditMode::Add;
    if (!add && operation.mode != EditMode::Update) fail("unsupported edit mode");
    if (add && owner) fail("add ID already exists: " + operation.id);
    if (!add && !owner) fail("ID does not exist: " + operation.id);
    auto row = add ? std::vector<std::string>(schema.header.size()) : owner->rows[position];
    row[0] = operation.id;
    for (const auto& [key, value] : operation.fields) {
        const auto column = std::ranges::find(schema.header, key) - schema.header.begin();
        row[column] = value;
    }
    validate_metadata_row(operation.kind, row);
    if(operation.kind==MetadataKind::Evidence && is_weak_evidence_kind(row[1])) {
        const auto old=project.required_features.find("weak-externals");
        if(old!=project.required_features.end() && old->second!=1) fail("unsupported weak-externals feature");
        project.schema_version=std::max(project.schema_version,3u);
        project.required_features["weak-externals"]=1;
    }
    if(operation.kind==MetadataKind::Evidence && is_library_module_evidence_kind(row[1])) {
        const auto old=project.required_features.find("library-modules");
        if(old!=project.required_features.end() && old->second!=1) fail("unsupported library-modules feature");
        project.schema_version=std::max(project.schema_version,3u);
        project.required_features["library-modules"]=1;
    }
    if(operation.kind==MetadataKind::Evidence && is_generated_role_evidence_kind(row[1])) {
        const auto old=project.required_features.find("generated-symbol-roles");
        if(old!=project.required_features.end() && old->second!=1) fail("unsupported generated-symbol-roles feature");
        project.schema_version=std::max(project.schema_version,3u);
        project.required_features["generated-symbol-roles"]=1;
    }
    if(operation.kind==MetadataKind::Evidence && is_grouped_section_evidence_kind(row[1])) {
        const auto old=project.required_features.find("grouped-section-names");
        if(old!=project.required_features.end() && old->second!=1) fail("unsupported grouped-section-names feature");
        project.schema_version=std::max(project.schema_version,3u);
        project.required_features["grouped-section-names"]=1;
    }
    if(operation.kind==MetadataKind::Evidence && is_replicated_evidence_kind(row[1])) {
        const auto old=project.required_features.find("replicated-definitions");
        if(old!=project.required_features.end() && old->second!=1) fail("unsupported replicated-definitions feature");
        project.schema_version=std::max(project.schema_version,3u);
        project.required_features["replicated-definitions"]=1;
    }
    if (add) {
        if (!first) {
            project.extra_tables.push_back({std::string(schema.default_path), schema.header, {}});
            first = &project.extra_tables.back();
        }
        first->rows.push_back(std::move(row));
        return {{operation.id}, 0};
    }
    owner->rows[position] = std::move(row);
    return {};
}

// Retain the whole recognized row, not just its detail: owner/source/provenance
// edits are part of adoption too. Do not inspect the submitted operations alone.
std::vector<std::vector<std::string>> switch_roots(const Project& project,
                                                  const NativeTaskControl* control)
{
    std::vector<std::vector<std::string>> roots;
    for (const auto& table : project.extra_tables) {
        detail::task_checkpoint(control);
        if (metadata_kind(table.path) != MetadataKind::Evidence) continue;
        for (const auto& row : table.rows) {
            detail::task_checkpoint(control);
            if (row.size() > 1 && (row[1] == "function-owned-switch-storage-v2" || row[1] == "function-owned-comparison-storage-v1" || row[1] == "reference-source-classification-v1"))
                roots.push_back(row);
        }
    }
    std::ranges::sort(roots);
    return roots;
}

// The symbols of `before` whose name, kind or size an edit changed.
struct SymbolChanges {
    std::unordered_map<std::string_view, const ProjectSymbol*> before;
    std::vector<detail::ResizedSymbol> resized;
    bool relabelled = false;
};
SymbolChanges symbol_changes(const Project& before, const Project& candidate, const NativeTaskControl* control)
{
    SymbolChanges changes;
    changes.before.reserve(before.symbols.size());
    for (const auto& symbol : before.symbols) changes.before.emplace(symbol.id, &symbol);
    for (const auto& symbol : candidate.symbols) {
        detail::task_checkpoint(control);
        const auto found = changes.before.find(symbol.id);
        if (found == changes.before.end()) continue;
        const auto& old = *found->second;
        if (symbol.size != old.size) changes.resized.push_back({&old, &symbol});
        if (symbol.name != old.name || symbol.display_name != old.display_name || symbol.kind != old.kind) changes.relabelled = true;
    }
    return changes;
}

// The proofs an edit made stale through symbol names, kinds and sizes alone: putting the old
// ones back makes each digest fresh again, so nothing else it depends on changed. Empty when
// any stale proof has another cause. The size of a symbol that overlaps an owner's storage
// is part of what the proof is about, so an edit that changes one has no such proofs.
std::vector<const std::vector<std::string>*> renewable_storage_proofs(const Project& before, const Project& candidate,
    detail::SwitchProofBudget& budget, const NativeTaskControl* control)
{
    const auto roots = detail::storage_proof_rows(candidate, control);
    if (roots.empty()) return {};
    const auto changes = symbol_changes(before, candidate, control);
    if (!changes.relabelled && changes.resized.empty()) return {};
    if (!changes.resized.empty()) {
        const auto use = detail::storage_size_use(candidate, roots, changes.resized, control);
        if (use == detail::StorageSizeUse::Inside || (use == detail::StorageSizeUse::None && !changes.relabelled)) return {};
    }
    std::vector<std::string> recorded;
    for (const auto* row : roots) {
        const auto descriptor = nlohmann::json::parse((*row)[5], nullptr, false);
        if (!descriptor.is_object() || !descriptor.contains("dependency_digest") || !descriptor["dependency_digest"].is_string())
            return {};
        recorded.push_back(descriptor["dependency_digest"].get<std::string>());
    }
    const auto digests = detail::switch_dependency_digests(candidate, roots, budget);
    std::vector<const std::vector<std::string>*> stale;
    std::vector<std::string> expected;
    for (std::size_t i = 0; i < roots.size(); ++i) {
        if (digests[i] == recorded[i]) continue;
        stale.push_back(roots[i]);
        expected.push_back(recorded[i]);
    }
    if (stale.empty()) return {};
    auto restored = candidate;
    for (auto& symbol : restored.symbols) {
        detail::task_checkpoint(control);
        if (const auto found = changes.before.find(symbol.id); found != changes.before.end()) {
            symbol.name = found->second->name;
            symbol.display_name = found->second->display_name;
            symbol.kind = found->second->kind;
            symbol.size = found->second->size;
        }
    }
    if (detail::switch_dependency_digests(restored, stale, budget) != expected) return {};
    return stale;
}

// Proves the renewable owners again on the image and adopts their new digests, which
// reprove_switch_storage_v2 refuses to pair with any other change to the record. Any other
// stale proof is left for validation to refuse.
void refresh_storage_proofs(const Project& before, Project& candidate, const PeImage& image,
                            const NativeTaskControl* control)
{
    // The whole refresh is one invocation: it spends one ledger, and each pass shares
    // one index, so neither the number of relations nor the model's size falls on one
    // owner. Running out of budget does not say a digest is stale, so it is not treated
    // as one: every structural pass validation would make is at least this much work.
    detail::SwitchProofBudget budget;
    budget.control = control;
    std::vector<detail::SwitchReproofRoot> stale;
    try {
        for (const auto* row : renewable_storage_proofs(before, candidate, budget, control)) {
            auto descriptor = nlohmann::json::parse((*row)[5]);
            descriptor["dependency_digest"] = "";
            stale.push_back({(*row)[2], (*row)[0], descriptor.dump()});
        }
    } catch (const ExportLimitError& limit) {
        throw ExportLimitError("Cannot tell whether this edit can refresh its storage verification records: " + std::string(limit.what()));
    }
    if (stale.empty()) return;
    detail::SwitchReproofResult result;
    try {
        result = detail::reprove_switch_storage_v2(before, candidate, image, stale, budget);
    } catch (const ExportLimitError& limit) {
        throw ExportLimitError("This edit cannot refresh its storage verification records, because proving "
            + std::to_string(stale.size()) + (stale.size() == 1 ? " owner" : " owners") + " again on the image takes too much work: "
            + limit.what() + (stale.size() == 1 ? "" : ". An edit that changes fewer symbols may affect fewer owners"));
    }
    std::vector<Operation> updates;
    for (const auto& update : result.updates)
        updates.emplace_back(MetadataOperation{MetadataKind::Evidence, update.evidence_id, EditMode::Update, {{"detail", update.detail}}});
    (void)detail::execute_operation_sequence(candidate, updates, &image, control);
}

// Whether the original image is what an edit that made a proof stale lacks to renew it.
bool image_may_renew_storage_proofs(const Project& before, const Project& candidate, const NativeTaskControl* control)
{
    detail::SwitchProofBudget budget;
    budget.control = control;
    try {
        return !renewable_storage_proofs(before, candidate, budget, control).empty();
    } catch (const ExportLimitError&) {
        return false;
    }
}

} // namespace

bool detail::has_storage_proofs(const Project& project)
{
    return !storage_proof_rows(project).empty();
}

bool detail::storage_proofs_may_change(const Project& before, const Project& candidate, const NativeTaskControl* control)
{
    const auto rows = storage_proof_rows(candidate, control);
    if (rows.empty()) return false;
    const auto changes = symbol_changes(before, candidate, control);
    return changes.relabelled || (!changes.resized.empty()
        && storage_size_use(candidate, rows, changes.resized, control) != StorageSizeUse::None);
}

void validate_switch_storage_adoption(const Project& before, Project& candidate,
    const PeImage* image, const NativeTaskControl* control, bool native_dependencies_changed)
{
    detail::task_checkpoint(control);
    const auto view_roots=[&](const Project& p) {
        std::vector<std::vector<std::string>> rows;
        for(const auto& table:p.extra_tables)if(metadata_kind(table.path)==MetadataKind::Evidence)
            for(const auto& row:table.rows) {
                detail::task_checkpoint(control);
                if(row.size()>1 && row[1].starts_with("ordinary-data-view-v")) rows.push_back(row);
            }
        if(rows.size()>4096)throw ExportLimitError("data view verification limit");
        std::ranges::sort(rows);return rows;
    };
    const auto data_roots=view_roots(candidate);
    if(!data_roots.empty()) {
        candidate.schema_version=std::max(3u,candidate.schema_version);
        auto [feature,added]=candidate.required_features.emplace("ordinary-data-view",1);
        if(!added && feature->second!=1)fail("unsupported data view feature version");
    }
    (void)detail::ordinary_data_views(candidate,nullptr,control);
    if(!data_roots.empty() && (data_roots!=view_roots(before) || (native_dependencies_changed && image))) {
        if(!image)fail("data view adoption requires attached verified image");
        (void)detail::ordinary_data_views(candidate,image,control);
    }
    const auto roots = switch_roots(candidate, control);
    if (!roots.empty()) {
        candidate.schema_version = std::max(3u, candidate.schema_version);
        for(const auto& row:roots) {
            const std::string family=row[1]=="reference-source-classification-v1"?"reference-source-classification"
                :row[1]=="function-owned-comparison-storage-v1"?"function-owned-comparison-storage":"function-owned-switch-storage";
            const unsigned version=family=="function-owned-switch-storage"?2:1;
            const auto feature=candidate.required_features.find(family);
            if(feature!=candidate.required_features.end() && feature->second!=version)fail("unsupported required ownership feature version");
            candidate.required_features[family]=version;
        }
    }
    // Global feature/version validation, geometry and digest freshness for every
    // relation. An image does not repair stale dependencies or silently refresh a
    // reviewed digest; execute_typed_candidate refreshes only digests that symbol names, kinds and
    // sizes alone made stale.
    (void)function_switch_storage(candidate, nullptr, {}, control);
    // An unchanged proof row with a fresh digest has unchanged dependencies.
    // This admits unrelated descriptive edits without an image, even when their
    // operation family is native (for example an unrelated opaque type name).
    const bool proof_changed = !roots.empty() && roots != switch_roots(before, control);
    if (!roots.empty() && (proof_changed || (native_dependencies_changed && image))) {
        if (!image) fail("function-owned-switch-storage-v2 adoption or dependency edit requires an attached verified image");
        if (candidate.image.sha256 != image->sha256() || candidate.image.image_base != image->image_base()
            || candidate.image.image_size != image->image_size())
            fail("function-owned-switch-storage-v2 requires the original image identity");
        // Only relations this edit can affect, so what it spends follows their
        // count and not the project's. A whole-project image check replays them all.
        (void)detail::replay_changed_function_storage(before, candidate, *image, control);
    }
    detail::task_checkpoint(control);
}

Operation normalize_fold_operation(const Project& project, const Operation& input)
{
    return std::visit([&](const auto& original) -> Operation {
        using T=std::decay_t<decltype(original)>;
        auto op=original;
        if constexpr(std::is_same_v<T,FoldGroupOperation> || std::is_same_v<T,FoldMemberOperation>
            || std::is_same_v<T,ComparisonUnitOperation> || std::is_same_v<T,FoldEmissionOperation>
            || std::is_same_v<T,FoldReferenceChoiceOperation>) {
            if(op.mode!=EditMode::Add || !op.id.empty()) return op;
            if constexpr(std::is_same_v<T,FoldGroupOperation>)
                op.id=fold_record_id(project,"fold-group",op.patch.body_symbol_id.value_or(""));
            else if constexpr(std::is_same_v<T,FoldMemberOperation>)
                op.id=fold_record_id(project,"fold-member",fold_key({op.patch.group_id.value_or(""),op.patch.scope.value_or(""),op.patch.declaration_key.value_or("")}));
            else if constexpr(std::is_same_v<T,ComparisonUnitOperation>)
                op.id=fold_record_id(project,"comparison-unit",fold_key({op.patch.module_id.value_or(""),op.patch.translation_unit.value_or(""),op.patch.source_view.value_or(""),op.patch.object_path.value_or("")}));
            else if constexpr(std::is_same_v<T,FoldEmissionOperation>)
                op.id=fold_record_id(project,"fold-emission",fold_key({op.patch.member_id.value_or(""),op.patch.unit_id.value_or("")}));
            else
                op.id=fold_record_id(project,"fold-choice",fold_key({op.patch.reference_id.value_or(""),op.patch.unit_id.value_or(""),
                    std::to_string(static_cast<int>(op.patch.context.value_or(FoldSourceContext::Canonical))),op.patch.source_id.value_or("")}));
        }
        return op;
    },input.data());
}
detail::OperationExecution detail::execute_operation_sequence(Project& project,
    std::span<const Operation> operations, const PeImage* image, const NativeTaskControl* control)
{
    OperationExecution result;
    std::vector<SplitClaimRange> split_ranges; // Each split's claim range, in batch order.
    result.effects.reserve(operations.size());
    for (const auto& operation : operations) {
        task_checkpoint(control);
        result.effects.push_back(std::visit([&](const auto& value) {
            if constexpr (std::is_same_v<std::decay_t<decltype(value)>, FoldVerifyOperation>) {
                if (!image) fail("fold verification requires an attached original image");
                verify_fold(project, *image, value.id, value.expected_digest, control);
                return OperationEffect{};
            } else if constexpr (std::is_same_v<std::decay_t<decltype(value)>, ClaimOperation> ||
                                 std::is_same_v<std::decay_t<decltype(value)>, ClaimGroupOperation>) {
                auto effect = execute(project, annotation_metadata(value), result.accepted_conflicts, control);
                if constexpr (std::is_same_v<std::decay_t<decltype(value)>, ClaimOperation>)
                    if (value.mode == EditMode::Remove) erase_subject_annotations(project, GradeSubject::Claim, value.id);
                return effect;
            } else if constexpr (std::is_same_v<std::decay_t<decltype(value)>, GradeOperation>) {
                return apply_grade(project, value);
            } else if constexpr (std::is_same_v<std::decay_t<decltype(value)>, SplitClaimOperation>) {
                return split_claim(project, value, image, &split_ranges.emplace_back());
            } else if constexpr (std::is_same_v<std::decay_t<decltype(value)>, MetadataOperation>) {
                return execute(project, value, result.accepted_conflicts, control);
            } else {
                auto effect = execute(project, value, result.accepted_conflicts);
                if constexpr (std::is_same_v<std::decay_t<decltype(value)>, SymbolOperation>)
                    if (value.mode == EditMode::Remove) erase_subject_annotations(project, GradeSubject::Symbol, value.id);
                return effect;
            }
        }, operation.data()));
    }
    std::size_t split_index = 0;
    for (const auto& operation : operations)
        if (const auto* split = std::get_if<SplitClaimOperation>(&operation.data()))
            validate_split_symbols(project, *split, split_ranges.at(split_index++));
    return result;
}
void detail::validate_operation_sequence(const Project& before, const Project& candidate,
    const OperationExecution& execution)
{
    check_allocation_changes(before, candidate, execution.accepted_conflicts);
}
void detail::require_typed_update_id(std::string_view id) { required_text(id, "id"); }
void detail::refuse_missing_typed_id(std::string_view id) { fail("ID does not exist: " + std::string(id)); }
void detail::patch_typed_update(Module& record, const ModulePatch& patch) { (void)patch_record(record, patch); }
void detail::patch_typed_update(ProjectSymbol& record, const SymbolPatch& patch) { (void)patch_record(record, patch); }
void detail::admit_typed_request(std::string_view description, std::optional<std::string_view> base_digest,
    std::string_view loaded_digest, std::span<const Operation> operations, const NativeTaskControl* control)
{
    task_checkpoint(control);
    required_text(description, "description");
    if (base_digest && *base_digest != loaded_digest)
        fail("stale base_digest does not match the loaded snapshot");
    if (operations.empty()) fail("edit must be a nonempty array of operations");
}
std::optional<detail::EditorChangeScope> detail::typed_update_scope(std::span<const Operation> operations)
{
    EditorChangeScope scope;
    for (const auto& operation : operations) {
        if (const auto* module = std::get_if<ModuleOperation>(&operation.data());
            module && module->mode == EditMode::Update) scope.modules.push_back(module->id);
        else if (const auto* symbol = std::get_if<SymbolOperation>(&operation.data());
                 symbol && symbol->mode == EditMode::Update && !symbol->patch.lead && !symbol->patch.grow && std::holds_alternative<std::monostate>(symbol->patch.absolute_value)
                 && !symbol->patch.absolute_module_id) scope.symbols.push_back(symbol->id);
        else return std::nullopt;
    }
    return scope;
}
bool detail::typed_native_dependencies(std::span<const Operation> operations)
{
    return std::ranges::any_of(operations, [](const Operation& operation) {
        const auto& value = operation.data();
        return !std::holds_alternative<MetadataOperation>(value) && !std::holds_alternative<ClaimOperation>(value) &&
            !std::holds_alternative<ClaimGroupOperation>(value) && !std::holds_alternative<GradeOperation>(value) &&
            !std::holds_alternative<SplitClaimOperation>(value);
    });
}
std::vector<OperationEffect> detail::execute_typed_candidate(const Project& before,
    Project& candidate, std::span<const Operation> compiled, const PeImage* image, const NativeTaskControl* control,
    bool native_dependencies_changed)
{
    auto execution = execute_operation_sequence(candidate, compiled, image, control);
    check_allocation_changes(before, candidate, execution.accepted_conflicts);
    if (image) refresh_storage_proofs(before, candidate, *image, control);
    try {
        validate_switch_storage_adoption(before, candidate, image, control, native_dependencies_changed);
    } catch (const StaleStorageProof& stale) {
        if (image || !image_may_renew_storage_proofs(before, candidate, control)) throw;
        throw StaleStorageProof(std::string(stale.what()) + " Only names, kinds or sizes of symbols made it stale, so with the "
            "original image attached this edit can also prove the owner again and renew the proof if it still passes.");
    }
    validate_claim_edit(before, candidate, image, control);
    return std::move(execution.effects);
}
bool detail::EditorOperationAccess::apply(ProjectEditor& editor, std::string description,
    std::span<const Operation> operations,
    const std::function<void(Project&, std::span<const Operation>)>& edit,
    const NativeTaskControl* control, bool scoped)
{
    const auto scope = scoped ? typed_update_scope(operations) : std::nullopt;
    // The typed executor validates the final candidate with its attached image.
    if (!scope) return editor.apply_scoped(std::move(description), [&](Project& project) {
        edit(project, operations);
    }, control, nullptr);
    // Progress callbacks can modify the caller-owned input. Pin eligible edits
    // before the first callback so execution and its table scope cannot diverge.
    const std::vector<Operation> compiled(operations.begin(), operations.end());
    return editor.apply_scoped(std::move(description), [&](Project& project) {
        edit(project, compiled);
    }, control, &*scope);
}

OperationResult apply_operations(ProjectEditor& editor, std::span<const Operation> operations,
                                 std::string description, std::optional<std::string_view> base_digest,
                                 const PeImage* image, const NativeTaskControl* control)
{
    detail::admit_typed_request(description, base_digest, editor.base().project().digest, operations, control);
    const bool native_dependencies_changed = detail::typed_native_dependencies(operations);
    // A change of name, kind or size may refresh a storage digest, which a symbol-scoped history
    // entry would not record.
    const bool scoped = !editor.draft().required_features.contains(annotation_feature) &&
        (!image || !detail::has_storage_proofs(editor.draft()));
    OperationResult result;
    result.changed = detail::EditorOperationAccess::apply(editor, std::move(description), operations, [&](Project& project, std::span<const Operation> compiled) {
        result.effects = detail::execute_typed_candidate(editor.draft(), project, compiled, image, control,
                                                         native_dependencies_changed);
    }, control, scoped);
    return result;
}

namespace {
template<class References> std::vector<ClearedReferenceAlias> aliases_of(const References& references)
{
    std::vector<ClearedReferenceAlias> result;
    for (const auto& reference : references)
        if (!reference.alias_id.empty()) result.push_back({reference.id, reference.alias_id});
    return result;
}
template<class References> std::vector<ClearedReferenceAlias> cleared_aliases(std::vector<ClearedReferenceAlias> before,
                                                                              const References& after)
{
    if (before.empty()) return before;
    std::unordered_set<std::string_view> without;
    for (const auto& reference : after) if (reference.alias_id.empty()) without.insert(reference.id);
    std::erase_if(before, [&](const ClearedReferenceAlias& use) { return !without.contains(use.reference_id); });
    return before;
}
}

std::vector<ClearedReferenceAlias> reference_aliases(const Project& project) { return aliases_of(project.references); }
std::vector<ClearedReferenceAlias> reference_aliases(const ProjectReadView& project) { return aliases_of(project.references()); }
std::vector<ClearedReferenceAlias> cleared_reference_aliases(std::vector<ClearedReferenceAlias> before, const Project& after)
{
    return cleared_aliases(std::move(before), after.references);
}
std::vector<ClearedReferenceAlias> cleared_reference_aliases(std::vector<ClearedReferenceAlias> before, const ProjectReadView& after)
{
    return cleared_aliases(std::move(before), after.references());
}

} // namespace diffzilla
