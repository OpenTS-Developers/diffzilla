#include "diff_mask_support.hpp"
#include "diff_image_masks.hpp"
#include "diff_decision_index.hpp"
#include "diff_project.hpp"
#include "diffzilla/diff_archive.hpp"
#include "project_transaction.hpp"
#include <algorithm>
#include <map>
#include <set>

namespace diffzilla::diff
{
namespace
{
void need(bool value, const char* text)
{
    if (!value)
        throw ValidationError(std::string("Mask binding: ") + text);
}
struct Work {
    const NativeTaskControl* control;
    void charge(std::size_t count)
    {
        detail::task_checkpoint(control);
        (void)count;
    }
};
template <class T> const T* find(const ProjectRecords<T>& rows, std::string_view id, Work& work)
{
    work.charge(rows.has_id_index() ? 1 : rows.size());
    if (rows.has_id_index())
        return rows.find_id(id);
    const auto found = std::ranges::find(rows, id, &T::id);
    return found == rows.end() ? nullptr : &*found;
}
bool definition(const Object& object, const Symbol& symbol)
{
    return !symbol.section_symbol && !symbol.marker() && (symbol.section || symbol.location == Location::Common) &&
           (!symbol.section || object.sections()[*symbol.section].storage != Storage::Metadata);
}

} // namespace
MaskInputOrigin MaskInputOrigin::capture(const Object& object) { return {object.sha256(), object.sha256(), {}, 0, {}}; }
MaskInputOrigin MaskInputOrigin::capture(const Object& object, const Archive& archive, std::size_t index)
{
    need(index < archive.members().size(), "Invalid archive member input");
    const auto& member = archive.members()[index];
    need(member.kind == ArchiveMemberKind::CoffObject && member.sha256 == object.sha256(),
         "archive member and rebuilt object disagree");
    return {object.sha256(), archive.sha256(), member.identity, member.data_offset, member.size};
}
static ProjectMaskBinding bind_mask_scopes(CompareOptions& public_options, const ProjectReadView& public_model,
                                           const PeImage* image, const SymbolInput* public_target,
                                           const Object* public_object, std::optional<std::size_t> base_index,
                                           const SymbolInput* public_base, std::string_view requested_unit,
                                           std::optional<bool> override_enabled, const NativeTaskControl* control,
                                           const MaskInputOrigin* public_origin, const ImageMaskContext* image_context,
                                           const ImageDecisionIndex* public_decisions)
{
    detail::task_checkpoint(control);
    const auto model = public_model;
    need(model.structurally_validated(), "requires a validated mapping");
    const auto captured_object = public_object ? std::optional<Object>{*public_object} : std::optional<Object>{};
    const auto* object = captured_object ? &*captured_object : nullptr;
    const auto origin = public_origin ? std::optional{*public_origin} : std::nullopt;
    need(!origin || (object && origin->object_sha256() == object->sha256()),
         "The archive record is for a different object");
    need(public_target || public_base, "Read the original or your object first");
    need((public_base != nullptr) == base_index.has_value() && (!public_base || object),
         "The definition and its object file do not agree");
    SymbolInput empty_target, empty_base;
    empty_target.address = model.image().image_base;
    empty_target.native_unit = std::string(requested_unit);
    const auto& target = public_target ? *public_target : empty_target;
    const auto& base = public_base ? *public_base : empty_base;

    if (image)
        need(model.image().sha256 == image->sha256() && model.image().image_base == image->image_base() &&
                 model.image().image_size == image->image_size(),
             "original image identity does not match mapping");
    const Symbol* selected = nullptr;
    if (public_base) {
        need(*base_index < object->symbols().size(), "requires a defined rebuilt symbol");
        // Links can pair a label: a compiler's cleanup is one, and has no other name to compare by.
        const auto& chosen = object->symbols()[*base_index];
        need(definition(*object, chosen) || (chosen.storage_class == 6 && chosen.section), "requires a defined rebuilt symbol");
        selected = &chosen;
        need(base.name == selected->name, "rebuilt input and selected symbol disagree");
    }
    const auto& configuration = model.diff_configuration();
    auto prepared = public_options;
    prepared.target_masks.clear();
    prepared.base_masks.clear();
    prepared.mask_settings_resolved = true;
    ProjectMaskBinding binding;
    if (object)
        binding.base_input_sha256 = origin ? origin->input_sha256() : object->sha256();
    if (origin)
        binding.base_member_identity = origin->member_identity();
    binding.configured_enabled = configuration.mask_policy().enabled;
    binding.enabled = override_enabled.value_or(binding.configured_enabled);
    const auto unit = image_context ? image_context->unit : symbol_unit(model, target);
    std::optional<ImageDecisionIndex> local_decisions;
    // A standalone binding consumes caller geometry before its first progress callback.
    NativeTaskControl admission{control ? control->stop_token : std::stop_token{}};
    if (!public_decisions) local_decisions.emplace(model, &admission);
    const auto& decisions = public_decisions ? *public_decisions : *local_decisions;
    need(decisions.matches(model), "decision index belongs to another mapping revision");
    need(unit.size() <= 4096, "input unit identity exceeds limit");
    need(image_context || requested_unit.empty() || unit == requested_unit,
         "comparison unit disagrees with recorded input");
    // An object with no unit keys its masks by its own key, which names no unit.
    const auto unit_definition = image_context && (unit.empty() || image_context->object)
                                     ? ComparisonUnit{}
                                     : resolve_comparison_unit(model, unit);
    const bool owns_layout = !image_context && comparison_unit_owns_layout(model, unit_definition);
    need(target.address >= model.image().image_base &&
             target.address - model.image().image_base <= model.image().image_size &&
             target.size <= model.image().image_size - (target.address - model.image().image_base),
         "target extent is outside original image");
    MaskScope left, right;
    left.original_image_sha256 = right.original_image_sha256 = model.image().sha256;
    left.unit = right.unit = unit;
    left.side = DiffMaskSide::Target;
    right.side = DiffMaskSide::Base;
    left.space = "image:" + model.image().sha256;
    left.begin = target.address;
    left.size = target.size;
    left.initialized_size =
        target.storage == Storage::Bss ? 0 : std::min<std::uint64_t>(target.bytes.size(), target.size);
    left.rva = target.address - model.image().image_base;
    if (public_target && image && left.initialized_size == left.size && target.storage != Storage::Bss)
        left.file_offset = image->file_offset(Rva{static_cast<std::uint32_t>(*left.rva)}, target.size);
    right.begin = base.address;
    right.size = base.size;
    right.initialized_size = base.storage == Storage::Bss ? 0 : std::min<std::uint64_t>(base.bytes.size(), base.size);
    if (!public_base)
        right.space = "missing-rebuilt-input";
    else if (selected->section) {
        const auto& section = object->sections()[*selected->section];
        need(base.address + base.lead == selected->value && base.address <= section.size &&
                 base.size <= section.size - base.address,
             "rebuilt binding requires the complete selected symbol input");
        right.space = "coff:" + object->sha256() + ":section:" + std::to_string(*selected->section);
        if (object->sections_in_file() && base.storage != Storage::Bss && right.initialized_size == right.size) {
            const auto relative = std::uint64_t(section.raw_offset) + base.address;
            if (origin && origin->payload_size())
                need(relative <= *origin->payload_size() && base.size <= *origin->payload_size() - relative,
                     "rebuilt file range exceeds selected archive payload");
            const auto offset = origin ? origin->payload_offset() : 0;
            need(relative <= UINT64_MAX - offset, "rebuilt container file offset overflows");
            right.file_offset = offset + relative;
        }
    } else {
        need(selected->location == Location::Common && base.storage == Storage::Bss && base.address == 0 &&
                 base.size == selected->value,
             "invalid common-symbol geometry");
        right.space = "coff:" + object->sha256() + ":common:" + std::to_string(selected->raw_index);
    }
    left.policy = right.policy = configuration.mask_policy();
    left.policy.enabled = right.policy.enabled = binding.enabled;
    binding.target_file_offsets = left.file_offset.has_value();
    binding.base_file_offsets = right.file_offset.has_value();
    binding.base_file_offset = right.file_offset;
    for (const auto* mask : decisions.global_masks(target, object, base_index, base, unit, image_context, control, left, right)) {
        add_object_decision_work(1);
        binding.decisions.push_back(*mask);
    }
    if (!unit.empty())
        for (const auto* mask : decisions.masks(unit)) {
            add_object_decision_work(1);
            binding.decisions.push_back(*mask);
        }
    if (!public_decisions) binding.warnings = decisions.warnings();
    std::ranges::sort(binding.decisions, {}, &DiffMask::id);
    Work work{control};
    std::map<StableId, MaskResolutionState> target_failures, base_failures;
    if (binding.enabled && !binding.decisions.empty()) {
        std::map<StableId, std::pair<bool, bool>> requested;
        std::set<StableId> own;
        for (const auto& mask : binding.decisions) {
            add_object_decision_work(1);
            if (mask.location == DiffMaskLocation::Symbol && mask.image_sha256 == model.image().sha256) {
                auto& sides = requested[mask.symbol];
                sides.first |= mask.side != DiffMaskSide::Base;
                sides.second |= mask.side != DiffMaskSide::Target;
            }
        }
        std::map<StableId, std::vector<MaskAnchor>> paired_anchors;
        if (image_context) {
            need(object && public_base, "Read the defining symbol in your object before binding the mask");
            const auto anchor = [&](const ImageMaskPair& pair) {
                add_object_decision_work(1);
                work.charge(1 + pair.target.size());
                need(!pair.target.empty() && pair.target.size() <= 4096, "invalid image anchor identity");
                need(find(model.symbols(), pair.target, work), "image pairing target is absent");
                need(pair.base_index < object->symbols().size() &&
                         definition(*object, object->symbols()[pair.base_index]),
                     "image pairing requires a defined rebuilt symbol");
                const auto request = requested.find(pair.target);
                if (request == requested.end() || !request->second.second)
                    return;
                const auto& raw = object->symbols()[pair.base_index];
                const auto space = raw.section
                                       ? "coff:" + object->sha256() + ":section:" + std::to_string(*raw.section)
                                       : "coff:" + object->sha256() + ":common:" + std::to_string(raw.raw_index);
                auto size = raw.location == Location::Common ? std::optional<std::uint64_t>{raw.value} : raw.size;
                const bool selected_geometry = pair.base_index == *base_index ||
                    (pair.target == target.native_symbol && raw.section == selected->section &&
                     raw.location == selected->location && raw.value == selected->value && raw.size == selected->size);
                if (selected_geometry) {
                    // A compressed set of equivalent aliases still contains the selected definition and its peers.
                    if (pair.repeated)
                        paired_anchors[pair.target].push_back({pair.target, space, raw.location == Location::Common ? 0 : raw.value, size});
                    size = stated_extent(base.extent_source) ? std::optional{base.size} : std::optional<std::uint64_t>{};
                }
                paired_anchors[pair.target].push_back(
                    {pair.target, space, raw.location == Location::Common ? 0 : raw.value, size});
            };
            if (image_context->anchors)
                for (const auto& [id, sides] : requested) {
                    if (!sides.second) continue;
                    if (const auto found = image_context->anchors->find(id); found != image_context->anchors->end())
                        for (const auto& pair : found->second) anchor(pair);
                }
            for (const auto& pair : image_context->pairs) anchor(pair);
        }
        for (const auto* id : {&target.native_symbol, &target.native_member, &target.native_emission})
            if (!id->empty())
                own.insert(*id);
        struct RequestedName {
            StableId id;
        };
        std::map<std::string, std::vector<RequestedName>, std::less<>> names;
        for (const auto& [id, sides] : requested) {
            work.charge(1 + id.size());
            if (!image_context && own.contains(id)) {
                if (sides.first)
                    left.anchors.push_back(
                        {id, left.space, target.address,
                         stated_extent(target.extent_source) ? std::optional{target.size} : std::optional<std::uint64_t>{}});
                if (sides.second && public_base)
                    right.anchors.push_back(
                        {id, right.space, base.address,
                         stated_extent(base.extent_source) ? std::optional{base.size} : std::optional<std::uint64_t>{}});
                continue;
            }
            const auto* symbol = find(model.symbols(), id, work);
            if (!symbol) {
                if (find(model.fold_members(), id, work) || find(model.fold_emissions(), id, work)) {
                    if (sides.first)
                        target_failures[id] = MaskResolutionState::OutsideScope;
                    if (sides.second)
                        base_failures[id] = MaskResolutionState::OutsideScope;
                }
                continue;
            }
            if (sides.first) {
                if (symbol->rva)
                    left.anchors.push_back(
                        {id, left.space, std::uint64_t(model.image().image_base) + symbol->rva->value, symbol->size});
                else
                    target_failures[id] = MaskResolutionState::CoordinateUnavailable;
            }
            if (sides.second && public_base) {
                if (image_context) {
                    if (const auto paired = paired_anchors.find(id); paired != paired_anchors.end())
                        right.anchors.insert(right.anchors.end(), paired->second.begin(), paired->second.end());
                    continue;
                }
                const auto* pair = decisions.pair_for_target(unit, id);
                bool local = decisions.local_anchor(*symbol, unit_definition.module_id, owns_layout);
                if (symbol->contribution_id.empty() && !symbol->rva) local = pair != nullptr;
                if (!local) {
                    base_failures[id] = MaskResolutionState::OutsideScope;
                    continue;
                }
                names[pair ? pair->base_symbol : symbol->name].push_back({id});
            }
        }
        struct Candidate {
            std::size_t index = 0, count = 0;
        };
        std::map<std::string_view, Candidate, std::less<>> matches;
        if (!names.empty())
            for (std::size_t i = 0; i < object->symbols().size(); ++i) {
                const auto& symbol = object->symbols()[i];
                work.charge(1 + symbol.name.size());
                if (!definition(*object, symbol) || !names.contains(symbol.name))
                    continue;
                auto& found = matches[symbol.name];
                found.index = i;
                ++found.count;
            }
        for (const auto& [name, ids] : names) {
            const auto match = matches.find(name);
            if (match == matches.end())
                continue;
            if (match->second.count != 1) {
                for (const auto& id : ids)
                    base_failures[id.id] = MaskResolutionState::AmbiguousAnchor;
                continue;
            }
            const auto& symbol = object->symbols()[match->second.index];
            const auto space = symbol.section
                                   ? "coff:" + object->sha256() + ":section:" + std::to_string(*symbol.section)
                                   : "coff:" + object->sha256() + ":common:" + std::to_string(symbol.raw_index);
            for (const auto& id : ids)
                right.anchors.push_back(
                    {id.id, space, symbol.location == Location::Common ? 0 : symbol.value,
                     symbol.location == Location::Common ? std::optional<std::uint64_t>{symbol.value} : symbol.size});
        }
    }
    // All caller-owned geometry has been consumed. Model/object handles and
    // decisions are retained before a public progress callback can replace them.
    binding.target = mask_detail::resolve_supported_masks(binding.decisions, left, control);
    binding.base = mask_detail::resolve_supported_masks(binding.decisions, right, control);
    for (std::size_t i = 0; i < binding.target.findings.size(); ++i)
        if (binding.target.findings[i].state == MaskResolutionState::MissingAnchor) {
            if (const auto failure = target_failures.find(binding.decisions[i].symbol);
                failure != target_failures.end())
                binding.target.findings[i].state = failure->second;
        }
    for (std::size_t i = 0; i < binding.base.findings.size(); ++i)
        if (binding.base.findings[i].state == MaskResolutionState::MissingAnchor) {
            if (const auto failure = base_failures.find(binding.decisions[i].symbol); failure != base_failures.end())
                binding.base.findings[i].state = failure->second;
        }
    if (!public_target)
        mask_detail::missing_input(binding.target);
    if (!public_base)
        mask_detail::missing_input(binding.base);
    binding.configuration_digest = decisions.configuration_digest();
    for (const auto& mask : binding.target.applied)
        prepared.target_masks.push_back(mask.span);
    for (const auto& mask : binding.base.applied)
        prepared.base_masks.push_back(mask.span);
    detail::task_checkpoint(control);
    public_options = std::move(prepared);
    return binding;
}
ProjectMaskBinding bind_project_mask_scopes(CompareOptions& options, const ProjectReadView& model, const PeImage* image,
                                            const SymbolInput* target, const Object* object,
                                            std::optional<std::size_t> index, const SymbolInput* base,
                                            std::string_view unit, std::optional<bool> enabled,
                                            const NativeTaskControl* control, const Archive* archive,
                                            std::optional<std::size_t> member, const ImageDecisionIndex* decisions)
{
    detail::task_checkpoint(control);
    need((archive != nullptr) == member.has_value(), "inconsistent archive-member provenance");
    need(!archive || object, "archive binding requires the object");
    const auto origin = object ? std::optional{archive ? MaskInputOrigin::capture(*object, *archive, *member)
                                                       : MaskInputOrigin::capture(*object)}
                               : std::nullopt;
    return bind_mask_scopes(options, model, image, target, object, index, base, unit, enabled, control,
                            origin ? &*origin : nullptr, nullptr, decisions);
}
ProjectMaskBinding bind_image_masks(CompareOptions& options, const ProjectReadView& model, const PeImage& image,
                                    const Object& object, std::size_t index, const SymbolInput& target,
                                    const SymbolInput& base, const MaskInputOrigin& origin,
                                    const ImageMaskContext& context, std::optional<bool> enabled,
                                    const NativeTaskControl* control, const ImageDecisionIndex* decisions)
{
    return bind_mask_scopes(options, model, &image, &target, &object, index, &base, {}, enabled, control, &origin,
                            &context, decisions);
}
ProjectMaskBinding bind_project_masks(CompareOptions& options, const ProjectReadView& model, const PeImage* image,
                                      const Object& object, std::size_t index, const SymbolInput& target,
                                      const SymbolInput& base, std::optional<bool> enabled,
                                      const NativeTaskControl* control, const Archive* archive,
                                      std::optional<std::size_t> member, const ImageDecisionIndex* decisions)
{
    return bind_project_mask_scopes(options, model, image, &target, &object, index, &base, {}, enabled, control,
                                    archive, member, decisions);
}
MaskDecisionFindings assess_project_masks(const ProjectMaskBinding& binding, const Result& physical,
                                          const NativeTaskControl* control)
{
    const auto& result = scored_result(physical);
    MaskDecisionFindings findings;
    for (const auto& decision : binding.decisions) {
        detail::task_checkpoint(control);
        need(!decision.id.empty() && decision.id.size() <= 4096, "invalid assessment identity");
        need(findings.emplace(decision.id, MaskDecisionFinding{}).second, "duplicate assessment identity");
    }
    const std::vector<MaskAssessment> empty;
    const auto attach = [&](const MaskResolution& resolution, const std::vector<MaskAssessment>& evidence,
                            bool target) {
        need(resolution.applied.size() == evidence.size(), "The number of mask records differs from the binding");
        for (std::size_t n = 0; n < evidence.size(); ++n) {
            detail::task_checkpoint(control);
            const auto& applied = resolution.applied[n];
            auto assessment = evidence[n];
            need(applied.span == assessment.span, "The mask record covers a different range from the binding");
            need(assessment.analyzed_bytes <= assessment.span.size &&
                     assessment.different_bytes <= assessment.analyzed_bytes &&
                     assessment.unknown_bytes <= assessment.analyzed_bytes,
                 "Invalid mask byte counts");
            switch (assessment.state) {
            case MaskUseState::Unknown:
                break;
            case MaskUseState::Different:
            case MaskUseState::NoDifference:
                need(assessment.analyzed_bytes == assessment.span.size && !assessment.unknown_bytes &&
                         (assessment.different_bytes != 0) == (assessment.state == MaskUseState::Different),
                     "The mask record disagrees with the binding state");
                break;
            default:
                throw ValidationError("Mask binding: invalid observation state");
            }
            if (!result.complete)
                assessment.state = MaskUseState::Unknown;
            const auto found = findings.find(applied.decision.id);
            need(found != findings.end(), "The mask record ID does not appear in the binding");
            need(target ? applied.decision.side != DiffMaskSide::Base : applied.decision.side != DiffMaskSide::Target,
                 "The mask record is for the other side of the comparison");
            auto& out = found->second;
            auto& slot = target ? out.target : out.base;
            need(!slot, "duplicate side assessment");
            slot = assessment;
            (target ? out.target_covers_decision : out.base_covers_decision) =
                applied.span.size == applied.decision.size;
        }
    };
    attach(binding.target, result.masked ? result.masked->target_assessments : empty, true);
    attach(binding.base, result.masked ? result.masked->base_assessments : empty, false);
    for (const auto& decision : binding.decisions) {
        detail::task_checkpoint(control);
        auto& finding = findings.at(decision.id);
        const auto different = [](const auto& side) { return side && side->state == MaskUseState::Different; };
        const auto unknown = [](const auto& side) { return side && side->state == MaskUseState::Unknown; };
        if (different(finding.target) || different(finding.base))
            finding.state = MaskDecisionState::CoversDifference;
        else if (unknown(finding.target) || unknown(finding.base))
            finding.state = MaskDecisionState::Unknown;
        else if (finding.target || finding.base) {
            const bool whole_target =
                decision.side == DiffMaskSide::Base || (finding.target && finding.target_covers_decision);
            const bool whole_base =
                decision.side == DiffMaskSide::Target || (finding.base && finding.base_covers_decision);
            finding.state =
                whole_target && whole_base ? MaskDecisionState::NoLongerNeeded : MaskDecisionState::MatchesHere;
        }
    }
    return findings;
}
} // namespace diffzilla::diff
