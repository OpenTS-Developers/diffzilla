#include "diff_shared_input_limit.hpp"
#include "diff_link_project.hpp"
#include "diff_link_mask_context.hpp"
#include "project_read_access.hpp"
#include "diff_link_symbol_retained.hpp"
#include "diff_mask_support.hpp"
#include "project_transaction.hpp"
#include <map>
#include <set>
namespace diffzilla::diff
{
struct LinkedProjectSourceData {
    LinkedProjectSourceData(const LinkObjectEvidence& input, const PeImage& source) : evidence(input), image(source) {}
    LinkObjectEvidence evidence;
    PeImage image;
    std::map<StableId, std::size_t, std::less<>> units;
    std::map<std::string, std::size_t, std::less<>> origins;
    std::size_t retained = 0, unbound = 0;
};
namespace
{
void need(bool value, const char* text)
{
    if (!value)
        throw ValidationError(std::string("Linked project inputs: ") + text);
}
} // namespace
const PeImage& LinkedProjectSource::image() const noexcept { return data_->image; }
const LinkObjectEvidence& LinkedProjectSource::evidence() const noexcept { return data_->evidence; }
std::size_t LinkedProjectSource::retained_bytes() const noexcept { return data_->retained; }
std::size_t LinkedProjectSource::unbound_inputs() const noexcept { return data_->unbound; }
std::optional<std::size_t> LinkedProjectSource::input(std::string_view unit) const
{
    const auto at = data_->units.find(unit);
    return at == data_->units.end() ? std::nullopt : std::optional<std::size_t>(at->second);
}
LinkedProjectSource capture_linked_project_source(const LinkObjectEvidence& evidence, const PeImage& image,
                                                  std::size_t budget, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    // Every object of the link is kept, so the source grows with the project; only the budget bounds it.
    need(budget, "invalid retention bound" DIFFZILLA_SHARED_INPUT_LIMIT);
    need(evidence.image_sha256 == image.sha256() && !image.sha256().empty(), "placement/image identity differs");
    std::uint64_t bytes = 262144 + 2ull * image.bytes().size() + evidence.map.retained_bytes();
    const auto charge = [&](std::uint64_t n) {
        need(bytes <= budget && n <= budget - bytes, "retention bound exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
        bytes += n;
    };
    charge(evidence.objects.size() * 1024ull);
    std::size_t sections = 0, fields = 0;
    std::set<const std::string*> proofs;
    std::set<std::string_view> input_ids;
    for (const auto& object : evidence.objects) {
        detail::task_checkpoint(control);
        sections += object.sections.size();
        fields += object.fields.size();
        need(!object.input.id.empty() && input_ids.insert(object.input.id).second, "empty or duplicate input ID");
        need(object.input.comparison_unit.size() <= 256, "comparison unit ID exceeds 256 bytes");
        need(object.input.id.size() <= 4096 && object.input.map_object.size() <= 4096 &&
                 object.input.map_lines.size() <= 4096,
             "input identity bound exceeded");
        charge(object.input.object.retained_bytes() + object.sections.size() * 512ull + object.fields.size() * 512ull +
               object.input.map_lines.size() * 64ull +
               4ull * (object.input.id.size() + object.input.map_object.size() + object.input.comparison_unit.size()));
        if (object.input.archive) {
            const auto& archive = *object.input.archive;
            need(archive.member_name.size() <= 4096 && archive.member_identity.size() <= 4096 &&
                     archive.sha256.size() == 64,
                 "archive identity bound exceeded");
            charge(1024 + 4ull * (archive.member_name.size() + archive.member_identity.size() + archive.sha256.size()));
        }
        for (const auto& section : object.sections)
            charge(section.anchors.size() * sizeof(LinkSectionAnchor) * 2ull);
        for (const auto& field : object.fields) {
            detail::task_checkpoint(control);
            if (field.thunk && proofs.insert(&field.thunk->image_sha256()).second)
                charge(field.thunk->retained_bytes());
        }
    }
    auto out = std::make_shared<LinkedProjectSourceData>(evidence, image);
    out->retained = static_cast<std::size_t>(bytes);
    for (std::size_t i = 0; i < out->evidence.objects.size(); ++i) {
        detail::task_checkpoint(control);
        const auto& input = out->evidence.objects[i].input;
        if (input.map_lines.empty())
            ++out->origins[input.map_object];
        const auto& unit = input.comparison_unit;
        if (unit.empty())
            ++out->unbound;
        else
            need(out->units.emplace(unit, i).second, "multiple inputs bind the same comparison unit");
    }
    detail::task_progress(control, "linked-project-inputs-sealed", out->units.size(), out->evidence.objects.size());
    return LinkedProjectSource(std::move(out));
}
LinkedSymbolCapture LinkedProjectSource::read_symbol(std::size_t input, std::size_t symbol, const Object* prototype,
                                                     const NativeTaskControl* control, std::uint32_t lead) const
{
    const auto owner = data_;
    detail::task_checkpoint(control);
    need(input < owner->evidence.objects.size(), "input index is out of range");
    // The source was admitted when it was captured; a symbol's work adds to it and only has to fit in memory.
    const auto extra = 256ull * 1024 * 1024 + (prototype ? prototype->retained_bytes() : 0);
    need(owner->retained <= SIZE_MAX - extra, "The owners and symbols exceed the work limit for one component");
    const auto origin = owner->origins.find(owner->evidence.objects[input].input.map_object);
    return link_detail::read_retained_symbol(owner->evidence, owner->image, input, symbol,
                                             origin == owner->origins.end() ? 0 : origin->second, prototype, control, lead);
}
ProjectMaskBinding bind_linked_project_masks(CompareOptions& options, const DiffConfiguration& public_configuration,
                                             const PeImage& original, const PeImage& linked, const SymbolInput* target,
                                             const SymbolInput* base, std::optional<std::uint32_t> base_rva,
                                             std::optional<std::uint32_t> base_file, std::string_view public_unit,
                                             std::optional<bool> enabled, const NativeTaskControl* control,
                                             const LinkedMaskContext* public_context,
                                             const ProjectReadView* current_model)
{
    detail::task_checkpoint(control);
    const auto configuration = public_configuration;
    const auto context = public_context ? public_context->data_ : nullptr;
    std::set<StableId> own;
    if (target)
        for (const auto* id : {&target->native_symbol, &target->native_member, &target->native_emission})
            if (!id->empty())
                own.insert(*id);
    bool conflicting = false;
    if (context) {
        need(current_model && detail::ProjectReadAccess::same_source(context->model, *current_model),
             "anchor context describes another mapping revision");
        need(context->original_hash == original.sha256() && context->linked_hash == linked.sha256() &&
                 context->unit == public_unit && context->configuration == configuration,
             "anchor context identity or configuration differs");
        if (target && base) {
            const auto name = context->paired_names.find(std::string(selection_id(*target)));
            conflicting = name != context->paired_names.end() && name->second == base->name &&
                          context->conflicting_selections.contains(name->first);
        }
    }
    const std::string unit(public_unit), original_hash(original.sha256()), linked_hash(linked.sha256());
    const auto scope = [&](const SymbolInput* input, const PeImage& image, DiffMaskSide side,
                           std::optional<std::uint32_t> rva, std::optional<std::uint32_t> file) {
        MaskScope out;
        out.original_image_sha256 = original_hash;
        out.unit = unit;
        out.side = side;
        out.space = "image:" + image.sha256();
        out.policy = configuration.mask_policy();
        out.policy.enabled = enabled.value_or(out.policy.enabled);
        if (!input)
            return out;
        out.begin = input->address;
        out.size = input->size;
        out.initialized_size =
            input->storage == Storage::Bss ? 0 : std::min<std::uint64_t>(input->bytes.size(), input->size);
        out.rva = rva;
        out.file_offset = file;
        if (rva) {
            need(*rva < image.image_size() && input->size <= image.image_size() - *rva, "mask input exceeds its image");
            if (file)
                need(input->storage != Storage::Bss && image.file_offset(Rva{*rva}, input->size) == file,
                     "mask file offset disagrees with its PE backing");
            need(input->address == std::uint64_t(image.image_base()) + *rva,
                 "mask input has inconsistent linked coordinates");
            std::optional<std::uint64_t> extent;
            if (stated_extent(input->extent_source))
                extent = input->size;
            if (side == DiffMaskSide::Target || !conflicting)
                for (const auto& id : own)
                    out.anchors.push_back({id, out.space, input->address, extent});
        }
        return out;
    };
    std::optional<std::uint32_t> target_rva, target_file;
    if (target) {
        need(target->address >= original.image_base() &&
                 target->address - original.image_base() < original.image_size(),
             "original symbol lies outside its image");
        target_rva = static_cast<std::uint32_t>(target->address - original.image_base());
        if (target->storage != Storage::Bss)
            target_file = original.file_offset(Rva{*target_rva}, target->size);
    }
    auto left = scope(target, original, DiffMaskSide::Target, target_rva, target_file);
    auto right = scope(base, linked, DiffMaskSide::Base, base_rva, base_file);
    if (context) {
        for (const auto& anchor : context->target)
            if (!own.contains(anchor.id))
                left.anchors.push_back(anchor);
        for (const auto& anchor : context->base)
            if (!own.contains(anchor.id))
                right.anchors.push_back(anchor);
    }
    auto prepared = options;
    ProjectMaskBinding out;
    out.decisions.assign(configuration.masks().begin(), configuration.masks().end());
    out.enabled = left.policy.enabled;
    out.configured_enabled = configuration.mask_policy().enabled;
    out.configuration_digest = configuration.digest();
    out.base_input_sha256 = linked_hash;
    out.base_file_offset = base_file;
    out.target_file_offsets = target_file.has_value();
    out.base_file_offsets = base_file.has_value();
    out.target = mask_detail::resolve_supported_masks(out.decisions, left, control);
    out.base = mask_detail::resolve_supported_masks(out.decisions, right, control);
    const auto failures = [&](MaskResolution& result, bool original_side) {
        if (!context)
            return;
        const auto& failed = original_side ? context->target_failures : context->base_failures;
        for (std::size_t n = 0; n < result.findings.size(); ++n) {
            auto& finding = result.findings[n];
            if (finding.state != MaskResolutionState::MissingAnchor)
                continue;
            const auto& id = out.decisions[n].symbol;
            if (!original_side && conflicting && own.contains(id))
                finding.state = MaskResolutionState::AmbiguousAnchor;
            else if (!own.contains(id))
                if (const auto at = failed.find(id); at != failed.end())
                    finding.state = at->second;
        }
    };
    failures(out.target, true);
    failures(out.base, false);
    if (!target)
        mask_detail::missing_input(out.target);
    if (!base)
        mask_detail::missing_input(out.base);
    prepared.target_masks = out.target.spans;
    prepared.base_masks = out.base.spans;
    prepared.mask_settings_resolved = true;
    detail::task_checkpoint(control);
    options = std::move(prepared);
    return out;
}
} // namespace diffzilla::diff
