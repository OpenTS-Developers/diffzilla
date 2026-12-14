#include "diff_shared_input_limit.hpp"
#include "diff_linked_workbench.hpp"
#include "diff_link_inputs.hpp"
#include "diff_resource_input_manifest.hpp"
#include <algorithm>
#include <set>
#include <exception>
#include "diff_link_symbol_retained.hpp"
namespace diffzilla::diff
{
LinkedWorkbenchPaths configured_linked_paths(const ProjectReadView& model)
{
    if (!model.root().is_absolute())
        throw ValidationError("Linked defaults require an absolute project root");
    const auto configuration = model.diff_configuration();
    const auto root = resolve_settings_path(model.root(), configuration.rebuilt_root());
    const auto resolve = [&](const std::string& value) {
        return value.empty() ? std::filesystem::path{} : resolve_settings_path(root, value);
    };
    const auto& paths = configuration.linked();
    return {resolve(paths.image_path), resolve(paths.map_path), resolve(paths.inputs_path),
            resolve(paths.resource_inputs_path)};
}
struct LinkedWorkbenchData {
    LinkedWorkbenchData(PeImage&& original, PeImage&& linked, LinkedWorkbenchPaths&& paths)
        : target(std::move(original)), base(std::move(linked)), selected(std::move(paths))
    {
    }
    PeImage target, base;
    LinkedWorkbenchPaths selected;
    std::optional<LinkMapEvidence> map;
    std::optional<LinkedProjectSource> source;
    std::optional<LinkObjectEvidence> evidence;
    std::string manifest;
    LinkedArtifactCapture map_capture, inputs_capture;
    PeImportEvidence imports;
    PeResourceEvidence resources;
    ResourceInputEvidence resource_inputs;
    std::size_t retained = 0;
};
const PeImage& LinkedWorkbenchSource::original() const noexcept { return data_->target; }
const PeImage& LinkedWorkbenchSource::image() const noexcept { return data_->base; }
const LinkedWorkbenchPaths& LinkedWorkbenchSource::paths() const noexcept { return data_->selected; }
const PeImportEvidence& LinkedWorkbenchSource::imports() const noexcept { return data_->imports; }
const PeResourceEvidence& LinkedWorkbenchSource::resources() const noexcept { return data_->resources; }
const ResourceInputEvidence& LinkedWorkbenchSource::resource_inputs() const noexcept { return data_->resource_inputs; }
LinkedResourcePreview LinkedWorkbenchSource::read_resource_preview(DiffMaskSide side, std::size_t index,
                                                                   std::size_t maximum,
                                                                   const NativeTaskControl* public_control) const
{
    const auto owner = data_;
    detail::task_checkpoint(public_control);
    NativeTaskControl observer;
    if (public_control) {
        observer.stop_token = public_control->stop_token;
        observer.progress = public_control->progress;
    }
    const auto* control = &observer;
    if ((side != DiffMaskSide::Target && side != DiffMaskSide::Base) || maximum > 65536)
        throw ValidationError("Resource preview: invalid side or byte limit");
    const auto& image = side == DiffMaskSide::Target ? owner->target : owner->base;
    const auto& capture = side == DiffMaskSide::Target ? owner->resources.target : owner->resources.base;
    if (!capture.layout || capture.layout->sha256() != image.sha256() || index >= capture.layout->data_entries().size())
        throw ValidationError("Resource preview: no payload bytes were read");
    const auto& record = capture.layout->data_entries()[index];
    if (record.data_rva > image.image_size() || record.size > image.image_size() - record.data_rva)
        throw ValidationError("Resource preview: declared payload lies outside the image");
    LinkedResourcePreview out;
    out.image_sha256 = image.sha256();
    out.data_index = index;
    out.rva = record.data_rva;
    out.declared_size = record.size;
    out.bytes.resize(std::min<std::size_t>(maximum, record.size));
    out.truncated = out.bytes.size() != record.size;
    const auto begin = std::uint64_t{record.data_rva}, end = begin + out.bytes.size();
    const auto copy = [&](std::uint64_t rva, std::uint64_t size, std::uint64_t offset) {
        const auto first = std::max(begin, rva), last = std::min(end, rva + size);
        if (first >= last)
            return;
        const auto file = offset + first - rva;
        if (file > image.bytes().size() || last - first > image.bytes().size() - file)
            throw ValidationError("Resource preview: initialized bytes extend beyond the image that was read");
        for (auto at = first; at < last; ++at)
            out.bytes[static_cast<std::size_t>(at - begin)] =
                image.bytes()[static_cast<std::size_t>(file + at - first)];
    };
    copy(0, image.header_size(), 0);
    for (const auto& section : image.sections()) {
        detail::task_checkpoint(control);
        copy(section.rva, section.raw_size, section.raw_offset);
    }
    detail::task_progress(control, "linked-resource-preview-ready", out.bytes.size(), out.bytes.size());
    return out;
}
const LinkMapEvidence* LinkedWorkbenchSource::map() const noexcept { return data_->map ? &*data_->map : nullptr; }
const LinkedArtifactCapture& LinkedWorkbenchSource::map_capture() const noexcept { return data_->map_capture; }
const LinkedArtifactCapture& LinkedWorkbenchSource::inputs_capture() const noexcept { return data_->inputs_capture; }
std::string_view linked_artifact_state_name(LinkedArtifactState state) noexcept
{
    switch (state) {
    case LinkedArtifactState::NotSelected:
        return "not selected";
    case LinkedArtifactState::Captured:
        return "captured";
    case LinkedArtifactState::Refused:
        return "refused";
    case LinkedArtifactState::Blocked:
        return "blocked";
    }
    return "invalid";
}

const LinkedProjectSource* LinkedWorkbenchSource::project_source() const noexcept
{
    return data_->source ? &*data_->source : nullptr;
}
const LinkObjectEvidence* LinkedWorkbenchSource::objects() const noexcept
{
    return data_->source ? &data_->source->evidence() : data_->evidence ? &*data_->evidence : nullptr;
}
const std::string& LinkedWorkbenchSource::manifest_sha256() const noexcept { return data_->manifest; }
std::size_t LinkedWorkbenchSource::retained_bytes() const noexcept { return data_->retained; }
std::size_t LinkedWorkbenchSource::comparison_overhead() const noexcept
{
    return data_->retained - data_->target.bytes().size() - data_->base.bytes().size();
}
LinkedSymbolCapture LinkedWorkbenchSource::read_symbol(std::size_t input, std::size_t symbol,
                                                       const Object* public_prototype,
                                                       const NativeTaskControl* control) const
{
    const auto owner = data_;
    detail::task_checkpoint(control);
    const auto* evidence = owner->source ? &owner->source->evidence() : owner->evidence ? &*owner->evidence : nullptr;
    if (!evidence || input >= evidence->objects.size())
        throw ValidationError("Linked exe: input unavailable");
    // The source was admitted when it was built; a symbol's work adds to it and only has to fit in memory.
    const auto extra = 256ull * 1024 * 1024 + (public_prototype ? public_prototype->retained_bytes() : 0);
    if (owner->retained > SIZE_MAX - extra)
        throw ExportLimitError("Linked exe: source bytes and symbol work exceed the work limit");
    const std::optional<Object> prototype = public_prototype ? std::optional<Object>(*public_prototype) : std::nullopt;
    const auto& selected = evidence->objects[input].input;
    std::size_t unscoped = 0;
    for (const auto& object : evidence->objects) {
        detail::task_checkpoint(control);
        if (object.input.map_object == selected.map_object && object.input.map_lines.empty())
            ++unscoped;
    }
    return link_detail::read_retained_symbol(*evidence, owner->base, input, symbol, unscoped,
                                             prototype ? &*prototype : nullptr, control);
}
LinkedWorkbenchSource capture_linked_workbench(const PeImage& public_original, const LinkedWorkbenchPaths& public_paths,
                                               LinkedWorkbenchLimits limits, const NativeTaskControl* control,
                                               bool bind_units, LinkedOptionalPolicy policy)
{
    detail::task_checkpoint(control);
    validate_linked_limits(limits.image);
    validate_pe_import_limits(limits.imports);
    validate_pe_import_compare_limits(limits.import_order);
    validate_pe_resource_limits(limits.resources);
    validate_pe_resource_compare_limits(limits.resource_comparison);
    validate_resource_file_limits(limits.resource_files);
    validate_resource_input_compare_limits(limits.resource_input_comparison);
    const auto need = [](bool value, const char* message) {
        if (!value)
            throw ValidationError(std::string("Linked exe: ") + message);
    };
    need(policy == LinkedOptionalPolicy::RequireValid || policy == LinkedOptionalPolicy::PreserveRaw,
         "invalid optional-input policy");
    need(limits.retained_bytes, "invalid retention budget" DIFFZILLA_SHARED_INPUT_LIMIT);
    need(public_original.header_size() && public_original.header_size() <= public_original.bytes().size(),
         "original lacks PE backing");
    need(public_original.bytes().size() <= limits.image.input_bytes &&
             public_original.sections().size() <= limits.image.sections,
         "The original exceeds the input limits");
    need(!public_paths.image.empty(), "choose the exe your linker wrote");
    if (policy == LinkedOptionalPolicy::RequireValid)
        need(public_paths.inputs.empty() || !public_paths.map.empty(), "linked inputs require a MAP file");
    std::uint64_t held =
        262144 + 2ull * public_original.bytes().size() + (policy == LinkedOptionalPolicy::PreserveRaw ? 32768 : 0);
    for (const auto* p :
         {&public_paths.image, &public_paths.map, &public_paths.inputs, &public_paths.resource_inputs}) {
        need(p->native().size() <= 65536 && p->native().find(std::filesystem::path::value_type{}) == p->native().npos,
             "empty character or oversized path");
        held += p->native().size() * 16ull;
    }
    const auto available = [&]() -> std::size_t {
        if (held >= limits.retained_bytes)
            throw ExportLimitError("Linked exe: source data exceeds the memory limit");
        return static_cast<std::size_t>(limits.retained_bytes - held);
    };
    const auto charge = [&](std::uint64_t bytes) {
        if (bytes > available())
            throw ExportLimitError("Linked exe: reading the inputs would exceed the memory limit" DIFFZILLA_SHARED_INPUT_LIMIT);
        held += bytes;
    };
    // Private arguments are admitted and copied before the first callback.
    (void)available();
    PeImage original = public_original;
    LinkedWorkbenchPaths paths = public_paths;
    detail::task_progress(control, "linked-workbench-original-sealed", 0, 3);
    auto image_limits = limits.image;
    image_limits.retained_bytes = std::min(image_limits.retained_bytes, available());
    auto linked = load_linked_image(paths.image, image_limits, control);
    charge(linked.bytes().size());
    auto data = std::make_shared<LinkedWorkbenchData>(std::move(original), std::move(linked), std::move(paths));
    detail::task_progress(control, "linked-workbench-image-captured", 1, 3);
    // Callback exceptions must not become optional artifact refusals, including
    // when a lower reader converts or swallows the callback's exception.
    std::exception_ptr callback_error;
    std::optional<NativeTaskControl> guarded;
    const NativeTaskControl* reader_control = control;
    if (control && control->progress) {
        guarded.emplace();
        guarded->stop_token = control->stop_token;
        guarded->progress = [progress = control->progress, &callback_error](const NativeTaskProgress& update) {
            try {
                progress(update);
            } catch (...) {
                callback_error = std::current_exception();
                throw;
            }
        };
        reader_control = &*guarded;
    }
    const auto capture_optional = [&](LinkedArtifactCapture& result, auto work, auto rollback, bool preserve = false) {
        const auto before = held;
        callback_error = {};
        const auto refuse = [&](const ValidationError& error, bool limited) {
            if (callback_error)
                std::rethrow_exception(callback_error);
            if (policy == LinkedOptionalPolicy::RequireValid && !preserve)
                throw;
            rollback();
            held = before;
            result.state = LinkedArtifactState::Refused;
            result.limited = limited;
            const auto* message = error.what();
            std::size_t size = 0;
            while (size < 4096 && message[size])
                ++size;
            result.problem.assign(message, size);
        };
        try {
            work();
            if (callback_error)
                std::rethrow_exception(callback_error);
            result.state = LinkedArtifactState::Captured;
        } catch (const ExportLimitError& error) {
            refuse(error, true);
        } catch (const ValidationError& error) {
            refuse(error, false);
        }
    };
    if (!data->selected.variant.empty() && data->selected.map.empty())
        throw ValidationError("Linked exe: a variant link image requires its MAP");
    if (!data->selected.map.empty())
        capture_optional(
            data->map_capture,
            [&] {
                std::optional<LinkMapVariant> variant;
                if (!data->selected.variant.empty()) {
                    // The variant image is held only for its proof.
                    auto variant_limits = limits.image;
                    variant_limits.retained_bytes = std::min(variant_limits.retained_bytes, available());
                    const auto image = load_linked_image(data->selected.variant, variant_limits, reader_control);
                    if (image.bytes().size() > available() / 3)
                        throw ExportLimitError("Linked exe: variant verification exceeds the memory limit" DIFFZILLA_SHARED_INPUT_LIMIT);
                    variant_limits.retained_bytes = available();
                    variant = prove_link_map_variant(data->base, image, data->selected.variant_rules, variant_limits,
                                                     reader_control);
                }
                LinkMapLimits bounds;
                bounds.retained_bytes = std::min(bounds.retained_bytes, available());
                const auto map = load_link_map(data->selected.map, bounds, reader_control);
                charge(map.retained_bytes() + map.groups().size() * 256ull + map.symbols().size() * 256ull + 65536);
                bounds.retained_bytes = available();
                data->map = bind_link_map(map, data->base, bounds, reader_control, variant ? &*variant : nullptr);
            },
            [&] { data->map.reset(); });
    detail::task_progress(control, "linked-workbench-map-resolved", 2, 3);
    if (!data->selected.inputs.empty() && !data->map) {
        data->inputs_capture.state = LinkedArtifactState::Blocked;
        data->inputs_capture.problem = "The input list was not read because the MAP is missing or invalid.";
    } else if (!data->selected.inputs.empty())
        capture_optional(
            data->inputs_capture,
            [&] {
                const auto inputs =
                    capture_link_inputs(data->selected.inputs, data->map->map.sha256(), data->base.sha256(),
                                        reader_control, available());
                data->manifest = inputs.manifest_sha256;
                LinkObjectLimits bounds;
                bounds.retained_bytes = available();
                const auto analyze = [&] {
                    try {
                        return analyze_linked_objects(data->map->map, data->base, inputs.inputs, bounds,
                                                      reader_control,
                                                      data->map->variant ? &*data->map->variant : nullptr);
                    } catch (const LinkObjectsMemoryError& error) {
                        // Say what the whole read needs against the caller's limit, not against what was left.
                        throw ExportLimitError("Linked objects: the exe, the MAP, the objects, their index and the "
                                               "results need " + std::string(error.partial ? "more than " : "") +
                                               link_memory_text(held + error.needed) + "; the limit is " +
                                               link_memory_text(limits.retained_bytes));
                    }
                };
                auto evidence = analyze();
                if (bind_units) {
                    auto source = capture_linked_project_source(evidence, data->base, available(), reader_control);
                    charge(source.retained_bytes());
                    data->source = std::move(source);
                } else {
                    // Pure object evidence grants no project unit binding authority.
                    std::uint64_t bytes = 262144 + evidence.map.retained_bytes();
                    std::set<const std::string*> thunk_owners;
                    for (const auto& object : evidence.objects) {
                        detail::task_checkpoint(control);
                        bytes += object.input.object.retained_bytes() + object.sections.size() * 512ull +
                                 object.fields.size() * 512ull;
                        bytes += object.input.map_lines.size() * 64ull +
                                 4ull * (object.input.id.size() + object.input.map_object.size() +
                                         object.input.comparison_unit.size());
                        if (object.input.archive)
                            bytes += 4096 + 4ull * (object.input.archive->member_name.size() +
                                                    object.input.archive->member_identity.size());
                        for (const auto& section : object.sections)
                            bytes += section.anchors.size() * sizeof(LinkSectionAnchor) * 2ull;
                        for (const auto& field : object.fields) {
                            detail::task_checkpoint(control);
                            if (field.thunk && thunk_owners.insert(&field.thunk->image_sha256()).second)
                                bytes += field.thunk->retained_bytes();
                        }
                        if (bytes > available())
                            throw ExportLimitError("Linked exe: the object and layout records exceed the memory limit" DIFFZILLA_SHARED_INPUT_LIMIT);
                    }
                    charge(bytes);
                    data->evidence = std::move(evidence);
                }
            },
            [&] {
                data->source.reset();
                data->evidence.reset();
            });
    const auto inspect_imports = [&](PeImportInspection& out, const PeImage& image) {
        LinkedArtifactCapture state;
        capture_optional(
            state,
            [&] {
                auto bounds = limits.imports;
                bounds.input_bytes = std::min(bounds.input_bytes, limits.image.input_bytes);
                bounds.sections = std::min(bounds.sections, limits.image.sections);
                const auto remaining = available();
                // The common reader owns a transient image copy before callbacks.
                if (remaining < 16384 || image.bytes().size() > remaining - 16384)
                    throw ExportLimitError("Reading the import table would exceed the memory still available");
                bounds.retained_bytes = std::min(bounds.retained_bytes, remaining - image.bytes().size());
                const auto captured = inspect_pe_imports(image, bounds, reader_control);
                charge(captured.retained_bytes());
                out.layout = captured;
            },
            [&] { out.layout.reset(); }, true);
        out.problem = std::move(state.problem);
        out.limited = state.limited;
    };
    inspect_imports(data->imports.target, data->target);
    inspect_imports(data->imports.base, data->base);
    if (data->imports.target.layout && data->imports.base.layout) {
        LinkedArtifactCapture state;
        capture_optional(
            state,
            [&] {
                auto bounds = limits.import_order;
                if (available() < 4096)
                    throw ExportLimitError("Comparing import order would exceed the memory still available");
                bounds.retained_bytes = std::min(bounds.retained_bytes, available());
                data->imports.order = compare_pe_imports(*data->imports.target.layout, *data->imports.base.layout,
                                                         bounds, reader_control);
            },
            [&] { data->imports.order.reset(); }, true);
        data->imports.order_problem = std::move(state.problem);
        data->imports.order_limited = state.limited;
    } else
        data->imports.order_problem = "Read both import layouts before comparing their order.";
    const auto inspect_resources = [&](PeResourceInspection& out, const PeImage& image) {
        LinkedArtifactCapture state;
        capture_optional(
            state,
            [&] {
                auto bounds = limits.resources;
                bounds.input_bytes = std::min(bounds.input_bytes, limits.image.input_bytes);
                bounds.sections = std::min(bounds.sections, limits.image.sections);
                const auto directory = image.directory(static_cast<ImageDirectory>(2));
                const auto transient = directory.rva || directory.size ? image.bytes().size() : 0;
                const auto remaining = available();
                if (remaining < 16384 || transient > remaining - 16384)
                    throw ExportLimitError("Reading the resources would exceed the memory still available");
                bounds.retained_bytes = std::min(bounds.retained_bytes, remaining - transient);
                const auto captured = inspect_pe_resources(image, bounds, reader_control);
                charge(captured.retained_bytes());
                out.layout = captured;
            },
            [&] { out.layout.reset(); }, true);
        out.problem = std::move(state.problem);
        out.limited = state.limited;
    };
    inspect_resources(data->resources.target, data->target);
    inspect_resources(data->resources.base, data->base);
    if (data->resources.target.layout && data->resources.base.layout) {
        LinkedArtifactCapture state;
        capture_optional(
            state,
            [&] {
                auto bounds = limits.resource_comparison;
                if (available() < 4096)
                    throw ExportLimitError("Comparing resources would exceed the memory still available");
                bounds.retained_bytes = std::min(bounds.retained_bytes, available());
                auto comparison = compare_pe_resources(*data->resources.target.layout, *data->resources.base.layout,
                                                       bounds, reader_control);
                charge(comparison.retained_bytes);
                data->resources.comparison = std::move(comparison);
            },
            [&] { data->resources.comparison.reset(); }, true);
        data->resources.comparison_problem = std::move(state.problem);
        data->resources.comparison_limited = state.limited;
    } else
        data->resources.comparison_problem = "Read both resource layouts before comparing them.";
    if (!data->selected.resource_inputs.empty()) {
        auto& evidence = data->resource_inputs;
        evidence.selected = true;
        LinkedArtifactCapture state;
        capture_optional(
            state,
            [&] {
                if (available() < 4096)
                    throw ExportLimitError("Reading the resource inputs would exceed the memory still available");
                auto captured =
                    capture_resource_inputs(data->selected.resource_inputs, data->base.sha256(), limits.resource_files,
                                            reader_control, std::min(std::size_t{256 * 1024 * 1024}, available()));
                charge(captured.retained_bytes);
                evidence.capture = std::move(captured);
            },
            [&] { evidence.capture.reset(); });
        evidence.capture_problem = std::move(state.problem);
        evidence.capture_limited = state.limited;
        if (evidence.capture && data->resources.base.layout) {
            state = {};
            capture_optional(
                state,
                [&] {
                    if (available() < 4096)
                        throw ExportLimitError("Comparing the resource inputs would exceed the memory still available");
                    auto bounds = limits.resource_input_comparison;
                    bounds.retained_bytes = std::min(bounds.retained_bytes, available());
                    auto compared = compare_resource_inputs(evidence.capture->inputs, *data->resources.base.layout,
                                                            bounds, reader_control);
                    charge(compared.retained_bytes);
                    evidence.comparison = std::move(compared);
                },
                [&] { evidence.comparison.reset(); }, true);
            evidence.comparison_problem = std::move(state.problem);
            evidence.comparison_limited = state.limited || (evidence.comparison && evidence.comparison->limited);
        } else
            evidence.comparison_problem = "Read the RES inputs and PE resources before comparing them.";
    }
    data->retained = static_cast<std::size_t>(held);
    detail::task_progress(control, "linked-workbench-captured", 3, 3);
    return LinkedWorkbenchSource(std::move(data));
}
} // namespace diffzilla::diff
