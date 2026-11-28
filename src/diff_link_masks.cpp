#include "diff_link_mask_context.hpp"
#include <algorithm>
namespace diffzilla::diff
{
namespace
{
void need(bool value, const char* message)
{
    if (!value)
        throw ValidationError(std::string("Linked mask anchors: ") + message);
}
template <class T> const T* find(const ProjectRecords<T>& rows, std::string_view id)
{
    if (rows.has_id_index())
        return rows.find_id(id);
    const auto at = std::ranges::find(rows, id, &T::id);
    return at == rows.end() ? nullptr : &*at;
}
std::optional<std::uint64_t> extent(const SymbolInput& input)
{
    return stated_extent(input.extent_source) ? std::optional{input.size} : std::nullopt;
}
} // namespace
std::size_t LinkedMaskContext::retained_bytes() const noexcept { return data_->retained; }
LinkedMaskContext capture_linked_mask_context(const ProjectReadView& public_model, const PeImage& public_original,
                                              const LinkedProjectSource& public_source,
                                              std::optional<std::size_t> input, std::string_view public_unit,
                                              const DiffConfiguration& public_masks, const Object* public_prototype,
                                              ProjectCaptureLimits limits, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto model = public_model;
    const auto source = public_source;
    const auto masks = public_masks;
    const std::string unit(public_unit);
    const auto prototype = public_prototype ? std::optional<Object>{*public_prototype} : std::nullopt;
    need(model.structurally_validated() && model.image().sha256 == public_original.sha256() &&
             model.image().image_base == public_original.image_base() &&
             model.image().image_size == public_original.image_size(),
         "original mapping/image identity differs");
    need(!input || *input < source.evidence().objects.size(), "input index is out of range");
    need(!prototype || input.has_value(), "Read the linked input before using its type prototype");
    need(limits.initialized_bytes <= ProjectCaptureLimits::maximum_bytes &&
             limits.reference_fields <= ProjectCaptureLimits::maximum_fields,
         "invalid original input limits");
    const auto* raw = input ? &source.evidence().objects[*input].input : nullptr;
    need(!raw || raw->comparison_unit.empty() || raw->comparison_unit == unit, "input belongs to another unit");
    const auto object = raw ? std::optional<Object>{prototype.value_or(raw->object)} : std::nullopt;
    need(!object || object->sha256() == raw->object.sha256(), "type prototype and raw input differ");
    const auto definition = resolve_comparison_unit(model, unit);
    need(definition.id == unit, "Use the comparison object ID from the mapping");
    // Bound the additional retained anchor inventory and simultaneous temporary
    // captures together with their immutable source before copying the image.
    // The source was admitted when it was captured; the anchors and captures only have to fit in memory.
    const auto extra =
        320ull * 1024 * 1024 + 2ull * public_original.bytes().size() + (object ? object->retained_bytes() : 0);
    need(source.retained_bytes() <= SIZE_MAX - extra, "component memory limit exceeded");
    const auto original = public_original;
    auto out = std::make_shared<LinkedMaskContextData>();
    out->original_hash = original.sha256();
    out->linked_hash = source.image().sha256();
    out->unit = unit;
    out->configuration = masks;
    out->model = model;
    out->retained = 4096 + masks.retained_bytes();
    const auto charge = [&](std::size_t n) {
        need(out->retained <= 64 * 1024 * 1024 && n <= 64 * 1024 * 1024 - out->retained,
             "anchor retention limit exceeded");
        out->retained += n;
    };
    charge(0);
    std::map<StableId, std::pair<bool, bool>> requested;
    for (const auto& mask : masks.masks()) {
        detail::task_checkpoint(control);
        if (mask.location != DiffMaskLocation::Symbol || mask.image_sha256 != original.sha256() ||
            (!mask.unit.empty() && mask.unit != unit))
            continue;
        if (!requested.contains(mask.symbol))
            charge(mask.symbol.size() * 4 + 512);
        auto& sides = requested[mask.symbol];
        sides.first |= mask.side != DiffMaskSide::Base;
        sides.second |= mask.side != DiffMaskSide::Target;
    }
    bool want_base = false, want_projection = false;
    for (const auto& [id, sides] : requested) {
        want_base |= sides.second;
        if (!sides.first)
            continue;
        if (const auto* symbol = find(model.symbols(), id)) {
            if (symbol->rva)
                out->target.push_back({id, "image:" + original.sha256(),
                                       std::uint64_t(original.image_base()) + symbol->rva->value, symbol->size});
            else
                out->target_failures[id] = MaskResolutionState::CoordinateUnavailable;
        } else {
            want_projection = true;
            if (find(model.fold_members(), id) || find(model.fold_emissions(), id))
                out->target_failures[id] = MaskResolutionState::OutsideScope;
        }
    }
    detail::task_progress(control, "linked-mask-inputs-sealed", 0, requested.size());
    if (want_base && !object) {
        for (const auto& [id, sides] : requested)
            if (sides.second)
                out->base_failures[id] = MaskResolutionState::CoordinateUnavailable;
        want_base = false;
    }
    if (!want_base && !want_projection)
        return LinkedMaskContext(std::move(out));
    const auto routes = project_replica_routes(model, original, control);
    const auto grouped = model.required_features().contains("grouped-section-names")
                             ? std::optional{grouped_section_names(model, {}, control)}
                             : std::nullopt;
    const auto selectors = project_definition_selectors(model, definition, routes.get(),
                                                        comparison_unit_owns_layout(model, definition), control);
    Listing listing(model, &original);
    std::map<std::size_t, StableId> claims;
    std::map<StableId, std::vector<StableId>> occurrences;
    bool inventory_complete = true;
    std::uint64_t work = 0;
    for (const auto& selector : selectors) {
        detail::task_checkpoint(control);
        std::optional<SymbolInput> target;
        try {
            target = project_symbol_input(model, original, listing, selector, {}, control, true, unit, limits, nullptr,
                                          routes.get(), grouped ? &*grouped : nullptr);
        } catch (const ValidationError&) {
            const auto* emission = find(model.fold_emissions(), selector);
            for (const auto* id : {&selector, emission ? &emission->member_id : &selector})
                if (const auto at = requested.find(*id);
                    at != requested.end() && at->second.first && !find(model.symbols(), *id))
                    out->target_failures[*id] = MaskResolutionState::CoordinateUnavailable;
            // An uncaptured definition could claim another pairing. Do not
            // silently publish secondary base anchors from a partial inventory.
            inventory_complete = false;
            continue;
        }
        std::vector<StableId> ids;
        for (const auto* id : {&target->native_symbol, &target->native_member, &target->native_emission})
            if (!id->empty() && std::ranges::find(ids, *id) == ids.end())
                ids.push_back(*id);
        bool capture_base = false;
        for (const auto& id : ids) {
            const auto at = requested.find(id);
            if (at == requested.end())
                continue;
            capture_base |= at->second.second;
            if (at->second.first && !find(model.symbols(), id)) {
                charge(id.size() + 256);
                out->target.push_back({id, "image:" + original.sha256(), target->address, extent(*target)});
                out->target_failures.erase(id);
            }
        }
        if (!want_base)
            continue;
        const auto cost = std::uint64_t(object->symbols().size()) + 256;
        need(cost <= 128000000 - work, "pairing inventory work limit exceeded");
        work += cost;
        std::optional<SymbolPair> pair;
        try {
            pair = select_base_pair(*object, model, *target, {}, control);
        } catch (const MissingRebuiltDefinition&) {
            continue;
        } catch (const ValidationError&) {
            inventory_complete = false;
            continue;
        }
        charge(selector.size() * 3 + object->symbols()[pair->index].name.size() + 512);
        out->paired_names[selector] = object->symbols()[pair->index].name;
        bool required = true;
        if (const auto* emission = find(model.fold_emissions(), selector))
            required = emission->required;
        if (const auto* symbol = find(model.symbols(), selector))
            if (project_definition_view_owner(model, original, *symbol, control))
                required = false;
        for (const auto& ignored : model.diff_configuration().ignored())
            if (ignored.unit == unit && ignored.target == pair_id(*target))
                required = false;
        if (required) {
            const auto [at, unique] = claims.emplace(pair->index, selector);
            if (!unique) {
                out->conflicting_selections.insert(at->second);
                out->conflicting_selections.insert(selector);
            }
        }
        if (!capture_base)
            continue;
        for (const auto& id : ids)
            if (const auto at = requested.find(id); at != requested.end() && at->second.second) {
                charge(id.size() + selector.size() + 256);
                occurrences[id].push_back(selector);
            }
        std::optional<LinkedSymbolCapture> base;
        try {
            base = source.read_symbol(*input, pair->index, &*object, control);
        } catch (const ValidationError&) {
        }
        for (const auto& id : ids)
            if (const auto at = requested.find(id); at != requested.end() && at->second.second) {
                charge(id.size() + 256);
                if (base && base->payload_available && base->rva)
                    out->base.push_back(
                        {id, "image:" + source.image().sha256(), base->input.address, extent(base->input)});
                else
                    out->base_failures[id] = MaskResolutionState::CoordinateUnavailable;
            }
        detail::task_progress(control, "linked-mask-definition", out->paired_names.size(), selectors.size());
    }
    for (const auto& [id, sides] : requested) {
        if (!sides.second)
            continue;
        const auto at = occurrences.find(id);
        if (at != occurrences.end() && std::ranges::any_of(at->second, [&](const auto& selected) {
                return out->conflicting_selections.contains(selected);
            }))
            out->base_failures[id] = MaskResolutionState::AmbiguousAnchor;
        else if (!inventory_complete)
            out->base_failures[id] = MaskResolutionState::CoordinateUnavailable;
    }
    std::erase_if(out->base, [&](const auto& anchor) { return out->base_failures.contains(anchor.id); });
    detail::task_checkpoint(control);
    return LinkedMaskContext(std::move(out));
}
} // namespace diffzilla::diff
