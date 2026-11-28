#include "diff_link_file_symbol_masks.hpp"
#include "diff_link_mask_context.hpp"
#include "project_read_access.hpp"
#include "project_transaction.hpp"
#include "json.hpp"
#include <algorithm>
#include <map>
#include <set>
namespace diffzilla::diff
{
struct LinkedFileSymbolMasksData {
    LinkedFileSymbolMasksData(ProjectReadView m, LinkedSymbolMasks c, std::string p)
        : model(std::move(m)), coordinates(std::move(c)), provenance(std::move(p))
    {
    }
    ProjectReadView model;
    LinkedSymbolMasks coordinates;
    std::string provenance;
};
const LinkedSymbolMasks& LinkedFileSymbolMasks::locations(const ProjectReadView& model) const
{
    if (!detail::ProjectReadAccess::same_source(data_->model, model))
        throw ValidationError("Whole-file symbol masks are for a different mapping revision");
    return data_->coordinates;
}
const std::string& LinkedFileSymbolMasks::provenance_json() const noexcept { return data_->provenance; }
std::size_t LinkedFileSymbolMasks::retained_bytes() const noexcept
{
    return data_->coordinates.retained_bytes() + data_->provenance.size() + 4096;
}
namespace
{
using Json = nlohmann::json;
void need(bool ok, const char* message)
{
    if (!ok)
        throw ValidationError(std::string("Whole-file symbol masks: ") + message);
}
struct Work {
    const NativeTaskControl* control;
    std::uint64_t steps = 0;
    void step(std::uint64_t n = 1)
    {
        detail::task_checkpoint(control);
        if (n > 64000000 - steps)
            throw ExportLimitError("Whole-file anchor inspection budget exceeded");
        steps += n;
    }
    template <class T> const T* find(const ProjectRecords<T>& rows, std::string_view id)
    {
        step(rows.has_id_index() ? 1 : rows.size());
        if (rows.has_id_index())
            return rows.find_id(id);
        const auto at = std::ranges::find(rows, id, &T::id);
        return at == rows.end() ? nullptr : &*at;
    }
};
struct Candidate {
    std::optional<MaskAnchor> anchor;
    std::optional<MaskResolutionState> failure;
    bool ambiguous = false;
    void observe(const MaskAnchor& value)
    {
        if (anchor && *anchor != value)
            ambiguous = true;
        else
            anchor = value;
    }
    void unavailable(MaskResolutionState state)
    {
        if (state == MaskResolutionState::AmbiguousAnchor)
            ambiguous = true;
        else if (!failure || state == MaskResolutionState::CoordinateUnavailable)
            failure = state;
    }
    LinkedSymbolMaskLocation location(const DiffMask& mask, DiffMaskSide side, const PeImage& image) const
    {
        LinkedSymbolMaskLocation out;
        out.id = mask.id;
        out.side = side;
        if (ambiguous) {
            out.state = MaskResolutionState::AmbiguousAnchor;
            return out;
        }
        if (failure) {
            out.state = anchor ? MaskResolutionState::CoordinateUnavailable : *failure;
            return out;
        }
        if (!anchor)
            return out;
        need(anchor->space == "image:" + image.sha256(), "anchor belongs to another image");
        if (anchor->start < image.image_base() || anchor->start - image.image_base() >= image.image_size() ||
            (anchor->size && *anchor->size > image.image_size() - (anchor->start - image.image_base()))) {
            out.state = MaskResolutionState::CoordinateUnavailable;
            return out;
        }
        out.state = MaskResolutionState::Applied;
        out.rva = static_cast<std::uint32_t>(anchor->start - image.image_base());
        out.extent = anchor->size;
        return out;
    }
};
struct Request {
    DiffMask mask;
    Candidate target, base;
    bool direct = false;
};
} // namespace
LinkedFileSymbolMasks capture_linked_file_symbol_masks(const ProjectReadView& public_model,
                                                       const PeImage& public_original, const PeImage& public_linked,
                                                       LinkedFileSymbolMaskOptions options,
                                                       const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto model = public_model;
    need(model.structurally_validated() && model.image().sha256 == public_original.sha256() &&
             model.image().image_base == public_original.image_base() &&
             model.image().image_size == public_original.image_size(),
         "original mapping/image identity differs");
    need(!options.source || options.source->image().sha256() == public_linked.sha256(),
         "linked source belongs to another image");
    // What the masks keep grows with the linked source and images; only memory bounds it.
    const std::uint64_t source_bytes = options.source ? options.source->retained_bytes() : 0;
    const std::uint64_t needed = 2ull * public_original.bytes().size() + public_linked.bytes().size() +
                                 320ull * 1024 * 1024 + options.configuration.retained_bytes();
    if (source_bytes > UINT64_MAX - needed)
        throw ExportLimitError("Whole-file mask source and work budget exceeded");
    const auto original = public_original, linked = public_linked;
    Work work{control};
    std::size_t retained = 4096;
    const auto charge = [&](std::size_t bytes) {
        if (retained > 64 * 1024 * 1024 || bytes > 64 * 1024 * 1024 - retained)
            throw ExportLimitError("Whole-file anchor state budget exceeded");
        retained += bytes;
    };
    std::vector<ComparisonUnit> units;
    std::set<StableId, std::less<>> unit_ids;
    for (const auto& module : model.modules()) {
        work.step();
        bool explicit_unit = false;
        for (const auto& unit : model.comparison_units()) {
            work.step();
            if (unit.module_id != module.id)
                continue;
            charge(1024 + 4 * (unit.id.size() + unit.module_id.size() + unit.name.size() + unit.object_path.size() +
                               unit.translation_unit.size() + unit.source_view.size() + unit.provenance.size()));
            units.push_back(unit);
            explicit_unit = true;
        }
        if (!explicit_unit) {
            charge(1024 + 4 * (2 * module.id.size() + module.name.size() + module.object_path.size()));
            units.push_back({module.id, module.id, module.name, module.object_path, {}, {}, {}});
        }
    }
    std::ranges::sort(units, {}, &ComparisonUnit::id);
    for (const auto& unit : units) {
        charge(unit.id.size() * 4 + 512);
        unit_ids.insert(unit.id);
    }
    std::vector<Request> requests;
    bool need_units = false;
    for (const auto& mask : options.configuration.masks()) {
        work.step();
        if (mask.location != DiffMaskLocation::Symbol)
            continue;
        charge(2048 +
               4 * (mask.id.size() + mask.symbol.size() + mask.unit.size() + mask.note.size() + mask.patch.size()));
        Request request;
        request.mask = mask;
        if (mask.image_sha256 != original.sha256()) {
            requests.push_back(std::move(request));
            continue;
        }
        if (!mask.unit.empty() && !unit_ids.contains(mask.unit)) {
            request.target.unavailable(MaskResolutionState::OtherUnit);
            request.base.unavailable(MaskResolutionState::OtherUnit);
        } else {
            if (mask.side != DiffMaskSide::Base)
                if (const auto* symbol = work.find(model.symbols(), mask.symbol)) {
                    request.direct = true;
                    if (symbol->rva)
                        request.target.observe({symbol->id, "image:" + original.sha256(),
                                                std::uint64_t(original.image_base()) + symbol->rva->value,
                                                symbol->size});
                    else
                        request.target.unavailable(MaskResolutionState::CoordinateUnavailable);
                }
            if (mask.side != DiffMaskSide::Base && !request.direct &&
                !work.find(model.fold_members(), mask.symbol) && !work.find(model.fold_emissions(), mask.symbol))
                request.target.unavailable(MaskResolutionState::MissingAnchor);
            need_units |= mask.side != DiffMaskSide::Target || !request.direct;
        }
        requests.push_back(std::move(request));
    }
    detail::task_progress(control, "whole-file-mask-inputs-sealed", 0, units.size());
    Json input_rows = Json::array();
    if (options.source)
        for (const auto& placement : options.source->evidence().objects) {
            work.step();
            const auto& input = placement.input;
            Json row = {{"id", input.id},
                        {"unit", input.comparison_unit},
                        {"object_sha256", input.object.sha256()},
                        {"map_object", input.map_object},
                        {"map_lines", input.map_lines},
                        {"archive_sha256", input.archive ? Json(input.archive->sha256) : Json(nullptr)},
                        {"archive_member", input.archive ? Json(input.archive->member_identity) : Json(nullptr)}};
            charge(row.dump().size() * 2 + 512);
            input_rows.push_back(std::move(row));
        }
    std::string type_selection_digest = options.type_servers ? options.type_servers->digest() : std::string{};
    Json unit_rows = Json::array();
    if (need_units) {
        const auto routes = project_replica_routes(model, original, control);
        const auto grouped = model.required_features().contains("grouped-section-names")
                                 ? std::optional{grouped_section_names(model, {}, control)}
                                 : std::nullopt;
        Listing listing(model, &original);
        UnitTypeServers::Files defaults;
        if (!options.type_servers)
            for (const auto& unit : units) {
                work.step();
                if (const auto file = configured_type_pdb_path(model, unit.id))
                    defaults.emplace(unit.id, *file);
            }
        const auto types = options.type_servers.value_or(capture_unit_type_servers(defaults, control));
        if (options.type_snapshot && options.type_snapshot->selections().digest() != types.digest())
            throw ValidationError("PDB mask selections changed. Refresh the build inputs");
        for (const auto& [id, file] : types.files()) {
            work.step();
            need(unit_ids.contains(id), "Use object IDs for PDB selections");
        }
        type_selection_digest = types.digest();
        UnitTypeServerInputs type_inputs(types);
        constexpr std::uint64_t type_allowance = 512ull * 1024 * 1024;
        const auto previous = static_cast<std::size_t>(512ull * 1024 * 1024 - type_allowance);
        for (const auto& unit : units) {
            work.step();
            if (std::ranges::none_of(requests, [&](const auto& request) {
                    return request.mask.image_sha256 == original.sha256() &&
                           (request.mask.unit.empty() || request.mask.unit == unit.id);
                }))
                continue;
            std::set<StableId, std::less<>> definitions;
            const auto selectors = project_definition_selectors(model, unit, routes.get(),
                                                                comparison_unit_owns_layout(model, unit), control);
            for (const auto& id : selectors) {
                work.step();
                definitions.insert(id);
                if (const auto* emission = work.find(model.fold_emissions(), id)) {
                    definitions.insert(emission->member_id);
                    if (const auto* member = work.find(model.fold_members(), emission->member_id))
                        if (const auto* group = work.find(model.fold_groups(), member->group_id))
                            definitions.insert(group->body_symbol_id);
                }
            }
            std::vector<std::size_t> active;
            for (std::size_t i = 0; i < requests.size(); ++i) {
                work.step();
                const auto& mask = requests[i].mask;
                if (mask.image_sha256 != original.sha256() || (!mask.unit.empty() && mask.unit != unit.id))
                    continue;
                if (!mask.unit.empty() || definitions.contains(mask.symbol))
                    active.push_back(i);
            }
            if (active.empty())
                continue;
            Json row = {{"unit", unit.id},          {"input_id", nullptr},
                        {"object_sha256", nullptr}, {"comparison_identity", nullptr},
                        {"pdb_sha256", nullptr},    {"diagnostics", Json::array()}};
            const auto input = options.source ? options.source->input(unit.id) : std::nullopt;
            std::optional<Object> prototype;
            std::string failure;
            const bool base_needed =
                std::ranges::any_of(active, [&](auto i) { return requests[i].mask.side != DiffMaskSide::Target; });
            if (input && base_needed) {
                const auto& raw = options.source->evidence().objects[*input].input;
                row["input_id"] = raw.id;
                row["object_sha256"] = raw.object.sha256();
                row["map_object"] = raw.map_object;
                row["map_lines"] = raw.map_lines;
                row["archive_sha256"] = raw.archive ? Json(raw.archive->sha256) : Json(nullptr);
                row["archive_member"] = raw.archive ? Json(raw.archive->member_identity) : Json(nullptr);
                UnitTypeServerCapture capture;
                try {
                    prototype = options.type_snapshot
                                    ? options.type_snapshot->apply(raw.object, unit.id, previous, capture, control)
                                    : type_inputs.apply(raw.object, unit.id, previous, capture, control);
                } catch (const ExportLimitError&) {
                    throw;
                } catch (const ValidationError& e) {
                    failure = e.what();
                    row["diagnostics"].push_back(failure);
                }
                if (!capture.pdb_sha256.empty())
                    row["pdb_sha256"] = capture.pdb_sha256;
                if (prototype)
                    row["comparison_identity"] = prototype->comparison_identity();
            }
            std::shared_ptr<const LinkedMaskContextData> context;
            if (input && prototype)
                context = LinkedMaskContextAccess::retain(
                    capture_linked_mask_context(model, original, *options.source, input, unit.id, options.configuration,
                                                &*prototype, options.original_limits, control));
            for (const auto index : active) {
                work.step();
                auto& request = requests[index];
                const auto& mask = request.mask;
                if (mask.side != DiffMaskSide::Base && !request.direct) {
                    if (!definitions.contains(mask.symbol))
                        request.target.unavailable(MaskResolutionState::OutsideScope);
                    else {
                        bool found = false;
                        for (const auto& selector : selectors) {
                            work.step();
                            bool relevant = selector == mask.symbol;
                            if (const auto* emission = work.find(model.fold_emissions(), selector))
                                relevant |= emission->member_id == mask.symbol;
                            if (!relevant)
                                continue;
                            try {
                                const auto target = project_symbol_input(
                                    model, original, listing, selector, {}, control, true, unit.id,
                                    options.original_limits, nullptr, routes.get(), grouped ? &*grouped : nullptr);
                                const auto extent = stated_extent(target.extent_source)
                                                        ? std::optional{target.size}
                                                        : std::optional<std::uint64_t>{};
                                request.target.observe(
                                    {mask.symbol, "image:" + original.sha256(), target.address, extent});
                                found = true;
                            } catch (const ExportLimitError&) {
                                throw;
                            } catch (const ValidationError&) {
                                request.target.unavailable(MaskResolutionState::CoordinateUnavailable);
                            }
                        }
                        if (!found)
                            request.target.unavailable(MaskResolutionState::CoordinateUnavailable);
                    }
                }
                if (mask.side == DiffMaskSide::Target)
                    continue;
                if (!context) {
                    request.base.unavailable(MaskResolutionState::CoordinateUnavailable);
                    continue;
                }
                bool found = false;
                for (const auto& anchor : context->base) {
                    work.step();
                    if (anchor.id == mask.symbol) {
                        request.base.observe(anchor);
                        found = true;
                    }
                }
                if (const auto at = context->base_failures.find(mask.symbol); at != context->base_failures.end())
                    request.base.unavailable(at->second);
                else if (!found)
                    request.base.unavailable(MaskResolutionState::MissingAnchor);
            }
            charge(row.dump().size() * 2 + 512);
            unit_rows.push_back(std::move(row));
            detail::task_progress(control, "whole-file-mask-unit", unit_rows.size(), units.size());
        }
    }
    std::vector<DiffMask> decisions;
    std::vector<LinkedSymbolMaskLocation> locations;
    Json point_rows = Json::array();
    for (const auto& request : requests) {
        work.step();
        decisions.push_back(request.mask);
        for (const auto side : {DiffMaskSide::Target, DiffMaskSide::Base}) {
            const auto point = (side == DiffMaskSide::Target ? request.target : request.base)
                                   .location(request.mask, side, side == DiffMaskSide::Target ? original : linked);
            locations.push_back(point);
            point_rows.push_back({{"id", point.id},
                                  {"side", diff_mask_side_name(point.side)},
                                  {"state", mask_resolution_state_name(point.state)},
                                  {"anchor_rva", point.rva ? Json(*point.rva) : Json(nullptr)},
                                  {"anchor_extent", point.extent ? Json(*point.extent) : Json(nullptr)}});
        }
    }
    Json provenance = {
        {"schema", "diffzilla.linked-symbol-mask-source"},
        {"schema_version", 1},
        {"resolution_rule", "unique-physical-anchor-per-side-v1"},
        {"project_id", model.id()},
        {"project_digest", model.digest()},
        {"mapping_digest", model.mapping_digest()},
        {"mask_configuration_digest", options.configuration.digest()},
        {"original_sha256", original.sha256()},
        {"linked_sha256", linked.sha256()},
        {"map_sha256", options.source ? Json(options.source->evidence().map.sha256()) : Json(nullptr)},
        {"unbound_inputs", options.source ? Json(options.source->unbound_inputs()) : Json(nullptr)},
        {"inputs", std::move(input_rows)},
        {"type_selection_digest", type_selection_digest.empty() ? Json(nullptr) : Json(type_selection_digest)},
        {"units", std::move(unit_rows)},
        {"locations", std::move(point_rows)}};
    const auto encoded = provenance.dump();
    if (encoded.size() > 32 * 1024 * 1024)
        throw ExportLimitError("Whole-file mask provenance exceeds 32 MiB");
    auto captured = capture_linked_symbol_masks(original, linked, decisions, locations, sha256(encoded),
                                                options.configuration.mask_policy(), 64 * 1024 * 1024, control);
    return LinkedFileSymbolMasks(std::make_shared<LinkedFileSymbolMasksData>(model, std::move(captured), encoded));
}
} // namespace diffzilla::diff
