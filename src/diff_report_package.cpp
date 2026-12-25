#include "diff_repeated_bases.hpp"
#include "diff_incomplete_cause.hpp"
#include "diff_report_package.hpp"
#include "diff_mask_support.hpp"
#include "diff_report_records.hpp"
#include "diff_storage_ranges.hpp"
#include "diff_type_evidence_json.hpp"
#include "input_path.hpp"
#include "diff_report_mask_registry.hpp"
#include "diffzilla/diff_literals.hpp"
#include "project_transaction.hpp"
#include "diff_report_weak.hpp"
#include "diff_project_weak.hpp"
#include "diff_package_replicated.hpp"
#include "diff_numbered_links.hpp"
#include "format_constants.hpp"
#include <set>
#include <sstream>
#include <unordered_map>

namespace diffzilla::diff
{
namespace
{
using namespace report_detail;
std::filesystem::path path(std::string_view s)
{
    return std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(s.data()), s.size()));
}
std::string utf8(const std::filesystem::path& p)
{
    const auto s = p.generic_u8string();
    return {reinterpret_cast<const char*>(s.data()), s.size()};
}
bool anchor(const PackageSymbol& symbol)
{
    return !symbol.canonical_contribution.empty() &&
           symbol.canonical_symbol == "anchor:" + symbol.canonical_contribution &&
           symbol.name == stored_format::anchor_prefix + symbol.canonical_contribution;
}
struct Builder : Capture {
    const Package& package;
    DiffConfiguration mask_configuration;
    MaskRegistry mask_registry;
    std::string object_domain;
    std::set<StableId, std::less<>> known_mask_anchors;
    ProjectMaskBinding bind(Entry& entry, CompareOptions& opts, const ComparisonUnit& unit,
                            const PackageSymbol* selected, const SymbolInput* target, const Object* object,
                            std::optional<std::size_t> index, const SymbolInput* base)
    {
        MaskScope left, right;
        left.original_image_sha256 = right.original_image_sha256 = image_hash;
        left.unit = right.unit = unit.id;
        left.side = DiffMaskSide::Target;
        right.side = DiffMaskSide::Base;
        left.space = "image:" + image_hash;
        right.space = "missing-rebuilt-input";
        left.policy = right.policy = mask_configuration.mask_policy();
        left.policy.enabled = right.policy.enabled = mask_registry.enabled();
        ProjectMaskBinding binding;
        binding.enabled = mask_registry.enabled();
        binding.configured_enabled = mask_configuration.mask_policy().enabled;
        binding.configuration_digest = mask_configuration.digest();
        binding.decisions.assign(mask_configuration.masks().begin(), mask_configuration.masks().end());
        if (target) {
            if (target->address < image_base || target->address - image_base > UINT32_MAX ||
                target->size > (std::uint64_t{1} << 32) - (target->address - image_base))
                throw ValidationError("Package mask target geometry is outside RVA space");
            left.begin = target->address;
            left.size = target->size;
            left.rva = target->address - image_base;
            left.initialized_size =
                target->storage == Storage::Bss ? 0 : std::min<std::uint64_t>(target->bytes.size(), target->size);
            if (original_image && target->storage != Storage::Bss && left.size == left.initialized_size)
                left.file_offset = original_image->file_offset(Rva{static_cast<std::uint32_t>(*left.rva)}, left.size);
        }
        if (base) {
            if (!object || !index || *index >= object->symbols().size())
                throw ValidationError("Package mask rebuilt selection is unavailable");
            const auto& symbol = object->symbols()[*index];
            right.begin = symbol.location == Location::Common ? 0 : symbol.value;
            right.size = base->size;
            right.initialized_size =
                base->storage == Storage::Bss ? 0 : std::min<std::uint64_t>(base->bytes.size(), base->size);
            binding.base_input_sha256 = object->sha256();
            if (symbol.section) {
                const auto& section = object->sections()[*symbol.section];
                if (right.begin > section.size || base->size > section.size - right.begin)
                    throw ValidationError("Package mask rebuilt input disagrees with selected definition");
                right.space = "coff:" + object->sha256() + ":section:" + std::to_string(*symbol.section);
                if (object->sections_in_file() && base->storage != Storage::Bss && right.size == right.initialized_size)
                    right.file_offset = std::uint64_t(section.raw_offset) + right.begin;
            } else {
                if (symbol.location != Location::Common || base->storage != Storage::Bss || base->size != symbol.value)
                    throw ValidationError("Package mask common definition has invalid geometry");
                right.space = "coff:" + object->sha256() + ":common:" + std::to_string(symbol.raw_index);
            }
        }
        // A package transports selected canonical, member and emission identities.
        // It supplies no authority to pair another symbol by name or proximity.
        if (selected)
            for (const auto* id : {&selected->canonical_symbol, &selected->member, &selected->emission}) {
                if (id->empty())
                    continue;
                const auto anchor = [&](MaskScope& scope, const SymbolInput* input) {
                    if (!input)
                        return;
                    const bool known = stated_extent(input->extent_source);
                    scope.anchors.push_back(
                        {*id, scope.space, scope.begin, known ? std::optional{input->size} : std::nullopt});
                };
                anchor(left, target);
                anchor(right, base);
            }
        binding.target_file_offsets = left.file_offset.has_value();
        binding.base_file_offsets = right.file_offset.has_value();
        binding.base_file_offset = right.file_offset;
        binding.target = mask_detail::resolve_supported_masks(binding.decisions, left, control);
        binding.base = mask_detail::resolve_supported_masks(binding.decisions, right, control);
        // A known different captured identity is outside this selected scope;
        // a dangling ID is missing evidence. Neither creates an inferred pair.
        for (auto* resolution : {&binding.target, &binding.base})
            for (std::size_t i = 0; i < resolution->findings.size(); ++i)
                if (resolution->findings[i].state == MaskResolutionState::MissingAnchor &&
                    known_mask_anchors.contains(binding.decisions[i].symbol))
                    resolution->findings[i].state = MaskResolutionState::OutsideScope;
        if (!target)
            mask_detail::missing_input(binding.target);
        if (!base)
            mask_detail::missing_input(binding.base);
        auto prepared = opts;
        prepared.target_masks.clear();
        prepared.base_masks.clear();
        prepared.mask_settings_resolved = true;
        for (const auto& a : binding.target.applied)
            prepared.target_masks.push_back(a.span);
        for (const auto& a : binding.base.applied)
            prepared.base_masks.push_back(a.span);
        const auto space = object && index ? object_domain + ":" +
                                                 (object->symbols()[*index].section
                                                      ? std::to_string(*object->symbols()[*index].section)
                                                      : "common:" + std::to_string(object->symbols()[*index].raw_index))
                                           : std::string{};
        // read_base may decorate an exact package object's address for code
        // comparison. Physical rebuilt coverage always uses its COFF coordinate.
        SymbolInput base_coordinates;
        base_coordinates.address = right.begin;
        mask_registry.observe(binding, entry.sample, target, base ? &base_coordinates : nullptr, space);
        opts = std::move(prepared);
        return binding;
    }
    void missing(Entry& entry, const ComparisonUnit& unit, const PackageSymbol& selected, const SymbolInput& target,
                 const Object* object)
    {
        if (!mask_registry.configured())
            return;
        auto opts = comparison;
        auto binding = bind(entry, opts, unit, &selected, &target, object, {}, nullptr);
        unknown_mask_usefulness(binding);
        entry.value["mask_binding"] = mask_binding_json(binding, false, true);
        unavailable_mask_sample(entry, opts, &target, nullptr);
    }
    Builder(const Package& p, const PeImage* image, const NativeTaskControl* control,
            const ProjectReportOptions& options, DiffConfiguration masks)
        : Capture(p.identity().image_sha256, p.identity().image_base, image, control), package(p),
          mask_configuration(std::move(masks)),
          mask_registry(mask_configuration, p.identity().image_sha256, options.masks)
    {
        comparison.padding=options.padding.value_or(PaddingPolicy::Ignore);
        show_padding=options.show_padding;
        comparison.toolchain = package.identity().compiler;
        comparison.row_limit = options.row_limit;
        comparison.instruction_limit = options.instruction_limit;
        comparison.alignment_cells = options.alignment_cells;
        if (options.row_limit > 100000)
            throw ValidationError("Report row limit exceeds 100000");
        std::set<std::string_view, std::less<>> requested;
        for (const auto& mask : mask_configuration.masks())
            if (mask.location == DiffMaskLocation::Symbol)
                requested.insert(mask.symbol);
        if (!requested.empty())
            for (const auto& symbol : package.symbols()) {
                detail::task_checkpoint(control);
                for (const auto* id : {&symbol.canonical_symbol, &symbol.member, &symbol.emission})
                    if (!id->empty() && requested.contains(*id))
                        known_mask_anchors.insert(*id);
            }
    }
    // A member the carried policy leaves out, as the unit report shows it (Model D, D15 and D25).
    void omitted(const ComparisonUnit& unit, const ReplicaOmission& o)
    {
        detail::task_checkpoint(control);
        const auto symbol = o.reference ? StableId{} : o.entity;
        auto e = initial(unit, "omitted:" + o.entity, symbol, o.name, o.section, symbol,
                         o.code ? ReportKind::Code : ReportKind::Data);
        e.sample.state = ReportState::Omitted;
        e.sample.analysis_complete = e.sample.extent_confirmed = e.sample.placement_matches = true;
        e.sample.target_bytes = o.size;
        const auto va = std::uint64_t(image_base) + o.start.value;
        if (o.size) e.sample.target_ranges = {{va, o.size}};
        const auto offset = original_image && o.size ? original_image->file_offset(o.start, o.size) : std::nullopt;
        e.value.update({{"source_module_id", o.module},
                        {"omitted", true},
                        {"replicated_role", o.role},
                        {"reference_id", o.reference ? Json(o.entity) : Json(nullptr)},
                        {"target_va", va},
                        {"target_rva", o.start.value},
                        {"file_offset", offset ? Json(*offset) : Json(nullptr)},
                        {"target_bytes", o.size},
                        {"base_bytes", 0},
                        {"reason", o.reason},
                        {"annotations", Json::array({o.reason})}});
        append(std::move(e));
    }
    std::optional<std::size_t> definition(const ComparisonUnit& unit, const PackageSymbol& symbol,
                                          const Object* rebuilt, std::optional<std::size_t> link = {},
                                          const std::set<std::size_t>* placed_elsewhere = nullptr)
    {
        detail::task_checkpoint(control);
        if (mask_registry.configured())
            mask_registry.admit(control);
        const auto& raw = package.object(unit.id).symbols()[symbol.object_index];
        const auto info = package.symbol_info(symbol);
        const auto selector = symbol.emission.empty() ? symbol.canonical_symbol : symbol.emission;
        auto e = initial(unit, "definition:" + selector, symbol.canonical_symbol, symbol.name, info.section, info.owner,
                         raw.function() ? ReportKind::Code : ReportKind::Data);
        e.value["package_symbol_id"] = symbol.id;
        e.value["member_id"] = symbol.member;
        e.value["emission_id"] = symbol.emission;
        e.value["source_module_id"] = info.source_module;
        if (!info.required)
            e.sample.disposition = ReportDisposition::Optional;
        else if (info.view_only)
            e.sample.disposition = ReportDisposition::View;
        if (symbol.rva && symbol.size) {
            e.sample.target_bytes = *symbol.size;
            e.sample.target_ranges = {{std::uint64_t(image_base) + *symbol.rva, *symbol.size}};
        }
        std::optional<std::size_t> paired;
        std::optional<Entry> full_allocation;
        std::optional<std::uint64_t> base_size;
        const auto scope_begin = entries.size();
        const bool previous_padding = padding_active;
        try {
            auto target = package.input(symbol, control);
            e.sample.target_bytes = target.size;
            e.sample.target_ranges.clear();
            if (target.size)
                e.sample.target_ranges = {{target.address, target.size}};
            full_allocation.emplace(e);
            e.value["target_geometry_verified"] = false;
            if (original_image) {
                const auto rva = target.address - image_base;
                if (rva > original_image->image_size() ||
                    target.size > std::uint64_t(original_image->image_size()) - rva)
                    throw ValidationError("Package target extent exceeds the original image");
                if (target.storage == Storage::Bss && !package.identity().post_link_patches) {
                    bool reserved = false;
                    for (const auto& section : original_image->sections()) {
                        const auto begin = std::uint64_t(section.rva),
                                   end = begin + std::max(section.virtual_size, section.raw_size);
                        if (rva >= begin + section.raw_size && rva <= end && target.size <= end - rva) {
                            reserved = true;
                            break;
                        }
                    }
                    if (!reserved)
                        throw ValidationError("Package BSS geometry disagrees with original unbacked storage");
                } else if (!package.identity().post_link_patches && target.storage != Storage::Bss &&
                           original_image->read(Rva{static_cast<std::uint32_t>(rva)},
                                                static_cast<std::size_t>(target.size)) != target.bytes)
                    throw ValidationError("Package target bytes disagree with the original image");
                if (!package.identity().post_link_patches)
                    capture_real_literal_values(target, *original_image, control);
                e.value["target_geometry_verified"] = true;
                e.value["target_bytes_verified"] = target.storage == Storage::Bss ? Json(nullptr)
                    : Json(!package.identity().post_link_patches);
            } else
                e.value["target_bytes_verified"] = target.storage == Storage::Bss ? Json(nullptr) : Json(false);
            if (!rebuilt) {
                e.value["diagnostics"].push_back(std::string(incomplete_text::object_unavailable));
                missing(e, unit, symbol, target, nullptr);
                append(std::move(e));
                return {};
            }
            SymbolPair pair;
            try {
                pair = link ? SymbolPair{*link, PairingRule::Link} : package.select_base_pair(symbol, *rebuilt, {}, control);
                // A slot place pairs that rebuilt initializer with another one of the original's (B45, B50).
                if (!link && placed_elsewhere && pair.rule == PairingRule::Exact && placed_elsewhere->contains(pair.index)) {
                    e.value["name_refused"] = {{"base_name", rebuilt->symbols()[pair.index].name},
                                               {"base_symbol_index", pair.index}};
                    throw MissingRebuiltDefinition("Nothing refers to this compiler-numbered symbol in a way that says which rebuilt one it is");
                }
            } catch (const MissingRebuiltDefinition& error) {
                e.sample.state = ReportState::TargetOnly;
                e.sample.analysis_complete = target.diagnostics.empty();
                e.sample.extent_confirmed = stated_extent(target.extent_source);
                e.sample.placement_matches = true;
                e.sample.strict_percent = e.sample.code_only_percent = 0;
                e.value["target_va"] = target.address;
                e.value["target_rva"] = target.address - image_base;
                e.value["diagnostics"].push_back(error.what());
                missing(e, unit, symbol, target, rebuilt);
                append(std::move(e));
                return {};
            }
            paired = pair.index;
            auto base = package.read_base(symbol, *rebuilt, pair.index, control);
            package.apply_compiler_rules(symbol, target, base, *rebuilt, pair.index, original_image, control);
            base_size = base.size;
            auto opts = comparison;
            std::optional<ProjectMaskBinding> binding;
            if (mask_registry.configured())
                binding = bind(e, opts, unit, &symbol, &target, rebuilt, pair.index, &base);
            e.value["pairing_rule"] = pairing_rule_label(pair.rule);
            e.value["base_symbol_index"] = pair.index;
            const auto scopes = DataRecordPair::capture(target, base, package.identity().compiler, control);
            if (scopes) {
                const auto result = compare_data_record_pair(*scopes, opts, control);
                if (binding) {
                    binding->usefulness = assess_project_masks(*binding, result.allocation, control);
                    e.value["mask_binding"] = mask_binding_json(*binding, false, true);
                }
                record_scopes(*this, unit, e, result, rebuilt->symbols()[pair.index], opts, object_domain);
            } else {
                const auto result = storage_detail::compare_with_target_layout(target, base, opts, control);
                if (binding) {
                    binding->usefulness = assess_project_masks(*binding, result, control);
                    e.value["mask_binding"] = mask_binding_json(*binding, false, true);
                }
                if (result.data_statistics)
                    e.sample.kind = ReportKind::Data;
                measured(e, target, base, result);
                coff_tail_geometry(e, rebuilt->symbols()[pair.index], object_domain,
                                   rebuilt->symbols()[pair.index].value);
                if (!result.data_statistics)
                    owned_ranges(unit, target, base, e, &opts);
            }
        } catch (const ValidationError& error) {
            discard_after(scope_begin);
            padding_active = previous_padding;
            if (full_allocation)
                e = std::move(*full_allocation);
            mask_registry.unavailable(unit.id);
            e.sample.state = ReportState::Incomplete;
            e.sample.analysis_complete = e.sample.extent_confirmed = e.sample.placement_matches = false;
            if (base_size) {
                e.sample.base_bytes = *base_size;
                e.value["base_bytes"] = *base_size;
                if (e.sample.kind == ReportKind::Data && *base_size > e.sample.target_bytes) {
                    e.sample.base_only_ranges = {{e.sample.target_bytes, *base_size - e.sample.target_bytes}};
                    e.sample.target_strict_percent = e.sample.target_code_only_percent = 0;
                    coff_tail_geometry(e, rebuilt->symbols()[*paired], object_domain,
                                       rebuilt->symbols()[*paired].value);
                }
            }
            e.value["data_scope"] = "unavailable";
            e.value["comparison_available"] = false;
            e.value["diagnostics"].push_back(error.what());
        }
        append(std::move(e));
        return paired;
    }
};
} // namespace
ProjectReport package_report(const Package& public_package, ProjectReportOptions options, const PeImage* public_image,
                             const NativeTaskControl* control, const DiffConfiguration* public_masks)
{
    if (options.linked_source || options.mask_configuration)
        throw ValidationError("Package reports do not accept linked image sources or project mask configurations");
    const auto captured_image = public_image ? std::optional<PeImage>{*public_image} : std::nullopt;
    const auto image = captured_image ? &*captured_image : nullptr;
    const auto masks = public_masks ? *public_masks : DiffConfiguration{};
    if (options.masks && !public_masks)
        throw ValidationError("Package reports do not accept project mask overrides");
    const auto package = public_package;
    const auto& identity = package.identity();
    if (image && (image->sha256() != identity.image_sha256 || image->image_base() != identity.image_base))
        throw ValidationError("Image does not match the package's original image identity");
    if (options.unit && options.unit->empty())
        throw ValidationError("Package report unit selector is empty");
    if (options.rebuilt_root && options.rebuilt_object)
        throw ValidationError("Choose a rebuilt root or one rebuilt object");
    if (!options.rebuilt_root && !options.rebuilt_object)
        throw ValidationError("Package reports require --rebuilt-root or --rebuilt-object");
    Builder builder(package, image, control, options, masks);
    std::vector<const PackageUnit*> units;
    if (options.unit) {
        const PackageUnit* selected = nullptr;
        for (const auto& unit : package.units())
            if (unit.id == *options.unit) {
                selected = &unit;
                break;
            }
        if (!selected)
            for (const auto& unit : package.units())
                if (unit.name == *options.unit) {
                    if (selected)
                        throw ValidationError("Ambiguous package report unit");
                    selected = &unit;
                }
        if (!selected)
            throw ValidationError("Unknown package report unit");
        units.push_back(selected);
    } else
        for (const auto& unit : package.units())
            units.push_back(&unit);
    if (options.rebuilt_object && units.size() != 1)
        throw ValidationError("A rebuilt object override requires one report unit");
    std::ranges::sort(units, [](auto a, auto b) { return a->id < b->id; });
    const auto type_selections = options.type_servers.value_or(UnitTypeServers{});
    if (options.type_snapshot && options.type_snapshot->selections().digest() != type_selections.digest())
        throw ValidationError("Package PDB selections have changed since they were read; refresh build inputs");
    for (const auto& [id, file] : type_selections.files()) {
        if (std::ranges::none_of(package.units(), [&](const auto& unit) { return unit.id == id; }))
            throw ValidationError("Unknown exact package unit in PDB selections");
    }
    UnitTypeServerInputs type_inputs(type_selections);
    const auto type_available = [&](std::size_t previous) {
        if (!options.type_snapshot)
            return type_inputs.available(previous);
        constexpr std::size_t maximum = retained_inputs_limit;
        const auto retained = options.type_snapshot->retained_bytes();
        if (previous > maximum || retained > maximum - previous)
            throw ExportLimitError("Storage limit for package PDB selections exceeded");
        return maximum - previous - retained;
    };

    std::map<std::string, std::vector<const PackageSymbol*>> definitions;
    std::map<std::string, std::set<std::string>> native_anchors, hidden_names;
    std::map<std::string, std::map<std::uint32_t, std::string_view>> weak_ids;
    for (const auto& symbol : package.symbols()) {
        detail::task_checkpoint(control);
        const auto& object = package.object(symbol.unit);
        const auto& raw = object.symbols()[symbol.object_index];
        if (!symbol.weak_declaration.empty())
            weak_ids[symbol.unit].emplace(raw.raw_index, symbol.weak_declaration);
        if (anchor(symbol)) {
            if (raw.section)
                native_anchors[symbol.unit].insert(symbol.name);
            continue;
        }
        // The package admits a COMMON symbol only with an allocation, so it is a definition as well.
        if ((!raw.section && raw.location != Location::Common) || raw.section_symbol
            || (raw.section && object.sections()[*raw.section].storage == Storage::Metadata))
            continue;
        // The policy leaves it out; its omitted row stands for it.
        if (detail_package::PackageAccess::hidden(package, symbol)) {
            hidden_names[symbol.unit].insert(symbol.name);
            continue;
        }
        definitions[symbol.unit].push_back(&symbol);
    }
    report_detail::WeakRegistry weak_registry({builder.comparison.criteria.storage, builder.comparison.criteria.relax_externals});
    Json unit_rows = Json::array();
    // The modules whose units the package records each name in: the owner a rebuilt COMDAT copy is checked against
    // (B48). Only the package decides, so no unit's verdict depends on another unit's comparison.
    std::map<std::string, std::set<std::string>, std::less<>> name_modules;
    {
        std::map<std::string, std::string, std::less<>> unit_modules;
        for (const auto& unit : package.units()) unit_modules.emplace(unit.id, unit.module);
        for (const auto& [unit, symbols] : definitions)
            for (const auto* symbol : symbols) name_modules[symbol->name].insert(unit_modules[unit]);
    }
    // diff/own.csv marks the explicit configuration lists, by object key and name. The key is the unit's object
    // path below the rebuilt root, as the project's own reports key it.
    std::unordered_map<std::string, const DiffOwn*> own_marks;
    for (const auto& mark : masks.own()) own_marks.emplace(mark.object + '\0' + mark.symbol, &mark);
    for (const auto* source : units) {
        detail::task_progress(control, "report-package-unit", unit_rows.size(), units.size());
        ComparisonUnit unit{source->id, source->module, source->name, source->object_path, {}, {}, {}};
        const auto begin = builder.entries.size();
        Json row{{"id", unit.id},
                 {"module_id", unit.module_id},
                 {"name", unit.name},
                 {"object_path", source->object_path},
                 {"package_status", source->status},
                 {"package_object_sha256", source->object_sha256.empty() ? Json(nullptr) : Json(source->object_sha256)},
                 {"declared_complete", nullptr},
                 {"translation_unit", nullptr},
                 {"diagnostics", Json::array()},
                 {"object_sha256", nullptr}};
        for (const auto& diagnostic : package.diagnostics())
            if (diagnostic.unit == unit.id)
                row["diagnostics"].push_back(diagnostic.code + ": " + diagnostic.message);
        // What's listed so far is the mapping's own warnings. An exported unit has no errors.
        const auto mapping_notes = row["diagnostics"].size();
        bool object_unread = false;
        std::optional<Object> object;
        std::filesystem::path file;
        UnitTypeServerCapture type_capture;
        std::string type_failure;
        row["comparison_input_identity"] = row["base_type_evidence"] = nullptr;
        row["type_server_selected"] = type_selections.files().contains(unit.id);

        if (source->status == "exported")
            try {
                file = options.rebuilt_object ? *options.rebuilt_object
                                              : *options.rebuilt_root / path(source->object_path);
                file = detail::ordered_input_path(file, control ? control->stop_token : std::stop_token{});
                auto limits = object_limits(identity.compiler);
                limits.retained_bytes = type_available(builder.input_bytes);
                object = load_coff(file, limits, control);
                report_detail::admit_unit_object(row, object, builder.input_bytes, type_available, type_failure, [&](const Object& loaded) {
                    return options.type_snapshot
                               ? options.type_snapshot->apply(loaded, unit.id, builder.input_bytes, type_capture, control)
                               : type_inputs.apply(loaded, unit.id, builder.input_bytes, type_capture, control);
                });
            } catch (const ValidationError& error) {
                object.reset();
                object_unread = true;
                row["diagnostics"].push_back(error.what());
            }
        row["selected_pdb_sha256"] = type_capture.pdb_sha256.empty() ? Json(nullptr) : Json(type_capture.pdb_sha256);
        std::optional<std::vector<WeakDeclaration>> weak_target, weak_base;
        std::vector<std::string> weak_diagnostics;
        if (source->status == "exported")
            try {
                weak_target = checked_object_weak_declarations(package.object(unit.id), control);
                // Preserve the transported canonical declaration ID. Raw slots
                // remain available independently; neither is an image RVA.
                const auto& ids = weak_ids[unit.id];
                for (auto& record : *weak_target)
                    if (record.raw_symbol_index)
                        if (const auto found = ids.find(*record.raw_symbol_index); found != ids.end())
                            record.id = found->second;
            } catch (const ValidationError& error) {
                weak_diagnostics.push_back(std::string("Package resolver declarations: ") + error.what());
            }
        if (object)
            try {
                weak_base = checked_object_weak_declarations(*object, control);
            } catch (const ValidationError& error) {
                weak_diagnostics.push_back(std::string("Rebuilt resolver declarations: ") + error.what());
            }
        if (source->status == "empty") {
            // The package states this unit has nothing to read, so there's nothing to miss.
            weak_target.emplace();
            weak_base.emplace();
        }
        row["weak_declarations"] = weak_registry.observe(std::move(weak_target), std::move(weak_base), {},
                                                        std::move(weak_diagnostics), control);
        if (source->status == "blocked") {
            builder.mask_registry.unavailable(unit.id);
            auto missing = builder.initial(unit, "unavailable:" + unit.id, {}, unit.name, {}, {}, ReportKind::Code);
            missing.sample.count_symbol = false;
            missing.value["diagnostics"].push_back("The blocked package object has no symbols or ranges to compare");
            builder.append(std::move(missing));
            builder.ready = false;
        }
        builder.object_domain = object ? "object:" + sha256(utf8(file)) +
                                             ":" + object->sha256()
                                       : std::string{};
        std::set<std::size_t> consumed;
        std::map<std::size_t, std::size_t> claims;
        const auto& anchors = native_anchors[unit.id];
        // As the unit report pairs them (Q18): an `_$E` initializer pairs with the rebuilt one whose .CRT$XCU slot
        // stands at the same place, once the slots of initializers the policy leaves out are set aside, and only
        // while both lists hold as many slots. The captured object itself pairs by its identity.
        std::map<const PackageSymbol*, std::size_t> slot_links;
        std::set<std::size_t> slot_linked; // The rebuilt initializers a slot place pairs: no name pairs them again.
        std::map<std::string_view, const char*> slot_cause; // Why a slot target has no slot pair.
        std::set<std::string_view> slot_targets;
        if (object && object->sha256() != package.object(unit.id).sha256()) {
            const auto& own = package.object(unit.id);
            std::vector<RebuiltSlot> remaining;
            for (const auto& slot : rebuilt_initializer_slots(own))
                if (!hidden_names[unit.id].contains(own.symbols()[slot.symbol].name))
                    remaining.push_back(slot);
            for (const auto& slot : remaining)
                if (own.symbols()[slot.symbol].name.starts_with("_$E")) slot_targets.insert(own.symbols()[slot.symbol].name);
            const auto rebuilt = rebuilt_initializer_slots(*object);
            if (remaining.size() == rebuilt.size()) {
                std::map<std::string_view, std::size_t> found;
                std::map<std::size_t, std::size_t> uses;
                for (std::size_t n = 0; n < rebuilt.size(); ++n) {
                    const auto& original = own.symbols()[remaining[n].symbol];
                    const auto& built = object->symbols()[rebuilt[n].symbol];
                    if (!original.name.starts_with("_$E")) continue;
                    if (!built.name.starts_with("_$E") || built.location != Location::Defined || !built.function()) {
                        slot_cause.try_emplace(original.name, "rebuilt_slot_not_initializer");
                        continue;
                    }
                    ++uses[rebuilt[n].symbol];
                    // An initializer two slots name on either side says nothing about which one it is.
                    if (!found.emplace(original.name, rebuilt[n].symbol).second)
                        found[original.name] = SIZE_MAX;
                }
                for (const auto& [name, at] : found)
                    if (at == SIZE_MAX || uses[at] != 1) slot_cause.try_emplace(name, "slot_used_twice");
                for (const auto* symbol : definitions[unit.id])
                    if (const auto at = found.find(symbol->name);
                        at != found.end() && at->second != SIZE_MAX && uses[at->second] == 1) {
                        slot_links.emplace(symbol, at->second);
                        slot_linked.insert(at->second);
                    }
            } else
                for (const auto name : slot_targets) slot_cause.try_emplace(name, "unequal_slot_counts");
        }
        Json initializer_pairing{{"slot_place", 0}, {"use_site", 0}, {"name", 0}, {"name_refused", 0}, {"no_pair", 0}};
        Json slot_targets_by_name = Json::object();
        bool any_initializer = false;
        // Each `_$E` row and whether its slot place linked it, counted once every row is captured: a later row that
        // claims the same rebuilt symbol undoes a pair counted too early.
        std::vector<std::pair<std::size_t, bool>> initializer_rows;
        for (const auto* symbol : definitions[unit.id]) {
            const auto linked = slot_links.find(symbol);
            const bool initializer = symbol->name.starts_with("_$E") &&
                                     package.object(unit.id).symbols()[symbol->object_index].function();
            const auto paired = builder.definition(unit, *symbol, object ? &*object : nullptr,
                                                   linked == slot_links.end() ? std::nullopt
                                                                              : std::optional(linked->second),
                                                   initializer ? &slot_linked : nullptr);
            const auto index = builder.entries.size() - 1;
            if (initializer) {
                any_initializer = true;
                initializer_rows.emplace_back(index, linked != slot_links.end());
                if (linked == slot_links.end() && slot_targets.contains(symbol->name)) {
                    const auto cause = slot_cause.find(symbol->name);
                    const char* label = cause == slot_cause.end() ? "slot_not_in_unit_list" : cause->second;
                    slot_targets_by_name[label] = slot_targets_by_name.value(label, std::uint64_t{0}) + 1;
                }
            }
            if (paired) {
                consumed.insert(*paired);
                auto& current = builder.entries[index];
                if (current.sample.disposition == ReportDisposition::Included) {
                    const auto [at, unique] = claims.emplace(*paired, index);
                    if (!unique) {
                        builder.invalidate_pairing(at->second);
                        builder.invalidate_pairing(index);
                    }
                }
            }
        }

        for (const auto& [index, slot] : initializer_rows) {
            const auto& e = builder.entries[index];
            const auto& value = e.value;
            // The slot place counts only when the row paired by its link; otherwise the row counts as any other does.
            const bool conflict = value.value("pairing_conflict", false);
            const bool linked = slot && !conflict && e.sample.state != ReportState::TargetOnly &&
                                value.value("pairing_rule", std::string()) == pairing_rule_label(PairingRule::Link);
            const char* key = linked                                        ? "slot_place"
                              : value.contains("name_refused")              ? "name_refused"
                              : !conflict && value.contains("base_symbol_index") ? "name"
                                                                            : "no_pair";
            initializer_pairing[key] = initializer_pairing[key].get<std::uint64_t>() + 1;
        }
        if (any_initializer) {
            initializer_pairing["slot_targets_by_name"] = std::move(slot_targets_by_name);
            row["initializer_pairing"] = std::move(initializer_pairing);
        }
        for (const auto& omission : detail_package::PackageAccess::omissions(package, unit.id))
            builder.omitted(unit, omission);
        std::string own_key;
        std::map<std::string_view, std::size_t> own_definitions;
        if (object && !own_marks.empty()) {
            own_key = object_key(utf8(path(source->object_path)));
            for (const auto& symbol : object->symbols())
                if (rebuilt_definition(*object, symbol)) ++own_definitions[symbol.name];
        }
        const auto set_aside = [&](Entry& entry, const Symbol& symbol) {
            if (const auto mark = own_marks.find(own_key + '\0' + symbol.name);
                !own_key.empty() && mark != own_marks.end() && own_definitions[symbol.name] == 1) {
                Builder::set_aside(entry, ReportState::NotInOriginal);
                entry.value["own"] = true;
                entry.value["own_mark_id"] = mark->second->id;
                entry.value["own_note"] = mark->second->note;
                entry.value["annotations"].push_back("Marked not in the original (diff/own.csv " + mark->second->id + ")");
                return true;
            }
            if (!discardable_comdat(*object, symbol)) return false;
            const auto modules = name_modules.find(symbol.name);
            if (modules == name_modules.end() || modules->second.empty() || modules->second.contains(unit.module_id))
                return false;
            const auto& owner = *modules->second.begin();
            Builder::set_aside(entry, ReportState::DiscardedDuplicate);
            entry.value["discarded_duplicate"] = true;
            entry.value["owner_module_id"] = owner;
            entry.value["owner_module_name"] = owner;
            entry.value["annotations"].push_back("Discarded COMDAT copy: the package gives this name to module " + owner);
            return true;
        };
        if (object)
            for (std::size_t index = 0; index < object->symbols().size(); ++index) {
                detail::task_checkpoint(control);
                const auto& symbol = object->symbols()[index];
                if (consumed.contains(index) || symbol.section_symbol || symbol.marker() ||
                    anchors.contains(symbol.name) ||
                    (symbol.location != Location::Defined && symbol.location != Location::Common))
                    continue;
                if (symbol.section && object->sections()[*symbol.section].storage == Storage::Metadata)
                    continue;
                auto extra = builder.initial(unit, "base:" + std::to_string(symbol.raw_index), {}, symbol.name, {}, {},
                                             symbol.function() ? ReportKind::Code : ReportKind::Data);
                extra.sample.state = ReportState::BaseOnly;
                extra.sample.strict_percent = extra.sample.code_only_percent = 0;
                extra.value["base_only"] = true;
                try {
                    if (builder.mask_registry.configured())
                        builder.mask_registry.admit(control);
                    const auto base = read_rebuilt_symbol(*object, index, control);
                    extra.value["annotations"]=base.annotations;
                    extra.value["generated_name_hints"]={{"target",nullptr},{"base",generated_name_hint_json(base.name)}};
                    extra.sample.base_bytes = base.size;
                    extra.sample.analysis_complete = base.diagnostics.empty();
                    extra.sample.extent_confirmed = stated_extent(base.extent_source);
                    extra.sample.placement_matches = true;
                    extra.sample.base_only_space =
                        "object:" + sha256(utf8(file)) + ":" +
                        object->sha256() + ":" +
                        (symbol.section ? std::to_string(*symbol.section)
                                        : "common:" + std::to_string(symbol.raw_index));
                    if (base.size)
                        extra.sample.base_only_ranges = {{symbol.value, base.size}};
                    if (!symbol.function() && base.storage == Storage::Code) {
                        extra.sample.kind = ReportKind::Code;
                        extra.sample.state = ReportState::Incomplete;
                        extra.sample.analysis_complete = false;
                        extra.value["diagnostics"].push_back("Unclassified rebuilt definition in executable storage");
                    }
                    extra.value["base_bytes"] = base.size;
                    extra.value["base_symbol_index"] = index;
                    const bool aside = extra.sample.state == ReportState::BaseOnly && set_aside(extra, symbol);
                    if (builder.mask_registry.configured() && !aside) {
                        auto opts = builder.comparison;
                        auto binding = builder.bind(extra, opts, unit, nullptr, nullptr, &*object, index, &base);
                        unknown_mask_usefulness(binding);
                        extra.value["mask_binding"] = mask_binding_json(binding, false, true);
                        unavailable_mask_sample(extra, opts, nullptr, &base);
                    }
                } catch (const ValidationError& error) {
                    builder.mask_registry.unavailable(unit.id);
                    extra.sample.state = ReportState::Incomplete;
                    extra.value["diagnostics"].push_back(error.what());
                }
                builder.append(std::move(extra));
            }
        if (object && !options.unit)
            for (auto n = begin; n < builder.entries.size(); ++n) {
                auto& value = builder.entries[n].value;
                const auto index = value.find("base_symbol_index");
                if (value.value("derived", false) || index == value.end() || !index->is_number_unsigned()) continue;
                const auto at = index->get<std::size_t>();
                if (at >= object->symbols().size() || !discardable_comdat(*object, object->symbols()[at])) continue;
                value["comdat_copy_sha256"] = comdat_copy_digest(*object, object->symbols()[at]);
            }
        if (!type_failure.empty()) {
            builder.unavailable_types(begin, type_failure);
            builder.mask_registry.unavailable(unit.id);
        }
        builder.demote_unproven_exact(begin);
        std::vector<ReportSample> samples;
        std::vector<ReportMaskSample> scope_masks;
        const auto masked_totals = report_detail::unit_totals(row, builder, begin, samples, scope_masks, control);
        const auto& totals = masked_totals.raw;
        row["comparison_complete"] = report_detail::unit_comparison_complete(
            totals, object.has_value(), row["diagnostics"].size() != mapping_notes, row["weak_declarations"]["all_contracts_match"].get<bool>());
        if (object_unread && report_detail::unread_object_blocks(file, builder.entries.size() != begin))
            builder.ready = false;
        if (report_detail::unit_blocks_gate(totals))
            builder.ready = false;
        unit_rows.push_back(std::move(row));
    }
    const auto comdat_warnings = options.unit ? Json(nullptr) : comdat_copy_warnings(builder.entries, unit_rows, control);
    Json unused_own = Json::array();
    if (!options.unit) {
        std::set<std::string, std::less<>> used_own;
        for (const auto& entry : builder.entries)
            if (const auto id = entry.value.find("own_mark_id"); id != entry.value.end() && id->is_string())
                used_own.insert(id->get<std::string>());
        for (const auto& mark : masks.own())
            if (!used_own.contains(mark.id))
                unused_own.push_back({{"id", mark.id}, {"object", mark.object}, {"symbol", mark.symbol}, {"note", mark.note}});
    }
    auto mask_info = builder.mask_registry.finish(builder.entries, control);
    builder.demote_unproven_exact(0);
    const auto unproven = unproven_exact_actions(builder.entries);
    auto summary = builder.summarize(true);
    ProjectReport report;
    report.totals = summary.totals;
    if (builder.mask_registry.active())
        report.effective_totals = summary.masked->effective;
    // A scope whose exact mark failed is an error in the comparison itself, so no threshold passes over it.
    const bool gate_incomplete = !(summary.threshold_ready && weak_registry.gate_ready());
    report.threshold_ready = !gate_incomplete && unproven.empty();
    report.unproven_exact_scopes = unproven.size();
    auto settings = report_detail::comparison_settings(
        builder, options.row_limit, identity.weak_externals);
    settings["configuration_sha256"] = nullptr;
    if (public_masks) {
        settings["mask_configuration_sha256"] = detail::project_files_digest(masks.files(), control);
        settings["masks_enabled"] = builder.mask_registry.enabled();
        settings["mask_binding_version"] = 1;
        settings["symbol_mask_anchors"] = "selected canonical/member/emission IDs";
    }
    const auto build_inputs = report_detail::build_inputs_json(unit_rows);
    settings["weak_declaration_rules"] = weak_registry.settings();
    settings["type_server_selection_version"] = 1;
    settings["type_server_selections_sha256"] =
        type_selections.empty() ? Json(nullptr) : Json(type_selections.digest());

    Json document{{"schema", "diffzilla.diff-report"},
                  {"schema_version", unit_report_version},
                  {"source", "package"},
                  {"mode", "unit"},
                  {"project",
                   {{"id", identity.project_id},
                    {"name", nullptr},
                    {"project_digest", nullptr},
                    {"mapping_digest", identity.mapping_digest},
                    {"mapping_identity_version", 2},
                    {"toolchain", identity.compiler.empty() ? Json(nullptr) : Json(identity.compiler)}}},
                  {"package",
                   {{"export_id", identity.export_id},
                    {"package_format", std::string(package_format_name)},
                    {"package_revision", identity.revision},
                    {"byte_basis", identity.post_link_patches ? "compiler-preimage-v1" : "raw-image"},
                    {"post_link_patch_set_sha256", identity.post_link_patch_set_sha256},
                    {"export_mode", identity.mode}}},
                  {"image",
                   {{"sha256", identity.image_sha256},
                    {"base", identity.image_base},
                    {"size", image ? Json(image->image_size()) : Json(nullptr)},
                    {"identity_verified", image != nullptr}}},
                  {"build_sha256", sha256(build_inputs.dump())},
                  {"build_identity_version", 2},
                  {"scope",
                   {{"all_units", !options.unit.has_value()},
                    {"selected_units", units.size()},
                    {"coverage_source", "captured package definitions"}}},
                  {"settings", settings},
                  {"settings_sha256", sha256(settings.dump())},
                  {"capabilities",
                   {{"physical_coverage", true},
                    {"unit_weak_declarations", true},
                    {"inline_data", true},
                    {"project_settings", false},
                    {"layout_alignment", false},
                    {"layout_order", true},
                    {"masks", true},
                    {"padding_evidence", true},
                    {"padding_policy", true},
                    {"objdiff_extent_inference", false},
                    {"generated_name_hints", true},
                    {"data_record_scopes", true},
                    {"per_unit_type_servers", true},
                    {"replica_discovery", false},
                    {"seh_missing_reference", true},
                    {"absolute_mapping", true},
                    {"generated_roles", false},
                    {"archives", false}}},
                  {"summary", totals_json(report.totals)},
                  {"weak_declarations", weak_registry.summary()},
                  {"comparison_complete", report.totals.fully_matched && weak_registry.all_match()},
                  {"threshold_ready", report.threshold_ready},
                  {"units", unit_rows},
                  {"sections", summary.sections},
                  {"symbols", summary.records}};
    document["score_basis"] = report.effective_totals ? (builder.padding_active?"masked-and-padding":"masked") : (builder.padding_active?"padding":"raw");
    const auto repeated_base_flags = repeated_base_flags_ignored(document.at("symbols"));
    document["repeated_base_flags_ignored"] = repeated_base_flags;
    document["effective_summary"] = totals_json(summary.masked->effective);
    document["mask_coverage"] = mask_coverage_json(*summary.masked);
    document["masks"] = std::move(mask_info);
    document["initializer_pairing"] = initializer_pairing_totals(unit_rows);
    // Always a list, empty when nothing needs action, so a reader never has to tell a missing key from none.
    document["action_required"] = Json::array();
    if (!options.unit) {
        document["comdat_warnings"] = comdat_warnings;
        if (!masks.own().empty()) document["unused_own"] = unused_own;
        document["action_required"] = unused_own;
    }
    for (const auto& action : unproven) document["action_required"].push_back(action);
    report.json = document.dump(2, ' ', false, Json::error_handler_t::replace) + "\n";
    std::ostringstream text;
    text.exceptions(std::ios::badbit | std::ios::failbit);
    // A package records no library units, so the figure has no project or library parts.
    const char* const scope = options.unit ? ", selected unit; " : ", all units; ";
    text << "Native package diff report: " << identity.export_id << "\n"
         << units.size() << " units; " << report.totals.symbols << " logical definitions; " << report.totals.denominator
         << " scored content bytes (selected padding policy)\n"
         << (report.totals.strict_percent ? format_percent(*report.totals.strict_percent) : "n/a") << "% strict"
         << scope
         << (report.totals.code_only_percent ? format_percent(*report.totals.code_only_percent) : "n/a")
         << "% code-only\n";
    if (const auto matching = report.totals.states[static_cast<std::size_t>(ReportState::BytesMatch)])
        text << matching << " bytes match (size unknown)\n";
    text << repeated_base_flags_text(repeated_base_flags);
    text << set_aside_text(report.totals, unused_own, comdat_warnings);
    text << unproven_exact_text(unproven);
    text << initializer_pairing_text(document.at("initializer_pairing"));
    if (std::ranges::any_of(summary.records, [](const auto& record) { return record.value("unclassified", false); }))
        text << "Unclassified allocation context still counts toward data coverage; no padding extent is inferred\n";
    if (builder.mask_registry.configured()) {
        text << "Masks " << (builder.mask_registry.enabled() ? "on" : "off") << "; "
             << summary.masked->target_excluded_bytes << " target and " << summary.masked->base_only_excluded_bytes
             << " base-only coverage bytes excluded\n";
        const auto& effective = summary.masked->effective;
        text << "Effective: " << (effective.strict_percent ? format_percent(*effective.strict_percent) : "n/a")
             << "% strict" << scope << (effective.code_only_percent ? format_percent(*effective.code_only_percent) : "n/a")
             << "% code-only (raw measures above)\n";
        for (const auto& mask : document.at("masks").at("definitions"))
            text << "  Mask " << mask.at("id").get<std::string>() << ": " << mask.at("usefulness").get<std::string>()
                 << '\n';
    }
    text << weak_registry.text();
    if (gate_incomplete)
        text << "Incomplete coverage, extent, placement, definition pairing or resolver contracts\n";
    report.text = text.str();
    return report;
}
} // namespace diffzilla::diff
