#include "diff_shared_input_limit.hpp"
#include "diff_unnamed_data.hpp"
#include "diff_repeated_bases.hpp"
#include "diffzilla/diff_object_settings.hpp"
#include "diff_incomplete_cause.hpp"
#include "diffzilla/diff_generated.hpp"
#include "diff_report_json.hpp"
#include "diffzilla/generated_roles.hpp"
#include "diffzilla/library_modules.hpp"
#include "diff_rebuilt_input.hpp"
#include "diff_report_project.hpp"
#include "diff_score_deltas.hpp"
#include "diff_image_coverage.hpp"
#include "diff_link_map_json.hpp"
#include "diff_link_layout_json.hpp"
#include "diff_numbered_links.hpp"
#include "data_view.hpp"
#include "diff_project.hpp"
#include "diff_code_labels.hpp"
#include "diff_replica_routes.hpp"
#include "diff_project_bytes.hpp"
#include "diff_report_capture.hpp"
#include "diff_storage_ranges.hpp"
#include "diff_report_owner_progress.hpp"
#include "input_path.hpp"
#include "output_reads.hpp"
#include "diff_report_mask_registry.hpp"
#include "diff_decision_index.hpp"
#include "diff_report_records.hpp"
#include "diff_type_evidence_json.hpp"
#include "diff_report_weak.hpp"
#include "diff_project_weak.hpp"
#include "diff_replicas_json.hpp"
#include "json.hpp"
#include "switch_storage_v2.hpp"
#include "project_rows.hpp"
#include "project_read_access.hpp"
#include "project_transaction.hpp"
#include "format_constants.hpp"
#include "diff_image_comparison_cache.hpp"
#include "diff_linked_original_cache.hpp"
#include <algorithm>
#include <chrono>
#include <map>
#include <mutex>
#include <set>
#include <fstream>
#include <sstream>
#include <unordered_map>

namespace diffzilla::diff
{
LinkedOriginalCache::LinkedOriginalCache() : data_(std::make_unique<LinkedOriginalCacheData>()) {}
LinkedOriginalCache::~LinkedOriginalCache() = default;
namespace
{
using Json = nlohmann::json;
// The memory one cached capture takes, roughly: its bytes, fields and text.
std::size_t retained_size(const SymbolInput& input)
{
    std::size_t size = sizeof(LinkedOriginalCacheData::Capture) + input.bytes.size() + input.name.size() +
                       input.section_name.size() + input.storage_ranges.size() * sizeof(StorageRange) +
                       input.unreachable_filler.size() * sizeof(FillerRange) +
                       input.source_lines.size() * sizeof(SourceLine);
    for (const auto& reference : input.references)
        size += sizeof(Reference) + reference.target_name.size() + reference.recorded_alias.size();
    for (const auto* texts : {&input.diagnostics, &input.annotations})
        for (const auto& line : *texts)
            size += sizeof(std::string) + line.size();
    return size;
}
// A digest of every field of a capture (image_comparison_key reads each one), for the cache check.
std::string capture_fields(const SymbolInput& input, const ProjectSymbolBounds& observed)
{
    return image_comparison_key({}, {}, input, SymbolInput{}, {}) + '\0' + std::to_string(observed.address) + ',' +
           std::to_string(observed.size) + ',' + std::to_string(static_cast<int>(observed.storage)) + ',' +
           std::to_string(static_cast<int>(observed.extent_source)) + ',' + (observed.available ? '1' : '0');
}
std::filesystem::path path(std::string_view s)
{
    return std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(s.data()), s.size()));
}
std::string utf8(const std::filesystem::path& p)
{
    const auto s = p.generic_u8string();
    return {reinterpret_cast<const char*>(s.data()), s.size()};
}
template <class T> const T* find(const ProjectRecords<T>& rows, std::string_view id, const ProjectNameIndex* index = nullptr)
{
    return find_by_id(index, rows, id);
}
// A static non-function label inside a rebuilt function's extent (an assembler
// jump table) belongs to that function's comparison, by the same boundary rule
// the reader uses: only another function, an external symbol or the section end
// ends an unsized function.
bool inside_rebuilt_function(const Object& object, const Symbol& label, const NativeTaskControl* control)
{
    if (label.storage_class != 3 || label.function() || !label.section ||
        object.sections()[*label.section].storage != Storage::Code)
        return false;
    const auto boundary = [&](const Symbol& s) {
        return s.section == label.section && !s.section_symbol && !s.marker() &&
               !(s.storage_class == 3 && !s.function());
    };
    const Symbol* host = nullptr;
    for (const auto& s : object.symbols()) {
        detail::task_checkpoint(control);
        if (s.function() && boundary(s) && s.location == Location::Defined && s.value <= label.value &&
            (!host || s.value > host->value))
            host = &s;
    }
    if (!host) return false;
    std::uint64_t end = object.sections()[*label.section].size;
    if (host->size) end = std::uint64_t(host->value) + *host->size;
    else
        for (const auto& s : object.symbols())
            if (boundary(s) && s.value > host->value) end = std::min(end, std::uint64_t(s.value));
    return label.value < end;
}
// The rebuilt file one unit compares with; the report and its cache key share it.
std::filesystem::path unit_input_file(const ProjectReadView& model, const ComparisonUnit& unit,
                                      const LibraryModule* library, const ProjectReportOptions& options)
{
    std::filesystem::path file;
    if (options.rebuilt_object)
        file = *options.rebuilt_object;
    else if (library && options.library_root) {
        file = *options.library_root / path(library->archive);
        std::error_code error;
        if (!std::filesystem::exists(file, error))
            for (const auto& root : options.more_library_roots)
                if (auto other = root / path(library->archive); std::filesystem::exists(other, error)) {
                    file = std::move(other);
                    break;
                }
    }
    else if (const auto configured_library = library ? configured_object_path(model, unit.id) : std::nullopt)
        file = *configured_library;
    else if (library && options.rebuilt_root)
        file = *options.rebuilt_root / path(library->archive);
    else if (options.rebuilt_root)
        file = *configured_object_path(model, unit.id, options.rebuilt_root);
    else if (const auto configured = configured_object_path(model, unit.id))
        file = *configured;
    else
        throw ValidationError(library ? "No library path is configured; use --library-root"
                                      : "No rebuilt object path is configured");
    return file;
}
using namespace report_detail;
struct Builder : Capture {
    const ProjectReadView& model;
    const PeImage& image;
    ProjectReportOptions options;
    Listing listing;
    ProjectByteCache compiler_bytes;
    CodeLabelIndex code_labels;
    MaskRegistry mask_registry;
    ImageDecisionIndex mask_decisions;
    ReplicaIndex replicas;
    std::shared_ptr<const ProjectReplicaRoutes> replica_routes;
    std::shared_ptr<const ProjectNameIndex> name_index = model.fixed_name_index();
    // Prepared once: each definition otherwise rescans all evidence rows and
    // proves a storage owner again for every member.
    std::optional<detail::FunctionStorageReads> storage;
    // The storage reads in use: storage, or the original cache's when this report has it.
    detail::FunctionStorageReads* reads = nullptr;
    LinkedOriginalCacheData* cache = nullptr;
    std::size_t original_reused = 0, original_read = 0;
    // The original side of one definition, from the cache when it has it. With check_original_cache,
    // a cached capture is read again with this report's own storage reads and must agree in every field.
    SymbolInput original_side(const ComparisonUnit& unit, std::string_view selector, ProjectSymbolBounds& observed)
    {
        const auto read = [&](detail::FunctionStorageReads* with, ProjectSymbolBounds* bounds) {
            return project_symbol_input(
                model, image, listing, selector, {}, control, true, unit.id,
                {options.original_image_byte_limit, options.original_image_reference_limit}, bounds,
                replica_routes.get(), grouped_sections ? &*grouped_sections : nullptr,
                options.linked_source ? nullptr : &compiler_bytes, with, &weak_reads);
        };
        if (!cache)
            return read(reads, &observed);
        auto key = unit.id + '\0' + std::string(selector);
        if (const auto found = cache->captures.find(key); found != cache->captures.end()) {
            ++original_reused;
            observed = found->second.observed;
            if (options.check_original_cache) {
                ProjectSymbolBounds fresh_bounds;
                std::optional<SymbolInput> fresh;
                try {
                    fresh = read(&*storage, &fresh_bounds);
                } catch (const ValidationError&) {
                }
                if (!fresh || capture_fields(*fresh, fresh_bounds) != capture_fields(found->second.input, observed))
                    throw std::logic_error("The original side of " + std::string(selector) +
                                           " taken from the cache differs from a new read");
            }
            return found->second.input;
        }
        ++original_read;
        auto input = read(reads, &observed);
        if (const auto size = retained_size(input) + key.size();
            size <= LinkedOriginalCacheData::retained_limit - cache->retained) {
            cache->captures.emplace(std::move(key), LinkedOriginalCacheData::Capture{input, observed});
            cache->retained += size;
        }
        return input;
    }
    // A data symbol's view owner, from the cache when it has it.
    std::optional<StableId> linked_view_owner(const ProjectSymbol& symbol)
    {
        const auto read = [&] {
            const auto view = detail::ordinary_data_view_layout(model, symbol.id, control);
            return view && !view->is_owner ? std::optional(view->owner_id) : std::nullopt;
        };
        if (!cache)
            return read();
        if (const auto found = cache->view_owners.find(symbol.id); found != cache->view_owners.end()) {
            if (options.check_original_cache) {
                std::optional<std::optional<StableId>> fresh;
                try {
                    fresh = read();
                } catch (const ValidationError&) {
                }
                if (!fresh || *fresh != found->second)
                    throw std::logic_error("The data view owner of " + symbol.id +
                                           " taken from the cache differs from a new read");
            }
            return found->second;
        }
        auto owner = read();
        cache->retained += sizeof(StableId) * 2 + symbol.id.size() + (owner ? owner->size() : 0);
        cache->view_owners.emplace(symbol.id, owner);
        return owner;
    }
    // Function storage that owns a data symbol, from the cache's reads when this report has them.
    std::optional<FunctionSwitchStorage> storage_member(const StableId& id)
    {
        if (!cache || !options.check_original_cache)
            return reads->member(id, control);
        const auto outcome = [&](detail::FunctionStorageReads& from) {
            try {
                const auto layout = from.member(id, control);
                return layout ? "owner " + layout->function_id + ' ' + layout->dependency_digest : std::string("none");
            } catch (const ValidationError& error) {
                return std::string("refused ") + error.what();
            }
        };
        if (outcome(*reads) != outcome(*storage))
            throw std::logic_error("The function storage of " + id + " taken from the cache differs from a new read");
        return reads->member(id, control);
    }
    // The weak model is read and checked against the image once, not once per definition.
    ProjectWeakReads weak_reads;
    std::optional<GroupedSectionNames> grouped_sections;
    std::string object_domain;
    std::optional<std::size_t> linked_input;
    std::optional<LinkedMaskContext> linked_masks;
    // Per unit, in the captured object's coordinates. The parent must still be a comparison
    // when the rebuilt-only inventory is emitted (pairing conflicts are found afterwards).
    struct RebuiltStorageRange { std::uint64_t end; std::size_t parent; };
    std::map<std::pair<std::size_t, std::uint64_t>, RebuiltStorageRange> linked_storage;
    bool linked_storage_label(const Symbol& symbol, std::uint64_t size) const
    {
        if (symbol.storage_class != 3 || symbol.function() || !symbol.section || !size) return false;
        const auto after = linked_storage.upper_bound({*symbol.section, symbol.value});
        if (after == linked_storage.begin()) return false;
        const auto& [start, range] = *std::prev(after);
        return start.first == *symbol.section && std::uint64_t(symbol.value) + size <= range.end &&
               !entries[range.parent].value.value("pairing_conflict", false);
    }
    Builder(const ProjectReadView& m, const PeImage& i, ProjectReportOptions o, const NativeTaskControl* c)
        : Capture(i.sha256(), i.image_base(), &i, c), model(m), image(i), options(std::move(o)), listing(m, &i),
          mask_registry(options.mask_configuration.value_or(m.diff_configuration()), i.sha256(), options.masks),
          mask_decisions(m, c), replicas(m, i, &listing)
    {
        if (options.linked_source) {
            linked_base_space = "image:" + options.linked_source->image().sha256();
            input_bytes = options.linked_source->retained_bytes();
        }
        if(!options.linked_source) {
            if(const auto bytes=compiler_bytes.capture(m,i,c)) {
                constexpr std::size_t maximum=retained_inputs_limit;
                if(bytes->retained_bytes()>maximum-input_bytes)throw ExportLimitError("Compiler-byte report retention exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
                input_bytes+=bytes->retained_bytes();
            }
        }
        hint_profile=m.toolchain();
        comparison =
            configured_options(options.preferences ? with_effective_preferences(m.diff_configuration(), *options.preferences)
                                                   : m.diff_configuration());
        comparison.toolchain=m.toolchain();
        if(options.padding)comparison.padding=*options.padding;
        show_padding=options.show_padding;
        data_view_symbol=options.data_view_symbol;
        data_view=options.data_view;
        comparison.mask_settings_resolved = true;
        comparison.row_limit = options.row_limit;
        comparison.instruction_limit = options.instruction_limit;
        comparison.alignment_cells = options.alignment_cells;
        if (options.row_limit > 100000)
            throw ValidationError("Report row limit exceeds 100000");
        if (options.original_image_byte_limit > ProjectCaptureLimits::maximum_bytes ||
            options.original_image_reference_limit > ProjectCaptureLimits::maximum_fields)
            throw ValidationError("Report limit for reading the original image exceeds the supported maximum");
    }
    ProjectMaskBinding bind(Entry& entry, CompareOptions& opts, const ComparisonUnit& unit, const SymbolInput* target,
                            const Object* object, std::optional<std::size_t> index, const SymbolInput* base)
    {
        if (options.linked_source) {
            std::optional<std::uint32_t> rva, file;
            const SymbolInput* captured_base = nullptr;
            if (base && entry.value.value("base_payload_available", false)) {
                captured_base = base;
                if (entry.value.contains("base_rva") && entry.value.at("base_rva").is_number_unsigned())
                    rva = entry.value.at("base_rva").get<std::uint32_t>();
                if (entry.value.contains("base_file_offset") && entry.value.at("base_file_offset").is_number_unsigned())
                    file = entry.value.at("base_file_offset").get<std::uint32_t>();
            }
            auto binding =
                bind_linked_project_masks(opts, options.mask_configuration.value_or(model.diff_configuration()), image,
                                          options.linked_source->image(), target, captured_base, rva, file, unit.id,
                                          options.masks, control, linked_masks ? &*linked_masks : nullptr, &model);
            mask_registry.observe(binding, entry.sample, target, captured_base, linked_base_space);
            return binding;
        }
        auto binding =
            bind_project_mask_scopes(opts, model, &image, target, object, index, base, unit.id, options.masks, control, nullptr, {}, &mask_decisions);
        const auto space = object && index ? object_domain + ":" +
                                                 (object->symbols()[*index].section
                                                      ? std::to_string(*object->symbols()[*index].section)
                                                      : "common:" + std::to_string(object->symbols()[*index].raw_index))
                                           : std::string{};
        mask_registry.observe(binding, entry.sample, target, base, space);
        return binding;
    }
    void missing(Entry& entry, const ComparisonUnit& unit, const SymbolInput& target, const Object* object)
    {
        if (!mask_registry.configured())
            return;
        auto opts = comparison;
        auto binding = bind(entry, opts, unit, &target, object, {}, nullptr);
        unknown_mask_usefulness(binding);
        entry.value["mask_binding"] = mask_binding_json(binding, false, true);
        unavailable_mask_sample(entry, opts, &target, nullptr);
    }
    void coff_tail_geometry(Entry& entry, const SymbolInput& base, const Symbol& symbol)
    {
        report_detail::coff_tail_geometry(entry, symbol, object_domain, base.address,
                                          options.linked_source.has_value());
    }
    SymbolInput read_base(const Object& object, std::size_t index, Entry& entry, const SymbolInput* target = nullptr)
    {
        if (!options.linked_source)
            return target ? read_paired_rebuilt_symbol(object, index, *target, control) : read_rebuilt_symbol(object, index, control);
        if (!linked_input)
            throw ValidationError("Linked report has no input bound to this unit");
        const auto& source = *options.linked_source;
        auto captured = source.read_symbol(*linked_input, index, &object, control, target ? target->lead : 0);
        entry.value["linked_input_id"] = captured.input_id;
        entry.value["base_payload_available"] = captured.payload_available;
        entry.value["base_rva"] = captured.rva ? Json(*captured.rva) : Json(nullptr);
        entry.value["base_file_offset"] = captured.file_offset ? Json(*captured.file_offset) : Json(nullptr);
        entry.value["base_va"] = captured.rva ? Json(captured.input.linkage_address()) : Json(nullptr);
        entry.value["rva_delta"] =
            captured.rva && entry.value.contains("target_rva") && !entry.value.at("target_rva").is_null()
                ? Json(std::int64_t(*captured.rva) - entry.value.at("target_rva").get<std::int64_t>() - (target ? target->lead : 0))
                : Json(nullptr);
        entry.value["verified_fields"] = captured.verified_fields;
        entry.value["thunk_fields"] = captured.thunk_fields;
        entry.value["unavailable_fields"] = captured.unavailable_fields;
        entry.value["literal_different"] = captured.literal_different;
        entry.value["linked_layout"]["base"] = linked_layout_location_json(
            captured.rva ? std::optional{*captured.rva - (target ? target->lead : 0)} : std::nullopt,
            captured.input.size, captured.input.extent_source, captured.payload_available);
        if (!captured.payload_available) {
            entry.value["declared_base_bytes"] = captured.input.size;
            throw ValidationError(captured.input.diagnostics.empty() ? "Linked payload is unavailable"
                                                                     : captured.input.diagnostics.front());
        }
        return std::move(captured.input);
    }
    void publish_unit(const ComparisonUnit& unit, std::size_t index, std::size_t count, ProjectUnitStage stage,
                      const Json* row = nullptr, const MaskedReportTotals* totals = nullptr, std::size_t begin = 0)
    {
        if (!options.unit_update)
            return;
        detail::task_checkpoint(control);
        ProjectUnitUpdate update;
        update.stage = stage;
        update.unit_id = unit.id;
        update.unit_name = unit.name;
        update.unit_index = index;
        update.unit_count = count;
        update.completed_units = stage == ProjectUnitStage::Compared ? index + 1 : index;
        if (stage == ProjectUnitStage::Compared) {
            if (options.linked_source) {
                std::vector<Json*> values;
                values.reserve(entries.size() - begin);
                for (auto n = begin; n < entries.size(); ++n) {
                    sample_fields(entries[n].value, entries[n].sample);
                    values.push_back(&entries[n].value);
                }
                apply_linked_layout(values, "unit-provisional", control);
            }
            update.totals = *totals;
            update.comparison_complete = row->at("comparison_complete").get<bool>();
            update.input_id = row->value("linked_input_id", std::string{});
            update.row_count = entries.size() - begin;
            struct PresentationLimit {
            };
            const auto dump = [](const Json& value) {
                return value.dump(-1, ' ', false, Json::error_handler_t::replace);
            };
            try {
                Json header{{"schema", "diffzilla.project-unit-progress"},
                            {"schema_version", 1},
                            {"stage", "compared"},
                            {"provisional", true},
                            {"threshold_ready", false},
                            {"mode", options.linked_source ? "linked" : "unit"},
                            {"project", {{"id", model.id()}, {"project_digest", model.digest()}}},
                            {"image", {{"sha256", image.sha256()}}},
                            {"unit_id", unit.id},
                            {"unit_index", index},
                            {"unit_count", count},
                            {"completed_units", index + 1},
                            {"row_count", update.row_count}};
                if (options.linked_source)
                    header["linked_inputs"] = {{"image_sha256", options.linked_source->image().sha256()},
                                               {"map_sha256", options.linked_source->evidence().map.sha256()}};
                const auto append = [&](std::string_view bytes) {
                    if (bytes.size() > options.update_bytes - update.json.size())
                        throw PresentationLimit{};
                    update.json.append(bytes);
                };
                append(dump(header));
                update.json.pop_back();
                append(",\"units\":[");
                append(dump(*row));
                append("],\"symbols\":[");
                for (std::size_t n = begin; n < entries.size(); ++n) {
                    detail::task_checkpoint(control);
                    sample_fields(entries[n].value, entries[n].sample);
                    if (n != begin)
                        append(",");
                    append(dump(entries[n].value));
                }
                append("]}");
            } catch (const PresentationLimit&) {
                std::string{}.swap(update.json);
                update.problem = "Unit presentation limit reached; full report analysis continues.";
            }
        }
        options.unit_update(std::move(update));
        detail::task_checkpoint(control);
    }
    // What links say about a compiler-numbered row, for a report that has followed them.
    struct NumberedPairing {
        std::optional<std::size_t> link;
        const std::set<std::size_t>* placed = nullptr; // Rebuilt definitions links found at an address.
        const std::map<std::string, std::string, std::less<>>* names = nullptr;
        // Where links put each rebuilt definition they placed. Given, a name is refused only when its rebuilt
        // definition stands at another address than the original's (`_$E` code, Model B, B45 and B50).
        const std::map<std::size_t, std::uint32_t>* placed_at = nullptr;
    };
    std::vector<ReferenceLink>* reference_links = nullptr;
    std::optional<InitializerSlotIndex> initializer_slots;
    // One place of the unit's .CRT$XCU list (Model D, D17): the original slot there against the rebuilt one.
    void slot(const ComparisonUnit& unit, const SlotPairing& p, std::size_t place, std::string_view target_name,
              std::string_view rebuilt_name)
    {
        detail::task_checkpoint(control);
        if (!p.original) {
            auto e = initial(unit, "slot-base:" + std::to_string(place), {}, std::string(rebuilt_name) + " slot", {}, {},
                             ReportKind::Data);
            e.sample.state = ReportState::BaseOnly;
            e.sample.base_bytes = 4;
            e.sample.analysis_complete = e.sample.extent_confirmed = e.sample.placement_matches = true;
            e.sample.strict_percent = e.sample.code_only_percent = 0;
            e.sample.base_only_space = "slot-extra:" + image_hash + ":" + unit.id + ":" + std::to_string(place);
            e.sample.base_only_ranges = {{0, 4}};
            e.value.update({{"initializer_slot", true}, {"base_only", true}, {"base_name", rebuilt_name},
                            {"base_bytes", 4}, {"annotations", Json::array({"A rebuilt slot with no original slot at its place"})}});
            append(std::move(e));
            return;
        }
        const auto& o = *p.original;
        const auto* owner = find(model.contributions(), o.contribution, name_index.get());
        auto e = initial(unit, "slot:" + o.reference, {}, std::string(target_name) + " slot",
                         owner ? owner->section_id : StableId{}, o.contribution, ReportKind::Data);
        const auto va = std::uint64_t(image.image_base()) + o.rva;
        e.sample.target_bytes = 4;
        e.sample.base_bytes = p.rebuilt ? 4 : 0;
        e.sample.target_ranges = {{va, 4}};
        e.sample.analysis_complete = e.sample.extent_confirmed = e.sample.placement_matches = true;
        e.sample.strict_percent = e.sample.code_only_percent = p.matched ? 100 : 0;
        e.sample.state = p.matched ? ReportState::Exact : ReportState::ValueDiff;
        const auto offset = image.file_offset(Rva{o.rva}, 4);
        e.value.update({{"initializer_slot", true},
                        {"reference_id", o.reference},
                        {"source_module_id", owner ? owner->module_id : StableId{}},
                        {"base_name", p.rebuilt ? Json(std::string(rebuilt_name)) : Json(nullptr)},
                        {"target_va", va},
                        {"target_rva", o.rva},
                        {"file_offset", offset ? Json(*offset) : Json(nullptr)},
                        {"target_bytes", 4},
                        {"base_bytes", e.sample.base_bytes},
                        {"strict_percent", e.sample.strict_percent.value()},
                        {"code_only_percent", e.sample.code_only_percent.value()},
                        {"analysis_complete", true},
                        {"extent_confirmed", true},
                        {"placement_matches", true}});
        if (!p.matched)
            e.value["annotations"].push_back(p.rebuilt ? "The rebuilt slot here calls " + std::string(rebuilt_name)
                                                       : "No rebuilt slot: 1 slot missing: " + std::string(target_name));
        append(std::move(e));
    }
    // A member the adopted policy leaves out: owned bytes with no rebuilt counterpart by design (Model D, D15 and
    // D16). It keeps its place in the unit's total, in its own count.
    void omitted(const ComparisonUnit& unit, const ReplicaOmission& o)
    {
        detail::task_checkpoint(control);
        const auto* owner = find(model.contributions(), o.owner, name_index.get());
        const auto symbol = o.reference ? StableId{} : o.entity;
        auto e = initial(unit, "omitted:" + o.entity, symbol, o.name, owner ? owner->section_id : StableId{}, symbol,
                         o.code ? ReportKind::Code : ReportKind::Data);
        e.sample.state = ReportState::Omitted;
        e.sample.analysis_complete = e.sample.extent_confirmed = e.sample.placement_matches = true;
        e.sample.target_bytes = o.size;
        const auto va = std::uint64_t(image.image_base()) + o.start.value;
        if (o.size) e.sample.target_ranges = {{va, o.size}};
        const auto offset = o.size ? image.file_offset(o.start, o.size) : std::nullopt;
        e.value.update({{"source_module_id", owner ? owner->module_id : StableId{}},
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
    std::optional<std::size_t> definition(const ComparisonUnit& unit, std::string_view selector, const Object* object,
                                          const std::set<std::string_view>& unit_definitions,
                                          const NumberedPairing* numbered = nullptr)
    {
        detail::task_checkpoint(control);
        if (mask_registry.configured())
            mask_registry.admit(control);
        const auto* ids = name_index.get();
        const auto* emission = find(model.fold_emissions(), selector, ids);
        const auto* symbol = find(model.symbols(), selector, ids);
        const FoldMember* member = emission ? find(model.fold_members(), emission->member_id, ids) : nullptr;
        const FoldGroup* group = member ? find(model.fold_groups(), member->group_id, ids) : nullptr;
        const auto* owner = symbol  ? find(model.contributions(), symbol->contribution_id, ids)
                            : group ? find(model.contributions(), group->contribution_id, ids)
                                    : nullptr;
        auto e = initial(unit, "definition:" + std::string(selector),
                         symbol  ? symbol->id
                         : group ? group->body_symbol_id
                                 : StableId{},
                         symbol   ? symbol->name
                         : member ? member->name
                                  : std::string(selector),
                         owner ? owner->section_id : StableId{},
                         symbol   ? symbol->id
                         : member ? member->id
                                  : StableId{},
                         symbol && symbol->kind == SymbolKind::Data ? ReportKind::Data : ReportKind::Code);
        e.value["source_module_id"] = owner ? owner->module_id : StableId{};
        e.value["member_id"] = member ? member->id : StableId{};
        e.value["emission_id"] = emission ? emission->id : StableId{};
        if (emission && !emission->required)
            e.sample.disposition = ReportDisposition::Optional;
        const auto identity = member ? member->id : std::string(selector);
        for (const auto& ignored : model.diff_configuration().ignored())
            if (ignored.unit == unit.id && ignored.target == identity) {
                e.sample.disposition = ReportDisposition::Ignored;
                e.value["ignore_note"] = ignored.note;
            }
        const auto fallback_rva = symbol ? symbol->rva : group ? std::optional{group->start} : std::optional<Rva>{};
        const auto fallback_size = symbol  ? symbol->size
                                   : group ? std::optional{group->size}
                                           : std::optional<std::uint64_t>{};
        if (fallback_rva && fallback_size && *fallback_size) {
            e.sample.target_bytes = *fallback_size;
            e.sample.target_ranges = {{std::uint64_t(image.image_base()) + fallback_rva->value, *fallback_size}};
        }
        std::optional<std::size_t> paired;
        std::optional<SymbolInput> captured_base;
        ProjectSymbolBounds observed;
        const auto scope_begin = entries.size();
        const bool previous_padding = padding_active;
        try {
            if (symbol && symbol->kind == SymbolKind::Data) {
                std::optional<StableId> view_owner;
                if (options.linked_source) {
                    if (const auto layout = storage_member(symbol->id);
                        layout && unit_definitions.contains(layout->function_id)) {
                        const auto* function = find(model.symbols(), layout->function_id, ids);
                        if (!function || !symbol->rva || !symbol->size)
                            throw ValidationError("Verified function storage has no mapped owner or member extent");
                        // The checked owner compares the whole typed envelope. This row is only a way to inspect
                        // the original identity, not a second pairing, score, or claim on a rebuilt symbol.
                        e.sample.owner = layout->function_id;
                        e.sample.disposition = ReportDisposition::View;
                        e.sample.state = ReportState::Omitted;
                        e.sample.count_symbol = false;
                        e.sample.analysis_complete = e.sample.extent_confirmed = e.sample.placement_matches = true;
                        e.sample.target_bytes = 0;
                        e.sample.target_ranges.clear();
                        e.value["owner_id"] = layout->function_id;
                        e.value["function_storage_owner_id"] = layout->function_id;
                        e.value["function_storage_owner_name"] = function->name;
                        e.value["target_rva"] = symbol->rva->value;
                        e.value["target_va"] = std::uint64_t(image.image_base()) + symbol->rva->value;
                        e.value["target_bytes"] = *symbol->size;
                        append(std::move(e));
                        return {};
                    }
                    view_owner = linked_view_owner(*symbol);
                } else {
                    view_owner = project_definition_view_owner(model, image, *symbol, control, reads);
                }
                if (view_owner) {
                    if (e.sample.disposition == ReportDisposition::Included)
                        e.sample.disposition = ReportDisposition::View;
                    e.sample.owner = *view_owner;
                }
            }
            // A view is part of its owner, whatever a link says about the same address.
            const auto link = numbered && e.sample.disposition != ReportDisposition::View ? numbered->link : std::nullopt;
            auto target = original_side(unit, selector, observed);
            if (options.linked_source)
                e.value["linked_layout"]["target"] = linked_layout_location_json(
                    static_cast<std::uint32_t>(target.address - image.image_base()), target.size, target.extent_source);
            if (replica_routes)
                e.value["name"] = target.name; // The emitted single-definition linkage; symbol_id keeps the copy.
            const auto discovery=replicas.inspect(target,object,control);
            // Publication must not silently vary optional evidence under memory
            // pressure. Interactive captures can expose an incomplete hint.
            if(discovery.status==ReplicaSearchStatus::AllocationLimit)throw std::bad_alloc{};
            e.value["replica_discovery"]=replica_discovery_json(discovery);
            e.sample.target_bytes = target.size;
            e.sample.target_ranges.clear();
            if (target.size)
                e.sample.target_ranges = {{target.address, target.size}};
            if (!object) {
                e.sample.state = ReportState::Incomplete;
                e.sample.analysis_complete = false;
                e.value["diagnostics"].push_back(std::string(incomplete_text::object_unavailable));
                missing(e, unit, target, nullptr);
                append(std::move(e));
                return {};
            }
            SymbolPair pair;
            try {
                if (link) pair = {*link, PairingRule::Link};
                else {
                    pair = select_base_pair(*object, model, target, {}, control);
                    // A static guard's number does not say which of its function's guards it is: only links pair it.
                    if (numbered && pair.rule == PairingRule::Exact && static_guard_scope(target.name))
                        throw MissingRebuiltDefinition("Nothing refers to this static guard in a way that says which rebuilt one it is");
                    // Numbers repeat between builds, and links put the one with this number elsewhere.
                    if (numbered && pair.rule == PairingRule::Exact) {
                        bool elsewhere = false;
                        if (numbered->placed_at) {
                            const auto at = numbered->placed_at->find(pair.index);
                            elsewhere = at != numbered->placed_at->end() &&
                                        std::uint64_t(at->second) + image.image_base() != target.address;
                            if (elsewhere)
                                e.value["name_refused"] = {{"base_name", object->symbols()[pair.index].name},
                                                           {"base_symbol_index", pair.index},
                                                           {"linked_rva", at->second}};
                        } else elsewhere = numbered->placed->contains(pair.index);
                        if (elsewhere)
                            throw MissingRebuiltDefinition("Nothing refers to this compiler-numbered symbol in a way that says which rebuilt one it is");
                    }
                }
            } catch (const MissingRebuiltDefinition& error) {
                e.sample.state = ReportState::TargetOnly;
                e.sample.analysis_complete = target.diagnostics.empty();
                e.sample.extent_confirmed = stated_extent(target.extent_source);
                e.sample.placement_matches = true;
                e.sample.strict_percent = e.sample.code_only_percent = 0;
                e.value["target_va"] = target.address;
                e.value["target_rva"] = target.address - image.image_base();
                e.value["diagnostics"].push_back(error.what());
                missing(e, unit, target, object);
                append(std::move(e));
                return {};
            }
            paired = pair.index;
            e.value["target_rva"] = target.address - image.image_base();
            captured_base = read_base(*object, pair.index, e, &target);
            auto& base = *captured_base;
            annotate_generated_symbol(base, model.toolchain(), control);
            resolve_reference_addresses(base, model, control, unit.id);
            if (numbered) apply_numbered_names(target, *numbered->names);
            const auto rebuilt_size = base.size;
            if (trim_fill(target, base, function_symbol(model, target.native_symbol), model.toolchain(), control))
                e.value["extent_provisional"] = true;
            if (!options.linked_source) match_unnamed_data(target, base, *object, image, model.toolchain(), control);
            match_repeated_bases(target, base, *object, pair.index, &image, model.toolchain(), control,
                                 options.linked_source ? &options.linked_source->image() : nullptr);
            if (const auto left_out = rebuilt_size - base.size; left_out && target.storage != Storage::Code) {
                // What it scored with the padding counted, so the report still has both.
                auto padded = base;
                padded.size = rebuilt_size;
                if (!padded.bytes.empty()) padded.bytes.resize(static_cast<std::size_t>(rebuilt_size));
                auto raw_options = comparison;
                raw_options.mask_settings_resolved = true;
                const auto whole = compare(target, padded, raw_options, control);
                e.value["padding_left_out"] = left_out;
                e.value["strict_percent_with_padding"] = whole.strict_percent;
                e.value["code_only_percent_with_padding"] = whole.code_only_percent;
            }
            if (link) settle_linked_extent(target, base);
            auto opts = comparison;
            std::optional<ProjectMaskBinding> binding;
            if (mask_registry.configured())
                binding = bind(e, opts, unit, &target, object, pair.index, &base);
            e.value["pairing_rule"] = pairing_rule_label(pair.rule);
            e.value["base_symbol_index"] = pair.index;
            auto labels = options.linked_source ? std::nullopt : code_labels.inputs(model, *object, pair.index, target, base, control, opts);
            auto& left = labels ? labels->original : target;
            auto& right = labels ? labels->rebuilt : base;
            const auto scopes = DataRecordPair::capture(left, right, model.toolchain(), control);
            if (scopes) {
                const auto result = compare_data_record_pair(*scopes, opts, control);
                if (reference_links) collect_reference_links(target, base, result.allocation, 0, pair.index, *reference_links);
                if (binding) {
                    binding->usefulness = assess_project_masks(*binding, result.allocation, control);
                    e.value["mask_binding"] = mask_binding_json(*binding, false, true);
                }
                report_detail::record_scopes(*this, unit, e, result, object->symbols()[pair.index], opts, object_domain,
                                             options.linked_source.has_value());
            } else {
                const auto result = storage_detail::compare_with_target_layout(left, right, opts, control);
                if (reference_links) collect_reference_links(target, base, labels && labels->raw_code ? *labels->raw_code : result,
                                                             0, pair.index, *reference_links);
                if (binding) {
                    binding->usefulness = assess_project_masks(*binding, result, control);
                    e.value["mask_binding"] = mask_binding_json(*binding, false, true);
                }
                if (result.data_statistics)
                    e.sample.kind = ReportKind::Data;
                measured(e, left, right, result);
                if (!result.data_statistics)
                    owned_ranges(unit, target, base, e, &opts);
                else if (options.linked_source)
                    coff_tail_geometry(e, base, object->symbols()[pair.index]);
            }
        } catch (const ValidationError& error) {
            discard_after(scope_begin);
            padding_active = previous_padding;
            mask_registry.unavailable(unit.id);
            if (observed.available) {
                if (options.linked_source)
                    e.value["linked_layout"]["target"] = linked_layout_location_json(
                        static_cast<std::uint32_t>(observed.address - image.image_base()), observed.size,
                        observed.extent_source, false);
                e.sample.target_bytes = observed.size;
                e.sample.target_ranges.clear();
                if (observed.size)
                    e.sample.target_ranges = {{observed.address, observed.size}};
                if (observed.storage != Storage::Code)
                    e.sample.kind = ReportKind::Data;
                e.value["target_va"] = observed.address;
                e.value["target_rva"] = observed.address - image.image_base();
                e.value["target_extent_source"] = static_cast<int>(observed.extent_source);
            }
            e.sample.state = ReportState::Incomplete;
            e.sample.analysis_complete = e.sample.extent_confirmed = e.sample.placement_matches = false;
            e.sample.strict_percent.reset();
            e.sample.code_only_percent.reset();
            e.sample.target_strict_percent.reset();
            e.sample.target_code_only_percent.reset();
            e.sample.base_bytes = 0;
            e.sample.base_only_ranges.clear();
            e.sample.base_only_space.clear();
            e.mask.reset();
            for (const auto* field : {"rows", "data_measures", "masked_measures", "padding_analysis", "padding_applied",
                                      "data_record_scope", "base_only_coordinates", "physical_comparison",
                                      "mask_binding", "row_count", "rows_complete", "executable_measures"})
                e.value.erase(field);
            e.value["target_bounds_available"] = observed.available || !e.sample.target_ranges.empty();
            e.value["target_bytes"] = e.sample.target_ranges.empty() ? Json(nullptr) : Json(e.sample.target_bytes);
            e.value["base_bytes"] = nullptr;
            e.value["data_scope"] = "unavailable";
            e.value["comparison_available"] = false;
            e.value["diagnostics"].push_back(error.what());
            // Without a link this has no counterpart anyone can name, which the Diff window's list says.
            if (numbered && !paired) e.value["numbered_unpaired"] = true;
            if (object && observed.available) {
                try {
                    // Pair identity uses admitted native metadata, not payload
                    // equality. A refused original capture must not turn this
                    // known counterpart into an unrelated base-only symbol.
                    if (!paired) {
                        SymbolInput counterpart;
                        counterpart.name = symbol ? symbol->name : member->name;
                        counterpart.native_symbol = symbol ? symbol->id : group->body_symbol_id;
                        counterpart.native_owner = owner->id;
                        counterpart.native_unit = unit.id;
                        if (member)
                            counterpart.native_member = member->id;
                        if (emission)
                            counterpart.native_emission = emission->id;
                        const auto pair = select_base_pair(*object, model, counterpart, {}, control);
                        paired = pair.index;
                        e.value["pairing_rule"] = pairing_rule_label(pair.rule);
                    }
                    e.value["base_symbol_index"] = *paired;
                    if (!captured_base)
                        captured_base = read_base(*object, *paired, e);
                    const auto& base = *captured_base;
                    e.sample.base_bytes = base.size;
                    e.value["base_bytes"] = base.size;
                    e.value["base_name"] = base.name;
                    e.value["base_extent_source"] = static_cast<int>(base.extent_source);
                    if (e.sample.kind == ReportKind::Data && base.size > observed.size) {
                        e.sample.base_only_ranges = {{observed.size, base.size - observed.size}};
                        e.sample.target_strict_percent = e.sample.target_code_only_percent = 0;
                        coff_tail_geometry(e, base, object->symbols()[*paired]);
                    }
                } catch (const ValidationError& pairing_error) {
                    e.value["diagnostics"].push_back(std::string("Reading the counterpart after refusal: ") +
                                                     pairing_error.what());
                }
            }
        }
        e.value["owner_id"] = e.sample.owner;
        if (options.linked_source && paired && captured_base && e.sample.disposition == ReportDisposition::Included &&
            e.value.value("base_payload_available", false) && e.value.contains("physical_comparison")) {
            const auto& rebuilt = object->symbols()[*paired];
            if (rebuilt.function() && rebuilt.section)
                for (const auto& range : captured_base->storage_ranges) {
                    detail::task_checkpoint(control);
                    if (range.kind != StorageRangeKind::Data || !range.size ||
                        std::uint64_t(range.offset) + range.size > captured_base->size) continue;
                    const auto at = std::uint64_t(rebuilt.value) + range.offset;
                    linked_storage.try_emplace(std::pair{*rebuilt.section, at}, RebuiltStorageRange{at + range.size, entries.size()});
                }
        }
        append(std::move(e));
        return paired;
    }
};
} // namespace
namespace
{
// Persistent report keys (plan P9): everything but the unit inputs.
std::optional<Json> report_cache_base(const ProjectReadView& model, const PeImage& image,
                                      const ProjectReportOptions& options, std::string_view tool_identity,
                                      std::string_view mapping = {})
{
    if (options.linked_source || options.mask_configuration || options.type_servers || options.type_snapshot ||
        options.discover_type_servers || options.preferences || options.unit_update || tool_identity.empty() ||
        model.digest().empty())
        return std::nullopt;
    Json key{{"schema", "diffzilla.diff-report-cache-key"},
             {"version", 7},
             {"tool", tool_identity},
             {"project", !mapping.empty()                ? std::string(mapping)
                         : options.content_digest.empty() ? model.digest()
                                                          : options.content_digest},
             {"image", image.sha256()}, {"settings", model.diff_configuration().digest()}};
    const auto optional_path = [](const std::optional<std::filesystem::path>& p) {
        return p ? Json(utf8(*p)) : Json(nullptr);
    };
    key["options"] = {{"unit", options.unit ? Json(*options.unit) : Json(nullptr)},
                      {"rebuilt_root", optional_path(options.rebuilt_root)},
                      {"rebuilt_object", optional_path(options.rebuilt_object)},
                      {"library_root", optional_path(options.library_root)},
                      {"masks", options.masks ? Json(*options.masks) : Json(nullptr)},
                      {"row_limit", options.row_limit},
                      {"instruction_limit", options.instruction_limit},
                      {"alignment_cells", options.alignment_cells},
                      {"padding", options.padding ? Json(padding_policy_name(*options.padding)) : Json(nullptr)},
                      {"show_padding", options.show_padding},
                      {"data_view_symbol", options.data_view_symbol ? Json(*options.data_view_symbol) : Json(nullptr)},
                      {"data_view",
                       {static_cast<int>(options.data_view.mode), static_cast<int>(options.data_view.encoding),
                        options.data_view.word_size, options.data_view.row_limit, options.data_view.show_padding}},
                      {"original_image_byte_limit", options.original_image_byte_limit},
                      {"original_image_reference_limit", options.original_image_reference_limit}};
    if (!options.more_library_roots.empty()) {
        auto& roots = key["options"]["more_library_roots"] = Json::array();
        for (const auto& root : options.more_library_roots) roots.push_back(utf8(root));
    }
    return key;
}
// File evidence: the resolved path and the bytes behind it, or why it is absent.
struct CacheEvidence {
    const NativeTaskControl* control = nullptr;
    std::uintmax_t total = 0;
    Json file(const std::filesystem::path& file)
    {
        constexpr std::uintmax_t file_limit = 512ull * 1024 * 1024;
        Json out{{"path", utf8(file)}};
        std::error_code error;
        const auto status = std::filesystem::status(file, error);
        if (error || !std::filesystem::exists(status)) {
            out["missing"] = true;
            return out;
        }
        if (!std::filesystem::is_regular_file(status))
            throw ValidationError("Report cache input is not a regular file");
        const auto size = std::filesystem::file_size(file);
        if (size > file_limit || total > 4 * file_limit - size)
            throw ExportLimitError("Report cache input bytes exceeded");
        total += size;
        detail::note_output_read(detail::OutputRead::CacheEvidence, file);
        std::ifstream stream(file, std::ios::binary);
        std::vector<std::byte> bytes(static_cast<std::size_t>(size));
        if (!stream || !stream.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(size)) ||
            stream.peek() != std::char_traits<char>::eof())
            throw ValidationError("Report cache input changed while it was read");
        detail::task_checkpoint(control);
        out["size"] = size;
        out["sha256"] = sha256(std::span<const std::byte>(bytes));
        return out;
    }
};
// Proofs of these features read rows of other modules (fold routing, weak
// contexts, replicas, storage relations, data views, patches, section groups),
// and their budgets depend on the whole mapping. A unit of a mapping that uses
// one is keyed by the whole mapping.
bool unit_scoped_mapping(const ProjectReadView& model)
{
    static const std::set<std::string, std::less<>> local{"absolute-references", "generated-symbol-roles",
                                                          "library-modules", "toolchain"};
    for (const auto& [feature, version] : model.required_features())
        if (!local.contains(feature)) return false;
    return model.fold_groups().empty() && model.fold_members().empty() && model.fold_emissions().empty() &&
           model.fold_choices().empty();
}
// The mapping rows one comparison unit can read, outside the files that every
// unit reads in common:
//   - the contributions of its module, and any contribution overlapping one;
//   - the symbols placed in them, and the reference fields touching them;
//   - each reference target, with the contribution that holds it;
//   - the record counts, which bound the pairing work of alias candidates, and
//     the length of every name for a unit with anonymous-namespace symbols;
//   - and, checked when a cached unit is read, every mapped symbol whose name
//     the unit's rebuilt object uses, because pairing and external references
//     resolve those by name.
class UnitScopes
{
  public:
    UnitScopes(const ProjectReadView& model, const NativeTaskControl* control) : control_(control)
    {
        for (const auto& value : model.contributions()) {
            detail::task_checkpoint(control);
            contributions_.push_back(&value);
            contribution_ids_.emplace(value.id, &value);
            modules_[value.module_id].push_back(&value);
        }
        std::ranges::sort(contributions_, {}, [](const Contribution* c) { return c->rva.value; });
        std::uint64_t reach = 0;
        for (const auto* value : contributions_)
            reaches_.push_back(reach = std::max(reach, std::uint64_t(value->rva.value) + value->size));
        for (const auto& value : model.symbols()) {
            detail::task_checkpoint(control);
            symbol_ids_.emplace(value.id, &value);
            names_[value.name].push_back(&value);
            if (!value.contribution_id.empty()) owned_[value.contribution_id].push_back(&value);
            if (value.rva) located_.push_back(&value);
            name_bytes_ += value.name.size();
        }
        std::ranges::sort(located_, {}, [](const ProjectSymbol* s) { return s->rva->value; });
        for (const auto& value : model.references()) {
            detail::task_checkpoint(control);
            references_.push_back(&value);
        }
        std::ranges::sort(references_, {}, [](const ProjectReference* r) { return r->source.value; });
        counts_ = {std::to_string(symbol_ids_.size()), std::to_string(contributions_.size()),
                   std::to_string(references_.size())};
    }
    std::string unit(const ComparisonUnit& unit) const
    {
        std::set<const Contribution*> scope;
        const auto own = modules_.find(unit.module_id);
        if (own != modules_.end())
            for (const auto* value : own->second) {
                const auto begin = std::uint64_t(value->rva.value), end = begin + value->size;
                // Every contribution that starts before this one ends and reaches past its start.
                auto at = std::ranges::lower_bound(contributions_, end, {}, [](const Contribution* c) {
                    return std::uint64_t(c->rva.value);
                });
                for (auto n = std::size_t(at - contributions_.begin()); n-- > 0 && reaches_[n] > begin;) {
                    detail::task_checkpoint(control_);
                    const auto* other = contributions_[n];
                    if (std::uint64_t(other->rva.value) + other->size > begin || other == value) scope.insert(other);
                }
                scope.insert(value);
            }
        std::vector<const Contribution*> ordered(scope.begin(), scope.end());
        std::ranges::sort(ordered, {}, &Contribution::id);
        std::string text;
        std::set<const ProjectSymbol*> symbols;
        std::set<const ProjectReference*> references;
        for (const auto* value : ordered) {
            add(text, 'C', detail::saved_row(*value));
            const auto begin = std::uint64_t(value->rva.value), end = begin + value->size;
            if (const auto found = owned_.find(value->id); found != owned_.end())
                symbols.insert(found->second.begin(), found->second.end());
            for (auto at = std::ranges::lower_bound(located_, begin, {}, [](const ProjectSymbol* s) {
                     return std::uint64_t(s->rva->value);
                 });
                 at != located_.end() && (*at)->rva->value < end; ++at)
                symbols.insert(*at);
            // A four-byte field touches the range when it starts up to three bytes before it.
            for (auto at = std::ranges::lower_bound(references_, begin < 3 ? 0 : begin - 3, {},
                                                    [](const ProjectReference* r) {
                                                        return std::uint64_t(r->source.value);
                                                    });
                 at != references_.end() && (*at)->source.value < end; ++at)
                references.insert(*at);
        }
        std::vector<const ProjectSymbol*> symbol_rows(symbols.begin(), symbols.end());
        std::ranges::sort(symbol_rows, {}, &ProjectSymbol::id);
        bool anonymous = false;
        for (const auto* value : symbol_rows) {
            detail::task_checkpoint(control_);
            add(text, 'S', detail::saved_row(*value));
            anonymous = anonymous || anonymous_namespace_key(value->name, control_).has_value();
        }
        std::vector<const ProjectReference*> reference_rows(references.begin(), references.end());
        std::ranges::sort(reference_rows, {}, &ProjectReference::id);
        for (const auto* value : reference_rows) {
            detail::task_checkpoint(control_);
            add(text, 'R', detail::saved_row(*value));
            target(text, value->target_id);
        }
        add(text, '#', counts_);
        if (anonymous) add(text, 'N', {std::to_string(name_bytes_)});
        return sha256(text);
    }
    // The mapped symbols that the given rebuilt names resolve to.
    std::string names(const Json& names) const
    {
        std::string text;
        for (const auto& value : names) {
            detail::task_checkpoint(control_);
            const auto& name = value.get_ref<const std::string&>();
            add(text, 'n', {name});
            if (const auto found = names_.find(name); found != names_.end()) {
                auto rows = found->second;
                std::ranges::sort(rows, {}, &ProjectSymbol::id);
                for (const auto* symbol : rows) symbol_with_owner(text, *symbol);
            }
            constexpr std::string_view anchor = stored_format::anchor_prefix;
            if (name.starts_with(anchor)) contribution(text, std::string_view(name).substr(anchor.size()));
        }
        return sha256(text);
    }

  private:
    static void add(std::string& text, char tag, const std::vector<std::string>& row)
    {
        text += tag;
        for (const auto& cell : row) {
            text += '\x1f';
            text += cell;
        }
        text += '\x1e';
    }
    void contribution(std::string& text, std::string_view id) const
    {
        if (const auto found = contribution_ids_.find(id); found != contribution_ids_.end())
            add(text, 'U', detail::saved_row(*found->second));
        else
            add(text, '?', {std::string(id)});
    }
    void symbol_with_owner(std::string& text, const ProjectSymbol& symbol) const
    {
        add(text, 'T', detail::saved_row(symbol));
        if (!symbol.contribution_id.empty()) contribution(text, symbol.contribution_id);
    }
    void target(std::string& text, std::string_view id) const
    {
        if (id.starts_with("anchor:")) return contribution(text, id.substr(7));
        if (const auto found = symbol_ids_.find(id); found != symbol_ids_.end())
            return symbol_with_owner(text, *found->second);
        contribution(text, id);
    }
    const NativeTaskControl* control_;
    std::vector<const Contribution*> contributions_;
    std::vector<std::uint64_t> reaches_;
    std::map<std::string_view, const Contribution*, std::less<>> contribution_ids_;
    std::map<std::string_view, std::vector<const Contribution*>, std::less<>> modules_;
    std::map<std::string_view, const ProjectSymbol*, std::less<>> symbol_ids_;
    std::map<std::string_view, std::vector<const ProjectSymbol*>, std::less<>> names_, owned_;
    std::vector<const ProjectSymbol*> located_;
    std::vector<const ProjectReference*> references_;
    std::vector<std::string> counts_;
    std::size_t name_bytes_ = 0;
};
// Every name in the rebuilt object, sorted, for UnitScopes::names.
Json object_names(const Object& object)
{
    std::set<std::string_view> names;
    for (const auto& symbol : object.symbols())
        if (!symbol.name.empty()) names.insert(symbol.name);
    Json out = Json::array();
    for (const auto name : names) out.push_back(std::string(name));
    return out;
}
const LibraryModule* library_of(const std::optional<LibraryModules>& libraries, const ComparisonUnit& unit)
{
    if (libraries)
        if (const auto found = libraries->modules.find(unit.module_id); found != libraries->modules.end())
            return &found->second;
    return nullptr;
}
Json unit_cache_input(const ProjectReadView& model, const ComparisonUnit& unit, const LibraryModule* library,
                      const ProjectReportOptions& options, CacheEvidence& evidence)
{
    Json row = Json::object();
    try {
        row["input"] = evidence.file(detail::ordered_input_path(
            unit_input_file(model, unit, library, options),
            evidence.control ? evidence.control->stop_token : std::stop_token{}));
    } catch (const ExportLimitError&) {
        throw;
    } catch (const ValidationError& error) {
        row["input"] = {{"error", error.what()}};
    }
    if (const auto pdb = configured_type_pdb_path(model, unit.id, options.rebuilt_root))
        row["pdb"] = evidence.file(*pdb);
    return row;
}
Json ranges_json(const std::vector<ReportRange>& ranges)
{
    Json out = Json::array();
    for (const auto& r : ranges)
        out.push_back({r.start, r.size});
    return out;
}
std::vector<ReportRange> ranges_from(const Json& value)
{
    std::vector<ReportRange> out;
    for (const auto& r : value)
        out.push_back({r.at(0).get<std::uint64_t>(), r.at(1).get<std::uint64_t>()});
    return out;
}
Json percent_json(const std::optional<double>& value) { return value ? Json(*value) : Json(nullptr); }
std::optional<double> percent_from(const Json& value)
{
    return value.is_null() ? std::nullopt : std::optional<double>(value.get<double>());
}
// Exact round trip of one captured scope: the sample, its mask sample and its JSON row.
Json entry_json(const Entry& e)
{
    const auto& s = e.sample;
    Json sample{{"id", s.id},
                {"unit", s.unit},
                {"module", s.module},
                {"section", s.section},
                {"owner", s.owner},
                {"kind", static_cast<int>(s.kind)},
                {"disposition", static_cast<int>(s.disposition)},
                {"state", static_cast<int>(s.state)},
                {"flags", {s.count_symbol, s.analysis_complete, s.extent_confirmed, s.placement_matches,
                           s.probable_padding, s.ignore_padding_findings}},
                {"strict", percent_json(s.strict_percent)},
                {"code_only", percent_json(s.code_only_percent)},
                {"target_strict", percent_json(s.target_strict_percent)},
                {"target_code_only", percent_json(s.target_code_only_percent)},
                {"target_bytes", s.target_bytes},
                {"base_bytes", s.base_bytes},
                {"target_space", s.target_space},
                {"base_only_space", s.base_only_space},
                {"target_ranges", ranges_json(s.target_ranges)},
                {"base_only_ranges", ranges_json(s.base_only_ranges)}};
    Json mask = nullptr;
    if (e.mask)
        mask = {{"unit", e.mask->unit},
                {"id", e.mask->id},
                {"target_exclusions", ranges_json(e.mask->target_exclusions)},
                {"base_only_exclusions", ranges_json(e.mask->base_only_exclusions)},
                {"target_strict", percent_json(e.mask->target_strict_percent)},
                {"target_code_only", percent_json(e.mask->target_code_only_percent)}};
    return {{"sample", std::move(sample)}, {"mask", std::move(mask)}, {"value", e.value}};
}
Entry entry_from(const Json& value)
{
    Entry e;
    const auto& s = value.at("sample");
    auto& out = e.sample;
    out.id = s.at("id").get<std::string>();
    out.unit = s.at("unit").get<std::string>();
    out.module = s.at("module").get<std::string>();
    out.section = s.at("section").get<std::string>();
    out.owner = s.at("owner").get<std::string>();
    out.kind = static_cast<ReportKind>(s.at("kind").get<int>());
    out.disposition = static_cast<ReportDisposition>(s.at("disposition").get<int>());
    out.state = static_cast<ReportState>(s.at("state").get<int>());
    const auto& flags = s.at("flags");
    out.count_symbol = flags.at(0).get<bool>();
    out.analysis_complete = flags.at(1).get<bool>();
    out.extent_confirmed = flags.at(2).get<bool>();
    out.placement_matches = flags.at(3).get<bool>();
    out.probable_padding = flags.at(4).get<bool>();
    out.ignore_padding_findings = flags.at(5).get<bool>();
    out.strict_percent = percent_from(s.at("strict"));
    out.code_only_percent = percent_from(s.at("code_only"));
    out.target_strict_percent = percent_from(s.at("target_strict"));
    out.target_code_only_percent = percent_from(s.at("target_code_only"));
    out.target_bytes = s.at("target_bytes").get<std::uint64_t>();
    out.base_bytes = s.at("base_bytes").get<std::uint64_t>();
    out.target_space = s.at("target_space").get<std::string>();
    out.base_only_space = s.at("base_only_space").get<std::string>();
    out.target_ranges = ranges_from(s.at("target_ranges"));
    out.base_only_ranges = ranges_from(s.at("base_only_ranges"));
    if (const auto& m = value.at("mask"); !m.is_null()) {
        ReportMaskSample mask;
        mask.unit = m.at("unit").get<std::string>();
        mask.id = m.at("id").get<std::string>();
        mask.target_exclusions = ranges_from(m.at("target_exclusions"));
        mask.base_only_exclusions = ranges_from(m.at("base_only_exclusions"));
        mask.target_strict_percent = percent_from(m.at("target_strict"));
        mask.target_code_only_percent = percent_from(m.at("target_code_only"));
        e.mask = std::move(mask);
    }
    e.value = value.at("value");
    return e;
}
constexpr std::string_view unit_cache_schema = "diffzilla.diff-report-unit-cache";
std::optional<Json> read_unit_cache(const std::filesystem::path& directory, const std::string& key)
{
    const auto file = directory / (key + ".json");
    std::error_code error;
    if (!std::filesystem::is_regular_file(file, error))
        return std::nullopt;
    try {
        std::ifstream stream(file, std::ios::binary);
        auto value = Json::parse(stream);
        if (value.at("schema").get<std::string>() != unit_cache_schema || value.at("version").get<int>() != 7 ||
            value.at("key").get<std::string>() != key)
            return std::nullopt;
        return value;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}
// Best effort: a failed write leaves no entry. An entry under the same key holds
// the same content, so replacing one (for example a damaged one) is safe.
void write_unit_cache(const std::filesystem::path& directory, const std::string& key, const Json& value)
{
    std::error_code error;
    std::filesystem::create_directories(directory, error);
    const auto file = directory / (key + ".json");
    if (error)
        return;
    const auto temporary = directory / (key + ".json.tmp-" +
                                        std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    {
        std::ofstream stream(temporary, std::ios::binary);
        stream << value.dump(-1, ' ', false, Json::error_handler_t::replace);
        stream.close();
        if (!stream) {
            std::filesystem::remove(temporary, error);
            return;
        }
    }
    std::filesystem::rename(temporary, file, error);
    if (error)
        std::filesystem::remove(temporary, error);
}
// A diagnostic in a unit's rows that carries the shared input limit marker: its
// outcome depends on what earlier units retained. Such a unit is never stored,
// and meeting one after a replay restarts the report without reuse. The marker,
// not the message wording, decides this.
bool has_shared_input_limit(const Json& value)
{
    if (value.is_array()) {
        for (const auto& item : value)
            if (has_shared_input_limit(item))
                return true;
        return false;
    }
    if (!value.is_object())
        return false;
    for (const auto& [name, item] : value.items()) {
        if (name == "diagnostics" && item.is_array())
            for (const auto& diagnostic : item) {
                if (!diagnostic.is_string())
                    continue;
                const auto& text = diagnostic.get_ref<const std::string&>();
                if (text.find(shared_input_limit_marker) != std::string::npos)
                    return true;
            }
        if (has_shared_input_limit(item))
            return true;
    }
    return false;
}
struct UnitCacheRestart {};

using report_detail::OwnerProgress;
using report_detail::owner_progress;
Json progress_json(const OwnerProgress& progress)
{
    return {{"symbols", progress.symbols},
            {"fully_matched_symbols", progress.matched_symbols},
            {"generated_with_owner", progress.generated_with_owner}};
}
} // namespace
ProjectReport project_report_once(const ProjectReadView& public_model, const PeImage& public_image,
                                  ProjectReportOptions options, const NativeTaskControl* control);
ProjectReport project_report(const ProjectReadView& model, const PeImage& image, ProjectReportOptions options,
                             const NativeTaskControl* control)
{
    if (options.unit_cache) {
        auto attempt = options;
        try {
            return project_report_once(model, image, std::move(attempt), control);
        } catch (const UnitCacheRestart&) {
            options.unit_cache.reset();
        }
    }
    return project_report_once(model, image, std::move(options), control);
}
ProjectReport project_report_once(const ProjectReadView& public_model, const PeImage& public_image,
                                  ProjectReportOptions options, const NativeTaskControl* control)
{
    const auto model = public_model;
    const auto image = public_image;
    if (!model.structurally_validated() || model.image().sha256 != image.sha256() ||
        model.image().image_base != image.image_base() || model.image().image_size != image.image_size())
        throw ValidationError("Native report requires the mapping's verified original image");
    if (options.mask_configuration && !options.linked_source)
        throw ValidationError("An external mask configuration requires a linked report source");
    if (options.linked_source) {
        if (options.rebuilt_object || options.rebuilt_root || options.library_root || !options.more_library_roots.empty())
            throw ValidationError("Linked report inputs cannot be combined with object/root path overrides");
        for (const auto& input : options.linked_source->evidence().objects)
            if (!input.input.comparison_unit.empty() &&
                resolve_comparison_unit(model, input.input.comparison_unit).id != input.input.comparison_unit)
                throw ValidationError("Linked input bindings require exact comparison-unit IDs");
    }
    if (options.unit_update && (!options.update_bytes || options.update_bytes > 32 * 1024 * 1024))
        throw ValidationError("Unit progress requires a presentation limit between 1 byte and 32 MiB");
    // Reviewed replica routing is prepared once; refusal publishes no report.
    // This thread's count: another thread may materialize a copy of the same view meanwhile.
    const auto before = detail::materializations_on_this_thread();
    Builder builder(model, image, std::move(options), control);
    auto replica_routes = project_replica_routes(model, image, control);
    builder.replica_routes = std::move(replica_routes);
    // A second report on the same cache, which the page never starts, runs without it.
    std::unique_lock<std::mutex> cache_lock;
    if (builder.options.linked_source && builder.options.original_cache) {
        auto& cache = LinkedOriginalCacheAccess::data(*builder.options.original_cache);
        cache_lock = std::unique_lock(cache.in_use, std::try_to_lock);
        if (cache_lock.owns_lock()) {
            cache.admit(model, image, builder.options.original_image_byte_limit,
                        builder.options.original_image_reference_limit, control);
            builder.cache = &cache;
            builder.reads = &*cache.storage;
        }
    }
    if (!builder.cache || builder.options.check_original_cache)
        builder.storage.emplace(model, image, control);
    if (!builder.reads)
        builder.reads = &*builder.storage;
    if (model.required_features().contains("grouped-section-names"))
        builder.grouped_sections.emplace(grouped_section_names(model, {}, control));
    std::vector<ComparisonUnit> units;
    if (builder.options.unit)
        units.push_back(resolve_comparison_unit(model, *builder.options.unit));
    else
        units = project_comparison_units(model, control);
    if (builder.options.rebuilt_capture && (units.size()!=1 || !builder.options.rebuilt_object || builder.options.linked_source
        || builder.options.discover_type_servers || builder.options.type_snapshot))
        throw ValidationError("A retained object needs one object path and one comparison unit.");
    if(builder.options.rebuilt_capture)builder.options.unit_cache.reset();
    if (builder.options.rebuilt_object && units.size() != 1)
        throw ValidationError("A rebuilt object override requires one report unit");
    std::ranges::sort(units, {}, &ComparisonUnit::id);
    UnitTypeServers::Files defaults;
    if (!builder.options.type_servers)
        for (const auto& unit : units)
            if (const auto file = configured_type_pdb_path(model, unit.id, builder.options.rebuilt_root))
                defaults.emplace(unit.id, *file);
    const auto type_selections = builder.options.type_servers.value_or(capture_unit_type_servers(defaults, control));
    if (builder.options.type_snapshot &&
        builder.options.type_snapshot->selections().digest() != type_selections.digest())
        throw ValidationError("PDB selections have changed since they were read; refresh build inputs");
    for (const auto& [id, file] : type_selections.files()) {
        const auto selected = resolve_comparison_unit(model, id);
        if (selected.id != id)
            throw ValidationError("PDB selections require exact comparison-unit IDs");
    }
    UnitTypeServerInputs type_inputs(type_selections, builder.options.discover_type_servers);
    const auto type_available = [&](std::size_t previous) {
        if (!builder.options.type_snapshot)
            return type_inputs.available(previous);
        constexpr std::size_t maximum = retained_inputs_limit;
        const auto retained = builder.options.type_snapshot->retained_bytes();
        if (previous > maximum || retained > maximum - previous)
            throw ExportLimitError("Storage limit for report PDB selections exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
        return maximum - previous - retained;
    };

    report_detail::WeakRegistry weak_registry({builder.comparison.criteria.storage, builder.comparison.criteria.relax_externals});
    Json unit_rows = Json::array();
    // Library modules (plan 6.5) compare with their archive member and are
    // totalled apart from decompilation progress.
    std::optional<LibraryModules> libraries;
    std::map<StableId, std::string, std::less<>> module_origins;
    for (const auto& module : model.modules())
        if (module.origin != ModuleOrigin::Object)
            module_origins.emplace(module.id, std::string(module_origin_name(module.origin)));
    if (model.required_features().contains("library-modules")) libraries.emplace(library_modules(model, {}, control));
    std::vector<ReportSample> program_samples, library_samples;
    std::vector<ReportMaskSample> program_masks, library_masks;
    const auto weak_context = ProjectWeakDeclarations::prepare(model, control);
    const WeakContractPolicy weak_policy{builder.comparison.criteria.storage,
                                         builder.comparison.criteria.relax_externals};
    std::optional<Json> unit_cache_key_base;
    std::optional<UnitScopes> scopes;
    if (builder.options.unit_cache) {
        auto layout_free = builder.options.layout_free_digest;
        // A saved revision retains the files it was read from; a draft does not.
        if (layout_free.empty() && builder.options.content_digest.empty() && unit_scoped_mapping(model) &&
            detail::project_files_digest(model.files().view(), control) == model.digest())
            layout_free = detail::layout_free_digest(model.files().view(), control);
        if (!layout_free.empty() && unit_scoped_mapping(model))
            if ((unit_cache_key_base = report_cache_base(model, image, builder.options,
                                                         builder.options.unit_cache_tool, layout_free))) {
                (*unit_cache_key_base)["scope"] = "unit-rows-v1";
                scopes.emplace(model, control);
            }
        if (!scopes)
            unit_cache_key_base =
                report_cache_base(model, image, builder.options, builder.options.unit_cache_tool);
    }
    CacheEvidence unit_evidence{control};
    bool replayed = false;
    std::size_t reused_units = 0;
    // Units whose object exists but could not be read: nothing of theirs was compared.
    std::size_t unreadable_units = 0;
    GeneratedRoles roles;
    if (model.required_features().contains("generated-symbol-roles"))
        roles = generated_roles(model, {}, control);
    OwnerProgress progress;
    const auto add_progress = [&](Json& row, std::size_t begin) {
        const auto unit = owner_progress(std::span<const std::decay_t<decltype(builder.entries)>::value_type>(builder.entries).subspan(begin), roles, control);
        row["progress"] = progress_json(unit);
        progress.symbols += unit.symbols;
        progress.matched_symbols += unit.matched_symbols;
        progress.generated_with_owner += unit.generated_with_owner;
    };
    std::optional<NumberedLinkContext> link_context;
    const auto resolved_settings=resolved_object_settings(model.diff_configuration(),model);
    const auto& object_settings=resolved_settings->units;
    // diff/own.csv marks by object key and name, read as image mode reads them.
    std::unordered_map<std::string, const DiffOwn*> own_marks;
    std::set<std::string, std::less<>> own_objects;
    for (const auto& mark : model.diff_configuration().own()) {
        own_marks.emplace(mark.object + '\0' + mark.symbol, &mark);
        own_objects.insert(mark.object);
    }
    // The modules the mapping gives each name to, read once when the first COMDAT copy asks (B48). The owner the
    // mapping records decides, so no unit's verdict depends on another unit's comparison.
    std::optional<std::unordered_map<std::string_view, std::set<StableId>>> name_modules;
    const auto modules_of = [&](std::string_view name) -> const std::set<StableId>* {
        if (!name_modules) {
            name_modules.emplace();
            for (const auto& symbol : model.symbols()) {
                detail::task_checkpoint(control);
                if (symbol.contribution_id.empty()) continue;
                if (const auto* owner = find(model.contributions(), symbol.contribution_id, builder.name_index.get()))
                    (*name_modules)[symbol.name].insert(owner->module_id);
            }
        }
        const auto found = name_modules->find(name);
        return found == name_modules->end() ? nullptr : &found->second;
    };
    for (const auto& unit : units) {
        detail::task_progress(control, "report-unit", unit_rows.size(), units.size());
        std::optional<std::string> unit_key;
        if (unit_cache_key_base) {
            try {
                Json key{{"schema", unit_cache_schema},
                         {"base", *unit_cache_key_base},
                         {"unit", unit.id},
                         {"input", unit_cache_input(model, unit, library_of(libraries, unit), builder.options,
                                                    unit_evidence)}};
                if (scopes) key["rows"] = scopes->unit(unit);
                unit_key = sha256(key.dump());
            } catch (const ExportLimitError&) {
                unit_key.reset();
            } catch (const ValidationError&) {
                unit_key.reset();
            }
            constexpr std::size_t maximum = retained_inputs_limit;
            auto cached = unit_key ? read_unit_cache(*builder.options.unit_cache, *unit_key) : std::nullopt;
            // The names the unit's object used must still resolve as they did.
            if (cached && scopes) {
                const auto names = cached->find("names");
                const auto facts = cached->find("name_facts");
                if (names == cached->end() || !names->is_array() || facts == cached->end() || !facts->is_string() ||
                    !std::ranges::all_of(*names, [](const Json& n) { return n.is_string(); }) ||
                    scopes->names(*names) != facts->get<std::string>())
                    cached.reset();
            }
            // A damaged entry is a miss. Read all of it before any of it takes effect.
            std::vector<Entry> cached_entries;
            std::size_t cached_input_bytes = 0;
            bool cached_ready = false, cached_padding = false, cached_library = false;
            if (cached)
                try {
                    report_detail::WeakRegistry(weak_policy).merge(cached->at("weak"));
                    MaskRegistry(builder.options.mask_configuration.value_or(model.diff_configuration()), image.sha256(),
                                 builder.options.masks).merge(cached->at("masks"));
                    cached_input_bytes = cached->at("input_bytes").get<std::size_t>();
                    cached_ready = cached->at("ready").get<bool>();
                    cached_padding = cached->at("padding").get<bool>();
                    cached_library = !cached->at("row").at("library").is_null();
                    for (const auto& value : cached->at("entries")) cached_entries.push_back(entry_from(value));
                } catch (const nlohmann::json::exception&) {
                    cached.reset();
                } catch (const ValidationError&) {
                    cached.reset();
                }
            if (cached && builder.input_bytes <= maximum && cached_input_bytes <= maximum - builder.input_bytes) {
                // Replay in the order the unit produced its effects.
                weak_registry.merge(cached->at("weak"));
                builder.mask_registry.merge(cached->at("masks"));
                builder.input_bytes += cached_input_bytes;
                builder.ready = builder.ready && cached_ready;
                builder.padding_active = builder.padding_active || cached_padding;
                auto row = cached->at("row");
                auto& group_samples = cached_library ? library_samples : program_samples;
                auto& group_masks = cached_library ? library_masks : program_masks;
                const auto replay_begin = builder.entries.size();
                for (auto& entry : cached_entries)
                    builder.append(std::move(entry));
                // A replayed scope meets the same exact check as a compared one.
                builder.demote_unproven_exact(replay_begin);
                for (auto n = replay_begin; n < builder.entries.size(); ++n) {
                    group_samples.push_back(builder.entries[n].sample);
                    if (builder.entries[n].mask)
                        group_masks.push_back(*builder.entries[n].mask);
                }
                // Roles can change without changing the unit's comparison.
                add_progress(row, replay_begin);
                unit_rows.push_back(std::move(row));
                replayed = true;
                ++reused_units;
                continue;
            }
        }
        // Each unit runs against fresh registries; its effects merge afterwards.
        const bool ready_before = std::exchange(builder.ready, true);
        const bool padding_before = std::exchange(builder.padding_active, false);
        const auto input_before = builder.input_bytes;
        report_detail::WeakRegistry unit_weak(weak_policy);
        MaskRegistry unit_masks(builder.options.mask_configuration.value_or(model.diff_configuration()),
                                image.sha256(), builder.options.masks);
        std::swap(builder.mask_registry, unit_masks);
        builder.publish_unit(unit, unit_rows.size(), units.size(), ProjectUnitStage::Started);
        const auto begin = builder.entries.size();
        builder.linked_input.reset();
        builder.linked_masks.reset();
        Json row{{"id", unit.id},
                 {"module_id", unit.module_id},
                 {"name", unit.name},
                 {"object_path", unit.object_path},
                 {"diagnostics", Json::array()}};
        const auto setting = object_settings.find(unit.id);
        row["declared_complete"] = setting != object_settings.end() && setting->second.complete;
        row["translation_unit"] = unit.translation_unit;
        const LibraryModule* library = nullptr;
        if (libraries)
            if (const auto found = libraries->modules.find(unit.module_id); found != libraries->modules.end())
                library = &found->second;
        row["library"] = library ? Json{{"archive", library->archive},
                                        {"member", library_member_selector(*library, unit.object_path)}}
                                 : Json(nullptr);
        if (const auto origin = module_origins.find(unit.module_id); origin != module_origins.end())
            row["origin"] = origin->second;
        std::optional<Object> object;
        std::filesystem::path file;
        // The file and archive member an object came from, for its diff/own.csv key.
        std::filesystem::path own_path;
        std::optional<std::string> own_member;
        UnitTypeServerCapture type_capture;
        std::string type_failure;
        // The linker's own contributions, resources and import tables never come from a rebuilt object.
        const auto named_origin = module_origins.find(unit.module_id);
        const bool object_expected = named_origin == module_origins.end() || library || builder.options.linked_source;
        bool object_unread = false;
        row["object_sha256"] = row["comparison_input_identity"] = row["base_type_evidence"] = nullptr;
        row["type_server_selected"] = type_selections.files().contains(unit.id);

        try {
            if (builder.options.linked_source) {
                const auto& source = *builder.options.linked_source;
                builder.linked_input = source.input(unit.id);
                if (!builder.linked_input)
                    throw ValidationError("The linked inputs assign no .obj file or object in a library to this object");
                const auto& input = source.evidence().objects[*builder.linked_input].input;
                object = input.object;
                own_path = input.path;
                if (input.archive) own_member = input.archive->member_identity;
                row["linked_input_id"] = input.id;
                row["linked_map_object"] = input.map_object;
                row["linked_map_object_hex"] = link_map_bytes_hex(input.map_object);
            } else {
                file = unit_input_file(model, unit, library, builder.options);
                file = detail::ordered_input_path(file, control ? control->stop_token : std::stop_token{});
                auto extension = utf8(file.extension());
                std::ranges::transform(extension, extension.begin(),
                                       [](unsigned char c) { return char(std::tolower(c)); });
                if (builder.options.rebuilt_capture) {
                    object = object_for(*builder.options.rebuilt_capture, model.toolchain(), control);
                } else if (extension == ".lib") {
                    // A library unit names its member; other archives need one too.
                    if (!library)
                        throw ValidationError("An archive input needs a library module record");
                    RebuiltInputLimits limits{.object = object_limits(model.toolchain())};
                    limits.retained_bytes = type_available(builder.input_bytes);
                    auto captured = capture_rebuilt_input(file, library_member_selector(*library, unit.object_path),
                                                          control, limits);
                    if (captured.archive && captured.member)
                        own_member = captured.archive->members()[*captured.member].identity;
                    object = std::move(captured.object);
                } else {
                    auto limits = object_limits(model.toolchain());
                    limits.retained_bytes = type_available(builder.input_bytes);
                    object = load_coff(file, limits, control);
                }
            }
            report_detail::admit_unit_object(row, object, builder.input_bytes, type_available, type_failure, [&](const Object& loaded) {
                if(builder.options.rebuilt_capture) {
                    type_capture.pdb_sha256=loaded.debug_types().type_server_sha256;
                    return loaded;
                }
                return builder.options.type_snapshot
                           ? builder.options.type_snapshot->apply(loaded, unit.id, builder.input_bytes, type_capture, control)
                           : type_inputs.apply(loaded, unit.id, builder.input_bytes, type_capture, control, file);
            });
            builder.object_domain = builder.options.linked_source
                                        ? builder.linked_base_space
                                        : "object:" + sha256(utf8(file)) + ":" + object->sha256();
            if (!builder.options.linked_source) own_path = file;
        } catch (const ValidationError& e) {
            object.reset();
            object_unread = object_expected;
            if (object_expected) row["diagnostics"].push_back(e.what());
            std::error_code exists_error;
            if (object_expected && (builder.options.linked_source || (!file.empty() && std::filesystem::exists(file, exists_error))))
                ++unreadable_units;
        }
        row["selected_pdb_sha256"] = type_capture.pdb_sha256.empty() ? Json(nullptr) : Json(type_capture.pdb_sha256);
        if (builder.options.discover_type_servers) {
            row["discovered_pdb"] = type_capture.discovery.pdb ? Json(type_capture.discovery.pdb->path) : Json(nullptr);
            if (!type_capture.discovery_problem.empty())
                row["diagnostics"].push_back("Type-server discovery: " + type_capture.discovery_problem);
        }
        const auto weak_expected = weak_context.recorded_count(unit.id, control);
        std::optional<std::vector<WeakDeclaration>> weak_target, weak_base;
        std::vector<std::string> weak_diagnostics;
        try {
            weak_target = weak_expected ? weak_context.unit(unit.id, image, builder.listing, control, &builder.weak_reads,
                                                            builder.reads)
                                        : std::vector<WeakDeclaration>{};
        } catch (const ValidationError& error) {
            weak_diagnostics.push_back(std::string("Original resolver declarations: ") + error.what());
        }
        if (object)
            try {
                weak_base = checked_object_weak_declarations(*object, control);
            } catch (const ValidationError& error) {
                weak_diagnostics.push_back(std::string("Rebuilt resolver declarations: ") + error.what());
            }
        else if (!object_expected)
            weak_base.emplace();
        row["weak_declarations"] = unit_weak.observe(std::move(weak_target), std::move(weak_base),
                                                        weak_expected, std::move(weak_diagnostics), control);
        const auto& mask_configuration = builder.options.mask_configuration.value_or(model.diff_configuration());
        if (builder.options.linked_source && builder.mask_registry.enabled() &&
            std::ranges::any_of(mask_configuration.masks(), [&](const auto& mask) {
                return mask.location == DiffMaskLocation::Symbol && mask.image_sha256 == image.sha256() &&
                       (mask.unit.empty() || mask.unit == unit.id);
            }))
            builder.linked_masks = capture_linked_mask_context(
                model, image, *builder.options.linked_source, builder.linked_input, unit.id, mask_configuration,
                object ? &*object : nullptr,
                {builder.options.original_image_byte_limit, builder.options.original_image_reference_limit}, control);
        // A rebuilt object that keeps its own copy of a Single group compares that group here as recorded, with a
        // warning on each of its rows (Model D, D14(b)). The routes go back for the next unit.
        struct RestoreRoutes {
            std::shared_ptr<const ProjectReplicaRoutes>& slot;
            std::shared_ptr<const ProjectReplicaRoutes> full;
            ~RestoreRoutes() { slot = full; }
        } restore_routes{builder.replica_routes, builder.replica_routes};
        std::map<std::string, std::string, std::less<>> kept_notes; // A kept member's entity, its warning.
        if (builder.replica_routes && object) {
            const auto kept = replica_kept_groups(*builder.replica_routes, unit.id, *object);
            if (!kept.empty()) {
                for (const auto& o : replica_omissions(*builder.replica_routes, model, unit.id))
                    if (const auto group = kept.find(o.group); group != kept.end())
                        kept_notes.emplace(o.entity, "Group " + group->second + " is Single, but " + unit.name +
                                                         "'s object has its own copy, so " + unit.name +
                                                         " compares it as recorded");
                builder.replica_routes =
                    std::make_shared<const ProjectReplicaRoutes>(replica_routes_without(*builder.replica_routes, kept));
            }
        }
        // A stale policy is not applied; its group's rows compare as recorded and say why (D10, D20).
        if (builder.replica_routes && !builder.replica_routes->summary.stale.empty())
            for (auto& [id, note] : replica_stale_notes(*builder.replica_routes)) kept_notes.emplace(id, std::move(note));
        builder.linked_storage.clear();
        std::set<std::size_t> consumed;
        std::map<std::size_t, std::size_t> claims;
        std::set<std::string_view> unit_definitions;
        const auto capture = [&](std::string_view id, const Builder::NumberedPairing* numbered = nullptr) {
            const auto pair = builder.definition(unit, id, object ? &*object : nullptr, unit_definitions, numbered);
            const auto index = builder.entries.size() - 1;
            if (pair) {
                consumed.insert(*pair);
                auto& current = builder.entries[index];
                if (current.sample.disposition == ReportDisposition::Included) {
                    const auto [at, unique] = claims.emplace(*pair, index);
                    if (!unique) {
                        builder.invalidate_pairing(at->second);
                        builder.invalidate_pairing(index);
                    }
                }
            }
        };
        bool owns = false;
        try {
            owns = comparison_unit_owns_layout(model, unit);
        } catch (const ValidationError& e) {
            row["diagnostics"].push_back(e.what());
            builder.ready = false;
        }
        std::set<std::string> anchors;
        if (owns)
            for (const auto& owner : model.contributions())
                if (owner.module_id == unit.module_id)
                    anchors.insert(stored_format::anchor_prefix + owner.id);
        // Numbered definitions wait for the rest: what's paired by name says where they are.
        std::vector<StableId> numbered_ids;
        // `_$E` initializers wait too: each pairs with the rebuilt one its .CRT$XCU slot place holds (Q18).
        std::vector<StableId> initializer_ids;
        // How the unit's `_$E` rows paired, and why a slot target paired by anything but its slot place.
        Json initializer_pairing{{"slot_place", 0}, {"use_site", 0}, {"name", 0}, {"name_refused", 0}, {"no_pair", 0}};
        Json slot_targets_by_name = Json::object();
        bool any_initializer = false;
        // Each `_$E` row and whether a link came from its slot place, counted once every row is captured: a later
        // row that claims the same rebuilt symbol undoes a pair counted too early.
        std::vector<std::pair<std::size_t, bool>> initializer_rows;
        const auto initializer_row = [&](std::size_t entry, bool slot) {
            any_initializer = true;
            initializer_rows.emplace_back(entry, slot);
        };
        const auto count_initializer_rows = [&] {
            for (const auto& [entry, slot] : initializer_rows) {
                const auto& e = builder.entries[entry];
                const auto& value = e.value;
                // A link counts only when the row paired by it; otherwise the row counts as any other row does.
                const bool conflict = value.value("pairing_conflict", false);
                const bool linked = !conflict && e.sample.state != ReportState::TargetOnly &&
                                    value.value("pairing_rule", std::string()) == pairing_rule_label(PairingRule::Link);
                const char* key = linked ? (slot ? "slot_place" : "use_site")
                                  : value.contains("name_refused") ? "name_refused"
                                  : !conflict && value.contains("base_symbol_index") ? "name" : "no_pair";
                initializer_pairing[key] = initializer_pairing[key].get<std::uint64_t>() + 1;
            }
        };
        const auto by_name_because = [&](const char* cause) {
            slot_targets_by_name[cause] = slot_targets_by_name.value(cause, std::uint64_t{0}) + 1;
        };
        const auto slot_index = [&]() -> const InitializerSlotIndex& {
            if (!builder.initializer_slots) builder.initializer_slots = initializer_slot_index(model, control);
            return *builder.initializer_slots;
        };
        std::vector<ReferenceLink> reference_links;
        builder.reference_links = object ? &reference_links : nullptr;
        const auto selectors = project_definition_selectors(model, unit, builder.replica_routes.get(), owns, control);
        if (builder.options.linked_source && (model.required_features().contains("function-owned-switch-storage") ||
                                             model.required_features().contains("function-owned-comparison-storage")))
            for (const auto& id : selectors) {
                detail::task_checkpoint(control);
                unit_definitions.insert(id);
            }
        for (const auto& id : selectors) {
            const auto* symbol = find(model.symbols(), id, builder.name_index.get());
            if (object && symbol && symbol->rva && paired_by_links(symbol->name, symbol->kind)) numbered_ids.push_back(id);
            else if (object && owns && symbol && symbol->kind == SymbolKind::Function && symbol->name.starts_with("_$E"))
                initializer_ids.push_back(id);
            else if (object && symbol && symbol->kind == SymbolKind::Function && symbol->name.starts_with("_$E")) {
                // A unit that doesn't own its module's layout has no slot list of its own: the name, as before.
                capture(id);
                initializer_row(builder.entries.size() - 1, false);
                if (slot_index().targets.contains(id)) by_name_because("unit_not_layout_owner");
            } else capture(id);
        }
        if (builder.replica_routes)
            for (const auto& omission : replica_omissions(*builder.replica_routes, model, unit.id)) builder.omitted(unit, omission);
        builder.reference_links = nullptr;
        std::vector<NumberedOutcome> numbered_outcomes;
        std::map<std::size_t, const NumberedOutcome*> outcome_of;
        std::map<std::string, std::string, std::less<>> rebuilt_names;
        if (object) {
            std::map<std::size_t, std::uint32_t> paired_at;
            for (auto n = begin; n < builder.entries.size(); ++n) {
                const auto& value = builder.entries[n].value;
                const auto index = value.find("base_symbol_index");
                const auto rva = value.find("target_rva");
                if (index != value.end() && rva != value.end() && index->is_number_unsigned() && rva->is_number_unsigned())
                    paired_at.emplace(index->get<std::size_t>(), rva->get<std::uint32_t>());
            }
            std::vector<LinkRow> link_rows;
            const auto symbols = object->symbols();
            for (std::size_t index = 0; index < symbols.size(); ++index) {
                const auto& symbol = symbols[index];
                if (!bare_numbered_name(symbol.name) || symbol.section_symbol || symbol.marker() || !symbol.section ||
                    symbol.location != Location::Defined || object->sections()[*symbol.section].storage == Storage::Metadata)
                    continue;
                const auto paired = paired_at.find(index);
                link_rows.push_back({0, index, index, consumed.contains(index),
                                     paired == paired_at.end() ? std::nullopt : std::optional(paired->second)});
            }
            if (!link_rows.empty() || !numbered_ids.empty()) {
                if (!link_context) {
                    link_context.emplace(numbered_link_context(model, control));
                    if (restore_routes.full)
                        for (const auto& o : replica_omissions(*restore_routes.full, model))
                            if (o.reference) link_context->omitted_slots.insert(o.entity);
                }
                const LinkInput input{&*object, {}, unit.id, unit.module_id};
                numbered_outcomes = link_numbered_definitions(model, image, *link_context, {&input, 1}, link_rows,
                                                              reference_links, builder.comparison,
                                                              *link_context->ownership, control);
            }
        }
        // The original slot list against the object's, place by place, without the slots a policy omits: the
        // rebuilt initializer at a place is the one the original's initializer there became (Q18).
        std::map<StableId, std::size_t> slot_links;
        std::set<std::size_t> slot_linked; // The rebuilt initializers a slot place pairs.
        if (!initializer_ids.empty()) {
            const auto& index = slot_index();
            const std::set<StableId> wanted(initializer_ids.begin(), initializer_ids.end());
            std::set<StableId> slot_targets; // The unit's initializers a slot of its module names.
            for (const auto& id : initializer_ids)
                if (index.targets.contains(id)) slot_targets.insert(id);
            std::map<StableId, const char*> cause;
            if (const auto mapped = index.lists.find(unit.module_id); mapped != index.lists.end()) {
                std::set<std::string_view> omitted;
                if (builder.replica_routes)
                    for (const auto& o : replica_omissions(*builder.replica_routes, model, unit.id))
                        if (o.reference) omitted.insert(o.entity);
                std::vector<OriginalSlot> remaining;
                for (const auto& s : mapped->second)
                    if (!omitted.contains(s.reference)) remaining.push_back(s);
                    else if (wanted.contains(s.target)) cause.try_emplace(s.target, "slot_omitted");
                std::map<std::size_t, std::size_t> uses;
                std::map<StableId, std::size_t> found;
                const auto rebuilt = rebuilt_initializer_slots(*object);
                // As image mode links them: by place only while both lists hold as many slots, else by name.
                if (remaining.size() != rebuilt.size()) {
                    for (const auto& s : remaining)
                        if (wanted.contains(s.target)) cause.try_emplace(s.target, "unequal_slot_counts");
                    remaining.clear();
                }
                for (const auto& p : pair_initializer_slots(remaining, rebuilt, [](const auto&, const auto&) { return false; })) {
                    if (!p.original || !p.rebuilt || !wanted.contains(p.original->target)) continue;
                    const auto& symbol = object->symbols()[p.rebuilt->symbol];
                    if (!symbol.name.starts_with("_$E") || symbol.location != Location::Defined || !symbol.function()) {
                        cause.try_emplace(p.original->target, "rebuilt_slot_not_initializer");
                        continue;
                    }
                    ++uses[p.rebuilt->symbol];
                    if (!found.emplace(p.original->target, p.rebuilt->symbol).second) found[p.original->target] = SIZE_MAX;
                }
                // An initializer two slots name on either side says nothing about which one it is.
                for (const auto& [id, at] : found)
                    if (at != SIZE_MAX && uses[at] == 1) slot_links.emplace(id, at);
                    else cause.try_emplace(id, "slot_used_twice");
                for (const auto& [id, at] : slot_links) {
                    slot_linked.insert(at);
                    const auto& name = find(model.symbols(), id, builder.name_index.get())->name;
                    if (name != object->symbols()[at].name) rebuilt_names.try_emplace(name, object->symbols()[at].name);
                }
            } else if (index.unknown_modules.contains(unit.module_id)) {
                // A slot piece a symbol names, or one without a field at each place: the list isn't known.
                for (const auto& id : slot_targets) cause.try_emplace(id, "slot_list_unknown");
            }
            for (const auto& id : slot_targets)
                if (!slot_links.contains(id)) by_name_because(cause.contains(id) ? cause.at(id) : "slot_not_in_unit_list");
        }
        // Which row each link stands for. The rest stay as they are, and say where the link went. An `_$E` the slot
        // place left unpaired pairs here by use site, with a rebuilt initializer no slot place took (B45, B50).
        std::map<StableId, std::size_t> linked_rows;
        std::set<std::size_t> placed;
        std::map<std::size_t, std::uint32_t> placed_at;
        std::map<std::uint32_t, std::vector<const StableId*>> numbered_at;
        std::set<StableId> saved;
        for (const auto& pair : model.diff_configuration().pairs())
            if (pair.unit == unit.id) saved.insert(pair.target);
        for (const auto& id : numbered_ids)
            if (!saved.contains(id)) numbered_at[find(model.symbols(), id, builder.name_index.get())->rva->value].push_back(&id);
        std::set<std::string_view> initializer_set;
        for (const auto& id : initializer_ids) {
            initializer_set.insert(id);
            const auto* symbol = find(model.symbols(), id, builder.name_index.get());
            if (!saved.contains(id) && !slot_links.contains(id) && symbol->rva) numbered_at[symbol->rva->value].push_back(&id);
        }
        for (const auto& [id, at] : slot_links)
            if (const auto* symbol = find(model.symbols(), id, builder.name_index.get()); symbol->rva)
                placed_at.emplace(at, symbol->rva->value);
        for (const auto& outcome : numbered_outcomes) {
            if (outcome.paired || outcome.state == "conflict") continue;
            placed.insert(outcome.symbol);
            placed_at.try_emplace(outcome.symbol, outcome.rva);
            outcome_of.emplace(outcome.symbol, &outcome);
            const auto at = numbered_at.find(outcome.rva);
            if (at == numbered_at.end()) continue;
            const auto& built = object->symbols()[outcome.symbol];
            // An initializer links only to a rebuilt initializer that no slot place took.
            const bool initializer_code =
                built.name.starts_with("_$E") && built.function() && !slot_linked.contains(outcome.symbol);
            const auto fits = [&](const StableId* id) { return initializer_set.contains(*id) == initializer_code; };
            const StableId* chosen = nullptr;
            for (const auto* id : at->second) {
                if (initializer_set.contains(*id) && !initializer_code) continue;
                const auto& name = find(model.symbols(), *id, builder.name_index.get())->name;
                if (linked_rows.contains(*id) || !same_numbered_scope(name, outcome.name)) continue;
                if (!chosen || (fits(id) && !fits(chosen)) || (fits(id) == fits(chosen) && name == outcome.name)) chosen = id;
                rebuilt_names.try_emplace(name, outcome.name);
            }
            if (chosen) linked_rows.emplace(*chosen, outcome.symbol);
        }
        Json numbered_links = Json::array();
        for (const auto& [name, rebuilt] : rebuilt_names) numbered_links.push_back({{"name", name}, {"base_name", rebuilt}});
        if (!numbered_links.empty()) row["numbered_links"] = std::move(numbered_links);
        for (const auto& id : numbered_ids) {
            const auto linked = linked_rows.find(id);
            const Builder::NumberedPairing pairing{linked == linked_rows.end() ? std::nullopt : std::optional(linked->second), &placed, &rebuilt_names};
            capture(id, &pairing);
        }
        // Slot place, then use site, then the name, which is refused where links put its rebuilt namesake elsewhere.
        for (const auto& id : initializer_ids) {
            const auto slot = slot_links.find(id);
            const auto linked = slot != slot_links.end() ? std::optional(slot->second)
                                : linked_rows.contains(id) ? std::optional(linked_rows.at(id))
                                                           : std::nullopt;
            const Builder::NumberedPairing pairing{linked, &placed, &rebuilt_names, &placed_at};
            capture(id, &pairing);
            initializer_row(builder.entries.size() - 1, slot != slot_links.end());
        }
        // The unit's .CRT$XCU list against the object's, place by place, without the slots a policy omits (D17).
        if (object && owns) {
            const auto& lists = slot_index().lists;
            const auto mapped = lists.find(unit.module_id);
            const auto rebuilt = rebuilt_initializer_slots(*object);
            if (mapped != lists.end()) {
                std::set<std::string_view> omitted;
                std::vector<ReplicaOmission> omissions;
                if (builder.replica_routes) omissions = replica_omissions(*builder.replica_routes, model, unit.id);
                for (const auto& o : omissions)
                    if (o.reference) omitted.insert(o.entity);
                std::vector<OriginalSlot> remaining;
                for (const auto& s : mapped->second)
                    if (!omitted.contains(s.reference)) remaining.push_back(s);
                std::map<std::string_view, std::string_view> paired_with; // Original symbol, rebuilt name.
                std::set<std::string_view> refused; // Links put its rebuilt namesake elsewhere.
                for (auto n = begin; n < builder.entries.size(); ++n) {
                    const auto& value = builder.entries[n].value;
                    const auto symbol = value.find("symbol_id");
                    const auto base = value.find("base_name");
                    if (symbol != value.end() && symbol->is_string() && value.contains("name_refused"))
                        refused.insert(symbol->get_ref<const std::string&>());
                    if (symbol != value.end() && symbol->is_string() && base != value.end() && base->is_string() &&
                        builder.entries[n].sample.state != ReportState::TargetOnly)
                        paired_with.emplace(symbol->get_ref<const std::string&>(), base->get_ref<const std::string&>());
                }
                const auto target_name = [&](const OriginalSlot& s) {
                    const auto* symbol = find(model.symbols(), s.target, builder.name_index.get());
                    return symbol ? symbol->name : std::string(s.target);
                };
                const auto same = [&](const OriginalSlot& s, const RebuiltSlot& r) {
                    const auto& name = object->symbols()[r.symbol].name;
                    const auto paired = paired_with.find(s.target);
                    return paired != paired_with.end() ? paired->second == name
                                                       : !refused.contains(s.target) && target_name(s) == name;
                };
                const auto pairs = pair_initializer_slots(remaining, rebuilt, same);
                for (std::size_t n = 0; n < pairs.size(); ++n)
                    builder.slot(unit, pairs[n], n, pairs[n].original ? target_name(*pairs[n].original) : std::string(),
                                 pairs[n].rebuilt ? std::string_view(object->symbols()[pairs[n].rebuilt->symbol].name)
                                                  : std::string_view());
            }
        }
        if (any_initializer) {
            count_initializer_rows();
            initializer_pairing["slot_targets_by_name"] = std::move(slot_targets_by_name);
            row["initializer_pairing"] = std::move(initializer_pairing);
        }
        // This object's key in diff/own.csv, and how often it defines each name: a mark applies to a name the
        // object defines once, as in image mode.
        std::string own_key;
        std::map<std::string_view, std::size_t> own_definitions;
        if (object && !own_objects.empty() && !own_path.empty()) {
            own_key = object_key(object_identity(model, own_path),
                                 own_member ? std::optional<std::string_view>(*own_member) : std::nullopt);
            if (own_objects.contains(own_key))
                for (const auto& symbol : object->symbols())
                    if (rebuilt_definition(*object, symbol)) ++own_definitions[symbol.name];
        }
        // A rebuilt-only row that a mark or the mapping's owner explains: listed apart, never scored.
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
            const auto* modules = modules_of(symbol.name);
            if (!modules || modules->empty() || modules->contains(unit.module_id)) return false;
            const auto& owner = *modules->begin();
            const auto* module = find(model.modules(), owner, builder.name_index.get());
            const auto owner_name = module ? module->name : std::string(owner);
            Builder::set_aside(entry, ReportState::DiscardedDuplicate);
            entry.value["discarded_duplicate"] = true;
            entry.value["owner_module_id"] = owner;
            entry.value["owner_module_name"] = owner_name;
            entry.value["annotations"].push_back("Discarded COMDAT copy: the mapping gives this name to " + owner_name);
            return true;
        };
        if (object)
            for (std::size_t index = 0; index < object->symbols().size(); ++index) {
                const auto& symbol = object->symbols()[index];
                if (consumed.contains(index) || symbol.section_symbol || symbol.marker() ||
                    anchors.contains(symbol.name) ||
                    (symbol.location != Location::Defined && symbol.location != Location::Common))
                    continue;
                if (symbol.section && object->sections()[*symbol.section].storage == Storage::Metadata)
                    continue;
                if (!builder.options.linked_source && inside_rebuilt_function(*object, symbol, control))
                    continue;
                if (builder.mask_registry.configured())
                    builder.mask_registry.admit(control);
                const bool code = symbol.function();
                auto entry = builder.initial(unit, "base:" + std::to_string(symbol.raw_index), {}, symbol.name, {}, {},
                                             code ? ReportKind::Code : ReportKind::Data);
                entry.sample.state = ReportState::BaseOnly;
                entry.sample.strict_percent = entry.sample.code_only_percent = 0;
                entry.value["base_only"] = true;
                if (const auto link = outcome_of.find(index); link != outcome_of.end()) {
                    // Links found it, and nothing the mapping gives this unit stands there.
                    entry.value["linked"] = {{"rva", link->second->rva},
                                             {"state", link->second->state},
                                             {"unmapped", link->second->unmapped},
                                             {"symbol_name", link->second->symbol_name}};
                }
                try {
                    auto base = builder.read_base(*object, index, entry);
                    if (builder.options.linked_source && entry.value.value("base_payload_available", false) &&
                        builder.linked_storage_label(symbol, base.size))
                        continue;
                    annotate_generated_symbol(base,model.toolchain(),control);
                    entry.value["annotations"]=base.annotations;
                    entry.value["generated_name_hints"]={{"target",nullptr},{"base",generated_name_hint_json(base.name,model.toolchain())}};
                    entry.sample.base_bytes = base.size;
                    entry.sample.analysis_complete = base.diagnostics.empty();
                    entry.sample.extent_confirmed = stated_extent(base.extent_source);
                    entry.sample.placement_matches = true;
                    entry.sample.base_only_space =
                        builder.options.linked_source
                            ? builder.linked_base_space
                            : "object:" + sha256(utf8(file)) + ":" + object->sha256() + ":" +
                                  (symbol.section ? std::to_string(*symbol.section)
                                                  : "common:" + std::to_string(symbol.raw_index));
                    const bool base_placed =
                        !builder.options.linked_source || entry.value.value("base_payload_available", false);
                    if (base.size && base_placed)
                        entry.sample.base_only_ranges = {
                            {builder.options.linked_source ? base.address : symbol.value, base.size}};
                    if (!code && base.storage == Storage::Code) {
                        entry.sample.kind = ReportKind::Code;
                        entry.sample.state = ReportState::Incomplete;
                        entry.sample.analysis_complete = false;
                        entry.value["diagnostics"].push_back("Unclassified rebuilt definition in executable storage");
                    }
                    entry.value["base_bytes"] = base.size;
                    entry.value["base_symbol_index"] = index;
                    // A global definition of a Single group's name outside its home (D14(a) and (c)).
                    if (restore_routes.full && symbol.storage_class == 2)
                        if (const auto* group = replica_group_named(*restore_routes.full, symbol.name);
                            group && group->home_unit != unit.id) {
                            const auto* home = find(model.comparison_units(), group->home_unit);
                            const auto* module = home ? nullptr : find(model.modules(), group->home_unit);
                            const auto home_name = home ? home->name : module ? module->name : group->home_unit;
                            entry.value["annotations"].push_back("The policy home of " + group->name + " is " + home_name +
                                                                 "; the rebuilt defines it in " + unit.name + " as well or instead");
                        }
                    const bool aside = entry.sample.state == ReportState::BaseOnly && set_aside(entry, symbol);
                    if (builder.mask_registry.configured() && !aside) {
                        auto opts = builder.comparison;
                        auto binding = builder.bind(entry, opts, unit, nullptr, &*object, index, &base);
                        unknown_mask_usefulness(binding);
                        entry.value["mask_binding"] = mask_binding_json(binding, false, true);
                        unavailable_mask_sample(entry, opts, nullptr, &base);
                    }

                } catch (const ValidationError& e) {
                    // The link holds no copy from this object: for a COMDAT the mapping gives another module, the
                    // linker kept that module's copy. A copy the link did keep stays a rebuilt-only row.
                    if (builder.options.linked_source && entry.sample.state == ReportState::BaseOnly) {
                        const auto declared = entry.value.find("declared_base_bytes");
                        if (declared != entry.value.end() && declared->is_number_unsigned()) {
                            entry.sample.base_bytes = declared->get<std::uint64_t>();
                            entry.value["base_bytes"] = entry.sample.base_bytes;
                            entry.value["base_symbol_index"] = index;
                            if (set_aside(entry, symbol)) {
                                entry.value["annotations"].push_back("The link contains no copy from this object");
                                builder.append(std::move(entry));
                                continue;
                            }
                            entry.sample.base_bytes = 0;
                            entry.value.erase("base_bytes");
                            entry.value.erase("base_symbol_index");
                        }
                    }
                    builder.mask_registry.unavailable(unit.id);
                    entry.sample.analysis_complete = false;
                    entry.sample.state = ReportState::Incomplete;
                    if (builder.options.linked_source) {
                        entry.value["unpaired_coff_definition"] = true;
                        entry.value["base_only"] = false;
                    }
                    entry.value["diagnostics"].push_back(e.what());
                }
                builder.append(std::move(entry));
            }
        // What each copy of an external COMDAT holds, so the all-units report can say when copies differ (B48).
        if (object && !builder.options.unit)
            for (auto n = begin; n < builder.entries.size(); ++n) {
                auto& value = builder.entries[n].value;
                const auto index = value.find("base_symbol_index");
                if (value.value("derived", false) || index == value.end() || !index->is_number_unsigned()) continue;
                const auto at = index->get<std::size_t>();
                if (at >= object->symbols().size() || !discardable_comdat(*object, object->symbols()[at])) continue;
                detail::task_checkpoint(control);
                value["comdat_copy_sha256"] = comdat_copy_digest(*object, object->symbols()[at]);
            }
        if (!type_failure.empty()) {
            builder.unavailable_types(begin, type_failure);
            builder.mask_registry.unavailable(unit.id);
        }
        if (!kept_notes.empty())
            for (auto n = begin; n < builder.entries.size(); ++n) {
                auto& value = builder.entries[n].value;
                for (const char* key : {"symbol_id", "reference_id"})
                    if (const auto id = value.find(key); id != value.end() && id->is_string())
                        if (const auto note = kept_notes.find(id->get_ref<const std::string&>()); note != kept_notes.end()) {
                            value["annotations"].push_back(note->second);
                            break;
                        }
            }
        builder.demote_unproven_exact(begin);
        std::vector<ReportSample> samples;
        std::vector<ReportMaskSample> masks;
        const auto masked_totals = report_detail::unit_totals(row, builder, begin, samples, masks, control);
        auto& group_samples = library ? library_samples : program_samples;
        auto& group_masks = library ? library_masks : program_masks;
        group_samples.insert(group_samples.end(), samples.begin(), samples.end());
        group_masks.insert(group_masks.end(), masks.begin(), masks.end());
        const auto& totals = masked_totals.raw;
        row["comparison_complete"] = report_detail::unit_comparison_complete(
            totals, object.has_value(), !row["diagnostics"].empty(), row["weak_declarations"]["all_contracts_match"].get<bool>());
        if (object_unread && !builder.options.linked_source &&
            report_detail::unread_object_blocks(file, builder.entries.size() != begin))
            builder.ready = false;
        add_progress(row, begin);
        // A unit's progress packet carries the same row as the final report.
        MeasuredProgress measured;
        for (auto n = begin; n < builder.entries.size(); ++n) {
            builder.sample_fields(builder.entries[n].value, builder.entries[n].sample);
            add_measured_row(measured, builder.entries[n].value);
        }
        row["measured"] = measured_json(measured);
        if (report_detail::unit_blocks_gate(totals))
            builder.ready = false;
        Json contribution{{"ready", builder.ready},
                          {"padding", builder.padding_active},
                          {"input_bytes", builder.input_bytes - input_before},
                          {"masks", builder.mask_registry.contribution()},
                          {"weak", unit_weak.contribution()}};
        std::swap(builder.mask_registry, unit_masks);
        weak_registry.merge(contribution.at("weak"));
        builder.mask_registry.merge(contribution.at("masks"));
        builder.ready = ready_before && contribution.at("ready").get<bool>();
        builder.padding_active = padding_before || contribution.at("padding").get<bool>();
        if (unit_key || replayed) {
            Json entries = Json::array();
            for (std::size_t n = begin; n < builder.entries.size(); ++n)
                entries.push_back(entry_json(builder.entries[n]));
            const bool limited = has_shared_input_limit(row) || has_shared_input_limit(entries);
            if (limited && replayed)
                throw UnitCacheRestart{};
            if (unit_key && !limited) {
                contribution["schema"] = unit_cache_schema;
                contribution["version"] = 7;
                contribution["key"] = *unit_key;
                contribution["row"] = row;
                contribution["entries"] = std::move(entries);
                if (scopes) {
                    contribution["names"] = object ? object_names(*object) : Json::array();
                    contribution["name_facts"] = scopes->names(contribution["names"]);
                }
                write_unit_cache(*builder.options.unit_cache, *unit_key, contribution);
            }
        }
        builder.publish_unit(unit, unit_rows.size(), units.size(), ProjectUnitStage::Compared, &row, &masked_totals, begin);
        unit_rows.push_back(std::move(row));
    }
    // Only the all-units report holds every object, so only it can say what B48 says about copies.
    const auto comdat_warnings = builder.options.unit ? Json(nullptr) : report_detail::comdat_copy_warnings(builder.entries, unit_rows, control);
    const auto initializer_pairing = report_detail::initializer_pairing_totals(unit_rows);
    // A mark no unit applied: a renamed symbol or a moved object leaves it behind.
    Json unused_own = Json::array();
    if (!builder.options.unit && !model.diff_configuration().own().empty()) {
        std::set<std::string, std::less<>> used_own;
        for (const auto& entry : builder.entries)
            if (const auto id = entry.value.find("own_mark_id"); id != entry.value.end() && id->is_string())
                used_own.insert(id->get<std::string>());
        for (const auto& mark : model.diff_configuration().own())
            if (!used_own.contains(mark.id))
                unused_own.push_back({{"id", mark.id}, {"object", mark.object}, {"symbol", mark.symbol}, {"note", mark.note}});
    }
    auto mask_info = builder.mask_registry.finish(builder.entries, control);
    // Reviewed generated roles annotate rows; they never change pairing or scores.
    if (model.required_features().contains("generated-symbol-roles")) {
        for (auto& entry : builder.entries) {
            const auto id = entry.value.find("symbol_id");
            if (id == entry.value.end() || !id->is_string()) continue;
            const auto found = roles.roles.find(id->get<std::string>());
            if (found == roles.roles.end()) continue;
            const auto& r = found->second;
            entry.value["generated_role"] = {{"role", generated_role_name(r.role)},
                                             {"owner_symbol_id", r.owner.empty() ? Json(nullptr) : Json(r.owner)},
                                             {"evidence_id", r.evidence_id}};
        }
    }
    Json linked_coverage = nullptr;
    if (builder.options.linked_source) {
        std::vector<ReportRange> mapped;
        for (const auto& contribution : model.contributions())
            if (contribution.size)
                mapped.push_back({contribution.rva.value, contribution.size});
        const auto sections = image_coverage_sections(image, mapped, model.toolchain());
        std::vector<ImageCoverageSample> samples;
        for (const auto& entry : builder.entries) {
            const auto& sample = entry.sample;
            if (sample.disposition != ReportDisposition::Included || sample.probable_padding ||
                sample.kind == ReportKind::Padding)
                continue;
            for (const auto& range : sample.target_ranges) {
                ImageCoverageSample value;
                value.range = {range.start - image.image_base(), range.size};
                value.unmasked_matching = sample.state == ReportState::Exact;
                value.effective_matching = value.unmasked_matching;
                if (entry.mask) {
                    // A fully excluded scope has no remaining score density.
                    // Its existing raw proof still applies outside exclusions.
                    value.effective_matching = value.unmasked_matching ||
                        (sample.analysis_complete && sample.extent_confirmed && sample.placement_matches &&
                         entry.mask->target_strict_percent == 100 && sample.target_bytes == sample.base_bytes);
                    for (const auto& exclusion : entry.mask->target_exclusions) {
                        const auto begin = std::max(exclusion.start, range.start),
                                   end = std::min(exclusion.start + exclusion.size, range.start + range.size);
                        if (begin < end)
                            value.exclusions.push_back({begin - image.image_base(), end - begin});
                    }
                }
                samples.push_back(std::move(value));
            }
        }
        const auto coverage = image_coverage(sections, mapped, samples, {}, control);
        const auto partition = [&](const ImageCoveragePartition& value) {
            Json ranges = Json::array();
            const auto cap = std::min<std::size_t>(8192, builder.options.row_limit);
            const auto label = [](ImageCoverageState state) -> std::string_view {
                return state == ImageCoverageState::Differing ? "differing-or-unresolved"
                                                              : image_coverage_state_name(state, true);
            };
            for (const auto& range : value.ranges)
                if (ranges.size() < cap)
                    ranges.push_back(
                        {{"rva", range.range.start}, {"size", range.range.size}, {"state", label(range.state)}});
            return Json{{"unmapped", value.bytes[0]},
                        {"mapped_not_compared", value.bytes[1]},
                        {"excluded", value.bytes[2]},
                        {"matching", value.bytes[3]},
                        {"differing_or_unresolved", value.bytes[4]},
                        {"range_count", value.ranges.size()},
                        {"rows_complete", ranges.size() == value.ranges.size()},
                        {"ranges", std::move(ranges)}};
        };
        linked_coverage = {{"domain", "original-pe-section-union"},
                           {"headers_and_gaps_included", false},
                           {"unmasked", partition(coverage.unmasked)},
                           {"effective", partition(coverage.effective)}};
    }
    builder.demote_unproven_exact(0);
    const auto unproven = report_detail::unproven_exact_actions(builder.entries);
    auto summary = builder.summarize(true);
    ProjectReport report;
    report.totals = summary.totals;
    if (builder.mask_registry.active())
        report.effective_totals = summary.masked->effective;
    auto settings = report_detail::comparison_settings(builder, builder.options.row_limit, true);
    settings["original_capture_limits"] = {{"initialized_bytes", builder.options.original_image_byte_limit},
                                           {"reference_fields", builder.options.original_image_reference_limit}};
    settings["replica_discovery_version"] = replica_discovery_version;
    settings["replica_discovery_limits"] = replica_limits_json();
    settings["data_scope"] = "record-and-unclassified-allocation";
    // A scope whose exact mark failed is an error in the comparison itself, so no threshold passes over it.
    bool gate_incomplete = !(summary.threshold_ready && weak_registry.gate_ready());
    report.threshold_ready = !gate_incomplete && unproven.empty();
    const auto build_inputs = report_detail::build_inputs_json(unit_rows);
    Json linked_inputs = nullptr;
    if (builder.options.linked_source) {
        const auto& source = *builder.options.linked_source;
        Json rows = Json::array();
        for (const auto& input : source.evidence().objects)
            rows.push_back({{"id", input.input.id},
                            {"unit", input.input.comparison_unit},
                            {"map_object_hex", link_map_bytes_hex(input.input.map_object)},
                            {"object_sha256", input.input.object.sha256()},
                            {"map_lines", input.input.map_lines},
                            {"archive_sha256", input.input.archive ? Json(input.input.archive->sha256) : Json(nullptr)},
                            {"member_identity",
                             input.input.archive ? Json(input.input.archive->member_identity) : Json(nullptr)}});
        linked_inputs = {{"image_sha256", source.image().sha256()},
                         {"map_sha256", source.evidence().map.sha256()},
                         {"unbound_inputs", source.unbound_inputs()},
                         {"inputs", std::move(rows)}};
        if (source.unbound_inputs()) {
            report.threshold_ready = false;
            gate_incomplete = true;
        }
    }
    const auto build_sha256 =
        sha256(builder.options.linked_source ? Json{{"units", build_inputs}, {"linked", linked_inputs}}.dump()
                                             : build_inputs.dump());
    Json configuration = Json::object();
    for (const auto& [name, bytes] : model.diff_configuration().files())
        configuration[name] = bytes;
    settings["byte_basis"] = builder.compiler_bytes.patches() ? "compiler-preimage-v1" : "raw-image";
    settings["configuration_sha256"] = model.diff_configuration().local_text().empty()
        ? sha256(configuration.dump()) : model.diff_configuration().digest();
    if (builder.options.preferences)
        settings["preferences_source"] = "override";
    settings["type_server_selection_version"] = 1;
    settings["type_server_selections_sha256"] =
        type_selections.empty() ? Json(nullptr) : Json(type_selections.digest());
    settings["type_server_selection_source"] = builder.options.type_servers ? "override" : "project";

    settings["masks_enabled"] = builder.mask_registry.enabled();
    settings["mask_binding_version"] = 1;
    settings["weak_declaration_rules"] = weak_registry.settings();
    Json document{{"schema", "diffzilla.diff-report"},
                  {"schema_version", unit_report_version},
                  {"source", "saved"},
                  {"mode", builder.options.linked_source ? "linked" : "unit"},
                  {"project",
                   {{"id", model.id()},
                    {"name", model.name()},
                    {"project_digest", model.digest()},
                    {"mapping_digest", model.mapping_digest()},
                    {"mapping_identity_version", 2},
                    {"post_link_patch_version",builder.compiler_bytes.patches()?1:0},
                    {"post_link_patch_set_sha256",builder.compiler_bytes.patches()?Json(builder.compiler_bytes.patches()->sha256()):Json(nullptr)},
                    {"toolchain", model.toolchain()}}},
                  {"image", {{"sha256", image.sha256()}, {"base", image.image_base()}, {"size", image.image_size()}}},
                  {"build_sha256", build_sha256},
                  {"build_identity_version", builder.options.linked_source ? 3 : 2},
                  {"scope", {{"all_units", !builder.options.unit.has_value()}, {"selected_units", units.size()}}},
                  {"settings", settings},
                  {"settings_sha256", sha256(settings.dump())},
                  {"capabilities",
                   {{"physical_coverage", true},
                    {"unit_weak_declarations", true},
                    {"inline_data", true},
                    {"layout_alignment", false},
                    {"layout_order", true},
                    {"masks", true},
                    {"padding_evidence", true},
                    {"padding_policy", true},
                    {"objdiff_extent_inference", false},
                    {"generated_name_hints", true},
                    {"replica_discovery", true},
                    {"data_record_scopes", true},
                    {"per_unit_type_servers", true},
                    {"seh_missing_reference", true},
                    {"absolute_mapping", true},
                    {"generated_roles", true},
                    {"owner_progress", true},
                    {"archives", false}}},
                  {"summary", totals_json(report.totals)},
                  {"progress", progress_json(progress)},
                  {"weak_declarations", weak_registry.summary()},
                  {"comparison_complete", report.totals.fully_matched && weak_registry.all_match()},
                  {"threshold_ready", report.threshold_ready},
                  {"units", unit_rows},
                  {"sections", summary.sections},
                  {"symbols", std::move(summary.records)}};
    if (builder.options.linked_source) {
        document["linked_inputs"] = linked_inputs;
        std::vector<Json*> layout_records;
        auto& symbols = document["symbols"];
        layout_records.reserve(symbols.size());
        for (auto& row : symbols) layout_records.push_back(&row);
        document["linked_layout"] = apply_linked_layout(layout_records, "selected-paired-inventory", control);
        document["capabilities"]["observed_symbol_layout"] = true;
        document["capabilities"]["relative_rva_start_order"] = true;
        document["original_coverage"] = linked_coverage;
        document["capability"] = "incomplete";
        document["scope"]["score_domain"] = "mapped-definitions";
        document["scope"]["whole_image_symbolic"] = false;
        document["capabilities"]["actual_linked_payload"] = true;
        document["capabilities"]["final_link_resolution"] = false;
        document["comparison_complete"] = report.totals.fully_matched && weak_registry.all_match() &&
                                          builder.options.linked_source->unbound_inputs() == 0;
        document["threshold_ready"] = report.threshold_ready;
    }
    const auto repeated_base_flags = report_detail::repeated_base_flags_ignored(document.at("symbols"));
    document["repeated_base_flags_ignored"] = repeated_base_flags;
    document["score_basis"] = report.effective_totals ? (builder.padding_active?"masked-and-padding":"masked") : (builder.padding_active?"padding":"raw");
    document["effective_summary"] = totals_json(summary.masked->effective);
    // Decompilation progress counts project units only; library units are
    // reported beside it (plan 6.5).
    const auto group = [&](const auto& samples, const auto& masks) {
        const auto totals = aggregate_masked_report(samples, masks, {}, control);
        return Json{{"summary", totals_json(totals.raw)}, {"effective_summary", totals_json(totals.effective)}};
    };
    document["decompilation"] = group(program_samples, program_masks);
    document["library"] = libraries && !libraries->modules.empty() ? group(library_samples, library_masks) : Json(nullptr);
    document["mask_coverage"] = mask_coverage_json(*summary.masked);
    document["masks"] = std::move(mask_info);
    document["initializer_pairing"] = initializer_pairing;
    // Always a list, empty when nothing needs action, so a reader never has to tell a missing key from none.
    document["action_required"] = Json::array();
    if (!builder.options.unit) {
        document["comdat_warnings"] = comdat_warnings;
        if (!model.diff_configuration().own().empty()) document["unused_own"] = unused_own;
        document["action_required"] = unused_own;
    }
    for (const auto& action : unproven) document["action_required"].push_back(action);
    report.measured = add_measured_progress(document);
    if (!builder.options.keep_document) report.json = report_json::dump(document, 2, "\n");
    std::ostringstream text;
    text.exceptions(std::ios::badbit | std::ios::failbit);
    // The overall figure includes library units; the parts say which units
    // each figure counts. The library part is left out without library units.
    const auto scope_text = [&](const char* totals) {
        const auto part = [&](const Json& group) {
            const auto& value = group.at(totals).at("strict_percent");
            return value.is_number() ? format_percent(value.get<double>()) + "%" : std::string("n/a");
        };
        auto out = std::string(builder.options.unit ? ", selected unit (" : ", all units (") +
                   part(document.at("decompilation")) + " project units";
        if (const auto& library = document.at("library"); !library.is_null())
            out += "; " + part(library) + " library units";
        return out + ")";
    };
    if (builder.options.linked_source)
        text << "Linked mapped-definition collection: actual PE payloads; incomplete whole-image capability\n";
    text << "Native diff report: " << model.id() << "\n"
         << units.size() << " units; " << report.totals.symbols << " logical definitions; " << report.totals.denominator
         << " scored content bytes (selected padding policy)\n"
         << (report.totals.strict_percent ? format_percent(*report.totals.strict_percent) : "n/a") << "% strict"
         << scope_text("summary") << "; "
         << (report.totals.code_only_percent ? format_percent(*report.totals.code_only_percent) : "n/a")
         << "% code-only\n";
    if (const auto matching = report.totals.states[static_cast<std::size_t>(ReportState::BytesMatch)])
        text << matching << " bytes match (size unknown)\n";
    text << "Project units: " << measured_text(report.measured) << '\n';
    text << repeated_base_flags_text(repeated_base_flags);
    text << report_detail::set_aside_text(report.totals, unused_own, comdat_warnings);
    text << report_detail::unproven_exact_text(unproven);
    std::size_t unchecked = 0;
    for (const auto& scope : document.at("symbols"))
        if (const auto notes = scope.find("annotations"); notes != scope.end())
            unchecked += std::any_of(notes->begin(), notes->end(), [](const auto& note) {
                return note.is_string() && std::string_view(note.template get_ref<const Json::string_t&>()) == unchecked_order_note;
            });
    if (unchecked)
        text << unchecked << (unchecked == 1 ? " symbol matches" : " symbols match") << " constants by contents; order not checked across functions\n";
    text << report_detail::initializer_pairing_text(initializer_pairing);
    if (builder.options.linked_source) {
        const auto& layout = document.at("linked_layout");
        text << "Observed paired layout: " << layout.at("moved_rows") << " moved; "
             << layout.at("declared_size_changed_rows") << " declared sizes changed; "
             << layout.at("inverted_rows") << " inversion participants; " << layout.at("start_ties_changed_rows")
             << " tied-start changes among " << layout.at("compared_order_rows")
             << " known pairs (selected inventory, not linker input order; scores unchanged)\n";
    }
    for (const auto& scope : document.at("symbols"))
        // JSON's scalar comparison constructs a temporary inside noexcept.
        // Compare the stored string directly so allocation refusal can unwind.
        if (scope.value("unclassified", false) &&
            scope.at("disposition").get_ref<const Json::string_t&>() == "included") {
            text << "Unclassified allocation context still counts toward data coverage; it is not another logical definition or padding.\n";
            break;
        }
    if (builder.mask_registry.configured()) {
        text << "Masks " << (builder.mask_registry.enabled() ? "on" : "off") << "; "
             << summary.masked->target_excluded_bytes << " target and " << summary.masked->base_only_excluded_bytes
             << " base-only coverage bytes excluded\n";
        const auto& effective = summary.masked->effective;
        text << "Effective: " << (effective.strict_percent ? format_percent(*effective.strict_percent) : "n/a")
             << "% strict" << scope_text("effective_summary") << "; "
             << (effective.code_only_percent ? format_percent(*effective.code_only_percent) : "n/a")
             << "% code-only (raw measures above)\n";
        text << "Own mask bytes by kind (counts can overlap):\n";
        for (const auto& [kind, counts] : document.at("masks").at("bytes_by_kind").items())
            if (counts.at("target_bytes") != 0 || counts.at("base_bytes") != 0)
                text << "  " << kind << ": " << counts.at("target_bytes") << " target; " << counts.at("base_bytes")
                     << " base\n";
        for (const auto& mask : document.at("masks").at("definitions"))
            text << "  Mask " << mask.at("id").get<std::string>() << ": " << mask.at("usefulness").get<std::string>()
                 << "\n";
    }
    std::set<std::string> replica_ids;
    for(const auto& scope:document.at("symbols"))if(scope.contains("replica_discovery"))
        for(const auto& candidate:scope.at("replica_discovery").at("candidates"))
            if(replica_ids.insert(candidate.at("id").get<std::string>()).second) {
                text<<"Possible replicated constant ";
                constexpr char digits[]="0123456789abcdef";
                for(unsigned char byte:candidate.at("name").get_ref<const Json::string_t&>()) {
                    if(byte<32 || byte==127)text<<"\\x"<<digits[byte>>4]<<digits[byte&15];
                    else text<<static_cast<char>(byte);
                }
                text<<": equal initial bytes; ownership and lifetime review required; scores and export unchanged\n";
            }
    text << weak_registry.text();
    if (gate_incomplete)
        text << "Incomplete coverage, extent, placement, definition pairing or resolver contracts\n";
    report.text = text.str();
    if (before != detail::materializations_on_this_thread())
        throw ValidationError("Native report unexpectedly materialized the mapping");
    report.reused_units = reused_units;
    report.unreadable_units = unreadable_units;
    report.unproven_exact_scopes = unproven.size();
    report.original_reused = builder.original_reused;
    report.original_read = builder.original_read;
    if (builder.options.keep_document) report.document = std::move(document);
    return report;
}
std::optional<std::string> project_report_cache_key(const ProjectReadView& model, const PeImage& image,
                                                    const ProjectReportOptions& options, std::string_view tool_identity,
                                                    const NativeTaskControl* control)
{
    if (options.rebuilt_capture) return std::nullopt;
    auto key = report_cache_base(model, image, options, tool_identity);
    if (!key)
        return std::nullopt;
    CacheEvidence evidence{control};
    std::vector<ComparisonUnit> units;
    try {
        if (options.unit)
            units.push_back(resolve_comparison_unit(model, *options.unit));
        else
            units = project_comparison_units(model, control);
    } catch (const ValidationError& error) {
        (*key)["units"] = {{"error", error.what()}};
        return sha256(key->dump());
    }
    std::ranges::sort(units, {}, &ComparisonUnit::id);
    std::optional<LibraryModules> libraries;
    if (model.required_features().contains("library-modules")) libraries.emplace(library_modules(model, {}, control));
    Json rows = Json::array();
    for (const auto& unit : units) {
        detail::task_checkpoint(control);
        Json row{{"id", unit.id}};
        row.update(unit_cache_input(model, unit, library_of(libraries, unit), options, evidence));
        rows.push_back(std::move(row));
    }
    (*key)["units"] = std::move(rows);
    return sha256(key->dump());
}
} // namespace diffzilla::diff
