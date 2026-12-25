#include "compiler_fill.hpp"
#include "diff_annotation_json.hpp"
#include "diff_library_paths.hpp"
#include "diff_unnamed_data.hpp"
#include "diff_repeated_bases.hpp"
#include "diff_shared_input_limit.hpp"
#include "portable_path.hpp"
#include "diffzilla/diff_object_settings.hpp"
#include "diff_image_mode.hpp"
#include "text_format.hpp"
#include "diff_image_object_result.hpp"
#include "create_module.hpp"
#include "create_module_statics.hpp"
#include "diff_image_store.hpp"
#include "diff_codeview.hpp"
#include "diff_object_data.hpp"
#include "diff_image_run_builder.hpp"
#include "diff_image_comparison_cache.hpp"
#include "diff_image_comparison_observer.hpp"
#include "diff_image_comparison_pool.hpp"
#include "diff_image_capture_builder.hpp"
#include "diff_image_dependencies_builder.hpp"
#include "diff_image_normalization_cache.hpp"
#include "diff_input_charge.hpp"
#include "diff_project.hpp"
#include "diff_code_labels.hpp"
#include "diff_replica_routes.hpp"
#include "diff_project_weak.hpp"
#include "diff_image_masks.hpp"
#include "diff_image_coverage.hpp"
#include "diff_report_mask_registry.hpp"
#include "diff_score_deltas.hpp"
#include "diff_image_figures.hpp"
#include "diff_image_history_fields.hpp"
#include "diff_object_order.hpp"
#include "diff_locate.hpp"
#include "diff_object_names.hpp"
#include "diff_missing_references.hpp"
#include "diff_rebuilt_input.hpp"
#include "input_path.hpp"
#include "input_path_metadata.hpp"
#include "diff_records_json.hpp"
#include "diff_report_json.hpp"
#include "diff_image_layout.hpp"
#include "diff_original_ends.hpp"
#include "diff_numbered_links.hpp"
#include "mapped_place.hpp"
#include "named_index.hpp"
#include "startup_name.hpp"
#include "startup_places.hpp"
#include "diff_padding_json.hpp"
#include "diff_type_evidence_json.hpp"
#include "project_transaction.hpp"
#include "project_read_access.hpp"
#include "project_listing_cache.hpp"
#include "project_finish_cache.hpp"
#include "sha256.hpp"
#include "switch_storage_budget.hpp"
#include "switch_storage_v2.hpp"
#include "diffzilla/diff_archive.hpp"
#include "diffzilla/diff_generated.hpp"
#include "diffzilla/library_modules.hpp"
#include "json.hpp"
#include "input_read_wait.hpp"
#include "format_constants.hpp"
#include <algorithm>
#include <array>
#include <cctype>
#include <deque>
#include <format>
#include <tuple>
#include <map>
#include <mutex>
#include <numeric>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

#ifdef _WIN32
#include <windows.h>
#endif

namespace diffzilla::diff
{
namespace {
thread_local std::uint64_t pairing_selections = 0, collect_work = 0, project_scan_reused = 0, project_scan_computed = 0;
thread_local std::uint64_t finish_order_reused = 0, finish_order_computed = 0;
thread_local std::uint64_t finish_figures_reused = 0, finish_figures_computed = 0;
thread_local std::uint64_t finish_numbered_reused = 0, finish_numbered_computed = 0;
thread_local std::uint64_t pairing_name_index_reads = 0;
}
std::uint64_t image_pairing_selections() noexcept { return pairing_selections; }
std::uint64_t image_pairing_name_index_reads() noexcept { return pairing_name_index_reads; }
std::uint64_t image_collect_work() noexcept { return collect_work; }
ImageProjectScanStats image_project_scan_stats() noexcept
{
    return {project_scan_reused, project_scan_computed};
}
ImageFinishCacheStats image_finish_cache_stats() noexcept
{
    return {finish_order_reused, finish_order_computed, finish_figures_reused, finish_figures_computed,
            finish_numbered_reused, finish_numbered_computed};
}
std::shared_ptr<const Listing> project_listing(ProjectListingCache& cache, const ProjectReadView& model,
                                               const PeImage& image,
                                               std::shared_ptr<const PeImage> source_image)
{
    const auto source = detail::ProjectReadAccess::weak_source(model);
    std::string key;
    key += model.id();
    key += '\0';
    key += model.digest();
    key += '\0';
    key += model.mapping_digest();
    key += '\0';
    key += model.diff_configuration().digest();
    key += '\0';
    key += model.toolchain();
    key += '\0';
    key += image.sha256();
    key += '\0';
    key += std::to_string(image.image_base());
    key += ':';
    key += std::to_string(image.image_size());
    if (source.valid) {
        const std::lock_guard lock(cache.mutex);
        if (cache.listing && cache.source.matches(model) && cache.key == key)
            return cache.listing;
    }
    const bool shared = source_image && source_image->sha256() == image.sha256() &&
                        source_image->image_base() == image.image_base() &&
                        source_image->image_size() == image.image_size() &&
                        source_image->bytes().size() == image.bytes().size();
    auto owner = std::make_shared<ProjectListingCache::Owned>();
    owner->image = shared ? std::move(source_image) : std::make_shared<const PeImage>(image);
    owner->listing = std::make_unique<const Listing>(model, owner->image.get());
    std::shared_ptr<const Listing> built(owner, owner->listing.get());
    if (!source.valid)
        return built;
    const std::lock_guard lock(cache.mutex);
    if (cache.listing && cache.source.matches(model) && cache.key == key)
        return cache.listing;
    cache.key = std::move(key);
    cache.source = source;
    cache.listing = std::move(built);
    return cache.listing;
}
namespace {
// Loaded code/data references only. A target's own bytes and associative companions
// are not evidence that another definition uses it.
std::vector<std::vector<bool>> runtime_reference_fields(const Object& object)
{
    const auto sections = object.sections();
    const auto symbols = object.symbols();
    const auto none = std::size_t(-1);
    std::vector<std::vector<std::size_t>> definitions(sections.size());
    for (std::size_t n = 0; n < symbols.size(); ++n)
        if (symbols[n].location == Location::Defined && symbols[n].section && !symbols[n].section_symbol && !symbols[n].marker())
            definitions[*symbols[n].section].push_back(n);
    std::vector<std::uint64_t> ends(symbols.size());
    for (std::size_t n = 0; n < sections.size(); ++n) {
        auto& ordered = definitions[n];
        std::ranges::sort(ordered, [&](auto a, auto b) { return symbols[a].value < symbols[b].value; });
        std::size_t next = 0;
        for (std::size_t at = 0; at < ordered.size(); ++at) {
            const auto& symbol = symbols[ordered[at]];
            next = std::max(next, at + 1);
            while (next < ordered.size() && symbols[ordered[next]].value == symbol.value) ++next;
            auto end = next < ordered.size() ? std::uint64_t(symbols[ordered[next]].value) : std::uint64_t(sections[n].size);
            if (symbol.size) end = std::min(end, std::uint64_t(symbol.value) + *symbol.size);
            ends[ordered[at]] = end;
        }
    }
    std::vector<std::size_t> roots(sections.size(), none);
    std::vector<bool> visiting(sections.size());
    for (std::size_t first = 0; first < sections.size(); ++first) {
        if (roots[first] != none) continue;
        std::vector<std::size_t> path;
        auto at = first;
        while (roots[at] == none && !visiting[at]) {
            path.push_back(at); visiting[at] = true;
            if (!sections[at].associated_section || *sections[at].associated_section >= sections.size()) break;
            at = *sections[at].associated_section;
        }
        const auto root = roots[at] == none ? at : roots[at];
        for (auto item : path) { roots[item] = root; visiting[item] = false; }
    }
    std::vector<std::vector<bool>> result(sections.size());
    for (std::size_t n = 0; n < sections.size(); ++n) {
        const auto& section = sections[n];
        result[n].resize(section.relocations.size());
        if (section.storage == Storage::Metadata || section.name.starts_with(".debug")
            || (section.characteristics & (0x00000200u | 0x00000800u | 0x02000000u))
            || !(section.characteristics & 0xe0000000u)) continue;
        for (std::size_t k = 0; k < section.relocations.size(); ++k) {
            const auto& field = section.relocations[k];
            if (!field.executable() || field.target >= symbols.size()) continue;
            const auto& target = symbols[field.target];
            if (target.section) {
                if (*target.section == n && target.value <= field.offset && field.offset < ends[field.target]) continue;
                if (*target.section != n && roots[n] == roots[*target.section]) continue;
            }
            result[n][k] = true;
        }
    }
    return result;
}
// A static function in a COMDAT of its own, by its bytes and relocations. The linker can fold two that are the same into one
// place (/OPT:ICF). Empty for anything else, and when a relocation leads to another static, which can be another one.
std::string static_code_identity(const Object& object, const Symbol& symbol)
{
    if (!defined_static(symbol) || !symbol.function() || symbol.value || !comdat_symbol(object, symbol)) return {};
    const auto& section = object.sections()[*symbol.section];
    if (section.storage != Storage::Code) return {};
    detail::Sha256 hash;
    hash.update(object.bytes(section));
    for (const auto& field : section.relocations) {
        if (field.target >= object.symbols().size()) return {};
        const auto& target = object.symbols()[field.target];
        const bool inside = target.section && *target.section == *symbol.section;
        if (!inside && (target.storage_class != 2 || target.weak)) return {};
        hash.update(std::to_string(field.offset) + ':' + std::to_string(field.raw_type) + ':' + std::to_string(field.addend) + (inside ? ":+" : ":")
                    + (inside ? std::to_string(target.value) : target.name) + '\0');
    }
    return hash.finish();
}
} // namespace

struct ProjectScanInputCache {
    std::string fingerprint;
    std::vector<std::uint8_t> local_referenced;
    std::vector<std::string> external_references;
    std::map<std::string, std::vector<std::size_t>, std::less<>> competing_externals;
    std::map<std::string, std::vector<std::size_t>, std::less<>> competing_statics;
};

struct ProjectScanCache {
    std::string key;
    detail::ProjectReadAccess::WeakSource mapping_source;
    std::map<std::pair<std::string, std::string>, std::vector<std::shared_ptr<const ProjectScanInputCache>>> inputs;
};

struct ImageInputSnapshotData {
    struct Input {
        std::string path; // Relative to the root, or the given file name.
        Object object;
        std::optional<std::string> member;
        // What the object's decisions are kept under while it has no unit (object_identity).
        std::string identity;
        StableId unit_module; // Module whose configured object this is; empty if none.
        StableId unit_id;
        bool type_selected = false;
        std::string type_failure, pdb_sha256;
        std::string discovery_problem;
        TypeServerDiscovery type_discovery;
        std::string context_source;
        bool context_ambiguous = false;
        std::vector<StableId> context_candidates;
        std::string archive_sha256, member_name;
        std::string linkage_revision;
        bool linked = false;
        std::optional<std::uint64_t> member_header_offset, member_data_offset;
        std::optional<MaskInputOrigin> mask_origin;
        ImageObjectStamp stamp;
        std::optional<std::pair<std::filesystem::path, ImageObjectStamp>> pdb_stamp;
        std::string inventory_proof;
        bool duplicate_container = false, duplicate_member_name = false, names_evicted = false;
        // A library record selects this archive member, by the member rules against the whole archive.
        bool record_named = false;
        std::size_t definition_count = 0;
        bool evicted = false;
        std::uint64_t used = 0;
        struct Replay {
            std::map<std::size_t, nlohmann::json> rows;
            std::map<std::size_t, std::vector<ImageCoverageSample>> coverage;
            std::map<std::string, std::size_t> counts;
            bool isolated = false;
        };
        std::shared_ptr<Replay> cached = std::make_shared<Replay>();
        ImageInputDependencies cached_proof;
        // By symbol: static_code_identity() from before the bytes were dropped.
        std::map<std::size_t, std::string> static_code;
        // Its static initializer, also from before that.
        std::shared_ptr<const StartupCode> startup;
        void drop_bytes()
        {
            // Both Watcom versions fill alike, and no other compiler has this name.
            if (!evicted) startup = startup_code(object, toolchain_profile("watcom10.6"));
            if (!evicted)
                for (std::size_t n = 0; n < object.symbols().size(); ++n)
                    if (auto code = static_code_identity(object, object.symbols()[n]); !code.empty()) static_code[n] = std::move(code);
            object = names_only(object);
            evicted = true;
        }
    };
    std::shared_ptr<const CreateModuleCapture> create_modules;
    std::shared_ptr<const ProjectScanCache> project_scan;
    std::vector<Input> inputs;
    // Every member of each archive read, by its path: stored names and identities in archive order,
    // without the linker index and long names. A library record's member is matched against these,
    // whatever their kind, so an unsupported member it names is never replaced by another one.
    struct ArchiveNames {
        std::vector<std::string> names, identities;
    };
    std::map<std::string, std::shared_ptr<const ArchiveNames>, std::less<>> archive_members;
    nlohmann::json rejected = nlohmann::json::array();
    // Unreadable library files found by walking a library_paths folder. They are notes, not rejected inputs.
    nlohmann::json skipped_libraries = nlohmann::json::array();
    nlohmann::json writing = nlohmann::json::array();
    std::map<std::string, std::vector<StableId>, std::less<>> writing_units;
    nlohmann::json not_compared = nlohmann::json::array();
    std::size_t rejected_dropped = 0;
    std::map<std::string, std::size_t, std::less<>> rejected_omitted;
    std::vector<ImageObjectStamp> inventory;
    std::vector<DiffSettingsProblem> path_problems;
    std::string context;
    std::size_t retained = 0, metadata = 0;
    std::uint64_t clock = 0;
    ProjectReadView source;
    std::string settings_sha256, selection;
    bool selected_only = false;
    std::size_t expected_inputs = 0;
    static Object empty_object(std::string hash = {}) {
        auto data = std::make_shared<ObjectData>(); data->hash = std::move(hash); return Object(std::move(data));
    }
    static Object names_only(const Object& object) {
        auto data = std::make_shared<ObjectData>();
        data->sections = object.data_->sections;
        const auto live = runtime_reference_fields(object);
        for (std::size_t n = 0; n < data->sections.size(); ++n) {
            auto& section = data->sections[n];
            std::unordered_set<std::size_t> targets;
            std::size_t index = 0;
            std::erase_if(section.relocations, [&](const auto& field) {
                return !live[n][index++] || !targets.insert(field.target).second;
            });
            section.relocations.shrink_to_fit();
        }
        data->symbols = object.data_->symbols;
        for (auto& symbol : data->symbols) { symbol.source_lines.clear(); symbol.source_lines.shrink_to_fit(); }
        data->hash = object.sha256();
        data->identity = object.data_->identity;
        data->jump_tables = object.data_->jump_tables;
        // The input row reports the object's comparison identity and type source. Keep those, not the types.
        const auto summary = [](const DebugTypes& types) {
            DebugTypes kept;
            kept.source = types.source;
            kept.type_server = types.type_server;
            kept.type_server_signature = types.type_server_signature;
            kept.type_server_age = types.type_server_age;
            kept.type_server_sha256 = types.type_server_sha256;
            kept.diagnostic = types.diagnostic;
            return kept;
        };
        data->debug_types = summary(object.data_->debug_types);
        Object names(std::move(data));
        if (object.debug_evidence_)
            names.debug_evidence_ = std::make_shared<const ObjectDebugEvidence>(
                ObjectDebugEvidence{summary(object.debug_evidence_->types), object.debug_evidence_->identity, 0});
        return names;
    }
};
std::shared_ptr<const CreateModuleCapture> ImageInputSnapshot::create_module_capture() const noexcept { return data_ ? data_->create_modules : nullptr; }
ImageInputSnapshot ImageInputSnapshot::without_create_module_capture() const {
    ImageInputSnapshot result;
    if(data_) {
        auto inputs=std::make_shared<ImageInputSnapshotData>(*data_);
        inputs->create_modules.reset();
        result.data_=std::move(inputs);
    }
    return result;
}
std::size_t ImageInputSnapshot::retained_bytes() const noexcept { return data_ ? data_->retained + (data_->create_modules ? data_->create_modules->retained_bytes : 0) : 0; }
std::size_t ImageInputSnapshot::metadata_bytes() const noexcept { return data_ ? data_->metadata : 0; }
std::size_t ImageInputSnapshot::input_count() const noexcept { return data_ ? data_->inputs.size() : 0; }
std::size_t ImageInputSnapshot::resident_count() const noexcept
{
    return data_ ? std::ranges::count_if(data_->inputs, [](const auto& input) { return !input.evicted; }) : 0;
}
bool ImageInputSnapshot::fully_resident() const noexcept
{
    return data_ && data_->inputs.size() >= data_->expected_inputs && resident_count() == data_->inputs.size();
}
bool ImageInputSnapshot::contains(std::string_view path, std::string_view member) const noexcept
{
    return data_ && std::ranges::any_of(data_->inputs, [&](const auto& input) {
        return !input.evicted && input.path == path && (input.member ? std::string_view(*input.member) : std::string_view{}) == member;
    });
}
std::shared_ptr<const Object> ImageInputSnapshot::object(std::string_view path, std::string_view member) const noexcept
{
    if (data_) for (const auto& input : data_->inputs)
        if (!input.evicted && input.path == path && input.member.value_or("") == member)
            return std::shared_ptr<const Object>(data_, &input.object);
    return {};
}
ImageInputSnapshot::RejectedObject ImageInputSnapshot::rejected_object(std::string_view path, std::string_view member) const
{
    if (data_) for (const auto& row : data_->rejected) {
        const auto& identity = row.at("member_identity");
        if (row.at("path").get_ref<const std::string&>() == path &&
            (identity.is_null() ? member.empty() : identity.get_ref<const std::string&>() == member))
            return {row.value("coff_detail", std::string{}), row.value("unsupported_machine", false)};
    }
    return {};
}
const std::string& ImageInputSnapshot::context_sha256() const noexcept
{
    static const std::string empty;
    return data_ ? data_->context : empty;
}
namespace
{
using Json = nlohmann::json;
using Input = ImageInputSnapshotData::Input;

std::string utf8(const std::filesystem::path& p)
{
    const auto s = p.generic_u8string();
    return {reinterpret_cast<const char*>(s.data()), s.size()};
}

struct InputContext {
    std::vector<const ComparisonUnit*> units;
    bool ambiguous = false;
    std::string_view source = "unbound";
    bool absolute_object = false;
    bool type_requested = false;
};
std::string lower_ascii(std::string text)
{
    std::ranges::transform(text, text.begin(), [](unsigned char c) { return char(std::tolower(c)); });
    return text;
}
struct ArchiveContexts {
    std::map<std::size_t, InputContext> members;
    std::size_t retained = 0;
};
std::optional<std::string> archive_unit_selector(const ComparisonUnit& unit, const LibraryModules& libraries,
                                                std::string_view filename)
{
    if (const auto library = libraries.modules.find(unit.module_id); library != libraries.modules.end()) {
        if (lower_ascii(library->second.archive) != filename) return {};
        return library_member_selector(library->second, unit.object_path);
    }
    return {};
}
struct ArchiveUnitIndex {
    std::map<std::string,std::vector<const ComparisonUnit*>,detail::PortablePathLess> objects;
    std::map<std::string,std::vector<const ComparisonUnit*>> mapped;
};
std::optional<std::string> member_object_path(std::string_view value) {
    try { validate_metadata_text(value); }catch(const ValidationError&){return {};}
    std::string path(value);std::replace(path.begin(),path.end(),'\\','/');
    const auto bytes=std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(path.data()),path.size())).lexically_normal().generic_u8string();
    return std::string(reinterpret_cast<const char*>(bytes.data()),bytes.size());
}
ArchiveUnitIndex archive_unit_index(const std::vector<ComparisonUnit>& units,const LibraryModules& libraries) {
    ArchiveUnitIndex out;
    for(const auto& unit:units) {
        if(const auto library=libraries.modules.find(unit.module_id);library!=libraries.modules.end())out.mapped[lower_ascii(library->second.archive)].push_back(&unit);
        else if(!unit.object_path.empty())if(const auto path=member_object_path(unit.object_path))out.objects[*path].push_back(&unit);
    }
    return out;
}
using ArchiveNames = ImageInputSnapshotData::ArchiveNames;
// The most member-list bytes one snapshot keeps, over all archives.
constexpr std::size_t archive_names_budget = 16 * 1024 * 1024;
std::size_t archive_names_bytes(const ArchiveNames& names)
{
    std::size_t bytes = 128;
    for (std::size_t n = 0; n < names.names.size(); ++n) bytes += 64 + names.names[n].size() + names.identities[n].size();
    return bytes;
}
std::shared_ptr<const ArchiveNames> archive_names_of(const Archive& archive)
{
    auto out = std::make_shared<ArchiveNames>();
    for (const auto& member : archive.members())
        if (member.kind != ArchiveMemberKind::LinkerIndex && member.kind != ArchiveMemberKind::LongNames) {
            out->names.push_back(member.name);
            out->identities.push_back(member.identity);
        }
    return out;
}
// The units whose library record selects each member of this archive, by member identity, and whether
// the record's name matched more than one member. Names match by the same rules as Archive::select,
// against every member, and each distinct name is looked up once.
using RecordMembers = std::unordered_map<std::string, std::vector<std::pair<const ComparisonUnit*, bool>>>;
constexpr std::size_t record_member_budget = 64 * 1024 * 1024;
RecordMembers record_members(const ArchiveNames& members, const ArchiveUnitIndex& index, const LibraryModules& libraries,
                             std::string_view filename, const NativeTaskControl* control,
                             std::size_t budget = record_member_budget)
{
    RecordMembers out;
    budget = std::min(budget, record_member_budget);
    std::size_t used = 0;
    const auto mapped = index.mapped.find(std::string(filename));
    if (mapped == index.mapped.end()) return out;
    std::optional<MemberNameIndex> names;
    std::unordered_set<std::string_view> identities;
    std::map<std::string, std::vector<std::size_t>, std::less<>> resolved;
    for (const auto* unit : mapped->second) {
        detail::task_checkpoint(control);
        const auto selected = archive_unit_selector(*unit, libraries, filename);
        if (!selected) continue;
        const auto selector = std::string_view(*selected);
        if (selector.starts_with("id:")) {
            if (identities.empty()) identities.insert(members.identities.begin(), members.identities.end());
            if (identities.contains(selector.substr(3))) {
                if (256 > budget - used) throw ValidationError("Image archive context budget exceeded");
                used += 256;
                out[std::string(selector.substr(3))].emplace_back(unit, false);
            }
            continue;
        }
        const auto name = member_name_of(selector);
        auto at = resolved.find(name);
        if (at == resolved.end()) {
            if (!names) {
                std::vector<std::string_view> stored(members.names.begin(), members.names.end());
                names.emplace(stored);
            }
            at = resolved.emplace(std::string(name), names->best(name)).first;
        }
        for (const auto n : at->second) {
            // Many members of one name claimed by many units grow fast; stop at the context budget.
            if (256 > budget - used) throw ValidationError("Image archive context budget exceeded");
            used += 256;
            out[members.identities[n]].emplace_back(unit, at->second.size() != 1);
        }
    }
    return out;
}
ArchiveContexts archive_contexts(const Archive& archive,const RecordMembers& records,const ArchiveUnitIndex& index,
    bool duplicate_container,std::size_t budget,const NativeTaskControl* control,bool listed=false)
{
    ArchiveContexts out;budget=std::min(budget,std::size_t{64*1024*1024});
    const auto charge=[&](std::size_t n){if(n>budget-out.retained)throw ValidationError("Image archive context budget exceeded");out.retained+=n;};
    for(std::size_t n=0;n<archive.members().size();++n) {
        detail::task_checkpoint(control);charge(512);const auto& member=archive.members()[n];
        if(member.kind==ArchiveMemberKind::CoffObject)if(const auto path=member_object_path(member.name))if(const auto at=index.objects.find(*path);at!=index.objects.end())for(const auto* unit:at->second) {
            charge(256);auto& context=out.members[n];context.source=listed?"library-path":"library-module";
            context.ambiguous=context.ambiguous || duplicate_container;context.units.push_back(unit);
        }
    }
    // Units a record names come after units found by path, in mapping order.
    std::map<std::string_view,std::size_t,std::less<>> positions;
    for(std::size_t n=0;n<archive.members().size();++n)positions.emplace(archive.members()[n].identity,n);
    for(const auto& [identity,claims]:records){
        const auto at=positions.find(identity);if(at==positions.end())continue;
        for(const auto& [unit,several]:claims){
            charge(256);auto& context=out.members[at->second];context.source="library-module";
            context.ambiguous=context.ambiguous || duplicate_container || several;context.units.push_back(unit);
        }
    }
    return out;
}
std::vector<ComparisonUnit> image_units(const ProjectReadView& model, const NativeTaskControl* control)
{
    std::map<StableId, std::vector<ComparisonUnit>> explicit_units;
    for (const auto& unit : model.comparison_units()) {
        detail::task_checkpoint(control);
        explicit_units[unit.module_id].push_back(unit);
    }
    std::vector<ComparisonUnit> result;
    for (const auto& module : model.modules()) {
        detail::task_checkpoint(control);
        if (const auto found = explicit_units.find(module.id); found != explicit_units.end())
            result.insert(result.end(), found->second.begin(), found->second.end());
        else
            result.push_back({module.id, module.id, module.name, module.object_path, {}, {}, {}});
    }
    return result;
}
constexpr double locate_minimum_similarity = 50;
bool numbered(std::string_view name) noexcept { return numbered_compiler_name(name); }
// This report checks the order of constants without a name itself, across all functions of an object.
Json own_annotations(const Result& result)
{
    auto notes = result.annotations;
    std::erase_if(notes, [](const auto& note) { return note.message == unchecked_order_note; });
    return annotations_json<Json>(notes);
}
// JSON's own comparison builds a temporary inside noexcept, so running out of memory there ends the process.
bool json_text_is(const Json& value, std::string_view expected)
{
    const auto* text = value.get_ptr<const Json::string_t*>();
    return text && *text == expected;
}
// What one rebuilt input pairs by: its unit and that unit's module, and the key its saved pairs are kept under.
std::string object_path_key(std::string_view value) {
    const auto path=std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(value.data()),value.size())).lexically_normal().generic_u8string();
    auto key=std::string(reinterpret_cast<const char*>(path.data()),path.size());
#ifdef _WIN32
    return lower_ascii(std::move(key));
#else
    return key;
#endif
}
struct PairingInput {
    std::string_view unit_id, unit_module;
    const std::optional<std::string>& key;
    std::string_view object_path, identity;
};
constexpr std::string_view static_against_external =
    "Your definition with this name is a static, and the mapping's is external, so the name alone does not pair them";
constexpr std::string_view initializer_without_place =
    "Every object can have a static initializer, and nothing shows yet which one in the original is this object's";
constexpr std::string_view initializer_unproven =
    "The startup code of the original runs this function, but nothing shows yet that it is the static initializer of this object, so the result doesn't count";
constexpr std::string_view external_against_static =
    "Your definition with this name is external, and the mapping's is a static, so the name alone does not pair them";
struct Pairing {
    std::vector<const ProjectSymbol*> candidates;
    std::string_view rule;
    const DiffPair* reviewed;
    const FoldEmission* emission = nullptr;
    // Same-named mapped data that a number alone doesn't pair this with.
    std::vector<const ProjectSymbol*> same_name = {};
    bool external_static_conflict = false;
    // Why a symbol with this name in the mapping is no candidate.
    std::string_view name_refused = {};
    // Why the candidate can be the wrong one. The row is then incomplete, and nothing is derived from it.
    std::string_view unproven = {};
    // A static initializer with a proven place: how many bytes of the original were compared to prove it.
    std::uint32_t fitted = 0;
};
// Where each module's object is, as a key: read from the modules, units, settings, project folder and working folder.
struct PairingObjects {
    std::unordered_map<StableId, std::string> owner_objects, owner_paths;
};
std::shared_ptr<const PairingObjects> pairing_objects(const ProjectReadView& model)
{
    auto out = std::make_shared<PairingObjects>();
    for(const auto& module:model.modules()) {
        const ComparisonUnit* canonical=nullptr;
        std::size_t units=0;
        for(const auto& unit:model.comparison_units())
            if(unit.module_id==module.id) {
                ++units;
                if(unit.object_path==module.object_path) canonical=&unit;
            }
        // A module with several TUs is not a unit selector. Its physical
        // object still defines the static boundary when no TU names it.
        std::optional<std::filesystem::path> configured;
        if(units<=1 || canonical)
            configured=configured_object_path(model,canonical?canonical->id:module.id);
        else if(!model.diff_configuration().rebuilt_root().empty())
            configured=resolve_settings_path(resolve_settings_path(model.root(),model.diff_configuration().rebuilt_root()),module.object_path);
        if(configured)
            out->owner_objects[module.id]=object_path_key(object_identity(model,*configured));
        out->owner_paths[module.id]=object_path_key(module.object_path);
    }
    return out;
}
// Rows of a sorted name index with this name, in record order.
template <class Row>
auto rows_with(const std::vector<std::pair<std::string_view, Row>>& rows, std::string_view name)
{
    return std::ranges::equal_range(rows, name, {}, [](const auto& row) { return row.first; });
}
// How a folder run pairs a rebuilt definition with the original's symbols, read once from the mapping. The single
// comparison asks it for its mask anchors, so both pair every definition alike.
class ImagePairing
{
  public:
    // With selected names, only those names and what saved pairs and aliases give them are read. The objects are
    // read from the mapping when none are given.
    ImagePairing(const ProjectReadView& model, const detail::NameOwnership& ownership, const NativeTaskControl* control,
                 std::span<const Input> = {}, const std::set<std::string_view>* selected_names = nullptr,
                 std::shared_ptr<const PairingObjects> objects = {})
        : model_(model), ownership_(ownership), control_(control), decisions_(model, control)
    {
        std::set<std::string_view> extra_ids, owners;
        // The mapping's own index finds the selected names without reading every row.
        const auto index = selected_names ? model.fixed_name_index() : nullptr;
        if (selected_names) {
            for (const auto& pair : model.diff_configuration().pairs())
                if (selected_names->contains(pair.base_symbol)) extra_ids.insert(pair.target);
            if (index) {
                for (const auto name : *selected_names)
                    for (const auto& [unused, row] : rows_with(index->aliases, name)) extra_ids.insert((*row)[1]);
            } else
                for (const auto& table : model.extra_tables()) if (table.path.starts_with("aliases/"))
                    for (const auto& row : table.rows) if (row.size() == 5 && selected_names->contains(row[2])) extra_ids.insert(row[1]);
        }
        const auto add_symbol = [&](const ProjectSymbol& s) {
            by_id.emplace(s.id, &s);
            if (s.rva) by_name_.emplace(s.name, &s);
            if (selected_names && !s.contribution_id.empty()) owners.insert(s.contribution_id);
        };
        if (index) {
            ++pairing_name_index_reads;
            // Each name's symbols in record order, then those that only a saved pair or an alias gives.
            for (const auto name : *selected_names) {
                detail::task_checkpoint(control);
                for (const auto& [unused, symbol] : rows_with(index->symbols, name)) add_symbol(*symbol);
            }
            // In record order within each name, as the symbols of one name are candidates in that order.
            std::unordered_set<const ProjectSymbol*> extras;
            std::set<std::string_view> extra_names;
            for (const auto id : extra_ids)
                for (const auto& [unused, symbol] : rows_with(index->symbol_ids, id))
                    if (!selected_names->contains(symbol->name)) {
                        extras.insert(symbol);
                        extra_names.insert(symbol->name);
                    }
            for (const auto name : extra_names)
                for (const auto& [unused, symbol] : rows_with(index->symbols, name))
                    if (extras.contains(symbol)) add_symbol(*symbol);
            for (const auto owner : owners)
                for (const auto& [id, contribution] : rows_with(index->contribution_ids, owner))
                    contribution_module.emplace(id, contribution->module_id);
        } else {
            for (const auto& s : model.symbols()) {
                if (selected_names && !selected_names->contains(s.name) && !extra_ids.contains(s.id)) continue;
                add_symbol(s);
            }
            for (const auto& c : model.contributions())
                if (!selected_names || owners.contains(c.id)) contribution_module.emplace(c.id, c.module_id);
        }
        for (const auto& [id, symbol] : by_id)
            if (symbol->rva && symbol->binding == SymbolBinding::Local)
                if (const auto owner = contribution_module.find(symbol->contribution_id); owner != contribution_module.end() && !owner->second.empty())
                    static_names_.insert(symbol->name);
        if (index) {
            // Only the selected names are asked for.
            for (const auto name : *selected_names)
                for (const auto& [unused, row] : rows_with(index->aliases, name))
                    if (const auto found = by_id.find((*row)[1]); found != by_id.end() && found->second->rva)
                        aliases_.emplace((*row)[2], found->second);
        } else
            for (const auto& table : model.extra_tables()) if (table.path.starts_with("aliases/"))
                for (const auto& row : table.rows) if (row.size() == 5)
                    if (const auto found = by_id.find(row[1]); found != by_id.end() && found->second->rva)
                        aliases_.emplace(row[2], found->second);
        objects_ = objects ? std::move(objects) : pairing_objects(model);
        for (const auto& pair : model.diff_configuration().pairs()) {
            detail::task_checkpoint(control);
            add_object_decision_work(1);
            manual_pairs_.emplace(std::pair{std::string_view(pair.unit), std::string_view(pair.base_symbol)}, &pair);
        }
        // A verified folded declaration has no symbol of its own, so a unit's rebuilt
        // definition of that name compares with the group's body through its emission.
        for (const auto& group : model.fold_groups())
            fold_groups_.emplace(group.id, &group);
        for (const auto& member : model.fold_members())
            fold_members_.emplace(member.id, &member);
        for (const auto& emission : model.fold_emissions()) {
            detail::task_checkpoint(control);
            const auto member = fold_members_.find(emission.member_id);
            if (emission.enabled && member != fold_members_.end())
                emissions_.emplace(std::pair{std::string_view(emission.unit_id), std::string_view(member->second->name)}, &emission);
        }
    }
    // Which static initializer of the original is that of an object, whether that is proven, and the size of its code.
    struct InitializerPlace { std::uint32_t rva = 0; bool proven = false; std::uint32_t size = 0; };
    using InitializerPlaces = std::unordered_map<const Object*, InitializerPlace>;
    void place_initializers(InitializerPlaces places) { initializers_ = std::move(places); }
    // The place, or -1, and whether it is proven. It is a part of what a kept scan depends on.
    std::pair<std::int64_t, bool> initializer_place(const Object& object) const
    {
        const auto placed = initializers_.find(&object);
        if (placed == initializers_.end()) return {-1, false};
        return {placed->second.rva, placed->second.proven};
    }
    bool eligible(const ProjectSymbol& symbol) const { return ownership_.eligible(symbol); }
    bool eligible_name(std::string_view name) const { return ownership_.eligible(name); }
    bool any_eligible_names() const { return ownership_.any_eligible(); }
    bool any_competition_names() const {return ownership_.any_eligible() || !static_names_.empty();}
    bool may_compete_external(std::string_view name) const {return eligible_name(name) || static_names_.contains(name);}
    Pairing select(const PairingInput& input, const Object& object, const Symbol& symbol) const
    {
        ++pairing_selections;
        const bool external = symbol.storage_class == 2;
        // Unowned names require exact spelling and binding; owned statics also keep their module boundary.
        const bool eligible = eligible_name(symbol.name);
        std::vector<const ProjectSymbol*> candidates;
        std::string_view rule = "exact";
        const DiffPair* reviewed = nullptr;
        const FoldEmission* reviewed_emission = nullptr;
        if (const auto& key = input.key) {
            const auto decision = manual_pairs_.find({std::string_view(*key), symbol.name});
            if (decision != manual_pairs_.end()) {
                const auto target = by_id.find(decision->second->target);
                // A unit's decisions apply as before. An object's own key keeps decisions for names no module owns
                // only, plus the explicitly reviewed cross-module external/static case.
                if (!input.unit_id.empty() ||
                    (target != by_id.end() && ownership_.eligible(*target->second)
                        && (!ownership_.owned(symbol.name) || detail::static_initializer_name(symbol.name)))
                    || (target!=by_id.end() && external && target->second->binding==SymbolBinding::Local
                        && !module_of(target->second->contribution_id).empty()
                        && module_of(target->second->contribution_id)!=input.unit_module)) {
                    reviewed = decision->second;
                    rule = "saved";
                    if (target != by_id.end())
                        candidates.push_back(target->second);
                    else if (!input.unit_id.empty()) {
                        const auto member = fold_members_.find(reviewed->target);
                        const auto group = member == fold_members_.end() ? fold_groups_.end() : fold_groups_.find(member->second->group_id);
                        if (group != fold_groups_.end()) {
                            const auto body = by_id.find(group->second->body_symbol_id);
                            for (const auto& emission : model_.fold_emissions())
                                if (emission.enabled && emission.unit_id == input.unit_id && emission.member_id == reviewed->target && body != by_id.end()) {
                                    candidates.push_back(body->second); reviewed_emission = &emission; break;
                                }
                        }
                    }
                }
            }
        }
        // A reviewed decision has priority and never silently falls back.
        // Unbound/ambiguous inputs cannot borrow another unit's decision.
        if (!reviewed && !input.unit_id.empty() && symbol.function())
            if (const auto routed = emissions_.find({input.unit_id, std::string_view(symbol.name)}); routed != emissions_.end()) {
                const auto group = fold_groups_.find(fold_members_.at(routed->second->member_id)->group_id);
                if (group != fold_groups_.end())
                    if (const auto body = by_id.find(group->second->body_symbol_id); body != by_id.end())
                        return Pairing{{body->second}, "fold-emission", nullptr, routed->second};
            }
        if (!reviewed && candidates.empty()) {
            const auto [first, last] = by_name_.equal_range(symbol.name);
            for (auto at = first; at != last; ++at)
                candidates.push_back(at->second);
        }
        if (!reviewed && candidates.empty())
            if (const auto key = anonymous_namespace_key(symbol.name, control_)) {
                // Anonymous-namespace hashes differ per build; the key does not.
                if (!anonymous_) {
                    anonymous_.emplace();
                    for (const auto& s : model_.symbols())
                        if (s.rva)
                            if (auto other = anonymous_namespace_key(s.name, control_))
                                anonymous_->emplace(*other, &s);
                }
                const auto [from, to] = anonymous_->equal_range(*key);
                // A name no module owns pairs by its exact spelling or a saved pair only: with the hashes
                // dropped, two different anonymous namespaces read the same.
                for (auto at = from; at != to; ++at)
                    if (!eligible_name(at->second->name)) candidates.push_back(at->second);
                rule = "msvc-anonymous";
            }
        if (!reviewed && candidates.empty() && !input.unit_id.empty()) {
            const auto [first, last] = aliases_.equal_range(symbol.name);
            for (auto at = first; at != last; ++at) {
                if (eligible_name(at->second->name)) continue;
                SymbolInput target; target.name = at->second->name; target.native_symbol = at->second->id;
                target.native_unit = input.unit_id; target.native_owner = input.unit_module;
                try {
                    const auto pair = select_base_pair(object, model_, target, {}, control_);
                    if (pair.rule == PairingRule::ObservedAlias && object.symbols()[pair.index].name == symbol.name &&
                        std::ranges::find(candidates, at->second) == candidates.end()) candidates.push_back(at->second);
                } catch (const TaskCancelled&) { throw; }
                  catch (const ValidationError&) { continue; }
            }
            if (!candidates.empty()) rule = "alias";
        }
        // Every object can have a static initializer, and all of them have one name.
        if (!reviewed && !external && detail::static_initializer_name(symbol.name)) {
            const auto placed = initializers_.find(&object);
            std::vector<const ProjectSymbol*> own;
            for (const auto* c : candidates)
                if (const auto module = module_of(c->contribution_id); !module.empty() && module == input.unit_module) own.push_back(c);
            if (!own.empty()) return Pairing{std::move(own), rule, nullptr};
            if (placed != initializers_.end())
                for (const auto* c : candidates) if (ownership_.eligible(*c) && c->rva->value == placed->second.rva) own.push_back(c);
            if (!own.empty()) {
                Pairing found{std::move(own), rule, nullptr};
                if (placed->second.proven) found.fitted = placed->second.size;
                else found.unproven = initializer_unproven;
                return found;
            }
            if (std::ranges::any_of(candidates, [&](const auto* c) { return ownership_.eligible(*c); })) {
                Pairing none{{}, rule, nullptr};
                if (placed == initializers_.end()) none.name_refused = initializer_without_place;
                return none;
            }
        }
        // Your static is never the original's external, nor your external the original's static, so a name no
        // module owns pairs only a definition with its binding. A saved pair decides on its own.
        bool external_static_conflict=false;
        std::string_view name_refused;
        if (!reviewed) std::erase_if(candidates, [&](const ProjectSymbol* c) {
            if(eligible) {
                if((c->binding==SymbolBinding::External)==external)return false;
                name_refused=external ? external_against_static : static_against_external;
                return true;
            }
            const auto owner=contribution_module.find(c->contribution_id);
            bool same_object=false;
            if(owner!=contribution_module.end() && input.unit_module.empty()) {
                if(const auto home=objects_->owner_objects.find(owner->second);home!=objects_->owner_objects.end())
                    same_object=!input.identity.empty() && object_path_key(input.identity)==home->second;
                else if(const auto relative_home=objects_->owner_paths.find(owner->second);relative_home!=objects_->owner_paths.end())
                    same_object=!input.object_path.empty() && object_path_key(input.object_path)==relative_home->second;
            }
            const bool forbidden=external && c->binding==SymbolBinding::Local && owner!=contribution_module.end()
                && !owner->second.empty() && owner->second!=input.unit_module && !same_object;
            external_static_conflict|=forbidden;
            if(forbidden)name_refused=external_against_static;
            return forbidden;
        });
        // A static belongs to its object's module, and the object's own module decides between same-named
        // definitions. A name no module owns has none to decide: a static of it pairs the named symbol.
        if (!reviewed && !eligible && !input.unit_module.empty() && (!external || candidates.size() > 1)) {
            std::vector<const ProjectSymbol*> own;
            for (const auto* c : candidates)
                if (module_of(c->contribution_id) == input.unit_module)
                    own.push_back(c);
            if ((!external || own.size() == 1))
                candidates = own;
        }
        // A number says nothing about which data this is: a link or a saved pair has to.
        // Numbered code keeps its name, as function scores depend on it.
        if (!reviewed && bare_numbered_name(symbol.name) && !symbol.function() && symbol.section &&
            object.sections()[*symbol.section].storage != Storage::Code)
            return Pairing{{}, rule, nullptr, nullptr, std::move(candidates)};
        return Pairing{std::move(candidates), rule, reviewed, reviewed_emission, {}, external_static_conflict, name_refused};
    }
    // The definitions of an input that anchor its masks: each that pairs with a symbol that a rebuilt-side symbol
    // mask of its unit names, or, for an input with no unit, of its own key when no module owns that symbol's name.
    std::vector<ImageMaskPair> mask_anchors(const PairingInput& input, const Object& object, bool masks_enabled) const
    {
        std::set<std::string_view> requested;
        if (masks_enabled) {
            const auto key = !input.unit_id.empty() ? input.unit_id : input.key ? std::string_view(*input.key) : std::string_view{};
            for (const auto scope : {std::string_view{}, key}) {
                if (scope.empty() && !requested.empty()) continue;
                for (const auto* kept : decisions_.masks(scope)) {
                    add_object_decision_work(1);
                    const auto& mask = *kept;
                    if (mask.image_sha256 == model_.image().sha256 && mask.location == DiffMaskLocation::Symbol &&
                        mask.side != DiffMaskSide::Target &&
                        (mask.unit.empty() || !input.unit_id.empty() || [&] {
                            const auto anchor = by_id.find(mask.symbol);
                            return anchor != by_id.end() && ownership_.eligible(*anchor->second);
                        }())) requested.insert(mask.symbol);
                }
                if (key.empty()) break;
            }
        }
        std::vector<ImageMaskPair> pairs;
        if (requested.empty()) return pairs;
        // Three different geometries already prove ambiguity even if the selected definition gains a stated size.
        using Domain = std::tuple<std::string_view, std::optional<std::size_t>, std::size_t>;
        std::map<Domain, std::vector<std::size_t>> anchors;
        for (std::size_t n = 0; n < object.symbols().size(); ++n) {
            detail::task_checkpoint(control_);
            const auto& symbol = object.symbols()[n];
            if (!rebuilt_definition(object, symbol))
                continue;
            const auto pairing = select(input, object, symbol);
            if (pairing.candidates.size() != 1 || !requested.contains(pairing.candidates.front()->id))
                continue;
            const auto& id = pairing.candidates.front()->id;
            auto& entries = anchors[{id, symbol.section, symbol.section ? 0 : symbol.raw_index}];
            bool same = false;
            for (const auto index : entries) {
                const auto& previous = object.symbols()[pairs[index].base_index];
                if (previous.value == symbol.value && previous.size == symbol.size) {
                    pairs[index].repeated = true;
                    same = true;
                    break;
                }
            }
            if (!same && entries.size() < 3) {
                entries.push_back(pairs.size());
                pairs.push_back({id, n});
            }
        }
        return pairs;
    }
    const ImageDecisionIndex& decisions() const noexcept { return decisions_; }
    // Only read. A lookup that inserted the missing contributions would give the symbols with none a module
    // named "" that depends on which objects were compared rather than reused.
    std::unordered_map<std::string_view, StableId> contribution_module;
    std::string_view module_of(std::string_view contribution) const {
        const auto found = contribution_module.find(contribution);
        return found == contribution_module.end() ? std::string_view{} : std::string_view(found->second);
    }
    std::unordered_map<std::string_view, const ProjectSymbol*> by_id;

  private:
    const ProjectReadView& model_;
    const detail::NameOwnership& ownership_;
    const NativeTaskControl* control_;
    ImageDecisionIndex decisions_;
    std::unordered_multimap<std::string_view, const ProjectSymbol*> by_name_, aliases_;
    std::unordered_set<std::string_view> static_names_;
    std::shared_ptr<const PairingObjects> objects_;
    InitializerPlaces initializers_;
    std::map<std::pair<std::string_view, std::string_view>, const DiffPair*> manual_pairs_;
    std::map<std::pair<std::string_view, std::string_view>, const FoldEmission*> emissions_;
    std::unordered_map<std::string_view, const FoldGroup*> fold_groups_;
    std::unordered_map<std::string_view, const FoldMember*> fold_members_;
    mutable std::optional<std::unordered_multimap<std::string, const ProjectSymbol*>> anonymous_;
};
std::string_view comparison_state(const Result& result)
{
    const auto score = strict_score(result, false);
    const auto& measured = scored_result(result);
    if (!measured.complete || !score)
        return "incomplete";
    if (*score < 100)
        return "differing";
    if (!measured.extent_confirmed)
        return measured.bytes_match_size_unknown ? "bytes-match" : "extent-unconfirmed";
    if (!measured.placement_matches)
        return "placement-only";
    return "matched";
}
std::string input_context(const ProjectReadView& model, const ImageModeOptions& options,
                          const std::vector<ComparisonUnit>& units, const LibraryModules& libraries,
                          const UnitTypeServers& selections, const NativeTaskControl* control)
{
    const auto resolved_settings=resolved_object_settings(model.diff_configuration(),model);
    const auto& object_settings=resolved_settings->units;
    detail::Sha256 hash;
    const auto frame = [&](std::string_view value) {
        std::array<char, 8> size{};
        for (unsigned n = 0; n < size.size(); ++n)
            size[n] = static_cast<char>((std::uint64_t(value.size()) >> (8 * n)) & 255);
        hash.update(std::string_view(size.data(), size.size()));
        hash.update(value);
    };
    const auto path = [&](const std::filesystem::path& file) {
        if (file.native().size() > 32768)
            throw ValidationError("Image input context path is oversized");
        // Resolve only against the process working directory. No canonical/stat,
        // directory walk, object/PDB read or output timestamp inspection.
        frame(utf8(detail::absolute_input_selection(file)));
    };
    frame("diffzilla/image-input-context/v2");
    frame(model.id());
    path(model.root());
    path(resolve_settings_path(model.root(), model.diff_configuration().rebuilt_root()));
    frame(model.image().sha256);
    frame(model.toolchain());
    frame(options.rebuilt_root ? "tree" : "single");
    path(options.rebuilt_root ? *options.rebuilt_root : *options.rebuilt_object);
    frame(options.input_unit.value_or(""));
    frame(options.archive_member.value_or(""));
    frame("linked-members-v1");
    frame("named-library-paths-v1");frame(library_paths_digest(model));
    for(const auto& [unit,setting]:resolved_settings->conflicting_units) {
        frame(unit);frame(setting.object_path);frame(setting.type_pdb_path.empty()?"":"type-requested");
    }
    for(const auto& value:model.diff_configuration().library_paths())if(network_library_path(value))frame(options.library_path_allowed && options.library_path_allowed(value)?"allowed":"blocked");
    frame(std::to_string(options.max_inputs));
    frame("units");
    frame(std::to_string(units.size()));
    for (const auto& unit : units) {
        detail::task_checkpoint(control);
        frame(unit.id);
        frame(unit.module_id);
        frame(unit.object_path);
        const auto override = object_settings.find(unit.id);
        frame(override == object_settings.end() ? std::string_view{} : override->second.object_path);
    }
    frame("libraries");
    frame(std::to_string(libraries.modules.size()));
    for (const auto& [id, library] : libraries.modules) {
        detail::task_checkpoint(control);
        frame(id);
        frame(library.evidence_id);
        frame(library.module_id);
        frame(library.archive);
        frame(library.member);
    }
    frame("type-selections");
    frame(options.discover_type_servers ? "discover" : "selected");
    frame(std::to_string(selections.files().size()));
    frame(selections.digest());
    for (const auto& [id, file] : selections.files()) {
        detail::task_checkpoint(control);
        frame(id);
        path(file);
    }
    return hash.finish();
}
// Names and stamps survive eviction. Only resident compiler inputs use this budget.
std::shared_ptr<ImageInputSnapshotData> retained_inputs(const ImageInputSnapshotData& data, std::size_t cap,
                                                       const NativeTaskControl* control)
{
    if (!cap) return {};
    auto kept = std::make_shared<ImageInputSnapshotData>(data);
    kept->project_scan.reset();
    std::vector<std::size_t> order(kept->inputs.size());
    std::iota(order.begin(), order.end(), 0);
    std::ranges::stable_sort(order, [&](auto a, auto b) {
        const auto& x = kept->inputs[a]; const auto& y = kept->inputs[b];
        return std::tuple{x.used, a} > std::tuple{y.used, b};
    });
    kept->retained = 0;
    constexpr std::size_t metadata_cap = 64 * 1024 * 1024;
    kept->metadata = sizeof(ImageInputSnapshotData);
    for (const auto& stamp : kept->inventory) kept->metadata += sizeof(ImageObjectStamp) + 4 * (stamp.path.size() + stamp.member.size());
    for (const auto& [path, count] : kept->rejected_omitted) { (void)count; kept->metadata += 128 + path.size() * 4; }
    for (const auto& [path, names] : kept->archive_members) kept->metadata += path.size() * 4 + archive_names_bytes(*names);
    // Retain bounded rejection details; their count survives even when their text does not.
    kept->rejected = Json::array();
    for (const auto& row : data.rejected) {
        const auto bytes = row.dump(-1, ' ', false, Json::error_handler_t::replace).size() * 4 + 256;
        if (bytes <= (metadata_cap / 4) - std::min(kept->metadata, metadata_cap / 4)) {
            kept->rejected.push_back(row); kept->metadata += bytes;
        } else { ++kept->rejected_dropped; ++kept->rejected_omitted[row.at("path").get<std::string>()]; }
    }
    for (const auto& row : kept->skipped_libraries)
        kept->metadata += row.dump(-1, ' ', false, Json::error_handler_t::replace).size() * 4 + 256;
    const auto stamp_metadata = [](const Input& input) {
        std::size_t metadata = sizeof(Input) + 4 * (input.path.size() + input.identity.size() + input.member_name.size()
            + input.unit_module.size() + input.unit_id.size() + input.type_failure.size()
             + input.discovery_problem.size() + input.context_source.size() + input.stamp.path.size() +
              input.stamp.member.size() + input.linkage_revision.size() + input.inventory_proof.size());
        for (const auto& candidate : input.context_candidates) metadata += sizeof(StableId) + 4 * candidate.size();
        if (input.pdb_stamp) metadata += 4 * (input.pdb_stamp->first.native().size() * sizeof(std::filesystem::path::value_type)
            + input.pdb_stamp->second.path.size());
        return metadata + input.type_discovery.retained_bytes();
    };
    for (const auto& input : kept->inputs) kept->metadata += stamp_metadata(input);
    for (const auto index : order) {
        detail::task_checkpoint(control);
        auto& input = kept->inputs[index];
        const auto bytes = input.object.retained_bytes() + 4096 + input.path.size() * 4;
        if (!input.evicted && bytes <= cap - kept->retained) kept->retained += bytes;
        else {
            if (!input.evicted) input.drop_bytes();
        }
        if (input.evicted && !input.names_evicted) {
            std::size_t names = input.object.symbols().size() * (sizeof(Symbol) + 128)
                + input.object.sections().size() * (sizeof(Section) + 256);
            for (const auto& symbol : input.object.symbols()) names += 4 * symbol.name.size();
            for (const auto& section : input.object.sections()) names += section.relocations.size() * sizeof(Relocation);
            for (const auto& section : input.object.sections()) names += 4 * section.name.size();
            if (names <= metadata_cap - std::min(metadata_cap, kept->metadata)) kept->metadata += names;
            else {
                input.object = ImageInputSnapshotData::empty_object(input.object.sha256());
                input.names_evicted = true;
                input.cached = std::make_shared<Input::Replay>(); input.cached_proof = {};
            }
        }
    }
    return kept;
}
// Each configured object path with the units that name it: a folder run binds an input below its root by this.
std::map<std::string, InputContext, detail::PortablePathLess> configured_objects(const ProjectReadView& model, const std::vector<ComparisonUnit>& units,
                                                       const std::filesystem::path& folder, const NativeTaskControl* control)
{
    const auto resolved_settings=resolved_object_settings(model.diff_configuration(),model);
    const auto& object_settings=resolved_settings->units;
    const auto stop = control ? control->stop_token : std::stop_token{};
    std::optional<std::filesystem::path> root;
    std::map<std::string, InputContext, detail::PortablePathLess> owners;
    for (const auto& unit : units) {
        auto object = unit.object_path;
        const auto conflict=resolved_settings->conflicting_units.find(unit.id);
        if(conflict!=resolved_settings->conflicting_units.end())object=conflict->second.object_path;
        if (const auto found = object_settings.find(unit.id);
            found != object_settings.end() && !found->second.object_path.empty())
            object = found->second.object_path;
        if (!object.empty()) {
            const auto path = std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(object.data()), object.size()));
            const bool absolute = path.has_root_name() || path.has_root_directory();
            // Relative settings keep the folder run's existing inventory and attribution.
            if (absolute) {
                const auto selected = resolve_settings_path(folder, object);
                if (!root) root = detail::ordered_input_path(folder, stop);
                const auto resolved = detail::ordered_input_path(selected, stop);
                const auto relative = resolved.lexically_relative(*root);
                object = utf8(relative.empty() ? resolved : relative);
            }
            auto& context = owners[object];
            context.source = "configured-object";
            if(conflict!=resolved_settings->conflicting_units.end()) {
                context.ambiguous=true;context.type_requested=context.type_requested || !conflict->second.type_pdb_path.empty();
            }
            context.absolute_object = context.absolute_object || absolute;
            context.units.push_back(&unit);
        }
    }
    return owners;
}
using ImageFiles = std::vector<std::pair<std::filesystem::path, std::string>>;
ImageFiles image_files(const std::filesystem::path& folder, std::size_t limit, const NativeTaskControl* control)
{
    const auto root = detail::ordered_input_path(folder, control ? control->stop_token : std::stop_token{});
    if (!std::filesystem::is_directory(root)) throw ValidationError("Rebuilt root is not a directory");
    ImageFiles files;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(root)) {
        ++collect_work;
        detail::task_checkpoint(control);
        if (!entry.is_regular_file()) continue;
        const auto extension = lower_ascii(utf8(entry.path().extension()));
        if (extension != ".obj" && extension != ".lib" && extension != ".a") continue;
        if (files.size() >= limit) throw ExportLimitError("Image mode input limit exceeded");
        // Use the same spelling for full runs and incremental refreshes.
        const auto label = !entry.is_symlink()
            ? entry.path().lexically_relative(root) : std::filesystem::relative(entry.path(), root);
        files.emplace_back(entry.path(), utf8(label));
    }
    std::ranges::sort(files, {}, &ImageFiles::value_type::second);
    return files;
}

ImageFiles folder_files(const ImageModeOptions& options,
                        const std::map<std::string, InputContext, detail::PortablePathLess>& owners,
                        const NativeTaskControl* control)
{
    auto files = image_files(*options.rebuilt_root, options.max_inputs, control);
    // Explicit unit inputs outside the folder are captured with the folder's inventory.
    for (const auto& [name, context] : owners) {
        if (!context.absolute_object) continue;
        const auto relative = std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(name.data()), name.size()));
        if (!relative.is_absolute() && (relative.empty() || *relative.begin() != "..")) continue;
        if (files.size() >= options.max_inputs) throw ExportLimitError("Image mode input limit exceeded");
        files.emplace_back(resolve_settings_path(*options.rebuilt_root, name), name);
    }
    return files;
}

void append_library_files(ImageFiles& files, const LibraryPathFiles& listed, const ImageModeOptions& options)
{
    if (options.rebuilt_root && !listed.files.empty()) {
        std::set<std::string, detail::PortablePathLess> known_files;
        for (const auto& entry : files) known_files.insert(library_file_key(entry.first));
        for (const auto& entry : listed.files) {
            if (!known_files.insert(library_file_key(entry.first)).second) continue;
            if (files.size() >= options.max_inputs) throw ExportLimitError("Image mode input limit exceeded");
            files.push_back(entry);
        }
    }
    std::ranges::sort(files, {}, &ImageFiles::value_type::second);
}

std::map<std::string, std::size_t> archive_container_counts(const ImageFiles& files)
{
    std::map<std::string, std::size_t> names;
    for (const auto& [file, relative] : files) {
        const auto extension = lower_ascii(utf8(file.extension()));
        if (extension == ".lib" || extension == ".a") ++names[lower_ascii(utf8(file.filename()))];
    }
    return names;
}
std::vector<Input> collect(const ProjectReadView& model, const ImageModeOptions& options,
                           const std::vector<ComparisonUnit>& units, const LibraryModules& libraries,
                           const UnitTypeServers& selections, Json& rejected, Json& not_compared, Json& writing,
                           std::map<std::string, std::vector<StableId>, std::less<>>& writing_units, const NativeTaskControl* control,
                           const ImageInputSnapshotData* retained = nullptr, std::vector<ImageObjectStamp>* inventory = nullptr,
                           std::map<std::string, std::size_t, std::less<>>* omitted = nullptr, std::vector<DiffSettingsProblem>* path_problems = nullptr,
                           Json* skipped = nullptr,
                           std::map<std::string, std::shared_ptr<const ImageInputSnapshotData::ArchiveNames>, std::less<>>* archive_members = nullptr)
{
    const auto owners = options.rebuilt_root ? configured_objects(model, units, *options.rebuilt_root, control)
                                             : std::map<std::string, InputContext, detail::PortablePathLess>{};
    const ComparisonUnit* explicit_unit = nullptr;
    for (const auto& unit : units)
        if (options.input_unit && *options.input_unit == unit.id)
            explicit_unit = &unit;
    UnitTypeServerInputs type_inputs(selections, options.discover_type_servers);
    // The capture ceiling applies to one object/PDB job, not to project size.
    std::size_t input_bytes = 0;
    std::map<std::string_view, std::vector<const Input*>, std::less<>> old;
    std::map<std::pair<std::string_view, std::string_view>, const Input*> old_members;
    std::set<std::string, std::less<>> refused_paths;
    std::map<std::string_view, std::vector<const Json*>, std::less<>> refused_rows;
    std::map<std::string_view, const Json*, std::less<>> skipped_rows;
    std::map<std::string_view, const ImageObjectStamp*, std::less<>> old_stamps;
    if (retained) {
        for (const auto& stamp : retained->inventory) old_stamps.emplace(stamp.path, &stamp);
        for (const auto& [path, count] : retained->rejected_omitted) { (void)count; refused_paths.insert(path); }
    }
    if (retained) for (const auto& row : retained->rejected) {
        const auto& path = row.at("path").get_ref<const std::string&>();
        refused_paths.insert(path); refused_rows[path].push_back(&row);
    }
    if (retained) for (const auto& row : retained->skipped_libraries)
        skipped_rows.emplace(row.at("path").get_ref<const std::string&>(), &row);
    if (retained)
        for (const auto& input : retained->inputs) {
            ++collect_work; old[input.path].push_back(&input);
            old_members.emplace(std::pair{std::string_view(input.path), input.member ? std::string_view(*input.member) : std::string_view{}}, &input);
        }
    ImageFiles files;
    if (options.rebuilt_object) files.emplace_back(*options.rebuilt_object, utf8(options.rebuilt_object->filename()));
    else if ((options.rebind_retained || !options.retry_writing.empty()) && retained) {
        for (const auto& stamp : retained->inventory)
            files.emplace_back(resolve_settings_path(*options.rebuilt_root, stamp.path), stamp.path);
        if (options.rebind_retained && !options.score_symbol)
            for (const auto& [name, context] : owners) {
                if (!context.absolute_object || old_stamps.contains(name)) continue;
                const auto path = std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(name.data()), name.size()));
                if (path.is_absolute() || (!path.empty() && *path.begin() == ".."))
                    not_compared.push_back(name);
            }
    }
    else files = folder_files(options, owners, control);
    const auto library_root=options.rebuilt_root?*options.rebuilt_root:detail::absolute_input_selection(*options.rebuilt_object).parent_path();
    auto listed=configured_library_files(model,library_root,options,control, !options.rebind_retained && options.retry_writing.empty());
    if(path_problems)*path_problems=listed.problems;
    append_library_files(files, listed, options);
    if (options.rebuilt_root && !options.rebind_retained && options.retry_writing.empty() && !options.expected_objects.empty()) {
        std::set<std::string, detail::PortablePathLess> present;
        for (const auto& [file, relative] : files) { (void)file; present.insert(relative); }
        for (const auto& path : options.expected_objects) {
            detail::task_checkpoint(control);
            std::error_code error;
            // A file that exists but is not listed was taken out of the comparison by a setting.
            if (present.contains(path) || std::filesystem::exists(resolve_settings_path(*options.rebuilt_root, path), error)) continue;
            if (const auto owner = owners.find(path); owner != owners.end())
                for (const auto* unit : owner->second.units) writing_units[path].push_back(unit->id);
            writing.push_back({{"path", path}, {"writing_problem", path + " is missing from your objects folder. Build it to compare it again."},
                               {"locked", false}, {"missing", true}});
        }
    }
    std::set<std::string> mapped_archives;for(const auto& [id,library]:libraries.modules){(void)id;mapped_archives.insert(lower_ascii(library.archive));}
    std::optional<ArchiveUnitIndex> binding_index;
    const auto unit_index=[&]() -> const ArchiveUnitIndex& {if(!binding_index)binding_index=archive_unit_index(units,libraries);return *binding_index;};
    const auto archive_names = archive_container_counts(files);
    std::vector<Input> inputs;
    // Member lists kept for rebinding, up to a total size. An archive past it is read again when its
    // retained members are bound to changed records.
    std::size_t stored_names = 0;
    const auto store_names = [&](const std::string& path, const std::shared_ptr<const ArchiveNames>& names) {
        if (!archive_members) return;
        archive_members->erase(path);
        const auto bytes = archive_names_bytes(*names);
        if (bytes > archive_names_budget - stored_names) return;
        stored_names += bytes;
        archive_members->emplace(path, names);
    };
    for (const auto& [file, relative] : files) {
        detail::task_checkpoint(control);
        ++collect_work;
        input_bytes = 0;
        const auto retry = options.retry_writing.find(relative);
        const auto retained_stamp = old_stamps.find(relative);
        const auto saved_inputs = old.find(relative);
        const bool skip_retry = !options.retry_writing.empty() && retry == options.retry_writing.end() && retained;
        const bool other_refresh_file = options.refresh_input && relative != *options.refresh_input;
        const auto skipped_before = skipped_rows.find(relative);
        const auto keep_skipped = [&] {
            if (skipped && skipped_before != skipped_rows.end()) skipped->push_back(*skipped_before->second);
        };
        const auto matches_evicted = [](const Input& input, const ImageObjectStamp& stamp) {
            auto member_stamp = stamp;
            member_stamp.member = input.stamp.member;
            return input.evicted && stamp.valid && input.stamp == member_stamp;
        };
        const bool restore_evicted = options.reread_evicted && (options.rebind_retained || skip_retry || other_refresh_file) &&
            retained_stamp != old_stamps.end() && saved_inputs != old.end() &&
            std::ranges::any_of(saved_inputs->second, [&](const auto* input) {
                return matches_evicted(*input, *retained_stamp->second);
            }) && image_object_stamp(file, relative) == *retained_stamp->second;
        if (skip_retry && !restore_evicted) {
            if (const auto at = retained->archive_members.find(relative); at != retained->archive_members.end())
                store_names(relative, at->second);
            if (inventory && retained_stamp != old_stamps.end()) inventory->push_back(*retained_stamp->second);
            if (saved_inputs != old.end())
                for (const auto* input : saved_inputs->second) inputs.push_back(*input);
            if (const auto at = refused_rows.find(relative); at != refused_rows.end())
                for (const auto* row : at->second) rejected.push_back(*row);
            if (omitted) if (const auto at = retained->rejected_omitted.find(relative); at != retained->rejected_omitted.end())
                omitted->emplace(at->first, at->second);
            keep_skipped();
            continue;
        }
        if (options.rebind_retained && retained_stamp == old_stamps.end()) continue;
        const auto before_stamp = options.rebind_retained || restore_evicted
            ? *retained_stamp->second : image_object_stamp(file, relative);
        if (inventory) inventory->push_back(before_stamp);
        const auto unsettled = [&](const detail::OutputStillWriting& e) {
            if (inventory) inventory->back().valid = false;
            if (const auto owner = owners.find(relative); owner != owners.end())
                for (const auto* unit : owner->second.units)
                    writing_units[relative].push_back(unit->id);
            writing.push_back({{"path", relative}, {"writing_problem", e.what()}, {"locked", e.locked}});
        };
        if (retry != options.retry_writing.end() && before_stamp != retry->second) {
            unsettled(detail::OutputStillWriting({}, false));
            continue;
        }
        const auto extension = lower_ascii(utf8(file.extension()));
        bool from_list=false;
        if(options.rebuilt_object && !listed.named.empty())try {
            from_list=listed.named.contains(library_file_key(detail::ordered_input_path(file,control?control->stop_token:std::stop_token{})));
        }catch(const ValidationError&){}
        else if(!options.rebuilt_object)from_list=listed.named.contains(library_file_key(file));
        const auto filename=lower_ascii(utf8(file.filename()));
        const bool mapping_named=mapped_archives.contains(filename);
        const bool library_named=from_list || mapping_named || (explicit_unit && options.archive_member);
        const bool archive_file = extension == ".lib" || extension == ".a" || options.archive_member.has_value() || from_list;
        if(archive_file && !library_named && path_problems)path_problems->push_back({{},0,"Objects in library "+relative+" are not compared. Add the library to the mapping or to library_paths."});
        const bool duplicate_container = archive_file && mapping_named && archive_names.contains(lower_ascii(utf8(file.filename()))) &&
                                         archive_names.at(lower_ascii(utf8(file.filename()))) > 1;
        const auto library_problem=[&](std::string_view message) {
            if(path_problems)if(const auto source=listed.sources.find(library_file_key(file));source!=listed.sources.end()) {
                auto problem=source->second;problem.message="Library path "+relative+" could not be read: "+std::string(message)+". Check library_paths.";path_problems->push_back(std::move(problem));
            }
        };
        const bool had_refusal = refused_paths.contains(relative);
        if (archive_file && explicit_unit && !options.archive_member)
            throw ValidationError("Choose one archive member for this image input");
        InputContext file_context;
        if (explicit_unit) file_context = {{explicit_unit}, false, "explicit-unit"};
        else if (options.rebuilt_root)
            if (const auto at = owners.find(relative); at != owners.end()) file_context = at->second;
        // Every member of this library when it was read, so a retained input binds to the records exactly as
        // when it was collected. A list that was not kept is read again from the same archive; if that archive
        // changed or cannot be read, or the records claim too much, its retained members bind to no record.
        std::shared_ptr<const ArchiveNames> retained_names;
        if (retained)
            if (const auto at = retained->archive_members.find(relative); at != retained->archive_members.end())
                retained_names = at->second;
        const auto keep_names = [&] {
            if (retained_names) store_names(relative, retained_names);
        };
        std::optional<RecordMembers> retained_records;
        const auto unbound_records = [&](std::string_view why) {
            retained_records->clear();
            if (path_problems)
                path_problems->push_back({{}, 0, "Objects in library " + relative + " were not bound to library records: " +
                                                     std::string(why) + ". Compare your objects again."});
        };
        const auto records_for_rebind = [&]() -> const RecordMembers& {
            if (retained_records) return *retained_records;
            retained_records.emplace();
            try {
                auto names = retained_names;
                if (!names) {
                    const auto archive = load_archive(file, {}, control);
                    const bool same = saved_inputs != old.end() && std::ranges::all_of(saved_inputs->second,
                        [&](const Input* saved) { return !saved->member || saved->archive_sha256 == archive.sha256(); });
                    if (!same) throw ValidationError("the library changed since it was compared");
                    names = archive_names_of(archive);
                    retained_names = names;
                }
                *retained_records = record_members(*names, unit_index(), libraries, filename, control);
            } catch (const ValidationError& e) {
                unbound_records(e.what());
            } catch (const detail::OutputStillWriting& e) {
                unbound_records(e.what());
            }
            return *retained_records;
        };
        const auto rebind = [&](Input input) {
            InputContext bound = input.member && !explicit_unit ? InputContext{} : file_context;
            if (input.member && !explicit_unit) {
                bound={};
                input.record_named = unit_index().mapped.contains(filename) && records_for_rebind().contains(*input.member);
                if(library_named && options.rebuilt_root) {
                    const auto& bindings=unit_index();
                    if(const auto name=member_object_path(input.member_name))if(const auto at=bindings.objects.find(*name);at!=bindings.objects.end()) {
                        bound.source=from_list?"library-path":"library-module";bound.units=at->second;
                        bound.ambiguous=duplicate_container || input.duplicate_member_name;
                    }
                    if(bindings.mapped.contains(filename)){
                        const auto& records=records_for_rebind();
                        if(const auto at=records.find(*input.member);at!=records.end())for(const auto& [unit,several]:at->second){
                            bound.source="library-module";bound.units.push_back(unit);bound.ambiguous=bound.ambiguous || duplicate_container || several;
                        }
                    }
                }
            } else if(input.member && !library_named)bound={};
            input.type_selected=bound.type_requested;
            input.context_ambiguous = bound.ambiguous || bound.units.size() > 1;
            input.context_source = bound.units.empty() ? "unbound" : std::string(bound.source);
            input.context_candidates.clear(); input.unit_id.clear(); input.unit_module.clear(); input.type_selected = bound.type_requested;
            for (const auto* candidate : bound.units) {
                input.context_candidates.push_back(candidate->id);
                input.type_selected = input.type_selected || selections.files().contains(candidate->id);
            }
            if (bound.units.size() == 1 && !input.context_ambiguous) {
                input.unit_id = bound.units.front()->id; input.unit_module = bound.units.front()->module_id;
            }
            input.identity = object_identity(model, file); input.duplicate_container = duplicate_container;
            return input;
        };
        const auto keep_retained = [&] {
            const bool refresh_other = other_refresh_file && !options.rebind_retained && !skip_retry;
            const bool file_changed = refresh_other && (restore_evicted || retained_stamp == old_stamps.end() ||
                !before_stamp.valid || before_stamp != *retained_stamp->second);
            keep_names();
            if (saved_inputs != old.end())
                for (const auto* saved : saved_inputs->second) {
                    auto input = skip_retry ? *saved : rebind(*saved);
                    if (refresh_other && (input.evicted || file_changed)) {
                        input.drop_bytes();
                        input.cached = std::make_shared<Input::Replay>();
                        input.stamp.valid = false;
                    }
                    inputs.push_back(std::move(input));
                }
            if (refresh_other) return;
            keep_skipped();
            if (const auto at = refused_rows.find(relative); at != refused_rows.end())
                for (const auto* row : at->second) rejected.push_back(*row);
            if (omitted && retained)
                if (const auto at = retained->rejected_omitted.find(relative); at != retained->rejected_omitted.end())
                    omitted->emplace(at->first, at->second);
        };
        if (options.rebind_retained && !restore_evicted) {
            keep_retained();
            continue;
        }
        if (other_refresh_file && !restore_evicted) {
            if (saved_inputs != old.end()) keep_retained();
            else if (skipped_before != skipped_rows.end()) keep_skipped();
            else not_compared.push_back(relative);
            continue;
        }
        if (!restore_evicted && retry == options.retry_writing.end() && !options.refresh_input && (!had_refusal || options.reuse_inputs) && (options.changed_only || options.reuse_inputs) && retained) {
            std::vector<Input> rebound;
            const bool same_file = retained_stamp != old_stamps.end() && before_stamp.valid && before_stamp == *retained_stamp->second;
            const auto *wait = detail::OutputReadWait::current;
            const bool retry_writer = !options.reuse_inputs && wait && wait->was_blocked && wait->was_blocked(file);
            bool reusable = same_file && !retry_writer && (saved_inputs != old.end() || options.reuse_inputs);
            // A library record may now select a module that was only noted as unread, which makes it a problem.
            if (reusable && skipped_before != skipped_rows.end() && skipped_before->second->contains("unread_modules") &&
                unit_index().mapped.contains(filename))
                reusable = std::ranges::all_of(records_for_rebind(), [&](const auto& record) {
                    return old_members.contains({std::string_view(relative), std::string_view(record.first)});
                });
            if (reusable && saved_inputs != old.end()) for (const auto* old_input : saved_inputs->second) {
                // A focused run reads only its own object's bytes. Another object's names and relocations survive
                // eviction unless the names did not fit either, and the stamp checks below still catch a change, so
                // an unchanged peer with its names is not read again.
                const bool focused_peer = options.focus_object && !old_input->names_evicted &&
                    (old_input->path != options.focus_object->first ||
                     old_input->member.value_or(std::string{}) != options.focus_object->second);
                if (old_input->evicted && !focused_peer && (!options.reuse_inputs || options.reread_evicted)) {
                    reusable = false; break;
                }
                auto input = rebind(*old_input);
                auto stamp = before_stamp; stamp.member = input.stamp.member;
                std::optional<std::pair<std::filesystem::path, ImageObjectStamp>> pdb;
                if (const auto selected = selections.files().find(input.unit_id); selected != selections.files().end())
                    pdb = std::pair{selected->second, image_object_stamp(selected->second, utf8(selected->second))};
                if (!stamp.valid || stamp != input.stamp || pdb != input.pdb_stamp
                    || (options.discover_type_servers && (!input.type_discovery.current() ||
                        (!input.type_selected && !input.type_failure.empty())))
                    || input.type_selected != old_input->type_selected
                    || ((input.type_selected || old_input->type_selected) && input.context_ambiguous != old_input->context_ambiguous)) {
                    reusable = false; break;
                }
                rebound.push_back(std::move(input));
            }
            if (reusable) {
                keep_names();
                for (auto& input : rebound) {
                    if (inputs.size() >= options.max_inputs) throw ExportLimitError("Image mode input limit exceeded");
                    inputs.push_back(std::move(input));
                }
                keep_skipped();
                if (had_refusal) {
                    if (const auto at = refused_rows.find(relative); at != refused_rows.end()) for (const auto* saved : at->second) {
                        auto row = *saved;
                        row["module_id"] = file_context.units.size() == 1 && !file_context.ambiguous
                            ? Json(file_context.units.front()->module_id) : Json(nullptr);
                        rejected.push_back(std::move(row));
                    }
                    if (omitted) if (const auto at = retained->rejected_omitted.find(relative); at != retained->rejected_omitted.end())
                        omitted->emplace(at->first, at->second);
                }
                continue;
            }
        }
        const auto owner = file_context.units.size() == 1 && !file_context.ambiguous
                               ? file_context.units.front()->module_id : StableId{};
        const auto admit = [&](Object object, std::optional<std::string> member, const InputContext& context,
                               std::size_t transient, std::string_view archive_hash = std::string_view{},
                               std::optional<std::uint64_t> header = {}, std::optional<std::uint64_t> data = {},
                               std::optional<MaskInputOrigin> origin = {}, std::string_view member_name = {}) {
            Input input{relative, object, std::move(member)};
            input.stamp = image_object_stamp(file, relative, input.member.value_or(""));
            auto before = before_stamp; before.member = input.stamp.member;
            if (before != input.stamp) input.stamp.valid = false;
            const auto member_key = std::pair{std::string_view(relative), input.member ? std::string_view(*input.member) : std::string_view{}};
            if (const auto previous = old_members.find(member_key); previous != old_members.end() && previous->second->stamp == input.stamp)
                input.used = previous->second->used;
            input.definition_count = std::ranges::count_if(object.symbols(), [&](const auto& symbol) { return rebuilt_definition(object, symbol); });
            input.identity = object_identity(model, file);
            input.duplicate_container = duplicate_container;
            input.mask_origin = origin ? std::move(origin) : std::optional{MaskInputOrigin::capture(object)};
            input.archive_sha256 = archive_hash;
            input.member_name = member_name;
            input.member_header_offset = header;
            input.member_data_offset = data;
            input.type_selected=context.type_requested;
            input.context_ambiguous = context.ambiguous || context.units.size() > 1;
            input.context_source = context.units.empty() ? "unbound" : std::string(context.source);
            std::size_t overhead = 4096 + relative.size() * 4 + (input.member ? input.member->size() * 4 : 0) + input.member_name.size() * 4;
            for (const auto* candidate : context.units) {
                overhead += 256 + candidate->id.size() * 4;
                input.context_candidates.push_back(candidate->id);
            }
            if (context.units.size() == 1 && !input.context_ambiguous) {
                input.unit_id = context.units.front()->id;
                input.unit_module = context.units.front()->module_id;
            }
            const auto remaining = type_inputs.available(input_bytes);
            if (transient > remaining || overhead > remaining - transient ||
                object.retained_bytes() > remaining - transient - overhead)
                throw ValidationError("Image input retention limit exceeded");
            for (const auto* candidate : context.units)
                input.type_selected = input.type_selected || selections.files().contains(candidate->id);
            if (input.context_ambiguous && input.type_selected)
                input.type_failure = "More than one PDB object context matches this input";
            if (const auto selected = selections.files().find(input.unit_id); selected != selections.files().end())
                input.pdb_stamp = std::pair{selected->second, image_object_stamp(selected->second, utf8(selected->second))};
            UnitTypeServerCapture capture;
            if (input.type_failure.empty())
                try {
                    input.object =
                        type_inputs.apply(object, input.unit_id, input_bytes + transient + overhead, capture, control,
                                          file);
                } catch (const ValidationError& e) {
                    input.type_failure = e.what();
                }
            input.pdb_sha256 = std::move(capture.pdb_sha256);
            input.type_discovery = std::move(capture.discovery);
            input.discovery_problem = std::move(capture.discovery_problem);
            if (input.pdb_stamp && image_object_stamp(input.pdb_stamp->first, input.pdb_stamp->second.path) != input.pdb_stamp->second)
                input.stamp.valid = false;
            overhead += input.type_discovery.retained_bytes();
            const auto after = type_inputs.available(input_bytes);
            if (transient > after || overhead > after - transient ||
                input.object.retained_bytes() > after - transient - overhead)
                throw ValidationError("Image input retention limit exceeded");
            input_bytes = 0;
            inputs.push_back(std::move(input));
        };
        const auto refused = [&](std::optional<std::string> member, const std::exception& e) {
            rejected.push_back({{"path", relative},
                                {"member_identity", member ? Json(*member) : Json(nullptr)},
                                {"module_id", owner.empty() ? Json(nullptr) : Json(owner)},
                                {"error", e.what()}});
            if (const auto* coff = dynamic_cast<const CoffInputError*>(&e)) {
                rejected.back()["coff_detail"] = coff->detail();
                rejected.back()["unsupported_machine"] = coff->kind == CoffInputError::Kind::UnsupportedMachine;
            }
        };
        // A refresh of retained inputs must not pick up a newer build if the output changes during this read.
        const auto changed_during_restore = [&] {
            if (!restore_evicted || image_object_stamp(file, relative) == before_stamp) return false;
            keep_retained();
            return true;
        };
        if (archive_file) {
            // A standard compiler folder can have libraries that cannot be read. What is found by walking a listed
            // folder is a note. A file listed by its own path, or inside the objects folder, is still a problem.
            // A shared memory limit depends on the other inputs, not on this file, so it is still a problem too.
            const auto quiet_folder = [&](const ValidationError& e) -> const std::string* {
                const auto folder = listed.in_folder.find(library_file_key(file));
                const auto label = std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(relative.data()), relative.size()));
                const bool outside_objects = label.is_absolute() || (!label.empty() && *label.begin() == "..");
                return skipped && folder != listed.in_folder.end() && outside_objects &&
                       std::string_view(e.what()).find(shared_input_limit_marker) == std::string_view::npos ? &folder->second : nullptr;
            };
            std::optional<Archive> archive;
            try {
                ArchiveLimits limits;
                limits.retained_bytes = type_inputs.available(input_bytes);
                archive.emplace(load_archive(file, limits, control));
            } catch (const detail::OutputStillWriting& e) {
                if (!changed_during_restore()) unsettled(e);
                continue;
            } catch (const ValidationError& e) {
                if (changed_during_restore()) continue;
                if (const auto* folder = quiet_folder(e)) {
                    skipped->push_back({{"path", relative}, {"library_path", *folder}, {"error", e.what()}});
                    continue;
                }
                library_problem(e.what());
                refused(std::nullopt, e);
                continue;
            }
            if (changed_during_restore()) continue;
            const auto names = archive_names_of(*archive);
            store_names(relative, names);
            const auto selected = options.archive_member
                                      ? std::optional{archive->select(*options.archive_member, control)}
                                      : std::optional<std::size_t>{};
            std::map<std::string_view, std::size_t, std::less<>> member_names;
            for (const auto& member : archive->members()) ++member_names[member.name];
            ArchiveContexts contexts;
            // The members library records select, which are compared whether or not they bind to one unit.
            RecordMembers records;
            if (const bool bind = options.rebuilt_root && library_named && !explicit_unit;
                bind || unit_index().mapped.contains(filename)) try {
                const auto remaining = type_inputs.available(input_bytes);
                if (archive->retained_bytes() > remaining)
                    throw ValidationError("Image archive retention limit exceeded");
                if (unit_index().mapped.contains(filename))
                    records = record_members(*names, unit_index(), libraries, filename, control,
                                             remaining - archive->retained_bytes());
                if (bind)
                    contexts = archive_contexts(*archive,records,unit_index(),duplicate_container,
                        remaining-archive->retained_bytes(),control,from_list);
            } catch (const ValidationError& e) {
                library_problem(e.what());
                refused(std::nullopt, e);
                continue;
            }
            // The modules of an OMF library in a listed folder that were not read, as one note for the library.
            std::size_t unread = 0;
            Json unread_note;
            for (std::size_t n = 0; n < archive->members().size(); ++n) {
                detail::task_checkpoint(control);
                if (selected && n != *selected)
                    continue;
                const auto& member = archive->members()[n];
                if (member.kind != ArchiveMemberKind::CoffObject) {
                    if (selected && member.import)
                        throw ValidationError(import_record_text(member) +
                                              " Image mode compares objects; compare the import in linked mode, under Imports.");
                    if (selected)
                        throw ValidationError("Selected image archive member is not an i386 COFF object");
                    continue;
                }
                if (inputs.size() >= options.max_inputs)
                    throw ExportLimitError("Image mode input limit exceeded");
                if (restore_evicted) {
                    const auto saved = old_members.find({relative, member.identity});
                    if (saved != old_members.end() && !matches_evicted(*saved->second, before_stamp)) {
                        inputs.push_back(skip_retry ? *saved->second : rebind(*saved->second));
                        continue;
                    }
                }
                try {
                    const auto remaining = type_inputs.available(input_bytes);
                    if (archive->retained_bytes() > remaining ||
                        contexts.retained > remaining - archive->retained_bytes())
                        throw ValidationError("Image archive retention limit exceeded");
                    const auto transient = archive->retained_bytes() + contexts.retained;
                    auto limits = object_limits(model.toolchain());
                    limits.retained_bytes = remaining - transient;
                    InputContext context = explicit_unit && library_named ? file_context : InputContext{};
                    if (const auto at = contexts.members.find(n); !explicit_unit && at != contexts.members.end())
                        context = at->second;
                    std::optional<Object> read;
                    try {
                        read = archive->object(n, limits, control);
                    } catch (const ValidationError& e) {
                        const auto* folder = archive->omf() && !records.contains(member.identity) ? quiet_folder(e) : nullptr;
                        if (!folder) throw;
                        if (!unread++) unread_note = {{"path", relative}, {"library_path", *folder}, {"error", e.what()}};
                        continue;
                    }
                    const auto& object = *read;
                    admit(object, member.identity, context, transient, archive->sha256(), member.header_offset,
                          member.data_offset, MaskInputOrigin::capture(object, *archive, n), member.name);
                    inputs.back().duplicate_member_name = member_names.at(member.name) > 1;
                    inputs.back().record_named = records.contains(member.identity);
                } catch (const ValidationError& e) {
                library_problem(e.what());
                    refused(member.identity, e);
                }
            }
            if (unread) {
                unread_note["unread_modules"] = unread;
                unread_note["error"] = std::to_string(unread) + " of " + std::to_string(archive->members().size()) +
                    " modules could not be read; first: " + unread_note["error"].get<std::string>();
                skipped->push_back(std::move(unread_note));
            }
        } else {
            try {
                auto limits = object_limits(model.toolchain());
                limits.retained_bytes = type_inputs.available(input_bytes);
                // A caller can read its object before it knows the project's compiler.
                const auto object = options.rebuilt_capture && !restore_evicted ? object_for(*options.rebuilt_capture, model.toolchain(), control)
                                                                                : load_coff(file, limits, control);
                if (!changed_during_restore()) admit(object, std::nullopt, file_context, 0);
            } catch (const detail::OutputStillWriting& e) {
                if (!changed_during_restore()) unsettled(e);
            } catch (const ValidationError& e) {
                if (!changed_during_restore()) refused(std::nullopt, e);
            }
        }
    }
    return inputs;
}
} // namespace

namespace
{
bool input_pdb_current(const Input& input)
{
    if (!input.type_failure.empty() || !input.type_discovery.current()) return false;
    if (!input.pdb_stamp) return !input.type_selected;
    const auto& [file, stamp] = *input.pdb_stamp;
    return stamp.valid && image_object_stamp(file, stamp.path) == stamp;
}
}

ImageInputSnapshot ImageInputSnapshot::rebind_labels(const ProjectReadView& source) const
{
    if (!data_) return {};
    auto copy = std::make_shared<ImageInputSnapshotData>(*data_);
    copy->source = source;
    // Create-module planning indexes module names. Its request can rebuild that evidence on demand.
    copy->create_modules.reset();
    copy->project_scan.reset();
    ImageInputSnapshot result;
    result.data_ = std::move(copy);
    return result;
}

bool ImageInputSnapshot::folder_comparison_current(const ProjectReadView& model, const ImageModeOptions& options,
                                                   const NativeTaskControl* control, bool require_resident) const
{
    if (!options.rebuilt_root || !data_ || !data_->create_modules || !data_->writing.empty() ||
        !data_->not_compared.empty() || !data_->path_problems.empty() || !data_->rejected.empty() ||
        data_->rejected_dropped) return false;
    const auto units = project_comparison_units(model, control);
    const auto owners = configured_objects(model, units, *options.rebuilt_root, control);
    auto files = folder_files(options, owners, control);
    const auto listed = configured_library_files(model, *options.rebuilt_root, options, control);
    if (!listed.problems.empty()) return false;
    append_library_files(files, listed, options);
    if (!std::ranges::equal(files, data_->inventory, [&](const auto& entry, const auto& stamp) {
            detail::task_checkpoint(control);
            return stamp.valid && entry.second == stamp.path && image_object_stamp(entry.first, entry.second) == stamp;
        })) return false;
    return std::ranges::all_of(data_->inputs, [&](const auto& input) {
        detail::task_checkpoint(control);
        return (!require_resident || !input.evicted) && input.stamp.valid && input_pdb_current(input);
    });
}

bool ImageInputSnapshot::published_object_current(const ProjectReadView& model, const ImageModeOptions& options,
                                                  const ImageObjectResults& results, std::string_view path,
                                                  std::string_view member) const
{
    if (!data_ || !detail::ProjectReadAccess::same_source(results.source, model) ||
        !detail::ProjectReadAccess::same_source(data_->source, model)) return false;
    const auto at = results.entries.find({std::string(path), std::string(member)});
    if (at == results.entries.end() || !at->second.proof.known() || at->second.result->key.empty()) return false;
    // This is the published whole-project frame's own settings and source. If every compiler
    // output and PDB observation still agrees, its pairing, peer key and replica digest agree too.
    return folder_comparison_current(model, options, nullptr, false);
}

bool ImageInputSnapshot::object_comparison_current(std::string_view path, std::string_view member,
                                                 const std::filesystem::path& file) const
{
    return data_ && std::ranges::any_of(data_->inputs, [&](const auto& input) {
        return input.path == path && input.stamp.member == member && !input.evicted && input.stamp.valid &&
               image_object_stamp(file, input.path, input.stamp.member) == input.stamp && input_pdb_current(input);
    });
}

std::string ImageInputSnapshot::object_inventory_proof(std::string_view path, std::string_view member) const
{
    if (data_) for (const auto& input : data_->inputs)
        if (input.path == path && input.stamp.member == member)
            return input.inventory_proof;
    return {};
}

ImageInputSnapshot ImageInputSnapshot::selected(std::string_view path, std::string_view member, bool preserve_path) const
{
    ImageInputSnapshot result;
    if (!data_) return result;
    auto copy = std::make_shared<ImageInputSnapshotData>(*data_);
    copy->project_scan.reset();
    copy->inputs.clear(); copy->inventory.clear(); copy->rejected = Json::array(); copy->skipped_libraries = Json::array();
    copy->selected_only = true;
    // Only the selected archive's member list, under the path the selection keeps.
    copy->archive_members.clear();
    for (const auto& input : data_->inputs) if (input.path == path && input.member.value_or("") == member && !input.evicted) {
        if (const auto at = data_->archive_members.find(path); at != data_->archive_members.end())
            copy->archive_members.emplace(preserve_path ? std::string(path) : utf8(std::filesystem::path(
                std::u8string_view(reinterpret_cast<const char8_t*>(path.data()), path.size())).filename()), at->second);
        auto selected = input;
        if (!preserve_path) {
            selected.path = utf8(std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(path.data()), path.size())).filename());
            selected.stamp.path = selected.path;
            selected.inventory_proof.clear();
        }
        auto stamp = selected.stamp; stamp.member.clear();
        copy->inventory.push_back(std::move(stamp)); copy->inputs.push_back(std::move(selected));
    }
    if (!copy->inputs.empty()) {
        if (preserve_path) {
            copy->create_modules.reset();
            copy->not_compared = Json::array();
            copy->writing = Json::array();
            copy->writing_units.clear();
            copy->rejected_dropped = 0;
            copy->rejected_omitted.clear();
            copy->path_problems.clear();
            copy->expected_inputs = 1;
            result.data_ = retained_inputs(*copy, std::numeric_limits<std::size_t>::max(), nullptr);
        } else result.data_ = std::move(copy);
    }
    return result;
}
std::vector<ImageInputSnapshot::UnreadableInput> ImageInputSnapshot::unreadable_inputs() const
{
    std::vector<UnreadableInput> out;
    if (data_) for (const auto& row : data_->rejected)
        out.push_back({row.at("path").get<std::string>(), row.at("error").get<std::string>()});
    return out;
}
std::string ImageInputSnapshot::saved_header(bool unreadable) const
{
    if (!data_ || data_->rejected_dropped || (!unreadable && !data_->rejected.empty())) return {};
    Json problems=Json::array();for(const auto& problem:data_->path_problems)problems.push_back({problem.file,problem.line,problem.message});
    // Version 4 adds the archives' member lists that library records are matched against (up to
    // archive_names_budget; others are read again when needed) and whether a record selects each member.
    Json archives=Json::object();
    for(const auto& [path,names]:data_->archive_members){
        Json members=Json::array();
        for(std::size_t n=0;n<names->names.size();++n)
            members.push_back({image_store_encode_bytes(names->names[n]),image_store_encode_bytes(names->identities[n])});
        archives[image_store_encode_bytes(path)]=std::move(members);
    }
    Json header{{"version", 4}, {"context", data_->context}, {"selection", data_->selection},
                {"path_problems",std::move(problems)}, {"skipped_libraries", data_->skipped_libraries},
                {"archive_members", std::move(archives)},
                {"settings", data_->settings_sha256}, {"inputs", data_->inputs.size()}};
    if (!data_->rejected.empty()) header["rejected"] = data_->rejected;
    return header.dump(-1, ' ', false, Json::error_handler_t::replace);
}
std::optional<std::pair<std::string, std::shared_ptr<const Object>>> ImageInputSnapshot::saved_input(std::size_t index) const
{
    if (!data_ || index >= data_->inputs.size()) return {};
    const auto& input = data_->inputs[index];
    if (input.evicted || input.type_selected || input.pdb_stamp || !input.pdb_sha256.empty() ||
        input.type_discovery.pdb || input.object.raw_bytes().empty()) return {};
    const auto text = [](std::string_view value) { return image_store_encode_bytes(value); };
    Json stamp{text(input.stamp.path), text(input.stamp.member), input.stamp.size, input.stamp.write_time, input.stamp.valid};
    Json origin;
    if (input.mask_origin) origin = Json{input.mask_origin->object_sha256(), input.mask_origin->input_sha256(),
        text(input.mask_origin->member_identity()), input.mask_origin->payload_offset(), input.mask_origin->payload_size()};
    Json value{{"index", index}, {"path", text(input.path)},
        {"member", input.member ? Json(text(*input.member)) : Json(nullptr)}, {"identity", text(input.identity)},
        {"module", input.unit_module}, {"unit", input.unit_id}, {"type_failure", text(input.type_failure)},
        {"discovery_problem", text(input.discovery_problem)}, {"type_candidates", input.type_discovery.unaccepted},
        {"context_source", text(input.context_source)},
        {"ambiguous", input.context_ambiguous}, {"candidates", input.context_candidates},
        {"archive", input.archive_sha256}, {"member_name", text(input.member_name)},
        {"linkage_revision", input.linkage_revision}, {"linked", input.linked},
        {"header", input.member_header_offset}, {"data", input.member_data_offset}, {"origin", std::move(origin)},
        {"stamp", std::move(stamp)}, {"duplicate_container", input.duplicate_container},
        {"duplicate_member", input.duplicate_member_name}, {"record_named", input.record_named},
        {"definitions", input.definition_count},
        {"object", input.object.sha256()}};
    if (!input.type_discovery.refused.empty()) {
        // Without this list the restored input treats every refused PDB as changed.
        auto& refused = value["type_refused"] = Json::array();
        for (const auto& file : input.type_discovery.refused)
            refused.push_back({file.candidate, file.stamp.path, file.stamp.size, file.stamp.write_time, file.stamp.valid});
    }
    return std::pair{value.dump(), std::shared_ptr<const Object>(data_, &input.object)};
}
ImageInputSnapshot ImageInputSnapshot::restore_saved(const ProjectReadView& source, std::string_view header,
    const std::vector<std::pair<std::string, std::shared_ptr<const Object>>>& inputs,
    std::vector<ImageObjectStamp> inventory, const NativeTaskControl* control)
{
    const auto info = Json::parse(header);
    if (info.at("version") != 4 || info.at("inputs").get<std::size_t>() < inputs.size()) return {};
    auto restored = std::make_shared<ImageInputSnapshotData>();
    restored->expected_inputs = info.at("inputs").get<std::size_t>();
    restored->context = info.at("context").get<std::string>();
    restored->selection = info.at("selection").get<std::string>();
    restored->settings_sha256 = info.at("settings").get<std::string>();
    restored->inventory = std::move(inventory); restored->source = source;
    if(info.contains("path_problems"))for(const auto& problem:info.at("path_problems"))restored->path_problems.push_back({problem.at(0).get<std::string>(),problem.at(1).get<std::size_t>(),problem.at(2).get<std::string>()});
    if(info.contains("rejected"))restored->rejected=info.at("rejected");
    if(info.contains("skipped_libraries"))restored->skipped_libraries=info.at("skipped_libraries");
    std::map<std::size_t, ImageInputSnapshotData::Input> ordered;
    const auto text = [](const Json& value) { return image_store_decode_bytes(value.get<std::string>()); };
    for (const auto& [path, members] : info.at("archive_members").items()) {
        detail::task_checkpoint(control);
        auto names = std::make_shared<ImageInputSnapshotData::ArchiveNames>();
        for (const auto& member : members) {
            names->names.push_back(text(member.at(0)));
            names->identities.push_back(text(member.at(1)));
        }
        restored->archive_members.emplace(image_store_decode_bytes(path), std::move(names));
    }
    for (const auto& [metadata, object] : inputs) {
        detail::task_checkpoint(control);
        const auto value = Json::parse(metadata);
        if (value.at("object") != object->sha256()) return {};
        std::optional<std::string> member;
        if (!value.at("member").is_null()) member = text(value.at("member"));
        ImageInputSnapshotData::Input input{text(value.at("path")), *object, std::move(member)};
        input.identity = text(value.at("identity")); input.unit_module = value.at("module").get<StableId>();
        input.unit_id = value.at("unit").get<StableId>(); input.type_failure = text(value.at("type_failure"));
        input.discovery_problem = text(value.at("discovery_problem")); input.context_source = text(value.at("context_source"));
        input.type_discovery.unaccepted = value.at("type_candidates").get<std::vector<std::string>>();
        if (const auto refused = value.find("type_refused"); refused != value.end())
            for (const auto& file : *refused)
                input.type_discovery.refused.push_back({file.at(0).get<std::string>(),
                    {file.at(1).get<std::string>(), {}, file.at(2).get<std::uintmax_t>(), file.at(3).get<std::int64_t>(),
                     file.at(4).get<bool>()}});
        input.context_ambiguous = value.at("ambiguous").get<bool>(); input.context_candidates = value.at("candidates").get<std::vector<StableId>>();
        input.linkage_revision = value.value("linkage_revision", std::string{});
        input.linked = value.value("linked", false);
        input.archive_sha256 = value.at("archive").get<std::string>(); input.member_name = text(value.at("member_name"));
        if (!value.at("header").is_null()) input.member_header_offset = value.at("header").get<std::uint64_t>();
        if (!value.at("data").is_null()) input.member_data_offset = value.at("data").get<std::uint64_t>();
        const auto& stamp = value.at("stamp");
        input.stamp = {text(stamp.at(0)), text(stamp.at(1)), stamp.at(2).get<std::uintmax_t>(), stamp.at(3).get<std::int64_t>(), stamp.at(4).get<bool>()};
        const auto& origin = value.at("origin");
        if (!origin.is_null()) {
            if (origin.at(0) != object->sha256()) return {};
            std::optional<std::uint64_t> size;
            if (!origin.at(4).is_null()) size = origin.at(4).get<std::uint64_t>();
            input.mask_origin = MaskInputOrigin(origin.at(0).get<std::string>(), origin.at(1).get<std::string>(),
                text(origin.at(2)), origin.at(3).get<std::uint64_t>(), size);
        }
        input.duplicate_container = value.at("duplicate_container").get<bool>();
        input.duplicate_member_name = value.at("duplicate_member").get<bool>();
        input.record_named = value.at("record_named").get<bool>();
        input.definition_count = value.at("definitions").get<std::size_t>(); input.used = ++restored->clock;
        if (!ordered.emplace(value.at("index").get<std::size_t>(), std::move(input)).second) return {};
    }
    for (auto& [index, input] : ordered) {
        (void)index;
        restored->inputs.push_back(std::move(input));
    }
    ImageInputSnapshot result;
    result.data_ = retained_inputs(*restored, 512ull * 1024 * 1024, control);
    return result;
}

ImageInputSnapshot ImageInputSnapshot::scoring_input(std::size_t index, std::string_view path) const
{
    ImageInputSnapshot result;
    if (!data_ || index >= data_->inputs.size()) return result;
    const auto& input = data_->inputs[index];
    if (input.path != path || input.member || input.evicted || input.type_selected || input.pdb_stamp ||
        !input.type_failure.empty() || input.type_discovery.pdb) return result;
    auto scoped = std::make_shared<ImageInputSnapshotData>();
    scoped->selection = data_->selection;
    scoped->context = data_->context;
    scoped->inputs.push_back(input);
    scoped->inventory.push_back(input.stamp);
    scoped->selected_only = true;
    result.data_ = std::move(scoped);
    return result;
}

std::optional<FolderInputUnit> folder_input_unit(const ProjectReadView& model, const std::filesystem::path& root,
                                                 const std::filesystem::path& file, const Archive* archive,
                                                 std::optional<std::size_t> member, const NativeTaskControl* control)
{
    // The path a folder run gives the file: relative to its root, with '/'.
    std::error_code error;
    const auto relative = std::filesystem::relative(file, root, error);
    if (archive && (error || relative.empty() || *relative.begin() == "..") && !settings_name_library(model,file)) return std::nullopt;
    const auto units = image_units(model, control);
    InputContext context;
    if (archive && member) {
        const auto libraries =
            model.required_features().contains("library-modules") ? library_modules(model, {}, control) : LibraryModules{};
        const auto filename = lower_ascii(utf8(file.filename()));
        const auto names = archive_container_counts(image_files(root, std::numeric_limits<std::size_t>::max(), control));
        const auto at = names.find(filename);
        const bool duplicate_container = at != names.end() && at->second > 1;
        const bool listed=settings_name_library(model,file);
        const bool mapped=std::ranges::any_of(libraries.modules,[&](const auto& entry){return lower_ascii(entry.second.archive)==filename;});
        if(!listed && !mapped)return std::nullopt;
        const auto index=archive_unit_index(units,libraries);
        const auto records=record_members(*archive_names_of(*archive),index,libraries,filename,control);
        const auto contexts=archive_contexts(*archive,records,index,duplicate_container && mapped,std::numeric_limits<std::size_t>::max(),control,listed);
        if (const auto found = contexts.members.find(*member); found != contexts.members.end()) context = found->second;
    } else if (!archive) {
        const auto stop = control ? control->stop_token : std::stop_token{};
        const auto folder = detail::ordered_input_path(root, stop);
        const auto resolved = detail::ordered_input_path(file, stop);
        const auto key = resolved.lexically_relative(folder);
        const auto owners = configured_objects(model, units, root, control);
        if (const auto at = owners.find(utf8(key.empty() ? resolved : key)); at != owners.end() &&
            (at->second.absolute_object || (!error && !relative.empty() && *relative.begin() != ".."))) context = at->second;
    }
    if (context.units.size() != 1 || context.ambiguous) return std::nullopt;
    return FolderInputUnit{context.units.front()->id, context.units.front()->module_id};
}

namespace
{
// Parts of one symbol's pairing that read only the mapping, stored for the next quick comparison: which names a
// module owns, read from the symbols, and where each module's object is, read from the modules, units, settings,
// project folder and working folder. The ownership reads names in place, so its symbol rows stay alive until a later
// mapping replaces it or the project is released; the object keys are strings and do not.
struct LastOwnership {
    detail::ProjectReadAccess::WeakRows symbols;
    std::shared_ptr<const detail::NameOwnership> ownership;
};
struct LastObjects {
    detail::ProjectReadAccess::WeakRows modules, units;
    DiffConfiguration configuration;
    std::filesystem::path root, working_folder;
    std::shared_ptr<const PairingObjects> objects;
};
std::mutex last_pairing_mutex;
std::optional<LastOwnership> last_ownership;
std::optional<LastObjects> last_objects;
std::shared_ptr<const detail::NameOwnership> pairing_ownership(const ProjectReadView& model, const NativeTaskControl* control)
{
    using Access = detail::ProjectReadAccess;
    // Rows that are not retained can change in place, so they are never recognized again.
    const bool store = Access::retained(model.symbols());
    if (store) {
        const std::lock_guard lock(last_pairing_mutex);
        if (last_ownership && last_ownership->symbols.matches(model.symbols())) return last_ownership->ownership;
    }
    auto ownership = std::make_shared<const detail::NameOwnership>(model, control);
    if (store) {
        std::optional<LastOwnership> replaced;
        const std::lock_guard lock(last_pairing_mutex);
        replaced = std::exchange(last_ownership, LastOwnership{Access::weak_rows(model.symbols()), ownership});
    }
    return ownership;
}
std::shared_ptr<const PairingObjects> stored_pairing_objects(const ProjectReadView& model)
{
    using Access = detail::ProjectReadAccess;
    auto folder = std::filesystem::current_path();
    const bool store = Access::retained(model.modules()) && Access::retained(model.comparison_units());
    if (store) {
        const std::lock_guard lock(last_pairing_mutex);
        if (last_objects && last_objects->modules.matches(model.modules()) && last_objects->units.matches(model.comparison_units()) &&
            last_objects->configuration == model.diff_configuration() && last_objects->root == model.root() &&
            last_objects->working_folder == folder)
            return last_objects->objects;
    }
    auto objects = pairing_objects(model);
    if (store) {
        std::optional<LastObjects> replaced;
        const std::lock_guard lock(last_pairing_mutex);
        replaced = std::exchange(last_objects, LastObjects{Access::weak_rows(model.modules()), Access::weak_rows(model.comparison_units()),
                                                           model.diff_configuration(), model.root(), std::move(folder), objects});
    }
    return objects;
}
} // namespace
void forget_symbol_pairing()
{
    // Destroyed after the lock is released, as they are declared before it.
    std::optional<LastOwnership> ownership;
    std::optional<LastObjects> objects;
    const std::lock_guard lock(last_pairing_mutex);
    ownership = std::exchange(last_ownership, std::nullopt);
    objects = std::exchange(last_objects, std::nullopt);
}
std::optional<SymbolPair> image_symbol_pair(const ProjectReadView& model, const Object& object,
    const SymbolInput& target, const std::filesystem::path& file, const NativeTaskControl* control)
{
    std::set<std::string_view> names;
    bool anonymous = false;
    for (const auto& symbol : object.symbols()) if (rebuilt_definition(object, symbol)) {
        names.insert(symbol.name); anonymous |= anonymous_namespace_key(symbol.name, control).has_value();
    }
    const auto ownership = pairing_ownership(model, control);
    const ImagePairing pairings(model, *ownership, control, {}, (anonymous || !model.fold_emissions().empty()) ? nullptr : &names,
                                stored_pairing_objects(model));
    const auto units = image_units(model, control);
    const auto unit = target.native_unit.empty() && target.native_owner.empty() ? StableId{} : symbol_unit(model, target);
    StableId module;
    for (const auto& value : units) if (value.id == unit) { module = value.module_id; break; }
    const auto identity = object_identity(model, file);
    std::optional<std::string> key = unit.empty() ? ObjectDecisions(model, control).key(identity, {}) : std::optional<std::string>(unit);
    std::optional<SymbolPair> result;
    const auto file_name = utf8(file.filename());
    for (std::size_t n = 0; n < object.symbols().size(); ++n) {
        detail::task_checkpoint(control);
        const auto& symbol = object.symbols()[n];
        if (!rebuilt_definition(object, symbol)) continue;
        const auto pair = pairings.select({unit, module, key, file_name, identity}, object, symbol);
        if (pair.candidates.size() != 1) continue;
        const auto selected_id = !target.native_emission.empty() && pair.emission ? std::string_view(pair.emission->id)
            : std::string_view(pair.candidates.front()->id);
        if (selected_id != selection_id(target)) continue;
        const auto rule = pair.reviewed ? PairingRule::Saved : pair.rule == "alias" ? PairingRule::ObservedAlias
            : pair.rule == "msvc-anonymous" ? PairingRule::MsvcAnonymous : PairingRule::Exact;
        if (result) return {}; // Competing definitions have no single pair.
        result = SymbolPair{n, rule};
    }
    return result;
}
std::vector<ImageMaskPair> folder_input_mask_anchors(const ProjectReadView& model, const detail::NameOwnership& ownership,
                                                     const Object& object, std::string_view unit, std::string_view unit_module,
                                                     const std::optional<std::string>& key, std::optional<bool> masks,
                                                     const NativeTaskControl* control)
{
    const ImagePairing pairings(model, ownership, control);
    return pairings.mask_anchors({unit, unit_module, key, {}, key && key->starts_with("object:")?std::string_view(*key).substr(7):std::string_view{}}, object,
                                 masks.value_or(model.diff_configuration().mask_policy().enabled));
}

namespace
{
void analysis_checkpoint(const ImageModeOptions& options, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    if (options.comparison_work && options.comparison_epoch &&
        options.comparison_work->stats().epoch != *options.comparison_epoch)
        throw TaskCancelled{};
}
std::string capture_identity(const Json& inputs, const Json& rejected, const Json& writing,
                             const Json& not_compared, const Json& skipped, const NativeTaskControl* control)
{
    detail::Sha256 hash;
    hash.update("diffzilla/image-captured-metadata/v2");
    // Skipped library files join the identity only when there are some, so other identities stay the same.
    std::vector<const Json*> lists{&inputs, &rejected, &writing, &not_compared};
    if (!skipped.empty()) lists.push_back(&skipped);
    for (const auto* rows : lists) {
        std::array<char, 8> size{};
        for (unsigned n = 0; n != size.size(); ++n)
            size[n] = static_cast<char>((std::uint64_t(rows->size()) >> (n * 8)) & 255);
        hash.update(std::string_view(size.data(), size.size()));
        for (const auto& value : *rows) {
            detail::task_checkpoint(control);
            const auto text = value.dump(-1, ' ', false, Json::error_handler_t::replace);
            for (unsigned n = 0; n != size.size(); ++n)
                size[n] = static_cast<char>((std::uint64_t(text.size()) >> (n * 8)) & 255);
            hash.update(std::string_view(size.data(), size.size()));
            hash.update(text);
        }
    }
    return hash.finish();
}
struct InputUpdateOutput final : nlohmann::detail::output_adapter_protocol<char> {
    std::string text;
    std::size_t limit;
    const NativeTaskControl* control;
    InputUpdateOutput(std::size_t value, const NativeTaskControl* task) : limit(value), control(task) {}
    void write_character(char value) override { write_characters(&value, 1); }
    void write_characters(const char* values, std::size_t count) override
    {
        detail::task_checkpoint(control);
        if (count > limit - text.size())
            throw ExportLimitError("Image input update exceeds its byte limit");
        const auto wanted = text.size() + count;
        if (wanted > text.capacity())
            text.reserve(std::min(limit, std::max(wanted, text.capacity() * 2)));
        text.append(values, count);
    }
};
std::string input_update_json(const Json& header, const Json& rows, std::size_t begin, std::size_t limit,
                              const NativeTaskControl* control)
{
    auto output = std::make_shared<InputUpdateOutput>(limit, control);
    nlohmann::detail::serializer<Json> serializer(output, ' ', Json::error_handler_t::replace);
    // Header has no symbols. Stream its closing brace away, then append the
    // existing rows individually. Copying huge names/diagnostics is unnecessary.
    serializer.dump(header, false, false, 0);
    if (output->text.empty() || output->text.back() != '}')
        throw ValidationError("Invalid input update header");
    output->text.pop_back();
    output->write_characters(",\"symbols\":[", 12);
    for (std::size_t n = begin; n < rows.size(); ++n) {
        if (n != begin)
            output->write_character(',');
        report_json::write(output, rows[n], -1);
    }
    output->write_characters("]}", 2);
    return std::move(output->text);
}
// The overview counts every range without a settled match as differing, and merges neighbours. The settled
// overview gives each differing stretch the state of the definitions over it: unresolved where one may still
// match but its analysis is incomplete, unconfirmed where the bytes match but its size is not confirmed. A short
// mapped or unmapped stretch of nothing but fill between definitions is marked as fill. The overview stays as it is.
Json settled_overview(const Json& ranges, const Json& rows, const ProjectReadView& model, const PeImage& image,
                      const char* state_key, const NativeTaskControl* control)
{
    enum class Settled { Yes, Unconfirmed, Incomplete };
    struct Definition {
        std::uint64_t begin, end;
        Settled settled;
    };
    const auto names = model.fixed_name_index();
    std::vector<Definition> definitions;
    for (const auto& row : rows) {
        detail::task_checkpoint(control);
        const auto id = row.find("symbol_id");
        const auto size = row.find("target_bytes");
        if (id == row.end() || !id->is_string() || size == row.end() || !size->is_number_integer()) continue;
        const auto bytes = size->get<std::int64_t>();
        const auto* symbol = find_by_id(names.get(), model.symbols(), id->get_ref<const std::string&>());
        if (bytes <= 0 || !symbol || !symbol->rva) continue;
        const auto state = row.value(state_key, std::string{});
        definitions.push_back({symbol->rva->value, symbol->rva->value + static_cast<std::uint64_t>(bytes),
                               state.find("incomplete") != std::string::npos    ? Settled::Incomplete
                               : (state == "bytes-match" || state.find("unconfirmed") != std::string::npos) ? Settled::Unconfirmed
                                                                                : Settled::Yes});
    }
    std::ranges::sort(definitions, {}, &Definition::begin);
    Json result = Json::array();
    const auto push = [&](std::uint64_t begin, std::uint64_t end, std::string_view state) {
        if (!result.empty()) {
            auto& last = result.back();
            if (last["state"].get_ref<const std::string&>() == state
                && last["rva"].get<std::uint64_t>() + last["size"].get<std::uint64_t>() == begin) {
                last["size"] = end - last["rva"].get<std::uint64_t>();
                return;
            }
        }
        result.push_back({{"rva", begin}, {"size", end - begin}, {"state", state}});
    };
    std::size_t first = 0;
    for (const auto& range : ranges) {
        detail::task_checkpoint(control);
        const auto begin = range["rva"].get<std::uint64_t>();
        const auto end = begin + range["size"].get<std::uint64_t>();
        const auto& state = range["state"].get_ref<const std::string&>();
        if (state != "differing") {
            push(begin, end, state);
            continue;
        }
        while (first < definitions.size() && definitions[first].end <= begin)
            ++first;
        std::vector<std::uint64_t> cuts{begin, end};
        std::vector<const Definition*> over;
        for (auto at = first; at < definitions.size() && definitions[at].begin < end; ++at)
            if (definitions[at].end > begin) {
                over.push_back(&definitions[at]);
                for (const auto edge : {definitions[at].begin, definitions[at].end})
                    if (edge > begin && edge < end)
                        cuts.push_back(edge);
            }
        std::ranges::sort(cuts);
        for (std::size_t n = 0; n + 1 < cuts.size(); ++n) {
            if (cuts[n] == cuts[n + 1])
                continue;
            bool settled = over.empty(), unconfirmed = false, incomplete = false;
            for (const auto* definition : over)
                if (definition->begin <= cuts[n] && definition->end > cuts[n]) {
                    settled = settled || definition->settled == Settled::Yes;
                    unconfirmed = unconfirmed || definition->settled == Settled::Unconfirmed;
                    incomplete = incomplete || definition->settled == Settled::Incomplete;
                }
            push(cuts[n], cuts[n + 1],
                 settled || (!unconfirmed && !incomplete) ? "differing" : incomplete ? "unresolved" : "unconfirmed");
        }
    }
    // Alignment between definitions: a short uncompared stretch of nothing but fill.
    constexpr std::uint64_t fill_bytes = 16;
    for (auto& range : result) {
        const auto& state = range["state"].get_ref<const std::string&>();
        const auto size = range["size"].get<std::uint64_t>();
        if ((state != "mapped" && state != "unmapped") || !size || size > fill_bytes) continue;
        const Rva at{static_cast<std::uint32_t>(range["rva"].get<std::uint64_t>())};
        if (!image.file_offset(at, static_cast<std::uint32_t>(size))) continue;
        const auto bytes = image.read(at, static_cast<std::uint32_t>(size));
        if (std::ranges::all_of(bytes, detail::fill_byte) || detail::compiler_fill(bytes, at.value, toolchain_profile(model.toolchain()), true))
            range["fill"] = true;
    }
    return result;
}
} // namespace
ImageAnalysisRun ImageAnalysisProducer::run(ProjectReadView model, PeImage image, ImageModeOptions options,
                                            NativeTaskControl tasks, bool input_updates,
                                            std::size_t definitions_per_step)
{
    const auto* control = &tasks;
    if (!model.structurally_validated() || model.image().sha256 != image.sha256())
        throw ValidationError("Image mode requires the mapping's verified original image");
    if (!options.max_rows)
        throw ValidationError("Image row limit must be positive");
    if (options.preferred_unit && options.preferred_unit->size() > 4096)
        throw ValidationError("Image priority unit is oversized");
    if (options.preferred_symbol && (options.preferred_symbol->empty() || options.preferred_symbol->size() > 4096))
        throw ValidationError("Image priority symbol must be a nonempty stable ID of at most 4096 bytes");
    if (!options.max_inputs)
        throw ValidationError("Image input limit must be positive");
    if (!options.max_coverage_rows)
        throw ValidationError("Image coverage row limit must be positive");
    if (options.detail_bytes && (options.detail_bytes < 4096 || options.detail_bytes > 512 * 1024 * 1024))
        throw ValidationError("Image detail budget must be 0 or 4096..536870912 bytes");
    if (options.rebuilt_root.has_value() == options.rebuilt_object.has_value())
        throw ValidationError("Image mode requires exactly one of an objects folder or an object file");
    if (options.detail_definition && (!options.rebuilt_object || !options.detail_bytes || options.json_sink ||
        options.score_symbol || options.focus_object || options.capture_create_module || options.capture_name_proposals))
        throw ValidationError("Single-definition detail requires one object and a detail budget");
    if (options.focus_object) {
        if (!options.rebuilt_root || options.focus_object->first.empty())
            throw ValidationError("A focused image comparison requires a folder and an input path");
        if (options.refresh_input && *options.refresh_input != options.focus_object->first)
            throw ValidationError("The refreshed file must contain the focused image input");
        options.capture_create_module = false;
        options.capture_name_proposals = false;
        options.locate = false;
        if (!options.previous_focus_inventory.empty() && !options.refresh_input) {
            options.reuse_inputs = false;
            options.rebind_retained = false;
            options.changed_only = true;
        }
    }
    const auto selected_input = [&](const Input& input) {
        return !options.focus_object ||
               (input.path == options.focus_object->first &&
                (input.member ? std::string_view(*input.member) : std::string_view{}) == options.focus_object->second);
    };
    // Streaming keeps no final detail collection. Input delivery can still carry its own proofs.
    if (options.json_sink && (options.detail_bytes || options.dependency_proofs) && !input_updates)
        throw ValidationError("A streamed image report omits details and dependency checks");
    if ((options.input_unit || options.archive_member) && !options.rebuilt_object)
        throw ValidationError("To select an object ID or archive member, supply one object file or library");
    if (options.rebuilt_capture && (!options.rebuilt_object || options.rebuilt_root || options.archive_member))
        throw ValidationError("To reuse an object already read, select one standalone object");
    if (options.archive_member && (options.archive_member->empty() || options.archive_member->size() > 65536))
        throw ValidationError("Invalid image archive member selector length");
    if (options.type_servers && !options.rebuilt_root && !options.input_unit)
        throw ValidationError("Image PDB maps require an objects folder or a selected object ID");
    if (input_updates && (options.update_bytes < 4096 || options.update_bytes > 32 * 1024 * 1024))
        throw ValidationError("Image input update limit must be 4096..33554432 bytes");
    if (((input_updates && options.dependency_proofs) || options.normalization_cache) &&
        (options.dependency_bytes < 4096 || options.dependency_bytes > 32 * 1024 * 1024))
        throw ValidationError("Image dependency limit must be 4096..33554432 bytes");
    if (options.comparison_revision && (!options.comparison_work || !options.comparison_epoch))
        throw ValidationError("Image comparison revisions require a worker pool and input epoch");
    if (options.normalization_cache &&
        (!options.normalization_epoch || !options.normalization_revision || !*options.normalization_revision))
        throw ValidationError("Image normalization cache requires an input epoch and positive request revision");
    if (options.normalization_cache)
        (void)options.normalization_cache->rebase(model, *options.normalization_epoch, *options.normalization_revision,
                                                  control);
    const auto units = image_units(model, control);
    if (options.input_unit &&
        std::ranges::none_of(units, [&](const auto& unit) { return unit.id == *options.input_unit; }))
        throw ValidationError("Supply the comparison-unit ID for the image input");
    UnitTypeServers::Files defaults;
    if (!options.type_servers)
        for (const auto& unit : units)
            if (options.rebuilt_root || (options.input_unit && unit.id == *options.input_unit))
                if (const auto pdb = configured_type_pdb_path(model, unit.id, options.rebuilt_root))
                    defaults.emplace(unit.id, *pdb);
    const auto selections = options.type_servers.value_or(capture_unit_type_servers(defaults, control));
    for (const auto& [id, file] : selections.files()) {
        detail::task_checkpoint(control);
        if (std::ranges::none_of(units, [&](const auto& unit) { return unit.id == id; }))
            throw ValidationError("Supply comparison-unit IDs for the image PDB selections");
    }
    const auto libraries =
        model.required_features().contains("library-modules") ? library_modules(model, {}, control) : LibraryModules{};
    const auto context = input_context(model, options, units, libraries, selections, control);
    const auto selection = sha256(Json{model.id(), utf8(model.root()), model.image().sha256,
        options.rebuilt_root ? utf8(detail::absolute_input_selection(*options.rebuilt_root)) : std::string{},
        options.rebuilt_object ? utf8(detail::absolute_input_selection(*options.rebuilt_object)) : std::string{},
        options.input_unit, options.archive_member, options.max_inputs, options.discover_type_servers,
        "input-selection-v3"}.dump());
    // Setup stage times, reported as "detail edit ..." parts.
    auto setup_start = std::chrono::steady_clock::now();
    const auto setup_part = [&](std::string_view part) {
        if (!options.finish_part) return;
        const auto now = std::chrono::steady_clock::now();
        options.finish_part(part, now - setup_start, 0, 0);
        setup_start = now;
    };
    setup_part("detail edit context");
    if (options.object_result_bytes) options.reread_evicted = true;
    const auto previous = options.retained.valid() ? options.retained.data_ : options.previous_inputs.data_;
    // A changed collection context must rebuild bindings, inventory and PDB selection.
    const bool capture_reusable = options.reuse_inputs && !options.refresh_input && previous &&
        previous->inputs.size() >= previous->expected_inputs && previous->selection == selection && previous->context == context;
    const bool restore_evicted = capture_reusable && options.reread_evicted &&
        std::ranges::any_of(previous->inputs, [](const auto& input) { return input.evicted; });
    const bool replay_requested = capture_reusable && !restore_evicted;
    // Keep the retained inventory when replay only needs to recover missing object bytes.
    if (restore_evicted) options.rebind_retained = true;
    const bool inputs_reused = replay_requested;
    auto captured = std::make_shared<ImageInputSnapshotData>();
    captured->context = context;
    if (replay_requested) {
        *captured = *previous;
    } else {
        const auto* reusable = previous && (previous->selection == selection || previous->context == context || previous->selected_only) ? previous.get() : nullptr;
        if (options.rebind_retained && !reusable)
            throw ValidationError("The last comparison is no longer available. Compare your objects again.");
        captured->inputs = collect(model, options, units, libraries, selections, captured->rejected, captured->not_compared,
                                   captured->writing, captured->writing_units, control, reusable, &captured->inventory,
                                   &captured->rejected_omitted, &captured->path_problems, &captured->skipped_libraries,
                                   &captured->archive_members);
        if (options.rebind_retained) {
            for (const auto& row : reusable->writing) {
                const auto& path = row.at("path");
                if (std::ranges::none_of(captured->writing, [&](const auto& pending) { return pending.at("path") == path; }))
                    captured->writing.push_back(row);
            }
            captured->writing_units.insert(reusable->writing_units.begin(), reusable->writing_units.end());
            captured->path_problems = reusable->path_problems;
            for (const auto& path : captured->not_compared)
            {
                const auto message = path.get<std::string>() + " has not been compared. Refresh to compare it.";
                if (std::ranges::none_of(captured->path_problems, [&](const auto& p) { return p.message == message; }))
                    captured->path_problems.push_back({{}, 0, message});
            }
            if (restore_evicted) captured->selected_only = reusable->selected_only;
        }
        if (!options.retry_writing.empty()) {
            auto pending = options.retry_writing.size();
            for (const auto& item : captured->writing)
                if (options.retry_writing.contains(item.at("path").get_ref<const std::string&>())) --pending;
            if (!pending) throw detail::OutputStillWriting({}, false);
            if (reusable) {
                for (const auto& item : reusable->writing) {
                    const auto& path = item.at("path").get_ref<const std::string&>();
                    const auto at = std::ranges::find_if(captured->writing, [&](const auto& row) { return row.at("path") == path; });
                    if (at != captured->writing.end()) {
                        *at = item;
                    } else if (!options.retry_writing.contains(path)) {
                        captured->writing.push_back(item);
                    } else {
                        continue;
                    }
                    if (const auto units = reusable->writing_units.find(path); units != reusable->writing_units.end())
                        captured->writing_units.try_emplace(path, units->second);
                }
                captured->not_compared = reusable->not_compared;
                captured->path_problems = reusable->path_problems;
            }
        }
        for (const auto& [path, count] : captured->rejected_omitted) { (void)path; captured->rejected_dropped += count; }
        if (previous) captured->clock = previous->clock;
    }
    setup_part("detail edit collect");
    // A rebuilt archive gets new member IDs even when the selected member
    // still exists. Follow it only when its name, or its unit's library record,
    // selects one member of the new archive by the member rules, and that
    // member was captured.
    if (options.focus_object && !replay_requested && previous && !options.focus_object->second.empty() &&
        std::ranges::none_of(captured->inputs, selected_input)) {
        const auto old = std::ranges::find_if(previous->inputs, selected_input);
        const auto archive = old == previous->inputs.end() ? captured->archive_members.end() : captured->archive_members.find(old->path);
        if (old != previous->inputs.end() && !old->duplicate_member_name && archive != captured->archive_members.end()) {
            // An empty record member is the file name of the unit's object path, as in collection.
            std::string selector = old->member_name;
            const auto unit = std::ranges::find_if(units, [&](const ComparisonUnit& u) { return u.id == old->unit_id; });
            if (const auto library = libraries.modules.find(old->unit_module);
                library != libraries.modules.end() && unit != units.end()) {
                const auto recorded = library_member_selector(library->second, unit->object_path);
                if (!recorded.empty() && !recorded.starts_with("id:")) selector = std::string(member_name_of(recorded));
            }
            std::vector<std::string_view> names(archive->second->names.begin(), archive->second->names.end());
            const auto best = best_member_name_matches(names, selector);
            if (best.size() == 1) {
                const auto& identity = archive->second->identities[best.front()];
                const auto successor = std::ranges::find_if(captured->inputs, [&](const Input& input) {
                    return input.path == old->path && input.member && *input.member == identity;
                });
                if (successor != captured->inputs.end())
                    options.focus_object->second = *successor->member;
            }
        }
    }
    std::unordered_map<StableId, std::size_t> archive_claims;
    for (const auto& input : captured->inputs)
        for (const auto& unit : input.context_candidates) ++archive_claims[unit];
    for (auto& input : captured->inputs)
        if (std::ranges::any_of(input.context_candidates,
                [&](const auto& unit) { return archive_claims.at(unit) > 1; })) {
            input.context_ambiguous = true;
            input.context_source = "ambiguous-library-member";
            input.unit_id.clear();
            input.unit_module.clear();
        }
    detail::task_progress(control,"image-objects-collected",captured->inputs.size(),captured->inputs.size());
    captured->selection = selection;
    // Recipes describe one completed comparison, even when its objects are reused.
    captured->create_modules.reset();
    captured->project_scan.reset();
    for (auto& input : captured->inputs) if (!input.used) input.used = ++captured->clock;
    for (auto& input : captured->inputs)
        if (options.focus_object ? selected_input(input) : options.preferred_unit && input.unit_id == *options.preferred_unit)
            input.used = ++captured->clock;
    std::shared_ptr<const ImageInputSnapshotData> captured_inputs = captured;
    const auto retained_snapshot = retained_inputs(*captured, options.input_cache_bytes, control);
    const bool eviction_proofs = retained_snapshot && std::ranges::any_of(retained_snapshot->inputs, [](const auto& input) { return input.evicted; });
    const auto revision_changes = previous && previous->source.valid() && capture_reusable
        ? std::optional{image_revision_changes(previous->source, model)} : std::nullopt;
    if (retained_snapshot) retained_snapshot->source = model;
    const auto name_ownership = std::make_shared<const detail::NameOwnership>(model, control);
    const auto& ownership = *name_ownership;
    ImagePairing pairings(model, ownership, control);
    const ObjectDecisions object_decisions(model, control);
    setup_part("detail edit pairings");
    std::unordered_map<StableId, ModuleOrigin> module_origins;
    for (const auto& module : model.modules()) module_origins.emplace(module.id, module.origin);
    std::vector<Input> inputs;
    std::vector<std::size_t> retained_indices;
    std::vector<ModuleOrigin> input_origins;
    std::unordered_map<std::string,const ComparisonUnit*> unit_records;
    for(const auto& unit:units)unit_records.emplace(unit.id,&unit);
    std::size_t unused_library_members = 0, ambiguous_library_members = 0;
    std::optional<std::string> linkage_revision;
    std::map<std::string, std::size_t> ambiguous_libraries;
    for (std::size_t n = 0; n < captured->inputs.size(); ++n) {
        auto& input = captured->inputs[n];
        auto origin = module_origins.contains(input.unit_module) ? module_origins.at(input.unit_module)
            : input.member ? ModuleOrigin::Library : ModuleOrigin::Object;
        if (input.member) {
            if (!linkage_revision)
                linkage_revision = sha256(Json{image_mapping_revision_digest(model),
                    model.diff_configuration().digest(), image_pairing_policy_version}.dump());
            // Collection and rebinding record whether a library record selects the member, by the member
            // rules against the whole archive and within the context budget.
            bool linked = input.record_named || !input.context_candidates.empty();
            if (!linked && input.linkage_revision == *linkage_revision) linked = input.linked;
            else if (!linked) {
                const auto key = object_decisions.key(input.identity, std::string_view(*input.member));
                for (const auto& symbol : input.object.symbols()) {
                    detail::task_checkpoint(control);
                    if (!rebuilt_definition(input.object, symbol) || symbol.storage_class != 2 ||
                        bare_numbered_name(symbol.name) || symbol.name.starts_with("__real@") ||
                        symbol.name.starts_with("__xmm@") || symbol.name.starts_with("__ymm@") ||
                        symbol.name.starts_with("__zmm@") || symbol.name.starts_with("__mask@") ||
                        symbol.name.starts_with("??_C@") || symbol.name.starts_with("??_7") ||
                        symbol.name.starts_with("??_R")) continue;
                    // A common symbol is a definition with no section, so it is never a COMDAT.
                    if (symbol.section) {
                        const auto& section=input.object.sections()[*symbol.section];
                        if ((section.characteristics & 0x1000u) && section.selection != 1) continue;
                    }
                    const auto proof = pairings.select(
                        {input.unit_id, input.unit_module, key, input.path, input.identity},
                        input.object, symbol);
                    linked = std::ranges::any_of(proof.candidates, [&](const auto* candidate) {
                        if (proof.reviewed) return true;
                        const auto owner = pairings.contribution_module.find(candidate->contribution_id);
                        return owner == pairings.contribution_module.end() || owner->second.empty() ||
                            (module_origins.contains(owner->second) &&
                             module_origins.at(owner->second) == ModuleOrigin::Library);
                    });
                    if (linked) break;
                }
            }
            input.linked = linked;
            input.linkage_revision = *linkage_revision;
            if (retained_snapshot) {
                auto& kept=retained_snapshot->inputs[n];
                retained_snapshot->metadata-=4*kept.linkage_revision.size();
                kept.linked=linked;kept.linkage_revision=*linkage_revision;
                retained_snapshot->metadata+=4*kept.linkage_revision.size();
            }
            if (!linked && !input.context_ambiguous) { ++unused_library_members; continue; }
            if (input.context_ambiguous) {
                ++ambiguous_library_members;
                ++ambiguous_libraries[input.path];
            }
        }
        inputs.push_back(input);
        retained_indices.push_back(n);
        input_origins.push_back(origin);
    }
    auto rejected = captured_inputs->rejected;
    for (auto& row : rejected) {
        row.erase("coff_detail");
        row.erase("unsupported_machine");
    }
    const auto rejected_count = rejected.size() + captured_inputs->rejected_dropped;
    if (options.detail_definition && (inputs.size() != 1 || rejected_count))
        co_return ImageModeReport{};
    std::vector<StartupPlace> initializers;
    if (const auto profile = toolchain_profile(model.toolchain()); profile.names == NameScheme::Watcom) {
        std::vector<StartupObject> objects;
        for (const auto& input : inputs) objects.push_back({input.evicted ? input.startup : startup_code(input.object, profile, control), &input.object});
        initializers = startup_places(model, image, objects, control);
        ImagePairing::InitializerPlaces places;
        for (const auto& place : initializers) places.emplace(&inputs[place.object].object, ImagePairing::InitializerPlace{place.rva, place.proven, place.size});
        pairings.place_initializers(std::move(places));
    }
    setup_part("detail edit library members");
    std::shared_ptr<const Listing> listing_owner = options.listing ? options.listing(model, image) : nullptr;
    if (!listing_owner)
        listing_owner = std::make_shared<const Listing>(model, &image);
    const Listing& listing = *listing_owner;
    // Function storage is indexed once; each mapped symbol otherwise rescans
    // all evidence and proves its storage owner again.
    detail::FunctionStorageReads storage(model, image, control);
    // The weak model is read and checked against the image once, not once per mapped symbol.
    ProjectWeakReads weak_reads;
    // Replica routes are prepared once: without them each row reviews every replicated group again. A refusal is
    // kept and given to each row that asks, as each row's own preparation gave it.
    std::shared_ptr<const ProjectReplicaRoutes> replica_routes;
    std::optional<std::string> replica_refusal;
    bool replica_prepared = false;
    const auto replicas = [&]() -> const ProjectReplicaRoutes* {
        if (!model.required_features().contains("replicated-definitions")) return nullptr;
        if (!replica_prepared) {
            try {
                replica_routes = project_replica_routes(model, image, control);
            } catch (const ValidationError& error) {
                replica_refusal = error.what();
            }
            replica_prepared = true;
        }
        if (replica_refusal) throw ValidationError(*replica_refusal);
        return replica_routes.get();
    };
    // Per unit, the Single groups whose own copy its rebuilt object keeps, and the routes without them: that unit
    // compares those groups as recorded, as its unit report does (Model D, D14(b)).
    std::map<std::string, std::map<StableId, std::string, std::less<>>, std::less<>> kept_groups;
    std::map<std::string, std::shared_ptr<const ProjectReplicaRoutes>, std::less<>> kept_routes;
    bool kept_prepared = false;
    const auto prepare_kept = [&] {
        if (kept_prepared) return;
        kept_prepared = true;
        const auto* full = replicas();
        if (!full) return;
        for (const auto& input : inputs) {
            // The kept groups read symbols only, which an evicted input still has.
            if (input.names_evicted || input.unit_id.empty()) continue;
            auto kept = replica_kept_groups(*full, input.unit_id, input.object);
            if (kept.empty()) continue;
            kept_groups.emplace(input.unit_id, std::move(kept));
        }
    };
    const auto replicas_for = [&](std::string_view unit) -> const ProjectReplicaRoutes* {
        const auto* full = replicas();
        if (!full || unit.empty()) return full;
        prepare_kept();
        const auto kept = kept_groups.find(unit);
        if (kept == kept_groups.end()) return full;
        auto [at, inserted] = kept_routes.try_emplace(kept->first);
        if (inserted)
            at->second = std::make_shared<const ProjectReplicaRoutes>(replica_routes_without(*full, kept->second));
        return at->second.get();
    };
    // Symbols of a replicated group, read once. Create module does not review relocations in their data.
    std::optional<std::unordered_set<StableId>> replicated_ids;
    const auto replicated_symbol = [&](const StableId& id) {
        if (!model.required_features().contains("replicated-definitions")) return false;
        if (!replicated_ids) {
            std::unordered_set<StableId> ids;
            try {
                if (const auto* full = replicas()) {
                    for (const auto& [key, alias] : full->rules.aliases)
                        for (const auto* value : {&key, &alias.symbol, &alias.source_symbol, &alias.home_symbol}) ids.insert(*value);
                    for (const auto& [key, definition] : full->rules.definitions) {
                        ids.insert(key);
                        ids.insert(definition.home_symbol);
                    }
                }
            } catch (const ValidationError&) {
                return true;
            }
            replicated_ids = std::move(ids);
        }
        return replicated_ids->contains(id);
    };
    // The group a kept member belongs to, by name; null when the policy omits it.
    const auto kept_group = [&](const ReplicaOmission& o) -> const std::string* {
        prepare_kept();
        const auto unit = kept_groups.find(o.unit);
        if (unit == kept_groups.end()) return nullptr;
        const auto group = unit->second.find(o.group);
        return group == unit->second.end() ? nullptr : &group->second;
    };
    std::unordered_set<std::string_view> code_contributions;
    for (const auto& c : model.contributions())
        if (c.kind == SectionKind::Code) code_contributions.insert(c.id);
    // Comparing with no module is for names no module owns, decided name by name: a name a module owns compares
    // as it did before, whatever else the mapping and the folder hold (see NameOwnership).

    auto& contribution_module = pairings.contribution_module;
    // What each input's saved pairs and masks are kept under: its unit, else its own object key (the single
    // comparison's rule too). None when an older unit or module has that key as its ID. An object's own key
    // serves names no module owns only, so a mapping without one has no use for it.
    // The unit and module IDs and the decisions kept under objects' keys are read once for every input.
    const auto& proof_decisions = pairings.decisions();
    std::vector<std::optional<std::string>> decision_keys(inputs.size());
    for (std::size_t n = 0; n < inputs.size(); ++n) {
        const auto& input = inputs[n];
        if (!input.unit_id.empty())
            decision_keys[n] = input.unit_id;
        else if (ownership.any_eligible())
            decision_keys[n] = object_decisions.key(input.identity,
                                                    input.member ? std::optional<std::string_view>(*input.member) : std::nullopt);
    }
    const auto key_of = [&](const Input& input) -> const std::optional<std::string>& {
        return decision_keys[static_cast<std::size_t>(&input - inputs.data())];
    };
    const ObservedTargets observed_targets(model);
    const auto effective_configuration = options.preferences
                                             ? with_effective_preferences(model.diff_configuration(), *options.preferences)
                                             : model.diff_configuration();
    auto comparison = configured_options(effective_configuration);
    CodeLabelIndex code_labels;
    comparison.toolchain = model.toolchain();
    comparison.row_limit = 0;
    ImageCaptureBuilder captures(std::max(options.detail_bytes, eviction_proofs ? std::size_t{32 * 1024 * 1024} : 0), comparison);

    report_detail::MaskRegistry mask_registry(model.diff_configuration(), model.image().sha256, options.masks);
    const auto& criteria = comparison.criteria;
    const auto library_selection=library_paths_digest(model);
    const Json settings{
        {"pairing_policy_version", image_pairing_policy_version},
        {"listed_mask_binding_version", 1},
        {"image_coverage_version", image_coverage_version},
        {"masks_source", options.masks ? "override" : "project"},
        {"masks_enabled", mask_registry.enabled()},
        {"preferences_source", options.preferences ? "override" : "project"},
        {"input_unit", options.input_unit ? Json(*options.input_unit) : Json(nullptr)},
        {"archive_member", options.archive_member ? Json(*options.archive_member) : Json(nullptr)},
        {"archive_members", "external-unowned-or-reviewed-pair-or-named-library; ambiguous retained"},
        {"type_server_selection_version", 1},
        {"type_server_selection_source", options.type_servers ? "override" : "project"},
        {"type_server_selections_sha256", selections.empty() ? Json(nullptr) : Json(selections.digest())},
        {"criteria",
         {{"name", criteria.name},
          {"mapped_address", criteria.mapped_address},
          {"data_value", criteria.data_value},
          {"addend", criteria.addend},
          {"storage", criteria.storage},
          {"type", criteria.type},
          {"relax_externals", criteria.relax_externals}}},
        {"padding", padding_policy_name(comparison.padding)},
        {"configuration_sha256", model.diff_configuration().digest()},
        {"original_record_profile", model.toolchain().empty() ? Json(nullptr) : Json(model.toolchain())},
        {"rebuilt_record_profile", nullptr},
        {"data_record_scope_version", data_record_scope_version},
        {"provisional_extents", "functions only; unconfirmed"}};
    const auto settings_sha256 = sha256(settings.dump());
    bool peer_inventory_complete = true;
    if (retained_snapshot) {
        retained_snapshot->settings_sha256 = settings_sha256;
        for (auto& input : retained_snapshot->inputs)
            input.inventory_proof.clear();
    }

    ImageOrderPositions order_positions(model,control);
    Json rows = Json::array(), input_rows = Json::array();
    const auto select_pair = [&](const Input& input, const Symbol& symbol) {
        return pairings.select({input.unit_id, input.unit_module, key_of(input), input.path, input.identity}, input.object, symbol);
    };
    const auto mapping_source = detail::ProjectReadAccess::weak_source(model);
    const auto finish_key = sha256(Json{"image-finish-model-v1", model.id(), model.digest(), model.mapping_digest(),
                                        model.diff_configuration().digest(), model.toolchain(), image.sha256(),
                                        image.image_base(), image.image_size()}.dump());
    const auto scan_key = sha256(Json{"image-project-scan-v1", model.id(), model.digest(), model.mapping_digest(),
                                      model.diff_configuration().digest(), image.sha256(), context, settings_sha256}.dump());
    const auto previous_scan = previous ? previous->project_scan : nullptr;
    auto scan_cache = std::make_shared<ProjectScanCache>();
    scan_cache->key = scan_key;
    scan_cache->mapping_source = mapping_source;
    std::vector<std::shared_ptr<const ProjectScanInputCache>> input_scans(inputs.size());
    const bool want_competitions = pairings.any_competition_names();
    const bool any_eligible_names = pairings.any_eligible_names();
    for (std::size_t n = 0; n < inputs.size(); ++n) {
        const auto& input = inputs[n];
        const auto cache_key = std::pair{input.path, input.member.value_or("")};
        const auto fingerprint = Json{"image-project-scan-input-v1",
                                      input.object.sha256(), input.stamp.size, input.stamp.write_time,
                                      input.path, input.member ? Json(*input.member) : Json(nullptr),
                                      input.identity, input.unit_id, input.unit_module,
                                      input.context_source, input.context_ambiguous, input.context_candidates,
                                      input.names_evicted, input.evicted, pairings.initializer_place(input.object)}.dump(-1, ' ', false, Json::error_handler_t::replace);
        if (previous_scan && previous_scan->key == scan_key && mapping_source.valid &&
            previous_scan->mapping_source.matches(model)) {
            const auto found = previous_scan->inputs.find(cache_key);
            if (found != previous_scan->inputs.end()) {
                const auto prior = std::ranges::find_if(found->second, [&](const auto& scan) {
                    return scan->fingerprint == fingerprint;
                });
                if (prior != found->second.end()) {
                    ++project_scan_reused;
                    input_scans[n] = *prior;
                    auto& cached = scan_cache->inputs[cache_key];
                    if (std::ranges::find(cached, *prior) == cached.end())
                        cached.push_back(*prior);
                    continue;
                }
            }
        }
        ++project_scan_computed;
        auto computed = std::make_shared<ProjectScanInputCache>();
        computed->fingerprint = fingerprint;
        const auto& object = input.object;
        computed->local_referenced.assign(object.symbols().size(), 0);
        std::unordered_set<std::string> external_refs;
        const auto live = runtime_reference_fields(object);
        for (std::size_t k = 0; k < object.sections().size(); ++k)
            for (std::size_t at = 0; at < live[k].size(); ++at) if (live[k][at]) {
                const auto target = object.sections()[k].relocations[at].target;
                const auto& symbol = object.symbols()[target];
                computed->local_referenced[target] = 1;
                if (symbol.storage_class == 2) external_refs.insert(symbol.name);
            }
        computed->external_references.assign(external_refs.begin(), external_refs.end());
        std::ranges::sort(computed->external_references);
        if (want_competitions) {
            for (std::size_t index = 0; index < object.symbols().size(); ++index) {
                detail::task_checkpoint(control);
                const auto& symbol = object.symbols()[index];
                if (!rebuilt_definition(object, symbol) || comdat_symbol(object, symbol)) continue;
                if (symbol.storage_class == 2) {
                    if (!pairings.may_compete_external(symbol.name)) continue;
                    const auto pairing = select_pair(input, symbol);
                    if (!pairings.eligible_name(symbol.name) && !pairing.external_static_conflict) continue;
                    if (pairing.reviewed) continue;
                    computed->competing_externals[symbol.name].push_back(index);
                    continue;
                }
                if (!any_eligible_names) continue;
                const auto pairing = select_pair(input, symbol);
                if (!pairing.reviewed && pairing.candidates.size() == 1 && pairings.eligible(*pairing.candidates.front()))
                    computed->competing_statics[pairing.candidates.front()->id].push_back(index);
            }
        }
        input_scans[n] = computed;
        auto& cached = scan_cache->inputs[cache_key];
        if (std::ranges::none_of(cached, [&](const auto& scan) { return scan->fingerprint == fingerprint; }))
            cached.push_back(std::move(computed));
    }
    std::unordered_set<std::string> external_references;
    for (const auto& scan : input_scans)
        external_references.insert(scan->external_references.begin(), scan->external_references.end());
    const auto referenced = [&](std::size_t input, std::size_t symbol) {
        const auto& value = inputs[input].object.symbols()[symbol];
        return (symbol < input_scans[input]->local_referenced.size() && input_scans[input]->local_referenced[symbol])
            || (value.storage_class == 2 && external_references.contains(value.name));
    };
    std::set<std::string> built; // Externally visible definitions in any input.
    std::map<std::string_view, std::set<std::string_view>> module_built;
    std::map<std::string, std::size_t> counts{{"base_symbols", 0},
                                              {"paired", 0},
                                              {"matched", 0},
                                              {"differing", 0},
                                              {"unpaired", 0},
                                              {"ambiguous", 0},
                                              {"incomplete", 0},
                                              {"numbered", 0},
                                              {"omitted", 0},
                                              {"initializer_slots_matched", 0},
                                              {"initializer_slots_differing", 0},
                                              {"provisional_extents", 0},
                                              {"observed_references", 0},
                                              {"ownership_disagreements", 0},
                                              {"defined_elsewhere", 0},
                                              {"extent_unconfirmed", 0},
                                              {"bytes_match", 0},
                                              {"placement_only", 0},
                                              {"data_scopes", 0}};
    struct Unpaired { const Input* input; std::size_t index, row; };
    std::vector<Unpaired> unpaired; // Rebuilt functions for Locate.
    // An object with no module pairs by name, so definitions that compete are a contradiction: they are
    // shown, and none of them is compared as the current one. An external name no module owns that two
    // definitions give, in objects or library members, competes whether or not their objects have a module:
    // no module says which is the original's. Statics compete when, unsaved, they would pair the same symbol
    // no module owns. Each definition keeps its own identity: its input and its symbol index.
    struct Definition {
        std::size_t input, index;
    };
    // Each group of competing definitions is kept once; a row names its group, found by the row's name for an
    // external and by its own definition for a static.
    struct Competition {
        std::string id;
        std::string_view name;
        std::vector<Definition> definitions;
    };
    std::vector<Competition> competitions;
    std::map<std::string_view, std::size_t> external_competition;
    std::map<std::pair<std::size_t, std::size_t>, std::size_t> static_competition;
    std::map<std::size_t, StableId> competition_symbols; // For the statics, the original's ID.
    std::map<std::string_view, std::vector<Definition>> competing_externals;
    std::map<std::string_view, std::vector<Definition>> competing_statics; // By the original's ID.
    if (want_competitions) {
        for (std::size_t n = 0; n < inputs.size(); ++n) {
            const auto& scan = *input_scans[n];
            for (const auto& [name, indices] : scan.competing_externals) {
                auto& definitions = competing_externals[std::string_view{name}];
                for (const auto index : indices) definitions.push_back({n, index});
            }
            for (const auto& [id, indices] : scan.competing_statics) {
                auto& definitions = competing_statics[std::string_view{id}];
                for (const auto index : indices) definitions.push_back({n, index});
            }
        }
        for (auto& [name, definitions] : competing_externals) {
            if (definitions.size() < 2) continue;
            const auto& display = inputs[definitions.front().input].object.symbols()[definitions.front().index].name;
            external_competition.emplace(display, competitions.size());
            competitions.push_back({sha256("external-competition-v1:" + std::string(name)), display, std::move(definitions)});
        }
        for (auto& [id, definitions] : competing_statics) {
            if (definitions.size() < 2) continue;
            for (const auto& d : definitions) static_competition.emplace(std::pair{d.input, d.index}, competitions.size());
            competition_symbols.emplace(competitions.size(), id);
            competitions.push_back({sha256("static-competition-v1:" + std::string(id)),
                                    inputs[definitions.front().input].object.symbols()[definitions.front().index].name,
                                    std::move(definitions)});
        }
        competing_externals.clear();
        competing_statics.clear();
    }
    setup_part("detail edit references and competitions");
    Json competition_groups = Json::array();
    for (const auto& competition : competitions) {
        detail::task_checkpoint(control);
        Json defined_in = Json::array(), definitions = Json::array();
        for (const auto& rival : competition.definitions) {
            const auto& where = inputs[rival.input];
            auto display = where.path;
            if (!where.member_name.empty()) display += "(" + where.member_name + ")";
            defined_in.push_back(display);
            Json definition{{"input", where.path},
                            {"member_identity", where.member ? Json(*where.member) : Json(nullptr)},
                            {"base_symbol_index", rival.index}};
            if (!where.member_name.empty()) definition["member_name"] = where.member_name;
            definitions.push_back(std::move(definition));
        }
        competition_groups.push_back({{"id", competition.id}, {"name", competition.name}, {"defined_in", std::move(defined_in)}, {"definitions", std::move(definitions)}});
    }
    std::map<std::string, const Json*, std::less<>> group_by_id;
    for (const auto& group : competition_groups) group_by_id.emplace(group.at("id").get<std::string>(), &group);
    // Built only when a named symbol no module owns is paired, so a fully owned project never builds it.
    std::shared_ptr<const detail::NamedSymbolIndex> named;
    const auto named_index = [&]() -> const detail::NamedSymbolIndex& {
        if (!named) named = detail::shared_named_index(model, image, control, name_ownership);
        return *named;
    };
    std::set<std::string, std::less<>> not_owned;
    if (retained_snapshot) {
        constexpr std::size_t scan_cap = 32 * 1024 * 1024;
        constexpr std::size_t metadata_cap = 64 * 1024 * 1024;
        std::size_t bytes = sizeof(ProjectScanCache) + scan_cache->key.size();
        const auto charge = [&](std::size_t more) {
            bytes = more > scan_cap - std::min(bytes, scan_cap) ? scan_cap + 1 : bytes + more;
        };
        for (const auto& [key, entries] : scan_cache->inputs) {
            charge(sizeof(key) + key.first.size() + key.second.size() + sizeof(entries) +
                   entries.size() * sizeof(std::shared_ptr<const ProjectScanInputCache>));
            for (const auto& value : entries) {
                charge(sizeof(*value) + value->fingerprint.size() + value->local_referenced.size() + 512);
                for (const auto& reference : value->external_references)
                    charge(sizeof(reference) + 4 * reference.size());
                for (const auto& [name, indices] : value->competing_externals)
                    charge(sizeof(name) + 4 * name.size() + indices.size() * sizeof(std::size_t) + 128);
                for (const auto& [id, indices] : value->competing_statics)
                    charge(sizeof(id) + 4 * id.size() + indices.size() * sizeof(std::size_t) + 128);
            }
        }
        if (bytes <= scan_cap && retained_snapshot->metadata <= metadata_cap - bytes) {
            retained_snapshot->project_scan = scan_cache;
            retained_snapshot->metadata += bytes;
        }
    }
    if (options.focus_object) {
        peer_inventory_complete = !captured->selected_only && captured->not_compared.empty() &&
            captured->writing.empty() && captured->rejected.empty() && !captured->rejected_dropped &&
            std::ranges::all_of(captured->inventory, &ImageObjectStamp::valid) &&
            std::ranges::all_of(captured->inputs, [](const Input& input) {
                return input.stamp.valid && !input.names_evicted;
            });
        const auto selected = std::ranges::find_if(inputs, selected_input);
        if (peer_inventory_complete && captured->path_problems.empty() && retained_snapshot &&
            selected != inputs.end() && !selected->evicted &&
            !selected->context_ambiguous && input_pdb_current(*selected) &&
            !model.required_features().contains("replicated-definitions")) {
            const auto index = static_cast<std::size_t>(selected - inputs.begin());
            const auto module_inputs = std::ranges::count_if(inputs, [&](const Input& input) {
                return !selected->unit_module.empty() && input.unit_module == selected->unit_module;
            });
            auto proof_settings = settings;
            proof_settings["configuration_sha256"] = model.diff_configuration().comparison_digest();
            Json evidence{"focused-inventory-v2", image.sha256(), sha256(proof_settings.dump()),
                          selected->path, selected->stamp.member, selected->identity, selected->stamp.size,
                          selected->stamp.write_time, selected->object.comparison_identity(),
                          selected->unit_id, selected->unit_module, selected->context_source,
                          selected->context_candidates, module_inputs};
            if (selected->pdb_stamp) {
                const auto& [file, stamp] = *selected->pdb_stamp;
                evidence.push_back({utf8(file), stamp.size, stamp.write_time});
            }
            if (const auto& stamp = selected->type_discovery.pdb)
                evidence.push_back({stamp->path, stamp->size, stamp->write_time});
            for (const auto& refused : selected->type_discovery.refused)
                evidence.push_back({"refused", refused.stamp.path, refused.stamp.size, refused.stamp.write_time});
            detail::Sha256 observations;
            observations.update(evidence.dump(-1, ' ', false, Json::error_handler_t::replace));
            std::map<std::size_t, std::string> group_digests;
            const auto group_digest = [&](std::size_t group) -> std::string_view {
                auto [it, inserted] = group_digests.try_emplace(group);
                if (inserted)
                    it->second = sha256(competition_groups[group].dump(-1, ' ', false, Json::error_handler_t::replace));
                return it->second;
            };
            const auto symbols = selected->object.symbols();
            for (std::size_t n = 0; n < symbols.size(); ++n) {
                detail::task_checkpoint(control);
                const auto& symbol = symbols[n];
                if (!rebuilt_definition(selected->object, symbol)) continue;
                const auto external = external_competition.find(symbol.name);
                const auto local = static_competition.find({index, n});
                observations.update(referenced(index, n) ? "1" : "0");
                observations.update(symbol.storage_class == 2 && external != external_competition.end()
                                        ? group_digest(external->second) : std::string_view{"-"});
                observations.update(local != static_competition.end() ? group_digest(local->second) : std::string_view{"-"});
            }
            auto& retained_input = retained_snapshot->inputs[retained_indices[index]];
            retained_input.inventory_proof = observations.finish();
            retained_snapshot->metadata += 4 * retained_input.inventory_proof.size();
            if (retained_input.inventory_proof == options.previous_focus_inventory && !options.refresh_input &&
                std::ranges::all_of(captured->inventory, [&](const auto& stamp) {
                    detail::task_checkpoint(control);
                    return image_object_stamp(resolve_settings_path(*options.rebuilt_root, stamp.path), stamp.path) == stamp;
                })) {
                ImageModeReport report;
                report.focus_inventory_unchanged = true;
                report.inputs.data_ = retained_snapshot;
                report.inventory = captured->inventory;
                co_return report;
            }
        }
    }
    setup_part("detail edit settings");
    std::map<std::string, std::size_t> effective_counts;
    std::vector<ImageCoverageSample> coverage_samples;
    const auto retain_coverage = [&](ImageCoverageSample sample) { coverage_samples.push_back(std::move(sample)); };
    std::size_t comparisons_reused = 0, comparisons_computed = 0;
    std::size_t normalizations_reused = 0, normalizations_computed = 0;
    std::set<StableId, std::less<>> paired_ids;
    std::vector<ReferenceLink> reference_links;
    const auto preferred = options.preferred_unit.value_or(options.input_unit.value_or(""));
    std::vector<std::size_t> input_order;
    if (!preferred.empty() && inputs.size() > 1) {
        for (std::size_t n = 0; n < inputs.size(); ++n)
            if (inputs[n].unit_id == preferred)
                input_order.push_back(n);
        for (std::size_t n = 0; n < inputs.size(); ++n)
            if (inputs[n].unit_id != preferred)
                input_order.push_back(n);
        bool changed = false;
        for (std::size_t n = 0; n < input_order.size(); ++n)
            changed = changed || input_order[n] != n;
        if (!changed)
            input_order.clear();
    }
    std::optional<std::pair<std::size_t, std::size_t>> priority_definition;
    if (options.preferred_symbol) {
        // Search in existing unit-priority order. A stale/deleted/ambiguous
        // target cannot borrow another symbol with a similar display name.
        for (std::size_t visit = 0; visit < inputs.size() && !priority_definition; ++visit) {
            const auto input_index = input_order.empty() ? visit : input_order[visit];
            const auto& input = inputs[input_index];
            if (!selected_input(input)) continue;
            const auto symbols = input.object.symbols();
            for (std::size_t index = 0; index < symbols.size(); ++index) {
                detail::task_checkpoint(control);
                if (!rebuilt_definition(input.object, symbols[index]))
                    continue;
                const auto pairing = select_pair(input, symbols[index]);
                if (pairing.candidates.size() == 1 && pairing.candidates.front()->id == *options.preferred_symbol) {
                    priority_definition = std::pair{input_index, index};
                    break;
                }
            }
        }
        if (priority_definition) {
            if (input_order.empty()) {
                input_order.resize(inputs.size());
                std::iota(input_order.begin(), input_order.end(), 0);
            }
            const auto at = std::find(input_order.begin(), input_order.end(), priority_definition->first);
            std::rotate(input_order.begin(), at, at + 1);
            bool changed = false;
            for (std::size_t n = 0; n < input_order.size(); ++n)
                changed = changed || input_order[n] != n;
            if (!changed)
                input_order.clear();
        }
    }
    const bool canonicalize_rows = !input_order.empty() || priority_definition.has_value();
    for (const auto& input : inputs) {
        input_rows.push_back(
            {{"path", input.path},
             {"origin", module_origin_name(input_origins[static_cast<std::size_t>(&input-inputs.data())])},
             {"display_path",input.identity},
             {"has_code",std::ranges::any_of(input.object.sections(),[](const auto& section){return section.storage==Storage::Code&&section.size>0;})},
             {"stamp", {{"size", input.stamp.size}, {"write_time", input.stamp.write_time}, {"valid", input.stamp.valid}}},
             {"member_identity", input.member ? Json(*input.member) : Json(nullptr)},
             {"member_name", input.member_name.empty() ? Json(nullptr) : Json(input.member_name)},
             {"archive_sha256", input.archive_sha256.empty() ? Json(nullptr) : Json(input.archive_sha256)},
             {"member_header_offset", input.member_header_offset ? Json(*input.member_header_offset) : Json(nullptr)},
             {"member_data_offset", input.member_data_offset ? Json(*input.member_data_offset) : Json(nullptr)},
             {"sha256", input.object.sha256()},
             {"unit_id", input.unit_id.empty() ? Json(nullptr) : Json(input.unit_id)},
             {"unit_context", input.context_source},
             {"unit_context_ambiguous", input.context_ambiguous},
             {"unit_candidates", input.context_candidates},
             {"type_server_selected", input.type_selected},
             {"selected_pdb_sha256", input.pdb_sha256.empty() ? Json(nullptr) : Json(input.pdb_sha256)},
             {"comparison_input_identity",
              input.type_failure.empty() && !input.names_evicted ? Json(input.object.comparison_identity()) : Json(nullptr)},
             {"base_type_evidence", type_evidence_json(input.object)},
             {"type_diagnostic", input.type_failure.empty() ? Json(nullptr) : Json(input.type_failure)},
             {"module_id", input.unit_module.empty() ? Json(nullptr) : Json(input.unit_module)}});
        if (!selected_input(input) || !peer_inventory_complete)
            input_rows.back()["scores_out_of_date"] = true;
        if (options.discover_type_servers) {
            input_rows.back()["discovered_pdb"] = input.type_discovery.pdb ? Json(input.type_discovery.pdb->path) : Json(nullptr);
            input_rows.back()["type_discovery_problem"] =
                input.discovery_problem.empty() ? Json(nullptr) : Json(input.discovery_problem);
        }
    }
    Json build_inputs = Json::array();
    for (const auto& input : input_rows)
        build_inputs.push_back({{"path", input.at("path")},
                                {"member_identity", input.at("member_identity")},
                                {"archive_sha256", input.at("archive_sha256")},
                                {"member_header_offset", input.at("member_header_offset")},
                                {"member_data_offset", input.at("member_data_offset")},
                                {"unit_id", input.at("unit_id")},
                                {"selected_pdb_sha256", input.at("selected_pdb_sha256")},
                                {"sha256", input.at("sha256")},
                                {"comparison_input_identity", input.at("comparison_input_identity")}});
    std::vector<std::string_view> used_units,available_paths;
    if(!model.diff_configuration().units().empty())for(const auto& input:captured_inputs->inputs) {
        if(!input.unit_id.empty())used_units.push_back(input.unit_id);
        for(const auto& candidate:input.context_candidates)used_units.push_back(candidate);
        available_paths.push_back(input.path);
    }
    if (!model.diff_configuration().units().empty()) {
        for (const auto& pending : captured_inputs->writing)
            available_paths.push_back(pending.at("path").get_ref<const std::string&>());
        for (const auto& [path, ids] : captured_inputs->writing_units)
            used_units.insert(used_units.end(), ids.begin(), ids.end());
    }
    std::vector<DiffSettingsProblem> settings_problems;
    if(options.rebuilt_root && !options.refresh_input)
        settings_problems=unapplied_object_settings(model.diff_configuration(),model,used_units,available_paths);
    else {
        const auto resolved=resolved_object_settings(model.diff_configuration(),model);
        for(std::size_t n=0;n<resolved->problems.size();++n)
            if(!std::binary_search(resolved->unmatched_problem_indices.begin(),resolved->unmatched_problem_indices.end(),n))
                settings_problems.push_back(resolved->problems[n]);
    }
    settings_problems.insert(settings_problems.end(),captured_inputs->path_problems.begin(),captured_inputs->path_problems.end());
    settings_problems.insert(settings_problems.end(),model.diff_configuration().problems().begin(),model.diff_configuration().problems().end());
    const auto build_sha256 = sha256(build_inputs.dump());
    std::shared_ptr<const ImageAnalysisContext> analysis_context;
    if (definitions_per_step || (input_updates && options.dependency_proofs)) {
        auto captured_context = std::make_shared<ImageAnalysisContext>();
        captured_context->capture_sha256 = capture_identity(input_rows, rejected, captured_inputs->writing,
                                                            captured_inputs->not_compared, captured_inputs->skipped_libraries, control);
        captured_context->build_sha256 = build_sha256;
        captured_context->settings_sha256 = settings_sha256;
        captured_context->settings_problems = std::make_shared<const std::vector<DiffSettingsProblem>>(settings_problems);
        if (!group_by_id.empty()) {
            auto groups = std::make_shared<ImageAnalysisContext::CompetitionGroups>();
            for (const auto& [id, group] : group_by_id)
                groups->emplace(id, group->dump(-1, ' ', false, Json::error_handler_t::replace));
            captured_context->competitions = std::move(groups);
            auto members = std::make_shared<ImageAnalysisContext::CompetitionInputs>();
            for (const auto& group : competitions)
                for (const auto& definition : group.definitions) {
                    const auto& input = inputs[definition.input];
                    (*members)[{input.path, input.member.value_or("")}].insert(group.id);
                }
            captured_context->competition_inputs = std::move(members);
        }
        captured_context->input_count = inputs.size();
        captured_context->rejected_inputs = rejected_count;
        captured_context->locate = options.locate;
        captured_context->inputs_reused = inputs_reused;
        if (retained_snapshot)
            captured_context->inputs.data_ = retained_snapshot;
        analysis_context = std::move(captured_context);
        if (definitions_per_step) {
            co_yield ImageAnalysisStep{0, inputs.size(), 0, {}, ImageAnalysisBoundary::Captured, 0, analysis_context};
            analysis_checkpoint(options, control);
        }
    }
    setup_part("detail edit input rows");
    // Time spent per object on result keys, saved-result loads and reused rows.
    std::chrono::steady_clock::duration key_time{}, load_time{}, reused_time{};
    std::vector<std::pair<std::size_t, std::size_t>> row_order;
    // Each object's copy of a COMDAT no module owns, by original symbol: its row and its Coverage samples.
    struct ComdatCopy {
        std::size_t row, from, to;
    };
    std::map<std::string, std::vector<ComdatCopy>> comdat_copies;
    // Each `_$E` row paired by its exact name, with its Coverage samples: links can refuse the name later (B45, B50).
    std::vector<ComdatCopy> named_initializers;
    std::vector<std::size_t> withdrawn_coverage;
    ImageObjectResult::Names all_names;
    const auto merge_names = [&](ImageObjectResult::Names local) {
        const auto append = [](auto& into, auto& from) {
            into.insert(into.end(), std::make_move_iterator(from.begin()), std::make_move_iterator(from.end()));
        };
        append(all_names.groups, local.groups);
        append(all_names.ranges, local.ranges);
        append(all_names.withheld, local.withheld);
        all_names.protected_names.merge(local.protected_names);
        all_names.row_keys.merge(local.row_keys);
    };
    std::shared_ptr<CreateModuleCapture> module_capture;
    const auto load_object_result = std::exchange(options.load_object_result, {});
    if (options.capture_create_module) {
        module_capture = std::make_shared<CreateModuleCapture>();
        module_capture->source = model; module_capture->image_sha256 = image.sha256();
        auto& comparison = module_capture->comparison;
        comparison.rebuilt_root = options.rebuilt_root;
        comparison.rebuilt_object = options.rebuilt_object;
        comparison.input_unit = options.input_unit;
        comparison.archive_member = options.archive_member;
        comparison.max_inputs = options.max_inputs;
        comparison.preferences = options.preferences;
        comparison.masks = options.masks;
        comparison.type_servers = options.type_servers;
        comparison.discover_type_servers = options.discover_type_servers;
        comparison.library_path_allowed = options.library_path_allowed;
        comparison.comparison_cache = options.comparison_cache;
        module_capture->objects.resize(inputs.size());
    }
    bool publish_inputs = input_updates;
    bool publish_definitions = options.definition_updates;
    std::vector<ImageInputDependencies> report_dependencies;
    std::unordered_set<std::string_view> captured_comdats;
    if(module_capture) for(const auto& input:inputs) for(const auto& symbol:input.object.symbols())
        if(rebuilt_definition(input.object,symbol) && comdat_symbol(input.object,symbol)) captured_comdats.insert(symbol.name);
    std::size_t report_dependency_bytes = 4096 + inputs.size() * sizeof(ImageInputDependencies);
    bool retain_report_dependencies =
        !options.focus_object && input_updates && options.dependency_proofs &&
        report_dependency_bytes <= options.dependency_bytes;
    if (retain_report_dependencies)
        report_dependencies.resize(inputs.size());
    // The full build digest includes every object stamp. Rebuilds can reuse
    // other objects after checking their own stamp and the current peer facts.
    auto local_settings = settings;
    local_settings.erase("configuration_sha256"); // The proof checks pairs and masks per unit.
    const auto result_context = sha256(Json{image_mode_report_version, context, image.sha256(), local_settings,
        options.locate, options.capture_name_proposals, options.capture_create_module, library_selection}.dump());
    const auto result_limit = std::min(options.object_result_bytes, std::size_t{256 * 1024 * 1024});
    auto results = result_limit && !options.focus_object && !options.score_symbol && !options.json_sink &&
        !captured_inputs->selected_only && std::ranges::none_of(inputs, [](const Input& input) { return input.evicted; })
        ? std::make_shared<ImageObjectResults>() : nullptr;
    auto previous_results = std::exchange(options.previous_object_results, {});
    std::optional<ImageRevisionChanges> result_changes;
    std::deque<ImageObjectResults::Id> result_recency;
    if (results) {
        results->source = model;
        if (previous_results)
            result_changes = image_revision_changes(previous_results->source, model, 4096, control,
                                                     ImageRevisionCheck::ObjectResults);
    }
    const auto admit_result = [&](const ImageObjectResults::Id& id, ImageInputDependencies proof,
                                  std::shared_ptr<const ImageObjectResult> result, std::size_t bytes) {
        if (bytes > result_limit || results->entries.contains(id)) return;
        while (bytes > result_limit - results->bytes) {
            const auto oldest = results->entries.find(result_recency.front());
            results->bytes -= oldest->second.bytes;
            results->entries.erase(oldest);
            result_recency.pop_front();
        }
        results->entries.emplace(id, ImageObjectResults::Entry{std::move(proof), std::move(result), bytes});
        results->bytes += bytes;
        result_recency.push_back(id);
    };
    std::map<const ProjectReplicaRoutes*, std::string> route_digests;
    const auto route_digest = [&](const ProjectReplicaRoutes* routes) -> std::string_view {
        if (!routes) return {};
        auto [at, inserted] = route_digests.try_emplace(routes);
        if (inserted) at->second = replica_scoring_digest(*routes);
        return at->second;
    };
    std::map<const ProjectReplicaRoutes*, ImageReplicaScoring> replica_scoring;
    const auto scoring_routes = [&](const ProjectReplicaRoutes* routes, const ImageObjectResult& object) {
        if (!routes) return std::string{};
        if (object.full_replica_proof) return std::string(route_digest(routes));
        return replica_scoring.try_emplace(routes, *routes, model).first->second.digest(object.replica_reads);
    };
    std::vector<std::string> competition_digests;
    if (results)
        for (const auto& group : competition_groups)
            competition_digests.push_back(sha256(group.dump(-1, ' ', false, Json::error_handler_t::replace)));
    std::size_t objects_reused = 0, objects_computed = 0, objects_loaded = 0;
    const auto unpaired_diagnostic = [](bool is_referenced) {
        return is_referenced ? "No pair. Your objects refer to it." : "No pair. Nothing in your objects refers to it.";
    };
    using IndexedPair = std::pair<std::size_t, Pairing>;
    std::vector<IndexedPair> proof_pairings;
    detail::task_progress(control,"image-comparison-ready",inputs.size(),inputs.size());
    // A library alias of the mapping does not apply to a name that a rebuilt object here defines strongly.
    // Asked only for alias names, which have one default each, so each name is looked up once.
    std::unordered_map<std::string, bool> rebuilt_strong_names;
    const std::function<bool(std::string_view, std::string_view)> rebuilt_defines = [&](std::string_view name, std::string_view default_name) {
        auto at = rebuilt_strong_names.find(std::string(name));
        if (at == rebuilt_strong_names.end()) {
            const auto strong = std::ranges::any_of(inputs, [&](const Input& other) {
                detail::task_checkpoint(control);
                return defines_apart_from(other.object, name, default_name);
            });
            at = rebuilt_strong_names.emplace(std::string(name), strong).first;
        }
        return at->second;
    };
    // The statics of your objects whose name the mapping has. One without a module can be that of any object with a static of
    // that name, and one with a module only that of its object.
    struct StaticName {
        struct Definition { std::size_t input; std::string identity; };
        std::vector<Definition> definitions; // By input.
        std::map<std::string, std::size_t> identities; // How many definitions have each.
        std::vector<std::size_t> foldable; // The inputs, ascending, where it is in a COMDAT, which the linker can fold.
        bool unowned = false;
        std::set<std::string_view> modules;
        std::string owners; // A digest of the modules.
    };
    std::unordered_map<std::string_view, StaticName> static_names;
    std::unordered_map<std::string_view, std::vector<std::size_t>> module_inputs;
    // Two copies of one object, or of a function that the linker can fold, are no rivals.
    const auto static_identity = [&](std::size_t at, std::size_t index) {
        const auto& input = inputs[at];
        std::string code;
        if (!input.evicted) code = static_code_identity(input.object, input.object.symbols()[index]);
        else if (const auto kept = input.static_code.find(index); kept != input.static_code.end()) code = kept->second;
        return code.empty() ? "object:" + input.object.sha256() : "code:" + code;
    };
    bool objects_missing = false;
    std::string known_modules; // A digest of the modules that have an object here.
    {
        objects_missing = !options.rebuilt_root || captured_inputs->selected_only || !captured_inputs->not_compared.empty()
            || !captured_inputs->writing.empty() || !captured_inputs->rejected.empty() || captured_inputs->rejected_dropped
            || std::ranges::any_of(inputs, &Input::names_evicted);
        for (std::size_t at = 0; at < inputs.size(); ++at) {
            detail::task_checkpoint(control);
            if (!inputs[at].unit_module.empty()) module_inputs[inputs[at].unit_module].push_back(at);
            for (const auto& symbol : inputs[at].object.symbols()) {
                if (!defined_static(symbol)) continue;
                auto& foldable = static_names[symbol.name].foldable;
                if (comdat_symbol(inputs[at].object, symbol) && (foldable.empty() || foldable.back() != at)) foldable.push_back(at);
            }
        }
        for (const auto& symbol : model.symbols()) {
            if (!symbol.rva) continue;
            const auto found = static_names.find(symbol.name);
            if (found == static_names.end()) continue;
            if (const auto module = pairings.module_of(symbol.contribution_id); module.empty()) found->second.unowned = true;
            else found->second.modules.insert(module);
        }
        std::erase_if(static_names, [](const auto& entry) { return !entry.second.unowned && entry.second.modules.empty(); });
        for (auto& [name, mapped] : static_names)
            if (!mapped.modules.empty()) mapped.owners = sha256(Json(mapped.modules).dump(-1, ' ', false, Json::error_handler_t::replace));
        std::map<std::string_view, bool> known;
        for (const auto& [module, unused] : module_inputs) known.emplace(module, true);
        if (!static_names.empty()) known_modules = sha256(Json(known).dump(-1, ' ', false, Json::error_handler_t::replace));
        for (std::size_t at = 0; at < inputs.size(); ++at) {
            detail::task_checkpoint(control);
            const auto& object = inputs[at].object;
            for (std::size_t index = 0; index < object.symbols().size(); ++index) {
                const auto& symbol = object.symbols()[index];
                if (!defined_static(symbol)) continue;
                const auto found = static_names.find(symbol.name);
                if (found == static_names.end() || !found->second.unowned) continue;
                if (shared_comdat(object, *symbol.section)) continue; // The linker keeps one copy.
                auto& definitions = found->second.definitions;
                if (!definitions.empty() && definitions.back().input == at) continue;
                definitions.push_back({at, static_identity(at, index)});
                ++found->second.identities[definitions.back().identity];
            }
        }
    }
    const auto static_place = [&](std::size_t at, const StaticName& mapped, std::string_view module) -> StaticPlace {
        using State = StaticPlace::State;
        const auto& input = inputs[at];
        if (!module.empty()) {
            if (input.unit_module == module) return {State::Here, {}};
            const auto owners = module_inputs.find(module);
            const bool known = owners != module_inputs.end();
            if (known && std::ranges::any_of(owners->second, [&](auto other) { return inputs[other].object.sha256() == input.object.sha256(); }))
                return {State::Here, {}};
            if (std::ranges::binary_search(mapped.foldable, at)) return {State::Unknown, {}};
            return {!input.unit_module.empty() || (known && !input.context_ambiguous) ? State::Elsewhere : State::Unknown, {}};
        }
        const auto own = std::ranges::lower_bound(mapped.definitions, at, {}, &StaticName::Definition::input);
        const auto identity = own != mapped.definitions.end() && own->input == at ? own->identity : std::string{};
        const auto count = mapped.definitions.size() - (identity.empty() ? 0 : mapped.identities.at(identity));
        std::vector<std::string> rivals;
        for (auto other = mapped.definitions.begin(); rivals.size() < std::min<std::size_t>(count, 2); ++other) {
            if (other->identity == identity) continue;
            const auto& where = inputs[other->input];
            rivals.push_back(detail::printable_name(where.path + (where.member_name.empty() ? std::string{} : "(" + where.member_name + ")")));
        }
        if (!count) return {objects_missing ? State::Unknown : State::Here, {}};
        return {State::Elsewhere, count == 1 ? rivals[0] + " has" : count == 2 ? rivals[0] + " and " + rivals[1] + " have"
            : rivals[0] + ", " + rivals[1] + " and " + std::to_string(count - 2) + (count == 3 ? " more object have" : " more objects have")};
    };
    // The answer for a symbol without a module has text, and the numbered definitions ask again.
    std::map<std::pair<std::size_t, std::string_view>, StaticPlace> unowned_places;
    const auto unowned_place = [&](std::size_t at, std::string_view name, const StaticName& mapped) -> const StaticPlace& {
        const auto [found, added] = unowned_places.try_emplace({at, name});
        if (added) found->second = static_place(at, mapped, {});
        return found->second;
    };
    const auto other_static_of = [&](std::size_t at) -> OtherStatic {
        return [&, at](std::string_view name, std::string_view module) {
            const auto found = static_names.find(name);
            if (found == static_names.end()) return StaticPlace{};
            return module.empty() ? unowned_place(at, found->first, found->second) : static_place(at, found->second, module);
        };
    };
    for (std::size_t visit = 0; visit < inputs.size(); ++visit) {
        const auto input_index = input_order.empty() ? visit : input_order[visit];
        const auto& input = inputs[input_index];
        if (!selected_input(input) ||
            (options.score_symbol && !options.score_objects.contains({input.path, input.member.value_or("")})))
            continue;
        const auto first_row = rows.size();
        CreateModuleInput* module_input = module_capture ? &module_capture->objects[input_index] : nullptr;
        if (module_input) {
            module_input->key = object_key(input.identity, input.member ? std::optional<std::string_view>(*input.member) : std::nullopt);
            module_input->path = input.path; module_input->identity = input.identity;
            module_input->member = input.member.value_or(""); module_input->content_sha256 = input.object.sha256();
            module_input->file = options.rebuilt_root ? *options.rebuilt_root / std::filesystem::path(std::u8string_view(reinterpret_cast<const char8_t*>(input.path.data()),input.path.size())) : options.rebuilt_object.value_or(std::filesystem::path{});
            module_input->stamp = input.stamp; module_input->module = input.unit_module; module_input->unit = input.unit_id;
            module_input->ambiguous = input.context_ambiguous;
            if (retained_snapshot) module_input->retained_index = retained_indices[input_index];
        }
        auto* kept_input = retained_snapshot ? &retained_snapshot->inputs[retained_indices[input_index]] : nullptr;
        std::optional<ImageInputDependencies> advanced;
        const bool simple_replay = input.cached->isolated && std::ranges::all_of(input.object.symbols(), [&](const auto& symbol) {
            return !rebuilt_definition(input.object, symbol) || (symbol.function() && !comdat_symbol(input.object, symbol));
        }) && std::ranges::none_of(input.object.sections(), [](const auto& section) { return section.name.starts_with(".CRT"); });
        if (simple_replay && input.evicted && revision_changes && !options.locate && previous->context == context &&
            previous->settings_sha256 == settings_sha256)
            advanced = input.cached_proof.advance(*revision_changes, control);
        if (advanced && kept_input) kept_input->cached_proof = *advanced;
        if (advanced) for (const auto& [name, value] : input.cached->counts)
            if (name != "base_symbols" && name != "paired") counts[name] += value;
        if (kept_input && !kept_input->names_evicted && !input.evicted) {
            kept_input->cached = std::make_shared<Input::Replay>();
            // Masks, debug records and references need their own final aggregate evidence.
            kept_input->cached->isolated = !input.type_selected && model.diff_configuration().masks().empty()
                && std::ranges::all_of(input.object.symbols(), [](const auto& symbol) { return symbol.source_lines.empty(); })
                && std::ranges::all_of(input.object.sections(), [](const auto& section) {
                    return section.relocations.empty() && section.storage != Storage::Metadata;
                });
        }
        const auto progress_header = [&](bool input_complete) {
            Json header{{"schema", "diffzilla.image-input-progress"},
                        {"schema_version", image_progress_schema_version},
                        {"image_report_complete", false},
                        {"input_index", input_index},
                        {"input_count", inputs.size()},
                        {"completed_inputs", (options.focus_object ? 0 : visit) + (input_complete ? 1 : 0)},
                        {"rejected_input_count", rejected_count},
                        {"locate_pending", options.locate},
                        {"project", {{"id", model.id()}, {"mapping_digest", model.mapping_digest()}}},
                        {"image", {{"sha256", image.sha256()}, {"base", image.image_base()}}},
                        {"inputs", Json::array({input_rows[input_index]})},
                        {"settings", settings},
                        {"settings_sha256", settings_sha256},
                        {"build_identity_version", 3},
                        {"build_sha256", build_sha256}};
            Json referenced = Json::array();
            std::set<std::string_view> included;
            for (std::size_t n = first_row; n < rows.size(); ++n)
                if (const auto at = rows[n].find("competition"); at != rows[n].end()) {
                    const auto& id = at->get_ref<const std::string&>();
                    if (included.insert(id).second) referenced.push_back(*group_by_id.at(id));
                }
            if (!referenced.empty()) header["competitions"] = std::move(referenced);
            if (!input_complete) {
                header["schema"] = "diffzilla.image-definition-progress";
                header["input_complete"] = false;
                header["definitions_completed"] = rows.size() - first_row;
            }
            return header;
        };
        std::size_t next_definition_update = definitions_per_step;
        const auto previous_counts = counts;
        const auto previous_paired = counts["paired"];
        const auto previous_reused = comparisons_reused, previous_computed = comparisons_computed;
        const auto previous_normalized_reused = normalizations_reused,
                   previous_normalized_computed = normalizations_computed;
        const auto symbols = input.object.symbols();
        const auto preferred_index = priority_definition && priority_definition->first == input_index
                                         ? std::optional(priority_definition->second)
                                         : std::nullopt;
        const auto inventory_definition = [&](std::size_t index) {
            const auto& symbol = symbols[index];
            if (symbol.storage_class == 2) built.insert(symbol.name);
            if (!input.unit_module.empty()) module_built[input.unit_module].insert(symbol.name);
        };
        const auto competition_for = [&](const Symbol& symbol, std::size_t index, const Pairing& pairing,
                                         bool external, bool shared) -> std::optional<std::size_t> {
            if (!shared && !pairing.reviewed && external) {
                if (const auto found = external_competition.find(symbol.name); found != external_competition.end())
                    return found->second;
            } else if (!shared && !pairing.reviewed && pairing.candidates.size() == 1) {
                if (const auto found = static_competition.find({input_index, index}); found != static_competition.end())
                    return found->second;
            }
            return {};
        };
        const ImageObjectResults::Id result_id{input.path, input.member.value_or("")};
        const auto first_coverage = coverage_samples.size(), first_link = reference_links.size();
        std::shared_ptr<const ImageObjectResult> reused, finished_result;
        ImageInputDependencies proof;
        std::string result_key;
        std::map<std::size_t, std::size_t> current_rivals;
        std::optional<ImageDependencyBuilder::Input> reads;
        const ProjectReplicaRoutes* object_routes = nullptr;
        ReplicaRouteReads replica_reads;
        bool full_replica_proof = false;
        const auto result_decision_key = input.unit_id.empty() ? key_of(input).value_or(std::string{}) : std::string{};
        proof_pairings.clear();
        // Bound temporary pairing storage for large COFF symbol tables.
        const bool remember_pairings = symbols.size() <= 8192;
        // They decide matches in this object, and a change of another object can change them.
        std::string static_evidence;
        if (!static_names.empty()) {
            std::string evidence;
            const auto add = [&](std::string_view text) { evidence.append(text) += '\0'; };
            bool owned = false;
            for (const auto& symbol : symbols) {
                const auto found = defined_static(symbol) ? static_names.find(symbol.name) : static_names.end();
                if (found == static_names.end()) continue;
                const auto& mapped = found->second;
                owned |= !mapped.modules.empty();
                const auto* place = mapped.unowned ? &unowned_place(input_index, found->first, mapped) : nullptr;
                if (place && place->state == StaticPlace::State::Here) place = nullptr;
                if (!place && mapped.modules.empty()) continue;
                add(symbol.name);
                add(mapped.owners);
                if (place) add(std::to_string(static_cast<int>(place->state)) + place->objects);
            }
            if (owned) {
                add(known_modules);
                add(input.context_ambiguous ? "ambiguous" : "");
                std::set<std::string_view> same_as; // In one order.
                for (const auto& [module, owners] : module_inputs)
                    if (std::ranges::any_of(owners, [&](auto other) { return other != input_index && inputs[other].object.sha256() == input.object.sha256(); }))
                        same_as.insert(module);
                for (const auto module : same_as) add(module);
            }
            if (!evidence.empty()) static_evidence = sha256(evidence);
        }
        const OtherStatic other_static = other_static_of(input_index);
        auto object_clock = std::chrono::steady_clock::now();
        const auto object_part = [&](std::chrono::steady_clock::duration& total) {
            const auto now = std::chrono::steady_clock::now();
            total += now - object_clock;
            object_clock = now;
        };
        if (results && input.stamp.valid && input.mask_origin && input.type_failure.empty() && input_pdb_current(input)) try {
            object_routes = replicas_for(input.unit_id);
            const auto& origin = *input.mask_origin;
            detail::Sha256 evidence;
            const auto frame = [&](const Json& value) {
                const auto bytes = Json::to_cbor(value);
                evidence.update({reinterpret_cast<const char*>(bytes.data()), bytes.size()});
            };
            frame(Json{result_context, input.path, input.member, input.member_name, input.identity,
                       input.stamp.size, input.stamp.write_time, input.object.sha256(), input.object.comparison_identity(),
                       input.unit_id, input.unit_module, key_of(input), input.pdb_sha256, input.type_selected,
                       origin.input_sha256(), origin.payload_offset(), origin.payload_size(),
                       peer_inventory_complete, preferred_index});
            if (!static_evidence.empty()) frame(static_evidence);
            if (objects_missing) frame("objects-missing");
            for (std::size_t index = 0; index < symbols.size(); ++index) {
                detail::task_checkpoint(control);
                const auto& symbol = symbols[index];
                if (!rebuilt_definition(input.object, symbol)) continue;
                auto pairing = select_pair(input, symbol);
                const auto rival = competition_for(symbol, index, pairing, symbol.storage_class == 2,
                                                    comdat_symbol(input.object, symbol));
                if (rival) current_rivals.emplace(index, *rival);
                Json candidates = Json::array(), numbered = Json::array();
                for (const auto* c : pairing.candidates)
                    candidates.push_back(Json{c->id, module_input && replicated_symbol(c->id)});
                for (const auto* c : pairing.same_name) numbered.push_back(Json{c->id, c->rva ? Json(c->rva->value) : Json()});
                frame(Json{pairing.rule, pairing.reviewed ? Json(pairing.reviewed->id) : Json(),
                           pairing.emission ? Json(pairing.emission->id) : Json(),
                           pairing.external_static_conflict, candidates, numbered,
                           rival ? Json(competition_digests[*rival]) : Json(),
                           module_input && captured_comdats.contains(symbol.name), pairing.name_refused, pairing.unproven});
                if (remember_pairings)
                    proof_pairings.emplace_back(index, std::move(pairing));
            }
            result_key = evidence.finish();
            object_part(key_time);
            if (result_changes && !result_changes->full()) {
                const auto at = previous_results->entries.find(result_id);
                if (at != previous_results->entries.end() && at->second.result->key == result_key &&
                    at->second.result->replica_digest == scoring_routes(object_routes, *at->second.result))
                    if (auto advanced_proof = at->second.proof.advance(*result_changes, control)) {
                        proof = ImageDependencyBuilder::at_input(std::move(*advanced_proof), input_index);
                        reused = at->second.result;
                        admit_result(result_id, proof, reused, at->second.bytes);
                    }
            }
            if (!reused && load_object_result) {
                ImageInputDependencies saved_proof;
                auto saved = load_object_result(result_id.first, result_id.second, result_key, saved_proof, control);
                if (saved && saved->replica_digest == scoring_routes(object_routes, *saved)) {
                    proof = ImageDependencyBuilder::at_input(std::move(saved_proof), input_index);
                    reused = std::move(saved);
                    ++objects_loaded;
                    const auto bytes = reused->bytes() + ImageDependencyBuilder::object_proof_bytes(proof) +
                        result_id.first.capacity() + result_id.second.capacity() + 256;
                    admit_result(result_id, proof, reused, bytes);
                }
            }
            object_part(load_time);
            if (!reused)
                reads.emplace(model, image, input.object, input_index, input.unit_id, options.dependency_bytes,
                              control, result_decision_key, &proof_decisions);
        } catch (const ValidationError&) {
            // Optional proof or route preparation failed. The scorer reports the current outcome.
            result_key.clear();
            proof_pairings.clear();
        }
        ImageObjectResult::Names object_names;
        std::vector<CreateModuleSymbol> module_symbols;
        std::vector<std::uint8_t> coverage_counts;
        const auto append_row = [&](Json row, std::size_t index, std::size_t coverage_from) {
            if (rows.size() >= options.max_rows) throw ExportLimitError("Image mode row limit exceeded");
            const auto& symbol = symbols[index];
            order_positions.add(row, input.object, index);
            if (row["comdat"] == true && row["symbol_id"].is_string())
                comdat_copies[row["symbol_id"].get<std::string>()].push_back({rows.size(), coverage_from, coverage_samples.size()});
            else if (symbol.function() && symbol.name.starts_with("_$E") && row["symbol_id"].is_string() &&
                     json_text_is(row["pairing_rule"], "exact") && !row.value("no_module", false) && !row.contains("ownership"))
                named_initializers.push_back({rows.size(), coverage_from, coverage_samples.size()});
            auto effective_name = row["effective_state"].get<std::string>();
            std::ranges::replace(effective_name, '-', '_');
            ++effective_counts[effective_name];
            if (canonicalize_rows) row_order.emplace_back(input_index, index);
            rows.push_back(std::move(row));
        };
        if (reused) {
            ++objects_reused;
            finished_result = reused;
            // Compact report fields are tagged CBOR byte strings.
            auto local_rows = Json::from_cbor(reused->rows, true, true, Json::cbor_tag_handler_t::store);
            std::size_t ordinal = 0, sample = 0;
            for (auto& row : local_rows) {
                detail::task_checkpoint(control);
                const auto index = row["base_symbol_index"].get<std::size_t>();
                inventory_definition(index);
                const bool is_referenced = referenced(input_index, index);
                row["referenced_in_objects"] = is_referenced;
                if (json_text_is(row["state"], "several-objects"))
                    row["competition"] = competitions.at(current_rivals.at(index)).id;
                if (reused->mask_configuration != proof_decisions.configuration_digest())
                    if (const auto at = row.find("mask_binding"); at != row.end()) {
                        auto binding = Json::parse(at->get_binary());
                        binding["configuration_digest"] = proof_decisions.configuration_digest();
                        *at = report_json::compact(binding);
                    }
                if (json_text_is(row["state"], "unpaired")) {
                    row["diagnostics"].back() = unpaired_diagnostic(is_referenced);
                    if (!row.contains("saved_pair") && symbols[index].function()) unpaired.push_back({&input, index, rows.size()});
                }
                if (row["symbol_id"].is_string()) {
                    const auto& id = row["symbol_id"].get_ref<const std::string&>();
                    paired_ids.insert(id);
                    if (row.value("no_module", false) && not_owned.insert(id).second) ++counts["not_owned"];
                }
                const auto from = coverage_samples.size();
                for (unsigned n = 0; n < reused->coverage_counts[ordinal]; ++n)
                    retain_coverage(reused->coverage[sample++]);
                ++ordinal;
                append_row(std::move(row), index, from);
            }
            for (const auto& [name, count] : reused->counts) counts[name] += count;
            for (auto link : reused->links) {
                link.input = input_index;
                reference_links.push_back(std::move(link));
            }
            if (!reused->masks.empty()) mask_registry.merge(Json::from_cbor(reused->masks));
            if (module_input) {
                module_input->captured_symbols = reused->module_symbols;
                module_input->problem = reused->module_problem;
            }
            merge_names(reused->names);
            object_part(reused_time);
        } else {
            ++objects_computed;
            std::optional<report_detail::MaskRegistry> object_masks;
            if (reads && mask_registry.configured())
                object_masks.emplace(model.diff_configuration(), model.image().sha256, options.masks);
            auto& input_masks = object_masks ? *object_masks : mask_registry;
            std::optional<NameProposal::ObjectStamp> proposal_stamp;
            std::string comparison_unit, comparison_evidence;
            if (options.comparison_cache || options.comparison_work) {
                comparison_unit = input.unit_id.empty() ? "input:" + input.path + '\0' + input.member.value_or("")
                                                        : "unit:" + input.unit_id;
                comparison_evidence = image.sha256() + ":" + input.object.comparison_identity();
                if(input.member)comparison_evidence+=":libraries:"+library_selection;
            }
            std::string normalization_unit;
            if (options.normalization_cache && input.type_failure.empty())
                normalization_unit = input.unit_id.empty() ? "input:" + sha256(Json{input.path, input.member}.dump())
                                                           : "unit:" + input.unit_id;
            ImageMaskContext mask_context;
            mask_context.unit = input.unit_id;
            input_masks.admit(control); // Includes unit/side filtering, even for an empty input.
            // An object with no unit binds its no-module pairs under its own key, so it anchors them too: those of
            // names no module owns only. The single comparison collects its anchors the same way.
            auto mask_anchors = std::make_shared<ImageMaskContext::AnchorIndex>();
            for (auto& pair : pairings.mask_anchors({input.unit_id, input.unit_module, key_of(input), input.path, input.identity}, input.object,
                                                  input_masks.enabled()))
                (*mask_anchors)[pair.target].push_back(std::move(pair));
            mask_context.anchors = std::move(mask_anchors);

            if (input.names_evicted) {
                input_rows[input_index]["scores_out_of_date"] = true;
                input_rows[input_index]["definitions_out_of_date"] = input.definition_count;
                rows.push_back({{"input", input.path}, {"member_identity", input.member ? Json(*input.member) : Json(nullptr)},
                    {"base_symbol_index", 0}, {"name", ""}, {"name_sha256", sha256("")}, {"kind", "unknown"},
                    {"symbol_id", nullptr}, {"module_id", nullptr}, {"state", "incomplete"}, {"effective_state", "incomplete"},
                    {"scores_out_of_date", true}, {"strict_percent", nullptr}, {"code_only_percent", nullptr},
                    {"effective_strict_percent", nullptr}, {"effective_code_only_percent", nullptr},
                    {"analysis_complete", false}, {"external", false}, {"comdat", false}, {"pairing_rule", nullptr},
                    {"diagnostics", Json::array({"Names and scores for " + input.path + " are out of date. Press Refresh to read it again."})}});
                if (canonicalize_rows) row_order.emplace_back(input_index, 0);
                counts["incomplete"] += input.definition_count; counts["base_symbols"] += input.definition_count;
                effective_counts["incomplete"] += input.definition_count;
            }
            for (std::size_t ordinal = 0; ordinal < symbols.size(); ++ordinal) {
                detail::task_checkpoint(control);
                const auto index = preferred_index && !ordinal                      ? *preferred_index
                                   : preferred_index && ordinal <= *preferred_index ? ordinal - 1
                                                                                    : ordinal;
                if (options.detail_definition && index != *options.detail_definition) continue;
                const auto& symbol = symbols[index];
                if (!rebuilt_definition(input.object, symbol)) continue;
                inventory_definition(index);
                if (rows.size() >= options.max_rows) throw ExportLimitError("Image mode row limit exceeded");
                ++counts["base_symbols"];
                const bool external = symbol.storage_class == 2, shared = comdat_symbol(input.object, symbol);
                const bool is_referenced = referenced(input_index, index);
                Json row{{"input", input.path},
                         {"member_identity", input.member ? Json(*input.member) : Json(nullptr)},
                         {"base_symbol_index", index},
                         {"name", symbol.name},
                         {"name_sha256", sha256(symbol.name)},
                         {"kind", symbol.function() ? "code" : "data"},
                         {"external", external},
                         {"comdat", shared},
                         {"referenced_in_objects", is_referenced},
                         {"symbol_id", nullptr},
                         {"module_id", nullptr},
                         {"diagnostics", Json::array()}};
                if (!input.member_name.empty()) row["member_name"] = input.member_name;
                if (!peer_inventory_complete) row["scores_out_of_date"] = true;
                CreateModuleSymbol module_symbol;
                std::optional<ReportRange> captured_scope;
                std::vector<ImageCoverageSample> row_coverage;
                const auto remembered = std::ranges::lower_bound(proof_pairings, index, {}, &IndexedPair::first);
                auto pairing = remembered != proof_pairings.end() && remembered->first == index
                    ? std::move(remembered->second) : select_pair(input, symbol);
                auto& candidates = pairing.candidates;
                const auto* reviewed = pairing.reviewed;
                const auto rivals = competition_for(symbol, index, pairing, external, shared);
                row["pairing_rule"] = candidates.empty() && !reviewed ? Json(nullptr) : Json(pairing.rule);
                if (reviewed) {
                    row["saved_pair"] = {{"id", reviewed->id}, {"unit", reviewed->unit}, {"target", reviewed->target}};
                    if (candidates.empty())
                        row["diagnostics"].push_back("Saved pair target is absent; refresh or remove the stale decision");
                }
                if (input.evicted && advanced && input.cached->rows.contains(index)) {
                    row = input.cached->rows.at(index);
                    row["referenced_in_objects"] = is_referenced;
                    if (const auto coverage = input.cached->coverage.find(index); coverage != input.cached->coverage.end())
                        row_coverage = coverage->second;
                    if (row.value("no_module", false) && row["symbol_id"].is_string())
                        not_owned.insert(row["symbol_id"].get<std::string>());
                    if (row["symbol_id"].is_string()) {
                        paired_ids.insert(row["symbol_id"].get<std::string>());
                    }
                    if (row.contains("captured_target_rva") && row.contains("target_bytes"))
                        captured_scope = ReportRange{row["captured_target_rva"].get<std::uint32_t>(), row["target_bytes"].get<std::uint32_t>()};
                } else if (input.evicted) {
                    row["state"] = "incomplete";
                    row["scores_out_of_date"] = true;
                    row["strict_percent"] = row["code_only_percent"] = nullptr;
                    row["diagnostics"].push_back("Scores for " + input.path + " are out of date. Press Refresh to read it again.");
                    if (candidates.size() == 1) {
                        row["symbol_id"] = candidates.front()->id;
                        paired_ids.insert(candidates.front()->id);
                        if (ownership.eligible(*candidates.front())) {
                            row["no_module"] = true;
                            row["ownership"] = {{"finding", "not-owned"}};
                            if (not_owned.insert(candidates.front()->id).second) ++counts["not_owned"];
                        }
                    }
                    ++counts["incomplete"];
                } else if (!reviewed && candidates.empty() && numbered(symbol.name)) {
                    row["state"] = "numbered";
                    row["definition_candidates"] = Json::array();
                    for (const auto* same : pairing.same_name) row["definition_candidates"].push_back(same->id);
                    ++counts["numbered"];
                    if (!pairing.same_name.empty() && pairing.same_name.front()->rva)
                        row["same_name_rva"] = pairing.same_name.front()->rva->value;
                } else if (rivals) {
                    row["state"] = "several-objects";
                    // The report lists the group's definitions once.
                    row["competition"] = competitions[*rivals].id;
                    row["candidates"] = Json::array();
                    for (const auto* c : candidates) row["candidates"].push_back(c->id);
                    row["strict_percent"] = row["code_only_percent"] = nullptr;
                    row["diagnostics"].push_back("Several objects define this name, so none of them is compared as the current one");
                    ++counts["several_objects"];
                } else if (candidates.empty()) {
                    row["state"] = "unpaired";
                    ++counts["unpaired"];
                    // The reason stands first: a saved row gets its last line again from the current references.
                    if (!pairing.name_refused.empty()) row["diagnostics"].push_back(pairing.name_refused);
                    row["diagnostics"].push_back(unpaired_diagnostic(is_referenced));
                    if (!reviewed && symbol.function() && input.type_failure.empty())
                        unpaired.push_back({&input, index, rows.size()});
                } else if (candidates.size() > 1) {
                    row["state"] = "ambiguous";
                    row["candidates"] = Json::array();
                    for (const auto* c : candidates) row["candidates"].push_back(c->id);
                    ++counts["ambiguous"];
                } else {
                    const auto& target_symbol = *candidates.front();
                    paired_ids.insert(target_symbol.id);
                    const auto module = pairings.module_of(target_symbol.contribution_id);
                    row["symbol_id"] = target_symbol.id;
                    row["module_id"] = pairing.emission ? std::string_view(input.unit_module) : std::string_view(module);
                    if (pairing.emission) {
                        row["emission_id"] = pairing.emission->id;
                        row["member_id"] = pairing.emission->member_id;
                    }
                    ++counts["paired"];
                    // A named symbol whose name no module owns: paired by name and scored, and the mapping is left as it is.
                    const bool no_module = !pairing.emission && ownership.eligible(target_symbol);
                    if (no_module) {
                        row["module_id"] = nullptr;
                        row["no_module"] = true;
                        row["ownership"] = {{"finding", "not-owned"}};
                        // A COMDAT's owner stays unset until you decide.
                        if (!input.unit_module.empty() && !shared) row["ownership"]["suggested_module"] = input.unit_module;
                        if (not_owned.insert(target_symbol.id).second) ++counts["not_owned"];
                    }
                    if (!no_module && !pairing.emission && !input.unit_module.empty() && module != input.unit_module) {
                        if (external && !shared) {
                            row["ownership"] = {{"finding", "ownership-disagreement"}, {"suggested_module", input.unit_module}};
                            ++counts["ownership_disagreements"];
                        } else {
                            row["ownership"] = {{"finding", "defined-elsewhere"}};
                            ++counts["defined_elsewhere"];
                        }
                    }
                    // Global resource refusal must not be converted into one incomplete
                    // row and then repeated for every remaining definition.
                    input_masks.admit(control);
                    const auto incomplete = [&](const ValidationError& e) {
                        row["state"] = row["effective_state"] = "incomplete";
                        row["analysis_complete"] = false;
                        row["strict_percent"] = row["code_only_percent"] = nullptr;
                        row["effective_strict_percent"] = row["effective_code_only_percent"] = nullptr;
                        row["diagnostics"].push_back(e.what());
                        row_coverage.clear();
                        row["masked"] = nullptr;
                        input_masks.unavailable(input.unit_id);
                        ++counts["incomplete"];
                    };
                    try {
                        SymbolInput target, base;
                        // Data no module owns: the data field check the comparison already ran, kept for Create module.
                        std::optional<std::vector<diffzilla::detail::DataFieldEvidence>> checked_fields;
                        std::shared_ptr<const ImageNormalizedDefinition> normalized;
                        std::string normalization_key;
                        if (!normalization_unit.empty()) {
                            Json key{1, image.sha256(), input.object.comparison_identity(), input.path, input.member,
                                     input.unit_id, input.unit_module, index, target_symbol.id,
                                     no_module ? std::string_view{} : route_digest(replicas_for(input.unit_id))};
                            if (!static_evidence.empty()) key.push_back(static_evidence);
                            if (objects_missing) key.push_back("objects-missing");
                            normalization_key = sha256(key.dump());
                            normalized = options.normalization_cache->find(normalization_unit, normalization_key, model,
                                                                           *options.normalization_epoch,
                                                                           *options.normalization_revision, control);
                        }
                        if (no_module) {
                            // The same steps the single-symbol comparison runs, so this row scores what it scores.
                            auto paired = no_module_inputs(model, image, listing, named_index(), target_symbol.id, input.object,
                                                           index, {}, control, other_static);
                            target = std::move(paired.original);
                            base = std::move(paired.yours);
                            if (module_input) checked_fields = std::move(paired.data_fields);
                            row["extent"] = std::move(paired.extent);
                            if (target.size)
                                captured_scope = ReportRange{target.address - image.image_base(), target.size};
                            row["captured_target_rva"] = target.address - image.image_base();
                            row["captured_target_bytes"] = target.size;
                            if (!input.type_failure.empty()) {
                                row["target_bytes"] = row["allocation_target_bytes"] = target.size;
                                row["base_bytes"] = row["allocation_base_bytes"] = base.size;
                                throw ValidationError(input.type_failure);
                            }
                        } else if (normalized) {
                            // This row bypassed route lookups in project_symbol_input.
                            full_replica_proof |= object_routes != nullptr;
                            const auto capture = normalized->details.find(0);
                            if (!capture)
                                throw ValidationError("Cached image normalization has no frozen inputs");
                            target = capture->target();
                            base = capture->base();
                            row["extent"] = normalized->extent;
                            if (target.size)
                                captured_scope = ReportRange{target.address - image.image_base(), target.size};
                            row["captured_target_rva"] = target.address - image.image_base();
                            row["captured_target_bytes"] = target.size;
                            if (normalized->extent == "provisional")
                                ++counts["provisional_extents"];
                            if (normalized->observed_references) {
                                row["observed_references"] = normalized->observed_references;
                                row["observed"] = Json::parse(normalized->observed_json);
                                counts["observed_references"] += normalized->observed_references;
                            }
                            ++normalizations_reused;
                        } else {
                            ++normalizations_computed;
                            full_replica_proof |= object_routes && pairing.emission;
                            target = project_symbol_input(model, image, listing,
                                                          pairing.emission ? std::string_view(pairing.emission->id) : std::string_view(target_symbol.id),
                                                          {}, control, true, pairing.emission ? std::string_view(input.unit_id) : std::string_view{},
                                                          {}, nullptr, replicas_for(input.unit_id), nullptr, nullptr, &storage,
                                                          &weak_reads, reads && !full_replica_proof ? &replica_reads : nullptr);
                            if (target.size)
                                captured_scope = ReportRange{target.address - image.image_base(), target.size};
                            row["captured_target_rva"] = target.address - image.image_base();
                            row["captured_target_bytes"] = target.size;
                            if (target.lead) row["target_linkage_rva"] = target.linkage_address() - image.image_base();
                            base = read_paired_rebuilt_symbol(input.object, index, target, control);
                            annotate_generated_symbol(base, model.toolchain(), control);
                            resolve_reference_addresses(base, model, control, reference_unit(model, target), rebuilt_defines, other_static);
                            // An original end taken from your object is no more the mapping's than one read to the next name.
                            const auto target_extent = extent_class(target.extent_source, ExtentSide::Original);
                            row["extent"] = target_extent == ExtentClass::Derived || target_extent == ExtentClass::Borrowed ? "inferred" : "mapped";
                            if (!input.type_failure.empty()) {
                                row["target_bytes"] = row["allocation_target_bytes"] = target.size;
                                row["base_bytes"] = row["allocation_base_bytes"] = base.size;
                                throw ValidationError(input.type_failure);
                            }
                            if (trim_fill(target, base, symbol.function() && target_symbol.kind == SymbolKind::Function, model.toolchain(), control)) {
                                row["extent"] = "provisional";
                                ++counts["provisional_extents"];
                            }
                            match_unnamed_data(target, base, input.object, image, model.toolchain(), control);
                            match_repeated_bases(target, base, input.object, index, &image, model.toolchain(), control);
                            if (captured_scope)
                                captured_scope->size = target.size;
                            row["captured_target_bytes"] = target.size;
                            std::vector<ObservedField> fields;
                            const auto added = observe_references(target, base, image, observed_targets, &fields);
                            Json observed = Json::array();
                            for (const auto& field : fields) {
                                if (observed.size() >= 32) break;
                                observed.push_back({{"offset", field.offset}, {"type", field.type == 6 ? "dir32" : "rel32"},
                                                    {"target_symbol_id", field.target_symbol_id}, {"target", field.target},
                                                    {"addend", field.addend}});
                            }
                            if (added) {
                                row["observed_references"] = added;
                                row["observed"] = observed;
                                counts["observed_references"] += added;
                            }
                            if (!normalization_key.empty() &&
                                options.normalization_cache->owns(model, *options.normalization_epoch,
                                                                  *options.normalization_revision)) {
                                const auto budget = options.normalization_cache->limits().unit_bytes;
                                ImageInputCharge charge{budget};
                                if (charge.add(4096) && charge.input(target) && charge.input(base)) {
                                    ImageCaptureBuilder frozen(budget, CompareOptions{});
                                    frozen.add(0, SymbolInput(target), SymbolInput(base), {});
                                    auto details = frozen.finish("diffzilla.image-normalization.v1");
                                    if (details.size() == 1) {
                                        auto normalization_proof = ImageDependencyBuilder::capture_definition(
                                            model, image, input.object, index, details, input.unit_id,
                                            options.dependency_bytes, control, &proof_decisions,
                                            input.unit_id.empty() ? object_decisions.key(input.identity,
                                                input.member ? std::optional<std::string_view>(*input.member) : std::nullopt)
                                                .value_or(std::string{}) : std::string{});
                                        auto value =
                                            std::make_shared<const ImageNormalizedDefinition>(ImageNormalizedDefinition{
                                                std::move(details), index, added, row["extent"].get<std::string>(),
                                                added ? observed.dump() : std::string{}});
                                        (void)options.normalization_cache->put(
                                            normalization_unit, normalization_key, std::move(value), std::move(normalization_proof),
                                            *options.normalization_epoch, *options.normalization_revision, control);
                                    }
                                }
                            }
                        }
                        // Rebuilt declarations establish only their own logical size.
                        // Preserve both captured allocations before projecting either side.
                        row["target_bytes"] = row["allocation_target_bytes"] = target.size;
                        row["base_bytes"] = row["allocation_base_bytes"] = base.size;
                        auto row_options = comparison;
                        if (!input.mask_origin)
                            throw ValidationError("No mask source was recorded for this image input");
                        // An object with no unit keys the masks of a no-module pair by its own key.
                        std::optional<ImageMaskContext> object_context;
                        if (no_module && input.unit_id.empty() && key_of(input)) {
                            object_context.emplace(ImageMaskContext{*key_of(input), {}, true, mask_context.anchors});
                            const auto anchors = mask_context.anchors->find(target_symbol.id);
                            if (anchors == mask_context.anchors->end() ||
                                std::ranges::none_of(anchors->second, [&](const ImageMaskPair& pair) { return pair.base_index == index; }))
                                object_context->pairs.push_back({target_symbol.id, index});
                        }
                        auto binding = bind_image_masks(row_options, model, image, input.object, index, target, base,
                                                        *input.mask_origin, object_context ? *object_context : mask_context,
                                                        options.masks, control, &proof_decisions);
                        std::optional<DataRecordPair> scopes;
                        std::optional<DataRecordComparison> scoped_storage;
                        const DataRecordComparison* scoped = nullptr;
                        std::optional<Result> ordinary;
                        std::shared_ptr<const ImageCachedComparison> cached;
                        const Result* result = nullptr;
                        auto labels = no_module || options.score_symbol ? std::nullopt
                            : code_labels.inputs(model, input.object, index, target, base, control, row_options);
                        // Create module checks its scores again against the raw expressions.
                        if (labels && module_input) {
                            ImageCachedComparison raw;
                            if (auto pair = DataRecordPair::capture(target, base, model.toolchain(), control))
                                raw.data.emplace(compare_data_record_pair(*pair, row_options, control));
                            else raw.object = compare(target, base, row_options, control);
                            const auto& original_score = raw.selected();
                            const auto& original_result = scored_result(original_score);
                            module_symbol.state = comparison_state(original_score);
                            module_symbol.complete = original_result.compared_to_end();
                            module_symbol.score = {{strict_score(original_score, false), code_only_score(original_score, false),
                                                    strict_score(original_score, true), code_only_score(original_score, true)},
                                                   original_result.compared_to_end(), original_result.extent_confirmed};
                        }
                        auto& compared_target = labels ? labels->original : target;
                        auto& compared_base = labels ? labels->rebuilt : base;
                        if (options.comparison_cache || options.comparison_work) {
                            const auto slot = input.path + '\0' + input.member.value_or("") + '\0' + std::to_string(index);
                            const auto reuse =
                                options.comparison_work
                                    ? options.comparison_work->compare(
                                          comparison_unit, slot, comparison_evidence, compared_target, compared_base, row_options, control,
                                          (preferred_index && index == *preferred_index) ||
                                              (!preferred.empty() && input.unit_id == preferred),
                                          options.comparison_epoch, options.comparison_revision)
                                    : options.comparison_cache->compare(comparison_unit, comparison_evidence, compared_target, compared_base,
                                                                        row_options, control, slot);
                            cached = reuse.value;
                            comparisons_reused += reuse.reused;
                            comparisons_computed += !reuse.reused;
                            result = &cached->selected();
                            if (cached->data) {
                                scoped = &*cached->data;
                                scopes = scoped->inputs;
                            }
                        } else {
                            note_image_comparison(input.path, input.member ? std::string_view(*input.member) : std::string_view{});
                            scopes = DataRecordPair::capture(compared_target, compared_base, model.toolchain(), control);
                            if (scopes) {
                                scoped_storage.emplace(compare_data_record_pair(*scopes, row_options, control));
                                scoped = &*scoped_storage;
                                result = scopes->record_view_available() ? &scoped->record : &scoped->allocation;
                            } else {
                                ordinary.emplace(compare(compared_target, compared_base, row_options, control));
                                result = &*ordinary;
                            }
                            ++comparisons_computed;
                        }
                        if (options.score_symbol) {
                            const auto& measured = scored_result(*result);
                            options.score_symbol(input.path, input.member ? std::string_view(*input.member) : std::string_view{}, index,
                                {{strict_score(*result, false), code_only_score(*result, false),
                                  strict_score(*result, true), code_only_score(*result, true)},
                                 measured.compared_to_end(), measured.extent_confirmed});
                            continue;
                        }
                        if (scopes) {
                            const bool logical = scopes->record_view_available();
                            result = logical ? &scoped->record : &scoped->allocation;
                            row["data_scope"] = logical ? "record" : "allocation";
                            row["data_record_scope"] =
                                data_record_comparison_json(*scoped, logical ? "record" : "allocation");
                            if (logical) {
                                row["target_bytes"] = scopes->target().comparison_size();
                                row["base_bytes"] = scopes->base().comparison_size();
                            }
                            const auto allocation_score = strict_score(scoped->allocation, false);
                            row["allocation_strict_percent"] = allocation_score ? Json(*allocation_score) : Json(nullptr);
                            row["allocation_state"] = comparison_state(scoped->allocation);
                            row["allocation_effective_strict_percent"] =
                                report_detail::score_json(strict_score(scoped->allocation, true));
                            row["allocation_effective_masked"] =
                                report_detail::masked_measures_json(scored_result(scoped->allocation).masked);
                            row["allocation_extent_confirmed"] = scored_result(scoped->allocation).extent_confirmed;
                        } else {
                            row["data_scope"] = "object";
                        }
                        if (options.capture_name_proposals && pairing.unproven.empty()) {
                            if(target.address>=image.image_base())object_names.ranges.push_back({static_cast<std::uint32_t>(target.address-image.image_base()),claimed_size(target,base,toolchain_profile(model.toolchain())),target.name});
                            if (target.name == base.name && target.address >= image.image_base())
                                object_names.protected_names.emplace(static_cast<std::uint32_t>(target.address-image.image_base()), ImageObjectResult::Names::Protected{target.name,input.path,target.name});
                            std::unordered_map<std::uint32_t, const Reference*> original_fields, rebuilt_fields;
                            for (const auto& field : target.references) original_fields.emplace(field.offset, &field);
                            for (const auto& field : base.references) rebuilt_fields.emplace(field.offset, &field);
                            for (const auto& operand : result->name_operands) {
                                const auto a=original_fields.find(operand.original_offset), b=rebuilt_fields.find(operand.base_offset);
                                if(a==original_fields.end() || b==rebuilt_fields.end())continue;
                                const auto& x=*a->second;const auto& y=*b->second;
                                // A library alias's default counts as the same name.
                                if(x.target_name.empty() || (x.target_name!=y.target_name && x.target_name!=y.link_alias_default)
                                    || x.addend!=y.addend)continue;
                                const auto address=std::int64_t(operand.original_address)-y.addend;
                                if(address>=image.image_base() && address<std::int64_t(image.image_base())+image.image_size())
                                    object_names.protected_names.emplace(static_cast<std::uint32_t>(address-image.image_base()), ImageObjectResult::Names::Protected{x.target_name,input.path,target.name});
                                if(operand.original_address>=image.image_base() && operand.original_address<std::uint64_t(image.image_base())+image.image_size())
                                    object_names.protected_names.emplace(static_cast<std::uint32_t>(operand.original_address-image.image_base()),ImageObjectResult::Names::Protected{x.target_name,input.path,target.name});
                            }
                            const auto& data_proof=scoped?scoped->allocation:*result;
                            for(const auto& field:data_proof.data_fields) {
                                if(!field.equal)continue;
                                const auto a=original_fields.find(field.offset), b=rebuilt_fields.find(field.offset);
                                if(a==original_fields.end() || b==rebuilt_fields.end())continue;
                                const auto& x=*a->second;const auto& y=*b->second;
                                if(x.target_name.empty() || (x.target_name!=y.target_name && x.target_name!=y.link_alias_default)
                                    || x.addend!=y.addend || !x.target_address)continue;
                                if(*x.target_address>=image.image_base() && *x.target_address<std::uint64_t(image.image_base())+image.image_size())
                                    object_names.protected_names.emplace(static_cast<std::uint32_t>(*x.target_address-image.image_base()),ImageObjectResult::Names::Protected{x.target_name,input.path,target.name});
                                const auto destination=std::int64_t(*x.target_address)+x.addend;
                                if(destination>=image.image_base() && destination<std::int64_t(image.image_base())+image.image_size())
                                    object_names.protected_names.emplace(static_cast<std::uint32_t>(destination-image.image_base()),ImageObjectResult::Names::Protected{x.target_name,input.path,target.name});
                            }
                            std::string withheld;
                            auto proposed = name_proposals(target, base, *result, image, row_options,&withheld);
                            for (auto& more : names_from_definition(target_symbol, image, input.object, index, toolchain_profile(model.toolchain()), control))
                                proposed.push_back(std::move(more));
                            if(!withheld.empty()) {row["name_proposals_reason"]=input.path+": "+withheld;object_names.withheld.push_back(input.path+": "+withheld);}
                            if (!proposed.empty()) {
                                if (!proposal_stamp) {
                                    const auto file = options.rebuilt_root
                                        ? *options.rebuilt_root / std::filesystem::path(std::u8string_view(
                                              reinterpret_cast<const char8_t*>(input.path.data()), input.path.size()))
                                        : *options.rebuilt_object;
                                    const auto u8 = std::filesystem::absolute(file).u8string();
                                    proposal_stamp.emplace(NameProposal::ObjectStamp{
                                        std::string(reinterpret_cast<const char*>(u8.data()), u8.size()),
                                        std::to_string(input.stamp.size), std::to_string(input.stamp.write_time)});
                                }
                                for (auto& proposal : proposed) proposal.objects.push_back(*proposal_stamp);
                                auto& keys=object_names.row_keys[input.path+'\0'+input.member.value_or("")+'\0'+std::to_string(index)];
                                for(const auto& proposal:proposed)keys.push_back(std::to_string(proposal.rva)+":"+proposal.proposed);
                                object_names.groups.push_back(std::move(proposed));
                            }
                        }
                        const auto strict = strict_score(*result, false);
                        const auto& measured = scored_result(*result);
                        row["strict_percent"] = strict ? Json(*strict) : Json(nullptr);
                        const auto code_only = code_only_score(*result, false);
                        row["code_only_percent"] = code_only ? Json(*code_only) : Json(nullptr);
                        row["raw_strict_percent"] = result->strict_percent;
                        row["raw_code_only_percent"] = result->code_only_percent;
                        row["difference_summary"] = difference_summary(*result);
                        if (measured.data_statistics) {
                            row["data_compared_bytes"] = measured.scored_data ? measured.scored_data->compared_bytes : measured.compared_bytes;
                            row["data_equal_bytes"] = measured.scored_data ? measured.scored_data->equal_bytes
                                : measured.data_statistics->equal_value_bytes + measured.data_statistics->equal_relocation_bytes + measured.data_statistics->equal_reserved_bytes;
                        }
                        row["diagnostics"] = measured.diagnostics;
                        row["annotations"] = own_annotations(measured);
                        row["padding_applied"] = result->policy != nullptr;
                        row["padding_analysis"] = padding_analysis_json(result->padding, result->policy != nullptr);
                        row["analysis_complete"] = measured.complete;
                        if (measured.unproved_static) row["unproved_static"] = true;
                        row["extent_confirmed"] = measured.extent_confirmed;
                        if (!measured.extent_settled_by.empty()) row["extent_settled_by"] = measured.extent_settled_by;
                        if (measured.repeated_base_flag_ignored) row["repeated_base_flag_ignored"] = true;
                        row["placement_matches"] = measured.placement_matches;
                        row["target_extent_source"] = static_cast<int>(scopes && scopes->record_view_available()
                                                                           ? scopes->target().comparison_source()
                                                                           : target.extent_source);
                        row["base_extent_source"] =
                            static_cast<int>(scopes && scopes->record_view_available() ? scopes->base().comparison_source()
                                                                                       : base.extent_source);
                        row["state"] = comparison_state(*result);
                        const auto effective_strict = strict_score(*result, true);
                        const auto effective_code = code_only_score(*result, true);
                        row["effective_strict_percent"] = report_detail::score_json(effective_strict);
                        row["effective_code_only_percent"] = report_detail::score_json(effective_code);
                        row["masked"] = report_detail::masked_measures_json(measured.masked);
                        std::string_view effective_state = comparison_state(*result);
                        if (measured.masked) {
                            if (!measured.complete)
                                effective_state = "incomplete";
                            else if (!effective_strict)
                                effective_state = "all-masked";
                            else if (*effective_strict < 100)
                                effective_state = "differing";
                            else if (!measured.extent_confirmed)
                                effective_state = measured.bytes_match_size_unknown ? "bytes-match" : "extent-unconfirmed";
                            else if (!measured.placement_matches)
                                effective_state = "placement-only";
                            else
                                effective_state = strict && *strict == 100 ? "matched" : "masked-match";
                        }
                        row["effective_state"] = effective_state;
                        if (captured_scope) {
                            const auto logical_size = row["target_bytes"].get<std::uint64_t>();
                            if (logical_size > captured_scope->size)
                                throw ValidationError("The symbol range extends past the allocation read from the original");
                            const bool raw_match = comparison_state(*result) == "matched";
                            const bool effective_match =
                                raw_match || (measured.complete && measured.extent_confirmed &&
                                              measured.placement_matches && effective_strict && *effective_strict == 100);
                            if (logical_size) {
                                ImageCoverageSample sample{
                                    {captured_scope->start, logical_size}, raw_match, effective_match, {}};
                                if (measured.masked)
                                    sample.exclusions = report_detail::mask_coverage(measured.masked->target_excluded,
                                                                                     captured_scope->start, {sample.range});
                                row_coverage.push_back(std::move(sample));
                            }
                            if (captured_scope->size > logical_size) {
                                ImageCoverageSample tail{
                                    {captured_scope->start + logical_size, captured_scope->size - logical_size},
                                    false,
                                    false,
                                    {}};
                                const auto& allocation = scored_result(scoped ? scoped->allocation : *result);
                                if (allocation.masked)
                                    tail.exclusions = report_detail::mask_coverage(allocation.masked->target_excluded,
                                                                                   captured_scope->start, {tail.range});
                                row_coverage.push_back(std::move(tail));
                            }
                        }
                        binding.usefulness = assess_project_masks(binding, scoped ? scoped->allocation : *result, control);
                        // Nothing reads a row's mask binding before the report is written, so it is kept as text.
                        row["mask_binding"] = report_json::compact(report_detail::mask_binding_json(binding, false, true));
                        input_masks.assess(binding, scored_result(scoped ? scoped->allocation : *result).complete);
                        SymbolInput file_coverage;
                        file_coverage.address = binding.base_file_offset.value_or(0);
                        const auto file_space = binding.base_file_offset && !binding.base.applied.empty()
                            ? sha256(Json{input.path, binding.base_input_sha256}.dump()) : std::string{};
                        try {
                            input_masks.observe(binding, true, &target,
                                                  binding.base_file_offset ? &file_coverage : nullptr, file_space);
                        } catch (const ValidationError& error) {
                            throw ExportLimitError(error.what());
                        }
                        if (scopes)
                            ++counts["data_scopes"];
                        auto count = row["state"].get<std::string>();
                        std::ranges::replace(count, '-', '_');
                        ++counts[count];
                        if (pairing.unproven.empty())
                            collect_reference_links(target, base, labels && labels->raw_code ? *labels->raw_code : *result,
                                                    input_index, index, reference_links);
                        for (const auto& link : pairing.unproven.empty() ? std::span(result->unnamed_links) : std::span(result->unnamed_links).first(0))
                            reference_links.push_back({input_index, {}, link.offset, link.address, base.name, link.base_field, index, link.section});
                        if (module_input) {
                            module_symbol.start = Rva{static_cast<std::uint32_t>(target.address - image.image_base())};
                            module_symbol.size = created_size(target, base, toolchain_profile(model.toolchain())); module_symbol.lead = target.lead; module_symbol.extent = target.extent_source;
                            module_symbol.storage = target.storage; module_symbol.fields = target.references;
                            // A function without a name can follow the initializer, and only the part that fits is the object's.
                            if (pairing.fitted && module_symbol.size > pairing.fitted && module_symbol.size <= target.bytes.size()
                                && !detail::compiler_fill(std::span(target.bytes).subspan(pairing.fitted, module_symbol.size - pairing.fitted),
                                                          module_symbol.start.value + pairing.fitted, toolchain_profile(model.toolchain()), true)) {
                                module_symbol.size = pairing.fitted;
                                std::erase_if(module_symbol.fields, [&](const auto& field) { return field.offset >= pairing.fitted; });
                            }
                            module_symbol.captured = true;
                            module_symbol.ordinary = !pairing.emission && !replicated_symbol(target_symbol.id);
                            // Data a module owns is checked here: its fields are the mapping's relocations, not this check.
                            if (!symbol.function() && target.storage != Storage::Bss)
                                module_symbol.data_fields = checked_fields ? std::move(*checked_fields)
                                    : detail::data_field_evidence(target.bytes, target.size, base, image, named_index(), control);
                            const auto keep_masks=[&](const MaskResolution& resolution,DiffMaskSide side) {
                                for(const auto& applied:resolution.applied) if(applied.decision.unit==module_input->key) {
                                    auto mask=applied.decision;mask.location=DiffMaskLocation::Symbol;mask.symbol=target.native_symbol;
                                    mask.offset=applied.span.offset;mask.size=applied.span.size;mask.side=side;
                                    module_symbol.masks.push_back(std::move(mask));
                                }
                            };
                            keep_masks(binding.target,DiffMaskSide::Target);keep_masks(binding.base,DiffMaskSide::Base);
                            for(const auto& field:base.references) if(field.type!=6 && field.type!=20)
                                module_input->problem=input.path+": "+symbol.name+" has a relocation type Create module cannot store. Review its relocations and compare again.";
                        }
                        if (reads) {
                            reads->add(target, base);
                            reads->add_data_fields(module_symbol.data_fields, image);
                        }
                        captures.add(rows.size(), std::move(compared_target), std::move(compared_base), scopes, &row_options);
                    } catch (const ExportLimitError& e) {
                        // A storage proof runs in its own budget, so its limit refuses
                        // only this definition; the report's own limits stay fatal.
                        if (!dynamic_cast<const detail::SwitchProofLimit*>(&e))
                            throw;
                        incomplete(e);
                    } catch (const ValidationError& e) {
                        incomplete(e);
                    }
                }
                if (!pairing.unproven.empty()) {
                    // The score stays: it says how far your code is from this function.
                    if (row.at("state").get_ref<const std::string&>() != "incomplete") {
                        auto before = row.at("state").get<std::string>();
                        std::ranges::replace(before, '-', '_');
                        --counts[before];
                        ++counts["incomplete"];
                    }
                    row["state"] = row["effective_state"] = "incomplete";
                    row["analysis_complete"] = false;
                    row.erase("unproved_static");
                    row["diagnostics"].push_back(pairing.unproven);
                    row_coverage.clear();
                    module_symbol.state = "incomplete";
                    module_symbol.complete = module_symbol.score.complete = false;
                }
                if (!input.type_failure.empty()) {
                    if (row.at("state").get_ref<const std::string&>() != "incomplete") {
                        --counts[row.at("state").get<std::string>()];
                        ++counts["incomplete"];
                        row["diagnostics"].push_back(input.type_failure);
                    }
                    row["state"] = "incomplete";
                    row["analysis_complete"] = false;
                    row.erase("unproved_static");
                    row["type_evidence_unavailable"] = true;
                    row["strict_percent"] = row["code_only_percent"] = nullptr;
                }
                if (!row.contains("effective_state") || !input.type_failure.empty()) {
                    row["effective_state"] = row["state"];
                    row["effective_strict_percent"] = row["effective_code_only_percent"] = nullptr;
                    input_masks.unavailable(input.unit_id);
                }
                if (!input.type_failure.empty())
                    row_coverage.clear();
                if (options.detail_definition) {
                    // Layout can settle uncertain extents. Numbered linking can withdraw a named
                    // initializer or supply a missing pair. Neither changes this direct capture. A COMDAT
                    // copy is captured like any definition: the choice of the copy that counts comes later
                    // and changes counts and coverage, not this copy's comparison.
                    if (!symbol.function() || rivals || numbered_compiler_name(symbol.name) ||
                        !row.value("extent_confirmed", false) || !row["strict_percent"].is_number() ||
                        !row["symbol_id"].is_string() || !input_pdb_current(input))
                        co_return ImageModeReport{};
                    ImageModeReport detail;
                    detail.json = Json{{"symbols", Json::array({std::move(row)})}}.dump(
                        -1, ' ', false, Json::error_handler_t::replace);
                    detail.details = captures.finish(detail.json);
                    if (!detail.details.find(0)) co_return ImageModeReport{};
                    detail.inputs.data_ = retained_snapshot;
                    detail.inventory = captured_inputs->inventory;
                    detail.comparisons_reused = comparisons_reused;
                    detail.comparisons_computed = comparisons_computed;
                    co_return detail;
                }
                if (row_coverage.empty() && captured_scope)
                    row_coverage.push_back({*captured_scope, false, false, {}});
                if (options.score_symbol) {
                    options.score_symbol(input.path, input.member ? std::string_view(*input.member) : std::string_view{},
                                         index, create_module_score(row));
                    continue;
                }
                if (kept_input && !kept_input->names_evicted && kept_input->evicted && !input.evicted && kept_input->cached->isolated) {
                    if (row.value("state", "") != row.value("effective_state", "")) kept_input->cached->isolated = false;
                    kept_input->cached->rows[index] = row;
                    kept_input->cached->coverage[index] = row_coverage;
                }
                if (module_input) {
                    module_symbol.symbol = row["symbol_id"].is_string() ? row["symbol_id"].get<std::string>() : std::string{};
                    if (!module_symbol.symbol.empty() && row.contains("saved_pair")) module_symbol.pair = row["saved_pair"].at("id").get<std::string>();
                    module_symbol.name = row.value("name", ""); module_symbol.object_name = symbol.name;
                    module_symbol.code = symbol.function(); module_symbol.comdat = shared || captured_comdats.contains(symbol.name);
                    if (module_symbol.state.empty()) {
                        module_symbol.complete = create_module_score(row).complete;
                        module_symbol.state = row.value("state", "incomplete");
                        module_symbol.score = create_module_score(row);
                    }
                    module_symbol.external = external;
                    module_symbol.definition = index;
                    module_symbols.push_back(std::move(module_symbol));
                }
                const auto coverage_from = coverage_samples.size();
                for (auto& sample : row_coverage)
                    retain_coverage(std::move(sample));
                if (reads) coverage_counts.push_back(static_cast<std::uint8_t>(coverage_samples.size() - coverage_from));
                append_row(std::move(row), index, coverage_from);
                const auto definitions = rows.size() - first_row;
                if (definitions_per_step && definitions % definitions_per_step == 0) {
                    ImageAnalysisStep boundary{input_index, inputs.size(),   visit, {}, ImageAnalysisBoundary::Definitions,
                                               definitions, analysis_context};
                    if (publish_inputs && publish_definitions && definitions >= next_definition_update) {
                        ImageDefinitionUpdate update;
                        update.input_index = input_index;
                        update.input_count = inputs.size();
                        update.row_count = definitions;
                        update.comparisons_reused = comparisons_reused - previous_reused;
                        update.comparisons_computed = comparisons_computed - previous_computed;
                        update.inputs_reused = inputs_reused;
                        if (retained_snapshot)
                            update.inputs.data_ = retained_snapshot;
                        try {
                            update.json =
                                input_update_json(progress_header(false), rows, first_row, options.update_bytes, control);
                            try { update.details = captures.snapshot(first_row, rows.size(), update.json, control); }
                            catch (const ValidationError&) { update.details = {}; }
                        } catch (const ValidationError& error) {
                            update.json.clear();
                            update.details = {};
                            update.problem = error.what();
                            publish_definitions = false;
                        }
                        boundary.definition.emplace(std::move(update));
                        // At most twice the final input's rows are serialized in
                        // successful prefixes; no per-definition quadratic copying.
                        next_definition_update = definitions * 2;
                    }
                    co_yield std::move(boundary);
                    analysis_checkpoint(options, control);
                }
            }
            if (module_input)
                module_input->captured_symbols = std::make_shared<std::vector<CreateModuleSymbol>>(std::move(module_symbols));
            Json mask_contribution;
            if (object_masks) {
                mask_contribution = object_masks->contribution();
                mask_registry.merge(mask_contribution);
            }
            if (reads)
                proof = reads->finish(counts["paired"] - previous_paired, rows.size() - first_row, true);
            if (proof.known()) {
                auto result = std::make_shared<ImageObjectResult>();
                result->key = std::move(result_key);
                result->mask_configuration = proof_decisions.configuration_digest();
                result->full_replica_proof = full_replica_proof;
                if (!full_replica_proof)
                    result->replica_reads.assign(replica_reads.begin(), replica_reads.end());
                result->replica_digest = scoring_routes(object_routes, *result);
                Json local_rows = Json::array();
                for (std::size_t n = first_row; n < rows.size(); ++n) {
                    auto row = rows[n];
                    row.erase("referenced_in_objects");
                    row.erase("competition");
                    row.erase("position_in_original");
                    row.erase("position_in_object");
                    local_rows.push_back(std::move(row));
                }
                result->rows = Json::to_cbor(local_rows);
                if (object_masks) result->masks = Json::to_cbor(mask_contribution);
                result->coverage_counts = std::move(coverage_counts);
                result->coverage.assign(coverage_samples.begin() + first_coverage, coverage_samples.end());
                result->links.assign(reference_links.begin() + first_link, reference_links.end());
                for (const auto& [name, count] : counts) {
                    const auto at = previous_counts.find(name);
                    if (name != "not_owned" && (at == previous_counts.end() || count != at->second))
                        result->counts[name] = count - (at == previous_counts.end() ? 0 : at->second);
                }
                if (module_input) {
                    result->module_symbols = module_input->captured_symbols;
                    result->module_problem = module_input->problem;
                }
                result->names = object_names;
                const auto bytes = result->bytes() + ImageDependencyBuilder::object_proof_bytes(proof) + result_id.first.capacity() +
                                   result_id.second.capacity() + 256;
                finished_result = result;
                admit_result(result_id, proof, std::move(result), bytes);
            }
            merge_names(std::move(object_names));
        }
        if (kept_input && !kept_input->names_evicted && kept_input->evicted && !input.evicted && kept_input->cached->isolated) {
            for (const auto& [name, value] : counts) {
                const auto at = previous_counts.find(name);
                kept_input->cached->counts[name] = value - (at == previous_counts.end() ? 0 : at->second);
            }
            try {
            const auto details = captures.snapshot(first_row, rows.size(), "image-eviction-proof", control);
            const auto own_key = input.unit_id.empty() ? object_decisions.key(input.identity,
                input.member ? std::optional<std::string_view>(*input.member) : std::nullopt).value_or(std::string{}) : std::string{};
            kept_input->cached_proof = ImageDependencyBuilder::capture(model, image, input.object, details,
                counts["paired"] - previous_paired, rows.size() - first_row, input_index, input.unit_id,
                std::clamp(options.dependency_bytes, std::size_t{4096}, std::size_t{32 * 1024 * 1024}), control, own_key, &proof_decisions);
            } catch (const ValidationError&) { kept_input->cached_proof = {}; }
        }
        ImageAnalysisStep step{
            input_index,     inputs.size(), visit + 1, {}, ImageAnalysisBoundary::Input, rows.size() - first_row,
            analysis_context};
        if (publish_inputs) {
            const auto header = progress_header(true);
            ImageInputUpdate update;
            update.stamp = input.stamp;
            update.content_sha256 = input.object.sha256();
            if (options.discover_type_servers && !input.type_selected && !input.type_failure.empty())
                update.type_discovery.reset();
            else
                update.type_discovery = input.type_discovery;
            Json names = Json::array();
            std::unordered_set<std::size_t> referenced_names;
            for(const auto& section:input.object.sections())for(const auto& field:section.relocations)
                referenced_names.insert(field.target);
            for (std::size_t n = 0; n < input.object.symbols().size(); ++n) {
                const auto& symbol = input.object.symbols()[n];
                if (rebuilt_definition(input.object, symbol) || symbol.location == Location::Undefined)
                    names.push_back({{"name", symbol.name}, {"name_hex", image_store_encode_bytes(symbol.name)},
                                     {"index", n}, {"defined", rebuilt_definition(input.object, symbol)}, {"referenced",referenced_names.contains(n)},
                                     {"comdat", comdat_symbol(input.object, symbol)}, {"external", symbol.storage_class == 2}});
            }
            update.defined_names = names.dump(-1, ' ', false, Json::error_handler_t::replace);
            try {
                update.json = input_update_json(header, rows, first_row, options.update_bytes, control);
                try { update.details = captures.snapshot(first_row, rows.size(), update.json, control); }
                catch (const ValidationError&) { update.details = {}; }
                if (options.dependency_proofs && proof.known()) {
                    update.dependencies = proof;
                } else if (options.dependency_proofs && !input.evicted) {
                    // An input with no unit: its own key's decisions apply once no module owns their names.
                    const auto own_key =
                        input.unit_id.empty()
                            ? object_decisions
                                  .key(input.identity, input.member ? std::optional<std::string_view>(*input.member) : std::nullopt)
                                  .value_or(std::string{})
                            : std::string{};
                    update.dependencies = ImageDependencyBuilder::capture(
                        model, image, input.object, update.details, counts["paired"] - previous_paired,
                        rows.size() - first_row, input_index, input.unit_id, options.dependency_bytes, control, own_key, &proof_decisions);
                }
            } catch (const ValidationError& error) {
                // Optional presentation limits cannot narrow complete comparison.
                update.json.clear();
                update.details = {};
                update.problem = error.what();
            }
            if (retain_report_dependencies) {
                const auto bytes = update.dependencies.retained_bytes();
                if (!update.dependencies.known() || bytes > options.dependency_bytes - report_dependency_bytes) {
                    retain_report_dependencies = false;
                    report_dependencies.clear();
                } else {
                    report_dependency_bytes += bytes;
                    report_dependencies[input_index] = update.dependencies;
                }
            }
            if (retained_snapshot)
                update.inputs.data_ = retained_snapshot;
            update.input_index = input_index;
            update.input_count = inputs.size();
            update.completed_inputs = options.focus_object ? 1 : visit + 1;
            update.row_count = rows.size() - first_row;
            update.inputs_reused = inputs_reused;
            update.object_result_reused = bool(reused);
            if (finished_result && proof.known()) {
                update.object_result = std::move(finished_result);
                update.object_result_proof = proof;
            }
            update.comparisons_reused = comparisons_reused - previous_reused;
            update.comparisons_computed = comparisons_computed - previous_computed;
            update.normalizations_reused = normalizations_reused - previous_normalized_reused;
            update.normalizations_computed = normalizations_computed - previous_normalized_computed;
            step.input.emplace(std::move(update));
        }
        co_yield std::move(step);
        analysis_checkpoint(options, control);
    }
    auto finish_start = options.finish_part ? std::chrono::steady_clock::now() : std::chrono::steady_clock::time_point{};
    const auto finish_part = [&](std::string_view part, std::size_t native_rows, std::size_t json_bytes = 0) {
        if (!options.finish_part) return;
        options.finish_part(part, std::chrono::steady_clock::now() - finish_start, native_rows, json_bytes);
        finish_start = std::chrono::steady_clock::now();
    };
    if (options.finish_part) {
        options.finish_part("detail edit result keys", key_time, 0, 0);
        options.finish_part("detail edit result reuse and loads", load_time, 0, 0);
        options.finish_part("detail edit reused rows", reused_time, 0, 0);
    }
    finish_part("edit run", rows.size());
    previous_results.reset();
    replica_scoring.clear();
    if (options.score_symbol || options.detail_definition)
        co_return ImageModeReport{};
    detail::task_progress(control,"image-definitions-compared",rows.size(),rows.size());
    if (canonicalize_rows) {
        std::vector<std::size_t> new_to_old(rows.size()), old_to_new(rows.size());
        std::iota(new_to_old.begin(), new_to_old.end(), 0);
        std::ranges::sort(new_to_old, [&](auto a, auto b) { return row_order[a] < row_order[b]; });
        try { captures.reorder(new_to_old); }
        catch (const ValidationError&) { captures.discard(); }
        Json canonical_rows = Json::array();
        canonical_rows.get_ref<Json::array_t&>().reserve(rows.size());
        for (std::size_t n = 0; n < new_to_old.size(); ++n) {
            detail::task_checkpoint(control);
            old_to_new[new_to_old[n]] = n;
            canonical_rows.push_back(std::move(rows[new_to_old[n]]));
        }
        rows = std::move(canonical_rows);
        for (auto& candidate : unpaired)
            candidate.row = old_to_new[candidate.row];
        for (auto& [id, copies] : comdat_copies)
            for (auto& copy : copies) copy.row = old_to_new[copy.row];
        for (auto& named : named_initializers) named.row = old_to_new[named.row];
        std::ranges::sort(unpaired, {}, &Unpaired::row);
    }
    // A row names its input by path, and by member for an archive's objects.
    std::map<std::pair<std::string_view, std::string_view>, std::size_t> input_of;
    for (std::size_t n = 0; n < inputs.size(); ++n)
        input_of.emplace(std::pair{std::string_view(inputs[n].path), inputs[n].member ? std::string_view(*inputs[n].member) : std::string_view{}}, n);
    const auto row_input = [&](const Json& row) -> std::optional<std::size_t> {
        const auto& member = row["member_identity"];
        const auto found = input_of.find({std::string_view(row["input"].get_ref<const std::string&>()),
                                          member.is_string() ? std::string_view(member.get_ref<const std::string&>()) : std::string_view{}});
        return found == input_of.end() ? std::nullopt : std::optional(found->second);
    };
    finish_part("ordering", rows.size());
    // Parts that read only the mapping and the image come from the shared store when its entry is for these rows.
    ProjectFinishCache::Entry finish_previous, finish_entry;
    finish_entry.key = finish_key;
    finish_entry.source = mapping_source;
    if (options.finish_cache && mapping_source.valid) {
        const std::lock_guard lock(options.finish_cache->mutex);
        if (options.finish_cache->entry.key == finish_key && options.finish_cache->entry.source.matches(model))
            finish_previous = options.finish_cache->entry;
    }
    std::shared_ptr<const NumberedLinkContext> numbered_context;
    // Numbered data: what's paired says where it is, and then all of it can be compared.
    Json numbered_labels = Json::array();
    Json numbered_summary = Json::object();
    {
        const auto absent = ImageInputSnapshotData::empty_object();
        std::vector<LinkInput> link_inputs;
        for (std::size_t n = 0; n < inputs.size(); ++n) {
            const auto& input = inputs[n];
            link_inputs.push_back({input.evicted || !selected_input(input) ? &absent : &input.object,
                                   input.path, input.unit_id, input.unit_module, other_static_of(n)});
        }
        std::vector<LinkRow> link_rows;
        std::map<std::pair<std::size_t, std::string_view>, std::size_t> row_of_name;
        if (finish_previous.numbered) {
            numbered_context = finish_previous.numbered;
            ++finish_numbered_reused;
        } else {
            // This run's name ownership is passed to each pass, so the stored context does not retain it.
            auto fresh_context = std::make_shared<NumberedLinkContext>(numbered_link_context(model, control, name_ownership));
            fresh_context->ownership.reset();
            numbered_context = std::move(fresh_context);
            ++finish_numbered_computed;
        }
        finish_entry.numbered = numbered_context;
        // The slots this run's policies omit. The stored context's own set stays empty.
        std::set<StableId, std::less<>> numbered_omitted_slots;
        try {
            if (const auto* routes = replicas())
                for (const auto& o : replica_omissions(*routes, model))
                    if (o.reference && !kept_group(o)) numbered_omitted_slots.insert(o.entity);
        } catch (const ValidationError&) {
        }
        std::vector<NumberedOutcome> outcomes;
        std::vector<ReferenceLink> owned_links;
        const auto solve = [&] {
            link_rows.clear();
            row_of_name.clear(); // A refused row's name is a new string.
            for (std::size_t n = 0; n < rows.size(); ++n) {
                detail::task_checkpoint(control);
                const auto& row = rows[n];
                const auto input = row_input(row);
                if (!input || inputs[*input].evicted) continue;
                const auto& name = row["name"].get_ref<const std::string&>();
                row_of_name.emplace(std::pair{*input, std::string_view(name)}, n);
                const auto state = row["state"].get<std::string>();
                const bool pooled = state == "unpaired" && name.starts_with("??_C@");
                // A row paired by name says where its rebuilt symbol stands, so a link to that name is proved there; a
                // static name several modules define can't say it any other way.
                const bool paired = state != "numbered" && !pooled && row.contains("captured_target_rva") &&
                                    row.contains("base_symbol_index") && row["base_symbol_index"].is_number_unsigned();
                if (state != "numbered" && !pooled && !paired) continue;
                link_rows.push_back({*input, row["base_symbol_index"].get<std::size_t>(), n, paired,
                                     paired ? std::optional(row["captured_target_rva"].get<std::uint32_t>()) : std::nullopt});
            }
            outcomes = link_numbered_definitions(model, image, *numbered_context, link_inputs, link_rows, reference_links,
                                                 comparison, ownership, control, &numbered_omitted_slots);
            // Owned names keep the link evidence available before unowned rows were compared.
            // Unowned rows still read all accepted pairs for their own results.
            owned_links.clear();
            if (std::ranges::any_of(link_rows, [&](const LinkRow& row) { return rows[row.row].value("no_module", false); })) {
                std::vector<LinkRow> owned_rows;
                std::set<std::pair<std::size_t, std::size_t>> owned_definitions;
                for (const auto& row : link_rows)
                    if (!rows[row.row].value("no_module", false)) {
                        owned_rows.push_back(row);
                        owned_definitions.emplace(row.input, row.symbol);
                    }
                for (const auto& link : reference_links)
                    if (owned_definitions.contains({link.input, link.source_symbol})) owned_links.push_back(link);
                auto prior = link_numbered_definitions(model, image, *numbered_context, link_inputs, owned_rows, owned_links,
                                                       comparison, ownership, control, &numbered_omitted_slots);
                std::vector<std::size_t> no_module_rows;
                for (std::size_t n = 0; n < rows.size(); ++n)
                    if (rows[n].value("no_module", false)) no_module_rows.push_back(n);
                outcomes = combine_numbered_outcomes(std::move(outcomes), std::move(prior), no_module_rows);
            } else owned_links = reference_links;
        };
        solve();
        // An `_$E` paired by its exact name gives the name up where links say otherwise: they put that rebuilt
        // initializer at another address, or another rebuilt initializer at this one (Model B, B45 and B50). The row
        // becomes a numbered one, and links pair it in the next pass. Each pass refuses one name at least.
        std::vector<bool> refused(named_initializers.size());
        for (bool again = !named_initializers.empty(); again;) {
            again = false;
            std::map<std::size_t, const NumberedOutcome*> outcome_of_row;
            std::map<std::pair<std::size_t, std::uint32_t>, std::size_t> linked_here; // An initializer links put there.
            for (const auto& outcome : outcomes) {
                if (outcome.row) outcome_of_row.emplace(*outcome.row, &outcome);
                if (outcome.paired || outcome.state == "conflict" || !outcome.row) continue;
                const auto& row = rows[*outcome.row];
                if (outcome.name.starts_with("_$E") && row.value("kind", std::string{}) == "code")
                    linked_here.try_emplace({outcome.input, outcome.rva}, *outcome.row);
            }
            std::set<std::pair<std::size_t, std::size_t>> dropped_sources; // Input and symbol of a refused row.
            for (std::size_t k = 0; k < named_initializers.size(); ++k) {
                detail::task_checkpoint(control);
                if (refused[k]) continue;
                const auto& named = named_initializers[k];
                auto& row = rows[named.row];
                const auto input = row_input(row);
                if (!input || inputs[*input].evicted || !json_text_is(row["pairing_rule"], "exact") ||
                    !row.contains("captured_target_rva") || !row["symbol_id"].is_string())
                    continue;
                const auto rva = row["captured_target_rva"].get<std::uint32_t>();
                Json reason;
                if (const auto found = outcome_of_row.find(named.row);
                    found != outcome_of_row.end() && found->second->paired && found->second->state != "conflict" &&
                    found->second->addresses.size() == 1 && found->second->addresses.front().rva != rva)
                    reason = {{"linked_rva", found->second->addresses.front().rva}};
                else if (const auto there = linked_here.find({*input, rva}); there != linked_here.end() && there->second != named.row)
                    reason = {{"linked_here", rows[there->second]["name"]}};
                if (reason.is_null()) continue;
                refused[k] = again = true;
                const auto symbol_id = row["symbol_id"].get<std::string>();
                const auto index = row["base_symbol_index"].get<std::size_t>();
                dropped_sources.emplace(*input, index);
                for (const char* field : {"state", "effective_state"}) {
                    auto name = row.value(field, std::string("incomplete"));
                    std::ranges::replace(name, '-', '_');
                    --(field == std::string_view("state") ? counts : effective_counts)[name];
                }
                --counts["paired"];
                ++counts["numbered"];
                ++effective_counts["numbered"];
                paired_ids.erase(symbol_id);
                for (auto n = named.from; n < named.to; ++n) withdrawn_coverage.push_back(n);
                captures.remove(named.row);
                if (module_capture && *input < module_capture->objects.size()) {
                    auto& object = module_capture->objects[*input];
                    auto updated = std::make_shared<std::vector<CreateModuleSymbol>>(object.symbols().begin(), object.symbols().end());
                    for (auto& symbol : *updated)
                        if (symbol.definition == index) {
                            symbol.symbol.clear();
                            symbol.pair.clear();
                            symbol.state = "numbered";
                            symbol.complete = false;
                        }
                    object.captured_symbols = std::move(updated);
                }
                reason["symbol_id"] = symbol_id;
                reason["rva"] = rva;
                Json fresh = Json::object();
                for (const char* field : {"input", "member_identity", "base_symbol_index", "name", "name_sha256", "kind",
                                          "external", "comdat", "referenced_in_objects", "member_name", "scores_out_of_date"})
                    if (const auto value = row.find(field); value != row.end()) fresh[field] = *value;
                fresh["symbol_id"] = fresh["module_id"] = fresh["pairing_rule"] = nullptr;
                fresh["state"] = fresh["effective_state"] = "numbered";
                fresh["effective_strict_percent"] = fresh["effective_code_only_percent"] = nullptr;
                fresh["definition_candidates"] = Json::array({symbol_id});
                fresh["same_name_rva"] = rva;
                fresh["name_refused"] = std::move(reason);
                fresh["diagnostics"] = Json::array(
                    {"Links put this compiler-numbered name elsewhere, so the name does not pair it"});
                row = std::move(fresh);
            }
            if (!again) break;
            // What the refused comparison read is no evidence now.
            std::erase_if(reference_links, [&](const ReferenceLink& link) {
                return dropped_sources.contains({link.input, link.source_symbol});
            });
            solve();
        }
        std::map<std::uint32_t, std::vector<std::string>> rows_at, owned_rows_at;
        for (const auto& row : rows)
            if (row.contains("captured_target_rva")) {
                const auto rva = row["captured_target_rva"].get<std::uint32_t>();
                rows_at[rva].push_back(row["name"].get<std::string>());
                if (!row.value("no_module", false)) owned_rows_at[rva].push_back(row["name"].get<std::string>());
            }
        std::map<std::string, std::uint64_t> tally;
        const auto first_at = [](const std::optional<std::uint32_t>& value) { return value ? Json(*value) : Json(nullptr); };
        for (auto& outcome : outcomes) {
            detail::task_checkpoint(control);
            Json addresses = Json::array();
            for (const auto& address : outcome.addresses) {
                Json sources = Json::array();
                for (const auto& source : address.sources) sources.push_back({{"name", source.name}, {"offset", source.offset}});
                addresses.push_back({{"rva", address.rva}, {"sources", std::move(sources)}});
            }
            if (outcome.paired) {
                // A link that disagrees with a name is only reported: the name keeps its comparison.
                const auto rva = rows[*outcome.row]["captured_target_rva"].get<std::uint32_t>();
                if (outcome.addresses.size() != 1 || outcome.addresses.front().rva != rva)
                    rows[*outcome.row]["linked_elsewhere"] = std::move(addresses);
                continue;
            }
            auto state_name = outcome.state;
            std::ranges::replace(state_name, '-', '_');
            if (!outcome.row) {
                // A label has no row of its own, so it shows under what referred to it.
                ++tally["labels"];
                if (outcome.state == "differing" || outcome.state == "conflict") ++tally["labels_differing"];
                Json label{{"name", outcome.name}, {"base_symbol_index", outcome.symbol},
                           {"input", inputs[outcome.input].path},
                           {"state", outcome.state},
                           {"rva", outcome.rva},
                           {"first_difference", first_at(outcome.first_difference)},
                           {"addresses", addresses}};
                label["member_identity"] = inputs[outcome.input].member ? Json(*inputs[outcome.input].member) : Json(nullptr);
                label["strict_percent"] = outcome.result ? report_detail::score_json(strict_score(*outcome.result, false)) : Json(nullptr);
                label["analysis_complete"] = outcome.result && scored_result(*outcome.result).complete;
                label["extent_confirmed"] = outcome.result && scored_result(*outcome.result).extent_confirmed;
                std::set<std::size_t> holders;
                for (const auto& address : outcome.addresses)
                    for (const auto& source : address.sources)
                        if (const auto holder = row_of_name.find({outcome.input, std::string_view(source.name)}); holder != row_of_name.end())
                            holders.insert(holder->second);
                for (const auto holder : holders) {
                    auto& held = rows[holder]["linked_labels"];
                    if (!held.is_array()) held = Json::array();
                    if (held.size() < 16) held.push_back(label);
                }
                numbered_labels.push_back(std::move(label));
                continue;
            }
            auto& row = rows[*outcome.row];
            auto before = row["state"].get<std::string>();
            std::ranges::replace(before, '-', '_');
            --counts[before];
            --effective_counts[before];
            ++counts[state_name];
            ++effective_counts[state_name];
            ++tally[state_name];
            Json linked{{"references", outcome.references}, {"addresses", std::move(addresses)}};
            if (outcome.first_difference) linked["first_difference"] = *outcome.first_difference;
            if (outcome.own_link_fields) linked["own_link_fields"] = outcome.own_link_fields;
            if (outcome.same_name_rva) linked["same_name_rva"] = *outcome.same_name_rva;
            if (outcome.past_contribution) linked["past_contribution"] = true;
            if (outcome.unmapped) linked["unmapped"] = true;
            auto shared = outcome.shared_with;
            const auto& neighbours = outcome.no_module ? rows_at : owned_rows_at;
            if (const auto others = neighbours.find(outcome.rva); others != neighbours.end() && outcome.state != "conflict")
                for (const auto& other : others->second)
                    if (other != outcome.name && std::ranges::find(shared, other) == shared.end()) shared.push_back(other);
            if (!shared.empty()) linked["shared_with"] = shared;
            row["pairing_rule"] = "link";
            row["state"] = row["effective_state"] = outcome.state;
            row["count_symbol"] = true;
            row["captured_target_rva"] = outcome.rva;
            row["captured_target_bytes"] = row["target_bytes"] = row["allocation_target_bytes"] = outcome.target ? outcome.target->size : outcome.size;
            row["base_bytes"] = row["allocation_base_bytes"] = outcome.size;
            if (!inputs[outcome.input].unit_module.empty()) row["module_id"] = inputs[outcome.input].unit_module;
            if (!outcome.symbol_id.empty()) {
                row["symbol_id"] = outcome.symbol_id;
                paired_ids.insert(outcome.symbol_id);
            }
            if (outcome.result) {
                const auto& result = *outcome.result;
                const auto& measured = scored_result(result);
                const auto strict = strict_score(result, false);
                const auto code = code_only_score(result, false);
                row["strict_percent"] = row["effective_strict_percent"] = report_detail::score_json(strict);
                row["code_only_percent"] = row["effective_code_only_percent"] = report_detail::score_json(code);
                row["raw_strict_percent"] = result.strict_percent;
                row["raw_code_only_percent"] = result.code_only_percent;
                row["analysis_complete"] = measured.complete;
                if (measured.unproved_static) row["unproved_static"] = true;
                // The original's size here is your object's unless the original records it or ends there itself.
                row["extent_confirmed"] = measured.extent_confirmed;
                if (!measured.extent_settled_by.empty()) row["extent_settled_by"] = measured.extent_settled_by;
                row["placement_matches"] = true;
                row["data_scope"] = "object";
                row["diagnostics"] = measured.diagnostics;
                row["annotations"] = own_annotations(measured);
                row["target_extent_source"] = static_cast<int>(outcome.target->extent_source);
                row["base_extent_source"] = static_cast<int>(outcome.base->extent_source);
                const bool same = strict && *strict == 100 && measured.complete && measured.extent_confirmed;
                // Where no module owns the names there, the original's side covers the original's size, which can be
                // recorded and differ from yours. Elsewhere it covers your object's, as before.
                if (const auto covered = outcome.no_module ? outcome.target->size : outcome.size)
                    retain_coverage({{outcome.rva, covered}, same, same, {}});
                // A function reads only the bytes its instructions use, so it can stand at 100% beside this.
                if (outcome.state == "differing")
                    for (const auto& link : outcome.no_module ? reference_links : owned_links)
                        if (link.input == outcome.input && link.target == outcome.name)
                            if (const auto holder = row_of_name.find({outcome.input, std::string_view(link.source)}); holder != row_of_name.end())
                                if (const auto& score = rows[holder->second]["strict_percent"]; score.is_number() && score.get<double>() == 100) {
                                    linked["sources_read_equal"] = true;
                                    break;
                                }
                captures.add(*outcome.row, std::move(*outcome.target), std::move(*outcome.base), std::nullopt, &outcome.options);
            }
            row["linked"] = std::move(linked);
        }
        tally["not_checked"] = counts["numbered"];
        if (const auto stubs = tally.find("labels_differing"); stubs != tally.end()) counts["labels_differing"] = stubs->second;
        numbered_summary = tally;
    }
    // A function matches by the contents of the constants it uses. Functions of one object that disagree on where a constant
    // is, or on the order of two, show that not all of them can be right.
    {
        std::map<std::size_t, std::map<std::size_t, std::vector<UnnamedMatch>>> constants; // By input and definition.
        for (const auto& link : reference_links)
            if (link.unnamed_section)
                constants[link.input][link.source_symbol].push_back(
                    {link.offset, *link.unnamed_section, static_cast<std::uint32_t>(link.addend), 0, link.address, false});
        if (!constants.empty()) {
            // Masks can match a row that differs without them.
            const auto complete_score = [](const Json& row, const char* field) {
                const auto score = row.find(field);
                return score != row.end() && score->is_number() && score->get<double>() == 100;
            };
            std::map<std::pair<std::size_t, std::size_t>, std::size_t> row_of;
            for (std::size_t n = 0; n < rows.size(); ++n)
                if (complete_score(rows[n], "strict_percent") || complete_score(rows[n], "effective_strict_percent"))
                    if (const auto input = row_input(rows[n])) row_of.emplace(std::pair{*input, rows[n]["base_symbol_index"].get<std::size_t>()}, n);
            for (const auto& [input, definitions] : constants) {
                detail::task_checkpoint(control);
                std::vector<UnnamedMatch> matched;
                for (const auto& [definition, links] : definitions)
                    if (row_of.contains({input, definition})) matched.insert(matched.end(), links.begin(), links.end());
                const auto disordered = disordered_items(std::move(matched));
                if (disordered.empty()) continue;
                for (const auto& [definition, links] : definitions) {
                    const auto at = row_of.find({input, definition});
                    const auto wrong = std::ranges::find_if(links, [&](const auto& link) { return disordered.contains({link.section, link.offset}); });
                    if (at == row_of.end() || wrong == links.end()) continue;
                    auto& row = rows[at->second];
                    for (auto [field, tally] : {std::pair{"state", &counts}, std::pair{"effective_state", &effective_counts}}) {
                        auto name = row[field].get<std::string>();
                        std::ranges::replace(name, '-', '_');
                        --(*tally)[name];
                        ++(*tally)["incomplete"];
                        row[field] = "incomplete";
                    }
                    row["analysis_complete"] = false;
                    row.erase("unproved_static");
                    row["strict_percent"] = row["code_only_percent"] = row["effective_strict_percent"] = row["effective_code_only_percent"] = nullptr;
                    row["diagnostics"].push_back("Functions of this object disagree on where the constant at " +
                        inputs[input].object.sections()[wrong->section].name + "+" + std::format("0x{:x}", wrong->offset) +
                        " is in the original, or on the order of two constants, so equal contents do not prove this match");
                    const auto start = row["captured_target_rva"].get<std::uint64_t>();
                    for (auto& sample : coverage_samples)
                        if (sample.range.start >= start && sample.range.start < start + row["captured_target_bytes"].get<std::uint64_t>())
                            sample.unmasked_matching = sample.effective_matching = false;
                }
            }
        }
    }
    finish_part("numbered", rows.size());
    // Layout: the next thing in the original settles a size the row only guessed, and shows what doesn't fit.
    Json layout_findings = Json::array();
    {
        std::vector<LayoutStart> starts;
        for (const auto& s : model.symbols()) {
            detail::task_checkpoint(control);
            // Labels and tables inside code are parts of a function.
            if (!s.rva || (s.kind != SymbolKind::Function && code_contributions.contains(s.contribution_id))) continue;
            starts.push_back({s.rva->value, s.id, s.name});
        }
        std::ranges::stable_sort(starts, {}, &LayoutStart::rva);
        const auto stated_source = [](int source) {
            const auto value = static_cast<ExtentSource>(source);
            return stated_extent(value) && value != ExtentSource::Mapping;
        };
        std::vector<LayoutRow> layout_rows;
        std::vector<std::size_t> layout_indices;
        for (std::size_t n = 0; n < rows.size(); ++n) {
            const auto& row = rows[n];
            // A link compares exactly the definition's bytes, so it has no guessed end to settle. It still places the
            // row before it: its section's alignment and its place in your object say where that row should end.
            const bool linked = row.contains("linked");
            if (!row.contains("captured_target_rva") || !row["symbol_id"].is_string() || (!linked && !row.contains("target_extent_source"))) continue;
            const auto found = row_input(row);
            if (!found) continue;
            LayoutRow layout;
            layout.rva = row["captured_target_rva"].get<std::uint32_t>();
            layout.size = row["target_bytes"].get<std::uint32_t>();
            layout.base_size = row["base_bytes"].get<std::uint32_t>();
            layout.code = json_text_is(row["kind"], "code");
            layout.neighbour_only = linked;
            layout.confirmed = row.value("extent_confirmed", false);
            layout.stated = !linked && (stated_source(row["target_extent_source"].get<int>()) || stated_source(row["base_extent_source"].get<int>()));
            layout.symbol_id = row["symbol_id"].get_ref<const std::string&>();
            layout.owned_name = !row.contains("no_module");
            layout.input = inputs[*found].path;
            const auto index = row["base_symbol_index"].get<std::size_t>();
            const auto& object = inputs[*found].object;
            if (index < object.symbols().size()) {
                const auto& symbol = object.symbols()[index];
                layout.section = symbol.section;
                layout.value = symbol.value;
                if (symbol.section && *symbol.section < object.sections().size()) {
                    const auto& section = object.sections()[*symbol.section];
                    layout.alignment = section.alignment;
                    layout.bss = section.storage == Storage::Bss;
                }
            }
            layout_rows.push_back(layout);
            layout_indices.push_back(n);
        }
        std::unordered_map<std::string_view, const std::decay_t<decltype(*model.symbols().begin())>*> symbol_of;
        for (const auto& s : model.symbols()) symbol_of.emplace(s.id, &s);
        const auto outcomes = image_layout_check(image, layout_rows, starts, [&](const LayoutStart& start) {
            const auto symbol = symbol_of.find(start.id);
            return symbol != symbol_of.end() && project_definition_view_owner(model, image, *symbol->second, control, &storage).has_value();
        }, model.toolchain());
        std::unordered_map<std::uint32_t, std::vector<ImageCoverageSample*>> samples_at;
        for (auto& sample : coverage_samples) samples_at[static_cast<std::uint32_t>(sample.range.start)].push_back(&sample);
        const auto confirm_size = [&](Json& row, std::uint32_t rva, std::uint32_t size, const char* by) {
            row["extent_confirmed"] = true;
            row["extent_settled_by_layout"] = true;
            row["extent_settled_by"] = by;
            ++counts[json_text_is(row["extent_settled_by"], "layout") ? "sizes_settled_by_layout" : "sizes_settled_by_original_code"];
            if (json_text_is(row["difference_summary"], "Bytes match (size unknown)") || json_text_is(row["difference_summary"], "Size unconfirmed"))
                row["difference_summary"] = "Exact";
            const bool placed = row.value("placement_matches", false);
            const auto settle = [&](const char* field, auto& tally, bool raw) {
                if (!json_text_is(row[field], "extent-unconfirmed") && !json_text_is(row[field], "bytes-match")) return false;
                std::string after = placed ? "matched" : "placement-only";
                if (!raw && placed && !(row["strict_percent"].is_number() && row["strict_percent"].get<double>() == 100)) after = "masked-match";
                auto before_name = row[field].get<std::string>(), after_name = after;
                std::ranges::replace(before_name, '-', '_');
                std::ranges::replace(after_name, '-', '_');
                --tally[before_name];
                ++tally[after_name];
                row[field] = after;
                return true;
            };
            const bool matched_raw = settle("state", counts, true);
            const bool matched_effective = settle("effective_state", effective_counts, false);
            if (placed)
                for (auto* sample : samples_at[rva])
                    if (sample->range.size == size) {
                        sample->unmasked_matching = sample->unmasked_matching || matched_raw;
                        sample->effective_matching = sample->effective_matching || matched_raw || matched_effective;
                    }
        };
        for (std::size_t n = 0; n < outcomes.size(); ++n) {
            detail::task_checkpoint(control);
            const auto& outcome = outcomes[n];
            auto& row = rows[layout_indices[n]];
            if (outcome.fit == LayoutFit::Overlap || outcome.fit == LayoutFit::Hole) {
                Json finding{{"kind", layout_fit_name(outcome.fit)},
                             {"symbol_id", row["symbol_id"]},
                             {"name", row["name"]},
                             {"rva", layout_rows[n].rva},
                             {"bytes", outcome.amount},
                             {"next_rva", outcome.next_rva ? Json(*outcome.next_rva) : Json(nullptr)},
                             {"next_name", outcome.next_name},
                             {"alignment", outcome.alignment ? Json(*outcome.alignment) : Json(nullptr)},
                             {"expected_gap", outcome.expected_gap ? Json(*outcome.expected_gap) : Json(nullptr)}};
                row["layout_finding"] = finding;
                layout_findings.push_back(std::move(finding));
                continue;
            }
            if (outcome.fit != LayoutFit::Fits) continue;
            const bool was_confirmed = row.value("extent_confirmed", false);
            // Fill past a recorded code size isn't this row's: a recorded size keeps its own meaning.
            if (outcome.fill && (!layout_rows[n].code || !was_confirmed)) row["fill_bytes"] = outcome.fill;
            // An original end taken from your object can't be settled by the layout around it: that takes the proof
            // below. A name no module
            // owns is settled by the Symbol comparison's own rule alone (U3): the sizes agree, the comparison is
            // finished, nothing was cut to the other's size and every byte matches. That rule has already run on
            // this row's very inputs, so the layout settles nothing more and the row agrees with its Symbol view.
            const auto borrowed = extent_class(static_cast<ExtentSource>(row["target_extent_source"].get<int>()),
                                               ExtentSide::Original) == ExtentClass::Borrowed;
            if (was_confirmed || !outcome.settles || borrowed || row.contains("no_module")) continue;
            confirm_size(row, layout_rows[n].rva, layout_rows[n].size, "layout");
        }
        // Where the layout doesn't settle a function's size, the original's own code and the next function can.
        std::vector<OriginalEndQuestion> questions;
        std::vector<std::size_t> asked;
        const auto fill_alignment = toolchain_profile(model.toolchain()).function_fill.alignment;
        for (std::size_t n = 0; n < layout_rows.size(); ++n) {
            const auto& layout = layout_rows[n];
            auto& row = rows[layout_indices[n]];
            if (!layout.code || layout.neighbour_only || !layout.size || layout.size != layout.base_size || row.value("extent_confirmed", false)
                || !row.value("analysis_complete", false)
                || extent_class(static_cast<ExtentSource>(row["target_extent_source"].get<int>()), ExtentSide::Original) == ExtentClass::Stated) continue;
            const auto symbol = symbol_of.find(layout.symbol_id);
            if (symbol == symbol_of.end() || symbol->second->kind != SymbolKind::Function || symbol->second->extent_start().value != layout.rva) {
                if (fill_alignment && json_text_is(row["state"], "bytes-match")) row["size_missing"] = {{"reason", "not-a-function"}};
                continue;
            }
            questions.push_back({layout.rva, symbol->second->rva->value, std::uint64_t{layout.rva} + layout.size});
            asked.push_back(n);
        }
        if (!questions.empty() && fill_alignment) {
            // A function that the original has unchanged starts where the mapping says, also when nothing calls it.
            std::vector<SameFunction> same;
            for (std::size_t n = 0; n < layout_rows.size(); ++n) {
                const auto& layout = layout_rows[n];
                const auto& row = rows[layout_indices[n]];
                if (!layout.code || layout.neighbour_only || layout.size != layout.base_size || !row.value("analysis_complete", false)
                    || !row["strict_percent"].is_number() || row["strict_percent"].get<double>() != 100) continue;
                if (const auto symbol = symbol_of.find(layout.symbol_id); symbol != symbol_of.end() && symbol->second->kind == SymbolKind::Function)
                    same.push_back({symbol->second->rva->value, layout.size - (symbol->second->rva->value - layout.rva)});
            }
            const auto ends = original_ends(model, image, *listing.table_leads(image, control), named_index(), questions, same, control);
            for (std::size_t n = 0; n < ends.size(); ++n) {
                const auto& end = ends[n];
                const auto& layout = layout_rows[asked[n]];
                auto& row = rows[layout_indices[asked[n]]];
                if (end.end == OriginalEnd::Proven) {
                    if (end.fill) row["fill_bytes"] = end.fill;
                    confirm_size(row, layout.rva, layout.size, "original-code");
                } else if (const auto reason = original_end_reason(end.end); !reason.empty()) {
                    row["size_missing"] = {{"reason", reason}};
                    if (end.next_rva) row["size_missing"].update({{"next_name", end.next_name}, {"next_rva", end.next_rva}});
                    if (end.rva) row["size_missing"]["rva"] = end.rva;
                    if (end.bytes) row["size_missing"]["bytes"] = end.bytes;
                }
            }
        }
    }
    finish_part("layout", rows.size());
    auto detail_start = std::chrono::steady_clock::now();
    const auto finish_detail = [&](std::string_view part) {
        if (!options.finish_part) return;
        const auto now = std::chrono::steady_clock::now();
        options.finish_part(part, now - detail_start, 0, 0);
        detail_start = now;
    };
    // A COMDAT counts once (U4): its owner's copy, else its best copy.
    // Every copy keeps its row and score.
    {
        std::vector<bool> dropped(coverage_samples.size());
        // A refused name's comparison covers nothing now; its row's link, if any, retained its own.
        for (const auto n : withdrawn_coverage) dropped[n] = true;
        bool any = !withdrawn_coverage.empty();
        for (auto& [id, copies] : comdat_copies) {
            detail::task_checkpoint(control);
            if (copies.size() < 2) continue;
            std::ranges::sort(copies, {}, &ComdatCopy::row);
            const auto rank = [&](const ComdatCopy& copy) {
                const auto& row = rows[copy.row];
                const auto score = row.find("strict_percent");
                return std::tuple(!row.contains("ownership") || row["ownership"].value("finding", std::string{}) != "defined-elsewhere",
                                 score != row.end() && score->is_number() ? score->get<double>() : -1.0,
                                 row.value("extent_confirmed", false));
            };
            // The first of equal copies, in the report's order.
            const auto best = std::ranges::max_element(copies, [&](const auto& a, const auto& b) { return rank(a) < rank(b); });
            for (const auto& copy : copies) {
                auto& row = rows[copy.row];
                row["comdat_representative"] = &copy == &*best;
                if (&copy == &*best) continue;
                row["count_symbol"] = false;
                --counts["paired"];
                for (auto [field, tally] : {std::pair{"state", &counts}, std::pair{"effective_state", &effective_counts}}) {
                    auto name = row[field].get<std::string>();
                    std::ranges::replace(name, '-', '_');
                    --(*tally)[name];
                }
                if(row.value("no_module",false))
                    for (auto n = copy.from; n < copy.to; ++n) dropped[n] = true;
                any = true;
            }
        }
        if (any) {
            std::size_t kept = 0;
            for (std::size_t n = 0; n < coverage_samples.size(); ++n)
                if (n >= dropped.size() || !dropped[n]) coverage_samples[kept++] = std::move(coverage_samples[n]);
            coverage_samples.resize(kept);
        }
    }
    // Locate ranks mapped functions that nothing paired, and unowned code.
    std::size_t located = 0;
    std::vector<NameObject> name_objects;
    LocatedNames located_names;
    if (options.capture_name_proposals) {
        const auto root = options.rebuilt_root.value_or(options.rebuilt_object ? options.rebuilt_object->parent_path() : std::filesystem::path{});
        for (const auto& input : inputs) {
            const auto file = std::filesystem::absolute(resolve_settings_path(root, input.path)).u8string();
            name_objects.push_back({&input.object, {std::string(reinterpret_cast<const char*>(file.data()), file.size()),
                                                    std::to_string(input.stamp.size), std::to_string(input.stamp.write_time)}});
        }
    }
    std::vector<UnpairedFunction> unpaired_functions;
    std::unordered_set<std::string> own_locate_keys;
    for(const auto& own:model.diff_configuration().own())own_locate_keys.insert(own.object+'\0'+own.symbol);
    if (options.locate && !unpaired.empty()) {
        const auto names=detail::shared_named_index(model,image,control,name_ownership);
        const auto index=shared_locate_index(names,image,control);
        LocateLimits limits;limits.results=3;limits.comparison=comparison;
        std::unordered_map<std::string,Json> paired_with;
        for(const auto& paired:rows)if(paired.contains("symbol_id") && paired.at("symbol_id").is_string())
            paired_with.try_emplace(paired.at("symbol_id").get<std::string>(),Json{{"object",paired.at("input")},{"name",paired.at("name")}});
        for (const auto& [input, symbol, row] : unpaired) {
            const auto own_key=object_key(input->identity,input->member?std::optional<std::string_view>(*input->member):std::nullopt)+'\0'+input->object.symbols()[symbol].name;
            if(own_locate_keys.contains(own_key))continue;
            auto base=read_rebuilt_symbol(input->object,symbol,control);
            const auto ranked=locate_one(*index,base,limits,control,&input->object);
            Json found=Json::array();
            for(const auto& candidate:ranked) {
                if(candidate.similarity<locate_minimum_similarity)continue;
                Json entry{{"kind",candidate.kind=="owned"?"mapped":"unmapped"},{"candidate_kind",candidate.kind},
                    {"rva",candidate.rva},{"size",candidate.size},{"similarity",candidate.similarity},
                    {"strict_percent",candidate.strict_percent?Json(*candidate.strict_percent):Json(nullptr)},{"tied",candidate.tied}};
                if(candidate.mapped) {
                    entry["symbol_id"]=candidate.symbol;entry["name"]=candidate.name;
                    if(paired_with.contains(candidate.symbol))entry["paired_with"]=paired_with.at(candidate.symbol);
                }
                found.push_back(std::move(entry));
            }
            located+=!found.empty();rows[row]["locate"]=std::move(found);
            if(options.capture_name_proposals) {
                auto similar=ranked;
                std::erase_if(similar,[](const auto& candidate){return candidate.similarity<locate_minimum_similarity;});
                unpaired_functions.push_back({static_cast<std::size_t>(input-inputs.data()),symbol,std::move(similar)});
            }
        }
        if(options.capture_name_proposals)located_names=locate_names(model,image,name_objects,unpaired_functions,initializers,control);
    }
    finish_detail("detail COMDAT selection and Locate");
    std::optional<Json> previous_json;
    if (options.previous_report || options.load_previous_report) {
        const auto load = std::exchange(options.load_previous_report, {});
        const auto history = options.previous_report ? std::move(options.previous_report) : load(control);
        if (history) previous_json = read_image_report_history(*history, control);
    }
    finish_detail("detail history read and parse");
    if (!options.focus_object && !options.locate && previous_json) try {
        const auto& candidate_history = *previous_json;
        if(candidate_history.value("schema",std::string{})=="diffzilla.image-report" && candidate_history.value("schema_version",0)==image_mode_report_version
            && candidate_history.at("image").at("sha256")==image.sha256() && candidate_history.at("project").at("id")==model.id()) {
            const auto key=[](const auto& row){return row.at("input").template get<std::string>()+'\0'+row.value("member_identity",Json(nullptr)).dump()+'\0'+row.value("name_sha256",Json(nullptr)).dump()+'\0'+row.at("name").template get<std::string>();};
            std::unordered_map<std::string,const Json*> history;
            for(const auto& row:candidate_history.at("symbols"))if(row.contains("locate") && !row.at("locate").empty())history.emplace(key(row),&row);
            for(auto& row:rows)if(row.value("state",std::string{})=="unpaired" && !row.value("own",false))
                if(const auto old=history.find(key(row));old!=history.end()) {row["locate"]=old->second->at("locate");row["locate_from_previous"]=true;}
        }
    } catch(const Json::exception&) {}
    finish_detail("detail previous Locate candidates");
    // Members the adopted policies leave out are not missing: each is its own omitted row, and its bytes are
    // omitted in the overview (Model D, D15 and D16). A refused route has already made its rows incomplete.
    std::map<std::string_view, std::vector<std::pair<std::uint64_t, std::uint64_t>>> omitted_spans;
    std::set<std::string_view> omitted_ids;
    std::vector<ReplicaOmission> omissions;
    try {
        if (const auto* routes = replicas()) omissions = replica_omissions(*routes, model);
    } catch (const ValidationError&) {
    }
    // A kept member compares as recorded, with a warning on its row, instead of reading omitted.
    struct ReplicaNote {
        std::string text;
        StableId unit;
        std::string group;
    };
    auto label_sites = options.dependency_proofs ? std::make_shared<ImageReportLabelSites>() : nullptr;
    std::map<std::string, ReplicaNote, std::less<>> kept_notes;
    std::erase_if(omissions, [&](const ReplicaOmission& o) {
        const auto* group = kept_group(o);
        if (!group) return false;
        std::string name = o.unit;
        for (const auto& u : model.comparison_units())
            if (u.id == o.unit) name = u.name;
        if (name == o.unit)
            for (const auto& m : model.modules())
                if (m.id == o.unit) name = m.name;
        kept_notes.emplace(o.entity, ReplicaNote{replica_label(*group, name, false), o.unit, *group});
        return true;
    });
    // A stale policy is not applied; its group's rows compare as recorded and say why (D10, D20).
    try {
        if (const auto* routes = replicas()) {
            if (label_sites)
                label_sites->replica_policies_label_independent = routes->summary.stale.empty() &&
                    std::ranges::all_of(routes->summary.groups, [](const auto& group) { return group.generation == 2; });
            for (auto& [id, note] : replica_stale_notes(*routes))
                kept_notes.emplace(id, ReplicaNote{std::move(note), {}, {}});
        }
    } catch (const ValidationError&) {
    }
    if (!kept_notes.empty())
        for (std::size_t n = 0; n < rows.size(); ++n)
            for (const char* key : {"symbol_id", "reference_id"})
                if (const auto id = rows[n].find(key); id != rows[n].end() && id->is_string())
                    if (const auto note = kept_notes.find(id->get_ref<const std::string&>()); note != kept_notes.end()) {
                        if (label_sites && !note->second.unit.empty())
                            label_sites->replicas.push_back({n,
                                rows[n]["annotations"].size(), note->second.unit, note->second.group, false});
                        rows[n]["annotations"].push_back(note->second.text);
                        break;
                    }
    // The object's own static has a row too, with no symbol of the mapping. It is the one that the exception is about.
    std::set<std::pair<std::string_view, std::string_view>> kept_statics;
    for (const auto& [id, note] : kept_notes)
        if (!note.unit.empty()) kept_statics.emplace(note.unit, note.group);
    if (!kept_statics.empty()) {
        std::map<std::pair<std::string, std::string>, std::string_view> units;
        for (const auto& input : inputs)
            if (!input.unit_id.empty()) units.emplace(std::pair(input.path, input.member.value_or("")), input.unit_id);
        for (std::size_t n = 0; n < rows.size(); ++n) {
            if (rows[n].value("state", std::string{}) != "unpaired" || rows[n].value("own", false)) continue;
            const auto member = rows[n].find("member_identity");
            const auto unit = units.find({rows[n].value("input", std::string{}), member != rows[n].end() && member->is_string() ? member->get<std::string>() : std::string{}});
            const auto name = rows[n].value("name", std::string{});
            if (unit == units.end()) continue;
            const auto kept = kept_statics.find({unit->second, name});
            if (kept == kept_statics.end()) continue;
            const auto note = std::ranges::find_if(kept_notes, [&](const auto& entry) { return entry.second.unit == kept->first && entry.second.group == kept->second; });
            if (label_sites) label_sites->replicas.push_back({n, rows[n]["annotations"].size(), note->second.unit, note->second.group, false});
            rows[n]["annotations"].push_back(note->second.text);
        }
    }
    for (const auto& o : omissions) {
        detail::task_checkpoint(control);
        if (options.focus_object) {
            if (o.size) omitted_spans[o.owner].emplace_back(o.start.value, o.start.value + o.size);
            if (!o.reference) omitted_ids.insert(o.entity);
            continue;
        }
        if (rows.size() >= options.max_rows) throw ExportLimitError("Image mode row limit exceeded");
        const auto module = contribution_module.find(o.owner);
        if (label_sites && !o.home_unit.empty())
            label_sites->replicas.push_back({rows.size(), 0, o.home_unit, o.linkage_name, true});
        rows.push_back({{"input", nullptr},
                        {"member_identity", nullptr},
                        {"name", o.name},
                        {"kind", o.code ? "code" : "data"},
                        {"symbol_id", o.reference ? Json(nullptr) : Json(o.entity)},
                        {"reference_id", o.reference ? Json(o.entity) : Json(nullptr)},
                        {"module_id", module == contribution_module.end() ? Json(nullptr) : Json(module->second)},
                        {"unit_id", o.unit},
                        {"state", "omitted"},
                        {"effective_state", "omitted"},
                        {"omitted", true},
                        {"replicated_role", o.role},
                        {"reason", o.reason},
                        {"target_rva", o.start.value},
                        {"target_bytes", o.size},
                        {"strict_percent", nullptr},
                        {"code_only_percent", nullptr},
                        {"diagnostics", Json::array()},
                        {"annotations", Json::array({o.reason})}});
        ++counts["omitted"];
        if (o.size) {
            retain_coverage({{o.start.value, o.size}, false, false, {}, true});
            omitted_spans[o.owner].emplace_back(o.start.value, o.start.value + o.size);
        }
        if (!o.reference) omitted_ids.insert(o.entity);
    }
    finish_detail("detail replica omission rows");
    // Each object's .CRT$XCU list against its module's, place by place, without the slots a policy omits (D17).
    {
        std::set<std::string_view> omitted_slots;
        for (const auto& o : omissions)
            if (o.reference) omitted_slots.insert(o.entity);
        std::map<std::string_view, std::size_t> inputs_of_module;
        for (const auto& input : inputs)
            if (!input.unit_module.empty()) ++inputs_of_module[input.unit_module];
        const auto& mapped_slots = numbered_context->slot_lists;
        const auto names = model.fixed_name_index();
        // What each object's rows paired: its rebuilt name for an original symbol.
        std::map<std::pair<std::string_view, std::string_view>, std::string_view> paired_with;
        for (const auto& row : rows) {
            const auto symbol = row.find("symbol_id");
            const auto input = row.find("input");
            if (symbol == row.end() || !symbol->is_string() || input == row.end() || !input->is_string()) continue;
            paired_with.emplace(std::pair{std::string_view(input->get_ref<const std::string&>()),
                                          std::string_view(symbol->get_ref<const std::string&>())},
                                row.at("name").get_ref<const std::string&>());
        }
        std::vector<Json> slot_rows;
        for (const auto& input : inputs) {
            detail::task_checkpoint(control);
            if (!selected_input(input) || input.evicted || input.unit_module.empty() ||
                inputs_of_module[input.unit_module] != 1) continue;
            const auto rebuilt = rebuilt_initializer_slots(input.object);
            const auto mapped = mapped_slots.find(input.unit_module);
            if (mapped == mapped_slots.end()) continue;
            std::vector<OriginalSlot> remaining;
            for (const auto& s : mapped->second)
                if (!omitted_slots.contains(s.reference)) remaining.push_back(s);
            const auto target_name = [&](const OriginalSlot& s) {
                const auto* symbol = find_by_id(names.get(), model.symbols(), s.target);
                return symbol ? symbol->name : std::string(s.target);
            };
            const auto same = [&](const OriginalSlot& s, const RebuiltSlot& r) {
                const auto& name = input.object.symbols()[r.symbol].name;
                const auto paired = paired_with.find({std::string_view(input.path), std::string_view(s.target)});
                return paired != paired_with.end() ? paired->second == name : target_name(s) == name;
            };
            for (const auto& p : pair_initializer_slots(remaining, rebuilt, same)) {
                const auto rebuilt_name = p.rebuilt ? Json(input.object.symbols()[p.rebuilt->symbol].name) : Json(nullptr);
                if (rows.size() + slot_rows.size() >= options.max_rows) throw ExportLimitError("Image mode row limit exceeded");
                if (!p.original) {
                    slot_rows.push_back({{"input", input.path}, {"member_identity", input.member ? Json(*input.member) : Json(nullptr)},
                                         {"name", rebuilt_name.get<std::string>() + " slot"}, {"kind", "data"},
                                         {"symbol_id", nullptr}, {"module_id", input.unit_module}, {"initializer_slot", true},
                                         {"state", "unpaired"}, {"effective_state", "unpaired"}, {"base_name", rebuilt_name},
                                         {"diagnostics", Json::array()},
                                         {"annotations", Json::array({"A rebuilt slot with no original slot at its place"})}});
                    ++counts["initializer_slots_differing"];
                    continue;
                }
                const auto& o = *p.original;
                const auto name = target_name(o);
                Json notes = Json::array();
                if (!p.matched)
                    notes.push_back(p.rebuilt ? "The rebuilt slot here calls " + rebuilt_name.get<std::string>()
                                              : "No rebuilt slot: 1 slot missing: " + name);
                slot_rows.push_back({{"input", input.path}, {"member_identity", input.member ? Json(*input.member) : Json(nullptr)},
                                     {"name", name + " slot"}, {"kind", "data"}, {"symbol_id", nullptr},
                                     {"reference_id", o.reference}, {"module_id", input.unit_module},
                                     {"unit_id", input.unit_id}, {"initializer_slot", true},
                                     {"state", p.matched ? "matched" : "differing"},
                                     {"effective_state", p.matched ? "matched" : "differing"},
                                     {"base_name", rebuilt_name}, {"target_rva", o.rva}, {"target_bytes", 4},
                                     {"base_bytes", p.rebuilt ? 4 : 0}, {"strict_percent", p.matched ? 100.0 : 0.0},
                                     {"code_only_percent", p.matched ? 100.0 : 0.0}, {"diagnostics", Json::array()},
                                     {"annotations", std::move(notes)}});
                ++counts[p.matched ? "initializer_slots_matched" : "initializer_slots_differing"];
                retain_coverage({{o.rva, 4}, p.matched, p.matched, {}, false});
            }
        }
        for (auto& row : slot_rows) rows.push_back(std::move(row));
    }
    const auto omitted_symbol = [&](const ProjectSymbol& s) {
        if (omitted_ids.contains(s.id)) return true;
        const auto spans = omitted_spans.find(s.contribution_id);
        return s.rva && spans != omitted_spans.end() &&
               std::ranges::any_of(spans->second, [&](const auto& span) { return s.rva->value >= span.first && s.rva->value < span.second; });
    };
    finish_detail("detail initializer slots");
    finish_part("COMDAT", rows.size());
    // Image overview (plan 3.2): every section byte is matched, differing,
    // mapped (owned but not compared) or unmapped. A byte takes the strongest
    // state of anything covering it.
    std::vector<ReportRange> owned_ranges;
    if (!options.focus_object)
        for (const auto& contribution : model.contributions())
            if (contribution.size)
                owned_ranges.push_back({contribution.rva.value, contribution.size});
    const auto physical = options.focus_object ? ImageCoverageResult{} :
        image_coverage(image_coverage_sections(image, owned_ranges, model.toolchain()), owned_ranges, coverage_samples, {}, control);
    if (physical.unmasked.ranges.size() > options.max_coverage_rows ||
        physical.effective.ranges.size() > options.max_coverage_rows)
        throw ExportLimitError("Image coverage row limit exceeded; narrow the input scope");
    const auto ranges_json = [](const ImageCoveragePartition& partition, bool effective) {
        Json ranges = Json::array();
        for (const auto& range : partition.ranges)
            ranges.push_back({{"rva", range.range.start},
                              {"size", range.range.size},
                              {"state", image_coverage_state_name(range.state, effective)}});
        return ranges;
    };
    const auto counts_for = [](const ImageCoveragePartition& partition, bool effective) {
        std::map<std::string, std::uint64_t> counts;
        for (unsigned n = 0; n < partition.bytes.size(); ++n) {
            const auto state = static_cast<ImageCoverageState>(n);
            if (!effective && state == ImageCoverageState::Excluded)
                continue;
            counts.emplace(image_coverage_state_name(state, effective), partition.bytes[n]);
        }
        return counts;
    };
    auto overview = ranges_json(physical.unmasked, false);
    auto effective_overview = ranges_json(physical.effective, true);
    auto overview_bytes = counts_for(physical.unmasked, false);
    auto effective_overview_bytes = counts_for(physical.effective, true);
    finish_part("overview", rows.size());
    detail_start = std::chrono::steady_clock::now();
    if (module_capture && retained_snapshot)
        capture_create_module_record_digests(*module_capture, previous ? previous->create_modules.get() : nullptr, control);
    finish_detail("detail mapping record digests");
    // A supplied module's mapped definitions that no input defines.
    std::set<StableId> supplied, seen_units, partial_modules, stale_modules;
    for (const auto& input : inputs)
        if (input.names_evicted && !input.unit_module.empty()) stale_modules.insert(input.unit_module);
    for (const auto& input : inputs)
        if (!input.unit_id.empty()) {
            supplied.insert(input.unit_module);
            seen_units.insert(input.unit_id);
        }
    for (auto& row : rows)
        if (const auto module = row.find("module_id"); module != row.end() && module->is_string()
            && stale_modules.contains(module->get<StableId>())) row["scores_out_of_date"] = true;
    for (const auto& unit : units)
        if (supplied.contains(unit.module_id) && !seen_units.contains(unit.id))
            partial_modules.insert(unit.module_id);
    for (const auto& module : partial_modules)
        supplied.erase(module);
    std::map<StableId, std::string> module_names;
    for (const auto& module : model.modules()) module_names.emplace(module.id, module.name);
    std::map<std::string_view, std::vector<const ProjectSymbol*>> symbols_of_module;
    for (const auto& s : model.symbols()) {
        detail::task_checkpoint(control);
        if (!s.rva) continue;
        if (const auto owner = contribution_module.find(s.contribution_id); owner != contribution_module.end() && !owner->second.empty())
            symbols_of_module[owner->second].push_back(&s);
    }
    // Labels and tables inside code are parts of a function, not definitions. An initializer (`_$E`) is one: if
    // nothing paired it, through its slot or its name, the unit report reads it left-only and so does this (Q18).
    const auto initializer = [](const ProjectSymbol& s) { return s.kind == SymbolKind::Function && s.name.starts_with("_$E"); };
    const auto not_a_definition = [&](const ProjectSymbol& s) {
        return (numbered(s.name) && !initializer(s)) ||
               (s.kind != SymbolKind::Function && code_contributions.contains(s.contribution_id)) ||
               project_definition_view_owner(model, image, s, control, &storage);
    };
    Json missing = Json::array();
    ImageModeReport report;
    if (options.capture_name_proposals) {
        for(const auto& [n,key]:located_names.keys) {
            const auto& input=inputs[unpaired_functions[n].object];
            all_names.row_keys[input.path+'\0'+input.member.value_or("")+'\0'+std::to_string(unpaired_functions[n].symbol)].push_back(key);
        }
        for(auto& group:located_names.proven)all_names.groups.push_back(std::move(group));
        auto proposals=merge_name_proposals(all_names.groups);
        settle_definitions(model,proposals,name_objects,image,control);
        {
            std::unordered_set<std::string_view> ticked;
            for(const auto& proposal:proposals)if(proposal.ticked)ticked.insert(proposal.proposed);
            std::erase_if(located_names.unproven,[&](const auto& row){return ticked.contains(row.proposed) && !detail::static_initializer_name(row.proposed);});
            // A relocation can lead to the same name at the same address, and then one row is enough.
            std::map<std::pair<std::uint32_t,std::string_view>,NameProposal*> listed;
            for(auto& proposal:proposals)if(proposal.source!=NameProposal::Source::Definition)listed.emplace(std::pair{proposal.rva,std::string_view(proposal.proposed)},&proposal);
            std::erase_if(located_names.unproven,[&](const auto& row){
                const auto found=listed.find({row.rva,row.proposed});if(found==listed.end())return false;
                if(detail::static_initializer_name(row.proposed))return true; // Another object has it.
                for(const auto& object:row.objects)if(std::ranges::find(found->second->objects,object)==found->second->objects.end())found->second->objects.push_back(object);
                return true;
            });
        }
        for(auto& row:located_names.unproven)proposals.push_back(std::move(row));
        withhold_names_that_are_no_text(proposals,all_names.withheld);
        for(auto& proposal:proposals)if(const auto found=all_names.protected_names.find(proposal.rva); found!=all_names.protected_names.end() && found->second.name!=proposal.proposed && proposal.second_name_of.empty()) {
            const auto& object=found->second.object;
            const bool library=object.size()>4 && std::ranges::equal(std::string_view(object).substr(object.size()-4),std::string_view(".lib"),
                [](char a,char b){return (a>='A' && a<='Z' ? char(a+32) : a)==b;});
            proposal.action=NameProposal::Action::Conflict;proposal.ticked=false;proposal.selectable=false;
            proposal.conflict=found->second.symbol+" in "+found->second.object+" still uses "+found->second.name+". "
                +(library ? "That object is from a library, so the library's name is probably right for this address."
                          : "Rebuild that object with "+proposal.proposed+" and compare every object again.");
        }
        report.name_proposals=plan_name_proposals(model,image,std::move(proposals),NameMappingGuard::Snapshot,&listing,
                                                  module_capture ? module_capture->record_digests.get() : nullptr);
        protect_name_proposals(report.name_proposals,all_names.ranges);
        report.name_proposals.withheld=std::move(all_names.withheld);
        std::unordered_map<std::string, Json> presented;
        for(const auto& proposal:report.name_proposals.rows)presented.emplace(std::to_string(proposal.rva)+":"+proposal.proposed,
            Json{{"index",static_cast<std::size_t>(&proposal-report.name_proposals.rows.data())},{"rva",proposal.rva},{"proposed",proposal.proposed},{"current",proposal.current_name},
                 {"ticked",proposal.ticked},{"reason",proposal.conflict},{"occurrences",proposal.occurrences},
                 {"rebind_count",proposal.rebinds?proposal.rebinds->size():0}});
        std::unordered_map<std::string,std::size_t> object_positions;
        std::vector<std::unordered_set<std::string>> shown(inputs.size());
        std::vector<std::set<std::size_t>> object_names(inputs.size());
        for(std::size_t i=0;i<inputs.size();++i)object_positions.emplace(inputs[i].path+'\0'+inputs[i].member.value_or(""),i);
        for(auto& row:rows) {
            if(!row.contains("input") || !row.at("input").is_string() || !row.contains("base_symbol_index"))continue;
            const auto member=row.at("member_identity").is_string()?row.at("member_identity").get<std::string>():std::string{};
            const auto keys=all_names.row_keys.find(row.at("input").get<std::string>()+'\0'+member+'\0'+std::to_string(row.at("base_symbol_index").get<std::size_t>()));
            if(keys==all_names.row_keys.end())continue;
            auto names=Json::array();
            const auto object=object_positions.find(row.at("input").get<std::string>()+'\0'+(row.at("member_identity").is_string()?row.at("member_identity").get<std::string>():std::string{}));
            std::unordered_set<std::string> selected;
            for(const auto& text:keys->second) {
                const auto proposal=presented.find(text);
                if(proposal==presented.end() || !selected.insert(text).second)continue;
                if(object!=object_positions.end())object_names[object->second].insert(proposal->second.at("index").get<std::size_t>());
                if(names.size()<16)names.push_back(proposal->second);
                if(object!=object_positions.end() && shown[object->second].size()<256 && shown[object->second].insert(text).second) {
                    auto& input=input_rows[object->second];
                    if(!input.contains("name_proposals"))input["name_proposals"]=Json::array();
                    input["name_proposals"].push_back(proposal->second);
                }
            }
            if(!names.empty())row["name_proposals"]=std::move(names);
        }
        for(std::size_t n=0;n<inputs.size();++n){input_rows[n]["apply_names_rows"]=object_names[n];input_rows[n]["apply_names_count"]=object_names[n].size();}
    }
    for (const auto& module : supplied) {
        if (options.focus_object) break;
        const auto local_names = module_built.find(module);
        Json symbols = Json::array();
        const auto of_module = symbols_of_module.find(module);
        if (of_module != symbols_of_module.end()) for (const auto* symbol : of_module->second) {
            const auto& s = *symbol;
            detail::task_checkpoint(control);
            // Local spellings in another module cannot supply this definition.
            const bool defined = s.binding == SymbolBinding::Local
                                     ? local_names != module_built.end() && local_names->second.contains(s.name)
                                     : built.contains(s.name);
            if (defined || paired_ids.contains(s.id) || not_a_definition(s) || omitted_symbol(s))
                continue;
            symbols.push_back({{"id", s.id}, {"name", s.name}});
        }
        report.not_built += symbols.size();
        if (!symbols.empty())
            missing.push_back({{"module_id", module}, {"module", module_names[module]}, {"symbols", std::move(symbols)}});
        if (!missing.empty() && missing.back().at("module_id") == module && stale_modules.contains(module)) {
            missing.back()["scores_out_of_date"] = true;
            for (auto& symbol : missing.back()["symbols"]) symbol["scores_out_of_date"] = true;
        }
    }
    // A module no input came from was never read, so its symbols aren't missing from anything: nothing is known of them.
    Json not_compared = Json::array();
    std::size_t not_compared_count = 0;
    for (const auto& [module, module_symbols] : symbols_of_module) {
        if (options.focus_object) break;
        const StableId id(module);
        if (supplied.contains(id) || partial_modules.contains(id)) continue;
        Json symbols = Json::array();
        for (const auto* symbol : module_symbols) {
            detail::task_checkpoint(control);
            if (!not_a_definition(*symbol) && !omitted_symbol(*symbol))
                symbols.push_back({{"id", symbol->id}, {"name", symbol->name}});
        }
        not_compared_count += symbols.size();
        if (!symbols.empty())
            not_compared.push_back({{"module_id", id}, {"module", module_names[id]}, {"state", "not compared"},
                                    {"reason", "no rebuilt object"}, {"symbols", std::move(symbols)}});
    }

    finish_detail("detail missing definitions and name proposals");
    // Exact object/name decisions never borrow the name of an original pair.
    std::unordered_map<std::string, std::size_t> object_positions, definitions;
    for(std::size_t n=0;n<inputs.size();++n) {
        const auto& input=inputs[n];object_positions.emplace(input.path+'\0'+input.member.value_or(""),n);
    }
    std::unordered_map<std::string, const DiffOwn*> own_marks;
    std::unordered_map<std::string, std::unordered_set<std::string_view>> own_by_object;
    for(const auto& mark:model.diff_configuration().own()) {
        own_marks.emplace(mark.object+'\0'+mark.symbol,&mark);
        own_by_object[mark.object].insert(mark.symbol);
    }
    if (!own_marks.empty()) for(std::size_t n=0;n<inputs.size();++n) {
        const auto& input=inputs[n];
        const auto key=object_key(input.identity,input.member?std::optional<std::string_view>(*input.member):std::nullopt);
        const auto wanted=own_by_object.find(key);
        if(wanted==own_by_object.end())continue;
        for(const auto& symbol:input.object.symbols())
            if(wanted->second.contains(symbol.name) && rebuilt_definition(input.object,symbol))
                ++definitions[key+'\0'+symbol.name];
    }
    std::unordered_set<std::string> used_own;
    std::size_t marked_not_in_original=0;
    for(auto& row:rows) {
        if(row.value("state",std::string{})!="unpaired" || !row.contains("base_symbol_index"))continue;
        const auto member=row.at("member_identity").is_string()?row.at("member_identity").get<std::string>():std::string{};
        const auto object=object_positions.find(row.at("input").get<std::string>()+'\0'+member);
        if(object==object_positions.end())continue;
        const auto& input=inputs[object->second];const auto index=row.at("base_symbol_index").get<std::size_t>();
        if(index>=input.object.symbols().size())continue;
        const auto key=object_key(input.identity,input.member?std::optional<std::string_view>(*input.member):std::nullopt)+'\0'+input.object.symbols()[index].name;
        const auto mark=own_marks.find(key);
        if(mark==own_marks.end())continue;
        const auto count=definitions.find(key);
        if(count==definitions.end() || count->second!=1)continue;
        row["own"]=true;used_own.insert(mark->second->id);++marked_not_in_original;
        if(row.value("state",std::string{})=="unpaired")--counts["unpaired"];
        if(row.value("effective_state",std::string{})=="unpaired")--effective_counts["unpaired"];
    }
    // Nothing says whether a mark still applies while its object cannot be read.
    std::vector<std::string> unread_objects;
    if (!own_marks.empty() && options.rebuilt_root)
        for(const auto* list:{&captured_inputs->writing,&captured_inputs->rejected})
            for(const auto& pending:*list)
                unread_objects.push_back(object_key(object_identity(model,resolve_settings_path(*options.rebuilt_root,pending.at("path").get<std::string>())),std::nullopt));
    const auto unread_mark=[&](const DiffOwn& mark) {
        return std::ranges::any_of(unread_objects,[&](const std::string& key) {
            return mark.object.starts_with(key) && (mark.object.size()==key.size() || mark.object[key.size()]=='|');
        });
    };
    Json unused_own=Json::array();
    if (!options.focus_object) for(const auto& mark:model.diff_configuration().own())if(!used_own.contains(mark.id) && !unread_mark(mark))
        unused_own.push_back({{"id",mark.id},{"object",mark.object},{"symbol",mark.symbol},{"note",mark.note}});

    finish_detail("detail own decisions");
    finish_part("not-built", rows.size());
    detail_start = std::chrono::steady_clock::now();
    // References can pair a definition that started as numbered. Every compared row belongs to one state.
    counts["paired"] = counts["matched"] + counts["differing"] + counts["incomplete"] +
                       counts["extent_unconfirmed"] + counts["bytes_match"] + counts["placement_only"];
    report.ownership_disagreements = counts["ownership_disagreements"];
    Json summary(counts);
    const auto repeated_base_flags = static_cast<std::size_t>(std::ranges::count_if(rows, [](const Json& row) {
        return row.contains("repeated_base_flag_ignored") && row.value("count_symbol", true) && json_text_is(row.at("state"), "matched");
    }));
    summary["repeated_base_flags_ignored"] = repeated_base_flags;
    summary["unused_library_members"] = unused_library_members;
    summary["ambiguous_library_members"] = ambiguous_library_members;
    summary["ambiguous_libraries"] = ambiguous_libraries;
    summary["marked_not_in_original"]=marked_not_in_original;
    if (!model.diff_configuration().own().empty()) summary["unused_own"]=unused_own.size();
    summary["inputs"] = inputs.size();
    summary["rejected_inputs"] = rejected_count;
    if (!captured->skipped_libraries.empty()) summary["skipped_library_files"] = captured->skipped_libraries.size();
    summary["not_built"] = report.not_built;
    summary["not_compared"] = not_compared_count;
    summary["not_compared_inputs"] = captured->not_compared.size();
    summary["layout_findings"] = layout_findings.size();
    summary["numbered_links"] = std::move(numbered_summary);
    summary["discovered_pdbs"] = std::ranges::count_if(inputs, [](const auto& input) { return input.type_discovery.pdb.has_value(); });
    summary["partial_unit_modules"] = partial_modules;
    summary["overview_bytes"] = overview_bytes;
    summary["effective_overview_bytes"] = effective_overview_bytes;
    summary["effective_states"] = effective_counts;
    if (options.locate) summary["located"] = located;
    const auto excluded = [&](const auto& symbol) {
        return omitted_symbol(symbol) || not_a_definition(symbol);
    };
    // Order and figures skip what `excluded` says. Apart from the omitted members, it reads only the mapping and
    // the image, so the omitted members are the rest of their key.
    const bool store_finish = options.finish_cache && mapping_source.valid;
    if (store_finish) {
        Json omission_key = Json::array();
        for (const auto& id : omitted_ids)
            omission_key.push_back(std::string(id));
        for (const auto& [owner, spans] : omitted_spans) {
            Json values = Json::array();
            for (const auto& [begin, end] : spans)
                values.push_back(Json::array({begin, end}));
            omission_key.push_back(Json::array({std::string(owner), std::move(values)}));
        }
        finish_entry.exclusions = sha256(Json{"image-finish-exclusions-v1", std::move(omission_key)}.dump());
    }
    const bool same_exclusions = store_finish && finish_previous.exclusions == finish_entry.exclusions;
    std::shared_ptr<const ImageOrderModelData> order_model;
    if (same_exclusions && finish_previous.order) {
        order_model = finish_previous.order;
        ++finish_order_reused;
    } else {
        order_model = image_order_model(model, order_positions, excluded, control);
        ++finish_order_computed;
    }
    finish_entry.order = order_model;
    std::vector<const Object*> order_objects;order_objects.reserve(inputs.size());
    for(const auto& input:inputs) order_objects.push_back(input.names_evicted||!selected_input(input)?nullptr:&input.object);
    add_object_order(model,named_index,order_objects,rows,input_rows,
        excluded,control,&order_positions,order_model);
    finish_detail("detail object order");
    const bool figures_project_wide = !options.focus_object && !options.rebuilt_object &&
        !captured_inputs->selected_only &&
        // An object that is missing defines nothing, so the figures still cover the project.
        std::ranges::all_of(captured_inputs->writing, [](const auto& pending) { return pending.value("missing", false); });
    std::shared_ptr<const ImageFiguresModelData> figures_model;
    if (same_exclusions && finish_previous.figures && (finish_previous.figures_import_slots || !figures_project_wide)) {
        figures_model = finish_previous.figures;
        finish_entry.figures_import_slots = finish_previous.figures_import_slots;
        ++finish_figures_reused;
    } else {
        figures_model = image_figures_model(model, image, excluded, figures_project_wide, control);
        finish_entry.figures_import_slots = figures_project_wide;
        ++finish_figures_computed;
    }
    finish_entry.figures = figures_model;
    add_image_figures(model, image, named_index, rows, input_rows, summary,
        excluded, previous_json ? &*previous_json : nullptr, control, figures_project_wide,
        options.focus_object.has_value(), replicas, figures_model);
    finish_detail("detail image figures");
    if (store_finish) {
        // One entry for the project; on Tiberian Sun it measures about 17 MB. Past this size a run computes the
        // parts again instead.
        constexpr std::size_t finish_cache_cap = 96 * 1024 * 1024;
        finish_entry.bytes = sizeof(ProjectFinishCache::Entry) + finish_entry.key.size() + finish_entry.exclusions.size() +
            image_order_model_bytes(*order_model) + image_figures_model_bytes(*figures_model) +
            numbered_link_context_bytes(*numbered_context);
        const std::lock_guard lock(options.finish_cache->mutex);
        options.finish_cache->entry = finish_entry.bytes <= finish_cache_cap ? std::move(finish_entry)
                                                                             : ProjectFinishCache::Entry{};
    }
    Json unapplied = Json::array();
    for (const auto& [id, file] : selections.files())
        if (std::ranges::none_of(inputs, [&](const auto& input) { return input.unit_id == id; }))
            unapplied.push_back(id);
    auto masking = mask_registry.finish({}, control);
    masking["analysis_scope"] = "paired-symbols-only; headers and overlays are not compared";
    masking["whole_input_usefulness"] = false;
    // A container may have unanalysed ranges or unpaired definitions. Local
    // whole-decision findings remain in rows, but cannot retire a global rule.
    for (auto& definition : masking["definitions"])
        if (definition.at("usefulness").get_ref<const std::string&>() == "no-longer-needed")
            definition["usefulness"] = "matches-here";
    auto settled = options.focus_object ? Json::array() : settled_overview(overview, rows, model, image, "state", control);
    auto settled_effective = options.focus_object ? Json::array() :
        settled_overview(effective_overview, rows, model, image, "effective_state", control);
    finish_detail("detail masking and settled overview");
    // Findings go by each row's effective state, after reviewed masks: what differs, is placed elsewhere, could not
    // be finished or has no pair, and an unconfirmed extent that scores below 100.
    // Saved pairs and masks kept under an object's own key while it had no unit apply no longer once it has one.
    // They are named here until the mapping action that creates the module moves them.
    Json stranded = Json::array();
    for (const auto& input : inputs)
        if (!input.unit_id.empty())
            for (const auto& decision : object_decisions.stranded(
                     input.identity, input.member ? std::optional<std::string_view>(*input.member) : std::nullopt))
                stranded.push_back({{"input", input.path},
                                    {"member_identity", input.member ? Json(*input.member) : Json(nullptr)},
                                    {"kind", decision.kind},
                                    {"id", decision.id},
                                    {"name", decision.name}});
    if (!stranded.empty()) summary["stranded_object_decisions"] = stranded.size();
    Json unused_object_decisions = Json::array();
    Json decision_history = Json::array();
    if (!model.diff_configuration().pairs().empty() || !model.diff_configuration().masks().empty()) {
        const bool complete = !options.focus_object && !options.refresh_input && captured_inputs->writing.empty() && summary.at("not_in_any_object").at("complete").get<bool>();
        const bool masks_enabled = masking.at("enabled").get<bool>();
        std::set<std::string> examined, paired;
        for (const auto& input : inputs) {
            if (!selected_input(input) || input.evicted || (options.refresh_input && input.path != *options.refresh_input))
                continue;
            examined.insert(object_key(input.identity, input.member ? std::optional<std::string_view>(*input.member) : std::nullopt));
            if (!input.unit_id.empty()) examined.insert(input.unit_id);
            if (!input.unit_module.empty()) examined.insert(input.unit_module);
        }
        for (const auto& row : rows)
            if (const auto pair = row.find("saved_pair"); pair != row.end() && row.contains("symbol_id") &&
                row["symbol_id"].is_string() && !row["symbol_id"].get_ref<const std::string&>().empty())
                paired.insert(pair->at("id").get<std::string>());
        std::set<std::pair<std::string, std::string>> unpaired_targets;
        for (const auto& pair : model.diff_configuration().pairs())
            if ((complete || examined.contains(pair.unit)) && !paired.contains(pair.id)) {
                unused_object_decisions.push_back({{"object",pair.unit},{"name",pair.base_symbol},{"kind","pair"},{"target",pair.target}});
                unpaired_targets.emplace(pair.unit, pair.target);
            }
        for (const auto& mask : masking.at("definitions")) {
            const auto& unit = mask.at("unit").get_ref<const std::string&>();
            if (!masks_enabled) {
                unused_object_decisions.push_back({{"object", unit}, {"name", mask.at("symbol")}, {"kind", "mask"},
                                                   {"id", mask.at("id")}, {"reason", "not applied (masks are off)"}});
                continue;
            }
            const auto& usefulness = mask.at("usefulness");
            const bool missing_object = complete && unit.starts_with("object:") && !examined.contains(unit);
            const bool lost_rebuilt_anchor = !json_text_is(mask.at("side"), "target") &&
                unpaired_targets.contains({unit, mask.at("symbol").get<std::string>()}) &&
                (json_text_is(usefulness, "not-applied") || json_text_is(usefulness, "unknown"));
            if (missing_object || lost_rebuilt_anchor ||
                ((complete || examined.contains(unit)) && json_text_is(usefulness, "not-applied")))
                unused_object_decisions.push_back({{"object",unit},{"name",mask.at("symbol")},{"kind","mask"},{"id",mask.at("id")}});
        }
        const auto& configuration = model.diff_configuration();
        const auto evidence = [&](const Json& verdict) -> std::string {
            const auto& key = verdict.at("object").get_ref<const std::string&>();
            const bool pair = json_text_is(verdict.at("kind"), "pair");
            const auto& target = verdict.at(pair ? "target" : "name").get_ref<const std::string&>();
            Json source = Json::array({key, target});
            if (pair) {
                const auto found = std::ranges::find_if(configuration.pairs(), [&](const auto& value) {
                    return value.unit == key && value.target == target && json_text_is(verdict.at("name"), value.base_symbol);
                });
                if (found == configuration.pairs().end()) return {};
                source.push_back(Json::array({found->id, found->base_symbol}));
            } else {
                const auto found = std::ranges::find_if(configuration.masks(), [&](const auto& value) {
                    return value.unit == key && value.symbol == target && json_text_is(verdict.at("id"), value.id);
                });
                if (found == configuration.masks().end()) return {};
                source.push_back(Json::array({found->id, found->image_sha256, found->location, found->offset,
                    found->size, found->side, found->kind, found->note, found->patch, found->confirmed_large,
                    configuration.mask_policy().enabled, configuration.mask_policy().confirmation_bytes}));
            }
            const auto unit = unit_records.find(key);
            if (unit != unit_records.end())
                source.push_back(Json::array({unit->second->module_id, unit->second->object_path}));
            if (const auto found = pairings.by_id.find(target); found != pairings.by_id.end()) {
                const auto& symbol = *found->second;
                const auto owner = pairings.contribution_module.find(symbol.contribution_id);
                source.push_back(Json::array({symbol.name, symbol.contribution_id,
                    owner == pairings.contribution_module.end() ? StableId{} : owner->second,
                    symbol.rva ? Json(symbol.rva->value) : Json(nullptr), symbol.size, symbol.binding, symbol.kind, symbol.lead,
                    symbol.type_id, symbol.absolute_value}));
            } else if (!pair) {
                // A named mask without a stable target ID can depend on name resolution anywhere in the mapping.
                source.push_back(model.mapping_digest());
            }
            return sha256(source.dump(-1, ' ', false, Json::error_handler_t::replace));
        };
        const auto save_verdict = [&](const Json& row, bool full) {
            auto saved = row;
            saved["evidence"] = evidence(row);
            saved["complete_run"] = full;
            decision_history.push_back(std::move(saved));
        };
        for (const auto& row : unused_object_decisions) {
            detail::task_checkpoint(control);
            if (!row.contains("reason")) save_verdict(row, complete);
        }
        if ((!complete || !masks_enabled) && previous_json) try {
            const auto& prior = *previous_json;
            if (json_text_is(prior.at("schema"), "diffzilla.image-report") &&
                json_text_is(prior.at("project").at("id"), model.id()) &&
                json_text_is(prior.at("image").at("sha256"), image.sha256())) {
                const auto latest = prior.find("unused_decision_history");
                const auto legacy = prior.find("last_complete_unused_object_decisions");
                const bool older_complete = prior.at("summary").at("not_in_any_object").at("complete").get<bool>();
                const auto old = latest != prior.end() ? latest : legacy != prior.end() ? legacy :
                    older_complete ? prior.find("unused_object_decisions") : prior.end();
                if (old != prior.end()) for (const auto& row : *old) {
                    detail::task_checkpoint(control);
                    const auto& key = row.at("object").get_ref<const std::string&>();
                    const bool pair = json_text_is(row.at("kind"), "pair");
                    // An examined scope replaces its entire verdict, including decisions that now apply.
                    // An override that turns masks off cannot establish whether they would apply.
                    if (row.contains("reason") || ((pair || masks_enabled) && (complete || examined.contains(key))))
                        continue;
                    const auto signature = evidence(row);
                    if (signature.empty() || (latest != prior.end()
                            ? !json_text_is(row.at("evidence"), signature)
                            : !json_text_is(prior.at("project").at("mapping_digest"), model.mapping_digest()) ||
                              !json_text_is(prior.at("settings").at("configuration_sha256"), configuration.digest())))
                        continue;
                    const bool from_complete = row.value("complete_run", true);
                    auto carried = row;
                    carried.erase("evidence");
                    carried.erase("complete_run");
                    save_verdict(carried, from_complete);
                    if (pair || masks_enabled) {
                        carried[from_complete ? "from_last_complete_run" : "from_previous_run"] = true;
                        unused_object_decisions.push_back(std::move(carried));
                    }
                }
            }
        } catch (const Json::exception&) {}
    }
    summary["unused_object_decisions"]=unused_object_decisions.size();
    std::size_t row_findings = 0;
    for (const auto& row : rows) {
        if(row.value("own",false))continue;
        // Another copy of a COMDAT is shown but not counted: its best copy stands for it.
        if (const auto stands = row.find("comdat_representative"); stands != row.end() && *stands == false) continue;
        const auto state = row.value("effective_state", row.value("state", std::string()));
        if (state == "differing" || state == "incomplete" || state == "placement-only" || state == "unpaired" ||
            state == "several-objects")
            ++row_findings;
        else if (state == "extent-unconfirmed") {
            const auto& strict = row.contains("effective_strict_percent") && !row["effective_strict_percent"].is_null()
                                     ? row["effective_strict_percent"] : row.value("strict_percent", Json(nullptr));
            if (!strict.is_number() || strict.get<double>() < 100) ++row_findings;
        }
    }
    Json document{
        {"schema", "diffzilla.image-report"},
        {"schema_version", image_mode_report_version},
        {"mode", "image"},
        {"action_required", Json::array()},
        {"layout_findings", std::move(layout_findings)},
        {"numbered_labels", std::move(numbered_labels)},
        {"project", {{"id", model.id()}, {"mapping_digest", model.mapping_digest()}}},
        {"image", {{"sha256", image.sha256()}, {"base", image.image_base()}}},
        {"pairing", "native-project-pairing"},
        {"locate_minimum_similarity", options.locate ? Json(locate_minimum_similarity) : Json(nullptr)},
        {"capabilities",
         {{"locate", options.locate},
          {"image_overview", !options.focus_object},
          {"listed_masks", true},
          {"effective_image_overview", !options.focus_object},
          {"image_headers", false},
          {"rule_masks", false},
          {"normalized_pairing", true},
          {"data_record_scopes", true},
          {"configured_object_type_servers", true},
          {"archive_type_servers", true},
          {"explicit_input_unit", true}}},
        {"data_record_scope_version", data_record_scope_version},
        {"settings", settings},
        {"settings_sha256", settings_sha256},
        {"build_identity_version", 3},
        {"build_sha256", build_sha256},
        {"unapplied_type_units", std::move(unapplied)},
        {"inputs", std::move(input_rows)},
        {"not_compared_inputs", captured->not_compared}, {"rejected_inputs", std::move(rejected)},
        {"summary", summary},
        {"masking", std::move(masking)},
        {"symbols", std::move(rows)},
        {"not_built", std::move(missing)},
        {"not_compared", std::move(not_compared)},
        {"coverage_version", image_coverage_version},
        {"coverage_policy",
         "all required overlapping comparisons; strict under selected criteria/padding; no new exact credit"},
        {"effective_overview", std::move(effective_overview)},
        {"overview", std::move(overview)},
        {"settled_effective_overview", std::move(settled_effective)},
        {"settled_overview", std::move(settled)}};
    if (!captured->skipped_libraries.empty()) document["skipped_library_files"] = captured->skipped_libraries;
    if (options.focus_object)
        document["comparison_scope"] = {{"path", options.focus_object->first},
                                        {"member_identity", options.focus_object->second.empty() ?
                                                                Json(nullptr) : Json(options.focus_object->second)},
                                        {"peer_inventory_complete", peer_inventory_complete}};
    add_workspace_lists(model,document,control);
    finish_detail("detail decision findings and workspace lists");
    if (!model.diff_configuration().own().empty()) document["unused_own"] = unused_own;
    document["unused_object_decisions"]=unused_object_decisions;
    if (!decision_history.empty() || !model.diff_configuration().pairs().empty() || !model.diff_configuration().masks().empty())
        document["unused_decision_history"] = std::move(decision_history);
    for (const auto& row : document.at("symbols"))
        if (row.value("state", std::string{}) == "several-objects"
            || (row.contains("ownership") && row.at("ownership").value("finding", std::string{}) == "ownership-disagreement"))
            document["action_required"].push_back({{"name", row.at("name")}, {"input", row.at("input")}, {"state", row.at("state")}, {"diagnostics", row.at("diagnostics")}});
    for (const auto& finding : document.at("layout_findings")) document["action_required"].push_back(finding);
    for (const auto& rejected_input : document.at("rejected_inputs")) document["action_required"].push_back(rejected_input);
    for (const auto& unused : unused_own) document["action_required"].push_back(unused);
    for (const auto& unused : unused_object_decisions) document["action_required"].push_back(unused);
    std::string settings_notes;
    for(const auto& problem:settings_problems) {
        Json row{{"file",problem.file},{"line",problem.line},{"message",problem.message}};
        document["settings_problems"].push_back(row);document["action_required"].push_back(row);
        settings_notes+=(problem.file.empty()?std::string{}:problem.file+" line "+std::to_string(problem.line)+": ")+problem.message+"\n";
    }
    report.settings_problems = std::move(settings_problems);
    std::string own_notes;
    for(const auto& mark:unused_own)own_notes+="Unused Not in the original mark: "+mark.at("object").get<std::string>()+": "+mark.at("symbol").get<std::string>()+".\n";
    std::string stranded_names;
    for (const auto& decision : stranded)
        stranded_names += (stranded_names.empty() ? "" : ", ") + decision.at("name").get<std::string>();
    if (!stranded.empty()) document["stranded_object_decisions"] = std::move(stranded);
    if (!competition_groups.empty()) document["competitions"] = competition_groups;
    finish_detail("detail action findings");
    if (module_capture && retained_snapshot) {
        std::map<std::pair<std::string_view, std::string_view>, std::string> row_digests;
        std::string serialized;
        nlohmann::detail::serializer<Json> serializer(nlohmann::detail::output_adapter<char>(serialized),
                                                      ' ', Json::error_handler_t::replace);
        for (const auto& row : document.at("symbols")) {
            // A row of no object, such as a replicated copy the adopted policy leaves out, has no input.
            if (!row.at("input").is_string()) continue;
            const auto& member = row.at("member_identity");
            serialized.clear();
            serializer.dump(row, false, false, 0);
            row_digests[{row.at("input").get_ref<const std::string&>(),
                         member.is_string() ? std::string_view(member.get_ref<const std::string&>()) : std::string_view{}}]
                += sha256(serialized);
        }
        for (auto& object : module_capture->objects)
            object.result_sha256 = sha256(row_digests[{object.path, object.member}]);
        capture_create_module_constants(*module_capture, reference_links, image.image_base());
        std::set<std::string_view> unreadable;
        for (const auto& row : captured_inputs->rejected) unreadable.insert(row.at("path").get_ref<const std::string&>());
        for (const auto& [path, count] : captured_inputs->rejected_omitted) { (void)count; unreadable.insert(path); }
        std::map<std::string_view, bool> writing;
        for (const auto& row : captured_inputs->writing)
            writing.emplace(row.at("path").get_ref<const std::string&>(), row.value("missing", false));
        const auto input_file = [&](std::string_view path) {
            return options.rebuilt_object ? *options.rebuilt_object : resolve_settings_path(*options.rebuilt_root, path);
        };
        using Unread = CreateModuleUnreadable::Reason;
        for (auto stamp : captured_inputs->inventory) {
            const auto pending = writing.find(stamp.path);
            if (pending != writing.end() && !pending->second) {
                // The inventory marks the stamp of an unfinished file invalid, so that the next comparison reads it again.
                stamp.valid = true;
                module_capture->unreadable.push_back({input_file(stamp.path), std::move(stamp), Unread::Writing});
                writing.erase(pending);
            } else if (pending == writing.end() && unreadable.contains(stamp.path)) {
                module_capture->unreadable.push_back({input_file(stamp.path), stamp});
            }
        }
        for (const auto& [path, missing] : writing) {
            auto file = input_file(path);
            auto stamp = image_object_stamp(file, std::string(path));
            // The comparison has not read a file that came back since, so its stamp must not match.
            if (missing) stamp.valid = false;
            module_capture->unreadable.push_back({std::move(file), std::move(stamp), missing ? Unread::Missing : Unread::Writing});
        }
        std::vector<SharedStatic> shared_statics;
        for (std::size_t n = 0; n < competitions.size(); ++n) {
            const auto symbol = competition_symbols.find(n);
            if (symbol == competition_symbols.end() || replicated_symbol(symbol->second)) continue;
            auto& shared = shared_statics.emplace_back();
            shared.symbol = symbol->second;
            for (const auto& definition : competitions[n].definitions) shared.definitions.emplace_back(definition.input, definition.index);
        }
        if (!shared_statics.empty()) {
            std::vector<const Object*> objects;
            for (const auto& input : inputs)
                objects.push_back(input.evicted || !selected_input(input) || !input.type_failure.empty() ? nullptr : &input.object);
            capture_create_module_statics(*module_capture, shared_statics,
                {model, image, listing, named_index(), comparison, std::move(objects), other_static_of}, control);
        }
        finish_detail("detail Create module row digests");
        for(const auto& rejected_input:document.at("rejected_inputs")) {
            CreateModuleInput input;input.path=rejected_input.at("path").get<std::string>();input.identity=input.path;
            input.key=object_key(input.path,{});input.problem=input.path+": (symbols unavailable) "+rejected_input.at("error").get<std::string>()+". Build this object and preview Create module again.";
            module_capture->objects.push_back(std::move(input));
        }
        auto& bytes=module_capture->retained_bytes;
        bytes=sizeof(CreateModuleCapture)+module_capture->objects.capacity()*sizeof(CreateModuleInput);
        const auto charge=[&](const std::string& s){bytes+=s.capacity()+64;};
        charge(module_capture->image_sha256);
        bytes += module_capture->unreadable.capacity() * sizeof(CreateModuleUnreadable);
        for (const auto& file : module_capture->unreadable) {
            charge(file.stamp.path);
            bytes += file.file.native().capacity() * sizeof(std::filesystem::path::value_type);
        }
        for(const auto& object:module_capture->objects) {
            for(const auto* s:{&object.key,&object.path,&object.identity,&object.member,&object.content_sha256,&object.result_sha256,&object.problem,&object.module,&object.unit,&object.stamp.path,&object.stamp.member}) charge(*s);
            bytes += object.file.native().capacity() * sizeof(std::filesystem::path::value_type);
            if (object.captured_symbols) bytes += create_module_symbol_bytes(*object.captured_symbols);
            if (object.constants) bytes += object.constants->capacity() * sizeof(ConstantPlace);
        }
        index_create_module_capture(*module_capture, control);
        retained_snapshot->create_modules = std::move(module_capture);
    }
    finish_detail("detail Create module index");
    if (retained_snapshot) {
        constexpr std::size_t metadata_cap = 64 * 1024 * 1024;
        for (auto& input : retained_snapshot->inputs) {
            std::size_t bytes = input.cached_proof.retained_bytes();
            for (const auto& [index, row] : input.cached->rows) bytes += 4 * row.dump(-1, ' ', false, Json::error_handler_t::replace).size() + 512;
            for (const auto& [index, samples] : input.cached->coverage) bytes += samples.capacity() * sizeof(ImageCoverageSample) + 512;
            if (bytes > metadata_cap - std::min(metadata_cap, retained_snapshot->metadata)) {
                input.cached = std::make_shared<Input::Replay>(); input.cached_proof = {};
            } else retained_snapshot->metadata += bytes;
        }
    }
    const bool stale_scores = captured_inputs->rejected_dropped || std::ranges::any_of(document.at("symbols"), [](const auto& row) { return row.value("scores_out_of_date", false); });
    if (stale_scores) document["scores_out_of_date"] = true;
    if (captured_inputs->rejected_dropped) document["rejected_inputs_omitted"] = captured_inputs->rejected_dropped;
    report.writing_pending = !captured_inputs->writing.empty();
    if (report.writing_pending)
        document["writing_inputs"] = captured_inputs->writing;
    const auto final_row_count = document.at("symbols").size();
    finish_detail("detail replay metadata charge");
    finish_part("findings", final_row_count);
    report.findings = row_findings + report.not_built;
    report.unreadable = rejected_count;
    std::ostringstream text;
    text.exceptions(std::ios::badbit | std::ios::failbit);
    if (!peer_inventory_complete)
        text << "Other inputs could not be checked. Focused pairing and reference results may be out of date.\n";
    else if (stale_scores)
        text << "Scores are out of date for evicted objects. Press Refresh to read them again.\n";
    if (captured_inputs->rejected_dropped) text << captured_inputs->rejected_dropped
        << " rejected-input details omitted from the retained snapshot; the unreadable count is complete. Press Refresh to read them again.\n";
    if (unused_library_members)
        text << unused_library_members
             << (unused_library_members == 1 ? " object in a library the original does not use\n"
                                             : " objects in libraries the original does not use\n");
    for (const auto& [library, count] : ambiguous_libraries)
        text << library << ": " << count
             << (count == 1 ? " object in a library has" : " objects in libraries have")
             << " more than one possible object. Choose the object in the tree to review it.\n";
    for (const auto& decision : unused_object_decisions) {
        text << "Saved " << decision.at("kind").get_ref<const std::string&>() << " for "
             << decision.at("object").get_ref<const std::string&>() << ": "
             << decision.at("name").get_ref<const std::string&>();
        if (const auto reason = decision.find("reason"); reason != decision.end())
            text << " is " << reason->get_ref<const std::string&>();
        else
            text << " does not apply to any current object";
        if (decision.value("from_last_complete_run", false))
            text << " (from the last complete comparison)";
        else if (decision.value("from_previous_run", false))
            text << " (from the previous comparison of this object)";
        text << ".\n";
    }
    text << settings_notes;
    for (const auto& row : captured->skipped_libraries)
        text << (row.contains("unread_modules") ? "Partly read library file " : "Skipped library file ")
             << row.at("path").get_ref<const std::string&>() << " in library folder "
             << row.at("library_path").get_ref<const std::string&>()
             << (row.contains("unread_modules") ? ". " : ". It could not be read: ")
             << row.at("error").get_ref<const std::string&>() << '\n';
    if (options.focus_object) {
        text << "Focused comparison of " << options.focus_object->first;
        if (!options.focus_object->second.empty()) text << " (" << options.focus_object->second << ')';
        text << '\n';
    }
    text << "Image mode: " << inputs.size() << " inputs";
    if (rejected_count) text << " (" << rejected_count << " unreadable)";
    text << ", "
         << counts["base_symbols"] << " rebuilt definitions\n"
         << counts["paired"] << " paired (" << counts["matched"] << " matched, " << counts["differing"]
         << " differing, " << counts["incomplete"] << " incomplete, " << counts["extent_unconfirmed"]
         << " extent-unconfirmed, ";
    if (const auto matching = counts["bytes_match"]) text << matching << " bytes match (size unknown), ";
    text << counts["placement_only"] << " placement-only), " << counts["unpaired"]
         << " no pair, " << counts["ambiguous"] << " ambiguous, " << counts["numbered"] << " numbered compiler names\n"
         << counts["ownership_disagreements"] << " ownership disagreements, " << counts["defined_elsewhere"]
         << " defined elsewhere, " << counts["omitted"] << " omitted by a replicated policy";
    if (!options.focus_object)
        text << ", " << report.not_built << " mapped symbols no object defines, "
             << summary["not_compared"].get<std::size_t>() << " not compared because their module has no rebuilt object";
    text << '\n';
    if (const auto matching = counts["bytes_match"]) text << matching << " bytes match (size unknown)\n";
    text << repeated_base_flags_text(repeated_base_flags);
    text << image_figures_text(summary) << '\n';
    if (!options.focus_object)
        text << "Overview: " << overview_bytes["matched"] << " matched, " << overview_bytes["differing"] << " differing, "
         << overview_bytes["omitted"] << " omitted, " << overview_bytes["mapped"] << " mapped but not compared, " << overview_bytes["unmapped"]
         << " unmapped bytes\n";
    const auto counted = [&](std::string_view key) {
        const auto found = counts.find(std::string(key));
        return found == counts.end() ? std::size_t{0} : found->second;
    };
    if (const auto value = counted("not_owned"))
        text << "No module owns " << value << (value == 1 ? " symbol" : " symbols")
             << " paired by name; the mapping is unchanged.\n";
    if (const auto value = counted("several_objects"))
        text << value << " in several objects: remove the stale object, or create a module for the one that should own it\n";
    if (!stranded_names.empty())
        text << summary["stranded_object_decisions"].get<std::size_t>()
             << " pairs and masks saved for an object before it had a module no longer apply: " << stranded_names << '\n';
    text << "Effective original coverage: " << effective_overview_bytes["matching"] << " matching, "
         << effective_overview_bytes["differing"] << " differing, " << effective_overview_bytes["omitted"] << " omitted, "
         << effective_overview_bytes["excluded"]
         << " excluded, " << effective_overview_bytes["mapped"] << " mapped but not compared, "
         << effective_overview_bytes["unmapped"] << " unmapped bytes (no new exact-match credit)\n";
    text << "Listed masks: " << (mask_registry.enabled() ? "on" : "off") << "; raw states and overview retained; "
         << document["masking"]["resolved_own_target_bytes"] << " target / "
         << document["masking"]["resolved_own_base_bytes"] << " rebuilt own mask bytes resolved (kind counts may overlap)\n";
    text << "Criteria: name=" << criteria.name << "; mapped-address=" << criteria.mapped_address
         << "; data-value=" << criteria.data_value << "; addend=" << criteria.addend << "; storage=" << criteria.storage
         << "; relocation-type=" << criteria.type << "; relax-externals=" << criteria.relax_externals
         << "; padding=" << padding_policy_name(comparison.padding) << '\n';
    for (unsigned kind = 0; kind < 6; ++kind) {
        const auto key = diff_mask_kind_name(static_cast<DiffMaskKind>(kind));
        const auto& count = document.at("masking").at("bytes_by_kind").at(std::string(key));
        const auto target = count.at("target_bytes").get<std::uint64_t>();
        const auto base = count.at("base_bytes").get<std::uint64_t>();
        if (target || base)
            text << "listed " << key << ": " << target << " target / " << base << " rebuilt own bytes\n";
    }
    for (const auto& definition : document.at("masking").at("definitions"))
        text << "mask " << definition.at("id").get_ref<const std::string&>() << " ["
             << definition.at("kind").get_ref<const std::string&>() << "; "
             << definition.at("usefulness").get_ref<const std::string&>()
             << "]: " << definition.at("note").get_ref<const std::string&>() << '\n';
    for (const auto& row : document["symbols"])
        if (row.contains("masked") && !row["masked"].is_null())
            text << "masked " << row["name"].get<std::string>() << ": " << row["strict_percent"] << "% raw strict / "
                 << row["effective_strict_percent"] << "% effective strict; "
                 << row["code_only_percent"] << "% raw code-only / " << row["effective_code_only_percent"]
                 << "% effective code-only; " << (json_text_is(row["effective_state"], "bytes-match") ? "bytes match (size unknown)"
                     : json_text_is(row["effective_state"], "several-objects") ? "in several objects"
                     : row["effective_state"].get<std::string>()) << '\n';
    for (const auto& input : document.at("inputs"))
        if (input.at("type_server_selected").get<bool>())
            text << "type evidence " << input.at("path").get<std::string>() << ": "
                 << (input.at("type_diagnostic").is_string() ? input.at("type_diagnostic").get<std::string>()
                                                             : "read")
                 << '\n';
    for (const auto& row : document["symbols"])
        if (!row.value("own",false) && json_text_is(row.at("state"), "unpaired")) {
            text << row.at("input").get<std::string>() << ": " << row.at("name").get<std::string>()
                 << (row.value("referenced_in_objects", false) ? ": No pair. Your objects refer to it."
                                                             : ": No pair. Nothing in your objects refers to it.");
            for (const auto& reason : row["diagnostics"])
                if (const auto& line = reason.get_ref<const std::string&>(); !line.starts_with("No pair.")) text << ' ' << line << '.';
            text << '\n';
        }
    for (const auto& row : document["symbols"])
        if (row.contains("data_record_scope")) {
            const auto& scope = row["data_record_scope"];
            text << "data scope " << row["name"].get<std::string>() << ": " << row["target_bytes"] << " / "
                 << row["base_bytes"] << " B logical; " << row["allocation_target_bytes"] << " / "
                 << row["allocation_base_bytes"] << " B allocation; unclassified tails "
                 << scope["target"]["unclassified_trailing_bytes"] << " / "
                 << scope["base"]["unclassified_trailing_bytes"] << " B; allocation "
                 << row["allocation_strict_percent"] << "% strict (all bytes retained)\n";
        }
    for (const auto& row : document["symbols"]) {
        if (!row.contains("ownership") || row.at("ownership").at("finding").get_ref<const std::string&>() != "ownership-disagreement") continue;
        text << "ownership " << row["name"].get<std::string>() << " in " << row["input"].get<std::string>()
             << ": mapped in " << row["module_id"].get<std::string>() << ", move to "
             << row["ownership"]["suggested_module"].get<std::string>() << '\n';
    }
    for (const auto& row : document["symbols"]) {
        if (!row.contains("locate")) continue;
        for (const auto& c : row["locate"]) {
            std::ostringstream similarity;
            similarity.exceptions(std::ios::badbit | std::ios::failbit);
            similarity.precision(1);
            similarity << std::fixed << c["similarity"].get<double>();
            text << "locate " << row["name"].get<std::string>() << ": "
                 << (c.contains("name") ? c["name"].get<std::string>() : std::string("unmapped code"))
                 << " at rva 0x" << std::hex << c["rva"].get<std::uint32_t>() << std::dec << ", "
                 << similarity.str() << "% similar" << (c["tied"].get<bool>() ? ", tied" : "") << '\n';
        }
    }
    for (const auto& entry : document["rejected_inputs"])
        text << "unreadable " << entry["path"].get<std::string>() << ": " << entry["error"].get<std::string>() << '\n';
    for (const auto& entry : document["not_built"])
        for (const auto& symbol : entry["symbols"]) {
            const auto& module = entry["module"].get_ref<const std::string&>();
            text << "no object defines, in ";
            if (label_sites)
                label_sites->text.push_back({static_cast<std::size_t>(text.tellp()), module.size(),
                                             entry["module_id"].get<std::string>()});
            text << module << ": " << symbol["name"].get<std::string>() << '\n';
        }
    report.label_sites = std::move(label_sites);
    text << own_notes;
    text << object_order_text(document.at("inputs"));
    report.text = text.str();
    finish_part("text", final_row_count, report.json.capacity());
    // Stream last, once nothing else can refuse the report.
    if (options.json_sink) report_json::stream(options.json_sink, document, 2, "\n");
    else {
        if (options.spool_report_json)
            report.spooled_json = options.spool_report_json(final_row_count, [&](const ImageReportJsonSink& sink) {
                report_json::stream([&](std::string_view bytes) {
                    detail::task_checkpoint(control);
                    sink(bytes);
                }, document, 2, "\n");
            });
        if (!report.spooled_json) report.json = report_json::dump(document, 2, "\n");
    }
    finish_part("dump", final_row_count, report.json.capacity());
    document = nullptr;
    finish_part("release report rows", 0, report.json.capacity());
    if (options.detail_bytes && !options.json_sink) report.details = captures.finish(report.json_bytes());
    finish_part("captures.finish", 0, report.json.capacity());
    if (retained_snapshot)
        report.inputs.data_ = retained_snapshot;
    report.inventory = captured_inputs->inventory;
    for (auto& stamp : report.inventory) {
        const auto root = options.rebuilt_root.value_or(options.rebuilt_object ? options.rebuilt_object->parent_path() : std::filesystem::path{});
        const auto file = resolve_settings_path(root, stamp.path);
        if (image_object_stamp(file, stamp.path) != stamp) stamp.valid = false;
    }
    if(options.capture_name_proposals) {
        const auto root=options.rebuilt_root.value_or(options.rebuilt_object?options.rebuilt_object->parent_path():std::filesystem::path{});
        const auto text_path=[](const std::filesystem::path& path){const auto text=std::filesystem::absolute(path).u8string();return std::string(reinterpret_cast<const char*>(text.data()),text.size());};
        std::vector<NameProposal::ObjectStamp> objects;objects.reserve(report.inventory.size());
        for(const auto& stamp:report.inventory)objects.push_back({text_path(resolve_settings_path(root,stamp.path)),std::to_string(stamp.size),std::to_string(stamp.write_time)});
        guard_name_proposals(report.name_proposals,std::move(objects),options.rebuilt_root?text_path(*options.rebuilt_root):std::string{});
    }
    report.inputs_reused = inputs_reused;
    report.comparisons_reused = comparisons_reused;
    report.comparisons_computed = comparisons_computed;
    report.normalizations_reused = normalizations_reused;
    report.normalizations_computed = normalizations_computed;
    report.objects_reused = objects_reused;
    report.objects_loaded = objects_loaded;
    report.objects_computed = objects_computed;
    if (results) report.retained_object_result_bytes = results->bytes;
    report.object_results = std::move(results);
    if (retain_report_dependencies && analysis_context && !options.json_sink)
        report.dependencies = ImageDependencyBuilder::complete(model, report, *analysis_context, report_dependencies,
                                                               options.dependency_bytes, control);
    finish_part("inventory and dependencies", 0, report.json.capacity());
    co_return report;
}
} // namespace diffzilla::diff
