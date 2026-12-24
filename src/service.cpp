#include "storage_preview.hpp"
#include "diff_name_proposals_json.hpp"
#include "create_module.hpp"
#include "diff_image_store.hpp"
#include "diff_project.hpp"
#include "diffzilla/relocation_conversion.hpp"
#include "data_view.hpp"
#include "compiler_proof_bytes.hpp"
#include "diffzilla/service.hpp"
#include "diffzilla/diff_object_settings.hpp"
#include "diff_library_paths.hpp"
#include "diffzilla/fold.hpp"
#include "diffzilla/replicated.hpp"
#include "project_transaction.hpp"
#include "rpc_codec.hpp"
#include "service_lease.hpp"
#include "portable_path.hpp"
#include "import_io.hpp"
#include "switch_storage_v2.hpp"
#include "switch_storage_budget.hpp"
#include "operations_execution.hpp"
#include "source_classification.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <thread>
#include <limits>
#include <mutex>
#include <random>
#include <map>
#include <set>
#include <unordered_set>
#include <tuple>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace diffzilla {
namespace {
namespace fs = std::filesystem;
using rpc::Json;

[[noreturn]] void fail(ServiceErrorCode code, std::string_view message)
{
    throw ServiceError(code, "mapping service: " + std::string(message));
}

std::string path_text(const fs::path& path)
{
    const auto value = path.generic_u8string();
    return {reinterpret_cast<const char*>(value.data()), value.size()};
}

bool component_equal(const fs::path& left, const fs::path& right)
{
#ifdef _WIN32
    return CompareStringOrdinal(left.c_str(), -1, right.c_str(), -1, TRUE) == CSTR_EQUAL;
#else
    return left == right;
#endif
}

bool contained(const fs::path& root, const fs::path& path)
{
    auto item = path.begin();
    for (const auto& component : root) {
        if (item == path.end() || !component_equal(component, *item)) return false;
        ++item;
    }
    return true;
}

fs::path checked_path(const fs::path& input, const std::vector<fs::path>& roots, bool missing)
{
    if (!input.is_absolute()) fail(ServiceErrorCode::InvalidPath, "an absolute configured-root path is required");
    for (const auto& component : input)
        if (component == "..") fail(ServiceErrorCode::InvalidPath, "parent traversal is not allowed");
    const auto path = input.lexically_normal();
    fs::path current;
    for (const auto& component : path) { current /= component; detail::service_no_link(current); }
    if (!missing && !fs::exists(path)) fail(ServiceErrorCode::InvalidPath, "path does not exist");
    const auto canonical = fs::weakly_canonical(path);
    if (!std::ranges::any_of(roots, [&](const fs::path& root) { return contained(root, canonical); }))
        fail(ServiceErrorCode::InvalidPath, "path lies outside the configured roots");
    return canonical;
}

void normalize_roots(std::vector<fs::path>& roots)
{
    for (auto& root : roots) {
        const auto absolute = fs::absolute(root).lexically_normal();
        fs::path current;
        for (const auto& component : absolute) { current /= component; detail::service_no_link(current); }
        if (!fs::is_directory(absolute)) fail(ServiceErrorCode::InvalidPath, "configured roots must be existing directories");
        root = fs::canonical(absolute);
    }
}

void project_budget(const fs::path& root, const ServiceLimits& limits)
{
    std::uint64_t bytes = 0;
    std::size_t files = 0;
    const auto io_root = detail::physical_path(root);
    for (fs::recursive_directory_iterator item(io_root), end; item != end; ++item) {
        const auto relative = item->path().lexically_relative(io_root);
        const auto first = path_text(*relative.begin());
        if (first == ".git" || first == ".local" || first == "out") {
            if (item->is_directory()) item.disable_recursion_pending();
            continue;
        }
        detail::service_no_link(item->path());
        if (!item->is_regular_file() || (item->path().extension() != ".toml" && item->path().extension() != ".csv")) continue;
        const auto size = item->file_size();
        if (++files > limits.project_files || size > limits.project_bytes - bytes)
            fail(ServiceErrorCode::LimitExceeded, "project metadata exceeds the service limit");
        bytes += size;
    }
}

std::int64_t now_seconds()
{
    return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

bool digest_valid(std::string_view value)
{
    return value.size() == 64 && std::ranges::all_of(value, [](unsigned char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}

void text(std::string_view value, std::string_view name, bool empty = false)
{
    validate_metadata_text(value);
    if ((!empty && value.empty()) || value.size() > rpc::text_field_limit)
        fail(ServiceErrorCode::InvalidRequest, std::string(name) + " is empty or too long");
}

enum class EntityKind { Module, Section, Contribution, Symbol, Type, Reference, Source, Alias, Evidence, Range, FoldGroup, FoldMember, ComparisonUnit, FoldEmission, FoldChoice, FoldProof };
struct Dependency {
    EntityKind kind;
    StableId id;
    std::string fingerprint;
};
struct ReadSet {
    bool full_base = false;
    std::vector<Dependency> values;
};

Json semantic(Json value)
{
    value.erase("file"); value.erase("line");
    return value;
}

template<class T> std::optional<Json> find_record(const std::vector<T>& records, std::string_view id)
{
    const auto found = std::ranges::find(records, id, &T::id);
    if (found == records.end()) return std::nullopt;
    return semantic(rpc::encode(*found));
}

std::optional<Json> entity(const Project& project, EntityKind kind, std::string_view id)
{
    switch (kind) {
    case EntityKind::Module: return find_record(project.modules, id);
    case EntityKind::Section: return find_record(project.sections, id);
    case EntityKind::Contribution: return find_record(project.contributions, id);
    case EntityKind::Symbol: return find_record(project.symbols, id);
    case EntityKind::Type: return find_record(project.types, id);
    case EntityKind::Reference: return find_record(project.references, id);
    case EntityKind::FoldGroup: return find_record(project.fold_groups,id);
    case EntityKind::FoldMember: return find_record(project.fold_members,id);
    case EntityKind::ComparisonUnit: return find_record(project.comparison_units,id);
    case EntityKind::FoldEmission: return find_record(project.fold_emissions,id);
    case EntityKind::FoldChoice: return find_record(project.fold_choices,id);
    case EntityKind::FoldProof:
        if(std::ranges::find(project.fold_groups,id,&FoldGroup::id)==project.fold_groups.end()) return std::nullopt;
        return Json(fold_dependency_digest(project,id));
    default: break;
    }
    const auto metadata = kind == EntityKind::Source ? MetadataKind::Source
        : kind == EntityKind::Alias ? MetadataKind::Alias
        : kind == EntityKind::Evidence ? MetadataKind::Evidence : MetadataKind::Range;
    for (const auto& table : project.extra_tables) {
        if (metadata_kind(table.path) != metadata) continue;
        for (const auto& row : table.rows) if (!row.empty() && row[0] == id) return Json(row);
    }
    return std::nullopt;
}

std::string fingerprint(const Project& project, EntityKind kind, std::string_view id)
{
    const auto value = entity(project, kind, id);
    return value ? sha256(value->dump()) : std::string{};
}

void dependency(ReadSet& reads, const Project& project, EntityKind kind, std::string_view id)
{
    if (id.empty()) return;
    if (std::ranges::any_of(reads.values, [&](const Dependency& value) { return value.kind == kind && value.id == id; })) return;
    reads.values.push_back({kind, std::string(id), fingerprint(project, kind, id)});
}

void provenance_dependencies(ReadSet& reads, const Project& project, std::string_view provenance)
{
    const auto colon = provenance.rfind(':');
    if (colon != provenance.npos) dependency(reads, project, EntityKind::Source, provenance.substr(0, colon));
}

void allocation_dependencies(ReadSet& reads, const Project& project, std::string_view id)
{
    dependency(reads, project, EntityKind::Contribution, id);
    const auto found = std::ranges::find(project.contributions, id, &Contribution::id);
    if (found == project.contributions.end()) return;
    dependency(reads, project, EntityKind::Module, found->module_id);
    dependency(reads, project, EntityKind::Section, found->section_id);
    provenance_dependencies(reads, project, found->provenance);
}

void symbol_dependencies(ReadSet& reads, const Project& project, std::string_view id)
{
    dependency(reads, project, EntityKind::Symbol, id);
    const auto found = std::ranges::find(project.symbols, id, &ProjectSymbol::id);
    if (found == project.symbols.end()) return;
    allocation_dependencies(reads, project, found->contribution_id);
    // The module whose object defines an absolute symbol.
    dependency(reads, project, EntityKind::Module, found->absolute_module_id);
    dependency(reads, project, EntityKind::Type, found->type_id);
    provenance_dependencies(reads, project, found->provenance);
}

void target_dependencies(ReadSet& reads, const Project& project, std::string_view id)
{
    if (id.starts_with("anchor:")) allocation_dependencies(reads, project, id.substr(7));
    else symbol_dependencies(reads, project, id);
}

// The record of a library alias, the module that declares it and its default symbol.
void alias_dependencies(ReadSet& reads, const Project& project, std::string_view id)
{
    if (id.empty()) return;
    dependency(reads, project, EntityKind::Evidence, id);
    const auto row = entity(project, EntityKind::Evidence, id);
    if (!row || row->size() != 6 || (*row)[1] != "weak-external-v1") return;
    target_dependencies(reads, project, (*row)[2].get<std::string>());
    const auto detail = Json::parse((*row)[5].get<std::string>(), nullptr, false);
    if (!detail.is_object()) return;
    if (detail.value("unit_kind", std::string{}) == "module")
        dependency(reads, project, EntityKind::Module, detail.value("unit", std::string{}));
}

void reference_dependencies(ReadSet& reads, const Project& project, std::string_view id)
{
    dependency(reads, project, EntityKind::Reference, id);
    const auto found = std::ranges::find(project.references, id, &ProjectReference::id);
    if (found == project.references.end()) return;
    allocation_dependencies(reads, project, found->contribution_id);
    target_dependencies(reads, project, found->target_id);
    alias_dependencies(reads, project, found->alias_id);
    provenance_dependencies(reads, project, found->provenance);
}

void fold_dependencies(ReadSet& reads,const Project& project,EntityKind kind,std::string_view id)
{
    if(id.empty()) return;
    if(std::ranges::any_of(reads.values,[&](const auto& value){return value.kind==kind && value.id==id;})) return;
    dependency(reads,project,kind,id);
    if(kind==EntityKind::FoldGroup || kind==EntityKind::FoldProof) {
        const auto g=std::ranges::find(project.fold_groups,id,&FoldGroup::id);
        if(g==project.fold_groups.end()) return;
        dependency(reads,project,EntityKind::FoldProof,id);
        symbol_dependencies(reads,project,g->body_symbol_id);allocation_dependencies(reads,project,g->contribution_id);
        dependency(reads,project,EntityKind::Evidence,g->evidence_id);provenance_dependencies(reads,project,g->provenance);
        for(const auto& m:project.fold_members) if(m.group_id==id) fold_dependencies(reads,project,EntityKind::FoldMember,m.id);
        for(const auto& r:project.references) {
            const auto target=r.target_id.empty()?std::optional<Rva>{}:project_symbol_rva(project,r.target_id);
            const auto destination=target?std::optional<std::int64_t>{std::int64_t(target->value)+r.addend}:std::nullopt;
            const auto inside=[&](std::int64_t at){return at>=g->start.value && at<std::int64_t(g->start.value)+static_cast<std::int64_t>(g->size);};
            if(inside(r.source.value) || (destination && inside(*destination))) reference_dependencies(reads,project,r.id);
        }
    } else if(kind==EntityKind::FoldMember) {
        const auto m=std::ranges::find(project.fold_members,id,&FoldMember::id);if(m==project.fold_members.end()) return;
        fold_dependencies(reads,project,EntityKind::FoldGroup,m->group_id);
        dependency(reads,project,EntityKind::Evidence,m->evidence_id);provenance_dependencies(reads,project,m->provenance);
        for(const auto& e:project.fold_emissions) if(e.member_id==id) fold_dependencies(reads,project,EntityKind::FoldEmission,e.id);
        for(const auto& c:project.fold_choices) if(c.target_member_id==id || c.source_id==id) fold_dependencies(reads,project,EntityKind::FoldChoice,c.id);
    } else if(kind==EntityKind::ComparisonUnit) {
        const auto u=std::ranges::find(project.comparison_units,id,&ComparisonUnit::id);if(u==project.comparison_units.end()) return;
        dependency(reads,project,EntityKind::Module,u->module_id);provenance_dependencies(reads,project,u->provenance);
    } else if(kind==EntityKind::FoldEmission) {
        const auto e=std::ranges::find(project.fold_emissions,id,&FoldEmission::id);if(e==project.fold_emissions.end()) return;
        fold_dependencies(reads,project,EntityKind::FoldMember,e->member_id);
        fold_dependencies(reads,project,EntityKind::ComparisonUnit,e->unit_id);provenance_dependencies(reads,project,e->provenance);
        for(const auto& c:project.fold_choices) if(c.source_id==id) fold_dependencies(reads,project,EntityKind::FoldChoice,c.id);
    } else if(kind==EntityKind::FoldChoice) {
        const auto c=std::ranges::find(project.fold_choices,id,&FoldReferenceChoice::id);if(c==project.fold_choices.end()) return;
        reference_dependencies(reads,project,c->reference_id);fold_dependencies(reads,project,EntityKind::ComparisonUnit,c->unit_id);
        fold_dependencies(reads,project,EntityKind::FoldMember,c->target_member_id);
        if(c->context!=FoldSourceContext::Canonical) fold_dependencies(reads,project,
            c->context==FoldSourceContext::Member?EntityKind::FoldMember:EntityKind::FoldEmission,c->source_id);
        dependency(reads,project,EntityKind::Evidence,c->evidence_id);provenance_dependencies(reads,project,c->provenance);
    }
}

template<class T> bool specified(const OptionalPatch<T>& value) { return !std::holds_alternative<std::monostate>(value); }

ReadSet read_set(const Project& project, std::span<const Operation> operations)
{
    ReadSet result;
    for (const auto& operation : operations) std::visit([&](const auto& value) {
        using T = std::decay_t<decltype(value)>;
        if constexpr (std::is_same_v<T, ModuleOperation> || std::is_same_v<T, TypeOperation>) {
            if (value.mode != EditMode::Update) { result.full_base = true; return; }
            dependency(result, project, std::is_same_v<T, ModuleOperation> ? EntityKind::Module : EntityKind::Type, value.id);
        } else if constexpr (std::is_same_v<T, SymbolOperation>) {
            if (value.mode != EditMode::Update || value.patch.contribution_id || value.patch.binding || value.patch.lead || specified(value.patch.rva)) {
                result.full_base = true; return;
            }
            symbol_dependencies(result, project, value.id);
            if (value.patch.type_id) dependency(result, project, EntityKind::Type, *value.patch.type_id);
            if (value.patch.absolute_module_id) dependency(result, project, EntityKind::Module, *value.patch.absolute_module_id);
            if (value.patch.provenance) provenance_dependencies(result, project, *value.patch.provenance);
        } else if constexpr (std::is_same_v<T, RelocationOperation>) {
            if (value.mode != EditMode::Update || value.patch.contribution_id || value.patch.source || value.patch.kind) {
                result.full_base = true; return;
            }
            reference_dependencies(result, project, value.id);
            if (value.patch.target_id) target_dependencies(result, project, *value.patch.target_id);
            if (value.patch.alias_id) alias_dependencies(result, project, *value.patch.alias_id);
            if (value.patch.provenance) provenance_dependencies(result, project, *value.patch.provenance);
        } else if constexpr (std::is_same_v<T, RebindOperation>) {
            reference_dependencies(result, project, value.id);
            if (std::ranges::find(project.contributions, value.to, &Contribution::id) != project.contributions.end())
                allocation_dependencies(result, project, value.to);
            else target_dependencies(result, project, value.to);
        } else if constexpr(std::is_same_v<T,FoldVerifyOperation>) {
            fold_dependencies(result,project,EntityKind::FoldGroup,value.id);
        } else if constexpr(std::is_same_v<T,FoldGroupOperation>) {
            if(value.id.empty()) {result.full_base=true;return;}
            fold_dependencies(result,project,EntityKind::FoldGroup,value.id);
            if(value.patch.body_symbol_id) symbol_dependencies(result,project,*value.patch.body_symbol_id);
            if(value.patch.contribution_id) allocation_dependencies(result,project,*value.patch.contribution_id);
            if(value.patch.evidence_id) dependency(result,project,EntityKind::Evidence,*value.patch.evidence_id);
            if(value.patch.provenance) provenance_dependencies(result,project,*value.patch.provenance);
        } else if constexpr(std::is_same_v<T,FoldMemberOperation>) {
            if(value.id.empty()) {result.full_base=true;return;}
            fold_dependencies(result,project,EntityKind::FoldMember,value.id);
            if(value.patch.group_id) fold_dependencies(result,project,EntityKind::FoldGroup,*value.patch.group_id);
            if(value.patch.evidence_id) dependency(result,project,EntityKind::Evidence,*value.patch.evidence_id);
            if(value.patch.provenance) provenance_dependencies(result,project,*value.patch.provenance);
        } else if constexpr(std::is_same_v<T,ComparisonUnitOperation>) {
            if(value.id.empty()) {result.full_base=true;return;}
            fold_dependencies(result,project,EntityKind::ComparisonUnit,value.id);
            if(value.patch.module_id) dependency(result,project,EntityKind::Module,*value.patch.module_id);
            if(value.patch.provenance) provenance_dependencies(result,project,*value.patch.provenance);
            for(const auto& e:project.fold_emissions) if(e.unit_id==value.id) fold_dependencies(result,project,EntityKind::FoldEmission,e.id);
        } else if constexpr(std::is_same_v<T,FoldEmissionOperation>) {
            if(value.id.empty()) {result.full_base=true;return;}
            fold_dependencies(result,project,EntityKind::FoldEmission,value.id);
            if(value.patch.member_id) fold_dependencies(result,project,EntityKind::FoldMember,*value.patch.member_id);
            if(value.patch.unit_id) fold_dependencies(result,project,EntityKind::ComparisonUnit,*value.patch.unit_id);
            if(value.patch.provenance) provenance_dependencies(result,project,*value.patch.provenance);
        } else if constexpr(std::is_same_v<T,FoldReferenceChoiceOperation>) {
            if(value.id.empty()) {result.full_base=true;return;}
            fold_dependencies(result,project,EntityKind::FoldChoice,value.id);
            if(value.patch.reference_id) reference_dependencies(result,project,*value.patch.reference_id);
            if(value.patch.unit_id) fold_dependencies(result,project,EntityKind::ComparisonUnit,*value.patch.unit_id);
            if(value.patch.target_member_id) fold_dependencies(result,project,EntityKind::FoldMember,*value.patch.target_member_id);
            if(value.patch.source_id) {
                fold_dependencies(result,project,EntityKind::FoldMember,*value.patch.source_id);
                fold_dependencies(result,project,EntityKind::FoldEmission,*value.patch.source_id);
            }
            if(value.patch.evidence_id) dependency(result,project,EntityKind::Evidence,*value.patch.evidence_id);
            if(value.patch.provenance) provenance_dependencies(result,project,*value.patch.provenance);
        } else result.full_base = true;
    }, operation.data());
    return result;
}

void verify_reads(const ReadSet& reads, const Project& project)
{
    auto conflict = std::make_shared<ServiceConflict>();
    for (const auto& value : reads.values)
        if (fingerprint(project, value.kind, value.id) != value.fingerprint) conflict->record_ids.push_back(value.id);
    if (!conflict->record_ids.empty())
        throw ServiceError(ServiceErrorCode::Conflict, "mapping service: a record or dependency changed", std::move(conflict));
}

std::vector<StableId> semantic_changes(const Project& before, const Project& after)
{
    std::map<std::pair<EntityKind, StableId>, std::pair<std::string, std::string>> values;
    const auto add = [&](const Project& project, bool old) {
        const auto records = [&](EntityKind kind, const auto& rows) {
            for (const auto& row : rows) {
                auto& pair = values[{kind, row.id}];
                (old ? pair.first : pair.second) = sha256(semantic(rpc::encode(row)).dump());
            }
        };
        records(EntityKind::Module, project.modules); records(EntityKind::Section, project.sections);
        records(EntityKind::Contribution, project.contributions); records(EntityKind::Symbol, project.symbols);
        records(EntityKind::Type, project.types); records(EntityKind::Reference, project.references);
        records(EntityKind::FoldGroup,project.fold_groups);records(EntityKind::FoldMember,project.fold_members);
        records(EntityKind::ComparisonUnit,project.comparison_units);records(EntityKind::FoldEmission,project.fold_emissions);
        records(EntityKind::FoldChoice,project.fold_choices);
        for (const auto& table : project.extra_tables) {
            const auto kind = metadata_kind(table.path);
            if (!kind) continue;
            const auto entity_kind = *kind == MetadataKind::Source ? EntityKind::Source
                : *kind == MetadataKind::Alias ? EntityKind::Alias
                : *kind == MetadataKind::Evidence ? EntityKind::Evidence : EntityKind::Range;
            for (const auto& row : table.rows) if (!row.empty()) {
                auto& pair = values[{entity_kind, row[0]}];
                (old ? pair.first : pair.second) = sha256(Json(row).dump());
            }
        }
    };
    add(before, true); add(after, false);
    std::set<StableId> ids;
    for (const auto& [key, value] : values) if (value.first != value.second) ids.insert(key.second);
    if (before.name != after.name || before.schema_version != after.schema_version
        || before.required_features != after.required_features) ids.insert(before.id);
    if (rpc::encode(before.image) != rpc::encode(after.image)) ids.insert(before.image.id);
    return {ids.begin(), ids.end()};
}

// Pins and sealed history own charges independently of public registry handles.
struct FunctionBudget {
    std::mutex mutex;
    ServiceLimits limits;
    std::size_t count = 0, evidence = 0, retained = 0, staging = 0, operations = 0;
    std::map<const void*, std::size_t> project_counts;
    explicit FunctionBudget(ServiceLimits value) : limits(value) {}
};
struct FunctionCharge {
    std::shared_ptr<FunctionBudget> budget;
    const void* project = nullptr;
    std::size_t count = 0, evidence = 0, retained = 0, staging = 0, operations = 0;
    explicit FunctionCharge(std::shared_ptr<FunctionBudget> value) : budget(std::move(value)) {}
    ~FunctionCharge()
    {
        std::lock_guard lock(budget->mutex);
        budget->count -= count; budget->evidence -= evidence; budget->retained -= retained;
        budget->staging -= staging; budget->operations -= operations;
        if (count && --budget->project_counts.at(project) == 0) budget->project_counts.erase(project);
    }
    void admit(const void* coordinator, bool proposal)
    {
        std::lock_guard lock(budget->mutex);
        if (budget->operations >= budget->limits.function_operations)
            fail(ServiceErrorCode::LimitExceeded, "concurrent function operation limit reached");
        if (proposal) {
            const auto found = budget->project_counts.find(coordinator);
            const auto used = found == budget->project_counts.end() ? 0 : found->second;
            if (budget->count >= budget->limits.function_proposals || used >= budget->limits.function_proposals_per_project)
                fail(ServiceErrorCode::LimitExceeded, "The project reached its limit for open function proposals");
            ++budget->project_counts[coordinator]; ++budget->count; count = 1; project = coordinator;
        }
        ++budget->operations; operations = 1;
    }
    void resize(std::size_t new_evidence, std::size_t new_retained, std::size_t new_staging)
    {
        std::lock_guard lock(budget->mutex);
        const auto check = [](std::size_t total, std::size_t old, std::size_t next, std::size_t ceiling) {
            return next <= ceiling && total - old <= ceiling - next;
        };
        if (!check(budget->evidence, evidence, new_evidence, budget->limits.function_evidence_total_bytes)
            || !check(budget->retained, retained, new_retained, budget->limits.function_retained_bytes)
            || !check(budget->staging, staging, new_staging, budget->limits.function_staging_bytes))
            fail(ServiceErrorCode::LimitExceeded, "The function results, model or staging data reached a byte limit");
        budget->evidence = budget->evidence - evidence + new_evidence;
        budget->retained = budget->retained - retained + new_retained;
        budget->staging = budget->staging - staging + new_staging;
        evidence = new_evidence; retained = new_retained; staging = new_staging;
    }
    void finish_work()
    {
        std::lock_guard lock(budget->mutex);
        budget->operations -= operations; operations = 0;
        budget->staging -= staging; staging = 0;
    }
};
std::size_t sum_bytes(std::size_t left, std::size_t right)
{
    if (right > std::numeric_limits<std::size_t>::max() - left)
        fail(ServiceErrorCode::LimitExceeded, "function storage accounting overflow");
    return left + right;
}
std::size_t times_bytes(std::size_t bytes, std::size_t count)
{
    if (count && bytes > std::numeric_limits<std::size_t>::max() / count)
        fail(ServiceErrorCode::LimitExceeded, "function storage accounting overflow");
    return bytes * count;
}
std::size_t model_bytes(const Project& model)
{
    const auto bytes=project_model_bytes(model);
    if(bytes>std::numeric_limits<std::size_t>::max())
        fail(ServiceErrorCode::LimitExceeded,"project model accounting overflow");
    return static_cast<std::size_t>(bytes);
}

void discovery_limits(const DiscoveryLimits& value)
{
    const DiscoveryLimits maximum;
    const auto bounded = [](std::size_t used, std::size_t ceiling) { return used && used <= ceiling; };
    if (!bounded(value.bytes, maximum.bytes) || !bounded(value.instructions, maximum.instructions)
        || !bounded(value.blocks, maximum.blocks) || !bounded(value.edges, maximum.edges)
        || !bounded(value.queue, maximum.queue) || !bounded(value.table_entries, maximum.table_entries)
        || !bounded(value.tables, maximum.tables) || !bounded(value.results, maximum.results)
        || !bounded(value.proof_steps, maximum.proof_steps))
        fail(ServiceErrorCode::LimitExceeded, "Set each function discovery limit above zero and at or below the default");
}
std::size_t analysis_staging(const DiscoveryLimits& value)
{
    // Work queues, decoded instructions/proof state, output vectors and nested destinations.
    return sum_bytes(times_bytes(value.results, 128), sum_bytes(times_bytes(value.instructions, 256),
        sum_bytes(times_bytes(value.queue, 64), times_bytes(value.table_entries, 64))));
}
class FunctionControl {
    std::stop_source stop;
    std::mutex mutex;
    std::condition_variable wake;
    bool finished = false;
    std::unique_ptr<std::stop_callback<std::function<void()>>> external;
    std::jthread timer;
public:
    NativeTaskControl control;
    FunctionControl(std::chrono::seconds timeout, const NativeTaskControl* caller)
    {
        control.stop_token = stop.get_token();
        if (caller) {
            external = std::make_unique<std::stop_callback<std::function<void()>>>(caller->stop_token, [this] { stop.request_stop(); });
            control.progress = caller->progress;
            control.publishing = caller->publishing;
        }
        timer = std::jthread([this, deadline = std::chrono::steady_clock::now() + timeout] {
            std::unique_lock lock(mutex);
            if (!wake.wait_until(lock, deadline, [this] { return finished; })) { lock.unlock(); stop.request_stop(); }
        });
    }
    ~FunctionControl() { { std::lock_guard lock(mutex); finished = true; } wake.notify_all(); }
};

using ProgressHook = std::function<void(const NativeTaskProgress&)>;

// The synchronous requests that are running, for service.activity. The mutex is held only to change or copy a row,
// never while the request works, so a reader does not wait for a request.
class ActivityBoard {
public:
    struct Row {
        std::string method, project, path, operation_id, phase;
        std::chrono::steady_clock::time_point start;
        std::size_t completed = 0;
        std::optional<std::size_t> total;
    };
    std::uint64_t add(Row row)
    {
        std::lock_guard lock(mutex_);
        rows_.emplace(++next_, std::move(row));
        return next_;
    }
    void update(std::uint64_t id, const NativeTaskProgress& progress)
    {
        std::lock_guard lock(mutex_);
        if (const auto found = rows_.find(id); found != rows_.end()) {
            found->second.phase.assign(progress.phase);
            found->second.completed = progress.completed;
            found->second.total = progress.total;
        }
    }
    void remove(std::uint64_t id) { std::lock_guard lock(mutex_); rows_.erase(id); }
    std::vector<ServiceActivity> list() const
    {
        std::lock_guard lock(mutex_);
        const auto now = std::chrono::steady_clock::now();
        std::vector<ServiceActivity> result;
        for (const auto& [id, row] : rows_)
            result.push_back({row.method, row.project, row.path, row.operation_id,
                static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(now - row.start).count()),
                row.phase, row.completed, row.total});
        return result;
    }
private:
    mutable std::mutex mutex_;
    std::uint64_t next_ = 0;
    std::map<std::uint64_t, Row> rows_;
};

// One request on the board while it runs. Its progress hook is the one a NativeTaskControl takes.
class Activity {
    ActivityBoard& board_;
    std::uint64_t id_;
public:
    Activity(ActivityBoard& board, std::string method, std::string project, std::string path = {}, std::string operation_id = {})
        : board_(board), id_(board.add({std::move(method), std::move(project), std::move(path), std::move(operation_id),
                                        "waiting for the project", std::chrono::steady_clock::now(), 0, std::nullopt})) {}
    Activity(const Activity&) = delete;
    Activity& operator=(const Activity&) = delete;
    ~Activity() { board_.remove(id_); }
    ProgressHook hook() const { return [&board = board_, id = id_](const NativeTaskProgress& progress) { board.update(id, progress); }; }
    void report(std::string_view phase, std::size_t completed = 0, std::optional<std::size_t> total = std::nullopt) const
    {
        board_.update(id_, {phase, completed, total});
    }
};

// Existing ordinary operations retain their capacity/deadline behavior. V2
// work, or an explicit caller control, opts into the synchronous deadline.
// An observer only hears progress: it never turns the deadline on.
class SynchronousControl {
    std::unique_ptr<FunctionControl> deadline_;
    std::chrono::seconds timeout_;
    const NativeTaskControl* caller_;
    ProgressHook observer_;
public:
    NativeTaskControl control;
    SynchronousControl(std::chrono::seconds timeout, const NativeTaskControl* caller, bool proof = false, ProgressHook observer = {})
        : timeout_(timeout), caller_(caller), observer_(std::move(observer))
    {
        control.progress = observer_;
        if (caller || proof) enable();
    }
    const NativeTaskControl* get() const { return deadline_ ? &control : nullptr; }
    void enable()
    {
        if (!deadline_) {
            deadline_ = std::make_unique<FunctionControl>(timeout_, caller_);
            control = deadline_->control;
            if (observer_)
                control.progress = [observer = observer_, caller = control.progress](const NativeTaskProgress& progress) {
                    observer(progress);
                    if (caller) caller(progress);
                };
        }
    }
    // A phase for the observer alone; a caller hears only the phases it heard before.
    void report(std::string_view phase, std::size_t completed, std::optional<std::size_t> total = std::nullopt) const
    {
        detail::task_checkpoint(get());
        if (observer_) observer_({phase, completed, total});
    }
};

// Proof work and private editor histories are admitted before allocation. No eviction.
struct SynchronousBudget {
    std::mutex mutex;
    ServiceLimits limits;
    std::size_t operations = 0, staging = 0;
    explicit SynchronousBudget(ServiceLimits value) : limits(value) {}
};
class SynchronousCharge {
    std::shared_ptr<SynchronousBudget> budget_;
    std::size_t bytes_ = 0;
public:
    explicit SynchronousCharge(std::shared_ptr<SynchronousBudget> budget) : budget_(std::move(budget))
    {
        std::lock_guard lock(budget_->mutex);
        if (budget_->operations >= budget_->limits.synchronous_operations)
            fail(ServiceErrorCode::LimitExceeded, "concurrent synchronous operation limit reached");
        ++budget_->operations;
    }
    ~SynchronousCharge()
    {
        std::lock_guard lock(budget_->mutex);
        --budget_->operations; budget_->staging -= bytes_;
    }
    void resize(std::size_t bytes)
    {
        std::lock_guard lock(budget_->mutex);
        const auto ceiling = budget_->limits.synchronous_staging_bytes;
        if (bytes > ceiling || budget_->staging - bytes_ > ceiling - bytes)
            fail(ServiceErrorCode::LimitExceeded, "synchronous staging byte limit reached (requested="
                + std::to_string(bytes) + ", current=" + std::to_string(budget_->staging - bytes_)
                + ", ceiling=" + std::to_string(ceiling) + ")");
        budget_->staging = budget_->staging - bytes_ + bytes; bytes_ = bytes;
    }
};
bool has_switch_v2(const Project& project)
{
    for (const auto& table : project.extra_tables) {
        if (metadata_kind(table.path) != MetadataKind::Evidence) continue;
        for (const auto& row : table.rows)
            if (row.size() > 1 && (row[1] == "function-owned-switch-storage-v2" || row[1] == "function-owned-comparison-storage-v1" || row[1] == "reference-source-classification-v1" || row[1] == "ordinary-data-view-v1")) return true;
    }
    return false;
}
bool proposes_switch_v2(std::span<const Operation> operations)
{
    for (const auto& operation : operations) {
        const auto* metadata = std::get_if<MetadataOperation>(&operation.data());
        if (!metadata || metadata->kind != MetadataKind::Evidence) continue;
        const auto kind = metadata->fields.find("kind");
        if (kind != metadata->fields.end() && (kind->second == "function-owned-switch-storage-v2" || kind->second == "function-owned-comparison-storage-v1" || kind->second == "reference-source-classification-v1" || kind->second == "ordinary-data-view-v1")) return true;
    }
    return false;
}
// Model D, D22: an agent may propose a replicated group (its group, copy and role records), but only a person
// reviews, adopts or withdraws its policy, in the window or on the command line. So a service draft may not add,
// change or remove a policy review, its role pairs or its alias placements.
std::map<std::string_view, const std::vector<std::string>*> replicated_review_rows(const Project& project)
{
    std::map<std::string_view, const std::vector<std::string>*> rows;
    for (const auto& table : project.extra_tables) {
        if (metadata_kind(table.path) != MetadataKind::Evidence) continue;
        for (const auto& row : table.rows)
            if (row.size() > 1 && is_replicated_review_evidence_kind(row[1])) rows.emplace(row[0], &row);
    }
    return rows;
}
bool same_replicated_reviews(const Project& before, const Project& after)
{
    const auto a = replicated_review_rows(before), b = replicated_review_rows(after);
    return std::ranges::equal(a, b, [](const auto& x, const auto& y) { return x.first == y.first && *x.second == *y.second; });
}
constexpr std::string_view replicated_review_refusal =
    "replicated-review-person-only: a person reviews and adopts a replicated group in the window or with the replicated command";
void refuse_replicated_review(const Project& project, std::span<const Operation> operations)
{
    std::optional<std::map<std::string_view, const std::vector<std::string>*>> reviewed;
    for (const auto& operation : operations) {
        const auto* metadata = std::get_if<MetadataOperation>(&operation.data());
        if (!metadata || metadata->kind != MetadataKind::Evidence) continue;
        const auto kind = metadata->fields.find("kind");
        bool review = kind != metadata->fields.end() && is_replicated_review_evidence_kind(kind->second);
        if (!review) {
            if (!reviewed) reviewed = replicated_review_rows(project);
            review = reviewed->contains(metadata->id);
        }
        if (review)
            fail(ServiceErrorCode::InvalidRequest, std::string(replicated_review_refusal) + " (" + metadata->id + " is a policy review record)");
    }
}
// A compact receipt holds up to six copies of the saved metadata while it reads them.
std::size_t metadata_staging(const Project& project)
{
    std::size_t bytes = 0;
    for (const auto& file : project.files) bytes = sum_bytes(bytes, file.second.size());
    return times_bytes(bytes, 6);
}
std::size_t synchronous_staging(const Project& project, std::size_t copies, bool proof)
{
    // Core proof staging ceiling plus separately charged candidate/history copies.
    return proof ? sum_bytes(128 * 1024 * 1024, times_bytes(model_bytes(project), copies)) : 0;
}

// One edit/proof phase, not a sum of every historical full-model version.
// Four model equivalents cover the owned current/candidate, replace_model's
// temporary OR the two-sided record delta (including vector slack). The 128 MiB
// workspace covers proof indexes plus transient validation/diff/serialization
// indexes; these phases run sequentially. Pinned immutable inputs are borrowed.
// Payload expansion is separately reserved before candidate growth. Replay adds
// the actual retained undo/redo capacities, never cursor * full-project bytes.
std::size_t proof_edit_staging(const Project& project, std::span<const Operation> operations,
                               bool proof, std::uint64_t history = 0)
{
    if (!proof) return 0;
    if (history > std::numeric_limits<std::size_t>::max())
        fail(ServiceErrorCode::LimitExceeded, "editor history accounting overflow");
    const auto payload = operations.empty() ? 0 : rpc::encode_operations(operations).dump().size();
    // Short fields expand into string/vector/map slots as well as raw text;
    // reserve 64 bytes per encoded payload byte, separately from existing data.
    const auto grown_model = sum_bytes(model_bytes(project), times_bytes(payload, 64));
    return sum_bytes(128 * 1024 * 1024,
        sum_bytes(times_bytes(grown_model, 4), static_cast<std::size_t>(history)));
}

struct BulkBudget {
    std::mutex mutex;
    ServiceLimits limits;
    std::size_t count = 0, raw = 0, facts = 0, retained = 0, staging = 0, operations = 0, bulk_owners = 0;
    std::map<const void*, std::size_t> project_counts;
    explicit BulkBudget(ServiceLimits value) : limits(value) {}
};
struct BulkCharge {
    std::shared_ptr<BulkBudget> budget;
    const void* project = nullptr;
    std::size_t count = 0, raw = 0, facts = 0, retained = 0, staging = 0, operations = 0;
    bool history_growth_paid = false;
    bool bulk = false;
    explicit BulkCharge(std::shared_ptr<BulkBudget> value, bool large = false) : budget(std::move(value)), bulk(large) {
        if (bulk) { std::lock_guard lock(budget->mutex); ++budget->bulk_owners; }
    }
    ~BulkCharge()
    {
        std::lock_guard lock(budget->mutex);
        release_handle_locked();
        budget->raw -= raw; budget->facts -= facts; budget->retained -= retained;
        budget->staging -= staging; budget->operations -= operations;
        if (bulk) --budget->bulk_owners;
    }
    void release_handle_locked()
    {
        if (!count) return;
        budget->count -= count; count = 0;
        if (--budget->project_counts.at(project) == 0) budget->project_counts.erase(project);
    }
    void close_handle() { std::lock_guard lock(budget->mutex); release_handle_locked(); }
    void admit(const void* coordinator, bool handle)
    {
        std::lock_guard lock(budget->mutex);
        if (budget->operations >= budget->limits.import_operations)
            fail(ServiceErrorCode::LimitExceeded, "concurrent bulk change limit reached");
        if (handle) {
            const auto found = budget->project_counts.find(coordinator);
            const auto used = found == budget->project_counts.end() ? 0 : found->second;
            if (budget->count >= budget->limits.import_handles || used >= budget->limits.import_handles_per_project)
                fail(ServiceErrorCode::LimitExceeded, "bulk change handle limit reached");
            ++budget->project_counts[coordinator]; ++budget->count; count = 1; project = coordinator;
        }
        ++budget->operations; operations = 1;
    }
    void resize(std::size_t next_raw, std::size_t next_facts, std::size_t next_retained, std::size_t next_staging)
    {
        std::lock_guard lock(budget->mutex);
        const auto fits = [](std::size_t total, std::size_t old, std::size_t next, std::size_t ceiling) {
            return next <= ceiling && total - old <= ceiling - next;
        };
        const auto& l = budget->limits;
        const auto check = [&](std::string_view component, std::size_t total, std::size_t old,
                               std::size_t next, std::size_t owner_limit, std::size_t shared_limit) {
            if (next <= owner_limit && fits(total, old, next, shared_limit)) return;
            fail(ServiceErrorCode::LimitExceeded,
                "bulk change raw, facts, model or staging byte limit reached: " + std::string(component)
                + " requested=" + std::to_string(next) + " current=" + std::to_string(total)
                + " replaced=" + std::to_string(old) + " owner_limit=" + std::to_string(owner_limit)
                + " shared_limit=" + std::to_string(shared_limit));
        };
        // Check every reservation before changing any shared counters. The receipt
        // distinguishes one oversized owner from pressure due to other live owners.
        check("raw", budget->raw, raw, next_raw, l.import_raw_bytes, l.import_raw_bytes);
        check("facts", budget->facts, facts, next_facts,
            bulk ? l.bulk_import_facts_bytes : l.import_facts_bytes,
            budget->bulk_owners ? l.bulk_import_facts_bytes : l.import_facts_bytes);
        check("retained", budget->retained, retained, next_retained,
            bulk ? l.bulk_import_retained_bytes : l.import_retained_bytes,
            budget->bulk_owners ? l.bulk_import_retained_bytes : l.import_retained_bytes);
        check("staging", budget->staging, staging, next_staging,
            bulk ? l.bulk_import_staging_bytes : l.import_staging_bytes,
            budget->bulk_owners ? l.bulk_import_staging_bytes : l.import_staging_bytes);
        budget->raw = budget->raw - raw + next_raw; raw = next_raw;
        budget->facts = budget->facts - facts + next_facts; facts = next_facts;
        budget->retained = budget->retained - retained + next_retained; retained = next_retained;
        budget->staging = budget->staging - staging + next_staging; staging = next_staging;
    }
    void finish_work()
    {
        std::lock_guard lock(budget->mutex);
        budget->operations -= operations; operations = 0;
        budget->staging -= staging; staging = 0;
    }
};

enum class IntentKind { Operations, SeedImports, Scan, Promotion, Reversal, Bulk };
struct IntentGroup {
    std::string description;
    std::vector<Operation> operations;
    std::vector<OperationEffect> effects;
    ReadSet reads;
    IntentKind kind = IntentKind::Operations;
    std::optional<ScanScope> scope;
    std::string input_digest, receipt_id;
    std::shared_ptr<const Project> scan_after;
    std::string saved_base_digest, after_digest, image_sha256;
    std::shared_ptr<FunctionCharge> function_charge;
    std::shared_ptr<BulkCharge> bulk_charge;
    std::string review_digest, source_hash;
    std::size_t created_count = 0;
    std::string created_digest;
};

Json encode_groups(const std::vector<IntentGroup>& groups, std::size_t cursor)
{
    Json result = Json::array();
    for (std::size_t index = 0; index < cursor; ++index) {
        const auto& group = groups[index];
        Json effects = Json::array();
        for (const auto& effect : group.effects) effects.push_back(rpc::encode(effect));
        Json value{{"description", group.description}, {"effects", std::move(effects)}};
        if (group.kind == IntentKind::SeedImports) value["seed"] = "imports";
        else if (group.kind == IntentKind::Scan) {
            const auto& scope = *group.scope;
            value["scan"] = {{"module", scope.module_id}, {"contribution", scope.contribution_id},
                {"begin", scope.begin ? Json(rpc::hex_quantity(scope.begin->value)) : Json(nullptr)},
                {"end", rpc::hex_quantity(scope.end)}, {"input_digest", group.input_digest}};
        } else if (group.kind == IntentKind::Promotion) {
            value["promotion"] = {{"base_digest", group.saved_base_digest}, {"input_digest", group.input_digest},
                {"after_digest", group.after_digest}, {"image_sha256", group.image_sha256}};
        } else if (group.kind == IntentKind::Bulk) {
            const auto key = "bulk";
            value[key] = {{"base_digest", group.saved_base_digest}, {"input_digest", group.input_digest},
                {"after_digest", group.after_digest}, {"image_sha256", group.image_sha256},
                {"review_digest", group.review_digest}, {"source_hash", group.source_hash}};
            if (group.kind == IntentKind::Bulk) { value[key]["created_count"] = group.created_count; value[key]["created_digest"] = group.created_digest; }
        } else if (group.kind == IntentKind::Reversal) value["reversal"] = group.receipt_id;
        else value["operations"] = rpc::encode_operations(group.operations);
        result.push_back(std::move(value));
    }
    return result;
}

void same_ids(const std::vector<OperationEffect>& expected, const std::vector<OperationEffect>& actual)
{
    if (expected.size() != actual.size()) fail(ServiceErrorCode::Conflict, "operation replay changed its effect count");
    for (std::size_t index = 0; index < expected.size(); ++index) {
        if (expected[index].created_ids == actual[index].created_ids) continue;
        auto conflict = std::make_shared<ServiceConflict>();
        conflict->record_ids = expected[index].created_ids;
        conflict->record_ids.insert(conflict->record_ids.end(), actual[index].created_ids.begin(), actual[index].created_ids.end());
        throw ServiceError(ServiceErrorCode::Conflict,
            "Replaying the operation would change a created ID. Revise the operation and try again", std::move(conflict));
    }
}

std::set<StableId> record_ids(const Project& project)
{
    std::set<StableId> result{project.id, project.image.id};
    const auto add = [&](const auto& records) { for (const auto& value : records) result.insert(value.id); };
    add(project.modules); add(project.sections); add(project.contributions); add(project.symbols);
    add(project.types); add(project.references);
    add(project.fold_groups);
    add(project.fold_members);
    add(project.comparison_units);
    add(project.fold_emissions);
    add(project.fold_choices);

    for (const auto& table : project.extra_tables) for (const auto& row : table.rows) if (!row.empty()) result.insert(row[0]);
    return result;
}

std::vector<StableId> created_ids(const std::set<StableId>& before, const Project& after)
{
    const auto values = record_ids(after);
    std::vector<StableId> result;
    for (const auto& id : values) if (!before.contains(id)) result.push_back(id);
    return result;
}

OperationResult seed_group(ProjectEditor& editor, const PeImage* image, std::string description, SeedSummary* summary = nullptr,
                           const NativeTaskControl* control = nullptr)
{
    if (!image) fail(ServiceErrorCode::InvalidRequest, "import seeding requires an attached verified image");
    const auto ids = record_ids(editor.draft());
    const auto before = allocation_conflicts(editor.draft());
    OperationResult result;
    result.effects.resize(1);
    result.changed = editor.apply(std::move(description), [&](Project& project) {
        const auto seeded = seed_imports(project, *image);
        check_allocation_conflicts(before, project);
        result.effects[0].created_ids = created_ids(ids, project);
        if (summary) *summary = seeded;
        validate_switch_storage_adoption(editor.draft(), project, image, control);
    }, control, image);
    return result;
}

OperationEffect budget_effect(const Operation& operation)
{
    return std::visit([](const auto& value) {
        using T = std::decay_t<decltype(value)>;
        OperationEffect result;
        if constexpr (std::is_same_v<T, SymbolOperation> || std::is_same_v<T, ContributionOperation>
            || std::is_same_v<T, ModuleOperation> || std::is_same_v<T, TypeOperation>
            || std::is_same_v<T, SectionOperation> || std::is_same_v<T, RelocationOperation>
            || std::is_same_v<T, MetadataOperation>) {
            if (value.mode == EditMode::Add) result.created_ids.push_back(value.id.empty() ? std::string(36, 'a') : value.id);
        } else if constexpr (std::is_same_v<T, SplitOperation> || std::is_same_v<T, SectionSplitOperation>) {
            result.created_ids.push_back(value.request.tail_id.empty() ? std::string(36, 'a') : value.request.tail_id);
        } else if constexpr (std::is_same_v<T, DecideOperation>) {
            result.decided_references = std::numeric_limits<std::size_t>::max();
        }
        return result;
    }, operation.data());
}

bool same_service_build_settings(const DiffConfiguration& a, const DiffConfiguration& b)
{
    if (!same_diff_build_settings(a, b)) return false;
    const auto shared = [](const DiffConfiguration& configuration) -> const std::string& {
        static const std::string empty;
        const auto found = configuration.files().find("diff.toml");
        return found == configuration.files().end() ? empty : found->second;
    };
    const auto& first = shared(a); const auto& second = shared(b);
    if (first == second) return true;
    const auto layer = [](const std::string& text) {
        return parse_diff_configuration(text.empty() ? DiffConfiguration::Files{}
            : DiffConfiguration::Files{{"diff.toml", text}});
    };
    return same_diff_build_settings(layer(first), layer(second));
}

void replace_model(Project& destination, const Project& proposed)
{
    Project replacement = proposed;
    replacement.diff_configuration = with_local_text(proposed.diff_configuration,
        destination.diff_configuration.local_text(), destination.diff_configuration.local_problem());
    if (!same_service_build_settings(destination.diff_configuration, replacement.diff_configuration))
        fail(ServiceErrorCode::InvalidRequest, "build commands can only be changed in the local GUI");
    replacement.root = destination.root; replacement.files = destination.files; replacement.digest = destination.digest;
    replacement.mapping_digest = destination.mapping_digest;
    destination = std::move(replacement);
}

struct Ledger {
    std::string operation_id, request_hash, intent_hash;
    Json request, groups;
    OperationStatus status = OperationStatus::Intent;
    std::int64_t expires = 0;
    std::string before_digest, after_digest, receipt_id, message;
    std::vector<StableId> changed_ids;
    bool no_change = false;
    bool publication_returned = false;
    std::optional<SnapshotInfo> live_snapshot;
    bool compact = false;
    bool obsolete = false;
    std::size_t changed_count = 0;
    std::string changed_digest;
};

std::string status_name(OperationStatus status)
{
    switch (status) {
    case OperationStatus::Intent: return "intent";
    case OperationStatus::Prepared: return "prepared";
    case OperationStatus::Committed: return "committed";
    case OperationStatus::NotCommitted: return "not_committed";
    case OperationStatus::Unknown: return "unknown";
    case OperationStatus::Abandoned: return "abandoned";
    }
    fail(ServiceErrorCode::InvalidRequest, "unknown operation status");
}

OperationStatus parse_status(std::string_view status)
{
    for (const auto value : {OperationStatus::Intent, OperationStatus::Prepared, OperationStatus::Committed,
                            OperationStatus::NotCommitted, OperationStatus::Unknown, OperationStatus::Abandoned})
        if (status == status_name(value)) return value;
    fail(ServiceErrorCode::MutationFrozen, "invalid operation journal status");
}

Json ledger_json(const Ledger& value, const Project& project)
{
    Json result = {{"version", value.compact ? 3 : 2}, {"project_id", project.id}, {"image_sha256", project.image.sha256},
        {"operation_id", value.operation_id}, {"request_hash", value.request_hash}, {"intent_hash", value.intent_hash},
        {"request", value.request}, {"groups", value.groups}, {"status", status_name(value.status)}, {"expires", value.expires},
        {"before_digest", value.before_digest}, {"after_digest", value.after_digest}, {"receipt_id", value.receipt_id},
        {"changed_ids", value.changed_ids}, {"no_change", value.no_change},
        {"publication_returned", value.publication_returned}, {"message", value.message}};
    if (value.compact) { result["changed_count"] = value.changed_count; result["changed_digest"] = value.changed_digest; }
    return result;
}

Json commit_payload(const Project& project, const CommitRequest& request)
{
    return {{"method", "draft.commit"}, {"project_id", project.id}, {"draft", request.draft.value},
        {"generation", request.generation}, {"description", request.description}};
}

Ledger parse_ledger(std::string_view bytes, const Project& project, const ServiceLimits& limits)
{
    const auto value = Json::parse(bytes, [](int depth, Json::parse_event_t, Json&) {
        if (depth > 64) fail(ServiceErrorCode::MutationFrozen, "operation journal nesting exceeds the limit");
        return true;
    });
    // Version 3 is the compact form of version 2. Version 1, without the publication-return proof, is no longer read.
    if (!value.is_object() || (value.at("version") != 2 && value.at("version") != 3)
        || value.size() != (value.at("version") == 3 ? 19 : 17)
        || value.at("project_id") != project.id || value.at("image_sha256") != project.image.sha256)
        fail(ServiceErrorCode::MutationFrozen, "operation journal identity or schema is invalid");
    Ledger result;
    result.operation_id = value.at("operation_id").get<std::string>(); text(result.operation_id, "operation_id");
    result.request_hash = value.at("request_hash").get<std::string>();
    result.intent_hash = value.at("intent_hash").get<std::string>();
    result.request = value.at("request"); result.groups = value.at("groups");
    if (!digest_valid(result.request_hash) || sha256(result.request.dump()) != result.request_hash
        || !digest_valid(result.intent_hash) || sha256(result.groups.dump()) != result.intent_hash)
        fail(ServiceErrorCode::MutationFrozen, "operation journal payload hash differs");
    if (!result.request.is_object() || result.request.size() != 5 || result.request.at("method") != "draft.commit"
        || result.request.at("project_id") != project.id || !result.request.at("generation").is_number_unsigned())
        fail(ServiceErrorCode::MutationFrozen, "Invalid stored commit request");
    text(result.request.at("draft").get<std::string>(), "draft");
    text(result.request.at("description").get<std::string>(), "description");
    if (!result.groups.is_array() || result.groups.size() > limits.groups_per_draft)
        fail(ServiceErrorCode::MutationFrozen, "operation journal groups exceed the limit");
    result.status = parse_status(value.at("status").get<std::string>());
    if (result.status == OperationStatus::Committed && !value.at("publication_returned").get<bool>())
        result.status = OperationStatus::Unknown;
    for (const auto& group : result.groups) {
        if (!group.is_object() || group.size() != 3) fail(ServiceErrorCode::MutationFrozen, "invalid operation group");
        text(group.at("description").get<std::string>(), "description");
        if (group.contains("import") || group.contains("bulk_import") || group.contains("assignment")) { result.obsolete = true; return result; }
        const auto& effects = group.at("effects");
        if (group.contains("seed")) {
            if (group.at("seed") != "imports" || !effects.is_array() || effects.size() != 1)
                fail(ServiceErrorCode::MutationFrozen, "Invalid import seed operation");
        } else if (group.contains("scan")) {
            const auto& scan = group.at("scan");
            if (!scan.is_object() || scan.size() != 5 || !digest_valid(scan.at("input_digest").get<std::string>())
                || !effects.is_array() || effects.size() != 1)
                fail(ServiceErrorCode::MutationFrozen, "Invalid scan operation");
            text(scan.at("module").get<std::string>(), "module", true);
            text(scan.at("contribution").get<std::string>(), "contribution", true);
            if (!scan.at("begin").is_null()) text(scan.at("begin").get<std::string>(), "begin");
            text(scan.at("end").get<std::string>(), "end");
        } else if (group.contains("promotion") || group.contains("bulk")) {
            const auto bulk_key = group.contains("bulk") ? "bulk" : nullptr;
            const bool bulk = bulk_key != nullptr;
            const auto& promotion = group.at(bulk ? bulk_key : "promotion");
            if (!promotion.is_object() || promotion.size() != (bulk ? 8 : 4) || !effects.is_array() || effects.size() != (bulk ? 0 : 1)
                || (bulk && (!digest_valid(promotion.at("review_digest").get<std::string>())
                    || !digest_valid(promotion.at("source_hash").get<std::string>())))
                || !digest_valid(promotion.at("base_digest").get<std::string>())
                || !digest_valid(promotion.at("input_digest").get<std::string>())
                || !digest_valid(promotion.at("after_digest").get<std::string>())
                || promotion.at("image_sha256") != project.image.sha256)
                fail(ServiceErrorCode::MutationFrozen, "Invalid function promotion operation");
            if (bulk) {
                // The count is only compared with a replayed change, never used to reserve memory, so it needs no
                // bound of its own: a fixed one would freeze the project after any larger list.
                if (!promotion.at("created_count").is_number_unsigned()
                    || !digest_valid(promotion.at("created_digest").get<std::string>())) fail(ServiceErrorCode::MutationFrozen, "invalid bulk identity accounting");
                continue;
            }
            const auto& effect = effects.at(0);
            if (!effect.is_object() || effect.size() != 2 || !effect.at("created_ids").is_array()
                || effect.at("decided_references") != rpc::hex_quantity(0))
                fail(ServiceErrorCode::MutationFrozen, "invalid function promotion effect accounting");
            std::set<std::string> ids;
            for (const auto& id : effect.at("created_ids")) {
                const auto name = id.get<std::string>(); text(name, "created identity");
                if (!ids.insert(name).second) fail(ServiceErrorCode::MutationFrozen, "duplicate function promotion identity");
            }
        } else if (group.contains("reversal")) {
            if (!digest_valid(group.at("reversal").get<std::string>()) || !effects.is_array() || effects.size() != 1)
                fail(ServiceErrorCode::MutationFrozen, "Invalid reversal operation");
        } else {
            std::vector<Operation> operations;
            try { operations = rpc::decode_operation_batch(group.at("operations"), project.image, rpc::AddressSpace::Rva); }
            catch (const rpc::CodecError&) {
                const auto& saved = group.at("operations");
                const bool retired = saved.is_array() && std::ranges::any_of(saved, [](const Json& operation) {
                    if (!operation.is_object()) return false;
                    const auto op = operation.value("op", std::string{});
                    if (op != "decide" && op != "relocation") return false;
                    if (operation.value("state", std::string{}) == "unresolved") return true;
                    const auto ids = operation.find("id");
                    const bool no_ids = ids == operation.end() || (ids->is_array() && ids->empty());
                    return op == "decide" && no_ids && !operation.value("unbound_only", false);
                });
                if (!retired) throw;
                result.obsolete = true; return result;
            }
            if (operations.size() > limits.operations_per_group || !effects.is_array() || effects.size() != operations.size())
                fail(ServiceErrorCode::MutationFrozen, "operation journal effect count differs");
        }
    }
    result.status = parse_status(value.at("status").get<std::string>());
    result.expires = value.at("expires").get<std::int64_t>();
    result.before_digest = value.at("before_digest").get<std::string>();
    result.after_digest = value.at("after_digest").get<std::string>();
    result.receipt_id = value.at("receipt_id").get<std::string>();
    result.changed_ids = value.at("changed_ids").get<std::vector<StableId>>();
    result.compact = value.at("version") == 3;
    if (result.compact) {
        if (!result.changed_ids.empty() || !value.at("changed_count").is_number_unsigned()
            || !digest_valid(value.at("changed_digest").get<std::string>())) fail(ServiceErrorCode::MutationFrozen, "invalid compact publication identities");
        result.changed_count = value.at("changed_count").get<std::size_t>(); result.changed_digest = value.at("changed_digest").get<std::string>();
    }
    result.no_change = value.at("no_change").get<bool>();
    result.publication_returned = value.at("publication_returned").get<bool>();
    result.message = value.at("message").get<std::string>();
    if (result.status == OperationStatus::Committed && !result.publication_returned) {
        result.status = OperationStatus::Unknown;
        result.message = "The retained outcome has no owned publication-return proof";
    }
    if ((!result.before_digest.empty() && !digest_valid(result.before_digest))
        || (!result.after_digest.empty() && !digest_valid(result.after_digest))
        || (!result.receipt_id.empty() && !digest_valid(result.receipt_id)))
        fail(ServiceErrorCode::MutationFrozen, "invalid operation journal publication fence");
    return result;
}

struct ProjectState {
    ProjectState(ProjectSnapshot snapshot, std::unique_ptr<detail::ServiceLease> ownership)
        : latest(std::move(snapshot)), root(latest.project().root), lease(std::move(ownership)) {}
    std::mutex mutex;
    ProjectSnapshot latest;
    fs::path root;
    std::unique_ptr<detail::ServiceLease> lease;
    std::shared_ptr<const PeImage> image;
    bool frozen = false;
    // Journal files that did not load. Each scan of the journal lists them again.
    std::vector<JournalProblem> journal_problems;
    // Journal entries that could not be saved after a commit. They are listed until the service restarts.
    std::vector<JournalProblem> journal_save_problems;
    // Obsolete journal files that were dropped but could not be deleted, so a later scan skips them.
    std::set<std::string> dropped_journal_files;
    std::vector<std::string> journal_warnings;
    std::map<std::string, Ledger> ledger;
};
struct SnapshotState {
    std::shared_ptr<ProjectState> project;
    ProjectSnapshot snapshot;
    std::shared_ptr<const PeImage> image;
    SnapshotHandle handle;
};
struct ViewState {
    std::mutex mutex;
    std::shared_ptr<SnapshotState> snapshot;
    std::unique_ptr<Listing> listing;
    std::unique_ptr<ProjectQueries> queries;
    std::atomic<bool> closed = false;
};
struct CreateModulesInputs {
    std::shared_ptr<BulkCharge> charge; // Outlives the payload during destruction.
    diff::ImageInputSnapshot inputs;
    fs::path root;
};
struct CreateModulesState {
    std::shared_ptr<BulkCharge> charge; // Outlives the preview and its captured inputs.
    diff::CreateModulePlan plan;
    std::shared_ptr<CreateModulesInputs> refresh;
    diff::ImageInputSnapshot inputs;
    fs::path root;
    std::vector<std::string> objects;
    std::uint64_t generation = 0;
};
struct NameProposalsState {
    std::shared_ptr<BulkCharge> charge;
    diff::NameProposalPlan plan;
    std::vector<std::string> rows;
    std::vector<diff::ImageObjectStamp> inventory;
    fs::path root;
    std::uint64_t generation = 0;
    bool locate = false;
};
struct DraftState {
    std::shared_ptr<NameProposalsState> names;

    std::mutex mutex;
    std::shared_ptr<ProjectState> project;
    std::shared_ptr<const PeImage> image;
    std::unique_ptr<ProjectEditor> editor;
    std::optional<ProjectChanges> reversal;
    DraftHandle handle;
    std::uint64_t generation = 1;
    std::vector<IntentGroup> groups;
    std::size_t cursor = 0;
    std::unique_ptr<Listing> listing;
    std::unique_ptr<ProjectQueries> queries;
    std::atomic<bool> closed = false;
    std::shared_ptr<CreateModulesState> create_modules;
    std::shared_ptr<CreateModulesInputs> create_inputs;
};

void charge_bulk_history(const DraftState& draft)
{
    for (const auto& group : draft.groups) if (group.kind == IntentKind::Bulk && group.scan_after
        && group.bulk_charge && !group.bulk_charge->history_growth_paid) {
        const auto& charge = group.bulk_charge;
        // After another edit or Undo/Redo, the active model can no longer share
        // the sealed history model. Reserve its additional owner before cloning.
        charge->resize(charge->raw, charge->facts, sum_bytes(charge->retained, model_bytes(*group.scan_after)), charge->staging);
        charge->history_growth_paid = true;
    }
}

struct FunctionState {
    std::shared_ptr<ProjectState> project;
    std::shared_ptr<const PeImage> image;
    std::optional<ProjectSnapshot> base;
    std::shared_ptr<const Project> input;
    FunctionProposalInfo info;
    FunctionProposal proposal;
    std::vector<FunctionTableDestinationRow> destinations;
    std::shared_ptr<FunctionCharge> charge;
};

std::size_t evidence_count(const FunctionState& value, FunctionCollection collection)
{
    const auto& p = value.proposal;
    switch (collection) {
    case FunctionCollection::Executable: return p.executable.size();
    case FunctionCollection::Alignment: return p.alignment.size();
    case FunctionCollection::Tables: return p.tables.size();
    case FunctionCollection::TableDestinations: return value.destinations.size();
    case FunctionCollection::Edges: return p.edges.size();
    case FunctionCollection::Exits: return p.exits.size();
    case FunctionCollection::Detached: return p.detached.size();
    case FunctionCollection::Reused: return p.reused.size();
    case FunctionCollection::Frontier: return p.frontier.size();
    case FunctionCollection::Diagnostics: return p.diagnostics.size();
    }
    fail(ServiceErrorCode::InvalidRequest, "Unknown function results collection");
}
FunctionEvidenceRow evidence_row(const FunctionState& value, FunctionCollection collection, std::size_t index)
{
    const auto& p = value.proposal;
    switch (collection) {
    case FunctionCollection::Executable: return p.executable.at(index);
    case FunctionCollection::Alignment: return p.alignment.at(index);
    case FunctionCollection::Tables: {
        const auto& table = p.tables.at(index);
        return FunctionTableRow{index, table.span, table.dispatch, table.destinations.size(), table.confirmed};
    }
    case FunctionCollection::TableDestinations: return value.destinations.at(index);
    case FunctionCollection::Edges: return p.edges.at(index);
    case FunctionCollection::Exits: return p.exits.at(index);
    case FunctionCollection::Detached: return FunctionRootRow{p.detached.at(index)};
    case FunctionCollection::Reused: return FunctionRootRow{p.reused.at(index)};
    case FunctionCollection::Frontier: return FunctionRootRow{p.frontier.at(index)};
    case FunctionCollection::Diagnostics: return FunctionDiagnosticRow{p.diagnostics.at(index)};
    }
    fail(ServiceErrorCode::InvalidRequest, "Unknown function results collection");
}
void function_page(PageRequest page, std::size_t total)
{
    if (!page.limit || page.limit > catalog_page_limit || page.offset > total)
        fail(ServiceErrorCode::LimitExceeded, "function page limit or offset is invalid");
}

constexpr std::string_view journal_folder = ".local/diffzilla/service/operations/";
// Journal files moved out of the journal by operation.abandon_unknown with journal_file. A scan skips the folder.
constexpr std::string_view unreadable_folder = ".local/diffzilla/service/operations/unreadable/";

// A system message can be in the local code page: what is not UTF-8 is replaced. The service's own
// "mapping service: " prefix is left out.
std::string utf8_text(std::string_view text)
{
    if (constexpr std::string_view prefix = "mapping service: "; text.starts_with(prefix)) text.remove_prefix(prefix.size());
    return Json::parse(Json(std::string(text)).dump(-1, ' ', false, Json::error_handler_t::replace)).get<std::string>();
}

// The listed problems, each as "file (operation ID): reason", at most four of them.
std::string journal_problem_text(std::span<const JournalProblem> problems)
{
    std::string text;
    std::size_t shown = 0;
    for (const auto& problem : problems) {
        if (shown == 4) { text += "; and " + std::to_string(problems.size() - shown) + " more"; break; }
        if (shown++) text += "; ";
        text += problem.file;
        if (!problem.operation_id.empty()) text += " (operation " + problem.operation_id + ")";
        text += ": " + problem.reason;
    }
    return text;
}

void mutable_project(const ProjectState& project)
{
    if (!project.journal_problems.empty())
        fail(ServiceErrorCode::MutationFrozen, "This project accepts no changes while an operation journal file does not load: "
            + journal_problem_text(project.journal_problems) + ". Opening the project again, attaching an image or "
            "operation.reconcile reads the file again. If it still does not load, operation.abandon_unknown with "
            "journal_file moves it to " + std::string(unreadable_folder) + ".");
    if (!project.journal_save_problems.empty())
        fail(ServiceErrorCode::MutationFrozen, "This project accepts no changes because an operation journal entry could not be saved: "
            + journal_problem_text(project.journal_save_problems) + ". Restart the service to read the journal again.");
    if (project.frozen) fail(ServiceErrorCode::MutationFrozen, "reconcile or abandon the unknown operation before mutating this project");
    const auto counts = undecided_relocations(project.latest.project());
    if (counts.total()) fail(ServiceErrorCode::InvalidRequest, relocation_conversion_required_message(counts));
}
void mutable_context(const std::shared_ptr<ProjectState>& project)
{
    std::lock_guard lock(project->mutex);
    mutable_project(*project);
}
void generation(const DraftState& draft, std::uint64_t expected)
{
    if (draft.closed) fail(ServiceErrorCode::InvalidHandle, "draft handle is closed");
    if (draft.generation != expected) fail(ServiceErrorCode::StaleGeneration, "draft generation is stale");
}
void editable(const DraftState& draft)
{
    if (draft.reversal) fail(ServiceErrorCode::InvalidRequest, "receipt reversal drafts allow only preview, check, commit, and discard");
}
void advanceable(const DraftState& draft)
{
    if (draft.generation == std::numeric_limits<std::uint64_t>::max())
        fail(ServiceErrorCode::LimitExceeded, "draft generation limit reached");
}
void release_create_preview(DraftState& draft) {
    if(!draft.create_modules) return;
    draft.create_inputs=std::move(draft.create_modules->refresh);
    draft.create_modules.reset();
}
void invalidate(DraftState& draft)
{
    release_create_preview(draft);
    draft.names.reset();

    draft.queries.reset(); draft.listing.reset(); ++draft.generation;
}
DraftInfo info(const DraftState& draft)
{
    return {draft.handle, draft.editor->draft().id, draft.editor->base().project().digest, draft.generation,
        draft.editor->is_dirty(), draft.editor->undo_labels(), draft.editor->redo_labels()};
}
SnapshotInfo info(const SnapshotState& snapshot)
{
    return {snapshot.handle, snapshot.snapshot.project().id, snapshot.snapshot.project().digest, bool(snapshot.image)};
}

fs::path import_input_path(const fs::path& path, const std::vector<fs::path>& roots)
{
    try { return detail::checked_import_path(checked_path(path, roots, false)); }
    catch (const ServiceError&) { throw; }
    catch (const ValidationError& error) { fail(ServiceErrorCode::InvalidPath, error.what()); }
    catch (const fs::filesystem_error& error) { fail(ServiceErrorCode::InvalidPath, error.what()); }
}

void update_frozen(ProjectState& project)
{
    project.frozen = !project.journal_problems.empty() || !project.journal_save_problems.empty()
        || std::ranges::any_of(project.ledger, [](const auto& entry) {
        return entry.second.status == OperationStatus::Intent || entry.second.status == OperationStatus::Prepared
            || entry.second.status == OperationStatus::Unknown;
    });
}

std::vector<JournalProblem> listed_journal_problems(const ProjectState& project)
{
    auto result = project.journal_problems;
    result.insert(result.end(), project.journal_save_problems.begin(), project.journal_save_problems.end());
    return result;
}

[[noreturn]] void no_record(const ProjectState& project)
{
    if (project.journal_problems.empty()) fail(ServiceErrorCode::InvalidRequest, "The service has no record of that operation ID");
    fail(ServiceErrorCode::MutationFrozen, "The service has no record of that operation ID, but the operation journal has "
        "files that did not load, and the record may be in one of them: " + journal_problem_text(project.journal_problems)
        + ". Opening the project again, attaching an image or operation.reconcile reads them again. If one still does "
        "not load, operation.abandon_unknown with journal_file moves it to " + std::string(unreadable_folder) + ".");
}

fs::path ledger_path(const ProjectState& project, std::string_view operation_id)
{
    return project.lease->directory() / "operations" / (sha256(operation_id) + ".json");
}

void store(ProjectState& project, const Ledger& entry, const ServiceLimits& limits)
{
    const auto bytes = ledger_json(entry, project.latest.project()).dump() + '\n';
    if (bytes.size() > limits.payload_bytes + 64 * 1024)
        fail(ServiceErrorCode::LimitExceeded, "operation journal exceeds its byte limit");
    detail::service_write_file(ledger_path(project, entry.operation_id), bytes);
}

void save_problem(ProjectState& project, const Ledger& entry, std::string_view reason)
{
    project.journal_save_problems.push_back({std::string(journal_folder) + sha256(entry.operation_id) + ".json",
                                            entry.operation_id, utf8_text(reason)});
}

// A finished operation's ID is reserved only until it expires, so a long-lived project can accept new ones.
bool expired_and_finished(const Ledger& entry, std::int64_t now)
{
    const auto status = entry.status;
    const bool finished = status == OperationStatus::Committed || status == OperationStatus::NotCommitted
        || status == OperationStatus::Abandoned;
    return finished && now >= entry.expires;
}

// An expired entry is forgotten only once its file is deleted: one that cannot be deleted is still reserved.
void forget_expired_operations(ProjectState& project)
{
    const auto now = now_seconds();
    for (auto entry = project.ledger.begin(); entry != project.ledger.end();) {
        std::error_code ignored;
        if (expired_and_finished(entry->second, now) && fs::remove(ledger_path(project, entry->first), ignored))
            entry = project.ledger.erase(entry);
        else
            ++entry;
    }
}

// Compares the receipt's manifest with the entry's publication fence. The manifest's SHA-256 is the receipt ID and
// records each file's size and SHA-256, so the file bytes themselves are left to undo, which reads them in full.
bool verified_receipt(const ProjectState& project, const Ledger& entry, SavedChangeFences* fences = nullptr)
{
    if (entry.receipt_id.empty()) return false;
    const auto path = project.root / ".local" / "diffzilla" / "history" / entry.receipt_id;
    detail::service_no_link(path);
    if (!fs::exists(path)) return false;
    std::optional<SavedChangeFences> own;
    if (!fences) fences = &own.emplace(project.root);
    const auto receipt = fences->read(entry.receipt_id);
    if (!receipt) return false;
    if (receipt->before_digest != entry.before_digest || receipt->after_digest != entry.after_digest)
        fail(ServiceErrorCode::MutationFrozen, "verified receipt differs from the operation publication fence");
    return true;
}

void inspect_outcome(ProjectState& project, Ledger& entry, SavedChangeFences* fences = nullptr)
{
    if (entry.status == OperationStatus::Intent) {
        entry.status = OperationStatus::NotCommitted;
        entry.message = "The intent did not reach a prepared publication fence";
        return;
    }
    if (entry.status != OperationStatus::Prepared && entry.status != OperationStatus::Unknown) return;
    const auto receipt = verified_receipt(project, entry, fences);
    const auto& digest = project.latest.project().digest;
    if (entry.publication_returned && digest == entry.after_digest && (entry.no_change || receipt)) {
        entry.status = OperationStatus::Committed;
        entry.message = "Owned publication return and the prepared after snapshot are verified";
    } else if (!entry.no_change && !entry.publication_returned && digest == entry.before_digest && !receipt) {
        entry.status = OperationStatus::NotCommitted;
        entry.message = "The prepared before digest is current and no matching receipt exists";
    } else {
        entry.status = OperationStatus::Unknown;
        entry.message = "Publication cannot be proved after an external advance; no intent will be repeated";
    }
}

// Reads every journal file that is not loaded yet. Each file loads on its own: one that fails is listed in
// journal_problems with its reason, and the rest still load. Expired finished entries are forgotten first, by the
// rule of forget_expired_operations, so they are not checked against their receipts. The committed entries left
// are checked under one project lock.
void load_ledger(ProjectState& project, const ServiceLimits& limits, const ServiceCheckpoint& checkpoint,
                 const ProgressHook& observer = {})
{
    const auto report = [&](std::size_t completed, std::size_t total) {
        if (observer) observer({"checking operation journal", completed, total});
    };
    project.journal_problems.clear();
    const auto problem = [&](const std::string& name, std::string id, std::string_view reason) {
        project.journal_problems.push_back({std::string(journal_folder) + name, std::move(id), utf8_text(reason)});
    };
    std::set<std::string> known = project.dropped_journal_files;
    for (const auto& [id, entry] : project.ledger) known.insert(sha256(id) + ".json");
    std::vector<fs::path> files;
    try {
        for (const auto& file : fs::directory_iterator(project.lease->directory() / "operations")) {
            const auto name = path_text(file.path().filename());
            if (name == "unreadable" && file.is_directory()) continue;
            if (!name.ends_with(".json.next") && !known.contains(name)) files.push_back(file.path());
        }
    } catch (const std::exception& error) {
        problem({}, {}, error.what());
        update_frozen(project);
        return;
    }
    std::ranges::sort(files);
    struct Loaded { std::string name; Ledger entry; };
    std::vector<Loaded> loaded;
    const auto now = now_seconds();
    // Each file counts once: read, then checked when it loads. A file that does not load is done when it is read.
    std::size_t done = 0;
    for (const auto& path : files) {
        report(done, files.size());
        const auto name = path_text(path.filename());
        std::string bytes;
        try {
            detail::service_no_link(path);
            if (!name.ends_with(".json") || name.size() != 69 || !digest_valid(std::string_view(name).substr(0, 64)))
                fail(ServiceErrorCode::MutationFrozen, "unrecognized operation journal file");
            bytes = detail::service_read_file(path, limits.payload_bytes + 64 * 1024);
            auto entry = parse_ledger(bytes, project.latest.project(), limits);
            if (sha256(entry.operation_id) + ".json" != name || project.ledger.contains(entry.operation_id))
                fail(ServiceErrorCode::MutationFrozen, "operation journal filename or identity differs");
            if (entry.obsolete) {
                if (entry.status == OperationStatus::Intent || entry.status == OperationStatus::Prepared || entry.status == OperationStatus::Unknown)
                    project.journal_warnings.push_back("An unfinished operation from an older version was dropped (operation "
                        + entry.operation_id + "). Check the saved mapping before continuing.");
                std::error_code ignored;
                // Ignore in memory even when a scanner or permissions prevent deletion.
                if (!fs::remove(path, ignored)) project.dropped_journal_files.insert(name);
                ++done;
                continue;
            }
            std::error_code ignored;
            if (expired_and_finished(entry, now) && fs::remove(path, ignored)) { ++done; continue; }
            loaded.push_back({name, std::move(entry)});
            continue;
        } catch (const std::exception& error) {
            // The operation ID, when the file is JSON that has one, even if the entry itself is invalid.
            std::string id;
            const auto value = Json::parse(bytes, nullptr, false);
            if (value.is_object() && value.contains("operation_id") && value.at("operation_id").is_string())
                id = value.at("operation_id").get<std::string>();
            if (id.size() > 4096) id.clear();
            problem(name, std::move(id), error.what());
        }
        ++done;
    }
    std::optional<SavedChangeFences> fences;
    std::exception_ptr fences_failure;
    const auto open_fences = [&]() -> SavedChangeFences& {
        if (fences) return *fences;
        if (fences_failure) std::rethrow_exception(fences_failure);
        if (checkpoint) checkpoint(ServicePoint::JournalVerifying);
        try { return fences.emplace(project.root); }
        catch (...) { fences_failure = std::current_exception(); throw; }
    };
    for (auto& [name, entry] : loaded) {
        report(done++, files.size());
        try {
            if (project.ledger.size() >= limits.journal_entries) fail(ServiceErrorCode::LimitExceeded, "The operation journal is full");
            if (entry.status == OperationStatus::Committed && !entry.no_change && !verified_receipt(project, entry, &open_fences()))
                fail(ServiceErrorCode::MutationFrozen, "a committed operation has no verified receipt");
            const auto before = entry.status;
            inspect_outcome(project, entry, fences ? &*fences : nullptr);
            if (entry.status != before) store(project, entry, limits);
            const auto id = entry.operation_id;
            project.ledger.emplace(id, std::move(entry));
        } catch (const std::exception& error) { problem(name, entry.operation_id, error.what()); }
    }
    report(files.size(), files.size());
    update_frozen(project);
}

std::string receipt_identity(const ProjectChanges& changes)
{
    detail::TransactionReceipt receipt{{}, changes.before_digest(), changes.after_digest(), {}};
    for (const auto& file : changes.files()) receipt.changes.push_back({file.path, file.before, file.after});
    return detail::transaction_receipt_id(receipt);
}

} // namespace

ServiceError::ServiceError(ServiceErrorCode code, std::string message, std::shared_ptr<const ServiceConflict> conflict)
    : ValidationError(std::move(message)), code_(code), conflict_(std::move(conflict)) {}

struct ServiceInput::State {
    std::shared_ptr<SnapshotState> pin;
    ServiceRoots roots;
};
struct ServiceScanResult::State {
    ServiceInput input;
    Project proposed;
    ScanScope scope;
    ScanSummary summary;
};
ServiceInput::ServiceInput(std::shared_ptr<const State> state) : state_(std::move(state)) {}
const ProjectSnapshot& ServiceInput::snapshot() const
{
    if (!state_) fail(ServiceErrorCode::InvalidHandle, "comparison input was moved");
    return state_->pin->snapshot;
}
std::shared_ptr<const PeImage> ServiceInput::image() const
{
    if (!state_) fail(ServiceErrorCode::InvalidHandle, "comparison input was moved");
    return state_->pin->image;
}
SnapshotInfo ServiceInput::info() const
{
    const auto& value = snapshot().project();
    return {state_->pin->handle, value.id, value.digest, bool(state_->pin->image)};
}
fs::path ServiceInput::output_path(const fs::path& path) const
{
    if (!state_) fail(ServiceErrorCode::InvalidHandle, "comparison input was moved");
    return checked_path(path, state_->roots.outputs, true);
}
fs::path ServiceInput::object_path(const fs::path& path) const
{
    if (!state_) fail(ServiceErrorCode::InvalidHandle, "comparison input was moved");
    const auto checked = checked_path(path, state_->roots.objects, false);
    if (!fs::is_regular_file(checked) && !fs::is_directory(checked))
        fail(ServiceErrorCode::InvalidPath, "object input must be a regular file or directory");
    return checked;
}
fs::path ServiceInput::job_state_directory() const
{
    const auto root = checked_path(snapshot().project().root, state_->roots.projects, false);
    const auto directory = root / ".local" / "diffzilla" / "service" / "jobs";
    detail::service_no_link(directory);
    return directory;
}
ServiceScanResult ServiceInput::scan(const ScanScope& scope, const NativeTaskControl* control) const
{
    auto executable = image();
    if (!executable) fail(ServiceErrorCode::InvalidRequest, "scan requires an attached verified image");
    auto proposed = snapshot().project();
    auto summary = scan_references(proposed, *executable, scope, control);
    validate_structure(proposed);
    return ServiceScanResult(std::make_shared<ServiceScanResult::State>(
        ServiceScanResult::State{*this, std::move(proposed), scope, std::move(summary)}));
}
ServiceScanResult::ServiceScanResult(std::shared_ptr<const State> state) : state_(std::move(state)) {}
const ServiceInput& ServiceScanResult::input() const
{
    if (!state_) fail(ServiceErrorCode::InvalidHandle, "scan result was moved");
    return state_->input;
}
const Project& ServiceScanResult::proposed() const
{
    if (!state_) fail(ServiceErrorCode::InvalidHandle, "scan result was moved");
    return state_->proposed;
}
const ScanScope& ServiceScanResult::scope() const
{
    if (!state_) fail(ServiceErrorCode::InvalidHandle, "scan result was moved");
    return state_->scope;
}
const ScanSummary& ServiceScanResult::summary() const
{
    if (!state_) fail(ServiceErrorCode::InvalidHandle, "scan result was moved");
    return state_->summary;
}

struct ServiceRead::State {
    std::shared_ptr<ViewState> view;
    std::shared_ptr<DraftState> draft;
    std::unique_lock<std::mutex> lock;
    explicit State(std::shared_ptr<ViewState> value) : view(std::move(value)), lock(view->mutex) {}
    explicit State(std::shared_ptr<DraftState> value) : draft(std::move(value)), lock(draft->mutex) {}
    ProjectRevision revision() const
    { return draft ? draft->editor->retain_revision() : ProjectRevision{view->snapshot->snapshot}; }
};
ServiceRead::ServiceRead(std::unique_ptr<State> state) : state_(std::move(state)) {}
ServiceRead::~ServiceRead() = default;
ServiceRead::ServiceRead(ServiceRead&&) noexcept = default;
ServiceRead& ServiceRead::operator=(ServiceRead&&) noexcept = default;
const Project& ServiceRead::project() const
{
    if (!state_) fail(ServiceErrorCode::InvalidHandle, "read context was moved");
    return state_->draft ? state_->draft->editor->draft() : state_->view->snapshot->snapshot.project();
}
const PeImage* ServiceRead::image() const
{
    if (!state_) fail(ServiceErrorCode::InvalidHandle, "read context was moved");
    return state_->draft ? state_->draft->image.get() : state_->view->snapshot->image.get();
}
Listing& ServiceRead::listing()
{
    if (!state_) fail(ServiceErrorCode::InvalidHandle, "read context was moved");
    auto& listing = state_->draft ? state_->draft->listing : state_->view->listing;
    if (!listing) listing = std::make_unique<Listing>(state_->revision(), image());
    return *listing;
}
const ProjectQueries& ServiceRead::queries() const
{
    if (!state_) fail(ServiceErrorCode::InvalidHandle, "read context was moved");
    auto& queries = state_->draft ? state_->draft->queries : state_->view->queries;
    if (!queries) queries = std::make_unique<ProjectQueries>(state_->revision(), image());
    return *queries;
}
std::uint64_t ServiceRead::generation() const
{
    if (!state_) fail(ServiceErrorCode::InvalidHandle, "read context was moved");
    return state_->draft ? state_->draft->generation : 1;
}

struct MappingService::State {
    ServiceRoots roots;
    ServiceLimits limits;
    ServiceCheckpoint checkpoint;
    mutable std::mutex mutex;
    std::mutex open_mutex;
    std::vector<std::weak_ptr<ProjectState>> coordinators;
    std::map<std::string, std::shared_ptr<ProjectState>> projects;
    std::map<std::string, std::shared_ptr<SnapshotState>> snapshots;
    std::map<std::string, std::shared_ptr<ViewState>> views;
    std::map<std::string, std::shared_ptr<DraftState>> drafts;
    std::map<std::string, std::shared_ptr<const FunctionState>> functions;
    std::shared_ptr<FunctionBudget> function_budget;
    std::shared_ptr<SynchronousBudget> synchronous_budget;
    std::shared_ptr<BulkBudget> bulk_budget;
    std::map<std::string, std::weak_ptr<const PeImage>> images;
    std::string nonce;
    std::uint64_t next = 1;
    ActivityBoard activity;

    State(ServiceRoots configured, ServiceLimits budgets, ServiceCheckpoint observer)
        : roots(std::move(configured)), limits(budgets), checkpoint(std::move(observer))
    {
        normalize_roots(roots.projects); normalize_roots(roots.images); normalize_roots(roots.outputs); normalize_roots(roots.objects);
        normalize_roots(roots.imports);
        if (roots.projects.empty() || !limits.projects || !limits.project_handles || !limits.snapshots || !limits.views || !limits.drafts
            || !limits.groups_per_draft || !limits.operations_per_group || limits.operations_per_group > rpc::operation_batch_limit
            || !limits.payload_bytes || limits.payload_bytes > 16 * 1024 * 1024 || !limits.journal_entries
            || !limits.project_files || !limits.project_bytes || !limits.image_bytes
            || !limits.function_proposals || !limits.function_proposals_per_project || !limits.function_operations
            || !limits.function_evidence_bytes || !limits.function_evidence_total_bytes || !limits.function_retained_bytes
            || !limits.function_staging_bytes || !limits.function_page_bytes || !limits.function_row_bytes
            || limits.function_timeout.count() <= 0 || limits.function_timeout > std::chrono::hours(24)
            || !limits.import_handles || !limits.import_handles_per_project || !limits.import_operations
            || !limits.import_raw_bytes || !limits.import_facts_bytes || !limits.import_retained_bytes
            || !limits.import_staging_bytes || !limits.import_page_bytes || !limits.import_row_bytes
            || limits.import_timeout.count() <= 0 || limits.import_timeout > std::chrono::seconds(30)
            || limits.import_handles > 8 || limits.import_handles_per_project > 2 || limits.import_operations > 2
            || limits.import_page_bytes > 1024 * 1024 || limits.import_row_bytes > 4096
            || !limits.bulk_import_facts_bytes || !limits.bulk_import_retained_bytes || !limits.bulk_import_staging_bytes
            || limits.bulk_import_timeout.count() <= 0 || limits.bulk_import_timeout > std::chrono::seconds(180)
            || !limits.synchronous_operations || limits.synchronous_operations > 16
            || !limits.synchronous_staging_bytes
            || limits.synchronous_timeout.count() <= 0 || limits.synchronous_timeout > std::chrono::seconds(180)
            || limits.idempotency_ttl.count() <= 0 || limits.idempotency_ttl > std::chrono::hours(24 * 365))
            fail(ServiceErrorCode::InvalidRequest, "invalid service limits or missing project roots");
        function_budget = std::make_shared<FunctionBudget>(limits);
        synchronous_budget = std::make_shared<SynchronousBudget>(limits);
        bulk_budget = std::make_shared<BulkBudget>(limits);
        std::random_device random;
        nonce = sha256(std::to_string(random()) + ":" + std::to_string(random()) + ":" + std::to_string(random()));
    }

    std::string handle(std::string_view kind)
    {
        if (next == std::numeric_limits<std::uint64_t>::max()) fail(ServiceErrorCode::LimitExceeded, "handle limit reached");
        return std::string(kind) + ":" + sha256(nonce + ":" + std::to_string(next++));
    }

    template<class T> std::shared_ptr<T> lookup(const std::map<std::string, std::shared_ptr<T>>& values, std::string_view id) const
    {
        std::lock_guard lock(mutex);
        const auto found = values.find(std::string(id));
        if (found == values.end()) fail(ServiceErrorCode::InvalidHandle, "unknown, closed, or foreign handle");
        return found->second;
    }

    std::shared_ptr<const PeImage> image(const fs::path& path)
    {
        const auto checked = checked_path(path, roots.images, false);
        if (!fs::is_regular_file(checked) || fs::file_size(checked) > limits.image_bytes)
            fail(ServiceErrorCode::LimitExceeded, "image is not a regular file within its byte limit");
        auto loaded = std::make_shared<const PeImage>(load_pe(checked));
        std::lock_guard lock(mutex);
        std::erase_if(images, [](const auto& entry) { return entry.second.expired(); });
        if (const auto found = images.find(loaded->sha256()); found != images.end())
            if (auto shared = found->second.lock()) return shared;
        images[loaded->sha256()] = loaded;
        return loaded;
    }

    ProjectSnapshot latest(ProjectState& project)
    {
        const auto checked = checked_path(project.root, roots.projects, false);
        project_budget(checked, limits);
        auto snapshot = load_project_snapshot(checked);
        const auto& before = project.latest.project();
        const auto& after = snapshot.project();
        if (before.id != after.id || rpc::encode(before.image) != rpc::encode(after.image))
            fail(ServiceErrorCode::Conflict, "Project changed on disk: another project or image is there now. Open it again.");
        if (project.image) verify_project_image(after.image, *project.image);
        return snapshot;
    }

    std::shared_ptr<SnapshotState> pin_locked(const std::shared_ptr<ProjectState>& project, ProjectSnapshot snapshot,
                                             std::shared_ptr<const PeImage> image)
    {
        std::lock_guard lock(mutex);
        if (snapshots.size() >= limits.snapshots) fail(ServiceErrorCode::LimitExceeded, "snapshot handle limit reached");
        auto value = std::make_shared<SnapshotState>(SnapshotState{project, std::move(snapshot), std::move(image), SnapshotHandle{handle("snapshot")}});
        snapshots.emplace(value->handle.value, value);
        return value;
    }

    void notify(ServicePoint point) { if (checkpoint) checkpoint(point); }

    // Reads again the journal files that did not load, against the project as it is now on disk. A busy lock or a
    // failed read lists the files again and leaves the project as it was.
    void retry_journal(ProjectState& project, const ProgressHook& observer = {})
    {
        if (project.journal_problems.empty()) return;
        if (observer) observer({"reading mapping", 0, std::nullopt});
        try { project.latest = latest(project); }
        catch (const std::exception&) { return; }
        load_ledger(project, limits, checkpoint, observer);
    }

    void consume_committed(const std::shared_ptr<ProjectState>& project, const Ledger& entry)
    {
        if (entry.status != OperationStatus::Committed) return;
        const auto token = entry.request.at("draft").get<std::string>();
        const auto expected = entry.request.at("generation").get<std::uint64_t>();
        std::shared_ptr<DraftState> draft;
        {
            std::lock_guard registry(mutex);
            const auto found = drafts.find(token);
            if (found == drafts.end()) return;
            draft = found->second;
        }
        if (draft->project != project) return;
        std::lock_guard lock(draft->mutex);
        if (draft->closed || draft->generation != expected) return;
        draft->closed = true; draft->create_modules.reset(); draft->create_inputs.reset();
        std::lock_guard registry(mutex);
        const auto found = drafts.find(token);
        if (found != drafts.end() && found->second == draft) drafts.erase(found);
    }

    CommitResult result(const std::shared_ptr<ProjectState>& project, Ledger& entry, bool pin_result)
    {
        if (entry.live_snapshot) {
            std::lock_guard registry(mutex);
            if (!snapshots.contains(entry.live_snapshot->handle.value)) entry.live_snapshot.reset();
        }
        if (entry.status == OperationStatus::Committed && pin_result && project->latest.project().digest == entry.after_digest) {
            bool valid = false;
            if (entry.live_snapshot) {
                std::lock_guard lock(mutex);
                valid = snapshots.contains(entry.live_snapshot->handle.value);
            }
            if (!valid) {
                try { entry.live_snapshot = info(*pin_locked(project, project->latest, project->image)); }
                catch (const ServiceError& error) {
                    if (error.code() != ServiceErrorCode::LimitExceeded) throw;
                }
            }
        }
        return {entry.operation_id, entry.status, entry.live_snapshot, entry.receipt_id,
            entry.before_digest, entry.after_digest, entry.changed_ids, now_seconds() >= entry.expires, entry.message,
            entry.changed_count, entry.changed_digest};
    }

    DraftApplyResult apply_locked(DraftState& draft, std::span<const Operation> operations, std::string description,
                                  const NativeTaskControl* control = nullptr)
    {
        const bool proof = has_switch_v2(draft.editor->draft()) || proposes_switch_v2(operations);
        SynchronousControl task(limits.synchronous_timeout, control, proof);
        detail::task_checkpoint(&task.control);
        SynchronousCharge work(synchronous_budget);
        work.resize(proof_edit_staging(draft.editor->draft(), operations, proof));
        editable(draft);
        charge_bulk_history(draft);
        if (operations.empty() || operations.size() > limits.operations_per_group || draft.cursor >= limits.groups_per_draft)
            fail(ServiceErrorCode::LimitExceeded, "draft operation or group limit reached");
        text(description, "description");
        std::vector<Operation> normalized;
        normalized.reserve(operations.size());
        for (const auto& operation : operations) normalized.push_back(normalize_fold_operation(draft.editor->draft(), operation));
        operations = normalized;
        IntentGroup group{description, {operations.begin(), operations.end()}, {}, read_set(draft.editor->draft(), operations)};
        group.effects.resize(operations.size());
        for (auto& effect : group.effects) effect.created_ids.reserve(1);
        auto serialized = encode_groups(draft.groups, draft.cursor);
        Json effects = Json::array();
        for (const auto& operation : operations) effects.push_back(rpc::encode(budget_effect(operation)));
        serialized.push_back({{"description", description}, {"operations", rpc::encode_operations(operations)}, {"effects", std::move(effects)}});
        if (serialized.dump().size() > limits.payload_bytes)
            fail(ServiceErrorCode::LimitExceeded, "The draft operations exceed their byte limit");
        draft.groups.reserve(draft.cursor + 1);
        auto aliases = reference_aliases(draft.editor->draft());
        auto result = apply_operations(*draft.editor, operations, std::move(description), std::nullopt, draft.image.get(), &task.control);
        if (result.changed) {
            for (std::size_t index = 0; index < result.effects.size(); ++index) {
                group.effects[index].created_ids = result.effects[index].created_ids;
                group.effects[index].decided_references = result.effects[index].decided_references;
            }
            draft.groups.resize(draft.cursor);
            draft.groups.push_back(std::move(group)); ++draft.cursor; invalidate(draft);
        }
        return {info(draft), std::move(result), cleared_reference_aliases(std::move(aliases), draft.editor->draft())};
    }

    FunctionProposalInfo discover_captured(std::shared_ptr<FunctionState> value, Rva entry,
                                           DiscoveryLimits requested, const NativeTaskControl* caller)
    {
        FunctionControl task(limits.function_timeout, caller);
        detail::task_progress(&task.control, "function-captured", 0, 1);
        value->proposal = discover_function(*value->input, *value->image, entry, requested, &task.control);
        auto& result = value->info;
        const auto& p = value->proposal;
        result.limits = p.limits; result.entry = p.entry; result.primary = p.primary; result.existing_owner = p.existing_owner;
        result.complete = p.complete; result.safe_layout = p.safe_layout;
        result.membership_ambiguous = p.membership_ambiguous; result.limited = p.limited;
        result.analyzed_bytes = p.analyzed_bytes; result.blocks = p.blocks;
        result.executable = p.executable.size(); result.alignment = p.alignment.size(); result.tables = p.tables.size();
        result.edges = p.edges.size(); result.exits = p.exits.size(); result.detached = p.detached.size();
        result.reused = p.reused.size(); result.frontier = p.frontier.size(); result.diagnostics = p.diagnostics.size();
        for (const auto& table : p.tables) result.table_destinations = sum_bytes(result.table_destinations, table.destinations.size());
        value->destinations.reserve(result.table_destinations);
        for (std::size_t t = 0; t < p.tables.size(); ++t)
            for (std::size_t d = 0; d < p.tables[t].destinations.size(); ++d)
                value->destinations.push_back({t, d, p.tables[t].destinations[d]});
        std::size_t bytes = sizeof(FunctionState);
        const auto rows = [&](const auto& entries) {
            bytes = sum_bytes(bytes, times_bytes(sizeof(typename std::decay_t<decltype(entries)>::value_type), entries.capacity()));
        };
        rows(p.executable); rows(p.alignment); rows(p.tables); rows(p.edges); rows(p.exits);
        rows(p.detached); rows(p.reused); rows(p.frontier); rows(p.diagnostics); rows(value->destinations);
        for (const auto& table : p.tables) rows(table.destinations);
        for (const auto& message : p.diagnostics) bytes = sum_bytes(bytes, message.capacity() + 1);
        const auto info_bytes = rpc::encode(result).dump().size();
        if (sum_bytes(info_bytes, 128) > limits.function_page_bytes
            || result.project_id.size() > limits.function_row_bytes || result.source_handle.size() > limits.function_row_bytes
            || result.existing_owner.size() > limits.function_row_bytes)
            fail(ServiceErrorCode::LimitExceeded, "compact function info exceeds its string or reply byte limit");
        bytes = sum_bytes(bytes, p.existing_owner.capacity() + info_bytes + 128);
        for (const auto collection : {FunctionCollection::Executable, FunctionCollection::Alignment, FunctionCollection::Tables,
                FunctionCollection::TableDestinations, FunctionCollection::Edges, FunctionCollection::Exits,
                FunctionCollection::Detached, FunctionCollection::Reused, FunctionCollection::Frontier, FunctionCollection::Diagnostics}) {
            const auto total = evidence_count(*value, collection);
            std::size_t page_bytes = 256;
            std::array<std::size_t, catalog_page_limit> window{};
            for (std::size_t index = 0; index < total; ++index) {
                detail::task_checkpoint(&task.control);
                const auto row_bytes = rpc::encode(evidence_row(*value, collection, index)).dump().size();
                if (row_bytes > limits.function_row_bytes)
                    fail(ServiceErrorCode::LimitExceeded, "A function result row exceeds its byte limit");
                bytes = sum_bytes(bytes, row_bytes + 1);
                const auto slot = index % catalog_page_limit;
                page_bytes -= window[slot]; window[slot] = row_bytes + 1;
                page_bytes = sum_bytes(page_bytes, window[slot]);
                if (page_bytes > limits.function_page_bytes)
                    fail(ServiceErrorCode::LimitExceeded, "Function results do not fit within the page limits");
            }
        }
        if (bytes > limits.function_evidence_bytes)
            fail(ServiceErrorCode::LimitExceeded, "Function results exceed the proposal byte limit");
        value->charge->resize(bytes, value->charge->retained, value->charge->staging);
        detail::task_checkpoint(&task.control);
        // Allocate the return value before publishing the recoverable handle.
        std::lock_guard registry(mutex);
        result.handle = FunctionProposalHandle{handle("function")};
        auto reply = result;
        functions.emplace(result.handle.value, std::move(value));
        functions.at(reply.handle.value)->charge->finish_work();
        return reply;
    }

    SwitchStoragePreview preview_switch_captured(ProjectSnapshot base, const Project& input,
        const PeImage& image, SwitchStoragePreview result, std::string_view proposed_detail,
        std::span<const Operation> prerequisites, const NativeTaskControl* control)
    {
        if (prerequisites.size() > switch_preview_prerequisite_limit || prerequisites.size() >= limits.operations_per_group
            || (!prerequisites.empty() && rpc::encode_operations(prerequisites).dump().size() > limits.payload_bytes))
            fail(ServiceErrorCode::LimitExceeded, "switch preview prerequisite limit reached");
        try {
            detail::validate_storage_preview_prerequisites(input, prerequisites, control);
        } catch (const ValidationError& error) {
            fail(ServiceErrorCode::InvalidRequest, error.what());
        }
        result = detail::preview_storage(std::move(base), input, image, std::move(result),
            proposed_detail, prerequisites, false, control, replace_model);
        if (result.ready && !digest_valid(result.dependency_digest))
            fail(ServiceErrorCode::InvalidRequest, "The switch preview returned an invalid dependency digest");
        if (result.detail.size() > rpc::text_field_limit)
            fail(ServiceErrorCode::LimitExceeded, "The normalized switch layout exceeds the preview byte limit");
        for (auto& refusal : result.refusals)
            if (refusal.size() > 3072)
                refusal = "Switch layout verification was refused. The diagnostic exceeds the preview row limit";
        if (rpc::encode(result).dump().size() > limits.payload_bytes)
            fail(ServiceErrorCode::LimitExceeded, "switch preview response exceeds its byte limit");
        return result;
    }

    SwitchStorageReproofPreview preview_switch_reproof_captured(ProjectSnapshot base, const Project& input,
        const PeImage& image, SwitchStorageReproofPreview result,
        std::span<const SwitchStorageReproofSelection> requested_roots, std::span<const Operation> prerequisites,
        const NativeTaskControl* control)
    {
        detail::task_checkpoint(control);
        if (requested_roots.empty() || requested_roots.size() > 64 || requested_roots.size() > limits.operations_per_group
            || prerequisites.size() > limits.operations_per_group - requested_roots.size())
            fail(ServiceErrorCode::LimitExceeded, "switch reproof root/combined operation limit reached");
        Json request_roots = Json::array();
        std::vector<detail::SwitchReproofRoot> selected;
        for (const auto& root : requested_roots) {
            text(root.owner_id, "owner_id"); text(root.evidence_id, "evidence_id"); text(root.detail, "detail");
            request_roots.push_back({{"owner_id", root.owner_id}, {"evidence_id", root.evidence_id}, {"detail", root.detail}});
            selected.push_back({root.owner_id, root.evidence_id, root.detail});
        }
        const auto encoded_prerequisites = prerequisites.empty() ? Json::array() : rpc::encode_operations(prerequisites);
        if (Json{{"roots", request_roots}, {"prerequisite_operations", encoded_prerequisites}}.dump().size() > limits.payload_bytes)
            fail(ServiceErrorCode::LimitExceeded, "switch reproof request exceeds payload limit");
        const auto reserved = [](std::string_view kind) {
            return kind.starts_with("function-owned-switch-storage-v") || kind.starts_with("function-owned-comparison-storage-v")
                || kind.starts_with("reference-source-classification-v") || kind.starts_with("ordinary-data-view-v");
        };
        std::set<StableId> proof_ids;
        for (const auto& table : input.extra_tables) {
            detail::task_checkpoint(control);
            if (metadata_kind(table.path) != MetadataKind::Evidence) continue;
            for (const auto& row : table.rows) if (row.size() > 1 && reserved(row[1])) proof_ids.insert(row[0]);
        }
        // Fold correspondence Evidence can use ordinary descriptive kinds; its
        // role is established by native references, not a reserved kind prefix.
        for (const auto& group : input.fold_groups) {
            detail::task_checkpoint(control); if (!group.evidence_id.empty()) proof_ids.insert(group.evidence_id);
        }
        for (const auto& member : input.fold_members) {
            detail::task_checkpoint(control); if (!member.evidence_id.empty()) proof_ids.insert(member.evidence_id);
        }
        for (const auto& choice : input.fold_choices) {
            detail::task_checkpoint(control); if (!choice.evidence_id.empty()) proof_ids.insert(choice.evidence_id);
        }
        for (const auto& operation : prerequisites) {
            detail::task_checkpoint(control);
            std::visit([&](const auto& op) {
                using T = std::decay_t<decltype(op)>;
                if constexpr (std::is_same_v<T, MetadataOperation>) {
                    const auto kind = op.fields.find("kind");
                    if ((op.kind == MetadataKind::Evidence && proof_ids.contains(op.id))
                        || (kind != op.fields.end() && reserved(kind->second)))
                        fail(ServiceErrorCode::InvalidRequest, "Recheck prerequisites cannot edit or install verification records");
                } else if constexpr (std::is_same_v<T, FoldGroupOperation> || std::is_same_v<T, FoldMemberOperation>
                    || std::is_same_v<T, ComparisonUnitOperation> || std::is_same_v<T, FoldEmissionOperation>
                    || std::is_same_v<T, FoldReferenceChoiceOperation> || std::is_same_v<T, FoldVerifyOperation>)
                    fail(ServiceErrorCode::InvalidRequest, "reproof prerequisites cannot edit fold verification records");
            }, operation.data());
        }
        detail::SwitchProofBudget budget; budget.control = control;
        detail::ScopedSwitchProofBudget invocation(budget);
        verify_project_image(input.image, image);
        detail::enable_switch_proof_reuse(budget, image);
        detail::switch_proof_phase(budget, "input.guard.begin");
        {
            // Only the digest escapes; every owner of this staging has died with the guard.
            detail::ScopedSwitchProofStaging temporary(budget);
            result.input_digest = prepare_project_changes(base, input, "Switch reproof recorded input").after_digest();
        }
        detail::switch_proof_phase(budget, "input.guard.end");
        result.image_sha256 = image.sha256();
        verify_project_image(input.image, image);
        try {
            // Refuse stale original roots globally before constructing anything.
            detail::switch_proof_phase(budget, "before.image.begin");
            std::shared_ptr<const detail::OrdinaryDataViewReproofBefore> ordinary_before;
            std::shared_ptr<const detail::SourceClassificationReproofBefore> classification_before;
            {
                // The captures and the reused proof are charged to retained memory. The
                // indexes and parsed temporaries behind them have died before this
                // reservation is released, so the replay below does not pay for them too.
                detail::ScopedSwitchProofStaging temporary(budget);
                (void)function_switch_storage(input, &image, {}, control);
                if (input.required_features.contains("ordinary-data-view"))
                    ordinary_before = detail::capture_ordinary_data_view_reproof_before(input, image, control);
                if (input.required_features.contains("reference-source-classification"))
                    classification_before = detail::capture_source_classification_reproof_before(input, image, control);
            }
            detail::switch_proof_phase(budget, "before.image.end");
            detail::switch_proof_phase(budget, "editor.base.begin");
            ProjectEditor candidate(base, false);
            detail::switch_proof_phase(budget, "editor.base.end");
            candidate.apply("Switch reproof private transaction", [&](Project& value) {
                replace_model(value, input);
                detail::switch_proof_phase(budget, "prerequisites.begin");
                auto execution = detail::execute_operation_sequence(value, prerequisites, &image, control);
                detail::switch_proof_phase(budget, "prerequisites.end");
                std::vector<detail::SwitchReproofRoot> classifications, data_views, switches;
                std::set<StableId> selected_ids;
                for (const auto& root : selected) {
                    detail::task_checkpoint(control);
                    if (!selected_ids.insert(root.evidence_id).second)
                        throw ValidationError("duplicate reproof Evidence selection");
                    const std::vector<std::string>* retained = nullptr;
                    for (const auto& table : input.extra_tables) if (metadata_kind(table.path) == MetadataKind::Evidence)
                        for (const auto& row : table.rows) if (row.size() == 6 && row[0] == root.evidence_id) {
                            if (retained) throw ValidationError("The same Evidence ID was supplied more than once for rechecking");
                            retained = &row;
                        }
                    if (!retained || (*retained)[2] != root.owner_id)
                        throw ValidationError("reproof owner/Evidence selection mismatch");
                    const auto& kind = (*retained)[1];
                    if (kind == "reference-source-classification-v1") classifications.push_back(root);
                    else if (kind == "ordinary-data-view-v1") data_views.push_back(root);
                    else if (kind == "function-owned-switch-storage-v2" || kind == "function-owned-comparison-storage-v1") switches.push_back(root);
                    else throw ValidationError("This kind of stored record cannot be rechecked");
                }
                detail::SwitchReproofResult proof;
                const auto adopt = [&](detail::SwitchReproofResult next) {
                    std::vector<Operation> updates;
                    for (const auto& root : next.updates)
                        updates.emplace_back(MetadataOperation{MetadataKind::Evidence, root.evidence_id, EditMode::Update, {{"detail", root.detail}}});
                    (void)detail::execute_operation_sequence(value, updates, &image, control);
                    proof.updates.insert(proof.updates.end(), std::make_move_iterator(next.updates.begin()), std::make_move_iterator(next.updates.end()));
                    proof.affected_evidence_ids.insert(proof.affected_evidence_ids.end(),
                        next.affected_evidence_ids.begin(), next.affected_evidence_ids.end());
                };
                // Classification replay is a prerequisite of the switch POST index.
                // Ordinary views include supporting classification Evidence. Final
                // validation refuses backward/cyclic dependencies, never drops them.
                // Unselected families need no reseal/index: unchanged final
                // freshness/image guards still refuse any affected omitted root.
                detail::switch_proof_phase(budget, "evidence.update.begin");
                const auto replay_family = [&](std::string_view released, auto replay) {
                    {
                        // Each reproof returns only retained-charged updates.
                        // All of its borrowed indexes and parsed POST temporaries
                        // have died before this staging reservation is released.
                        detail::ScopedSwitchProofStaging temporary(budget);
                        adopt(replay());
                    }
                    detail::switch_proof_phase(budget, released);
                };
                if (!classifications.empty()) replay_family("reproof.classification.released", [&] {
                    return detail::reprove_reference_source_classifications(input, value, image, *classification_before, classifications, budget);
                });
                if (!data_views.empty()) replay_family("reproof.ordinary.released", [&] {
                    return detail::reprove_ordinary_data_views(input, value, image, *ordinary_before, data_views, budget);
                });
                if (!switches.empty()) replay_family("reproof.switch.released", [&] {
                    return detail::reprove_switch_storage_v2(input, value, image, switches, budget);
                });
                detail::switch_proof_phase(budget, "evidence.update.end");
                detail::validate_operation_sequence(input, value, execution);
                // ProjectEditor invalidates these same derived fold seals after
                // its callback. Do it before the final whole-model image proof,
                // so that proof covers the actual final model and survives the
                // editor's idempotent invalidation and serialization guards.
                invalidate_fold_verification(value);
                detail::switch_proof_phase(budget, "adoption.fold_invalidation.end");
                if (!data_views.empty() || !classifications.empty()) {
                    // Complete the existing full POST image proof directly. The
                    // unchanged adoption guard can then reuse this exact key,
                    // rather than retain a structural copy and upgrade it.
                    detail::switch_proof_phase(budget, "adoption.image.prepare.begin");
                    (void)function_switch_storage(value, &image, {}, control);
                    detail::switch_proof_phase(budget, "adoption.image.prepare.end");
                }
                detail::switch_proof_phase(budget, "adoption.begin");
                validate_switch_storage_adoption(input, value, &image, control);
                detail::switch_proof_phase(budget, "adoption.end");
                const auto compiler = detail::capture_compiler_proof_bytes(value, image, control);
                for (const auto& root : proof.updates) {
                    SwitchStorageReproofSelection update{root.owner_id, root.evidence_id, root.detail};
                    update.compiler_basis = bool(compiler);
                    if (update.compiler_basis)
                        update.compiler_patch_set_sha256 = compiler->sha256();
                    result.updates.push_back(std::move(update));
                }
                result.affected_evidence_ids = std::move(proof.affected_evidence_ids);
                result.prerequisite_effects = std::move(execution.effects);
            }, control, &image);
            detail::switch_proof_phase(budget, "editor.final.end");
            detail::switch_proof_phase(budget, "final.digest.begin");
            result.candidate_digest = prepare_project_changes(base, candidate.draft(), "Switch reproof final candidate").after_digest();
            detail::switch_proof_phase(budget, "final.digest.end");
            result.ready = true;
        } catch (const ServiceError&) { throw; }
        catch (const ExportLimitError&) { throw; }
        catch (const ValidationError& error) {
            result.updates.clear(); result.prerequisite_effects.clear(); result.affected_evidence_ids.clear(); result.candidate_digest.clear();
            const std::string refusal = error.what();
            result.refusals.push_back(refusal.size() <= 3072 ? refusal : "Switch verification was refused. The diagnostic exceeds the preview row limit");
        }
        detail::task_checkpoint(control);
        if (rpc::encode(result).dump().size() > limits.payload_bytes)
            fail(ServiceErrorCode::LimitExceeded, "switch reproof response exceeds payload limit");
        return result;
    }

    DataViewPreview preview_data_captured(ProjectSnapshot base, const Project& input,
        const PeImage& image, DataViewPreview result, std::string_view proposed_detail, const NativeTaskControl* control)
    {
        NativeTaskControl observer;
        if (control)
            observer = *control;
        NativeTaskControl quiet;
        quiet.stop_token = observer.stop_token;
        const auto* callbacks = control ? &observer : nullptr;
        control = &quiet;
        detail::task_checkpoint(control);
        result.input_digest=prepare_project_changes(base,input,"Data view preview input guard").after_digest();
        result.image_sha256=image.sha256();verify_project_image(input.image,image);
        result.compiler_basis = input.required_features.contains("post-link-patches");
        try {
            const auto compiler = detail::capture_compiler_proof_bytes(input, image, control);
            if (compiler)
                result.compiler_patch_set_sha256 = compiler->sha256();
            detail::ScopedCompilerProofBytes source(input, image, compiler);
            result.detail=detail::prepare_ordinary_data_view_v1(input,image,result.owner_id,proposed_detail,control);
            if(result.detail.size()>rpc::text_field_limit)fail(ServiceErrorCode::LimitExceeded,"data view preview detail limit");
            result.dependency_digest=Json::parse(result.detail).at("dependency_digest").get<std::string>();
            if(!digest_valid(result.dependency_digest))fail(ServiceErrorCode::InvalidRequest,"Invalid data view verification digest");
            result.ready=true;
        } catch(const ExportLimitError&) {throw;}
          catch(const ServiceError&) {throw;}
          catch(const ValidationError& error) {
            result.ready=false;result.detail.clear();result.dependency_digest.clear();
            const std::string refusal=error.what();result.refusals.push_back(refusal.size()<=3072?refusal:"Data view verification was refused");
        }
        detail::task_checkpoint(control);
        if(rpc::encode(result).dump().size()>limits.payload_bytes)fail(ServiceErrorCode::LimitExceeded,"data view preview response limit");
        detail::task_progress(callbacks, "data-view-preview-owned", 1, 1);
        detail::task_checkpoint(callbacks);
        return result;
    }

    std::unique_ptr<ProjectEditor> replay(const DraftState& draft, ProjectSnapshot snapshot, bool explicit_rebase,
                                        std::vector<IntentGroup>* rebuilt = nullptr, bool bulk_precharged = false,
                                        std::shared_ptr<BulkCharge>* retained_work = nullptr,
                                        const NativeTaskControl* caller = nullptr,
                                        std::shared_ptr<SynchronousCharge>* retained_sync_work = nullptr,
                                        bool retain_history = true, ProgressHook observer = {})
    {
        const bool proof = has_switch_v2(snapshot.project()) || has_switch_v2(draft.editor->draft())
            || std::ranges::any_of(draft.groups.begin(), draft.groups.begin() + draft.cursor, [](const auto& group) {
                return proposes_switch_v2(group.operations) || (group.scan_after && has_switch_v2(*group.scan_after));
            });
        SynchronousControl task(limits.synchronous_timeout, caller, proof, std::move(observer));
        const auto* control = task.get();
        detail::task_checkpoint(control);
        auto work = std::make_shared<SynchronousCharge>(synchronous_budget);
        work->resize(proof_edit_staging(snapshot.project(), {}, proof));
        if (retained_sync_work) *retained_sync_work = work;
        std::shared_ptr<BulkCharge> bulk_work;
        if (!bulk_precharged && std::ranges::any_of(draft.groups.begin(), draft.groups.begin() + draft.cursor,
                [](const IntentGroup& group) { return group.kind == IntentKind::Bulk; })) {
            const bool bulk = std::ranges::any_of(draft.groups.begin(), draft.groups.begin() + draft.cursor, [](const auto& g) { return g.kind == IntentKind::Bulk; });
            bulk_work = std::make_shared<BulkCharge>(bulk_budget, bulk);
            bulk_work->admit(draft.project.get(), false);
            auto bytes = sum_bytes(model_bytes(snapshot.project()), model_bytes(draft.editor->draft()));
            std::size_t staging = times_bytes(bytes, bulk ? 3 : draft.cursor + 10);
            for (std::size_t i = 0; i < draft.cursor; ++i)
                if (draft.groups[i].scan_after) staging = sum_bytes(staging, times_bytes(model_bytes(*draft.groups[i].scan_after), bulk ? 1 : 8));
            bulk_work->resize(0, 0, 0, sum_bytes(staging, times_bytes(limits.payload_bytes, 4)));
            if (retained_work) *retained_work = bulk_work;
        }
        const bool advanced = snapshot.project().digest != draft.editor->base().project().digest;
        auto candidate = std::make_unique<ProjectEditor>(std::move(snapshot), retain_history);
        if (draft.reversal) {
            // Receipt materialization can replace arbitrarily many complete files. Keep
            // its original conservative reservation; ordinary intent replay is
            // the phase-accounted path below.
            work->resize(proof ? sum_bytes(synchronous_staging(candidate->draft(), 8, true),
                times_bytes(model_bytes(draft.editor->draft()), 8)) : 0);
            if (advanced) fail(ServiceErrorCode::Conflict, "reversing a receipt requires the current snapshot to match the state after that receipt");
            const auto model = materialize_project_changes(candidate->base(), *draft.reversal);
            candidate->apply(draft.groups[0].description, [&](Project& project) {
                replace_model(project, model);
                validate_switch_storage_adoption(candidate->draft(), project, draft.image.get(), control);
            }, control, draft.image.get());
            return candidate;
        }
        for (std::size_t index = 0; index < draft.cursor; ++index) {
            task.report("replaying operations", index, draft.cursor);
            const auto& group = draft.groups[index];
            const Project& phase_model = group.scan_after && model_bytes(*group.scan_after) > model_bytes(candidate->draft())
                ? *group.scan_after : candidate->draft();
            work->resize(proof_edit_staging(phase_model, group.operations, proof, candidate->history_bytes(control)));
            if (advanced && !explicit_rebase) {
                if (group.reads.full_base) fail(ServiceErrorCode::Conflict, "Review and rebase this structural or conditional edit against the current snapshot");
                verify_reads(group.reads, candidate->draft());
            }
            if (group.kind == IntentKind::Promotion || group.kind == IntentKind::Bulk) {
                if (advanced || candidate->base().project().digest != group.saved_base_digest
                    || !draft.image || draft.image->sha256() != group.image_sha256
                    || prepare_project_changes(candidate->base(), candidate->draft(), "Function prefix guard").after_digest() != group.input_digest)
                    fail(ServiceErrorCode::Conflict, group.kind == IntentKind::Promotion
                        ? "The mapping changed after these functions were found. Discard the draft and find the functions again."
                        : "The mapping changed after this bulk change was prepared. Discard the draft and apply the change again.");
                if (!group.scan_after || prepare_project_changes(candidate->base(), *group.scan_after, "Function sealed guard").after_digest() != group.after_digest)
                    fail(ServiceErrorCode::Conflict, "The result of this change differs from the one prepared. Discard the draft and apply the change again.");
                const auto before = allocation_conflicts(candidate->draft());
                const std::vector<OperationEffect> effects{{created_ids(record_ids(candidate->draft()), *group.scan_after), 0}};
                if (group.kind == IntentKind::Bulk) {
                    std::string ids; for (const auto& id : effects[0].created_ids) { ids += id; ids += '\n'; }
                    if (effects[0].created_ids.size() != group.created_count || sha256(ids) != group.created_digest) fail(ServiceErrorCode::Conflict, "bulk created identity digest differs");
                } else same_ids(group.effects, effects);
                candidate->apply(group.description, [&](Project& project) {
                    replace_model(project, *group.scan_after); check_allocation_conflicts(before, project);
                    validate_switch_storage_adoption(candidate->draft(), project, draft.image.get(), control);
                }, control, draft.image.get());
                if (rebuilt) rebuilt->push_back(group);
                continue;
            }
            if (group.kind == IntentKind::Scan) {
                if (advanced || candidate->base().project().digest != group.input_digest)
                    fail(ServiceErrorCode::Conflict, "The scan input changed. Start a new scan");
                if (!detail::same_scan_mapping(prepare_project_changes(candidate->base(), candidate->draft(), "Scan guard")))
                    fail(ServiceErrorCode::Conflict, "scan replay input changed");
                const auto before = allocation_conflicts(candidate->draft());
                candidate->apply(group.description, [&](Project& project) {
                    replace_model(project, *group.scan_after); check_allocation_conflicts(before, project);
                    validate_switch_storage_adoption(candidate->draft(), project, draft.image.get(), control);
                }, control, draft.image.get());
                if (rebuilt) rebuilt->push_back(group);
                continue;
            }
            auto reads = group.kind == IntentKind::SeedImports ? ReadSet{true, {}}
                : read_set(candidate->draft(), group.operations);
            OperationResult applied;
            try {
                applied = group.kind == IntentKind::SeedImports
                    ? seed_group(*candidate, draft.image.get(), group.description, nullptr, control)
                    : apply_operations(*candidate, group.operations, group.description, std::nullopt, draft.image.get(), control);
            } catch (const ExportLimitError&) { throw; }
            catch (const ValidationError& error) { fail(ServiceErrorCode::Conflict, error.what()); }
            same_ids(group.effects, applied.effects);
            if (rebuilt && applied.changed)
                rebuilt->push_back({group.description, group.operations, std::move(applied.effects), std::move(reads), group.kind});
        }
        work->resize(proof_edit_staging(candidate->draft(), {}, proof, candidate->history_bytes(control)));
        // Recheck the final effective model, including dependencies changed by
        // multiple groups or sealed replacements. Every relation keeps its
        // freshness check; a pinned image replays each one the whole draft can
        // affect relative to its saved base. A whole-project check replays them all.
        (void)function_switch_storage(candidate->draft(), nullptr, {}, control);
        if (draft.image) {
            verify_project_image(candidate->draft().image, *draft.image);
            (void)detail::replay_changed_function_storage(candidate->base().project(), candidate->draft(), *draft.image, control);
        }
        detail::task_checkpoint(control);
        return candidate;
    }
};

MappingService::MappingService(ServiceRoots roots, ServiceLimits limits, ServiceCheckpoint checkpoint)
    : state_(std::make_unique<State>(std::move(roots), limits, std::move(checkpoint))) {}
MappingService::~MappingService() = default;

ProjectInfo MappingService::open_project(const fs::path& path, const std::optional<fs::path>& image)
{
    const Activity activity(state_->activity, "project.open", {}, path_text(path));
    std::lock_guard opening(state_->open_mutex);
    const auto checked = checked_path(path, state_->roots.projects, false);
    if (!fs::is_directory(checked)) fail(ServiceErrorCode::InvalidPath, "project path must be a directory");
    std::shared_ptr<ProjectState> project;
    {
        std::lock_guard lock(state_->mutex);
        std::erase_if(state_->coordinators, [](const auto& value) { return value.expired(); });
        for (const auto& weak : state_->coordinators) {
            auto value = weak.lock();
            if (value && contained(value->root, checked) && contained(checked, value->root)) { project = std::move(value); break; }
        }
        if ((!project && state_->coordinators.size() >= state_->limits.projects)
            || state_->projects.size() >= state_->limits.project_handles || state_->snapshots.size() >= state_->limits.snapshots)
            fail(ServiceErrorCode::LimitExceeded, "project registry or handle limit reached");
    }
    const bool loaded_now = !project;
    if (!project) {
        auto lease = std::make_unique<detail::ServiceLease>(checked);
        activity.report("reading mapping");
        project_budget(checked, state_->limits);
        auto loaded = load_project_snapshot(checked);
        project = std::make_shared<ProjectState>(std::move(loaded), std::move(lease));
        load_ledger(*project, state_->limits, state_->checkpoint, activity.hook());
        std::lock_guard lock(state_->mutex); state_->coordinators.push_back(project);
    }
    std::lock_guard lock(project->mutex);
    if (!loaded_now) state_->retry_journal(*project, activity.hook());
    if (image) {
        activity.report("reading image");
        auto attached = state_->image(*image);
        verify_project_image(project->latest.project().image, *attached);
        project->image = std::move(attached);
    }
    const auto snapshot = state_->pin_locked(project, project->latest, project->image);
    ProjectHandle alias;
    {
        std::lock_guard registry(state_->mutex);
        alias = ProjectHandle{state_->handle("project")}; state_->projects.emplace(alias.value, project);
    }
    auto warnings = project->journal_warnings;
    const auto legacy = undecided_relocations(snapshot->snapshot.project());
    if (legacy.total()) warnings.push_back(relocation_conversion_required_message(legacy));
    return {std::move(alias), project->root, info(*snapshot), project->frozen, std::move(warnings), listed_journal_problems(*project)};
}

ProjectInfo MappingService::create_project(const fs::path& path, const fs::path& image, const ServiceCreateOptions& options)
{
    const auto checked = checked_path(path, state_->roots.projects, true);
    if (fs::exists(checked)) fail(ServiceErrorCode::Conflict, "new project destination already exists");
    auto source = state_->image(image);
    const auto image_name = path_text(image.filename());
    const auto name = options.name.empty() ? path_text(image.stem()) : options.name;
    text(name, "name");
    auto project = diffzilla::create_project(*source, name, image_name);
    if (options.seed_imports) (void)diffzilla::seed_imports(project, *source);
    save_project_new(project, checked);
    return open_project(checked, image);
}

ProjectInfo MappingService::attach_image(ProjectHandle handle, const fs::path& image)
{
    const Activity activity(state_->activity, "project.attach", handle.value);
    auto project = state_->lookup(state_->projects, handle.value);
    activity.report("reading image");
    auto attached = state_->image(image);
    activity.report("waiting for the project");
    std::lock_guard lock(project->mutex);
    verify_project_image(project->latest.project().image, *attached);
    project->image = std::move(attached);
    state_->retry_journal(*project, activity.hook());
    const auto snapshot = state_->pin_locked(project, project->latest, project->image);
    auto warnings = project->journal_warnings;
    const auto legacy = undecided_relocations(snapshot->snapshot.project());
    if (legacy.total()) warnings.push_back(relocation_conversion_required_message(legacy));
    return {handle, project->root, info(*snapshot), project->frozen, std::move(warnings), listed_journal_problems(*project)};
}

SnapshotInfo MappingService::pin(ProjectHandle handle)
{
    auto project = state_->lookup(state_->projects, handle.value);
    std::lock_guard lock(project->mutex);
    return info(*state_->pin_locked(project, project->latest, project->image));
}
SnapshotInfo MappingService::refresh(ProjectHandle handle)
{
    auto project = state_->lookup(state_->projects, handle.value);
    std::lock_guard lock(project->mutex);
    project->latest = state_->latest(*project);
    return info(*state_->pin_locked(project, project->latest, project->image));
}
void MappingService::close_project(ProjectHandle handle)
{
    std::lock_guard registry(state_->mutex);
    if (!state_->projects.erase(handle.value)) fail(ServiceErrorCode::InvalidHandle, "unknown project alias");
}
void MappingService::close_snapshot(SnapshotHandle handle)
{
    std::lock_guard lock(state_->mutex);
    if (!state_->snapshots.erase(handle.value)) fail(ServiceErrorCode::InvalidHandle, "unknown snapshot handle");
}
ViewHandle MappingService::open_view(SnapshotHandle handle)
{
    auto snapshot = state_->lookup(state_->snapshots, handle.value);
    auto view = std::make_shared<ViewState>(); view->snapshot = std::move(snapshot);
    std::lock_guard lock(state_->mutex);
    if (state_->views.size() >= state_->limits.views) fail(ServiceErrorCode::LimitExceeded, "view handle limit reached");
    ViewHandle result{state_->handle("view")}; state_->views.emplace(result.value, std::move(view));
    return result;
}
void MappingService::close_view(ViewHandle handle)
{
    std::lock_guard lock(state_->mutex);
    const auto found = state_->views.find(handle.value);
    if (found == state_->views.end()) fail(ServiceErrorCode::InvalidHandle, "unknown view handle");
    found->second->closed = true; state_->views.erase(found);
}
ServiceRead MappingService::read(ViewHandle handle)
{
    auto view = state_->lookup(state_->views, handle.value);
    auto context = std::make_unique<ServiceRead::State>(view);
    if (view->closed) fail(ServiceErrorCode::InvalidHandle, "view handle is closed");
    return ServiceRead(std::move(context));
}
ServiceRead MappingService::read(DraftHandle handle, std::uint64_t expected)
{
    auto draft = state_->lookup(state_->drafts, handle.value);
    auto context = std::make_unique<ServiceRead::State>(draft);
    generation(*draft, expected);
    return ServiceRead(std::move(context));
}
ProjectSnapshot MappingService::get_saved_snapshot(SnapshotHandle handle) const
{
    const auto snapshot = state_->lookup(state_->snapshots, handle.value);
    return snapshot->snapshot;
}
std::shared_ptr<const PeImage> MappingService::get_image(SnapshotHandle handle) const
{
    const auto snapshot = state_->lookup(state_->snapshots, handle.value);
    return snapshot->image;
}
ServiceInput MappingService::capture_input(SnapshotHandle handle) const
{
    auto pin = state_->lookup(state_->snapshots, handle.value);
    if (pin->image) verify_project_image(pin->snapshot.project().image, *pin->image);
    return ServiceInput(std::make_shared<ServiceInput::State>(ServiceInput::State{std::move(pin), state_->roots}));
}
ServiceInput MappingService::capture_input(ProjectHandle handle) const
{
    auto project = state_->lookup(state_->projects, handle.value);
    std::lock_guard lock(project->mutex);
    auto pin = std::make_shared<SnapshotState>(SnapshotState{project, project->latest, project->image, {}});
    return ServiceInput(std::make_shared<ServiceInput::State>(ServiceInput::State{std::move(pin), state_->roots}));
}
fs::path MappingService::object_path(const fs::path& path) const
{
    const auto checked = checked_path(path, state_->roots.objects, false);
    if (!fs::is_regular_file(checked) && !fs::is_directory(checked))
        fail(ServiceErrorCode::InvalidPath, "object input must be a regular file or directory");
    return checked;
}
fs::path MappingService::output_path(const fs::path& path) const
{
    return checked_path(path, state_->roots.outputs, true);
}

SwitchStoragePreview MappingService::preview_switch_storage(ViewHandle handle,
    std::string_view owner_id, std::string_view proposed_detail, std::span<const Operation> prerequisites,
    const NativeTaskControl* caller)
{
    text(owner_id, "owner_id"); text(proposed_detail, "detail");
    FunctionControl task(state_->limits.synchronous_timeout, caller);
    detail::task_checkpoint(&task.control);
    SynchronousCharge work(state_->synchronous_budget);
    auto view = state_->lookup(state_->views, handle.value);
    std::optional<ProjectSnapshot> base;
    std::shared_ptr<const PeImage> image;
    SwitchStoragePreview result;
    {
        std::lock_guard lock(view->mutex);
        if (!view->snapshot->image) fail(ServiceErrorCode::InvalidRequest, "switch preview requires an attached verified image");
        work.resize(proof_edit_staging(view->snapshot->snapshot.project(), prerequisites, true));
        base = view->snapshot->snapshot; image = view->snapshot->image;
        result.project_id = base->project().id; result.owner_id = owner_id;
        result.source_handle = handle.value; result.generation = 1; result.base_digest = base->project().digest;
    }
    view.reset();
    const auto input = *base;
    return state_->preview_switch_captured(std::move(*base), input.project(), *image,
        std::move(result), proposed_detail, prerequisites, &task.control);
}
SwitchStoragePreview MappingService::preview_switch_storage(DraftHandle handle, std::uint64_t expected,
    std::string_view owner_id, std::string_view proposed_detail, std::span<const Operation> prerequisites,
    const NativeTaskControl* caller)
{
    text(owner_id, "owner_id"); text(proposed_detail, "detail");
    FunctionControl task(state_->limits.synchronous_timeout, caller);
    detail::task_checkpoint(&task.control);
    SynchronousCharge work(state_->synchronous_budget);
    auto draft = state_->lookup(state_->drafts, handle.value);
    std::optional<ProjectSnapshot> base;
    std::shared_ptr<const Project> input;
    std::shared_ptr<const PeImage> image;
    SwitchStoragePreview result;
    {
        std::lock_guard lock(draft->mutex); generation(*draft, expected);
        if (!draft->image) fail(ServiceErrorCode::InvalidRequest, "switch preview requires an attached verified image");
        const auto& initial_model = model_bytes(draft->editor->base().project()) > model_bytes(draft->editor->draft())
            ? draft->editor->base().project() : draft->editor->draft();
        work.resize(proof_edit_staging(initial_model, prerequisites, true));
        base = draft->editor->base(); image = draft->image;
        input = draft->editor->retain_draft();
        result.project_id = input->id; result.owner_id = owner_id; result.source_handle = handle.value;
        result.generation = expected; result.base_digest = base->project().digest;
    }
    draft.reset();
    return state_->preview_switch_captured(std::move(*base), *input, *image,
        std::move(result), proposed_detail, prerequisites, &task.control);
}

SwitchStorageReproofPreview MappingService::preview_switch_storage_reproof(ViewHandle handle,
    std::span<const SwitchStorageReproofSelection> roots, std::span<const Operation> prerequisites,
    const NativeTaskControl* caller)
{
    FunctionControl task(state_->limits.synchronous_timeout, caller);
    detail::task_checkpoint(&task.control);
    if (roots.empty() || roots.size() > 64 || roots.size() + prerequisites.size() > state_->limits.operations_per_group)
        fail(ServiceErrorCode::LimitExceeded, "switch reproof root/combined operation limit reached");
    std::size_t root_bytes = 0;
    for (const auto& root : roots) {
        text(root.owner_id, "owner_id"); text(root.evidence_id, "evidence_id"); text(root.detail, "detail");
        root_bytes = sum_bytes(root_bytes, sum_bytes(256, sum_bytes(root.detail.size(), sum_bytes(root.owner_id.size(), root.evidence_id.size()))));
    }
    SynchronousCharge work(state_->synchronous_budget);
    auto view = state_->lookup(state_->views, handle.value);
    std::optional<ProjectSnapshot> base;
    std::shared_ptr<const PeImage> image;
    SwitchStorageReproofPreview result;
    {
        std::lock_guard lock(view->mutex);
        if (!view->snapshot->image) fail(ServiceErrorCode::InvalidRequest, "switch reproof requires an attached verified image");
        work.resize(sum_bytes(proof_edit_staging(view->snapshot->snapshot.project(), prerequisites, true), times_bytes(root_bytes, 256)));
        base = view->snapshot->snapshot; image = view->snapshot->image;
        result.project_id = base->project().id; result.source_handle = handle.value;
        result.generation = 1; result.base_digest = base->project().digest;
    }
    view.reset();
    const auto input = *base;
    return state_->preview_switch_reproof_captured(std::move(*base), input.project(), *image,
        std::move(result), roots, prerequisites, &task.control);
}
SwitchStorageReproofPreview MappingService::preview_switch_storage_reproof(DraftHandle handle, std::uint64_t expected,
    std::span<const SwitchStorageReproofSelection> roots, std::span<const Operation> prerequisites,
    const NativeTaskControl* caller)
{
    FunctionControl task(state_->limits.synchronous_timeout, caller);
    detail::task_checkpoint(&task.control);
    if (roots.empty() || roots.size() > 64 || roots.size() + prerequisites.size() > state_->limits.operations_per_group)
        fail(ServiceErrorCode::LimitExceeded, "switch reproof root/combined operation limit reached");
    std::size_t root_bytes = 0;
    for (const auto& root : roots) {
        text(root.owner_id, "owner_id"); text(root.evidence_id, "evidence_id"); text(root.detail, "detail");
        root_bytes = sum_bytes(root_bytes, sum_bytes(256, sum_bytes(root.detail.size(), sum_bytes(root.owner_id.size(), root.evidence_id.size()))));
    }
    SynchronousCharge work(state_->synchronous_budget);
    auto draft = state_->lookup(state_->drafts, handle.value);
    std::optional<ProjectSnapshot> base;
    std::shared_ptr<const Project> input;
    std::shared_ptr<const PeImage> image;
    SwitchStorageReproofPreview result;
    {
        std::lock_guard lock(draft->mutex); generation(*draft, expected);
        if (!draft->image) fail(ServiceErrorCode::InvalidRequest, "switch reproof requires an attached verified image");
        const auto& initial_model = model_bytes(draft->editor->base().project()) > model_bytes(draft->editor->draft())
            ? draft->editor->base().project() : draft->editor->draft();
        work.resize(sum_bytes(proof_edit_staging(initial_model, prerequisites, true), times_bytes(root_bytes, 256)));
        base = draft->editor->base(); image = draft->image; input = draft->editor->retain_draft();
        result.project_id = input->id; result.source_handle = handle.value;
        result.generation = expected; result.base_digest = base->project().digest;
    }
    draft.reset();
    return state_->preview_switch_reproof_captured(std::move(*base), *input, *image,
        std::move(result), roots, prerequisites, &task.control);
}

DataViewPreview MappingService::preview_data_view(ViewHandle handle,
    std::string_view owner_id, std::string_view proposed_detail, const NativeTaskControl* caller)
{
    text(owner_id, "owner_id"); text(proposed_detail, "detail");
    FunctionControl task(state_->limits.synchronous_timeout, caller);
    detail::task_checkpoint(&task.control);
    SynchronousCharge work(state_->synchronous_budget);
    auto view = state_->lookup(state_->views, handle.value);
    std::optional<ProjectSnapshot> base;
    std::shared_ptr<const PeImage> image;
    DataViewPreview result;
    {
        std::lock_guard lock(view->mutex);
        if (!view->snapshot->image) fail(ServiceErrorCode::InvalidRequest, "data view preview requires an attached verified image");
        work.resize(proof_edit_staging(view->snapshot->snapshot.project(), {}, true));
        base = view->snapshot->snapshot; image = view->snapshot->image;
        result.project_id = base->project().id; result.owner_id = owner_id;
        result.source_handle = handle.value; result.generation = 1; result.base_digest = base->project().digest;
    }
    view.reset();
    const auto input = *base;
    return state_->preview_data_captured(std::move(*base), input.project(), *image,
        std::move(result), proposed_detail, &task.control);
}
DataViewPreview MappingService::preview_data_view(DraftHandle handle, std::uint64_t expected,
    std::string_view owner_id, std::string_view proposed_detail, const NativeTaskControl* caller)
{
    text(owner_id, "owner_id"); text(proposed_detail, "detail");
    FunctionControl task(state_->limits.synchronous_timeout, caller);
    detail::task_checkpoint(&task.control);
    SynchronousCharge work(state_->synchronous_budget);
    auto draft = state_->lookup(state_->drafts, handle.value);
    std::optional<ProjectSnapshot> base;
    std::shared_ptr<const Project> input;
    std::shared_ptr<const PeImage> image;
    DataViewPreview result;
    {
        std::lock_guard lock(draft->mutex); generation(*draft, expected);
        if (!draft->image) fail(ServiceErrorCode::InvalidRequest, "data view preview requires an attached verified image");
        const auto& initial_model = model_bytes(draft->editor->base().project()) > model_bytes(draft->editor->draft())
            ? draft->editor->base().project() : draft->editor->draft();
        work.resize(proof_edit_staging(initial_model, {}, true));
        base = draft->editor->base(); image = draft->image;
        input = draft->editor->retain_draft();
        result.project_id = input->id; result.owner_id = owner_id; result.source_handle = handle.value;
        result.generation = expected; result.base_digest = base->project().digest;
    }
    draft.reset();
    return state_->preview_data_captured(std::move(*base), *input, *image,
        std::move(result), proposed_detail, &task.control);
}

FunctionProposalInfo MappingService::discover(ViewHandle handle, Rva entry, DiscoveryLimits limits,
                                               const NativeTaskControl* control)
{
    discovery_limits(limits);
    auto view = state_->lookup(state_->views, handle.value);
    auto value = std::make_shared<FunctionState>();
    value->project = view->snapshot->project;
    value->charge = std::make_shared<FunctionCharge>(state_->function_budget);
    value->charge->admit(value->project.get(), true);
    {
        std::lock_guard lock(view->mutex);
        if (view->closed) fail(ServiceErrorCode::InvalidHandle, "view handle is closed");
        if (!view->snapshot->image) fail(ServiceErrorCode::InvalidRequest, "function discovery requires an attached verified image");
        verify_project_image(view->snapshot->snapshot.project().image, *view->snapshot->image);
        const auto captured_bytes = times_bytes(model_bytes(view->snapshot->snapshot.project()), 2);
        value->charge->resize(state_->limits.function_evidence_bytes, captured_bytes,
            sum_bytes(analysis_staging(limits), times_bytes(captured_bytes, 8)));
        value->image = view->snapshot->image; value->base = view->snapshot->snapshot;
        value->input = std::make_shared<const Project>(view->snapshot->snapshot.project());
        value->info.source = FunctionSource::SavedView; value->info.source_handle = handle.value;
        value->info.project_id = value->input->id; value->info.base_digest = value->input->digest;
        value->info.input_digest = prepare_project_changes(*value->base, *value->input, "Function input guard").after_digest();
        value->info.image_sha256 = value->image->sha256();
    }
    view.reset();
    return state_->discover_captured(std::move(value), entry, limits, control);
}
FunctionProposalInfo MappingService::discover(DraftHandle handle, std::uint64_t expected, Rva entry,
                                               DiscoveryLimits limits, const NativeTaskControl* control)
{
    discovery_limits(limits);
    auto draft = state_->lookup(state_->drafts, handle.value);
    auto value = std::make_shared<FunctionState>(); value->project = draft->project;
    value->charge = std::make_shared<FunctionCharge>(state_->function_budget);
    value->charge->admit(value->project.get(), true);
    {
        std::lock_guard lock(draft->mutex); generation(*draft, expected);
        if (!draft->image) fail(ServiceErrorCode::InvalidRequest, "function discovery requires an attached verified image");
        verify_project_image(draft->editor->draft().image, *draft->image);
        const auto captured_bytes = sum_bytes(model_bytes(draft->editor->base().project()), model_bytes(draft->editor->draft()));
        value->charge->resize(state_->limits.function_evidence_bytes, captured_bytes,
            sum_bytes(analysis_staging(limits), times_bytes(captured_bytes, 8)));
        value->image = draft->image; value->base = draft->editor->base();
        value->input = std::make_shared<const Project>(draft->editor->draft());
        value->info.source = FunctionSource::Draft; value->info.source_handle = handle.value;
        value->info.source_generation = expected; value->info.project_id = value->input->id;
        value->info.base_digest = value->base->project().digest;
        value->info.input_digest = prepare_project_changes(*value->base, *value->input, "Function input guard").after_digest();
        value->info.image_sha256 = value->image->sha256();
    }
    draft.reset();
    return state_->discover_captured(std::move(value), entry, limits, control);
}
ServiceLimits MappingService::function_limits() const { return state_->limits; }
FunctionProposalInfo MappingService::function_info(FunctionProposalHandle handle) const
{
    return state_->lookup(state_->functions, handle.value)->info;
}
FunctionEvidencePage MappingService::function_results(FunctionProposalHandle handle, FunctionCollection collection,
                                                      PageRequest page) const
{
    const auto value = state_->lookup(state_->functions, handle.value);
    FunctionEvidencePage result; result.total = evidence_count(*value, collection); result.offset = page.offset;
    function_page(page, result.total);
    const auto count = std::min(page.limit, result.total - page.offset); result.entries.reserve(count);
    for (std::size_t index = 0; index < count; ++index)
        result.entries.push_back(evidence_row(*value, collection, page.offset + index));
    if (page.offset + count < result.total) result.next_offset = page.offset + count;
    if (rpc::encode(result).dump().size() > state_->limits.function_page_bytes)
        fail(ServiceErrorCode::LimitExceeded, "A page of function results exceeds its byte limit");
    return result;
}
CatalogPage<FunctionProposalInfo> MappingService::function_list(ProjectHandle handle, PageRequest page) const
{
    const auto project = state_->lookup(state_->projects, handle.value);
    std::vector<std::shared_ptr<const FunctionState>> values;
    {
        std::lock_guard registry(state_->mutex);
        for (const auto& [id, value] : state_->functions) if (value->project == project) values.push_back(value);
    }
    CatalogPage<FunctionProposalInfo> result; result.total = values.size(); result.offset = page.offset;
    function_page(page, result.total);
    const auto count = std::min(page.limit, result.total - page.offset); result.entries.reserve(count);
    std::size_t bytes = 256;
    for (std::size_t index = 0; index < count; ++index) {
        result.entries.push_back(values[page.offset + index]->info);
        bytes = sum_bytes(bytes, rpc::encode(result.entries.back()).dump().size() + 1);
    }
    if (bytes > state_->limits.function_page_bytes) fail(ServiceErrorCode::LimitExceeded, "function list page exceeds its byte limit");
    if (page.offset + count < result.total) result.next_offset = page.offset + count;
    return result;
}
void MappingService::close_function(FunctionProposalHandle handle)
{
    std::shared_ptr<const FunctionState> value;
    {
        std::lock_guard registry(state_->mutex);
        const auto found = state_->functions.find(handle.value);
        if (found == state_->functions.end()) fail(ServiceErrorCode::InvalidHandle, "unknown function proposal handle");
        value = std::move(found->second); state_->functions.erase(found);
    }
}


DraftInfo MappingService::begin_draft(SnapshotHandle handle)
{
    auto snapshot = state_->lookup(state_->snapshots, handle.value);
    const auto counts = undecided_relocations(snapshot->snapshot.project());
    if (counts.total()) fail(ServiceErrorCode::InvalidRequest, relocation_conversion_required_message(counts));
    mutable_context(snapshot->project);
    state_->notify(ServicePoint::DraftPreparing);
    auto draft = std::make_shared<DraftState>(); draft->project = snapshot->project; draft->image = snapshot->image;
    draft->editor = std::make_unique<ProjectEditor>(snapshot->snapshot);
    std::lock_guard registry(state_->mutex);
    if (state_->drafts.size() >= state_->limits.drafts) fail(ServiceErrorCode::LimitExceeded, "draft handle limit reached");
    draft->handle = DraftHandle{state_->handle("draft")}; state_->drafts.emplace(draft->handle.value, draft);
    return info(*draft);
}
DraftInfo MappingService::begin_reversal(ProjectHandle handle, std::string_view receipt_id, std::string description)
{
    auto project = state_->lookup(state_->projects, handle.value);
    std::lock_guard project_lock(project->mutex); mutable_project(*project);
    text(description, "description");
    if (!digest_valid(receipt_id)) fail(ServiceErrorCode::InvalidRequest, "receipt ID must be a project digest");
    auto current = state_->latest(*project); project->latest = current;
    auto receipt = read_project_changes(current, receipt_id);
    if (current.project().digest != receipt.after_digest())
        fail(ServiceErrorCode::Conflict, "The current snapshot must match the state after the receipt. Later commits prevent reversal");
    auto reverse = reverse_project_changes(receipt);
    auto model = materialize_project_changes(current, reverse);
    auto draft = std::make_shared<DraftState>(); draft->project = project; draft->image = project->image;
    draft->editor = std::make_unique<ProjectEditor>(current);
    draft->editor->apply(description, [&](Project& value) { replace_model(value, model); }, nullptr, draft->image.get());
    IntentGroup group{description, {}, {}, {true, {}}, IntentKind::Reversal};
    group.effects.push_back({created_ids(record_ids(current.project()), model), 0});
    group.receipt_id = std::string(receipt_id);
    draft->groups.push_back(std::move(group)); draft->cursor = 1; draft->generation = 2;
    draft->reversal = std::move(reverse);
    std::lock_guard registry(state_->mutex);
    if (state_->drafts.size() >= state_->limits.drafts) fail(ServiceErrorCode::LimitExceeded, "draft handle limit reached");
    draft->handle = DraftHandle{state_->handle("draft")}; state_->drafts.emplace(draft->handle.value, draft);
    return info(*draft);
}
DraftScanResult MappingService::apply_scan(DraftHandle handle, std::uint64_t expected,
                                          const ServiceScanResult& result, std::string description)
{
    auto draft = state_->lookup(state_->drafts, handle.value);
    mutable_context(draft->project); state_->notify(ServicePoint::DraftPreparing);
    std::lock_guard lock(draft->mutex); generation(*draft, expected); advanceable(*draft); editable(*draft);
    text(description, "description");
    const auto& input = result.input();
    if (input.state_->pin->project != draft->project) fail(ServiceErrorCode::InvalidHandle, "scan belongs to another project coordinator");
    const auto& digest = input.snapshot().project().digest;
    if (draft->editor->base().project().digest != digest
        || !detail::same_scan_mapping(prepare_project_changes(draft->editor->base(), draft->editor->draft(), "Scan input guard")))
        fail(ServiceErrorCode::Conflict, "scan application requires its unchanged saved base and draft; commit or start a new scan");
    if (draft->cursor >= state_->limits.groups_per_draft) fail(ServiceErrorCode::LimitExceeded, "draft group limit reached");
    IntentGroup group{description, {}, {}, {true, {}}, IntentKind::Scan};
    group.effects.push_back({created_ids(record_ids(draft->editor->draft()), result.proposed()), 0});
    group.scope = result.scope(); group.input_digest = digest;
    group.scan_after = std::make_shared<const Project>(result.proposed());
    auto serialized = encode_groups(draft->groups, draft->cursor); serialized.push_back(encode_groups({group}, 1)[0]);
    if (serialized.dump().size() > state_->limits.payload_bytes) fail(ServiceErrorCode::LimitExceeded, "scan request exceeds its byte limit");
    draft->groups.reserve(draft->cursor + 1);
    const auto before = allocation_conflicts(draft->editor->draft());
    const bool changed = draft->editor->apply(std::move(description), [&](Project& value) {
        replace_model(value, result.proposed()); check_allocation_conflicts(before, value);
        validate_switch_storage_adoption(draft->editor->draft(), value, draft->image.get());
    }, nullptr, draft->image.get());
    OperationResult operation{changed, group.effects};
    if (changed) {
        draft->groups.resize(draft->cursor); draft->groups.push_back(std::move(group)); ++draft->cursor; invalidate(*draft);
    }
    return {info(*draft), result.summary(), std::move(operation)};
}
namespace {
// A names list is read only from an import root, like any other import input.
std::string names_list_bytes(const fs::path& path, const std::vector<fs::path>& roots, const NamesListLimits& limits)
{
    const auto checked = import_input_path(path, roots);
    if (!fs::is_regular_file(checked)) fail(ServiceErrorCode::InvalidPath, "a names list must be a regular file");
    if (fs::file_size(checked) > limits.input_bytes) fail(ServiceErrorCode::LimitExceeded, "the names list exceeds its byte limit");
    try { return detail::read_import_file(checked, limits.input_bytes); }
    catch (const ServiceError&) { throw; }
    catch (const ValidationError& error) { fail(ServiceErrorCode::InvalidPath, error.what()); }
}
NamesListPlan names_list_plan(const DraftState& draft, const fs::path& path, std::string_view bytes,
                              const NativeTaskControl* control)
{
    if (!draft.image) fail(ServiceErrorCode::InvalidRequest, "a names list needs the original executable; attach it to the project");
    const auto file_name = path.filename().u8string();
    try {
        return review_names_list(draft.editor->draft(), *draft.image, parse_names_list(bytes, {}, control),
                                 std::string(file_name.begin(), file_name.end()), control);
    } catch (const ServiceError&) { throw; }
    catch (const ValidationError& error) { fail(ServiceErrorCode::InvalidRequest, error.what()); }
}
NamesListPlan names_list_selection(const DraftState& draft, const fs::path& path, NamesListPlan plan,
                                   std::span<const std::size_t> replace_lines)
{
    if (replace_lines.empty()) return plan;
    plan = select_names_list_replacements(std::move(plan), replace_lines);
    const auto file = path.lexically_normal().generic_u8string();
    const auto file_key = sha256(std::string_view(reinterpret_cast<const char*>(file.data()), file.size()));
    plan.digest = sha256(draft.handle.value + '\n' + std::to_string(draft.generation) + '\n' + file_key + '\n' + plan.digest);
    return plan;
}
// Long names are cut in a page so a page always fits a reply; the stored name is never cut.
constexpr std::size_t names_list_page_name_bytes = 1024;
CatalogPage<NamesListEntry> names_list_page(const NamesListPlan& plan, NamesListRows rows, PageRequest page)
{
    if (!page.limit || page.limit > catalog_page_limit) fail(ServiceErrorCode::InvalidRequest, "page limit must be 1..256");
    std::vector<const NamesListEntry*> selected;
    for (const auto& entry : plan.entries) {
        const bool skipped = entry.outcome == NamesListOutcome::Skip;
        const bool changes = entry.outcome == NamesListOutcome::Add || entry.outcome == NamesListOutcome::AddSize
            || entry.outcome == NamesListOutcome::Rename || entry.outcome == NamesListOutcome::Grade
            || entry.outcome == NamesListOutcome::SetBinding;
        if (rows == NamesListRows::All || (rows == NamesListRows::Skipped ? skipped : changes)) selected.push_back(&entry);
    }
    if (page.offset > selected.size()) fail(ServiceErrorCode::InvalidRequest, "page offset exceeds the total");
    CatalogPage<NamesListEntry> result;
    result.total = selected.size();
    result.offset = page.offset;
    const auto end = page.offset + std::min(page.limit, selected.size() - page.offset);
    for (auto i = page.offset; i < end; ++i) {
        auto entry = *selected[i];
        const auto cap = [](std::string& name) {
            if (name.size() <= names_list_page_name_bytes) return;
            auto cut = names_list_page_name_bytes;
            while (cut && (static_cast<unsigned char>(name[cut]) & 0xc0) == 0x80) --cut;
            name.resize(cut);
            name += "...";
        };
        entry.names_truncated = entry.name.size() > names_list_page_name_bytes
            || entry.current_name.size() > names_list_page_name_bytes;
        cap(entry.name);
        cap(entry.second_name_of);
        cap(entry.current_name);
        result.entries.push_back(std::move(entry));
    }
    if (end < selected.size()) result.next_offset = end;
    return result;
}
} // namespace

CreateModulesPreview MappingService::plan_modules_from_objects(DraftHandle handle, std::uint64_t expected,
    const fs::path& path, std::span<const std::string> objects, PageRequest page, const NativeTaskControl* caller) const
{
    if(!page.limit || page.limit>catalog_page_limit) fail(ServiceErrorCode::InvalidRequest,"Page limit must be 1..256");
    FunctionControl task(state_->limits.bulk_import_timeout, caller);
    const auto root=checked_path(path,state_->roots.objects,false);
    if(!fs::is_directory(root)) fail(ServiceErrorCode::InvalidPath,"Choose an objects folder before Create module");
    auto draft=state_->lookup(state_->drafts,handle.value);
    std::unique_lock lock(draft->mutex);generation(*draft,expected);
    if(!draft->image) fail(ServiceErrorCode::InvalidRequest,"Attach the original image before Create module");
    require_converted_relocations(draft->editor->draft());
    const auto attached=draft->image;
    const std::vector<std::string> selected(objects.begin(),objects.end());
    auto cached=draft->create_modules;
    const auto model=ProjectReadView::retain(draft->editor->retain_revision());
    diff::ImageModeOptions options;options.rebuilt_root=root;options.changed_only=true;
    options.library_path_check=[roots=state_->roots.objects](const fs::path& path){(void)checked_path(path.lexically_normal(),roots,true);};
    bool reuse_comparison = cached && cached->generation == expected && cached->root == root;
    if (reuse_comparison && (page.offset == 0 || cached->objects != selected)) {
        try {
            reuse_comparison = cached->inputs.folder_comparison_current(model, options, &task.control);
        } catch (const ValidationError& e) { fail(ServiceErrorCode::InvalidRequest, e.what()); }
    }
    if(!reuse_comparison || cached->objects!=selected) {
        auto next=std::make_shared<CreateModulesState>();next->root=root;next->objects=selected;next->generation=expected;
        next->charge=std::make_shared<BulkCharge>(state_->bulk_budget,true);next->charge->admit(draft->project.get(),false);
        const auto staging=times_bytes(model_bytes(draft->editor->draft()),3);
        next->charge->resize(0,0,0,staging);
        if(cached && cached->root==root) options.retained=cached->inputs;
        else if(draft->create_inputs && draft->create_inputs->root==root) options.retained=draft->create_inputs->inputs;
        const auto object_settings=resolved_object_settings(model.diff_configuration(),model);
        for(const auto& library:model.diff_configuration().library_paths())if(!diff::network_library_path(library))
            (void)checked_path(resolve_settings_path(model.root(),library).lexically_normal(),state_->roots.objects,true);
        std::map<StableId,ModuleOrigin> origins;
        for(const auto& module:model.modules()) origins.emplace(module.id,module.origin);
        for(const auto& unit:diff::project_comparison_units(model,&task.control)) {
            if(origins.at(unit.module_id)!=ModuleOrigin::Object) continue;
            auto selected_path=unit.object_path;
            if(const auto setting=object_settings->units.find(unit.id);setting!=object_settings->units.end() && !setting->second.object_path.empty()) selected_path=setting->second.object_path;
            if(!selected_path.empty()) (void)checked_path(resolve_settings_path(root,selected_path).lexically_normal(),state_->roots.objects,true);
        }
        if (reuse_comparison) {
            next->inputs = cached->inputs;
            next->refresh = cached->refresh;
        }
        lock.unlock();
        try {
            if (!reuse_comparison) {
                auto report=diff::collect_create_module(model,*attached,std::move(options),&task.control);
                next->inputs=std::move(report.inputs);
                const auto copied_inputs=times_bytes(next->inputs.create_module_capture()->retained_bytes,2);
                next->charge->resize(0,times_bytes(report.json.size(),4),sum_bytes(copied_inputs,sum_bytes(next->inputs.retained_bytes(),next->inputs.metadata_bytes())),staging);
            }
            next->plan=diff::plan_create_module(model,*attached,next->inputs,selected,&task.control);
        } catch(const ServiceError&) {throw;} catch(const ValidationError& e) {fail(ServiceErrorCode::InvalidRequest,e.what());}
        if (!next->refresh) {
            next->refresh=std::make_shared<CreateModulesInputs>();
            next->refresh->charge=std::make_shared<BulkCharge>(state_->bulk_budget,true);
            const auto refresh_bytes=sum_bytes(next->inputs.retained_bytes()-next->inputs.create_module_capture()->retained_bytes,next->inputs.metadata_bytes());
            next->refresh->charge->resize(0,0,refresh_bytes,0);
            next->refresh->root=root;next->refresh->inputs=next->inputs.without_create_module_capture();
        }
        next->charge->resize(0,0,sum_bytes(next->plan.retained_bytes(),sum_bytes(next->inputs.retained_bytes(),next->inputs.metadata_bytes())),0);
        next->charge->finish_work();lock.lock();generation(*draft,expected);draft->create_modules=next;cached=std::move(next);
    }
    if(!page.limit || page.limit>catalog_page_limit) fail(ServiceErrorCode::InvalidRequest,"Page limit must be 1..256");
    const auto& rows=cached->plan.preview().at("changes");
    if(page.offset>rows.size()) fail(ServiceErrorCode::InvalidRequest,"Page offset exceeds the Create module preview");
    CreateModulesPreview result;result.draft=info(*draft);result.digest=cached->plan.digest();
    result.counts_json=cached->plan.preview().at("counts").dump();result.rows.total=rows.size();result.rows.offset=page.offset;
    const auto end=page.offset+std::min(page.limit,rows.size()-page.offset);
    for(auto n=page.offset;n<end;++n) result.rows.entries.push_back(rows[n].dump(-1,' ',false,Json::error_handler_t::replace));
    if(end<rows.size()) result.rows.next_offset=end;
    return result;
}
CreateModulesApplyResult MappingService::create_modules(DraftHandle handle, std::uint64_t expected, std::string_view digest,
    std::string description, const NativeTaskControl* caller, std::optional<std::span<const StableId>> ticked)
{
    FunctionControl task(state_->limits.bulk_import_timeout,caller);
    auto draft=state_->lookup(state_->drafts,handle.value);mutable_context(draft->project);state_->notify(ServicePoint::DraftPreparing);
    auto charge=std::make_shared<BulkCharge>(state_->bulk_budget,true);charge->admit(draft->project.get(),false);
    std::lock_guard lock(draft->mutex);generation(*draft,expected);advanceable(*draft);editable(*draft);text(description,"description");
    const auto cached=draft->create_modules;
    if(!cached) fail(ServiceErrorCode::Conflict,"Preview Create module first.");
    if(cached->generation!=expected) {
        // Says when only the settings files changed; any other edit since the preview is a mapping change.
        const auto changed=diff::create_module_preview_changed(ProjectReadView::retain(draft->editor->retain_revision()),cached->plan);
        fail(ServiceErrorCode::Conflict,changed.empty()?"The mapping changed. Preview Create module again.":changed);
    }
    if(cached->plan.digest()!=digest)
        fail(ServiceErrorCode::Conflict,"This digest is not the last Create module preview's. Preview Create module again.");
    const auto existing=model_bytes(draft->editor->draft());
    charge->resize(0,cached->plan.retained_bytes(),0,times_bytes(existing,3));
    diff::CreateModulePlan plan;
    try {
        const auto model = ProjectReadView::retain(draft->editor->retain_revision());
        plan = ticked ? diff::select_create_module_symbols(model, *draft->image, cached->plan, *ticked, &task.control, {}, true)
                      : diff::current_create_module_plan(model, *draft->image, cached->plan, &task.control, true);
    }
    catch(const ValidationError& e) {fail(ServiceErrorCode::Conflict,e.what());}
    const auto& counts=plan.preview().at("counts");
    CreateModulesApplyResult result;result.counts_json=counts.dump();
    for(const auto& object:plan.preview().at("objects"))for(auto row:object.at("left_alone")) {
        ++result.left_alone_count;
        if(result.left_alone.size()<64) {row["object"]=object.at("object");result.left_alone.push_back(row.dump(-1,' ',false,Json::error_handler_t::replace));}
    }
    // A plan can add only relocations your object proves for data its module already owns.
    if(counts.at("modules")==0 && counts.at("symbols")==0 && counts.at("allocations")==0 && counts.at("relocations")==0 && counts.value("relocations_changed",0)==0) {
        release_create_preview(*draft);charge->finish_work();result.draft=info(*draft);return result;
    }
    if(draft->cursor>=state_->limits.groups_per_draft) fail(ServiceErrorCode::LimitExceeded,"draft group limit reached");
    charge->resize(0,plan.retained_bytes(),0,times_bytes(sum_bytes(existing,plan.retained_bytes()),3));
    auto after=std::make_shared<Project>(draft->editor->draft());
    try {diff::install_create_module(*after,*draft->image,plan,&task.control);}
    catch(const ValidationError& e) {fail(ServiceErrorCode::Conflict,e.what());}
    const std::shared_ptr<const Project> sealed=std::move(after);
    const auto created=created_ids(record_ids(draft->editor->draft()),*sealed);std::string list;
    for(const auto& id:created) {list+=id;list+='\n';}
    const auto& base=draft->editor->base();IntentGroup group{description,{},{},{true,{}},IntentKind::Bulk};
    group.saved_base_digest=base.project().digest;
    group.input_digest=prepare_project_changes(base,draft->editor->draft(),"Create module input guard").after_digest();
    group.after_digest=prepare_project_changes(base,*sealed,"Create module sealed guard").after_digest();
    group.image_sha256=draft->image->sha256();group.review_digest=plan.digest();group.source_hash=plan.digest();
    group.created_count=created.size();group.created_digest=sha256(list);group.scan_after=sealed;group.bulk_charge=charge;
    charge->resize(0,0,times_bytes(model_bytes(*sealed),2),times_bytes(existing,3));
    auto serialized=encode_groups(draft->groups,draft->cursor);serialized.push_back(encode_groups({group},1)[0]);
    if(serialized.dump().size()>state_->limits.payload_bytes) fail(ServiceErrorCode::LimitExceeded,"Create module request exceeds its byte limit");
    draft->groups.reserve(draft->cursor+1);const auto before=allocation_conflicts(draft->editor->draft());
    const bool changed=draft->editor->apply(description,[&](Project& value) {
        replace_model(value,*sealed);check_allocation_conflicts(before,value);
        validate_switch_storage_adoption(draft->editor->draft(),value,draft->image.get(),&task.control);
    },&task.control,draft->image.get());
    if(changed) {draft->groups.resize(draft->cursor);draft->groups.push_back(std::move(group));++draft->cursor;invalidate(*draft);}
    charge->finish_work();result.draft=info(*draft);result.operation.changed=changed;return result;
}

CreateModulesApplyResult MappingService::move_symbol_owner(DraftHandle handle, std::uint64_t expected,
                                                           std::string_view digest, std::string_view object,
                                                           std::string_view symbol, std::string description,
                                                           const NativeTaskControl *caller, bool preview)
{
    FunctionControl task(state_->limits.bulk_import_timeout, caller);
    auto draft = state_->lookup(state_->drafts, handle.value);
    mutable_context(draft->project);
    state_->notify(ServicePoint::DraftPreparing);
    auto charge = std::make_shared<BulkCharge>(state_->bulk_budget, true);
    charge->admit(draft->project.get(), false);
    std::lock_guard lock(draft->mutex);
    generation(*draft, expected);
    advanceable(*draft);
    editable(*draft);
    text(description, "description");
    const auto cached = draft->create_modules;
    if (!cached || cached->generation != expected || cached->plan.digest() != digest)
        fail(ServiceErrorCode::Conflict, "Move symbol owner needs the current module.plan_from_objects digest.");
    if (!draft->image)
        fail(ServiceErrorCode::InvalidRequest, "Attach the original image before moving a symbol.");
    if (!preview && draft->cursor >= state_->limits.groups_per_draft)
        fail(ServiceErrorCode::LimitExceeded, "draft group limit reached");
    const auto existing = model_bytes(draft->editor->draft());
    charge->resize(0, cached->plan.retained_bytes(), 0, times_bytes(existing, 3));
    CreateModulesApplyResult result;
    auto after = std::make_shared<Project>(draft->editor->draft());
    try
    {
        result.warnings = diff::install_symbol_owner(*after, *draft->image, cached->inputs, object, symbol, &task.control);
        diff::validate_symbol_owner_move(draft->editor->draft(), *after, *draft->image, &task.control);
    }
    catch (const ValidationError &e)
    {
        fail(ServiceErrorCode::Conflict, e.what());
    }
    if (preview) {
        charge->finish_work();
        result.draft = info(*draft);
        result.counts_json = Json::object().dump();
        return result;
    }
    const std::shared_ptr<const Project> sealed = std::move(after);
    const auto created = created_ids(record_ids(draft->editor->draft()), *sealed);
    std::string list;
    for (const auto &id : created)
    {
        list += id;
        list += '\n';
    }
    const auto &base = draft->editor->base();
    IntentGroup group{description, {}, {}, {true, {}}, IntentKind::Bulk};
    group.saved_base_digest = base.project().digest;
    group.input_digest =
        prepare_project_changes(base, draft->editor->draft(), "Move symbol owner input guard").after_digest();
    group.after_digest = prepare_project_changes(base, *sealed, "Move symbol owner sealed guard").after_digest();
    group.image_sha256 = draft->image->sha256();
    group.review_digest = std::string(digest);
    group.source_hash = std::string(digest);
    group.created_count = created.size();
    group.created_digest = sha256(list);
    group.scan_after = sealed;
    group.bulk_charge = charge;
    charge->resize(0, 0, times_bytes(model_bytes(*sealed), 2), times_bytes(existing, 3));
    auto serialized = encode_groups(draft->groups, draft->cursor);
    serialized.push_back(encode_groups({group}, 1)[0]);
    if (serialized.dump().size() > state_->limits.payload_bytes)
        fail(ServiceErrorCode::LimitExceeded, "Move symbol owner request exceeds its byte limit");
    draft->groups.reserve(draft->cursor + 1);
    const bool changed = draft->editor->apply(
        description,
        [&](Project &value) {
            replace_model(value, *sealed);
        },
        &task.control, draft->image.get());
    if (changed)
    {
        draft->groups.resize(draft->cursor);
        draft->groups.push_back(std::move(group));
        ++draft->cursor;
        invalidate(*draft);
    }
    charge->finish_work();
    result.draft = info(*draft);
    result.operation.changed = changed;
    result.counts_json = Json{{"symbols", changed ? 1 : 0}}.dump();
    return result;
}

CreateModulesPreview MappingService::name_proposals(DraftHandle handle, std::uint64_t expected,
    const fs::path& path, PageRequest page, const NativeTaskControl* caller, bool locate) const
{
    if (!page.limit || page.limit > catalog_page_limit) fail(ServiceErrorCode::InvalidRequest,"Page limit must be 1..256");
    FunctionControl task(state_->limits.bulk_import_timeout, caller);
    const auto root = checked_path(path, state_->roots.objects, false);
    auto draft = state_->lookup(state_->drafts, handle.value);
    std::unique_lock lock(draft->mutex); generation(*draft, expected);
    if (!draft->image) fail(ServiceErrorCode::InvalidRequest,"Attach the original before applying names.");
    auto cached = draft->names;
    bool changed = false;
    if(cached && !page.offset)for(const auto& stamp:cached->inventory)
        if(diff::image_object_stamp(cached->root/fs::path(std::u8string_view(reinterpret_cast<const char8_t*>(stamp.path.data()),stamp.path.size())),stamp.path,stamp.member)!=stamp)changed=true;
    if (cached && !page.offset) for (const auto& row : cached->plan.rows) for (const auto& object : row.objects) {
        std::error_code error; const auto file = fs::path(std::u8string_view(reinterpret_cast<const char8_t*>(object.path.data()), object.path.size()));
        const auto size = fs::file_size(file,error);const auto time = fs::last_write_time(file,error);
        if (error || object.size != std::to_string(size) || object.time != std::to_string(time.time_since_epoch().count())) changed = true;
    }
    if(cached && !page.offset && !cached->plan.comparison_root.empty()) {
        const auto path_key=[](const fs::path& path) {
            const auto value=fs::absolute(path).lexically_normal().generic_u8string();
            std::string key(reinterpret_cast<const char*>(value.data()),value.size());
#ifdef _WIN32
            for(auto& c:key)if(c>='A' && c<='Z')c+=('a'-'A');
#endif
            return key;
        };
        std::unordered_set<std::string> compared;
        for(const auto& object:cached->plan.comparison_objects)
            compared.insert(path_key(fs::path(std::u8string_view(reinterpret_cast<const char8_t*>(object.path.data()),object.path.size()))));
        std::error_code error;
        for(fs::recursive_directory_iterator it(cached->root,error),last;!error && it!=last;it.increment(error)) {
            detail::task_checkpoint(&task.control);if(!it->is_regular_file(error))continue;
            auto extension=it->path().extension().string();for(auto& c:extension)if(c>='A' && c<='Z')c+=('a'-'A');
            if(extension!=".obj" && extension!=".lib" && extension!=".a")continue;
            if(!compared.contains(path_key(it->path()))){changed=true;break;}
        }
        if(error)changed=true;
    }
    if (changed || !cached || cached->generation != expected || cached->root != root || cached->locate != locate) {
        draft->names.reset();cached.reset();
        auto next = std::make_shared<NameProposalsState>(); next->root=root; next->generation=expected; next->locate=locate;
        next->charge=std::make_shared<BulkCharge>(state_->bulk_budget,true); next->charge->admit(draft->project.get(),false);
        const auto staging=times_bytes(model_bytes(draft->editor->draft()),3);
        next->charge->resize(0,0,0,staging);
        const auto model=ProjectReadView::retain(draft->editor->retain_revision());const auto image=draft->image;
        const auto object_settings=resolved_object_settings(model.diff_configuration(),model);
        for(const auto& library:model.diff_configuration().library_paths())if(!diff::network_library_path(library))
            (void)checked_path(resolve_settings_path(model.root(),library).lexically_normal(),state_->roots.objects,true);
        std::map<StableId,ModuleOrigin> origins;
        for(const auto& module:model.modules())origins.emplace(module.id,module.origin);
        for(const auto& unit:diff::project_comparison_units(model,&task.control)) {
            if(origins.at(unit.module_id)!=ModuleOrigin::Object)continue;
            auto object=unit.object_path;
            if(const auto setting=object_settings->units.find(unit.id);setting!=object_settings->units.end() && !setting->second.object_path.empty())object=setting->second.object_path;
            if(!object.empty())(void)checked_path(resolve_settings_path(root,object),state_->roots.objects,true);
        }
        diff::ImageModeOptions options;options.rebuilt_root=root;options.capture_name_proposals=true;options.locate=locate;
        options.library_path_check=[roots=state_->roots.objects](const fs::path& path){(void)checked_path(path.lexically_normal(),roots,true);};
        lock.unlock();
        auto report=diff::image_mode_report(model,*image,std::move(options),&task.control);
        next->plan=std::move(report.name_proposals);next->inventory=std::move(report.inventory);
        const auto document=diff::name_proposals_json(next->plan);
        for(const auto& row:document.at("rows"))next->rows.push_back(row.dump());
        for(const auto& reason:next->plan.withheld)next->rows.push_back(Json{{"index",nullptr},{"kind","left-alone"},{"proposed",""},{"current",""},{"rva",nullptr},{"selectable",false},{"ticked",false},{"reason",reason}}.dump());
        std::size_t reference_bytes=0;std::unordered_set<const void*> counted;
        for(const auto& row:next->plan.rows)if(row.rebinds && counted.insert(row.rebinds.get()).second) {
            reference_bytes=sum_bytes(reference_bytes,times_bytes(row.rebinds->capacity(),sizeof(StableId)));
            for(const auto& id:*row.rebinds)reference_bytes=sum_bytes(reference_bytes,id.capacity()+1);
        }
        const auto bytes=sum_bytes(times_bytes(document.dump().size(),5),reference_bytes);
        next->charge->resize(0,0,bytes,0);next->charge->finish_work();
        lock.lock();generation(*draft,expected);draft->names=next;cached=std::move(next);
    }
    const auto& rows=cached->rows;
    if(page.offset>rows.size()) fail(ServiceErrorCode::InvalidRequest,"Choose a page within the name proposals.");
    CreateModulesPreview result; result.draft=info(*draft);result.digest=cached->plan.digest;
    result.counts_json=Json{{"names",cached->plan.rows.size()},{"left_alone",cached->plan.withheld.size()}}.dump();result.rows.total=rows.size();result.rows.offset=page.offset;
    const auto end=page.offset+std::min(page.limit,rows.size()-page.offset);
    for(auto n=page.offset;n<end;++n)result.rows.entries.push_back(rows[n]);
    if(end<rows.size())result.rows.next_offset=end;
    return result;
}
CreateModulesApplyResult MappingService::apply_names(DraftHandle handle, std::uint64_t expected,
    std::string_view digest, std::span<const std::size_t> ticked, std::string description, const NativeTaskControl* caller)
{
    FunctionControl task(state_->limits.bulk_import_timeout,caller);
    auto draft=state_->lookup(state_->drafts,handle.value);mutable_context(draft->project);
    auto charge=std::make_shared<BulkCharge>(state_->bulk_budget,true);charge->admit(draft->project.get(),false);
    std::lock_guard lock(draft->mutex);generation(*draft,expected);advanceable(*draft);editable(*draft);text(description,"description");
    const auto cached=draft->names;
    if(!cached || cached->generation!=expected || cached->plan.digest!=digest)
        fail(ServiceErrorCode::Conflict,"The names changed. Compare again before applying names.");
    const auto plan=diff::selected_names(draft->editor->draft(),*draft->image,cached->plan,ticked);
    CreateModulesApplyResult result;result.draft=info(*draft);result.counts_json=Json{{"names",plan.counts.added+plan.counts.renamed},{"sizes",plan.counts.sizes_added},{"rebound",plan.counts.rebound}}.dump();
    for(const auto& row:plan.entries)if(row.outcome==NamesListOutcome::Skip) {
        ++result.left_alone_count;if(result.left_alone.size()<8)result.left_alone.push_back(Json{{"name",row.name},{"message",row.reason}}.dump());
    }
    if(plan.empty()){charge->finish_work();return result;}
    if(draft->cursor>=state_->limits.groups_per_draft)fail(ServiceErrorCode::LimitExceeded,"draft group limit reached");
    const auto existing=model_bytes(draft->editor->draft());charge->resize(0,0,0,times_bytes(existing,3));
    auto after=std::make_shared<Project>(draft->editor->draft());diffzilla::apply_names_list(*after,plan,&task.control,draft->image.get());
    const std::shared_ptr<const Project> sealed=std::move(after);
    const auto& base=draft->editor->base();IntentGroup group{description,{},{},{true,{}},IntentKind::Bulk};
    group.saved_base_digest=base.project().digest;
    group.input_digest=prepare_project_changes(base,draft->editor->draft(),"Apply names input guard").after_digest();
    group.after_digest=prepare_project_changes(base,*sealed,"Apply names sealed guard").after_digest();
    group.image_sha256=draft->image->sha256();group.review_digest=cached->plan.digest;group.source_hash=plan.file_sha256;
    group.scan_after=sealed;group.bulk_charge=charge;
    const auto created=created_ids(record_ids(draft->editor->draft()),*sealed);std::string created_list;
    for(const auto& id:created){created_list+=id;created_list+='\n';}
    group.created_count=created.size();group.created_digest=sha256(created_list);
    charge->resize(0,0,times_bytes(model_bytes(*sealed),2),times_bytes(existing,3));
    auto serialized=encode_groups(draft->groups,draft->cursor);serialized.push_back(encode_groups({group},1)[0]);
    if(serialized.dump().size()>state_->limits.payload_bytes)fail(ServiceErrorCode::LimitExceeded,"Apply names exceeds its byte limit");
    draft->groups.reserve(draft->cursor+1);
    const auto before=allocation_conflicts(draft->editor->draft());
    result.operation.changed=draft->editor->apply(description,[&](Project& value){
        replace_model(value,*sealed);check_allocation_conflicts(before,value);
        validate_switch_storage_adoption(draft->editor->draft(),value,draft->image.get(),&task.control);
    },&task.control,draft->image.get());
    if(result.operation.changed){draft->groups.resize(draft->cursor);draft->groups.push_back(std::move(group));++draft->cursor;invalidate(*draft);draft->names.reset();}
    charge->finish_work();result.draft=info(*draft);return result;
}

NamesListPreview MappingService::preview_names_list(DraftHandle handle, std::uint64_t expected, const fs::path& path,
                                                    NamesListRows rows, PageRequest page, const NativeTaskControl* caller,
                                                    std::span<const std::size_t> replace_lines,
                                                    std::size_t selected_name_bytes) const
{
    FunctionControl task(state_->limits.bulk_import_timeout, caller);
    const NamesListLimits limits;
    const auto bytes = names_list_bytes(path, state_->roots.imports, limits);
    auto draft = state_->lookup(state_->drafts, handle.value);
    std::lock_guard lock(draft->mutex); generation(*draft, expected);
    auto plan = names_list_plan(*draft, path, bytes, &task.control);
    try { plan = names_list_selection(*draft, path, std::move(plan), replace_lines); }
    catch (const ValidationError& error) { fail(ServiceErrorCode::InvalidRequest, error.what()); }
    auto overview = names_list_page(plan, rows, page);
    std::vector<NamesListEntry> selected;
    // An overview can abbreviate names, but a digest for a selected review must arrive with
    // every exact replacement, even when the current page doesn't show that line.
    for (auto& entry : plan.entries) {
        if (entry.outcome != NamesListOutcome::Rename) continue;
        for (const auto length : {entry.name.size(), entry.current_name.size()}) {
            if (length > selected_name_bytes)
                fail(ServiceErrorCode::LimitExceeded, "The full replacement names do not fit in the reply. Select fewer lines, or review a single oversized name in the mapper.");
            selected_name_bytes -= length;
        }
        selected.push_back(std::move(entry));
    }
    return {info(*draft), plan.label, plan.file_sha256, plan.digest, plan.image_base, plan.needs_confirmation,
            plan.counts, plan.warnings, std::move(overview), std::move(selected)};
}
DraftApplyResult MappingService::apply_names_list(DraftHandle handle, std::uint64_t expected, const fs::path& path,
                                                  std::string_view expected_digest, std::string description,
                                                  bool confirm_uncalled_functions, const NativeTaskControl* caller,
                                                  std::span<const std::size_t> replace_lines)
{
    if (!digest_valid(expected_digest))
        fail(ServiceErrorCode::InvalidRequest, "expected_digest must be the digest that names.plan returned");
    FunctionControl task(state_->limits.bulk_import_timeout, caller);
    const NamesListLimits limits;
    const auto bytes = names_list_bytes(path, state_->roots.imports, limits);
    auto draft = state_->lookup(state_->drafts, handle.value);
    mutable_context(draft->project); state_->notify(ServicePoint::DraftPreparing);
    auto charge = std::make_shared<BulkCharge>(state_->bulk_budget, true); charge->admit(draft->project.get(), false);
    std::lock_guard lock(draft->mutex); generation(*draft, expected); advanceable(*draft); editable(*draft);
    text(description, "description");
    auto plan = names_list_plan(*draft, path, bytes, &task.control);
    try { plan = names_list_selection(*draft, path, std::move(plan), replace_lines); }
    catch (const ValidationError& error) { fail(ServiceErrorCode::Conflict, error.what()); }
    if (plan.digest != expected_digest)
        fail(ServiceErrorCode::Conflict, "the names list, replacement selection or draft changed since names.plan; preview it again");
    plan.confirmed = confirm_uncalled_functions;
    if (plan.needs_confirmation && !plan.confirmed && !plan.empty())
        fail(ServiceErrorCode::InvalidRequest, "The names list may be for another executable. Few of its function addresses are "
            "called, stored or exported in the original. Check the addresses listed by names.plan. If the list matches "
            "the executable, apply it again with confirm_uncalled_functions set to true");
    if (plan.empty()) { charge->finish_work(); return {info(*draft), {false, {}}}; }
    if (draft->cursor >= state_->limits.groups_per_draft) fail(ServiceErrorCode::LimitExceeded, "draft group limit reached");
    // One sealed group with a compact journal entry, like any bulk change: replay installs the sealed model.
    const auto existing = model_bytes(draft->editor->draft());
    charge->resize(0, 0, 0, times_bytes(existing, 3));
    auto after = std::make_shared<Project>(draft->editor->draft());
    try { diffzilla::apply_names_list(*after, plan, &task.control, draft->image.get()); }
    catch (const ValidationError& error) { fail(ServiceErrorCode::Conflict, error.what()); }
    const std::shared_ptr<const Project> sealed = std::move(after);
    const auto created = created_ids(record_ids(draft->editor->draft()), *sealed);
    std::string created_list;
    for (const auto& id : created) { created_list += id; created_list += '\n'; }
    const auto& base = draft->editor->base();
    IntentGroup group{description, {}, {}, {true, {}}, IntentKind::Bulk};
    group.saved_base_digest = base.project().digest;
    group.input_digest = prepare_project_changes(base, draft->editor->draft(), "Names list input guard").after_digest();
    group.after_digest = prepare_project_changes(base, *sealed, "Names list sealed guard").after_digest();
    group.image_sha256 = draft->image->sha256();
    group.review_digest = plan.digest; group.source_hash = plan.file_sha256;
    group.created_count = created.size(); group.created_digest = sha256(created_list);
    group.scan_after = sealed; group.bulk_charge = charge;
    charge->resize(0, 0, times_bytes(model_bytes(*sealed), 2), times_bytes(existing, 3));
    auto serialized = encode_groups(draft->groups, draft->cursor); serialized.push_back(encode_groups({group}, 1)[0]);
    if (serialized.dump().size() > state_->limits.payload_bytes)
        fail(ServiceErrorCode::LimitExceeded, "names list request exceeds its byte limit");
    draft->groups.reserve(draft->cursor + 1);
    const auto before = allocation_conflicts(draft->editor->draft());
    const bool changed = draft->editor->apply(description, [&](Project& value) {
        replace_model(value, *sealed); check_allocation_conflicts(before, value);
        validate_switch_storage_adoption(draft->editor->draft(), value, draft->image.get(), &task.control);
    }, &task.control, draft->image.get());
    if (changed) {
        draft->groups.resize(draft->cursor); draft->groups.push_back(std::move(group)); ++draft->cursor; invalidate(*draft);
    }
    charge->finish_work();
    return {info(*draft), {changed, {}}};
}

DraftInfo MappingService::draft_info(DraftHandle handle) const
{
    auto draft = state_->lookup(state_->drafts, handle.value);
    std::lock_guard lock(draft->mutex); generation(*draft, draft->generation);
    return info(*draft);
}
DraftApplyResult MappingService::apply(DraftHandle handle, std::uint64_t expected,
                                      std::span<const Operation> operations, std::string description,
                                      const NativeTaskControl* control)
{
    SynchronousControl task(state_->limits.synchronous_timeout, control, proposes_switch_v2(operations));
    detail::task_checkpoint(&task.control);
    auto draft = state_->lookup(state_->drafts, handle.value);
    mutable_context(draft->project);
    state_->notify(ServicePoint::DraftPreparing);
    std::lock_guard lock(draft->mutex); generation(*draft, expected); advanceable(*draft); editable(*draft);
    refuse_replicated_review(draft->editor->draft(), operations);
    if (has_switch_v2(draft->editor->draft())) task.enable();
    return state_->apply_locked(*draft, operations, std::move(description), task.get());
}
DraftSeedResult MappingService::apply_seed_imports(DraftHandle handle, std::uint64_t expected, std::string description)
{
    auto draft = state_->lookup(state_->drafts, handle.value);
    mutable_context(draft->project);
    state_->notify(ServicePoint::DraftPreparing);
    std::lock_guard lock(draft->mutex); generation(*draft, expected); advanceable(*draft); editable(*draft);
    text(description, "description");
    if (draft->cursor >= state_->limits.groups_per_draft) fail(ServiceErrorCode::LimitExceeded, "draft group limit reached");
    std::shared_ptr<BulkCharge> bulk_work;
    auto preview = state_->replay(*draft, draft->editor->base(), false, nullptr, false, &bulk_work);
    SeedSummary summary;
    const auto planned = seed_group(*preview, draft->image.get(), description, &summary);
    IntentGroup group{description, {}, planned.effects, {true, {}}, IntentKind::SeedImports};
    auto serialized = encode_groups(draft->groups, draft->cursor);
    serialized.push_back(encode_groups({group}, 1)[0]);
    if (serialized.dump().size() > state_->limits.payload_bytes)
        fail(ServiceErrorCode::LimitExceeded, "draft seed request exceeds its byte limit");
    draft->groups.reserve(draft->cursor + 1);
    const auto result = seed_group(*draft->editor, draft->image.get(), std::move(description), &summary);
    if (result.changed) {
        same_ids(group.effects, result.effects);
        draft->groups.resize(draft->cursor); draft->groups.push_back(std::move(group)); ++draft->cursor;
        invalidate(*draft);
    }
    return {info(*draft), summary};
}
DraftDefineResult MappingService::apply_definition(DraftHandle handle, std::uint64_t expected,
                                                  const DefineDescriptor& definition, std::string description)
{
    auto draft = state_->lookup(state_->drafts, handle.value);
    mutable_context(draft->project);
    state_->notify(ServicePoint::DraftPreparing);
    std::lock_guard lock(draft->mutex); generation(*draft, expected); advanceable(*draft); editable(*draft);
    std::shared_ptr<BulkCharge> bulk_work;
    auto preview = state_->replay(*draft, draft->editor->base(), false, nullptr, false, &bulk_work);
    const auto defined = define_project_record(*preview, definition, draft->image.get());
    const auto allocation = std::ranges::find(preview->draft().contributions, defined.contribution_id, &Contribution::id);
    const auto symbol = std::ranges::find(preview->draft().symbols, defined.symbol_id, &ProjectSymbol::id);
    if (allocation == preview->draft().contributions.end() || symbol == preview->draft().symbols.end())
        fail(ServiceErrorCode::InvalidRequest, "definition helper did not return its created records");
    ContributionPatch allocation_patch;
    allocation_patch.module_id = allocation->module_id; allocation_patch.section_id = allocation->section_id;
    allocation_patch.rva = allocation->rva; allocation_patch.size = allocation->size; allocation_patch.kind = allocation->kind;
    SymbolPatch symbol_patch;
    symbol_patch.name = symbol->name; symbol_patch.contribution_id = symbol->contribution_id;
    if (symbol->rva) symbol_patch.rva = *symbol->rva;
    symbol_patch.binding = symbol->binding; symbol_patch.kind = symbol->kind;
    if (symbol->size) symbol_patch.size = *symbol->size;
    if (symbol->lead) symbol_patch.lead = symbol->lead;
    const std::vector<Operation> operations{
        ContributionOperation{defined.contribution_id, EditMode::Add, allocation_patch, definition.deliberate},
        SymbolOperation{defined.symbol_id, EditMode::Add, symbol_patch}};
    auto applied = state_->apply_locked(*draft, operations, std::move(description));
    return {std::move(applied.draft), {applied.operation.changed, defined.contribution_id, defined.symbol_id}};
}
DraftPromotionResult MappingService::promote_function(DraftHandle handle, std::uint64_t expected,
    FunctionProposalHandle proposal_handle, const FunctionReview& review, std::string description,
    const NativeTaskControl* caller, std::function<void(const DraftPromotionResult&)> result_check)
{
    auto retained = state_->lookup(state_->functions, proposal_handle.value);
    auto draft = state_->lookup(state_->drafts, handle.value);
    auto charge = std::make_shared<FunctionCharge>(state_->function_budget);
    charge->admit(draft->project.get(), false);
    mutable_context(draft->project); state_->notify(ServicePoint::DraftPreparing);
    FunctionControl task(state_->limits.function_timeout, caller);
    std::unique_lock lock(draft->mutex); generation(*draft, expected); advanceable(*draft); editable(*draft);
    const auto& source = retained->info;
    if (retained->project != draft->project) fail(ServiceErrorCode::InvalidHandle, "function proposal belongs to another project coordinator");
    if (source.source == FunctionSource::Draft) {
        if (source.source_handle != handle.value) fail(ServiceErrorCode::InvalidHandle, "function proposal belongs to another original draft");
        if (source.source_generation != draft->generation) fail(ServiceErrorCode::StaleGeneration, "function proposal source generation is stale");
    }
    const auto existing_bytes = sum_bytes(model_bytes(draft->editor->base().project()), model_bytes(draft->editor->draft()));
    auto staging = sum_bytes(analysis_staging(retained->proposal.limits), times_bytes(existing_bytes, draft->cursor + 12));
    staging = sum_bytes(staging, times_bytes(state_->limits.payload_bytes, 8));
    for (std::size_t index = 0; index < draft->cursor; ++index)
        if (draft->groups[index].scan_after)
            staging = sum_bytes(staging, times_bytes(model_bytes(*draft->groups[index].scan_after), 8));
    charge->resize(0, 0, staging);
    if (!draft->image || draft->image->sha256() != source.image_sha256
        || draft->editor->base().project().digest != source.base_digest
        || (source.source == FunctionSource::SavedView && draft->editor->is_dirty())
        || prepare_project_changes(draft->editor->base(), draft->editor->draft(), "Function promotion guard").after_digest() != source.input_digest)
        fail(ServiceErrorCode::Conflict, "Function promotion requires the same original image, saved mapping and working inputs used for discovery");
    text(description, "description"); text(review.name, "name");
    text(review.module_id, "module_id"); text(review.section_id, "section_id");
    if (draft->cursor >= state_->limits.groups_per_draft) fail(ServiceErrorCode::LimitExceeded, "draft group limit reached");
    if (review.detached_roots.size() > 8) fail(ServiceErrorCode::LimitExceeded, "function promotion selects more than eight detached roots");
    const auto end = review.end.value_or(retained->proposal.primary.end);
    const auto start = retained->proposal.primary.start.value;
    if (end <= start || end > draft->image->image_size())
        fail(ServiceErrorCode::InvalidRequest, "reviewed function end is outside the image or not after its start");
    if (end - start > 1024 * 1024) fail(ServiceErrorCode::LimitExceeded, "reviewed function allocation exceeds one MiB");
    std::set<std::uint32_t> roots;
    for (const auto root : review.detached_roots) {
        if (!roots.insert(root.value).second || std::ranges::find(retained->proposal.detached, root) == retained->proposal.detached.end())
            fail(ServiceErrorCode::InvalidRequest, "choose distinct detached function roots listed in the proposal");
    }
    const auto captured_info = info(*draft);
    const auto image = draft->image;
    std::shared_ptr<BulkCharge> bulk_work;
    auto candidate = state_->replay(*draft, draft->editor->base(), false, nullptr, false, &bulk_work);
    if (candidate->base().project().digest != source.base_digest
        || prepare_project_changes(candidate->base(), candidate->draft(), "Function private prefix guard").after_digest() != source.input_digest)
        fail(ServiceErrorCode::Conflict, "Replaying the promotion in a private copy gave different inputs");
    const auto before_ids = record_ids(candidate->draft());
    std::vector<IntentGroup> groups(draft->groups.begin(), draft->groups.begin() + draft->cursor);
    const FunctionReview choices = review;
    lock.unlock();
    detail::task_progress(&task.control, "function-promotion", 0, 1);
    std::uint64_t claimed = end - start;
    for (const auto root : choices.detached_roots) {
        const auto extra = discover_function(*retained->input, *retained->image, root, retained->proposal.limits, &task.control);
        if (extra.primary.end <= extra.primary.start.value || extra.primary.end - extra.primary.start.value > 1024 * 1024)
            fail(ServiceErrorCode::LimitExceeded, "detached function allocation exceeds one MiB");
        claimed += extra.primary.end - extra.primary.start.value;
        if (claimed > 4 * 1024 * 1024) fail(ServiceErrorCode::LimitExceeded, "reviewed function allocations exceed four MiB");
    }
    // Allow for worst-case per-byte scan records and private editor differences.
    staging = sum_bytes(staging, times_bytes(static_cast<std::size_t>(claimed), 512));
    charge->resize(0, 0, staging);
    ReviewedFunctionDefinition native;
    native.proposal = retained->proposal;
    native.definition.kind = SymbolKind::Function; native.definition.storage = SectionKind::Code;
    native.definition.start = retained->proposal.primary.start; native.definition.end = end;
    native.definition.name = choices.name; native.definition.module_id = choices.module_id;
    native.definition.section_id = choices.section_id; native.definition.binding = choices.binding;
    native.definition.size = choices.size; native.review_uncertainty = choices.review_uncertainty;
    native.detached_roots = choices.detached_roots;
    auto defined = promote_function_proposal(*candidate, *image, native, &task.control);
    if (!defined.changed) {
        DraftPromotionResult reply{captured_info, defined, {false, {}}};
        if (result_check) result_check(reply);
        detail::task_checkpoint(&task.control);
        lock.lock(); generation(*draft, expected);
        return reply;
    }
    const auto sealed_bytes = model_bytes(candidate->draft());
    staging = sum_bytes(staging, times_bytes(sealed_bytes, 8));
    charge->resize(0, times_bytes(sealed_bytes, 3), staging);
    auto sealed = std::make_shared<const Project>(candidate->draft());
    IntentGroup group{description, {}, {}, {true, {}}, IntentKind::Promotion};
    group.effects.push_back({created_ids(before_ids, *sealed), 0});
    group.scan_after = sealed; group.saved_base_digest = source.base_digest; group.input_digest = source.input_digest;
    group.image_sha256 = source.image_sha256;
    group.after_digest = prepare_project_changes(candidate->base(), *sealed, "Function sealed guard").after_digest();
    group.function_charge = charge;
    auto serialized = encode_groups(groups, groups.size()); serialized.push_back(encode_groups({group}, 1)[0]);
    if (serialized.dump().size() > state_->limits.payload_bytes)
        fail(ServiceErrorCode::LimitExceeded, "function promotion request exceeds its byte limit");
    charge->resize(0, sum_bytes(times_bytes(sealed_bytes, 3), encode_groups({group}, 1).dump().size()), staging);
    // Replace the native helper's label privately; live state remains untouched.
    if (!candidate->undo()) fail(ServiceErrorCode::InvalidRequest, "function promotion did not create a private history group");
    const auto before = allocation_conflicts(candidate->draft());
    candidate->apply(description, [&](Project& value) {
        replace_model(value, *sealed); check_allocation_conflicts(before, value);
        validate_switch_storage_adoption(candidate->draft(), value, image.get(), &task.control);
    }, &task.control);
    groups.push_back(std::move(group));
    DraftPromotionResult reply{{captured_info.handle, candidate->draft().id, candidate->base().project().digest,
        captured_info.generation + 1, candidate->is_dirty(), candidate->undo_labels(), candidate->redo_labels()},
        defined, {true, groups.back().effects}};
    const Json encoded{{"draft", {{"handle", reply.draft.handle.value}, {"project_id", reply.draft.project_id},
        {"base_digest", reply.draft.base_digest}, {"generation", rpc::hex_quantity(reply.draft.generation)},
        {"dirty", reply.draft.dirty}, {"undo", reply.draft.undo}, {"redo", reply.draft.redo}}},
        {"definition", {{"changed", defined.changed}, {"contribution_id", defined.contribution_id}, {"symbol_id", defined.symbol_id}}},
        {"operation", rpc::encode(reply.operation)}};
    if (encoded.dump().size() > state_->limits.payload_bytes)
        fail(ServiceErrorCode::LimitExceeded, "function promotion response exceeds its byte limit");
    if (result_check) result_check(reply);
    detail::task_progress(&task.control, "function-adopting", 0, 1);
    detail::task_checkpoint(&task.control);
    std::unique_lock project_lock(draft->project->mutex); mutable_project(*draft->project);
    lock.lock(); generation(*draft, expected); advanceable(*draft); editable(*draft);
    if (retained->project != draft->project || !draft->image || draft->image->sha256() != source.image_sha256
        || draft->editor->base().project().digest != source.base_digest
        || (source.source == FunctionSource::SavedView && draft->editor->is_dirty())
        || prepare_project_changes(draft->editor->base(), draft->editor->draft(), "Function final input guard").after_digest() != source.input_digest)
        fail(ServiceErrorCode::Conflict, "function promotion input changed before adoption");
    detail::task_checkpoint(&task.control);
    // No arbitrary callbacks or allocations follow the final generation/input CAS.
    draft->editor.swap(candidate); draft->groups.swap(groups); draft->cursor = draft->groups.size();
    invalidate(*draft); charge->finish_work();
    return reply;
}

DraftPreview MappingService::preview(DraftHandle handle, std::uint64_t expected, std::string description) const
{
    auto draft = state_->lookup(state_->drafts, handle.value);
    std::lock_guard lock(draft->mutex); generation(*draft, expected); text(description, "description");
    std::shared_ptr<BulkCharge> reservation;
    if (std::ranges::any_of(draft->groups, [](const auto& group) { return group.kind == IntentKind::Bulk; })) {
        reservation = std::make_shared<BulkCharge>(state_->bulk_budget, true); reservation->admit(draft->project.get(), false);
        const auto models = sum_bytes(model_bytes(draft->editor->base().project()), model_bytes(draft->editor->draft()));
        const auto metadata = metadata_staging(draft->editor->base().project());
        reservation->resize(0, 0, metadata / 3, sum_bytes(times_bytes(models, 2), metadata));
    }
    return {info(*draft), draft->reversal ? *draft->reversal
        : prepare_project_changes(draft->editor->base(), draft->editor->draft(), std::move(description)), std::move(reservation),
        cleared_reference_aliases(reference_aliases(draft->editor->base().project()), draft->editor->draft())};
}
std::vector<Diagnostic> MappingService::check(DraftHandle handle, std::uint64_t expected, std::string_view module_id) const
{
    auto draft = state_->lookup(state_->drafts, handle.value);
    std::lock_guard lock(draft->mutex); generation(*draft, expected);
    return check_project(draft->editor->draft(), module_id, draft->image.get());
}
DraftInfo MappingService::undo(DraftHandle handle, std::uint64_t expected)
{
    auto draft = state_->lookup(state_->drafts, handle.value);
    mutable_context(draft->project);
    state_->notify(ServicePoint::DraftPreparing);
    std::lock_guard lock(draft->mutex); generation(*draft, expected); advanceable(*draft); editable(*draft);
    charge_bulk_history(*draft);
    if (draft->editor->undo()) { --draft->cursor; invalidate(*draft); }
    return info(*draft);
}
DraftInfo MappingService::redo(DraftHandle handle, std::uint64_t expected)
{
    auto draft = state_->lookup(state_->drafts, handle.value);
    mutable_context(draft->project);
    state_->notify(ServicePoint::DraftPreparing);
    std::lock_guard lock(draft->mutex); generation(*draft, expected); advanceable(*draft); editable(*draft);
    charge_bulk_history(*draft);
    if (draft->editor->redo()) { ++draft->cursor; invalidate(*draft); }
    return info(*draft);
}
void MappingService::discard(DraftHandle handle, std::uint64_t expected)
{
    auto draft = state_->lookup(state_->drafts, handle.value);
    std::lock_guard lock(draft->mutex); generation(*draft, expected); draft->closed = true; draft->create_modules.reset(); draft->create_inputs.reset();
    std::lock_guard registry(state_->mutex); state_->drafts.erase(handle.value);
}
RebaseResult MappingService::rebase(DraftHandle handle, std::uint64_t expected, const NativeTaskControl* caller)
{
    SynchronousControl task(state_->limits.synchronous_timeout, caller);
    detail::task_checkpoint(&task.control);
    auto draft = state_->lookup(state_->drafts, handle.value);
    auto latest = [&] {
        std::lock_guard project_lock(draft->project->mutex); mutable_project(*draft->project);
        auto snapshot = state_->latest(*draft->project);
        draft->project->latest = snapshot;
        return snapshot;
    }();
    state_->notify(ServicePoint::DraftPreparing);
    std::lock_guard lock(draft->mutex); generation(*draft, expected); advanceable(*draft); editable(*draft);
    if (has_switch_v2(draft->editor->draft()) || has_switch_v2(latest.project())) task.enable();
    std::vector<IntentGroup> rebuilt;
    std::shared_ptr<BulkCharge> bulk_work;
    std::unique_ptr<ProjectEditor> candidate;
    std::shared_ptr<SynchronousCharge> sync_work;
    try { candidate = state_->replay(*draft, latest, true, &rebuilt, false, &bulk_work, task.get(), &sync_work); }
    catch (const ServiceError& error) {
        if (error.code() != ServiceErrorCode::Conflict) throw;
        auto conflict = std::make_shared<ServiceConflict>();
        try { conflict->latest = info(*state_->pin_locked(draft->project, latest, draft->image)); }
        catch (const ServiceError& pin_error) {
            if (pin_error.code() != ServiceErrorCode::LimitExceeded) throw;
            conflict->latest = {{}, latest.project().id, latest.project().digest, bool(draft->image)};
        }
        conflict->draft = info(*draft);
        conflict->record_ids = error.conflict() ? error.conflict()->record_ids
            : semantic_changes(draft->editor->base().project(), latest.project());
        throw ServiceError(error.code(), error.what(), std::move(conflict));
    }
    auto changes = semantic_changes(draft->editor->base().project(), latest.project());
    const auto changed_draft = semantic_changes(draft->editor->draft(), candidate->draft());
    changes.insert(changes.end(), changed_draft.begin(), changed_draft.end());
    std::ranges::sort(changes); changes.erase(std::unique(changes.begin(), changes.end()), changes.end());
    detail::task_checkpoint(&task.control);
    draft->queries.reset(); draft->listing.reset();
    draft->editor = std::move(candidate); draft->groups = std::move(rebuilt); draft->cursor = draft->groups.size();
    invalidate(*draft);
    return {info(*draft), std::move(changes)};
}

CommitResult MappingService::commit(ProjectHandle handle, const CommitRequest& request, const NativeTaskControl* caller)
{
    const Activity activity(state_->activity, "draft.commit", handle.value, {}, request.operation_id);
    SynchronousControl task(state_->limits.synchronous_timeout, caller, false, activity.hook());
    detail::task_checkpoint(&task.control);
    auto project = state_->lookup(state_->projects, handle.value);
    std::lock_guard project_lock(project->mutex);
    text(request.operation_id, "operation_id"); text(request.description, "description");
    const auto payload = commit_payload(project->latest.project(), request);
    const auto request_hash = sha256(payload.dump());
    if (const auto found = project->ledger.find(request.operation_id); found != project->ledger.end()) {
        if (found->second.request_hash != request_hash)
            fail(ServiceErrorCode::IdempotencyConflict, "operation ID was already used for a different normalized request");
        state_->consume_committed(project, found->second);
        return state_->result(project, found->second, true);
    }
    mutable_project(*project);
    auto draft = state_->lookup(state_->drafts, request.draft.value);
    if (draft->project != project) fail(ServiceErrorCode::InvalidHandle, "draft belongs to another project");
    std::lock_guard lock(draft->mutex); generation(*draft, request.generation);
    task.report("replaying operations", 0, draft->cursor);
    if (has_switch_v2(draft->editor->draft()) || has_switch_v2(project->latest.project())) task.enable();
    if (project->ledger.size() >= state_->limits.journal_entries) forget_expired_operations(*project);
    if (project->ledger.size() >= state_->limits.journal_entries)
        fail(ServiceErrorCode::LimitExceeded, "The operation journal is full. Previously used IDs cannot be reused");
    auto snapshot_slot = state_->pin_locked(project, project->latest, project->image);
    Ledger entry;
    entry.operation_id = request.operation_id; entry.request = payload; entry.request_hash = request_hash;
    entry.groups = encode_groups(draft->groups, draft->cursor); entry.intent_hash = sha256(entry.groups.dump());
    entry.compact = std::ranges::any_of(draft->groups.begin(), draft->groups.begin() + draft->cursor,
        [](const auto& group) { return group.kind == IntentKind::Bulk; });
    if (entry.compact) entry.changed_digest = sha256(std::string_view{});
    entry.expires = now_seconds() + state_->limits.idempotency_ttl.count();
    entry.before_digest = draft->editor->base().project().digest;
    const auto position = project->ledger.emplace(entry.operation_id, std::move(entry)).first;
    auto& stored = position->second;
    std::shared_ptr<BulkCharge> bulk_work;
    std::unique_ptr<ProjectEditor> candidate;
    std::shared_ptr<SynchronousCharge> sync_work;
    std::optional<ProjectSnapshot> publication_base;
    std::optional<ProjectChanges> changes;
    bool prepared = false, adopted = false, outcome_stored = false;
    try {
        store(*project, stored, state_->limits); state_->notify(ServicePoint::IntentStored);
        auto latest = state_->latest(*project);
        project->latest = latest;
        const auto legacy = undecided_relocations(latest.project());
        if (legacy.total()) fail(ServiceErrorCode::InvalidRequest, relocation_conversion_required_message(legacy));
        snapshot_slot->snapshot = latest;
        // Publication consumes the draft. Replay every guarded intention and
        // validation, but do not retain a second undo history that nobody reads.
        // The original draft/history stays intact until a committed outcome.
        candidate = state_->replay(*draft, latest, false, nullptr, false, &bulk_work, task.get(), &sync_work, false, activity.hook());
        task.report("checking claims and storage", 0);
        // Admit any retained candidate history before prepare/publication,
        // including recovery adoption. Ordinary commit replay retains none;
        // a resource refusal must never occur after bytes are saved.
        const bool proof = has_switch_v2(candidate->draft()) || has_switch_v2(draft->editor->draft())
            || has_switch_v2(latest.project())
            || std::ranges::any_of(draft->groups.begin(), draft->groups.begin() + draft->cursor, [](const auto& group) {
                return proposes_switch_v2(group.operations) || (group.scan_after && has_switch_v2(*group.scan_after));
            });
        if (!draft->reversal) {
            const auto history = candidate->history_bytes(task.get());
            if (history > std::numeric_limits<std::size_t>::max() / 2)
                fail(ServiceErrorCode::LimitExceeded, "saved editor history accounting overflow");
            sync_work->resize(proof_edit_staging(candidate->draft(), {}, proof, history * 2));
        }
        if (candidate->base().project().diff_configuration.local_text() != candidate->draft().diff_configuration.local_text())
            fail(ServiceErrorCode::InvalidRequest, "Settings for This machine can only be changed in the GUI");
        if (!same_service_build_settings(candidate->base().project().diff_configuration, candidate->draft().diff_configuration))
            fail(ServiceErrorCode::InvalidRequest, "build commands can only be changed in the local GUI");
        // Whatever path made the draft, a publish never adds, changes or removes a replicated policy review.
        if (draft->reversal ? !same_replicated_reviews(latest.project(), materialize_project_changes(latest, *draft->reversal))
                            : !same_replicated_reviews(latest.project(), candidate->draft()))
            fail(ServiceErrorCode::InvalidRequest, std::string(replicated_review_refusal));
        task.report("writing receipt", 0);
        changes = draft->reversal ? *draft->reversal : candidate->prepare_save(request.description);
        publication_base = candidate->base();
        stored.before_digest = changes->before_digest(); stored.after_digest = changes->after_digest();
        stored.no_change = changes->empty();
        stored.receipt_id = stored.no_change ? std::string{} : receipt_identity(*changes);
        if (stored.compact) {
            std::string ids; for (const auto& id : changes->entities()) { ids += id; ids += '\n'; }
            stored.changed_count = changes->entities().size(); stored.changed_digest = sha256(ids);
        } else stored.changed_ids.assign(changes->entities().begin(), changes->entities().end());
        stored.status = OperationStatus::Prepared;
        store(*project, stored, state_->limits); prepared = true; state_->notify(ServicePoint::PreparedStored);
        state_->notify(ServicePoint::BeforePublish);
        detail::task_publishing(&task.control);
        auto published = commit_project_changes(candidate->base(), *changes);
        stored.publication_returned = true;
        if (published.snapshot.project().digest != stored.after_digest || published.change_id != stored.receipt_id)
            fail(ServiceErrorCode::MutationFrozen, "The save returned a different revision or receipt from the prepared save");
        store(*project, stored, state_->limits);
        state_->notify(ServicePoint::Published);
        if (!draft->reversal) candidate->mark_saved(published.snapshot);
        adopted = true;
        project->latest = std::move(published.snapshot);
        stored.receipt_id = std::move(published.change_id); stored.status = OperationStatus::Committed;
        stored.message = "Native publication completed";
        store(*project, stored, state_->limits); outcome_stored = true; state_->notify(ServicePoint::OutcomeStored);
    } catch (const std::exception& error) {
        stored.message = error.what();
        if (outcome_stored) {
            stored.status = OperationStatus::Committed;
        } else if (!prepared) {
            stored.status = OperationStatus::NotCommitted;
            try { store(*project, stored, state_->limits); }
            catch (const std::exception& storage) { save_problem(*project, stored, storage.what()); }
        } else {
            stored.status = OperationStatus::Unknown;
            try {
                project->latest = state_->latest(*project);
                inspect_outcome(*project, stored);
                if (stored.status == OperationStatus::Committed && candidate && changes && publication_base) {
                    const auto recovered = recover_project_commit(*publication_base, *changes);
                    if (recovered) {
                        if (!adopted) { if (!draft->reversal) candidate->mark_saved(recovered->snapshot); adopted = true; }
                        project->latest = recovered->snapshot; stored.receipt_id = recovered->change_id;
                    } else if (stored.no_change) {
                        if (!adopted) { if (!draft->reversal) candidate->mark_saved(project->latest); adopted = true; }
                    } else fail(ServiceErrorCode::Conflict, "publication changed while reconciling its owned return");
                }
                store(*project, stored, state_->limits);
            } catch (const std::exception& reconciliation) {
                stored.status = OperationStatus::Unknown; stored.message = reconciliation.what();
                try { store(*project, stored, state_->limits); }
                catch (const std::exception& storage) { save_problem(*project, stored, storage.what()); }
            }
        }
        update_frozen(*project);
        if (stored.status == OperationStatus::NotCommitted) {
            if (dynamic_cast<const TaskCancelled*>(&error)) {
                std::lock_guard registry(state_->mutex); state_->snapshots.erase(snapshot_slot->handle.value);
                throw TaskCancelled{};
            }
            if (dynamic_cast<const ExportLimitError*>(&error)) {
                std::lock_guard registry(state_->mutex); state_->snapshots.erase(snapshot_slot->handle.value);
                throw ExportLimitError(error.what());
            }
            const auto* service = dynamic_cast<const ServiceError*>(&error);
            if (service && service->code() != ServiceErrorCode::Conflict) {
                std::lock_guard registry(state_->mutex); state_->snapshots.erase(snapshot_slot->handle.value);
                throw *service;
            }
            auto conflict = std::make_shared<ServiceConflict>();
            conflict->latest = info(*snapshot_slot); conflict->draft = info(*draft);
            conflict->record_ids = service && service->conflict() ? service->conflict()->record_ids
                : semantic_changes(draft->editor->base().project(), project->latest.project());
            stored.live_snapshot = conflict->latest;
            throw ServiceError(ServiceErrorCode::Conflict, error.what(), std::move(conflict));
        }
    }
    update_frozen(*project);
    if (stored.status == OperationStatus::Committed) {
        snapshot_slot->snapshot = project->latest; snapshot_slot->image = project->image;
        stored.live_snapshot = info(*snapshot_slot);
        draft->closed = true; draft->create_modules.reset(); draft->create_inputs.reset();
        std::lock_guard registry(state_->mutex); state_->drafts.erase(request.draft.value);
    } else {
        std::lock_guard registry(state_->mutex); state_->snapshots.erase(snapshot_slot->handle.value);
    }
    return state_->result(project, stored, false);
}

CommitResult MappingService::operation_status(ProjectHandle handle, std::string_view operation_id) const
{
    auto project = state_->lookup(state_->projects, handle.value);
    std::lock_guard lock(project->mutex);
    const auto found = project->ledger.find(std::string(operation_id));
    if (found == project->ledger.end()) no_record(*project);
    return state_->result(project, found->second, false);
}
CommitResult MappingService::reconcile(ProjectHandle handle, std::string_view operation_id)
{
    auto project = state_->lookup(state_->projects, handle.value);
    std::lock_guard lock(project->mutex);
    state_->retry_journal(*project);
    const auto found = project->ledger.find(std::string(operation_id));
    if (found == project->ledger.end()) no_record(*project);
    project->latest = state_->latest(*project);
    inspect_outcome(*project, found->second); store(*project, found->second, state_->limits); update_frozen(*project);
    state_->consume_committed(project, found->second);
    return state_->result(project, found->second, true);
}
CommitResult MappingService::abandon_unknown(ProjectHandle handle, std::string_view operation_id)
{
    auto project = state_->lookup(state_->projects, handle.value);
    std::lock_guard lock(project->mutex);
    const auto found = project->ledger.find(std::string(operation_id));
    if (found == project->ledger.end()) no_record(*project);
    if (found->second.status != OperationStatus::Unknown)
        fail(ServiceErrorCode::InvalidRequest, "only an operation with an unknown outcome can be abandoned");
    project->latest = state_->latest(*project);
    found->second.status = OperationStatus::Abandoned;
    found->second.message = "The caller abandoned the unknown publication; this operation ID will never be repeated";
    store(*project, found->second, state_->limits); update_frozen(*project);
    return state_->result(project, found->second, false);
}
std::vector<ServiceActivity> MappingService::activity() const
{
    return state_->activity.list();
}
JournalQuarantine MappingService::quarantine_journal_file(ProjectHandle handle, std::string_view file)
{
    auto project = state_->lookup(state_->projects, handle.value);
    std::lock_guard lock(project->mutex);
    // The file as journal_problems gives it, its name alone, or the operation ID it is saved under. Nothing else
    // can name a path: no other folder, no separator and no "..".
    std::string_view wanted = file;
    if (wanted.starts_with(journal_folder)) wanted.remove_prefix(journal_folder.size());
    if (wanted.empty() || wanted.find_first_of("/\\") != std::string_view::npos || wanted.find("..") != std::string_view::npos)
        fail(ServiceErrorCode::InvalidRequest, "Give a journal file that journal_problems lists, by its file name or by its "
            "operation ID. A path to another folder is not accepted.");
    const auto hashed = sha256(wanted) + ".json";
    const auto listed = std::ranges::find_if(project->journal_problems, [&](const JournalProblem& problem) {
        if (problem.file.size() <= journal_folder.size() || !problem.file.starts_with(journal_folder)) return false;
        const auto name = std::string_view(problem.file).substr(journal_folder.size());
        return name == wanted || name == hashed || (!problem.operation_id.empty() && problem.operation_id == wanted);
    });
    if (listed == project->journal_problems.end())
        fail(ServiceErrorCode::InvalidRequest, project->journal_problems.empty()
            ? std::string("No operation journal file of this project failed to load.")
            : "journal_problems does not list that file or operation ID. It lists: " + journal_problem_text(project->journal_problems));
    if (const auto pending = interrupted_save_time(project->root))
        fail(ServiceErrorCode::InvalidRequest, "An interrupted save from " + *pending + " is pending in .local/diffzilla/pending, and "
            "the journal file may record it. The next save of the project, such as one from the command line, finishes it. "
            "Move the file after that.");
    const std::string name = listed->file.substr(journal_folder.size());
    const auto operations = project->lease->directory() / "operations";
    const auto source = operations / fs::path(std::u8string(name.begin(), name.end()));
    const auto folder = operations / "unreadable";
    std::string target = name;
    try {
        detail::service_no_link(source);
        if (!fs::is_regular_file(source))
            fail(ServiceErrorCode::InvalidRequest, listed->file + " is no longer in the journal folder. Opening the project again, "
                "attaching an image or operation.reconcile reads the journal again.");
        fs::create_directories(folder);
        detail::service_no_link(folder);
        // A file of the same name moved earlier stays: this one gets a number.
        const auto dot = name.rfind('.');
        const auto stem = dot == std::string::npos ? name : name.substr(0, dot), extension = dot == std::string::npos ? std::string() : name.substr(dot);
        for (unsigned number = 2; fs::exists(folder / fs::path(std::u8string(target.begin(), target.end()))); ++number)
            target = stem + "-" + std::to_string(number) + extension;
        fs::rename(source, folder / fs::path(std::u8string(target.begin(), target.end())));
    } catch (const ServiceError&) {
        throw;
    } catch (const std::exception& error) {
        fail(ServiceErrorCode::InvalidRequest, "The journal file " + listed->file + " could not be moved: " + utf8_text(error.what()));
    }
    JournalQuarantine result;
    result.file = listed->file;
    result.moved_to = std::string(unreadable_folder) + target;
    const auto id = listed->operation_id;
    project->journal_problems.erase(listed);
    // The same words as for an unfinished entry from an older version that a scan drops.
    result.warnings.push_back("An operation journal file that did not load was moved to " + result.moved_to
        + (id.empty() ? std::string() : " (operation " + id + ")") + ". Check the saved mapping before continuing.");
    project->journal_warnings.push_back(result.warnings.back());
    update_frozen(*project);
    result.mutation_frozen = project->frozen;
    result.journal_problems = listed_journal_problems(*project);
    return result;
}
CatalogPage<StableId> MappingService::operation_ids(ProjectHandle handle, std::string_view operation_id, PageRequest page) const
{
    const auto project = state_->lookup(state_->projects, handle.value);
    std::lock_guard lock(project->mutex);
    const auto found = project->ledger.find(std::string(operation_id));
    if (found == project->ledger.end()) no_record(*project);
    const auto& entry = found->second;
    auto reservation = std::make_shared<BulkCharge>(state_->bulk_budget, true); reservation->admit(project.get(), false);
    reservation->resize(0, 0, 0, metadata_staging(project->latest.project()));
    std::optional<ProjectChanges> receipt;
    if (entry.compact) {
        if (entry.status != OperationStatus::Committed || entry.receipt_id.empty()) {
            if (entry.changed_count) fail(ServiceErrorCode::Conflict, "publication identities require a committed receipt");
        } else receipt = read_project_changes(project->latest, entry.receipt_id);
    }
    const auto ids = receipt ? receipt->entities() : std::span<const StableId>(entry.changed_ids);
    if (entry.compact && receipt) {
        std::string joined; for (const auto& id : ids) { joined += id; joined += '\n'; }
        if (ids.size() != entry.changed_count || sha256(joined) != entry.changed_digest)
            fail(ServiceErrorCode::MutationFrozen, "receipt identities differ from the publication fence");
    }
    function_page(page, ids.size());
    CatalogPage<StableId> result; result.total = ids.size(); result.offset = page.offset;
    const auto end = std::min(ids.size(), page.offset + page.limit);
    result.entries.assign(ids.begin() + page.offset, ids.begin() + end);
    if (end < ids.size()) result.next_offset = end;
    return result;
}
ProjectChanges MappingService::receipt(ProjectHandle handle, std::string_view receipt_id) const
{
    auto project = state_->lookup(state_->projects, handle.value);
    std::lock_guard lock(project->mutex);
    (void)checked_path(project->root, state_->roots.projects, false);
    if (!digest_valid(receipt_id)) fail(ServiceErrorCode::InvalidRequest, "receipt ID must be a project digest");
    return read_project_changes(project->latest, receipt_id);
}
ReceiptPage MappingService::history(ProjectHandle handle, PageRequest page, bool compact) const
{
    auto project = state_->lookup(state_->projects, handle.value);
    std::lock_guard lock(project->mutex);
    (void)checked_path(project->root, state_->roots.projects, false);
    if (!page.limit || page.limit > catalog_page_limit) fail(ServiceErrorCode::InvalidRequest, "history page limit is invalid");
    std::shared_ptr<BulkCharge> reservation;
    if (compact) {
        reservation = std::make_shared<BulkCharge>(state_->bulk_budget, true); reservation->admit(project.get(), false);
        reservation->resize(0, 0, 0, metadata_staging(project->latest.project()));
    }
    std::vector<std::string> ids;
    const auto directory = project->root / ".local" / "diffzilla" / "history";
    detail::service_no_link(directory);
    if (fs::exists(directory)) for (const auto& entry : fs::directory_iterator(directory)) {
        detail::service_no_link(entry.path());
        const auto id = path_text(entry.path().filename());
        if (digest_valid(id) && entry.is_directory()) ids.push_back(id);
    }
    std::ranges::sort(ids);
    ReceiptPage result{ids.size(), page.offset, {}, {}};
    const auto end = page.offset > ids.size() ? ids.size() : page.offset + std::min(page.limit, ids.size() - page.offset);
    for (auto index = page.offset; index < end; ++index) {
        const auto changes = read_project_changes(project->latest, ids[index]);
        if (compact) {
            std::string joined; for (const auto& id : changes.entities()) { joined += id; joined += '\n'; }
            result.entries.push_back({ids[index], changes.before_digest(), changes.after_digest(), {}, changes.entities().size(), sha256(joined)});
        } else result.entries.push_back({ids[index], changes.before_digest(), changes.after_digest(),
                                        {changes.entities().begin(), changes.entities().end()}});
    }
    if (end < ids.size()) result.next_offset = end;
    return result;
}

} // namespace diffzilla
