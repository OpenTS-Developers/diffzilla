#pragma once
#include <algorithm>

#include "diffzilla/image.hpp"
#include "diffzilla/model.hpp"
#include "diffzilla/task.hpp"
#include "diffzilla/fold.hpp"
#include "diffzilla/project_origin.hpp"
#include "diffzilla/diff_settings.hpp"

#include <chrono>
#include <cstdint>
#include <string_view>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>

namespace diffzilla {

// What project.toml says it is. A later revision is refused rather than read in part.
inline constexpr std::string_view project_format_name = "diffzilla-project";
inline constexpr std::int64_t project_format_revision = 2;
// What an export package's export.toml says it is, on its first two lines. The optional parts a
// package uses follow from the tables and keys it holds, not from version numbers.
inline constexpr std::string_view package_format_name = "diffzilla-package";
inline constexpr std::int64_t package_format_revision = 2;

// A failed lock admission, before recovery or publication. Existing callers
// catching ValidationError retain the same message and failure behavior.
class ProjectBusyError : public ValidationError {
public:
    ProjectBusyError() : ValidationError("project transaction: project is busy; another cooperating process owns the lock") {}
};

struct ProjectImage {
    StableId id;
    std::string name;
    std::string sha256;
    std::uint32_t image_base = 0;
    std::uint32_t image_size = 0;
};
struct LogicalSection {
    StableId id;
    std::string name;
    Rva start;
    std::uint64_t end = 0;
};
// How a module's bytes got into the binary. Only an object module waits to be built.
enum class ModuleOrigin { Object, Library, ImportLibrary, Resources, Linker };
constexpr std::string_view module_origin_name(ModuleOrigin origin) noexcept
{
    switch (origin) {
    case ModuleOrigin::Object: return "object";
    case ModuleOrigin::Library: return "library";
    case ModuleOrigin::ImportLibrary: return "import-library";
    case ModuleOrigin::Resources: return "resources";
    case ModuleOrigin::Linker: return "linker";
    }
    return "object";
}
constexpr std::optional<ModuleOrigin> parse_module_origin(std::string_view name) noexcept
{
    for (const auto origin : {ModuleOrigin::Object, ModuleOrigin::Library, ModuleOrigin::ImportLibrary, ModuleOrigin::Resources, ModuleOrigin::Linker})
        if (module_origin_name(origin) == name) return origin;
    return std::nullopt;
}
struct Module {
    StableId id;
    std::string name;
    std::string object_path;
    std::string file;
    ModuleOrigin origin = ModuleOrigin::Object;
};
struct Contribution {
    StableId id;
    StableId module_id;
    StableId section_id;
    Rva rva;
    std::uint64_t size = 0;
    SectionKind kind = SectionKind::Data;
    std::optional<std::uint32_t> alignment;
    bool comdat = false;
    std::string provenance;
    // The linker allocated this BSS range from COMMON symbols. An export writes its symbols with section 0 and their
    // sizes, and no section.
    bool common = false;
};
struct ProjectSymbol {
    StableId id;
    std::string name;
    std::string display_name;
    StableId contribution_id;
    std::optional<Rva> rva;
    SymbolBinding binding = SymbolBinding::External;
    SymbolKind kind = SymbolKind::Data;
    std::optional<std::uint64_t> size;
    StableId type_id;
    std::string catalog_id;
    std::string provenance;
    std::optional<std::uint32_t> absolute_value;
    std::uint32_t lead = 0;
    // Only an absolute symbol can have it: the module whose object defines the symbol (COFF section -1).
    // Empty means no module defines it in the mapping. It gives the symbol no RVA, range or storage.
    StableId absolute_module_id;

    // Call only for addressed symbols. Validation rejects a lead below RVA zero.
    Rva extent_start() const { return Rva{rva->value - std::min(rva->value, lead)}; }
    std::uint64_t extent_end() const { return std::uint64_t{rva->value} + size.value_or(0); }
    std::uint64_t extent_size() const { return std::uint64_t{lead} + size.value_or(0); }
};
inline constexpr char symbol_lead_feature[] = "symbol-lead";
inline constexpr char symbol_lead_marker[] = "symbol_lead_version";
// Comparison storage may list up to 256 indirect call sites. Builds before this feature allowed 64, so a
// relation with more marks the project, and those builds refuse it by its manifest key.
inline constexpr char comparison_calls_feature[] = "comparison-storage-calls";
inline constexpr char comparison_calls_marker[] = "comparison_storage_calls_version";
inline constexpr std::size_t comparison_calls_legacy_limit = 64, comparison_calls_limit = 256;
// Symbol partitions with an absolute symbol's defining module use the column below after lead. A project with one
// declares the key in project.toml, so builds that do not know the column refuse the project.
inline constexpr char absolute_module_marker[] = "absolute_symbol_module_version";
inline constexpr char absolute_module_column[] = "module";
// Relocation partitions with a library alias use the column below after observed_absolute_value. A project with one
// declares the key in project.toml, so builds that do not know the column refuse the project.
inline constexpr char reference_alias_marker[] = "reference_alias_version";
inline constexpr char reference_alias_column[] = "alias";
// Contribution partitions with a COMMON allocation use the column below after provenance. A project with one declares
// the key in project.toml, so builds that do not know the column refuse the project.
inline constexpr char common_allocation_marker[] = "common_allocation_version";
inline constexpr char common_allocation_column[] = "common";
// LINK aligns a COMMON symbol to at most 32 bytes, so the filler before one is always shorter.
inline constexpr std::uint64_t common_alignment_limit = 32;
enum class ReferenceState { Accepted = 0, Unresolved = 1, Rejected = 2 };
struct ProjectReference {
    StableId id;
    StableId contribution_id;
    Rva source;
    RelocationKind kind = RelocationKind::Dir32;
    StableId target_id;
    std::int64_t addend = 0;
    std::optional<Rva> observed_target;
    ReferenceState state = ReferenceState::Accepted;
    std::string provenance;
    std::string file;
    std::size_t line = 0;
    std::optional<std::uint32_t> observed_absolute_value;
    // A library alias record (weak-external-v1) whose default is the target, for a reference whose source uses the
    // alias, such as _stricmp for __stricmp.
    StableId alias_id;
};
struct OpaqueType {
    StableId id;
    std::string name;
    std::optional<std::uint64_t> size;
    std::optional<std::uint32_t> alignment;
    std::string bundle;
};
enum class Severity { Warning, Error };
struct Diagnostic {
    Severity severity = Severity::Error;
    std::string code;
    StableId entity_id;
    StableId module_id;
    std::string message;
};
struct CsvDocument {
    std::string path;
    std::vector<std::string> header;
    std::vector<std::vector<std::string>> rows;
};
struct Project {
    StableId id;
    std::string name;
    ProjectImage image;
    std::vector<LogicalSection> sections;
    std::vector<Module> modules;
    std::vector<Contribution> contributions;
    std::vector<ProjectSymbol> symbols;
    std::vector<ProjectReference> references;
    std::vector<OpaqueType> types;
    std::vector<Diagnostic> diagnostics;
    std::vector<CsvDocument> extra_tables;
    std::filesystem::path root;
    ProjectOriginFiles files;
    std::string digest;
    unsigned schema_version = 1;
    std::vector<FoldGroup> fold_groups;
    std::vector<FoldMember> fold_members;
    std::vector<ComparisonUnit> comparison_units;
    std::vector<FoldEmission> fold_emissions;
    std::vector<FoldReferenceChoice> fold_choices;
    std::map<std::string, unsigned> required_features;
    std::string toolchain;
    DiffConfiguration diff_configuration;
    // Loaded-origin mapping identity. Like digest, this is not an effective
    // draft digest and must not be used as a write/transaction guard.
    std::string mapping_digest;
};

class ProjectChanges;
struct ProjectCommit;

// Synchronous pre-admission observations; entries have passed native link checks.
// Callbacks must not reenter or mutate the project. They may refuse by throwing;
// complete runs only after the entire traversal. Neither callback is retained.
// Entry references are valid only during the callback; copy paths to retain them.
struct SnapshotRefreshObserver {
    std::function<void(const std::filesystem::directory_entry&)> entry;
    std::function<void()> complete;
};

// Optional per-call diagnostics. Metadata time includes transaction recovery and
// file reading; read/text times are nested within it. Input-byte counts describe
// attempted validation inputs, including a full input when validation throws.
struct SnapshotRefreshStats {
    std::uint64_t files_read = 0, bytes_read = 0;
    std::uint64_t text_validation_input_bytes = 0, reused_text_bytes = 0;
    double metadata_ms = 0, read_ms = 0, text_validation_ms = 0;
    double compare_ms = 0, parse_ms = 0;
    bool model_reused = false;
    // Appended to preserve existing positional diagnostic initializers.
    std::uint64_t preflight_paths_visited = 0, metadata_paths_visited = 0;
};

class ProjectSnapshot {
public:
    ProjectSnapshot(const ProjectSnapshot&) noexcept = default;
    ProjectSnapshot(ProjectSnapshot&&) noexcept = default;
    ProjectSnapshot& operator=(const ProjectSnapshot&) noexcept = default;
    ProjectSnapshot& operator=(ProjectSnapshot&&) noexcept = default;
    const Project& project() const;

private:
    friend class ProjectRevision;
    explicit ProjectSnapshot(Project project);
    explicit ProjectSnapshot(std::shared_ptr<const Project> project) noexcept : project_(std::move(project)) {}
    std::shared_ptr<const Project> project_;
    friend ProjectSnapshot load_project_snapshot(const std::filesystem::path& directory);
    friend ProjectSnapshot refresh_project_snapshot(const ProjectSnapshot& previous, SnapshotRefreshStats* statistics, const NativeTaskControl* control);
    friend ProjectSnapshot refresh_project_snapshot(const ProjectSnapshot&, SnapshotRefreshStats*, const NativeTaskControl*, const SnapshotRefreshObserver&);
    friend ProjectCommit commit_project_changes(const ProjectSnapshot&, const ProjectChanges&);
    friend std::optional<ProjectCommit> recover_project_commit(const ProjectSnapshot&, const ProjectChanges&);
};

struct ExportSymbolOrigin {
    StableId symbol_id, canonical_symbol_id, group_id, member_id, emission_id, unit_id;
    // Synthetic weak primaries have no canonical storage origin.
    StableId weak_declaration_id;
    // The record that the ID of a library alias's symbol comes from. canonical_symbol_id is then the alias's default.
    StableId alias_id{};
};
struct ExportReferenceOrigin {
    StableId id, reference_id, unit_id, source_member_id, source_emission_id, choice_id, target_member_id;
    Rva original_source;
    std::optional<Rva> original_destination;
    std::int64_t original_addend = 0;
    std::optional<std::uint32_t> original_absolute_destination;
    // Optional emitted expression; the original tuple above remains canonical.
    StableId weak_declaration_id, weak_projection_id;
    StableId ordinary_override_id{};
    // The relocation's own library alias record, when the object refers to the alias's name.
    StableId alias_id{};
};
// Reviewed internal switch ranges do not define independent comparison objects.
enum class FunctionStorageRangeKind { Executable, Pointer, Selector, Padding };
struct FunctionStorageRange {
    FunctionStorageRangeKind kind = FunctionStorageRangeKind::Executable;
    Rva start;
    std::uint64_t size = 0;
    StableId symbol_id;
    std::vector<StableId> reference_ids;
};
struct FunctionSwitchTable {
    StableId symbol_id;
    Rva start;
    std::uint64_t size = 0;
    std::vector<StableId> dispatch_ids, entry_ids;
};
struct FunctionSwitchStorage {
    StableId evidence_id, function_id, contribution_id;
    Rva start;
    std::uint64_t executable_size = 0, storage_end = 0;
    std::vector<FunctionSwitchTable> tables;
    unsigned version = 1;
    std::uint64_t owner_size = 0;
    std::vector<FunctionStorageRange> ranges;
    std::vector<StableId> internal_symbol_ids;
    std::string dependency_digest;
    bool comparison_only = false;
    std::vector<Rva> unresolved_calls;
};
std::vector<FunctionSwitchStorage> function_switch_storage(const Project&, const PeImage* = nullptr,
                                                         std::string_view module_id = {},
                                                         const NativeTaskControl* = nullptr);
std::string prepare_function_switch_storage_v2(const Project&, const PeImage&, std::string_view owner_id,
                                              std::string_view detail, const NativeTaskControl* = nullptr);

std::string prepare_function_comparison_storage_v1(const Project&, const PeImage&, std::string_view owner_id,
                                                  std::string_view detail, const NativeTaskControl* = nullptr);

struct PreparedModuleExport {
    ExportPlan plan;
    std::vector<Diagnostic> diagnostics;
    ComparisonUnit unit;
    std::vector<ExportSymbolOrigin> symbol_origins;
    std::vector<ExportReferenceOrigin> reference_origins;
    std::uint64_t staging_charge = 0, retained_charge = 0;
    std::vector<FunctionSwitchStorage> switch_storage;
};

bool comparison_unit_owns_layout(const Project&, const ComparisonUnit&);
bool comparison_unit_owns_layout(const ProjectReadView&, const ComparisonUnit&);
ComparisonUnit resolve_comparison_unit(const Project&, std::string_view id);
ComparisonUnit resolve_comparison_unit(const ProjectReadView&, std::string_view id);
std::vector<ComparisonUnit> select_comparison_units(const Project&, std::string_view module_id, const ExportOptions&);
PreparedModuleExport prepare_unit_export(const Project&, std::string_view unit, const PeImage&,
                                          const ExportOptions& = {}, const NativeTaskControl* = nullptr);

std::uint64_t project_model_bytes(const Project&);
Project load_project(const std::filesystem::path& directory);
ProjectSnapshot load_project_snapshot(const std::filesystem::path& directory);
// How long this process's project reads wait when another holds the project lock, which is normally for moments.
// Zero, the default, refuses at once, for callers with a wait of their own. Writes always refuse at once.
void set_project_read_wait(std::chrono::milliseconds wait) noexcept;
// Reconcile under the native project lock. Reuse the validated snapshot only
// when all metadata bytes match; changed bytes are parsed and validated anew.
// Preflight progress/cancellation runs before transaction lock acquisition.
// Admitted recovery finishes before controlled reads resume; cancellation never
// undoes recovery. Read progress runs under the root lock. Progress callbacks
// must not reenter or mutate the project.
ProjectSnapshot refresh_project_snapshot(const ProjectSnapshot& previous, SnapshotRefreshStats* statistics = nullptr,
                                         const NativeTaskControl* control = nullptr);
// Observe preflight without substituting its inventory for the locked read.
ProjectSnapshot refresh_project_snapshot(const ProjectSnapshot& previous, SnapshotRefreshStats* statistics,
                                         const NativeTaskControl* control, const SnapshotRefreshObserver& observer);
void save_project_new(const Project& project, const std::filesystem::path& directory,
                      bool repartition = false, const NativeTaskControl* control = nullptr);
// An edit in a section with a claim needs `image`, the original.
std::string save_reference(const ProjectSnapshot& snapshot, const ProjectReference& reference, const PeImage* image = nullptr);
std::vector<std::vector<std::string>> parse_csv(std::string_view text);
std::string write_csv(const std::vector<std::string>& header,
                      const std::vector<std::vector<std::string>>& rows);
void validate_structure(const Project& project);
// The features a project's records use and the schema that holds them. The manifest stores
// neither: loading and every edit derive both, so they cannot disagree with the records.
std::map<std::string, unsigned> derived_required_features(const Project& project);
unsigned derived_schema_version(const Project& project, const std::map<std::string, unsigned>& features);
void derive_format_state(Project& project);
namespace detail {
void validate_structure(const Project& project, const NativeTaskControl* control);
// Inside this scope on this thread, a storage proof (switch or comparison storage, a source classification, an
// ordinary Data view) whose dependency digest still matches the project is taken as proved: the digest covers the
// image and everything the proof read on it. check_project and the exports open one.
class StorageProofReuse {
public:
    StorageProofReuse() noexcept;
    ~StorageProofReuse();
    StorageProofReuse(const StorageProofReuse&) = delete;
    StorageProofReuse& operator=(const StorageProofReuse&) = delete;
private:
    int previous_;
};
bool reuse_unchanged_storage_proofs() noexcept;
}
// Inside this scope on this thread, check and export prove every storage proof against the image again (check --full).
class FullStorageReproof {
public:
    FullStorageReproof() noexcept;
    ~FullStorageReproof();
    FullStorageReproof(const FullStorageReproof&) = delete;
    FullStorageReproof& operator=(const FullStorageReproof&) = delete;
private:
    int previous_;
};
std::vector<Diagnostic> check_project(const Project& project, std::string_view module_id = {},
                                      const PeImage* image = nullptr, const NativeTaskControl* control = nullptr,
                                      std::vector<FunctionSwitchStorage>* verified_storage = nullptr);
const Module& resolve_module(const Project& project, std::string_view name_or_id);
const Module& resolve_module(const ProjectReadView& project, std::string_view name_or_id);
StableId anchor_id(std::string_view contribution_id);
std::optional<Rva> project_symbol_rva(const Project& project, std::string_view target_id);
std::optional<TargetValue> project_symbol_target(const Project& project, std::string_view target_id);
ProjectReference rebind_project_reference(const Project& project, std::string_view reference_id,
                                           std::string_view target_id);
PreparedModuleExport prepare_module_export(const Project& project, std::string_view module_id,
                                            const PeImage& image, const NativeTaskControl* control = nullptr,
                                            const ExportOptions& options = {});
ExportPlan build_export_plan(const Project& project, std::string_view module_id, const PeImage& image,
                             const NativeTaskControl* control = nullptr, const ExportOptions& options = {});

} // namespace diffzilla
