#pragma once

#include "diffzilla/operations.hpp"
#include "diffzilla/query.hpp"
#include "diffzilla/seed.hpp"
#include "diffzilla/scan.hpp"
#include "diffzilla/names_list.hpp"

#include <limits>
#include <chrono>
#include <functional>

namespace diffzilla {

enum class ServiceErrorCode {
    InvalidHandle, StaleGeneration, InvalidPath, LimitExceeded, ProjectBusy,
    Conflict, IdempotencyConflict, MutationFrozen, InvalidRequest
};
struct ServiceConflict;
class ServiceError : public ValidationError {
public:
    ServiceError(ServiceErrorCode code, std::string message,
                 std::shared_ptr<const ServiceConflict> conflict = {});
    ServiceErrorCode code() const noexcept { return code_; }
    const ServiceConflict* conflict() const noexcept { return conflict_.get(); }
private:
    ServiceErrorCode code_;
    std::shared_ptr<const ServiceConflict> conflict_;
};

struct ProjectHandle { std::string value; bool operator==(const ProjectHandle&) const = default; };
struct SnapshotHandle { std::string value; bool operator==(const SnapshotHandle&) const = default; };
struct ViewHandle { std::string value; bool operator==(const ViewHandle&) const = default; };
struct DraftHandle { std::string value; bool operator==(const DraftHandle&) const = default; };
struct FunctionProposalHandle { std::string value; bool operator==(const FunctionProposalHandle&) const = default; };

struct ServiceRoots {
    std::vector<std::filesystem::path> projects, images, outputs;
    std::vector<std::filesystem::path> objects;
    // Import inputs are denied unless explicitly configured.
    std::vector<std::filesystem::path> imports;
};
struct ServiceCreateOptions {
    std::string name;
    bool seed_imports = false;
};
// Hard counts bound how many of each may be open or running at once. How large each may be
// grows with the project, so those byte limits have no default: a host lowers them to refuse earlier.
struct ServiceLimits {
    static constexpr std::size_t no_limit = std::numeric_limits<std::size_t>::max();
    std::size_t projects = 32, project_handles = 128, snapshots = 128, views = 128, drafts = 64;
    std::size_t groups_per_draft = 256, operations_per_group = 1024;
    std::size_t payload_bytes = 1024 * 1024, journal_entries = 4096, project_files = no_limit;
    std::uint64_t project_bytes = no_limit, image_bytes = 1024 * 1024 * 1024;
    std::chrono::seconds idempotency_ttl = std::chrono::hours(24);
    // Charged owned structures, not an exact process-RAM ceiling. No eviction.
    std::size_t function_proposals = 32, function_proposals_per_project = 8;
    std::size_t function_evidence_bytes = 4 * 1024 * 1024, function_evidence_total_bytes = 32 * 1024 * 1024;
    std::size_t function_retained_bytes = no_limit, function_staging_bytes = no_limit;
    std::size_t function_operations = 4, function_page_bytes = 1024 * 1024, function_row_bytes = 4096;
    std::chrono::seconds function_timeout = std::chrono::seconds(30);
    std::size_t import_handles = 8, import_handles_per_project = 2;
    std::size_t import_raw_bytes = no_limit, import_facts_bytes = no_limit;
    std::size_t import_retained_bytes = no_limit, import_staging_bytes = no_limit;
    std::size_t import_operations = 2, import_page_bytes = 1024 * 1024, import_row_bytes = 4096;
    std::chrono::seconds import_timeout = std::chrono::seconds(30);
    std::size_t bulk_import_facts_bytes = no_limit;
    std::size_t bulk_import_retained_bytes = no_limit;
    std::size_t bulk_import_staging_bytes = no_limit;
    std::chrono::seconds bulk_import_timeout = std::chrono::seconds(180);
    // Shared admission for synchronous apply/replay and read-only proof preview.
    std::size_t synchronous_operations = 2;
    std::size_t synchronous_staging_bytes = no_limit;
    std::chrono::seconds synchronous_timeout = std::chrono::seconds(30);
};

// JournalVerifying: before the operation journal's committed entries are checked against their saved receipts.
enum class ServicePoint { IntentStored, PreparedStored, BeforePublish, Published, OutcomeStored, DraftPreparing, JournalVerifying };
using ServiceCheckpoint = std::function<void(ServicePoint)>;

struct SnapshotInfo {
    SnapshotHandle handle;
    StableId project_id;
    std::string digest;
    bool image_attached = false;
};
// An operation journal file that did not load or could not be saved. The project accepts no changes while one is
// listed. A file that did not load is read again by reconcile, by opening the project and by attaching an image.
struct JournalProblem {
    std::string file;         // Relative to the project folder.
    std::string operation_id; // Empty when the file was not read far enough to tell.
    std::string reason;
};
struct ProjectInfo {
    ProjectHandle handle;
    std::filesystem::path root;
    SnapshotInfo snapshot;
    bool mutation_frozen = false;
    std::vector<std::string> warnings;
    std::vector<JournalProblem> journal_problems;
};
struct DraftInfo {
    DraftHandle handle;
    StableId project_id;
    std::string base_digest;
    std::uint64_t generation = 0;
    bool dirty = false;
    std::vector<std::string> undo, redo;
};
struct ServiceConflict {
    // The handle is empty when the snapshot limit prevents an additional pin.
    SnapshotInfo latest;
    DraftInfo draft;
    std::vector<StableId> record_ids;
};
struct DraftApplyResult {
    DraftInfo draft;
    OperationResult operation;
    // Relocations that had a library alias before these operations and have none now.
    std::vector<ClearedReferenceAlias> cleared_aliases = {};
};
struct DraftSeedResult {
    DraftInfo draft;
    SeedSummary seed;
};
struct DraftDefineResult {
    DraftInfo draft;
    DefineResult definition;
};
struct DraftPromotionResult {
    DraftInfo draft;
    DefineResult definition;
    OperationResult operation;
};
enum class FunctionSource { SavedView, Draft };
enum class FunctionCollection { Executable, Alignment, Tables, TableDestinations, Edges, Exits,
                                Detached, Reused, Frontier, Diagnostics };
struct FunctionTableRow {
    std::size_t index = 0;
    DiscoverySpan span;
    Rva dispatch;
    std::size_t destinations = 0;
    bool confirmed = false;
};
struct FunctionTableDestinationRow {
    std::size_t table_index = 0, destination_index = 0;
    Rva target;
};
struct FunctionRootRow { Rva target; };
struct FunctionDiagnosticRow { std::string message; };
using FunctionEvidenceRow = std::variant<DiscoverySpan, FunctionTableRow, FunctionTableDestinationRow,
    DiscoveryEdge, DiscoveryExit, FunctionRootRow, FunctionDiagnosticRow>;
struct FunctionEvidencePage {
    std::size_t total = 0, offset = 0;
    std::vector<FunctionEvidenceRow> entries;
    std::optional<std::size_t> next_offset;
};
struct FunctionProposalInfo {
    FunctionProposalHandle handle;
    FunctionSource source = FunctionSource::SavedView;
    StableId project_id;
    std::string source_handle, base_digest, input_digest, image_sha256;
    std::uint64_t source_generation = 0;
    DiscoveryLimits limits;
    Rva entry;
    DiscoverySpan primary;
    StableId existing_owner;
    bool complete = false, safe_layout = false, membership_ambiguous = false, limited = false;
    std::size_t analyzed_bytes = 0, blocks = 0;
    std::size_t executable = 0, alignment = 0, tables = 0, table_destinations = 0;
    std::size_t edges = 0, exits = 0, detached = 0, reused = 0, frontier = 0, diagnostics = 0;
};
struct FunctionReview {
    std::string name;
    StableId module_id, section_id;
    SymbolBinding binding = SymbolBinding::External;
    std::optional<std::uint64_t> end, size;
    bool review_uncertainty = false;
    std::vector<Rva> detached_roots;
};
struct SwitchStoragePreview {
    StableId project_id, owner_id;
    std::string source_handle, base_digest, input_digest, image_sha256;
    std::uint64_t generation = 0;
    bool ready = false;
    std::string detail, dependency_digest;
    std::vector<std::string> refusals;
    bool compiler_basis = false;
    std::string compiler_patch_set_sha256;
};
// Existing strict-v2 or comparison-v1 Evidence; preserve family and full descriptor topology.
struct SwitchStorageReproofSelection {
    StableId owner_id, evidence_id;
    std::string detail;
    // Response annotations only; requests contain the three identity/detail fields.
    bool compiler_basis = false;
    std::string compiler_patch_set_sha256;
};
struct SwitchStorageReproofPreview {
    bool ready = false;
    StableId project_id;
    std::string source_handle;
    std::uint64_t generation = 0;
    std::string base_digest, input_digest, image_sha256, candidate_digest;
    std::vector<OperationEffect> prerequisite_effects;
    std::vector<SwitchStorageReproofSelection> updates;
    std::vector<std::string> affected_evidence_ids, refusals;
};
struct DataViewPreview : SwitchStoragePreview {
};
// The adoption operation is the last one in the same group, so a preview takes one fewer than a group.
inline constexpr std::size_t switch_preview_prerequisite_limit = ServiceLimits{}.operations_per_group - 1;

// Which rows of a names list preview to page: skipped and refused rows, rows that add or change
// something, or every row.
enum class NamesListRows { Skipped, Changes, All };
struct CreateModulesPreview {
    DraftInfo draft;
    std::string digest, counts_json;
    CatalogPage<std::string> rows;
};
struct CreateModulesApplyResult {
    DraftInfo draft;
    OperationResult operation;
    std::string counts_json;
    std::size_t left_alone_count = 0;
    std::vector<std::string> left_alone; // Bounded reply; the preview contains every row.
    std::vector<std::string> warnings;
};
struct NamesListPreview {
    DraftInfo draft;
    std::string label, file_sha256;
    // Pass to apply_names_list: it applies only while the file and draft still give this plan.
    std::string digest;
    std::uint32_t image_base = 0;
    // Few function addresses are called, stored or exported in the original: apply needs confirm_uncalled_functions.
    bool needs_confirmation = false;
    NamesListCounts counts;
    std::vector<std::string> warnings;
    CatalogPage<NamesListEntry> rows;
    std::vector<NamesListEntry> selected_replacements; // Exact names, independent of the overview page.
};
struct DraftPreview {
    DraftInfo draft;
    ProjectChanges changes;
    std::shared_ptr<void> reservation;
    // Relocations that have a library alias in the saved project and none in the draft.
    std::vector<ClearedReferenceAlias> cleared_aliases = {};
};
struct RebaseResult {
    DraftInfo draft;
    std::vector<StableId> changed_ids;
};

enum class OperationStatus { Intent, Prepared, Committed, NotCommitted, Unknown, Abandoned };
struct CommitRequest {
    DraftHandle draft;
    std::uint64_t generation = 0;
    std::string operation_id;
    std::string description;
};
// One synchronous request that is running now, as service.activity lists it.
struct ServiceActivity {
    std::string method;
    std::string project;      // The project handle, for a request that gives one.
    std::string path;         // The project folder, for project.open.
    std::string operation_id; // For draft.commit.
    std::uint64_t seconds = 0; // Since the request started.
    std::string phase;
    std::size_t completed = 0;
    std::optional<std::size_t> total;
};

// The outcome of moving a journal file that did not load out of the journal.
struct JournalQuarantine {
    std::string file;     // As journal_problems gave it.
    std::string moved_to; // Relative to the project folder.
    bool mutation_frozen = false;
    std::vector<std::string> warnings;
    std::vector<JournalProblem> journal_problems; // The problems still listed.
};
struct CommitResult {
    std::string operation_id;
    OperationStatus status = OperationStatus::Unknown;
    std::optional<SnapshotInfo> snapshot;
    std::string receipt_id, before_digest, after_digest;
    std::vector<StableId> changed_ids;
    bool expired = false;
    std::string message;
    std::size_t changed_count = 0;
    std::string changed_digest;
};
struct ReceiptInfo {
    std::string id, before_digest, after_digest;
    std::vector<StableId> changed_ids;
    std::size_t changed_count = 0;
    std::string changed_digest;
};
struct ReceiptPage {
    std::size_t total = 0, offset = 0;
    std::vector<ReceiptInfo> entries;
    std::optional<std::size_t> next_offset;
};

// Keep borrowed project, image, and cache references within this context's lifetime.
// Listing/query capabilities are prepared on first access under the retained context lock.
class ServiceRead {
public:
    ~ServiceRead();
    ServiceRead(ServiceRead&&) noexcept;
    ServiceRead& operator=(ServiceRead&&) noexcept;
    ServiceRead(const ServiceRead&) = delete;
    ServiceRead& operator=(const ServiceRead&) = delete;
    const Project& project() const;
    const PeImage* image() const;
    Listing& listing();
    const ProjectQueries& queries() const;
    std::uint64_t generation() const;
private:
    struct State;
    explicit ServiceRead(std::unique_ptr<State> state);
    std::unique_ptr<State> state_;
    friend class MappingService;
};

class ServiceScanResult;
class ServiceInput {
public:
    const ProjectSnapshot& snapshot() const;
    std::shared_ptr<const PeImage> image() const;
    SnapshotInfo info() const;
    std::filesystem::path output_path(const std::filesystem::path& path) const;
    std::filesystem::path object_path(const std::filesystem::path& path) const;
    std::filesystem::path job_state_directory() const;
    ServiceScanResult scan(const ScanScope& scope, const NativeTaskControl* control = nullptr) const;
private:
    struct State;
    explicit ServiceInput(std::shared_ptr<const State> state);
    std::shared_ptr<const State> state_;
    friend class MappingService;
    friend class ServiceScanResult;
};
class ServiceScanResult {
public:
    const ServiceInput& input() const;
    const Project& proposed() const;
    const ScanScope& scope() const;
    const ScanSummary& summary() const;
private:
    struct State;
    explicit ServiceScanResult(std::shared_ptr<const State> state);
    std::shared_ptr<const State> state_;
    friend class ServiceInput;
    friend class MappingService;
};
struct DraftScanResult {
    DraftInfo draft;
    ScanSummary scan;
    OperationResult operation;
};

class MappingService {
public:
    explicit MappingService(ServiceRoots roots, ServiceLimits limits = {}, ServiceCheckpoint checkpoint = {});
    ~MappingService();
    MappingService(const MappingService&) = delete;
    MappingService& operator=(const MappingService&) = delete;

    ProjectInfo open_project(const std::filesystem::path& path,
                             const std::optional<std::filesystem::path>& image = std::nullopt);
    ProjectInfo create_project(const std::filesystem::path& path, const std::filesystem::path& image,
                               const ServiceCreateOptions& options = {});
    ProjectInfo attach_image(ProjectHandle project, const std::filesystem::path& image);
    SnapshotInfo pin(ProjectHandle project);
    SnapshotInfo refresh(ProjectHandle project);
    void close_project(ProjectHandle project);
    void close_snapshot(SnapshotHandle snapshot);
    ViewHandle open_view(SnapshotHandle snapshot);
    void close_view(ViewHandle view);
    ServiceRead read(ViewHandle view);
    ServiceRead read(DraftHandle draft, std::uint64_t generation);
    ProjectSnapshot get_saved_snapshot(SnapshotHandle snapshot) const;
    std::shared_ptr<const PeImage> get_image(SnapshotHandle snapshot) const;
    ServiceInput capture_input(SnapshotHandle snapshot) const;
    ServiceInput capture_input(ProjectHandle project) const;
    std::filesystem::path output_path(const std::filesystem::path& path) const;
    std::filesystem::path object_path(const std::filesystem::path& path) const;

    SwitchStoragePreview preview_switch_storage(ViewHandle view, std::string_view owner_id,
        std::string_view proposed_detail, std::span<const Operation> prerequisites = {},
        const NativeTaskControl* control = nullptr);
    SwitchStoragePreview preview_switch_storage(DraftHandle draft, std::uint64_t generation,
        std::string_view owner_id, std::string_view proposed_detail,
        std::span<const Operation> prerequisites = {}, const NativeTaskControl* control = nullptr);

    SwitchStorageReproofPreview preview_switch_storage_reproof(ViewHandle view,
        std::span<const SwitchStorageReproofSelection> roots, std::span<const Operation> prerequisites = {},
        const NativeTaskControl* control = nullptr);
    SwitchStorageReproofPreview preview_switch_storage_reproof(DraftHandle draft, std::uint64_t generation,
        std::span<const SwitchStorageReproofSelection> roots, std::span<const Operation> prerequisites = {},
        const NativeTaskControl* control = nullptr);

    DataViewPreview preview_data_view(ViewHandle view, std::string_view owner_id,
        std::string_view proposed_detail, const NativeTaskControl* control = nullptr);
    DataViewPreview preview_data_view(DraftHandle draft, std::uint64_t generation,
        std::string_view owner_id, std::string_view proposed_detail, const NativeTaskControl* control = nullptr);

    FunctionProposalInfo discover(ViewHandle view, Rva entry, DiscoveryLimits limits = {},
                                  const NativeTaskControl* control = nullptr);
    FunctionProposalInfo discover(DraftHandle draft, std::uint64_t generation, Rva entry,
                                  DiscoveryLimits limits = {}, const NativeTaskControl* control = nullptr);
    ServiceLimits function_limits() const;
    // The synchronous requests running now: project.open, project.attach and draft.commit, oldest first. It takes no
    // project lock, so it answers while those requests run or wait.
    std::vector<ServiceActivity> activity() const;
    FunctionProposalInfo function_info(FunctionProposalHandle proposal) const;
    FunctionEvidencePage function_results(FunctionProposalHandle proposal, FunctionCollection collection,
                                         PageRequest page = {}) const;
    CatalogPage<FunctionProposalInfo> function_list(ProjectHandle project, PageRequest page = {}) const;
    void close_function(FunctionProposalHandle proposal);
    DraftPromotionResult promote_function(DraftHandle draft, std::uint64_t generation,
                                          FunctionProposalHandle proposal, const FunctionReview& review,
                                          std::string description, const NativeTaskControl* control = nullptr,
                                          std::function<void(const DraftPromotionResult&)> result_check = {});

    // A names list from an import root, planned against the draft. Changes nothing.
    CreateModulesPreview plan_modules_from_objects(DraftHandle, std::uint64_t generation,
        const std::filesystem::path& objects_folder, std::span<const std::string> objects = {}, PageRequest page = {},
        const NativeTaskControl* = nullptr) const;
    CreateModulesApplyResult create_modules(DraftHandle, std::uint64_t generation, std::string_view digest,
        std::string description, const NativeTaskControl* = nullptr,
        std::optional<std::span<const StableId>> ticked = std::nullopt);
    CreateModulesApplyResult move_symbol_owner(DraftHandle,std::uint64_t generation,std::string_view digest,
        std::string_view object,std::string_view symbol,std::string description,const NativeTaskControl* = nullptr,
        bool preview = false);
    // With locate, also the functions of your objects that no name in the mapping pairs, found by their code.
    CreateModulesPreview name_proposals(DraftHandle, std::uint64_t generation,
        const std::filesystem::path& objects_folder, PageRequest page = {}, const NativeTaskControl* = nullptr, bool locate = false) const;
    CreateModulesApplyResult apply_names(DraftHandle, std::uint64_t generation, std::string_view digest,
        std::span<const std::size_t> ticked, std::string description, const NativeTaskControl* = nullptr);
    NamesListPreview preview_names_list(DraftHandle draft, std::uint64_t generation, const std::filesystem::path& path,
                                        NamesListRows rows = NamesListRows::Skipped, PageRequest page = {},
                                        const NativeTaskControl* control = nullptr,
                                        std::span<const std::size_t> replace_lines = {},
                                        std::size_t selected_name_bytes = std::numeric_limits<std::size_t>::max()) const;
    // Applies the names list as one undoable group when its plan still has expected_digest. However many
    // rows it adds, it is one group: the per-group operation cap does not apply. A plan that needs
    // confirmation applies only with confirm_uncalled_functions, which the user's own command sets.
    // Existing names are left alone unless replace_lines matches the explicit selection in the preview.
    DraftApplyResult apply_names_list(DraftHandle draft, std::uint64_t generation, const std::filesystem::path& path,
                                      std::string_view expected_digest, std::string description,
                                      bool confirm_uncalled_functions = false, const NativeTaskControl* control = nullptr,
                                      std::span<const std::size_t> replace_lines = {});

    DraftInfo begin_draft(SnapshotHandle snapshot);
    DraftInfo begin_reversal(ProjectHandle project, std::string_view receipt_id, std::string description);
    DraftScanResult apply_scan(DraftHandle draft, std::uint64_t generation,
                                const ServiceScanResult& result, std::string description);
    DraftInfo draft_info(DraftHandle draft) const;
    DraftApplyResult apply(DraftHandle draft, std::uint64_t generation,
                           std::span<const Operation> operations, std::string description,
                           const NativeTaskControl* control = nullptr);
    DraftSeedResult apply_seed_imports(DraftHandle draft, std::uint64_t generation, std::string description);
    DraftDefineResult apply_definition(DraftHandle draft, std::uint64_t generation,
                                       const DefineDescriptor& definition, std::string description);
    DraftPreview preview(DraftHandle draft, std::uint64_t generation, std::string description) const;
    std::vector<Diagnostic> check(DraftHandle draft, std::uint64_t generation,
                                  std::string_view module_id = {}) const;
    DraftInfo undo(DraftHandle draft, std::uint64_t generation);
    DraftInfo redo(DraftHandle draft, std::uint64_t generation);
    void discard(DraftHandle draft, std::uint64_t generation);
    RebaseResult rebase(DraftHandle draft, std::uint64_t generation, const NativeTaskControl* control = nullptr);
    // A confirmed commit consumes its unchanged request draft; later edits are kept.
    CommitResult commit(ProjectHandle project, const CommitRequest& request, const NativeTaskControl* control = nullptr);
    CommitResult operation_status(ProjectHandle project, std::string_view operation_id) const;
    CatalogPage<StableId> operation_ids(ProjectHandle project, std::string_view operation_id, PageRequest page = {}) const;
    CommitResult reconcile(ProjectHandle project, std::string_view operation_id);
    CommitResult abandon_unknown(ProjectHandle project, std::string_view operation_id);
    // Moves one journal file that journal_problems lists into .local/diffzilla/service/operations/unreadable/, so the
    // project accepts changes again. `file` is the file as journal_problems gives it, its file name alone, or the
    // operation ID it is saved under. Any other value is refused, and so is a request while an interrupted save is
    // pending. The file is never deleted.
    JournalQuarantine quarantine_journal_file(ProjectHandle project, std::string_view file);
    ProjectChanges receipt(ProjectHandle project, std::string_view receipt_id) const;
    ReceiptPage history(ProjectHandle project, PageRequest page = {}, bool compact = false) const;

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace diffzilla
