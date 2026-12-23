#pragma once
#include "name_review.hpp"
#include "diffzilla/diff_object_settings.hpp"

#include "diffzilla/listing.hpp"
#include "diffzilla/scan.hpp"
#include "diffzilla/query.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/library_modules.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/replicated.hpp"
#include <stop_token>

#include <QMainWindow>
#include <QObject>
#include <QList>
#include <QStringList>
#include <QThread>
#include <QTimer>

#include <atomic>
#include <functional>
#include <exception>
#include <memory>
#include <source_location>

namespace diffzilla::diff { struct NameProposalPlan; struct ReplicaDiscovery; class WeakRepair;
struct ReplicatedMembership;
class ReplicatedPolicyReview;
class ReplicatedReadoption;
class WeakDeclarationRepair;
class WeakRemoval;
class OrdinaryRepair;
class OwnershipRangeReview;
class CreateModulePlan;
class ImageInputSnapshot;
} // namespace diffzilla::diff
namespace diffzilla { struct NamesListPlan; }

namespace diffzilla::gui {

struct MetadataWatchTiming;
struct MetadataDeliveryTiming {
    std::uint64_t gui_turns = 0;
    double publish_ms = 0, max_turn_ms = 0, span_ms = 0;
};

struct RequestTiming {
    std::uint64_t sequence = 0;
    QString operation;
    QString outcome;
    QString native_outcome;
    std::int64_t native_started_ns = 0, native_finished_ns = 0;
    // Worker::index attempts/time within this native operation; tracing only.
    std::uint64_t revision_preparations = 0;
    double revision_preparation_ms = 0;
    // Worker::index phases: Listing reset, identity maps/boundaries, catalogs; tracing only.
    double preparation_listing_ms = 0, preparation_indexes_ms = 0, preparation_catalog_ms = 0;
    // Time the worker waited for the concurrently prepared Listing after its own phases.
    double preparation_listing_wait_ms = 0;
    // Contiguous draft materializations for legacy consumers; tracing only.
    std::uint64_t flat_materializations = 0;
    // In-place catalog relabelling of name-only revisions; tracing only.
    std::uint64_t catalog_refreshes = 0, catalog_refreshed_records = 0;
    // Information preparation attempts, catalog rows populated and history labels collected; tracing only.
    std::uint64_t info_snapshots_prepared = 0, info_catalog_records = 0, info_history_labels = 0;
    SnapshotRefreshStats snapshot_refresh;
    std::uint64_t metadata_hint_paths_visited = 0;
    MetadataDeliveryTiming metadata_delivery;
    std::shared_ptr<const MetadataWatchTiming> metadata_watch;
    double queue_ms = 0, operation_ms = 0, info_ms = 0;
    double delivery_queue_ms = 0, delivery_ms = 0;
};

struct CatalogEntry {
    StableId id;
    QString name;
    QString owner;
    QString kind;
    std::optional<Rva> rva;
    QString raw_name;
    StableId module_id;
    QString signature;
    bool function = false;
    bool ownerless = false;
    // What this entry is, where a list needs to say. Empty elsewhere.
    QString note;
};
struct ViewOwner {
    StableId id, module_id;
    QString name, raw_name, module, section;
    Rva start;
    std::uint64_t size = 0;
    SectionKind kind = SectionKind::Data;
};
struct ViewRow {
    Rva start;
    std::uint64_t end = 0;
    QString bytes;
    QString text;
    // What the file's tables say these bytes are, shown in place of text when there is one.
    QString preview;
    QString labels;
    QString ownership;
    QString details;
    std::vector<StableId> owners;
    std::vector<StableId> symbols;
    std::vector<StableId> references;
    std::vector<CatalogEntry> anchors;
    std::vector<std::pair<unsigned, unsigned>> fields;
    std::optional<Rva> instruction_target;
    ListingRowKind kind = ListingRowKind::Metadata;
    ListingBacking backing = ListingBacking::NoImage;
    bool conflict = false;
    QString kind_notes;
    QString references_summary;
    std::vector<StableId> module_ids;
    std::vector<CatalogEntry> reference_choices;
    QString raw_references_summary;
    std::vector<ViewOwner> owner_records;
    std::optional<std::uint32_t> file_offset;
    std::size_t owner_count = 0;
    bool relocation_field = false;
    bool tentative = false;
    bool analysis_stopped = false;
    // Set by the listing when it folds a run of padding instructions into this one row.
    std::size_t filler_rows = 0;
    // One saved state per entry of `fields`, so a mark can say what it means.
    std::vector<ReferenceState> field_states;
};
struct ViewPage {
    std::vector<ViewRow> rows;
    Rva requested;
    std::optional<Rva> previous;
    std::optional<Rva> next;
    bool pending = false;
};
struct ViewChunk {
    std::uint64_t request_id = 0;
    std::uint64_t generation = 0;
    Rva edge;
    bool before = false;
    ViewPage page;
    QString problem;
};
struct ModuleSummary {
    StableId id;
    QString name;
    QString object_path;
    std::size_t contributions = 0;
    std::uint64_t bytes = 0;
    std::optional<Rva> start;
    QString library; // "ARCHIVE.LIB: member" for a library module, otherwise empty.
    // The module's units the mapping lists, each with its object path. A module without any has none here.
    std::vector<std::pair<StableId, QString>> units;
};
struct SectionSummary {
    StableId id;
    QString name;
    Rva start;
    std::uint64_t end = 0;
};
enum class DiffTargetSource { Applied, Saved, Package };
struct BuildUnitCapture {
    std::uint64_t generation = 0, epoch = 0;
    std::optional<ComparisonUnit> unit;
    QString problem;
};
struct DiffUnitCapture {
    DiffTargetSource source = DiffTargetSource::Applied;
    std::uint64_t generation = 0, epoch = 0;
    ProjectReadView revision;
    std::shared_ptr<const PeImage> image;
    std::optional<ComparisonUnit> unit;
    QString problem;
};
// Whole-project read capability for image mode; no compiler-output IO or editor materialization.
struct ImageContextCapture {
    DiffTargetSource source = DiffTargetSource::Applied;
    std::uint64_t generation = 0, epoch = 0;
    ProjectReadView revision;
    std::shared_ptr<const PeImage> image;
    // An applied revision with unsaved changes: the saved snapshot it edits.
    std::optional<ProjectSnapshot> draft_base;
    QString problem;
};
enum class ImageReviewKind { RenameSymbol, PairSymbol, MoveAllocation, NameAddress };
struct ImageReviewEdit {
    ImageReviewKind kind = ImageReviewKind::RenameSymbol;
    StableId symbol, unit, module;
    std::string rebuilt_name;
    std::optional<Rva> address;
    SymbolKind symbol_kind = SymbolKind::Function;
    SymbolBinding binding = SymbolBinding::External;
    QString input_path, input_member;
    NameReviewMembers archive_members;
    bool allow_unchecked_rename = false;
    // RenameSymbol from Pair and rename original: the pairs saved for symbol in unit go in the same step.
    bool replace_pairs = false;
};
struct DiffTargetCapture {
    DiffTargetSource source = DiffTargetSource::Applied;
    std::uint64_t generation = 0, epoch = 0;
    ProjectReadView revision;
    std::shared_ptr<const diff::SymbolInput> input;
    std::shared_ptr<const diff::ReplicaDiscovery> replicas;
    // The recorded replicated group the selected symbol is a copy of, or one of a copy's roles.
    std::shared_ptr<const diff::ReplicatedMembership> replicated;
    std::shared_ptr<const PeImage> image; // retained verified image; never copied for mask coordinates
    std::optional<ProjectSymbol> symbol;
    QString problem;
    // The mapping has no symbol for this selection, which is a fact about the project and not a failure.
    bool not_mapped = false;
    std::string toolchain; // With not_mapped, which leaves no revision to ask.
    std::string compiler_patch_set_sha256;
    enum class ProblemKind { Other, ReplicatedUnavailable };
    ProblemKind problem_kind = ProblemKind::Other;
};

struct SessionInfo {
    DiffConfiguration diff_configuration;
    DiffConfiguration local_settings_configuration;
    QString name;
    QString root;
    QString digest;
    QString mapping_digest;
    QString image_path;
    QString undo_label;
    QString redo_label;
    QString save_problem;
    QString conversion_problem;
    QString external_digest;
    QString external_problem;
    bool stale = false;
    bool local_stale = false;
    bool replacing_bad_local = false;
    QString local_problem;
    std::uint64_t generation = 0;
    std::uint32_t image_base = 0;
    std::uint32_t image_size = 0;
    bool loaded = false;
    bool dirty = false;
    bool can_undo = false;
    bool can_redo = false;
    bool has_image = false;
    // Qt value copies share immutable catalog storage; mutable copies detach.
    QList<CatalogEntry> modules;
    std::size_t symbol_count = 0;
    std::size_t contribution_count = 0;
    std::size_t reference_count = 0;
    QString image_filename;
    std::optional<Rva> first_address;
    QString image_sha256;
    QList<ModuleSummary> module_summaries;
    QList<SectionSummary> sections;
    std::shared_ptr<const ResolvedObjectSettings> object_settings;
    QString settings_problem;
};
struct ReferenceInfo {
    std::uint64_t request_id = 0, generation = 0;
    bool presentation_ready = true;
    ProjectReference reference;
    QString owner;
    QString target_name;
    QString problem;
    std::optional<Rva> anchor;
    std::optional<Rva> intended;
    std::optional<Rva> image_target;
    std::optional<std::uint32_t> absolute_anchor, absolute_intended, absolute_image_target;
    QString source_label;
    QString provenance_label;
    QString full_signature;
    QString raw_target_name;
    QString alias_name; // The library alias that the relocation records.
};
struct RebindPreview {
    StableId reference_id;
    StableId target_id;
    QString target_name;
    QString problem;
    std::optional<ProjectReference> rebound;
    std::optional<TargetValue> anchor;
    std::optional<TargetValue> intended;
};
struct DiagnosticEntry {
    Diagnostic diagnostic;
    std::optional<Rva> rva;
};
struct CheckStatus {
    std::uint64_t request_id = 0, generation = 0;
    bool pending = false, cancel_requested = false;
    QString problem;
};
// Exports run off the interactive worker over the captured saved snapshot.
struct ExportActivity {
    bool pending = false, cancel_requested = false;
};

enum class ReferenceSubjectKind { Address, Symbol, Contribution };
struct ReferenceSubject {
    ReferenceSubjectKind kind = ReferenceSubjectKind::Address;
    StableId id;
    Rva address;
    bool operator==(const ReferenceSubject&) const = default;
};
enum class ReferenceMatch { Bound, Resolved, Owned, Touching };
struct ReferenceQueryRequest {
    ReferenceSubject subject;
    ReferenceMatch match = ReferenceMatch::Resolved;
    QString search;
    std::optional<ReferenceState> state;
};
struct ReferenceRow {
    ProjectReference reference;
    QString source_name, raw_source_name, module, target_name, raw_target_name, alias_name;
    std::optional<std::int64_t> source_offset;
    std::optional<Rva> anchor, intended;
    std::optional<std::uint32_t> absolute_anchor, absolute_intended;
    bool target_overflow = false;
    bool target_outside_image = false;
    bool source_ownership_problem = false;
    QString problem;
    bool possible_pointer = false;
};
struct CandidateQueryWork {
    std::size_t references_examined = 0, words_examined = 0, identity_records_examined = 0;
};
struct ReferenceQueryPage {
    CandidateQueryWork candidate_work;
    std::uint64_t request_id = 0, generation = 0;
    std::size_t offset = 0, total = 0;
    std::vector<ReferenceRow> rows;
    QString subject_name, raw_subject_name;
    std::optional<Rva> subject_address;
    std::optional<std::size_t> selected_index;
    bool selection_missing = false;
    bool pending = false;
    QString problem;
};
struct GapEntry {
    StableId section_id;
    QString section;
    Rva start;
    std::uint64_t end = 0;
    bool conflict = false;
    QString detail;
    // Calculated alignment fill, which the Gaps dock can hide.
    bool fill = false;
};
struct GapPage {
    std::uint64_t generation = 0;
    std::vector<GapEntry> rows;
    std::size_t total = 0, fill_total = 0;
    bool pending = false;
    QString problem;
};
struct SweepResult {
    std::uint64_t request_id = 0, generation = 0;
    Rva start;
    std::uint64_t end = 0;
    std::size_t instructions = 0;
    SweepEnd reason = SweepEnd::Boundary;
    QString summary;
    bool pending = false;
    QString problem;
};
struct DiscoveryResult {
    std::uint64_t request_id = 0, generation = 0;
    Rva start;
    FunctionProposal proposal;
    QString summary, problem;
    bool pending = false;
};
// A module, an allocation or an address range to analyze.
struct ScanRequest {
    StableId module_id;
    StableId contribution_id;
    std::optional<Rva> begin;
    std::uint64_t end = 0;
};
struct ScanResult {
    std::uint64_t generation = 0;
    ScanSummary summary;
    QString label, text;
    QStringList notes;
    bool pending = false;
    QString problem;
};
// What one module produced in an export package.
struct ExportUnitRow {
    StableId module_id;
    // detail_tip lists every pointer warning when there are two; otherwise the tooltip is detail.
    QString name, status, object, detail, detail_tip;
    std::size_t errors = 0, warnings = 0;
};
struct ExportResult {
    std::uint64_t generation = 0;
    QString export_id, directory, scope, problem;
    std::vector<ExportUnitRow> units;
    QStringList notes;
    std::size_t exported = 0, blocked = 0, empty = 0;
};
// The undecided proposals a dock shows, narrowed by module and by text.
struct CandidateQuery {
    StableId module_id;
    QString search;
};
// One allocation and the symbol that names it, created together.
struct Definition {
    StableId module_id, section_id;
    Rva start;
    std::uint64_t end = 0;
    SectionKind storage = SectionKind::Code;
    QString name;
    SymbolBinding binding = SymbolBinding::External;
    SymbolKind kind = SymbolKind::Function;
    std::optional<std::uint64_t> size;
    bool deliberate = false;
    std::optional<FunctionProposal> proposal;
    bool review_uncertainty = false;
    std::vector<Rva> detached_roots;
    std::uint64_t proposal_generation = 0;
    std::optional<ImageContextCapture> image_review; // Also fences an explicitly manual image-origin definition.
};
// A symbol's editable fields, as the inspector presents them.
struct SymbolEdit {
    StableId symbol_id;
    QString name, display_name;
    StableId contribution_id;
    std::optional<Rva> rva;
    SymbolBinding binding = SymbolBinding::External;
    SymbolKind kind = SymbolKind::Data;
    std::optional<std::uint64_t> size;
    StableId type_id;
    std::optional<std::uint32_t> absolute_value;
};
struct SymbolView {
    std::uint64_t request_id = 0, generation = 0;
    std::optional<Rva> cursor;
    std::vector<CatalogEntry> candidates;
    std::optional<ProjectSymbol> symbol;
    QString name, raw_name, signature, module, type_name;
    std::optional<ViewOwner> owner;
    std::vector<ViewOwner> owners;
    // Immutable revision presentation, shared by value across inspection replies.
    QList<CatalogEntry> types;
    std::size_t bound_references = 0, foreign_references = 0;
    // Recorded generated-symbol roles (plan 6.12): this symbol's role and owner,
    // and the generated symbols it owns, which nest under it in the inspector.
    QString generated_role;
    // Where the symbol came from, in words.
    QString provenance;
    std::optional<CatalogEntry> generated_owner;
    QList<QPair<QString, CatalogEntry>> generated; // role, symbol
    std::size_t generated_total = 0;
    // The largest size the symbol can take: up to its allocation's end once the allocation
    // grows over the safe bytes after it. Unset without an address or an allocation.
    std::optional<std::uint64_t> size_limit;
    // What stops the allocation from growing further.
    QString size_blocker, size_blocker_name;
    std::optional<Rva> size_blocker_rva;
    // Unidentified claims before the size limit that growth takes whole and removes, by address.
    struct SizeClaim {
        QString text; // "c1 at VA [0x402014, 0x402018)"
        std::uint64_t start = 0, end = 0;
    };
    QList<SizeClaim> size_claims;
    // Naming the symbol as a narrow or a wide string literal from its original bytes.
    struct LiteralChoice {
        QString name, refusal;
        bool text = false;      // The bytes are printable text with one terminator at the end.
        bool available = false; // The rename can be applied.
    };
    LiteralChoice narrow_literal, wide_literal;
    bool pending = false;
    QString problem;
    bool presentation_ready = true;
};
// An allocation's editable fields, as the inspector presents them.
struct ContributionEdit {
    StableId contribution_id;
    StableId module_id;
    StableId section_id;
    SectionKind kind = SectionKind::Data;
    std::optional<std::uint32_t> alignment;
    bool comdat = false;
    bool common = false;
    Rva start;
    std::uint64_t end = 0;
    bool deliberate = false;
};
// The symbol under the cursor, inside a record that can hold many of them.
struct ContributionHere {
    CatalogEntry symbol;
    Rva start;
    std::uint64_t end = 0;
    std::size_t position = 0, incoming = 0, outgoing = 0;
};
// What the file says about addresses no contribution owns. The name is empty when it says nothing.
struct ExplainedGap {
    QString name, context;
};
ExplainedGap explained_gap(const QString& row_text);

struct ContributionView {
    std::uint64_t request_id = 0, generation = 0;
    Rva cursor;
    // The listing's text for an address nothing owns, which may say what the bytes are.
    QString gap_text;
    std::vector<ViewOwner> owners;
    std::size_t owner_offset = 0, owner_total = 0;
    std::optional<Contribution> contribution;
    QString name, raw_name, module, section, provenance;
    std::uint64_t end = 0, file_backed_bytes = 0, virtual_bytes = 0, unbacked_bytes = 0;
    bool has_image = false;
    std::optional<std::uint32_t> file_offset;
    std::uint64_t outside_image_bytes = 0;
    std::size_t overlap_count = 0;
    ListingReferenceCounts incoming_states, outgoing_states, touching_states;
    std::size_t incoming_count = 0, outgoing_count = 0, touching_count = 0;
    std::vector<CatalogEntry> symbols;
    std::size_t symbol_offset = 0, symbol_total = 0;
    std::optional<ContributionHere> here;
    std::optional<ViewOwner> next;
    bool mergeable = false;
    bool pending = false;
    QString problem;
    // Completed command replies contain only cursor/identity, contribution, end and merge hints.
    bool presentation_ready = true;
};

struct SymbolCatalogPage {
    std::uint64_t request_id = 0, generation = 0;
    std::size_t offset = 0, total = 0;
    bool pending = false;
    QString problem;
    std::vector<CatalogEntry> rows;
};

struct FoldView {
    std::string family;
    FoldQuery query;
    CatalogPage<FoldRecord> page;
    std::optional<FoldVerification> verification;
    QString details, problem;
};
class LatestTaskRunner;
// Asks for the page of a contribution's symbols that has the cursor's symbol on it.
inline constexpr std::size_t contribution_page_of_cursor = static_cast<std::size_t>(-1);
class Session final : public QObject {
    Q_OBJECT
public:
    explicit Session(QObject* parent = nullptr);
    ~Session() override;
    // Independent read channel: never replaces the mapper's inspector state.
    void read_diff_target(StableId selector, StableId module, std::function<void(DiffTargetCapture)> receive,
        bool exact_id = false, DiffTargetSource source = DiffTargetSource::Applied, StableId comparison_unit = {}, bool exact_unit = false);
    // GUI-thread cancellation for the independent latest-only diff read channel.
    void cancel_diff_target();
    // Cancel reads and asynchronously release their worker-owned input caches.
    void release_diff_target();
    // Independent metadata request: each caller fences its own image-analysis worker.
    void read_image_context(std::function<void(ImageContextCapture)> receive,
                            DiffTargetSource source = DiffTargetSource::Applied);
    std::uint64_t revision_epoch() const noexcept { return epoch_; }
    // Independent unit metadata capability; no symbol, image IO or build approval.
    void read_diff_unit(StableId selector, std::function<void(DiffUnitCapture)> receive,
                       DiffTargetSource source = DiffTargetSource::Applied, bool exact_id = false);
    // Separate channel for a stored-decision review; never cancels unit comparison.
    void read_weak_decision_unit(StableId selector, std::function<void(DiffUnitCapture)> receive, bool exact_id = false);
    void read_weak_declaration_unit(StableId selector, std::function<void(DiffUnitCapture)> receive, bool exact_id = false);
    void apply_weak_declaration_repair(diff::WeakDeclarationRepair review, diff::Object object,
        std::uint64_t expected_generation, std::uint64_t expected_epoch);
    void apply_weak_removal(diff::WeakRemoval review, std::uint64_t expected_generation, std::uint64_t expected_epoch);
    struct NamesApplyResult {
        bool applied = false;
        QStringList refused;
        QString error;
    };
    void apply_names(std::shared_ptr<const diff::NameProposalPlan>, std::vector<std::size_t> ticked,
        std::uint64_t generation, std::uint64_t epoch, std::function<void(NamesApplyResult)> done = {});
    void preview_names_list(const QString &, std::function<void(std::shared_ptr<NamesListPlan>, QString)>);
    void import_names_list(const QString& path, std::string review_digest, std::vector<std::size_t> replacements,
                           std::uint64_t generation, std::uint64_t epoch);
    void apply_created_modules(diff::CreateModulePlan, std::vector<StableId> ticked,
                               std::uint64_t generation, std::uint64_t epoch, std::function<void(QString)>);
    void move_symbol_owner(diff::ImageInputSnapshot, std::string object, StableId symbol,
                           std::uint64_t generation, std::uint64_t epoch);
    void apply_ordinary_repair(diff::OrdinaryRepair review, std::uint64_t expected_generation, std::uint64_t expected_epoch);
    // Records a reviewed policy for one replicated group as one undo step; Save stays a separate action.
    void adopt_replicated_policy(const diff::ReplicatedPolicyReview& review, ReplicatedPolicyAcknowledgements acknowledgements,
        std::uint64_t expected_generation, std::uint64_t expected_epoch);
    void withdraw_replicated_policy(StableId group, std::uint64_t expected_generation, std::uint64_t expected_epoch);
    // Rewrites the fingerprints of every recorded policy that is current under generation 1 as one undo step; stale
    // ones are refused and left as they are. Refused when there is nothing to refresh.
    void refresh_replicated_policies(std::uint64_t expected_generation, std::uint64_t expected_epoch);
    // Re-adopts every stale recorded policy whose review passes again, as one undo step: the plan the person
    // confirmed. A plan made on another revision is made again on the current draft and refused unless its text
    // reads the same, so the edit is what the preview showed.
    void readopt_replicated_policies(std::shared_ptr<const diff::ReplicatedReadoption> previewed,
                                     std::uint64_t expected_generation, std::uint64_t expected_epoch);
    // Independent project metadata read; requires no original image or symbol.
    // The returned unit is context for review, never execution authority.
    // A newer read on the same channel drops the older one's reply. Each caller passes its own channel;
    // without one, the read is never dropped.
    using BuildUnitChannel = std::shared_ptr<std::atomic_uint64_t>;
    void read_build_unit(StableId selector, std::function<void(BuildUnitCapture)> receive, bool exact_id = false,
                         BuildUnitChannel channel = {});
    void update_diff_configuration(DiffConfiguration configuration, std::uint64_t expected_generation);
    // Reviewed image-mode edits always target this exact applied session context.
    // done, when given, gets the worker's refusal, or nothing once the edit is in the mapping.
    void apply_image_review(ImageReviewEdit, ImageContextCapture, std::function<void(QString)> done = {});
    void preview_image_rename(ImageReviewEdit, ImageContextCapture, std::function<void(QString, bool)>);
    void apply_ownership_range(diff::OwnershipRangeReview, ImageContextCapture, bool reviewed_expressions);
    void apply_weak_repair(diff::WeakRepair review, diff::Object object, std::uint64_t expected_generation, std::uint64_t expected_epoch);
    // Adds the references a missing-reference plan made from this exact mapping revision, as one undo step.
    void add_missing_references(std::vector<diffzilla::Operation> operations, std::string label, std::uint64_t expected_generation,
                                std::uint64_t expected_epoch);
    // Opt-in diagnostics. Delivery includes synchronous model updates/signals;
    // the consumer must measure painting separately. No trace I/O on either thread.
    void set_performance_tracing(bool enabled) noexcept { performance_tracing_ = enabled; }
    const SessionInfo& info() const noexcept { return info_; }
    const ViewPage& page() const noexcept { return page_; }
    const ViewChunk& chunk() const noexcept { return chunk_; }
    const std::vector<CatalogEntry>& catalog() const noexcept { return catalog_; }
    const std::vector<CatalogEntry>& targets() const noexcept { return targets_; }
    // How many targets matched the last search; targets() holds at most the first 200.
    std::size_t target_matches() const noexcept { return target_matches_; }
    const std::optional<ReferenceInfo>& reference() const noexcept { return reference_; }
    const RebindPreview& preview() const noexcept { return preview_; }
    const std::vector<DiagnosticEntry>& diagnostics() const noexcept { return diagnostics_; }
    bool busy() const noexcept { return busy_; }
    bool external_check_pending() const noexcept { return external_check_pending_; }
    QThread::Priority external_check_priority() const;
    const CheckStatus& check_status() const noexcept { return check_status_; }
    const ExportActivity& export_status() const noexcept { return export_status_; }
    const ReferenceQueryPage& reference_page() const noexcept { return reference_page_; }
    const ContributionView& contribution_view() const noexcept { return contribution_view_; }
    const SymbolView& symbol_view() const noexcept { return symbol_view_; }
    const DiscoveryResult& discovery_result() const noexcept { return discovery_; }
    const SweepResult& sweep_result() const noexcept { return sweep_; }
    const ScanResult& scan_result() const noexcept { return scan_; }
    const ExportResult& export_result() const noexcept { return export_; }
    const ReferenceQueryPage& candidate_page() const noexcept { return candidate_page_; }
    const GapPage& gaps() const noexcept { return gaps_; }
    const SymbolCatalogPage& symbol_catalog_page() const noexcept { return symbol_catalog_page_; }
    const FoldView& fold_view() const noexcept { return fold_view_; }
    void query_folds(std::string family, FoldQuery query = {}, std::size_t offset = 0);
    void preview_fold(const StableId& group);
    void edit_folds(std::vector<diffzilla::Operation> operations, const QString& label);
    // A page of symbols for a picker. The mapper's own list stays as it is.
    void read_symbol_page(const QString& search, std::function<void(SymbolCatalogPage)> receive);
    void query_symbol_catalog(const QString& search, const StableId& module = {},
                              bool ownerless = false, bool functions = false, std::size_t offset = 0);
    void clear_symbol_catalog();
    void request_gaps();
    void query_references(const ReferenceQueryRequest& query, const StableId& retain_reference = {});
    bool request_reference_page(std::size_t offset);
    void clear_reference_query();
    void inspect_contribution(Rva cursor, const StableId& selected = {},
                              std::size_t owner_offset = 0, std::size_t symbol_offset = 0);
    // Command facts omit owner/symbol pages, backing, overlaps and reference totals.
    void inspect_contribution_commands(Rva cursor, const StableId& selected = {});
    void clear_contribution();
    void inspect_symbol(std::optional<Rva> cursor, const StableId& selected = {});
    // Selection facts for commands; omits inspector lists, types and reference counts.
    void inspect_symbol_commands(std::optional<Rva> cursor, const StableId& selected = {});
    void clear_symbol();
    // Decoding on request is view state: it edits neither the draft nor its history.
    void decode_from(Rva address);
    void clear_decode(Rva address);
    void sweep(Rva start, bool stop_at_transfer);
    void discover_function(Rva start);
    void cancel_discovery();
    void scan(const ScanRequest& request);
    void query_candidates(const CandidateQuery& query, const StableId& retain_reference = {});
    bool request_candidate_page(std::size_t offset);
    void clear_candidates();
    void decide_references(std::vector<StableId> ids, ReferenceState state);
    void delete_reference(const StableId& id);

    void open(const QString& project, const QString& image = {});
    // Detection only compares canonical snapshots; it never replaces the draft.
    void check_external_changes(bool force = true);
    // The caller confirms discarding local state. Failure keeps the current session.
    void reload();
    // Publishes a new project directory, optionally seeds its imports, and opens it.
    void create(const QString& image, const QString& destination, const QString& name, bool seed);
    void seed_imports();
    void create_module(const QString& name, const QString& object_path);
    // A new object path moves the comparison unit that owns the module's layout with it, as one undo step.
    // Without one, the module keeps its path.
    void rename_module(const StableId& id, const QString& name, const std::optional<QString>& object_path = std::nullopt);
    void delete_module(const StableId& id);
    // Records (or replaces) a module's static library from a chosen archive member.
    void set_library_module(const StableId& id, LibraryMemberChoice choice);
    void remove_library_module(const StableId& id);
    void create_contribution(const StableId& module, const StableId& section, Rva start,
                             std::uint64_t end, SectionKind kind, bool deliberate);
    void update_contribution(const ContributionEdit& edit);
    void split_contribution(const StableId& id, Rva at);
    void define(const Definition& definition);
    void create_symbol(const SymbolEdit& edit);
    // A size past the allocation's end grows the allocation over safe bytes in the same undo step,
    // or refuses with the reason.
    void update_symbol(const SymbolEdit& edit);
    // Renames a data symbol to the VC5/VC6 string literal name of its original bytes.
    void name_string_literal(const StableId& id, bool wide);
    void delete_symbol(const StableId& id);
    void merge_contribution(const StableId& id);
    void delete_contribution(const StableId& id);
    // done, when given, gets the check's refusal, or an empty text when the image was attached.
    void attach_image(const QString& path, std::function<void(const QString&)> done = {});
    void navigate(Rva address, bool previous = false);
    void request_chunk(Rva edge, bool before = false);
    void cancel_chunks();
    void search(const QString& query, bool targets = false, const StableId& module = {});
    void clear_search(bool targets = false);
    void inspect_reference(const StableId& id);
    void inspect_reference_commands(const StableId& id);
    bool reference_pending() const noexcept { return reference_pending_; }
    void clear_reference();
    void clear_preview();
    void preview_rebind(const StableId& reference, const StableId& target);
    void rebind(const StableId& reference, const StableId& target);
    void undo();
    void redo();
    void save(const QString& description = QStringLiteral("Save mapping"), bool replace_bad_local = false);
    void check(const StableId& module = {});
    void cancel_check();
    // Stops a running export before publication; published output is never rolled back.
    void cancel_export();
    void export_module(const StableId& module, const QString& directory,
                       const QString& rebuilt = {}, bool save_first = false, ExportOptions options = {});
    // Publishes every module into one package; a module that fails its own gate
    // is reported in the result instead of stopping the others.
    void export_project(const QString& directory, const QString& rebuilt_root = {},
                        bool save_first = false, ExportOptions options = {});
    // Runs on the same worker queue; tests use a gate to exercise UI responsiveness.
    void enqueue(std::function<void()> work);

signals:
    void checkChanged();
    void exportStatusChanged();
    // Opt-in tracing only. Emitted on the worker; use a receiver context for
    // queued GUI delivery. Direct receivers must not access GUI state.
    void requestStarted(qulonglong sequence, const QString& operation);
    void requestMeasured(const diffzilla::gui::RequestTiming& timing);
    // Opt-in worker diagnostics. Direct receivers must not access GUI state.
    void metadataWatchProgress(qulonglong sequence, qulonglong completed, qulonglong total);
    void foldChanged();
    void symbolCatalogChanged();
    void infoChanged();
    void externalChangeChanged();
    void projectOpened();
    void reloaded();
    void pageChanged();
    void chunkChanged();
    void referencePageChanged();
    void contributionChanged();
    void symbolChanged();
    void sweepChanged();
    void discoveryChanged();
    void scanChanged();
    void candidatePageChanged();
    void gapsChanged();
    void catalogChanged();
    void targetsChanged();
    void referenceChanged();
    void previewChanged();
    void diagnosticsChanged();
    void busyChanged(bool busy);
    void errorOccurred(const QString& message);
    // A change applied and has something to say, such as an allocation that grew.
    void noticeOccurred(const QString& message);
    void saved(const QString& receipt);
    void exported(const QString& id, const QString& directory);

private:
    void read_unit_metadata(StableId, std::function<void(DiffUnitCapture)>, DiffTargetSource, bool,
                            std::shared_ptr<std::atomic_uint64_t>);
    struct MetadataRequest;
    struct MetadataMonitor;
    void complete_metadata(const std::shared_ptr<MetadataRequest>& request, std::exception_ptr error, std::int64_t ended_ns);
    struct CheckRequest;
    void capture_check();
    void finish_check(const std::shared_ptr<CheckRequest>& request, std::exception_ptr error, std::int64_t ended_ns);
    struct Worker;
    struct Reply;
    using Operation = std::function<void(Worker&, Reply&)>;
    using Delivery = std::function<void(Reply&)>;
    void deliver_export(Reply& reply);
    void dispatch(Operation operation, Delivery delivery = {}, bool mutation = false,
                  std::shared_ptr<std::atomic_uint64_t> token = {}, std::uint64_t request = 0,
                  std::source_location location = std::source_location::current());
    void deliver_when_idle(std::function<void()> delivery);
    void publish_info(std::shared_ptr<const SessionInfo> info);
    void request_symbol(std::optional<Rva> cursor, const StableId& selected, bool presentation,
                        std::source_location location = std::source_location::current());
    void request_contribution(Rva cursor, const StableId& selected, std::size_t owner_offset,
                              std::size_t symbol_offset, bool presentation,
                              std::source_location location = std::source_location::current());
    void resume_navigation(std::uint64_t request);
    void resume_chunk(std::uint64_t request);
    std::unique_ptr<LatestTaskRunner> diff_runner_;
    std::shared_ptr<std::atomic_uint64_t> diff_unit_request_ = std::make_shared<std::atomic_uint64_t>(0);
    std::shared_ptr<std::atomic_uint64_t> weak_decision_request_ = std::make_shared<std::atomic_uint64_t>(0);
    std::shared_ptr<std::atomic_uint64_t> weak_declaration_request_ = std::make_shared<std::atomic_uint64_t>(0);
    std::shared_ptr<std::atomic_uint64_t> diff_request_ = std::make_shared<std::atomic_uint64_t>(0);
    FoldView fold_view_;
    SymbolCatalogPage symbol_catalog_page_;
    std::shared_ptr<std::atomic_uint64_t> symbol_catalog_request_ = std::make_shared<std::atomic_uint64_t>(0);
    QThread thread_;
    QObject* executor_ = nullptr;
    std::shared_ptr<Worker> worker_;
    std::unique_ptr<LatestTaskRunner> check_runner_;
    struct ExportJob;
    void start_export(std::shared_ptr<ExportJob> job);
    std::unique_ptr<LatestTaskRunner> export_runner_;
    ExportActivity export_status_;
    std::shared_ptr<CheckRequest> check_request_;
    CheckStatus check_status_;
    std::uint64_t next_check_ = 0;
    bool check_capture_pending_ = false, shutting_down_ = false;
    SessionInfo info_;
    ViewPage page_;
    ViewChunk chunk_;
    std::vector<CatalogEntry> catalog_, targets_;
    std::size_t target_matches_ = 0;
    std::optional<ReferenceInfo> reference_;
    bool reference_pending_ = false;
    RebindPreview preview_;
    std::vector<DiagnosticEntry> diagnostics_;
    ReferenceQueryPage reference_page_;
    std::vector<std::size_t> reference_pages_in_flight_;
    ContributionView contribution_view_;
    SymbolView symbol_view_;
    SweepResult sweep_;
    DiscoveryResult discovery_;
    ScanResult scan_;
    ExportResult export_;
    ReferenceQueryPage candidate_page_;
    std::vector<std::size_t> candidate_pages_in_flight_;
    GapPage gaps_;
    std::uint64_t epoch_ = 0;
    bool busy_ = false;
    bool performance_tracing_ = false;
    std::uint64_t trace_sequence_ = 0;
    std::unique_ptr<LatestTaskRunner> metadata_runner_;
    std::shared_ptr<MetadataMonitor> metadata_monitor_;
    std::shared_ptr<std::atomic_uint64_t> metadata_request_ = std::make_shared<std::atomic_uint64_t>(0);
    std::function<void()> deferred_mutation_;
    bool external_check_pending_ = false;
    bool external_check_again_ = false;
    std::shared_ptr<std::atomic_uint64_t> reference_query_request_, contribution_request_, gap_request_;
    std::shared_ptr<std::atomic_uint64_t> candidate_query_request_;
    std::shared_ptr<std::atomic_uint64_t> symbol_request_, sweep_request_;
    std::shared_ptr<std::atomic_uint64_t> discovery_request_ = std::make_shared<std::atomic_uint64_t>(0);
    std::shared_ptr<std::stop_source> discovery_stop_;
    std::shared_ptr<std::atomic_uint64_t> page_request_, search_request_, target_request_, reference_request_, preview_request_, chunk_request_;
    std::shared_ptr<const SessionInfo> published_info_;
};

QString address_text(std::uint64_t value);
std::optional<std::uint64_t> parse_hexadecimal(const QString& value);
std::optional<std::uint64_t> rva_from_va(const QString& value, std::uint32_t image_base);
QString va_text(std::uint64_t rva, std::uint32_t image_base);
QString signed_offset(std::int64_t value);
QString text(std::string_view value);
// At most limit characters of value for a text pane; a shortened text ends by saying how much it leaves out.
QString pane_text(const QString& value, qsizetype limit);
std::string utf8(const QString& value);
std::filesystem::path native_path(const QString& value);
// A path as messages show it: dot parts resolved by name alone and one kind of slash. Files are still read by the path as given.
QString display_path(const QString& value);

} // namespace diffzilla::gui
