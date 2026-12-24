#include "project_data_problem.hpp"
#include "diff_name_proposals.hpp"
#include "name_rename_decisions.hpp"
#include "name_review.hpp"
#include "create_module.hpp"
#include "../diff_ownership_range.hpp"
#include "metadata_watcher.hpp"
#include "session.hpp"
#include "path_probe.hpp"
#include "symbol_names.hpp"
#include "symbol_catalog.hpp"
#include "image_locations.hpp"
#include "latest_task_runner.hpp"
#include "background_check.hpp"
#include "import_io.hpp"
#include "metadata_probe.hpp"

#include "diffzilla/changes.hpp"
#include "diffzilla/diff_object_settings.hpp"
#include "diffzilla/generated_roles.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/export.hpp"
#include "diffzilla/listing.hpp"
#include "diffzilla/allocation.hpp"
#include "diffzilla/literal_names.hpp"
#include "diffzilla/symbol_growth.hpp"
#include "diffzilla/reference.hpp"
#include "diffzilla/relocation_conversion.hpp"
#include "diffzilla/seed.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include "diffzilla/query.hpp"
#include "project_read_access.hpp"
#include "record_edits.hpp"
#include "reference_selection.hpp"
#include "revision_editor.hpp"
#include "diff_image_mode.hpp"
#include "diff_project.hpp"
#include "diff_project_bytes.hpp"
#include "diff_project_weak.hpp"
#include "diff_weak_repair.hpp"
#include "diff_weak_declaration_repair.hpp"
#include "diff_weak_removal.hpp"
#include "diff_ordinary_repair.hpp"
#include "diff_replicas.hpp"
#include "diff_replicated_adoption.hpp"
#include "replicated_group_review.hpp"
#include "portable_path.hpp"
#include "format_constants.hpp"

#include <QDir>
#include <QMetaObject>
#include <QPointer>
#include <QStringList>
#include <QSettings>
#include <QSet>
#include <QTimer>

#include <chrono>
#include <algorithm>
#include <array>
#include <exception>
#include <fstream>
#include <future>
#include <iterator>
#include <limits>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <tuple>
#include <utility>

namespace diffzilla::gui {
QString text(std::string_view value) { return QString::fromUtf8(value.data(), static_cast<qsizetype>(value.size())); }
QString pane_text(const QString& value, qsizetype limit)
{
    if (value.size() <= limit) return value;
    auto cut = value.left(limit);
    // End at a line where one is near, so the last line shown is whole.
    if (const auto line = cut.lastIndexOf(u'\n'); line > limit / 2) cut.truncate(line);
    return cut + QString("\n\n[%1 more characters not shown.]").arg(value.size() - cut.size());
}

ExportResult make_export_result(const diffzilla::ExportSummary& summary, const QString& directory, bool whole)
{
    ExportResult result;
    result.export_id = text(summary.export_id);
    result.directory = directory;
    result.scope = whole ? QStringLiteral("project") : QStringLiteral("module");
    result.exported = summary.exported;
    result.blocked = summary.blocked;
    result.empty = summary.empty;
    for (const auto& note : summary.notes) result.notes.push_back(text(note));
    for (const auto& unit : summary.units) {
        ExportUnitRow row;
        row.module_id = unit.module_id;
        row.name = text(unit.name);
        row.status = unit.status == ExportStatus::Exported ? QStringLiteral("exported")
            : unit.status == ExportStatus::Blocked ? QStringLiteral("blocked") : QStringLiteral("empty");
        row.object = text(unit.object_path);
        row.errors = unit.errors;
        row.warnings = unit.warnings;
        for (const auto& diagnostic : unit.diagnostics) {
            if (diagnostic.severity != Severity::Error) continue;
            row.detail = text(diagnostic.code + ": " + diagnostic.message);
            break;
        }
        // Show warnings about addresses that export as numbers when there is no error.
        if (row.detail.isEmpty()) {
            QStringList pointers;
            for (const auto& diagnostic : unit.diagnostics)
                if (diagnostic.severity == Severity::Warning && (diagnostic.code == "possible-pointers-without-relocation"
                                                                 || diagnostic.code == "data-without-relocation-evidence"
                                                                 || diagnostic.code == "resource-tree-offset"))
                    pointers.push_back(text(diagnostic.code + ": " + diagnostic.message));
            if (!pointers.isEmpty()) row.detail = pointers.front();
            if (pointers.size() > 1) row.detail_tip = pointers.join(QLatin1Char('\n'));
        }
        if (row.detail.isEmpty() && unit.status == ExportStatus::Empty)
            row.detail = QStringLiteral("owns no allocation");
        result.units.push_back(std::move(row));
    }
    return result;
}

std::string utf8(const QString& value) { return value.toUtf8().toStdString(); }
QString display_path(const QString& value) { return value.isEmpty() ? value : QDir::toNativeSeparators(QDir::cleanPath(value)); }
std::filesystem::path native_path(const QString& value)
{
#ifdef _WIN32
    return std::filesystem::path(value.toStdWString());
#else
    return std::filesystem::path(value.toStdString());
#endif
}
QString address_text(std::uint64_t value) { return QStringLiteral("0x%1").arg(value, 8, 16, QLatin1Char('0')); }
std::optional<std::uint64_t> parse_hexadecimal(const QString& value)
{
    auto trimmed = value.trimmed();
    if (trimmed.startsWith("0x", Qt::CaseInsensitive)) trimmed = trimmed.mid(2);
    if (trimmed.isEmpty()) return {};
    for (const auto digit : trimmed) {
        if (!((digit >= u'0' && digit <= u'9') || (digit >= u'a' && digit <= u'f')
            || (digit >= u'A' && digit <= u'F'))) return {};
    }
    bool valid = false;
    const auto parsed = trimmed.toULongLong(&valid, 16);
    return valid ? std::optional<std::uint64_t>{parsed} : std::nullopt;
}
std::optional<std::uint64_t> rva_from_va(const QString& value, std::uint32_t image_base)
{
    const auto parsed = parse_hexadecimal(value);
    if (!parsed || *parsed < image_base) return {};
    return *parsed - image_base;
}
QString va_text(std::uint64_t rva, std::uint32_t image_base)
{
    if (rva > std::numeric_limits<std::uint64_t>::max() - image_base) return QStringLiteral("VA overflow");
    return address_text(rva + image_base);
}
QString signed_offset(std::int64_t value)
{
    const auto magnitude = value < 0 ? std::uint64_t{0} - static_cast<std::uint64_t>(value) : static_cast<std::uint64_t>(value);
    return QString(value < 0 ? " - 0x" : " + 0x") + QString::number(magnitude, 16);
}
namespace {
ProjectSnapshot load_gui_snapshot(const std::filesystem::path& path)
{
    // Another window's saved-root reconciliation can briefly own this lock.
    // Retry only typed admission refusals; never retry writes or other errors.
    using Clock = std::chrono::steady_clock;
    const auto deadline = Clock::now() + std::chrono::milliseconds(150);
    auto delay = std::chrono::milliseconds(5);
    auto* const thread = QThread::currentThread();
    for (;;) {
        if (thread->isInterruptionRequested()) throw TaskCancelled{};
        try {
            auto snapshot = load_project_snapshot(path);
            if (thread->isInterruptionRequested()) throw TaskCancelled{};
            return snapshot;
        }
        catch (const ProjectBusyError&) {
            const auto now = Clock::now();
            if (now >= deadline) throw;
            const auto pause = std::min(delay, std::chrono::ceil<std::chrono::milliseconds>(deadline - now));
            const auto resume = now + pause;
            for (;;) {
                if (thread->isInterruptionRequested()) throw TaskCancelled{};
                const auto left = std::chrono::ceil<std::chrono::milliseconds>(resume - Clock::now());
                if (left.count() <= 0) break;
                QThread::msleep(static_cast<unsigned long>(std::min(left, std::chrono::milliseconds(5)).count()));
            }
            delay = std::min(delay * 2, std::chrono::milliseconds(40));
        }
    }
}
QString path_text(const std::filesystem::path& path)
{
#ifdef _WIN32
    return QString::fromStdWString(path.native());
#else
    return QString::fromStdString(path.native());
#endif
}
QString byte_text(std::span<const std::byte> bytes)
{
    QStringList result;
    for (const auto byte : bytes) result.push_back(QStringLiteral("%1").arg(std::to_integer<unsigned>(byte), 2, 16, QLatin1Char('0')));
    return result.join(QLatin1Char(' '));
}
}

namespace {
// Profiling state only: scoped to the executing request on its worker thread.
thread_local RequestTiming* request_trace = nullptr;
class RequestTraceScope {
public:
    explicit RequestTraceScope(RequestTiming* value) : previous_(std::exchange(request_trace, value)) {}
    ~RequestTraceScope() { request_trace = previous_; }
    RequestTraceScope(const RequestTraceScope&) = delete;
    RequestTraceScope& operator=(const RequestTraceScope&) = delete;
private:
    RequestTiming* previous_;
};
class RevisionPreparationProbe {
public:
    RevisionPreparationProbe() : trace_(request_trace)
    {
        if (trace_) { ++trace_->revision_preparations; started_ = std::chrono::steady_clock::now(); }
    }
    ~RevisionPreparationProbe()
    {
        if (trace_) trace_->revision_preparation_ms += std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - started_).count();
    }
    RevisionPreparationProbe(const RevisionPreparationProbe&) = delete;
    RevisionPreparationProbe& operator=(const RevisionPreparationProbe&) = delete;
private:
    RequestTiming* trace_;
    std::chrono::steady_clock::time_point started_;
};
QString decision_label(ReferenceState state, std::size_t count)
{
    const auto plural = count == 1 ? QStringLiteral("") : QStringLiteral("s");
    if (state == ReferenceState::Accepted) return QStringLiteral("Restore %1 relocation%2").arg(count).arg(plural);
    if (state == ReferenceState::Rejected) return QStringLiteral("Strike out %1 relocation%2").arg(count).arg(plural);
    throw ValidationError("Undecided is no longer a state. Restore the relocation or strike it out.");
}
}

struct Session::Reply {
    FoldView fold_view;
    SymbolCatalogPage symbol_catalog;
    std::shared_ptr<const SessionInfo> info;
    std::uint64_t generation = 0;
    ViewPage page;
    ViewChunk chunk;
    ReferenceQueryPage references_page;
    ScanResult scan;
    ContributionView contribution_view;
    SymbolView symbol_view;
    SweepResult sweep;
    DiscoveryResult discovery;
    GapPage gaps;
    std::vector<CatalogEntry> catalog;
    std::size_t catalog_matches = 0;
    std::optional<ReferenceInfo> reference;
    RebindPreview preview;
    std::vector<DiagnosticEntry> diagnostics;
    QString error, receipt, export_id, export_directory, notice;
    NamesApplyResult names_apply;
    ExportResult export_result;
    std::shared_ptr<Session::ExportJob> export_job;
    bool edited = false;
    bool did_save = false;
    bool opened = false;
};

// A saved-snapshot export prepared on the worker and run by the export runner.
struct Session::ExportJob {
    std::optional<ProjectSnapshot> base;
    std::shared_ptr<const PeImage> image;
    StableId module;
    bool whole = false;
    QString directory, rebuilt;
    ExportOptions options;
    std::uint64_t generation = 0, epoch = 0;
    std::vector<DiagnosticEntry> diagnostics;
    ExportResult result;
};

struct Session::Worker {
    std::unique_ptr<diffzilla::detail::RevisionEditor> editor;
    // Contiguous reader for legacy consumers of the current draft: it aliases the
    // base revision, otherwise one materialization per table-backed revision.
    mutable ProjectReadView flat_source;
    mutable std::shared_ptr<const Project> flat_project;
    std::shared_ptr<const PeImage> image;
    std::unique_ptr<Listing> listing;
    QString image_path, save_problem, conversion_problem;
    QString external_digest, external_problem;
    std::shared_ptr<const std::vector<MetadataHint>> metadata_hints;
    QStringList watch_paths;
    bool stale = false;
    bool local_stale = false;
    std::optional<DiffConfiguration> external_local_configuration;
    std::optional<ProjectCommit> adoption;
    std::optional<ProjectChanges> uncertain;
    std::optional<ListingCursor> cursor;
    std::uint64_t cursor_request = 0, generation = 0;
    // Reference positions come from the Listing's identity index.
    std::unordered_map<StableId, std::size_t> contributions, symbols, modules;
    std::unordered_map<StableId, Rva> module_starts;
    std::vector<diffzilla::ModuleSummary> module_summaries;
    struct FormattedName { QString readable, signature; };
    // `symbol` caches value.kind == "symbol" for the per-row passes.
    struct SearchEntry { CatalogEntry value; QString identity; QString folded; std::size_t origin = 0; bool symbol = false; };
    std::unordered_map<std::string, FormattedName> formatted_names;
    std::unordered_map<StableId, QString> source_labels;
    std::vector<CatalogEntry> symbol_entries, contribution_entries;
    QList<CatalogEntry> type_entries;
    std::unordered_map<StableId, qsizetype> type_positions;
    bool types_prepared = false;
    std::vector<QString> symbol_search_folded;
    // Catalog positions for in-place relabelling of name-only revisions.
    std::vector<std::optional<std::size_t>> contribution_primary;
    // Symbol rows inserted/erased since the indexed revision, for incremental catalogs.
    std::optional<diffzilla::detail::RowEdits> symbol_edits;
    // Common symbols (current positions) whose owner changed, and allocations
    // whose section, size or kind changed at the same address (a split's head).
    std::vector<std::size_t> moved_symbol_rows, changed_contribution_rows;
    // Allocation rows inserted/erased since the indexed revision; inserted
    // positions hold catalog placeholders until their entries are built.
    std::optional<diffzilla::detail::RowEdits> contribution_edits;
    std::vector<std::size_t> pending_contributions;
    std::vector<std::size_t> symbol_search_positions, contribution_search_positions;
    std::unordered_map<StableId, QString> section_names;
    std::uint64_t catalog_refreshed_records = 0;
    // The revision and image whose positions back the maps, boundaries and catalogs.
    ProjectReadView indexed_model;
    const PeImage* indexed_image = nullptr;
    std::unique_ptr<SymbolCatalogIndex> symbol_catalog_index;
    std::vector<ViewOwner> owner_entries;
    std::vector<SearchEntry> search_entries;
    std::optional<Rva> first_address;
    std::vector<std::uint32_t> listing_boundaries;
    // Requested decode seeds outlive the listing, which every edit rebuilds.
    std::vector<Rva> decode_seeds;
    struct ChunkJob {
        enum class Phase { Probe, Seek, Collect };
        std::uint64_t request_id = 0;
        Rva edge, start;
        bool before = false;
        Phase phase = Phase::Collect;
        std::optional<ListingCursor> continuation;
        std::vector<ListingRow> rows;
    };
    std::optional<ChunkJob> chunk_job;
    std::uint64_t active_reference_request = 0, active_candidate_request = 0;
    ReferenceQueryPage reference_subject, candidate_subject;
    std::vector<ReferenceRow> candidate_rows;
    std::unordered_map<StableId, std::vector<ReferenceRow>> candidate_cache;
    std::unordered_map<StableId, StableId> candidate_aliases;
    std::unordered_map<StableId, ProjectReference> candidate_hints;
    std::optional<ListingQueryHandle> reference_handle, candidate_handle, owner_query, symbol_query;
    std::optional<Rva> owner_query_address;
    StableId symbol_query_owner;
    std::optional<ContributionInspection> contribution_summary;
    // One record's symbols in address order, and the last symbol's outgoing count, while the cursor stays there.
    std::vector<std::size_t> owned_points;
    StableId owned_points_owner;
    StableId here_outgoing_symbol;
    std::size_t here_outgoing = 0;

    const Project& project() const
    {
        if (!editor) throw ValidationError("Open a project first");
        return *flat_draft();
    }
    std::shared_ptr<const Project> flat_draft() const
    {
        using Access = diffzilla::detail::ProjectReadAccess;
        const auto& draft = editor->draft();
        if (!flat_project || !Access::same_source(flat_source, draft)) {
            auto flat = Access::revision_project(draft);
            if (!flat) {
                flat = std::make_shared<const Project>(draft.materialize());
                if (request_trace) ++request_trace->flat_materializations;
            }
            flat_project = std::move(flat);
            flat_source = draft;
        }
        return flat_project;
    }
    // The retained draft view. Routine reads use it; project() is for legacy consumers.
    const ProjectReadView& model() const
    {
        if (!editor) throw ValidationError("Open a project first");
        return editor->draft();
    }
    void reconcile_external()
    {
        try {
            const auto& root = editor->base().project().root;
            check_metadata_root(root);
            // The native reader locks and reconciles pending transactions before comparing.
            const auto current = refresh_project_snapshot(editor->base(), request_trace ? &request_trace->snapshot_refresh : nullptr);
            external_digest = text(current.project().digest);
            stale = current.project().digest != editor->base().project().digest;
            local_stale = current.project().diff_configuration.local_text() != editor->base().project().diff_configuration.local_text();
            external_local_configuration = current.project().diff_configuration;
            local_stale = local_stale || current.project().diff_configuration.local_problem()
                != editor->base().project().diff_configuration.local_problem();
            external_problem.clear();
        } catch (const std::exception& error) { external_problem = text(error.what()); }
    }
    MetadataProbeState metadata_state() const
    {
        return {metadata_hints, watch_paths, external_digest, external_problem, stale, false, local_stale, external_local_configuration};
    }
    void adopt_metadata(MetadataProbeState state)
    {
        metadata_hints = std::move(state.hints); watch_paths = std::move(state.watch_paths);
        external_digest = std::move(state.digest); external_problem = std::move(state.problem); stale = state.stale; local_stale = state.local_stale;
        external_local_configuration = std::move(state.local_configuration);
    }
    void require_editable() const
    {
        (void)model();
        if (!conversion_problem.isEmpty()) throw ValidationError(utf8(conversion_problem));
        if (!save_problem.isEmpty()) throw ValidationError("Finish Save recovery before making further changes");
    }
    void require_image_review(const ImageContextCapture& source, bool same_epoch) const
    {
        require_editable();
        if (!same_epoch || !source.problem.isEmpty() || source.source != DiffTargetSource::Applied ||
            !source.revision.valid() || !source.image || generation != source.generation || !image ||
            source.revision.id() != model().id() || source.revision.root() != model().root() ||
            source.revision.digest() != model().digest() || source.image->sha256() != image->sha256())
            throw ValidationError("The image review uses an out-of-date or read-only project or image");
    }
    diff::NameProposal review_picked_rename(const ImageReviewEdit &edit) const
    {
        const auto at = symbols.find(edit.symbol);
        if (at == symbols.end() || !edit.address || model().symbols()[at->second].rva != edit.address)
            throw ValidationError("The original symbol or address changed. Choose again from the updated mapping.");
        const auto &original = model().symbols()[at->second];
        if (original.kind != edit.symbol_kind)
            throw ValidationError("Apply name requires a symbol of the same kind.");
        diff::NameProposal row;
        row.rva = edit.address->value;
        row.proposed = edit.rebuilt_name;
        row.current_name = original.name;
        row.kind = original.kind;
        row.current = original.id;
        row.action = diff::NameProposal::Action::Rename;
        const auto ambiguous = std::ranges::any_of(model().symbols(), [&](const auto &existing) {
            return existing.id != original.id && existing.name == edit.rebuilt_name;
        });
        if (ambiguous)
            throw ValidationError("Another symbol already uses this name in the mapping. Choose Pair with this one to record a pair.");
        const auto decision = detail::NameRenameDecisions(model(), edit.replace_pairs ? std::string_view(edit.unit) : std::string_view{},
                                                          edit.replace_pairs ? std::string_view(edit.symbol) : std::string_view{})
                                  .refusal(original.id, original.name, edit.rebuilt_name, utf8(edit.input_path));
        if (!decision.empty())
            throw ValidationError(decision);
        diff::NameProposalPlan plan;
        plan.rows.push_back(std::move(row));
        check_comparison_renames(plan, model(), *image, native_path(edit.input_path), edit.unit, utf8(edit.input_member),
            edit.archive_members, diff::configured_options(model().diff_configuration()).criteria.name, {}, {});
        return std::move(plan.rows.front());
    }
    void index()
    {
        const RevisionPreparationProbe preparation;
        symbol_catalog_index.reset();
        const auto& p = model();
        use_watcom_c_names(toolchain_profile(p.toolchain()).names == NameScheme::Watcom);
        using Access = diffzilla::detail::ProjectReadAccess;
        // Derived state keyed by positions survives revisions whose families keep
        // their exact owners; replacement-only symbol edits keep IDs and geometry.
        const bool prior = indexed_model.valid() && indexed_image == image.get();
        if (!prior || !Access::same_retained_rows(indexed_model.references(), p.references())) {
            UndecidedRelocations legacy;
            for (const auto& row : p.references()) if (row.state == ReferenceState::Unresolved) ++legacy.in_code;
            conversion_problem = legacy.total() ? text(relocation_conversion_required_message(legacy)) : QString{};
        }
        const bool same_sections = prior && Access::same_retained_rows(indexed_model.sections(), p.sections());
        const bool same_contributions = prior && Access::same_retained_rows(indexed_model.contributions(), p.contributions());
        // Contributions keep earlier positions, identities, modules and addresses;
        // trailing rows may be appended or removed and a bounded number may
        // change section, size or kind (a split's head and its Undo).
        bool contribution_prefix = same_contributions;
        changed_contribution_rows.clear();
        contribution_edits.reset();
        if (prior && !same_contributions && Access::retained(p.contributions())
            && Access::retained(indexed_model.contributions())) {
            // Rows may be inserted or erased anywhere (merge, split, their
            // Undo); common rows keep module and address and may change layout.
            contribution_edits = diffzilla::detail::row_edits(indexed_model.contributions(), p.contributions(),
                [](const Contribution& a, const Contribution& b) { return a.module_id == b.module_id && a.rva == b.rva; }, 4096);
            if (contribution_edits) {
                contribution_prefix = true;
                const auto& erased = contribution_edits->erased;
                const auto& inserted = contribution_edits->inserted;
                auto current = p.contributions().begin();
                std::size_t i = 0, j = 0, e = 0, k = 0;
                for (const auto& before : indexed_model.contributions()) {
                    if (e < erased.size() && erased[e] == i) { ++e; ++i; continue; }
                    while (k < inserted.size() && inserted[k] == j) { ++k; ++j; ++current; }
                    const auto& now = *current;
                    if (&before != &now && (before.section_id != now.section_id || before.size != now.size || before.kind != now.kind))
                        changed_contribution_rows.push_back(j);
                    ++current; ++i; ++j;
                }
                if (changed_contribution_rows.size() > 4096) { contribution_prefix = false; contribution_edits.reset(); changed_contribution_rows.clear(); }
            }
        }
        bool same_symbol_ids = prior && Access::same_retained_rows(indexed_model.symbols(), p.symbols());
        bool same_symbol_geometry = same_symbol_ids;
        symbol_edits.reset();
        moved_symbol_rows.clear();
        if (prior && !same_symbol_ids && indexed_model.symbols().size() == p.symbols().size()) {
            same_symbol_ids = same_symbol_geometry = true;
            auto previous = indexed_model.symbols().begin();
            std::size_t i = 0;
            for (const auto& symbol : p.symbols()) {
                const auto& old = *previous++;
                if (old.id != symbol.id) { same_symbol_ids = same_symbol_geometry = false; break; }
                if (old.rva != symbol.rva || old.lead != symbol.lead) same_symbol_geometry = false;
                else if (old.contribution_id != symbol.contribution_id) moved_symbol_rows.push_back(i);
                ++i;
            }
            if (!same_symbol_ids || moved_symbol_rows.size() > 4096) { same_symbol_geometry = false; moved_symbol_rows.clear(); }
        }
        // Rows inserted or erased anywhere (create, delete, their Undo) keep the
        // common rows' order and addresses; their owners may change.
        if (prior && !same_symbol_ids && Access::retained(p.symbols()) && Access::retained(indexed_model.symbols())) {
            symbol_edits = diffzilla::detail::row_edits(indexed_model.symbols(), p.symbols(),
                [](const ProjectSymbol& a, const ProjectSymbol& b) { return a.rva == b.rva; }, 4096);
            if (symbol_edits) {
                same_symbol_ids = same_symbol_geometry = true;
                const auto& erased = symbol_edits->erased;
                const auto& inserted = symbol_edits->inserted;
                auto current = p.symbols().begin();
                std::size_t i = 0, j = 0, e = 0, k = 0;
                for (const auto& before : indexed_model.symbols()) {
                    if (e < erased.size() && erased[e] == i) { ++e; ++i; continue; }
                    while (k < inserted.size() && inserted[k] == j) { ++k; ++j; ++current; }
                    if (before.contribution_id != current->contribution_id) moved_symbol_rows.push_back(j);
                    ++current; ++i; ++j;
                }
                if (moved_symbol_rows.size() > 4096) { same_symbol_geometry = false; moved_symbol_rows.clear(); }
            }
        }
        auto previous_model = std::move(indexed_model);
        indexed_model = {};
        auto phase_started = std::chrono::steady_clock::now();
        const auto phase = [&](double RequestTiming::* field) {
            const auto now = std::chrono::steady_clock::now();
            if (request_trace) request_trace->*field += std::chrono::duration<double, std::milli>(now - phase_started).count();
            phase_started = now;
        };
        try {
            // The Listing and the catalog read the same immutable revision and
            // share no state: the Listing is prepared on a helper thread while
            // the maps and the catalog are prepared here. The future joins
            // before anything reads the Listing, including on failure.
            auto listing_job = std::async(std::launch::async, [this] {
                const auto started = std::chrono::steady_clock::now();
                if (listing) listing->reset(editor->draft(), image.get());
                else listing = std::make_unique<Listing>(editor->draft(), image.get());
                listing->set_decode_seeds(decode_seeds);
                decode_seeds = listing->decode_seeds();
                return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - started).count();
            });
            const auto image_size = p.image().image_size;
            const auto positions = [](auto& map, const auto& rows) {
                map.clear();
                std::size_t i = 0;
                for (const auto& row : rows) map.emplace(row.id, i++);
            };
            if (!contribution_prefix) positions(contributions, p.contributions());
            else if (contribution_edits && !contribution_edits->empty()) {
                // Erased IDs leave; rows from the first edit onward take new positions.
                const auto& erased = contribution_edits->erased;
                const auto& inserted = contribution_edits->inserted;
                std::size_t e = 0, i = 0;
                for (const auto& row : previous_model.contributions()) {
                    if (e == erased.size()) break;
                    if (erased[e] == i++) { contributions.erase(row.id); ++e; }
                }
                const auto first = std::min(erased.empty() ? p.contributions().size() : erased.front(),
                                            inserted.empty() ? p.contributions().size() : inserted.front());
                std::size_t k = 0;
                for (const auto& row : p.contributions()) { if (k >= first) contributions.insert_or_assign(row.id, k); ++k; }
            }
            if (!same_symbol_ids) positions(symbols, p.symbols());
            else if (symbol_edits && !symbol_edits->empty()) {
                // Erased IDs leave; rows from the first edit onward take new positions.
                const auto& erased = symbol_edits->erased;
                const auto& inserted = symbol_edits->inserted;
                std::size_t e = 0, i = 0;
                for (const auto& row : previous_model.symbols()) {
                    if (e == erased.size()) break;
                    if (erased[e] == i++) { symbols.erase(row.id); ++e; }
                }
                const auto first = std::min(erased.empty() ? p.symbols().size() : erased.front(),
                                            inserted.empty() ? p.symbols().size() : inserted.front());
                std::size_t k = 0;
                for (const auto& row : p.symbols()) { if (k >= first) symbols.insert_or_assign(row.id, k); ++k; }
            }
            positions(modules, p.modules());
            module_starts.clear();
            module_summaries = summarize_modules(p);
            for (const auto& module : module_summaries)
                if (module.first_address) module_starts.emplace(module.id, *module.first_address);
            first_address.reset();
            for (const auto& c : p.contributions()) {
                if (c.size && c.rva.value < image_size && (!first_address || c.rva.value < first_address->value))
                    first_address = c.rva;
            }
            // A project that owns nothing yet still has somewhere worth opening.
            if (!first_address && image && image->entry_point().value < image_size) {
                first_address = image->entry_point();
            }
            if (!first_address) {
                for (const auto& s : p.symbols()) {
                    if (s.rva && s.rva->value < image_size
                        && (!first_address || s.rva->value < first_address->value)) first_address = s.rva;
                }
            }
            if (!same_sections || !same_contributions) {
            listing_boundaries = {0, image_size};
            const auto boundary = [&](std::uint64_t address) {
                if (address <= image_size) listing_boundaries.push_back(static_cast<std::uint32_t>(address));
            };
            for (const auto& section : p.sections()) { boundary(section.start.value); boundary(section.end); }
            for (const auto& contribution : p.contributions()) if (contribution.size) {
                boundary(contribution.rva.value);
                if (contribution.size <= image_size && contribution.rva.value <= image_size - contribution.size)
                    boundary(std::uint64_t{contribution.rva.value} + contribution.size);
            }
            if (image) {
                boundary(image->header_size());
                for (const auto& section : image->sections()) {
                    if (section.raw_size) { boundary(section.rva); boundary(std::uint64_t{section.rva} + section.raw_size); }
                    if (section.virtual_size > section.raw_size) {
                        boundary(std::uint64_t{section.rva} + section.raw_size);
                        boundary(std::uint64_t{section.rva} + section.virtual_size);
                    }
                }
            }
            std::ranges::sort(listing_boundaries);
            listing_boundaries.erase(std::unique(listing_boundaries.begin(), listing_boundaries.end()), listing_boundaries.end());
            }
            phase(&RequestTiming::preparation_indexes_ms);
            if (same_sections && contribution_prefix && same_symbol_geometry) refresh_catalog(previous_model);
            else build_catalog();
            phase(&RequestTiming::preparation_catalog_ms);
            // Concurrent with the phases above; its own duration is recorded.
            const auto listing_ms = listing_job.get();
            if (request_trace) request_trace->preparation_listing_ms += listing_ms;
            phase(&RequestTiming::preparation_listing_wait_ms);
        } catch (...) { listing.reset(); throw; }
        indexed_model = p; indexed_image = image.get();
        cursor.reset(); chunk_job.reset(); active_reference_request = 0; active_candidate_request = 0;
        reference_handle.reset(); candidate_handle.reset(); candidate_rows.clear(); candidate_hints.clear(); candidate_cache.clear();
        owner_query.reset(); symbol_query.reset(); owner_query_address.reset();
        symbol_query_owner.clear(); contribution_summary.reset();
        owned_points.clear(); owned_points_owner.clear(); here_outgoing_symbol.clear();
    }
    Listing& view()
    {
        if (!listing) index();
        return *listing;
    }
    QString module_name(std::string_view id) const
    {
        const auto found = modules.find(std::string(id));
        return found == modules.end() ? QStringLiteral("Unassigned") : text(model().modules()[found->second].name);
    }
    StableId owner_module(std::string_view id) const
    {
        const auto found = contributions.find(std::string(id));
        return found == contributions.end() ? StableId{} : model().contributions()[found->second].module_id;
    }
    const FormattedName& formatted_name(const std::string& raw)
    {
        const auto [entry, added] = formatted_names.try_emplace(raw);
        if (added) {
            entry->second.readable = readable_symbol_name(text(raw));
            entry->second.signature = full_symbol_signature(text(raw));
        }
        return entry->second;
    }
    void prepare_types()
    {
        if (types_prepared) return;
        const auto types = model().types();
        QList<CatalogEntry> rows;
        decltype(type_positions) positions;
        rows.reserve(static_cast<qsizetype>(types.size())); positions.reserve(types.size());
        for (const auto& type : types) {
            positions.emplace(type.id, rows.size());
            rows.push_back({type.id, type.name.empty() ? text(type.id) : text(type.name),
                            {}, "type", {}, text(type.name)});
        }
        type_entries = std::move(rows); type_positions = std::move(positions);
        types_prepared = true;
    }
    CatalogEntry symbol_catalog_entry(const ProjectSymbol& symbol)
    {
        const auto& name = formatted_name(symbol.name);
        const auto module = owner_module(symbol.contribution_id);
        auto readable = symbol.display_name.empty() ? name.readable : text(symbol.display_name);
        if (readable.isEmpty()) readable = symbol.rva ? "Symbol at " + address_text(std::uint64_t{model().image().image_base} + symbol.rva->value) : "Unnamed symbol";
        return {symbol.id, readable, module_name(module), "symbol", symbol.rva, text(symbol.name), module, name.signature,
                symbol.kind == SymbolKind::Function, symbol.contribution_id.empty()};
    }
    void contribution_catalog_entry(std::size_t index, const Contribution& c, ViewOwner& owner, CatalogEntry& entry)
    {
        QString name, raw, signature;
        if (contribution_primary[index]) {
            const auto& symbol = symbol_entries[*contribution_primary[index]];
            name = symbol.name; raw = symbol.raw_name; signature = symbol.signature;
        } else {
            // The section sits beside it wherever this is shown, and alone it reads like a special area.
            name = c.kind == SectionKind::Code ? "Unnamed code" : c.kind == SectionKind::Bss ? "Unnamed BSS" : "Unnamed data";
        }
        const auto section = section_names.find(c.section_id);
        owner = {c.id, c.module_id, name, raw.isEmpty() ? name : raw, module_name(c.module_id),
            section == section_names.end() ? QStringLiteral("Unknown section") : section->second, c.rva, c.size, c.kind};
        name += " @ " + address_text(std::uint64_t{model().image().image_base} + c.rva.value);
        entry = {c.id, name, module_name(c.module_id), "contribution", c.rva, raw, c.module_id, signature};
    }
    static SearchEntry search_entry(const CatalogEntry& value, std::size_t origin)
    {
        const auto identity = text(value.id);
        const auto searchable = QStringList{identity, value.name, value.raw_name, value.signature, value.owner};
        return {value, identity, searchable.join('\n').toCaseFolded(), origin, value.kind == QLatin1String("symbol")};
    }
    void build_source_labels()
    {
        source_labels.clear();
        for (const auto& table : model().extra_tables()) {
            if (table.path != "sources.csv") continue;
            const auto id = std::ranges::find(table.header, "id"), label = std::ranges::find(table.header, "label");
            if (id == table.header.end() || label == table.header.end()) continue;
            const auto id_column = static_cast<std::size_t>(id - table.header.begin());
            const auto label_column = static_cast<std::size_t>(label - table.header.begin());
            for (const auto& row : table.rows) if (id_column < row.size() && label_column < row.size())
                source_labels.emplace(row[id_column], text(row[label_column]));
        }
    }
    void reset_type_catalog()
    {
        type_entries = QList<CatalogEntry>{};
        type_positions = decltype(type_positions){};
        types_prepared = false;
    }
    void build_catalog()
    {
        const auto& p = model();
        const auto symbol_rows = p.symbols();
        const auto contribution_rows = p.contributions();
        symbol_entries.clear(); contribution_entries.clear(); search_entries.clear(); owner_entries.clear();
        reset_type_catalog();
        symbol_search_folded.clear(); symbol_search_folded.reserve(symbol_rows.size());
        symbol_entries.reserve(symbol_rows.size());
        contribution_entries.resize(contribution_rows.size()); owner_entries.resize(contribution_rows.size());
        contribution_primary.assign(contribution_rows.size(), std::nullopt);
        std::vector<std::pair<std::uint32_t, const StableId*>> primary_keys(contribution_rows.size());
        std::size_t i = 0;
        for (const auto& symbol : symbol_rows) {
            symbol_entries.push_back(symbol_catalog_entry(symbol));
            const auto index = i++;
            const auto owner = contributions.find(symbol.contribution_id);
            if (owner == contributions.end() || !symbol.rva) continue;
            const auto& c = contribution_rows[owner->second];
            // A record is only named by what it starts with: one further in says nothing about the bytes before it.
            if (symbol.extent_start() != c.rva) continue;
            auto& chosen = contribution_primary[owner->second];
            auto& key = primary_keys[owner->second];
            if (!chosen || std::tie(symbol.rva->value, symbol.id) < std::tie(key.first, *key.second)) {
                chosen = index; key = {symbol.rva->value, &symbol.id};
            }
        }
        section_names.clear();
        for (const auto& section : p.sections()) section_names.emplace(section.id, text(section.name));
        i = 0;
        for (const auto& c : contribution_rows) {
            contribution_catalog_entry(i, c, owner_entries[i], contribution_entries[i]);
            ++i;
        }
        search_entries.reserve(symbol_entries.size() + contribution_entries.size());
        for (std::size_t s = 0; s < symbol_entries.size(); ++s) {
            search_entries.push_back(search_entry(symbol_entries[s], s));
            symbol_search_folded.push_back(search_entries.back().folded);
        }
        for (std::size_t c = 0; c < contribution_entries.size(); ++c) search_entries.push_back(search_entry(contribution_entries[c], c));
        std::ranges::sort(search_entries, search_less);
        symbol_search_positions.assign(symbol_entries.size(), 0);
        contribution_search_positions.assign(contribution_entries.size(), 0);
        for (std::size_t k = 0; k < search_entries.size(); ++k)
            (search_entries[k].symbol ? symbol_search_positions : contribution_search_positions)[search_entries[k].origin] = k;
        build_source_labels();
        catalog_refreshed_records = 0;
    }
    static bool search_less(const SearchEntry& a, const SearchEntry& b)
    {
        if (a.value.rva.has_value() != b.value.rva.has_value()) return a.value.rva.has_value();
        if (a.value.rva && a.value.rva->value != b.value.rva->value) return a.value.rva->value < b.value.rva->value;
        if (a.symbol != b.symbol) return a.symbol;
        return a.value.id < b.value.id;
    }
    // Primary label of contribution `owner` after considering symbol `index`.
    bool consider_primary(std::size_t owner, std::size_t index)
    {
        const auto& p = model();
        const auto symbol_rows = p.symbols();
        const auto& symbol = symbol_rows[index];
        const auto& c = p.contributions()[owner];
        if (!symbol.rva || symbol.extent_start() != c.rva) return false;
        auto& chosen = contribution_primary[owner];
        if (chosen) {
            const auto& current = symbol_rows[*chosen];
            if (std::tie(current.rva->value, current.id) < std::tie(symbol.rva->value, symbol.id)) return false;
        }
        chosen = index;
        return true;
    }
    void rebuild_search_positions()
    {
        symbol_search_positions.assign(symbol_entries.size(), 0);
        contribution_search_positions.assign(contribution_entries.size(), 0);
        for (std::size_t k = 0; k < search_entries.size(); ++k)
            (search_entries[k].symbol ? symbol_search_positions : contribution_search_positions)[search_entries[k].origin] = k;
    }
    // Inserted/erased symbols: entries move to their new positions, primary
    // labels follow them (erased primaries are recomputed for their owners and
    // inserted symbols may become one), and the ordered search list drops and
    // merges rows.
    std::uint64_t apply_symbol_catalog_edits()
    {
        if (!symbol_edits || symbol_edits->empty()) return 0;
        const auto& edits = *symbol_edits;
        const auto& p = model();
        const auto symbol_rows = p.symbols();
        const auto old_count = symbol_entries.size(), count = symbol_rows.size();
        constexpr auto gone = diffzilla::detail::RowEdits::no_row;
        const auto remap = edits.remap(old_count);
        bool shifted = !edits.erased.empty();
        for (std::size_t i = 0; i < old_count && !shifted; ++i) shifted = remap[i] != i;
        std::uint64_t refreshed = edits.erased.size() + edits.inserted.size();
        // Few rows change: erase old positions from the back, then insert new
        // positions in ascending order; untouched entries only move.
        for (auto e = edits.erased.rbegin(); e != edits.erased.rend(); ++e) {
            symbol_entries.erase(symbol_entries.begin() + static_cast<std::ptrdiff_t>(*e));
            symbol_search_folded.erase(symbol_search_folded.begin() + static_cast<std::ptrdiff_t>(*e));
        }
        for (const auto j : edits.inserted) {
            symbol_entries.insert(symbol_entries.begin() + static_cast<std::ptrdiff_t>(j), symbol_catalog_entry(symbol_rows[j]));
            symbol_search_folded.insert(symbol_search_folded.begin() + static_cast<std::ptrdiff_t>(j), QString{});
        }
        if (symbol_entries.size() != count) throw std::logic_error(internal_error("symbol catalog edit drift"));
        contribution_primary.resize(p.contributions().size());
        std::set<std::size_t> orphaned, relabel;
        for (std::size_t c = 0; c < contribution_primary.size(); ++c) {
            auto& primary = contribution_primary[c];
            if (!primary || *primary >= old_count) continue;
            if (remap[*primary] == gone) { primary.reset(); orphaned.insert(c); }
            else primary = remap[*primary];
        }
        if (!orphaned.empty()) {
            std::size_t i = 0;
            for (const auto& symbol : symbol_rows) {
                const auto index = i++;
                const auto owner = contributions.find(symbol.contribution_id);
                if (owner != contributions.end() && orphaned.contains(owner->second)) (void)consider_primary(owner->second, index);
            }
        }
        for (const auto j : edits.inserted) {
            const auto owner = contributions.find(symbol_rows[j].contribution_id);
            if (owner != contributions.end() && consider_primary(owner->second, j)) relabel.insert(owner->second);
        }
        relabel.merge(orphaned);
        for (const auto index : relabel) {
            if (index >= contribution_entries.size() || pending(index)) continue;
            contribution_catalog_entry(index, p.contributions()[index], owner_entries[index], contribution_entries[index]);
            search_entries[contribution_search_positions[index]] = search_entry(contribution_entries[index], index);
            ++refreshed;
        }
        std::vector<SearchEntry> added;
        added.reserve(edits.inserted.size());
        for (const auto j : edits.inserted) {
            added.push_back(search_entry(symbol_entries[j], j));
            symbol_search_folded[j] = added.back().folded;
        }
        if (!edits.erased.empty())
            std::erase_if(search_entries, [&](const SearchEntry& entry) { return entry.symbol && remap[entry.origin] == gone; });
        if (shifted) for (auto& entry : search_entries) if (entry.symbol) entry.origin = remap[entry.origin];
        std::ranges::sort(added, search_less);
        if (added.size() <= 64) {
            for (auto& entry : added) {
                const auto at = std::upper_bound(search_entries.begin(), search_entries.end(), entry, search_less);
                search_entries.insert(at, std::move(entry));
            }
        } else {
            std::vector<SearchEntry> merged;
            merged.reserve(search_entries.size() + added.size());
            std::ranges::merge(std::move(search_entries), std::move(added), std::back_inserter(merged), search_less);
            search_entries.swap(merged);
        }
        rebuild_search_positions();
        return refreshed;
    }
    // Allocation layout and owner changes: removed trailing allocations leave the
    // catalog; symbols that changed owner are relabelled; owners whose layout or
    // symbols changed choose their primary label again and are relabelled.
    // Changed allocations keep their address, so search order is unchanged.
    std::uint64_t apply_owner_changes()
    {
        const auto& p = model();
        const auto symbol_rows = p.symbols();
        const auto contribution_rows = p.contributions();
        if (moved_symbol_rows.empty() && changed_contribution_rows.empty()) return 0;
        std::uint64_t refreshed = 0;
        std::set<std::size_t> owners(changed_contribution_rows.begin(), changed_contribution_rows.end());
        for (const auto index : moved_symbol_rows) {
            const auto& symbol = symbol_rows[index];
            symbol_entries[index] = symbol_catalog_entry(symbol);
            auto& entry = search_entries[symbol_search_positions[index]];
            entry = search_entry(symbol_entries[index], index);
            symbol_search_folded[index] = entry.folded;
            ++refreshed;
            if (const auto owner = contributions.find(symbol.contribution_id); owner != contributions.end()) owners.insert(owner->second);
        }
        // Earlier owners of moved symbols: those whose primary moved away.
        std::vector<std::size_t> moved(moved_symbol_rows.begin(), moved_symbol_rows.end());
        std::ranges::sort(moved);
        if (!moved.empty()) for (std::size_t c = 0; c < contribution_primary.size(); ++c) {
            const auto& primary = contribution_primary[c];
            if (!primary || !std::ranges::binary_search(moved, *primary)) continue;
            const auto owner = contributions.find(symbol_rows[*primary].contribution_id);
            if (owner == contributions.end() || owner->second != c) owners.insert(c);
        }
        if (owners.empty()) return refreshed;
        for (const auto c : owners) if (c < contribution_primary.size()) contribution_primary[c].reset();
        // Affected owners are few: compare symbol owners by identity text
        // instead of hashing every symbol's owner.
        std::vector<std::pair<std::string_view, std::size_t>> affected;
        for (const auto c : owners) affected.emplace_back(contribution_rows[c].id, c);
        std::size_t i = 0;
        for (const auto& symbol : symbol_rows) {
            const auto index = i++;
            for (const auto& [id, owner] : affected)
                if (symbol.contribution_id == id) { (void)consider_primary(owner, index); break; }
        }
        for (const auto c : owners) {
            if (c >= contribution_entries.size() || pending(c)) continue;
            contribution_catalog_entry(c, contribution_rows[c], owner_entries[c], contribution_entries[c]);
            search_entries[contribution_search_positions[c]] = search_entry(contribution_entries[c], c);
            ++refreshed;
        }
        return refreshed;
    }
    bool pending(std::size_t contribution) const
    {
        return std::ranges::binary_search(pending_contributions, contribution);
    }
    // Inserted/erased allocations: catalog entries, owner presentations and
    // primary labels move to their new positions; erased rows leave the search
    // list, and inserted positions hold placeholders until
    // build_pending_contributions. Changed allocations keep their address.
    std::uint64_t apply_contribution_edits()
    {
        pending_contributions.clear();
        if (!contribution_edits || contribution_edits->empty()) return 0;
        const auto& edits = *contribution_edits;
        const auto old_count = contribution_entries.size();
        constexpr auto gone = diffzilla::detail::RowEdits::no_row;
        const auto remap = edits.remap(old_count);
        bool shifted = !edits.erased.empty();
        for (std::size_t i = 0; i < old_count && !shifted; ++i) shifted = remap[i] != i;
        for (auto e = edits.erased.rbegin(); e != edits.erased.rend(); ++e) {
            const auto at = static_cast<std::ptrdiff_t>(*e);
            contribution_entries.erase(contribution_entries.begin() + at);
            owner_entries.erase(owner_entries.begin() + at);
            contribution_primary.erase(contribution_primary.begin() + at);
        }
        for (const auto j : edits.inserted) {
            const auto at = static_cast<std::ptrdiff_t>(j);
            contribution_entries.insert(contribution_entries.begin() + at, CatalogEntry{});
            owner_entries.insert(owner_entries.begin() + at, ViewOwner{});
            contribution_primary.insert(contribution_primary.begin() + at, std::nullopt);
        }
        if (!edits.erased.empty())
            std::erase_if(search_entries, [&](const SearchEntry& entry) { return !entry.symbol && remap[entry.origin] == gone; });
        if (shifted) for (auto& entry : search_entries) if (!entry.symbol) entry.origin = remap[entry.origin];
        pending_contributions = edits.inserted;
        rebuild_search_positions();
        return edits.erased.size();
    }
    // Inserted allocations: entries for their placeholders (primary labels are
    // already chosen) merged into the ordered search list.
    std::uint64_t build_pending_contributions()
    {
        if (pending_contributions.empty()) return 0;
        const auto contribution_rows = model().contributions();
        std::uint64_t refreshed = 0;
        std::vector<SearchEntry> added;
        for (const auto i : pending_contributions) {
            contribution_catalog_entry(i, contribution_rows[i], owner_entries[i], contribution_entries[i]);
            added.push_back(search_entry(contribution_entries[i], i));
            ++refreshed;
        }
        pending_contributions.clear();
        std::ranges::sort(added, search_less);
        if (added.size() <= 64) {
            for (auto& entry : added)
                search_entries.insert(std::upper_bound(search_entries.begin(), search_entries.end(), entry, search_less), std::move(entry));
        } else {
            std::vector<SearchEntry> merged;
            merged.reserve(search_entries.size() + added.size());
            std::ranges::merge(std::move(search_entries), std::move(added), std::back_inserter(merged), search_less);
            search_entries.swap(merged);
        }
        rebuild_search_positions();
        return refreshed;
    }
    // Revisions with unchanged sections, contributions and symbol geometry keep
    // catalog order (address, kind, ID) and primary symbols: relabel in place.
    void refresh_catalog(const ProjectReadView& previous)
    {
        using Access = diffzilla::detail::ProjectReadAccess;
        const auto& p = model();
        std::unordered_map<std::string_view, std::string_view> old_modules;
        for (const auto& module : previous.modules()) old_modules.emplace(module.id, module.name);
        std::unordered_set<std::string> renamed_modules;
        for (const auto& module : p.modules()) {
            const auto found = old_modules.find(module.id);
            if (found == old_modules.end() || found->second != module.name) renamed_modules.insert(module.id);
        }
        std::uint64_t refreshed = apply_contribution_edits();
        std::vector<bool> changed(symbol_entries.size());
        if (!Access::same_retained_rows(previous.symbols(), p.symbols()) || !renamed_modules.empty()) {
            // Entries still sit at their earlier positions; pair common rows.
            const auto* edits = symbol_edits ? &*symbol_edits : nullptr;
            auto current = p.symbols().begin();
            std::size_t i = 0, j = 0, e = 0, inserted = 0;
            for (const auto& before : previous.symbols()) {
                if (edits && e < edits->erased.size() && edits->erased[e] == i) { ++e; ++i; continue; }
                while (edits && inserted < edits->inserted.size() && edits->inserted[inserted] == j) { ++inserted; ++j; ++current; }
                if (j >= p.symbols().size()) break;
                const auto& symbol = *current++;
                ++j;
                // Rows in shared leaves are unchanged; only a module rename relabels them.
                if ((&before != &symbol && (before.name != symbol.name || before.display_name != symbol.display_name
                        || before.kind != symbol.kind))
                    || (!renamed_modules.empty() && renamed_modules.contains(owner_module(symbol.contribution_id)))) {
                    changed[i] = true;
                    symbol_entries[i] = symbol_catalog_entry(symbol);
                    auto& entry = search_entries[symbol_search_positions[i]];
                    entry = search_entry(symbol_entries[i], i);
                    symbol_search_folded[i] = entry.folded;
                    ++refreshed;
                }
                ++i;
            }
        }
        if (refreshed || !renamed_modules.empty()) {
            std::size_t i = 0;
            for (const auto& c : p.contributions()) {
                if (pending(i)) { ++i; continue; }
                if (renamed_modules.contains(c.module_id)
                    || (contribution_primary[i] && *contribution_primary[i] < changed.size() && changed[*contribution_primary[i]])) {
                    contribution_catalog_entry(i, c, owner_entries[i], contribution_entries[i]);
                    search_entries[contribution_search_positions[i]] = search_entry(contribution_entries[i], i);
                    ++refreshed;
                }
                ++i;
            }
        }
        refreshed += apply_symbol_catalog_edits();
        refreshed += apply_owner_changes();
        refreshed += build_pending_contributions();
        if (!Access::same_retained_rows(previous.extra_tables(), p.extra_tables())) build_source_labels();
        if (!Access::same_retained_rows(previous.types(), p.types())) reset_type_catalog();
        catalog_refreshed_records = refreshed;
        if (request_trace) { request_trace->catalog_refreshed_records += refreshed; ++request_trace->catalog_refreshes; }
    }
    const CatalogEntry* target_entry(std::string_view id) const
    {
        const auto key = std::string(id);
        if (const auto found = symbols.find(key); found != symbols.end()) return &symbol_entries[found->second];
        if (const auto found = contributions.find(key); found != contributions.end()) return &contribution_entries[found->second];
        if (id.starts_with("anchor:")) {
            const auto found = contributions.find(std::string(id.substr(7)));
            if (found != contributions.end()) return &contribution_entries[found->second];
        }
        return nullptr;
    }
    QString owner_name(std::string_view id) const
    {
        const auto found = contributions.find(std::string(id));
        if (found == contributions.end()) return "Unassigned";
        const auto& contribution = contribution_entries[found->second];
        return contribution.owner + " / " + contribution.name;
    }
    QString source_name(const ProjectReference& ref) const
    {
        const auto found = contributions.find(ref.contribution_id);
        if (found == contributions.end()) return "Unassigned source";
        const auto offset = std::int64_t{ref.source.value} - model().contributions()[found->second].rva.value;
        return contribution_entries[found->second].name + (offset ? signed_offset(offset) : QString{});
    }
    QString provenance_name(const std::string& provenance) const
    {
        if (provenance.empty()) return "No source recorded";
        const auto separator = provenance.rfind(':');
        const auto source = source_labels.find(provenance.substr(0, separator));
        if (source == source_labels.end()) return text(provenance);
        return source->second + (separator == std::string::npos ? QString{} : " record " + text(std::string_view(provenance).substr(separator + 1)));
    }
    QString raw_target_name(std::string_view id) const
    {
        const auto key = std::string(id);
        if (const auto found = symbols.find(key); found != symbols.end()) return text(model().symbols()[found->second].name);
        if (id.starts_with("anchor:") && contributions.contains(std::string(id.substr(7))))
            return stored_format::anchor_prefix + text(id.substr(7));
        return id.empty() ? QStringLiteral("Unbound") : text(id);
    }
    QString binding_name(const ProjectReference& reference, bool raw = false) const
    {
        auto label = raw ? raw_target_name(reference.target_id) : target_name(reference.target_id);
        if (reference.addend) label += signed_offset(reference.addend);
        if (reference.state == ReferenceState::Rejected) return "Struck out: " + label;
        if (reference.state == ReferenceState::Unresolved) return "Undecided (older project): " + label;
        return label;
    }
    CatalogEntry reference_entry(const ProjectReference& reference) const
    {
        const auto module = owner_module(reference.contribution_id);
        const auto* target = target_entry(reference.target_id);
        return {reference.id, binding_name(reference) + " at " + address_text(std::uint64_t{model().image().image_base} + reference.source.value),
                module_name(module), "relocation", reference.source, raw_target_name(reference.target_id), module,
                target && !reference.target_id.starts_with("anchor:") ? target->signature : QString{}};
    }
    // matches, when given, receives how many entries match; the target list shows at most 200 of them.
    std::vector<CatalogEntry> search_catalog(const QString& query, bool targets, const StableId& module,
                                             std::size_t* matches = nullptr)
    {
        (void)view();
        if (matches) *matches = 0;
        const auto needle = query.toCaseFolded();
        std::vector<CatalogEntry> result;
        const auto identity = utf8(query);
        if (identity.starts_with("anchor:")) {
            const auto found = contributions.find(identity.substr(7));
            if (found != contributions.end()) {
                auto entry = contribution_entries[found->second];
                if (targets || module.empty() || entry.module_id == module) {
                    entry.id = identity; entry.raw_name = raw_target_name(identity); entry.signature.clear();
                    result.push_back(std::move(entry));
                }
                if (matches) *matches = result.size();
                return result;
            }
        }
        if (!targets && !query.isEmpty()) {
            if (const auto found = view().reference_row(identity)) {
                const auto& reference = model().references()[*found];
                if (module.empty() || owner_module(reference.contribution_id) == module) result.push_back(reference_entry(reference));
                if (matches) *matches = result.size();
                return result;
            }
        }
        const auto limit = targets ? std::size_t{200} : symbol_entries.size();
        if (targets && !query.isEmpty()) {
            for (const auto& item : search_entries) if (item.identity == query) {
                result.push_back(item.value);
                if (matches) *matches = 1;
                return result;
            }
        }
        std::size_t found = 0;
        for (const auto& item : search_entries) {
            if (!targets && (!item.symbol || (!module.empty() && item.value.module_id != module))) continue;
            if (!item.folded.contains(needle)) continue;
            ++found;
            if (result.size() < limit) result.push_back(item.value);
            // Past the limit the rest are only counted, so the list can say how many it leaves out.
            else if (!matches) break;
        }
        if (matches) *matches = found;
        return result;
    }
    std::optional<Rva> entity_rva(std::string_view id) const
    {
        const auto key = std::string(id);
        if (auto i = symbols.find(key); i != symbols.end()) return model().symbols()[i->second].rva;
        if (auto i = contributions.find(key); i != contributions.end()) return model().contributions()[i->second].rva;
        if (const auto i = listing ? listing->reference_row(key) : std::nullopt) return model().references()[*i].source;
        if (key.starts_with("anchor:")) return entity_rva(std::string_view(key).substr(7));
        return std::nullopt;
    }
    QString symbol_name(std::string_view id) const
    {
        const auto found = symbols.find(std::string(id));
        return found == symbols.end() ? text(id) : symbol_entries[found->second].name;
    }
    QString target_name(std::string_view id) const
    {
        if (const auto* entry = target_entry(id)) return entry->name;
        return id.empty() ? QStringLiteral("Unbound") : QStringLiteral("Unknown target");
    }
    // Identity comparisons only: presentation caches do not retain another Project.
    mutable ProjectReadView info_model;
    mutable const PeImage* info_image = nullptr;
    mutable std::string info_base_digest;
    mutable std::shared_ptr<const SessionInfo> info_snapshot;
    std::shared_ptr<const SessionInfo> info(RequestTiming* timing = nullptr) const
    {
        const auto* current = editor ? &model() : nullptr;
        const bool same_catalog = current && info_snapshot && info_snapshot->loaded
            && info_snapshot->generation == generation
            && diffzilla::detail::ProjectReadAccess::same_source(info_model, *current) && info_image == image.get()
            && info_snapshot->first_address == first_address;
        const auto local_settings = external_local_configuration && !external_local_configuration->local_problem().empty()
            ? *external_local_configuration : current ? editor->base().project().diff_configuration : DiffConfiguration{};
        if (info_snapshot && info_snapshot->generation == generation) {
            if (!current && !info_snapshot->loaded) return info_snapshot;
            if (same_catalog && info_base_digest == editor->base().project().digest
                && info_snapshot->dirty == editor->is_dirty() && info_snapshot->can_undo == editor->can_undo()
                && info_snapshot->can_redo == editor->can_redo() && info_snapshot->image_path == image_path
                && info_snapshot->save_problem == save_problem && info_snapshot->conversion_problem == conversion_problem && info_snapshot->external_digest == external_digest
                && info_snapshot->external_problem == external_problem && info_snapshot->stale == stale && info_snapshot->local_stale == local_stale
                && info_snapshot->local_settings_configuration == local_settings
                && info_snapshot->local_problem == text(local_settings.local_problem()))
                return info_snapshot;
        }
        if (timing) ++timing->info_snapshots_prepared;
        auto result = std::make_shared<SessionInfo>();
        result->generation = generation;
        std::string digest;
        if (current) {
            const auto& p = *current;
            digest = editor->base().project().digest;
            result->diff_configuration = p.diff_configuration();
            result->object_settings=resolved_object_settings(p.diff_configuration(),p);
            for(const auto& problem:result->object_settings->problems) {
                if(!result->settings_problem.isEmpty())result->settings_problem+='\n';
                result->settings_problem+=text(problem.file+" line "+std::to_string(problem.line)+": "+problem.message);
            }
            result->loaded = true; result->name = text(p.name()); result->root = path_text(p.root());
            result->digest = text(digest); result->mapping_digest = text(editor->base().project().mapping_digest);
            result->image_base = p.image().image_base; result->image_size = p.image().image_size;
            result->has_image = image != nullptr; result->image_path = image_path;
            result->image_filename = image_path.isEmpty() ? text(p.image().name) : path_text(native_path(image_path).filename());
            result->symbol_count = p.symbols().size(); result->contribution_count = p.contributions().size();
            result->reference_count = p.references().size(); result->first_address = first_address;
            result->image_sha256 = text(p.image().sha256);
            result->dirty = editor->is_dirty(); result->can_undo = editor->can_undo(); result->can_redo = editor->can_redo();
            result->save_problem = save_problem; result->conversion_problem = conversion_problem; result->external_digest = external_digest;
            result->external_problem = external_problem; result->stale = stale; result->local_stale = local_stale;
            result->local_settings_configuration = local_settings;
            result->local_problem = text(local_settings.local_problem());
            result->replacing_bad_local = !editor->base().project().diff_configuration.local_problem().empty()
                && p.diff_configuration().local_text() != editor->base().project().diff_configuration.local_text();
            if (same_catalog && info_snapshot->dirty == result->dirty && info_snapshot->can_undo == result->can_undo
                && info_snapshot->can_redo == result->can_redo) {
                result->undo_label = info_snapshot->undo_label; result->redo_label = info_snapshot->redo_label;
            } else {
                const auto undo = editor->undo_labels(), redo = editor->redo_labels();
                if (timing) timing->info_history_labels += undo.size() + redo.size();
                if (!undo.empty()) result->undo_label = text(undo.back());
                if (!redo.empty()) result->redo_label = text(redo.front());
            }
            if (same_catalog) {
                result->modules = info_snapshot->modules; result->module_summaries = info_snapshot->module_summaries;
                result->sections = info_snapshot->sections;
            } else {
                result->modules.reserve(static_cast<qsizetype>(p.modules().size()));
                for (const auto& module : p.modules()) {
                    if (timing) ++timing->info_catalog_records;
                    const auto start = module_starts.find(module.id);
                    result->modules.push_back({module.id, text(module.name), {}, "module",
                        start == module_starts.end() ? std::nullopt : std::optional<Rva>{start->second}});
                }
                std::ranges::sort(result->modules, [](const auto& a, const auto& b) { return std::tie(a.name, a.id) < std::tie(b.name, b.id); });
                result->module_summaries.reserve(static_cast<qsizetype>(module_summaries.size()));
                // Library records are labels only; a malformed one is reported by validation.
                LibraryModules libraries;
                if (p.required_features().contains("library-modules")) {
                    try { libraries = library_modules(p); } catch (const ValidationError&) {}
                }
                for (const auto& module : module_summaries) {
                    if (timing) ++timing->info_catalog_records;
                    result->module_summaries.push_back({module.id, text(module.name), text(module.object_path),
                        module.allocation_count, module.allocated_bytes, module.first_address});
                    if (const auto found = libraries.modules.find(module.id); found != libraries.modules.end())
                        result->module_summaries.back().library = text(found->second.archive + ": "
                            + library_member_selector(found->second, module.object_path));
                }
                std::ranges::sort(result->module_summaries, [](const auto& a, const auto& b) {
                    return std::tie(a.name, a.id) < std::tie(b.name, b.id);
                });
                std::map<StableId, qsizetype> summary_at;
                for (qsizetype at = 0; at < result->module_summaries.size(); ++at) summary_at.emplace(result->module_summaries[at].id, at);
                for (const auto& unit : p.comparison_units())
                    if (const auto found = summary_at.find(unit.module_id); found != summary_at.end())
                        result->module_summaries[found->second].units.emplace_back(unit.id, text(unit.object_path));
                result->sections.reserve(static_cast<qsizetype>(p.sections().size()));
                for (const auto& section : p.sections()) {
                    if (timing) ++timing->info_catalog_records;
                    result->sections.push_back({section.id, text(section.name), section.start, section.end});
                }
            }
        }
        // Adopt only after every allocation and catalog preparation succeeds.
        info_base_digest = std::move(digest); info_model = current ? *current : ProjectReadView{}; info_image = image.get();
        info_snapshot = std::move(result); return info_snapshot;
    }
    void attach(const QString& path)
    {
        const auto& expected = model().image();
        auto candidate = std::make_shared<const PeImage>(load_pe(native_path(path)));
        verify_project_image(expected, *candidate);
        image = std::move(candidate); image_path = path; ++generation; index();
        QSettings settings;
        remember_verified_image_location(settings, text(expected.sha256), path);
    }
    void discover_image(const QString& explicit_path)
    {
        QSettings settings;
        const auto candidates = image_location_candidates(settings, path_text(model().root()), text(model().image().name),
            text(model().image().sha256), explicit_path, qEnvironmentVariable("DIFFZILLA_IMAGE"));
        QStringList rejected;
        for (const auto& candidate : candidates) {
            if (!explicit_path.isEmpty()) remember_network_path(settings, path_text(model().root()), explicit_path);
            if (explicit_path.isEmpty()) {
                detail::note_path_probe(native_path(candidate));
                std::error_code error;
                const bool exists = std::filesystem::exists(native_path(candidate), error);
                if (error) { rejected.push_back(candidate + ": " + text(error.message())); continue; }
                if (!exists) continue;
            }
            try { attach(candidate); return; }
            catch (const std::exception& error) { rejected.push_back(candidate + ": " + text(error.what())); }
        }
        if (!rejected.isEmpty()) throw ValidationError(utf8("No matching executable could be attached.\n" + rejected.join('\n')));
    }
    bool reference_matches(const ProjectReference& reference, const QString& needle) const
    {
        const auto source = contributions.find(reference.contribution_id);
        const auto* target = target_entry(reference.target_id);
        QStringList values{text(reference.id), text(reference.contribution_id), text(reference.target_id), raw_target_name(reference.target_id)};
        if (source != contributions.end()) {
            const auto& owner = owner_entries[source->second];
            values.append({owner.name, owner.raw_name, owner.module, text(owner.module_id), contribution_entries[source->second].signature});
        }
        if (target) values.append({target->name, target->raw_name, target->signature});
        return values.join(u'\n').toCaseFolded().contains(needle);
    }
    ReferenceRow reference_row(ListingReferenceInfo info) const
    {
        ReferenceRow result;
        result.reference = std::move(info.reference);
        const auto& reference = result.reference;
        result.anchor = info.anchor; result.intended = info.intended_target;
        result.absolute_anchor = info.absolute_anchor; result.absolute_intended = info.absolute_intended;
        result.target_overflow = info.target_overflow; result.target_outside_image = info.target_outside_image;
        result.source_ownership_problem = info.source_owner_missing || info.source_field_outside_owner || info.source_ownership_overlap;
        result.target_name = target_name(reference.target_id); result.raw_target_name = raw_target_name(reference.target_id);
        if (!reference.alias_id.empty()) result.alias_name = text(weak_external_name(model(), reference.alias_id));
        result.module = module_name(info.source_module_id);
        const auto owner = contributions.find(reference.contribution_id);
        if (owner != contributions.end()) {
            const auto& entry = owner_entries[owner->second];
            result.source_name = entry.name; result.raw_source_name = entry.raw_name;
            result.source_offset = std::int64_t{reference.source.value} - entry.start.value;
        } else result.source_name = result.raw_source_name = "Unassigned source";
        QStringList problems;
        if (info.source_owner_missing) problems.push_back("Source owner is missing");
        if (info.source_field_outside_owner) problems.push_back("Field lies outside its declared owner");
        if (info.source_ownership_overlap) problems.push_back("Source allocations overlap");
        if (reference.source.value >= model().image().image_size
            || std::uint64_t{reference.source.value} + 4 > model().image().image_size)
            problems.push_back("Source field is outside the image");
        if (!info.anchor && !info.absolute_anchor) problems.push_back("Anchor address is unknown");
        if (info.target_overflow) problems.push_back("Resolved target overflows RVA coordinates");
        if (info.target_outside_image) problems.push_back("Resolved target is outside the image");
        result.problem = problems.join("; ");
        return result;
    }
    ReferenceQueryPage results_page(const ListingQueryHandle& handle, const ReferenceQueryPage& subject,
                                    std::size_t offset)
    {
        auto page = view().reference_page(handle, offset, 256);
        auto result = subject;
        result.offset = page.offset; result.total = page.total;
        result.rows.reserve(page.entries.size());
        for (auto& reference : page.entries) result.rows.push_back(reference_row(std::move(reference)));
        return result;
    }
    ReferenceQueryPage reference_results_page(std::size_t offset, std::uint64_t request)
    {
        if (!reference_handle || active_reference_request != request)
            throw ValidationError("Reference query was superseded");
        return results_page(*reference_handle, reference_subject, offset);
    }
    ReferenceQueryPage candidate_results_page(std::size_t offset, std::uint64_t request)
    {
        if (active_candidate_request != request) throw ValidationError("Relocation list changed. Refresh the list.");
        if (offset > candidate_rows.size()) throw ValidationError("Relocation page is outside the list. Refresh the list.");
        auto result = candidate_subject;
        result.offset = offset; result.total = candidate_rows.size();
        const auto end = std::min(candidate_rows.size(), offset + 256);
        result.rows.assign(candidate_rows.begin() + offset, candidate_rows.begin() + end);
        return result;
    }
    ListingQueryHandle candidate_query(const CandidateQuery& request)
    {
        if (!request.module_id.empty() && !modules.contains(request.module_id))
            throw ValidationError("Module not found: " + request.module_id);
        ReferenceQuery query;
        query.mode = ReferenceQueryMode::SourceFieldsTouching;
        query.end = std::uint64_t{1} << 32;
        query.state = ReferenceState::Rejected;
        query.source_module_id = request.module_id;
        const auto needle = request.search.trimmed().toCaseFolded();
        std::function<bool(const ProjectReference&)> predicate;
        if (!needle.isEmpty())
            predicate = [this, needle](const auto& reference) { return reference_matches(reference, needle); };
        return view().query_references(query, predicate);
    }
    ReferenceQueryPage make_candidate_query(const CandidateQuery& request, const StableId& keep,
                                            std::uint64_t request_id)
    {
        active_candidate_request = 0; candidate_subject = {}; candidate_rows.clear();
        candidate_subject.request_id = request_id; candidate_subject.generation = generation;
        candidate_subject.subject_name = candidate_subject.raw_subject_name = request.module_id.empty()
            ? QStringLiteral("Every module") : module_name(request.module_id);
        auto cached = candidate_cache.find(request.module_id);
        if (cached == candidate_cache.end()) {
            std::vector<ReferenceRow> rows;
            const auto handle = candidate_query({request.module_id, {}});
            for (std::size_t offset = 0; offset < handle.total();) {
                auto page = view().reference_page(handle, offset, 256);
                for (auto& entry : page.entries) rows.push_back(reference_row(std::move(entry)));
                if (!page.next_offset) break;
                offset = *page.next_offset;
            }
            if (image) {
                detail::DataPointerHintsWork work;
                const auto hints = detail::data_pointer_hints_for_module(model(), *image, Rva{0},
                    model().image().image_size, request.module_id, &work);
                candidate_subject.candidate_work.references_examined = work.references_examined;
                candidate_subject.candidate_work.words_examined = work.words_examined;
                for (const auto& hint : hints) {
                    const auto owner = contributions.find(hint.contribution_id);
                    if (owner == contributions.end()) continue;
                    const auto& module = owner_entries[owner->second].module_id;
                    ProjectReference reference;
                    // A query token uses a namespace forbidden for stored IDs.
                    // Mint a mapping identity only when Make relocation is clicked.
                    reference.id = "anchor:possible-pointer:" + model().image().sha256 + ":"
                        + hint.contribution_id + ":" + std::to_string(hint.source.value);
                    reference.contribution_id = hint.contribution_id; reference.source = hint.source;
                    reference.target_id = hint.target_id; reference.addend = hint.addend;
                    reference.observed_target = hint.destination;
                    ListingReferenceInfo info; info.reference = reference; info.source_module_id = module;
                    info.intended_target = hint.destination;
                    if (!hint.target_id.empty()) {
                        const auto anchor = std::int64_t{hint.destination.value} - hint.addend;
                        if (anchor >= 0 && anchor <= UINT32_MAX) info.anchor = Rva{static_cast<std::uint32_t>(anchor)};
                    }
                    auto row = reference_row(std::move(info)); row.possible_pointer = true;
                    row.problem = "These bytes look like an address. Make relocation adds them to the mapping.";
                    if (hint.target_id.empty()) row.target_name = row.raw_target_name =
                        address_text(std::uint64_t{image->image_base()} + hint.destination.value) + " (no name)";
                    candidate_hints.emplace(reference.id, std::move(reference)); rows.push_back(std::move(row));
                }
            }
            std::ranges::sort(rows, [](const auto& a, const auto& b) {
                return std::tie(a.reference.source.value, a.reference.id) < std::tie(b.reference.source.value, b.reference.id);
            });
            cached = candidate_cache.emplace(request.module_id, std::move(rows)).first;
        }
        const auto needle = request.search.trimmed().toCaseFolded();
        for (const auto& row : cached->second)
            if (needle.isEmpty() || reference_matches(row.reference, needle)) candidate_rows.push_back(row);
        auto retained = keep;
        if (const auto alias = candidate_aliases.find(keep); alias != candidate_aliases.end()) retained = alias->second;
        // Keep the just-restored selection reachable for Strike out relocation.
        // This does not turn the dock into a list of all accepted relocations.
        if (!retained.empty()) if (const auto info = view().reference(retained);
            info && info->reference.state == ReferenceState::Accepted
            && (request.module_id.empty() || info->source_module_id == request.module_id)
            && (needle.isEmpty() || reference_matches(info->reference, needle))) {
            candidate_rows.push_back(reference_row(*info));
            std::ranges::sort(candidate_rows, [](const auto& a, const auto& b) {
                return std::tie(a.reference.source.value, a.reference.id) < std::tie(b.reference.source.value, b.reference.id);
            });
        }
        active_candidate_request = request_id;
        std::optional<std::size_t> selected;
        for (std::size_t i = 0; !retained.empty() && i < candidate_rows.size(); ++i)
            if (candidate_rows[i].reference.id == retained) { selected = i; break; }
        auto result = candidate_results_page(selected ? *selected / 256 * 256 : 0, request_id);
        result.selected_index = selected; result.selection_missing = !retained.empty() && !selected;
        return result;
    }
    const std::vector<std::size_t>& points_of(const StableId& owner)
    {
        if (owned_points_owner == owner) return owned_points;
        auto& listing_view = view();
        const auto handle = listing_view.query_owned_symbols(owner);
        owned_points.clear(); owned_points.reserve(handle.total());
        for (std::size_t offset = 0; offset < handle.total();) {
            const auto page = listing_view.symbol_page(handle, offset, 256);
            for (const auto& symbol : page.entries) if (symbol.rva) owned_points.push_back(symbols.at(symbol.id));
            offset = page.next_offset.value_or(handle.total());
        }
        owned_points_owner = owner;
        return owned_points;
    }
    // Where a symbol ends inside its record: its stated size, or else the next function for a function,
    // so a jump table stays part of its function, and the next symbol for anything else.
    std::uint64_t symbol_end(const std::vector<std::size_t>& points, std::size_t position, const Contribution& record) const
    {
        const auto rows = model().symbols();
        const auto& symbol = rows[points[position]];
        const auto record_end = std::uint64_t{record.rva.value} + record.size;
        if (symbol.size && *symbol.size) return std::min(record_end, std::uint64_t{symbol.rva->value} + *symbol.size);
        for (auto next = position + 1; next < points.size(); ++next) {
            const auto& other = rows[points[next]];
            if (other.rva->value == symbol.rva->value) continue;
            if (symbol.kind == SymbolKind::Function && other.kind != SymbolKind::Function) continue;
            return std::min(record_end, std::uint64_t{other.extent_start().value});
        }
        return record_end;
    }
    // The nearest symbol before the cursor that still covers it. A stated size can end short of it.
    std::optional<std::size_t> symbol_under(const std::vector<std::size_t>& points, Rva address, const Contribution& record) const
    {
        const auto rows = model().symbols();
        auto position = static_cast<std::size_t>(std::ranges::upper_bound(points, address.value, {},
            [&](std::size_t index) { return rows[index].rva->value; }) - points.begin());
        if (position < points.size()) {
            const auto& following = rows[points[position]];
            if (following.lead && following.extent_start().value <= address.value) return position;
        }
        for (std::size_t tried = 0; position > 0 && tried < 64; ++tried) {
            --position;
            if (address.value >= symbol_end(points, position, record)) continue;
            // Aliases share an address: the list shows them in order, so mark the first.
            while (position > 0 && rows[points[position - 1]].rva->value == rows[points[position]].rva->value) --position;
            return position;
        }
        return std::nullopt;
    }
    std::size_t references_from_span(const StableId& owner, Rva begin, std::uint64_t end)
    {
        ReferenceQuery query; query.mode = ReferenceQueryMode::SourceOwner; query.id = owner;
        return view().query_references(query, [begin, end](const ProjectReference& reference) {
            return reference.source.value >= begin.value && reference.source.value < end;
        }).total();
    }
    ReferenceQueryPage make_reference_query(const ReferenceQueryRequest& request, const StableId& keep,
                                            std::uint64_t request_id)
    {
        auto& listing_view = view();
        active_reference_request = 0; reference_handle.reset(); reference_subject = {};
        reference_subject.request_id = request_id; reference_subject.generation = generation;
        ReferenceQuery query;
        query.state = request.state;
        const auto& subject = request.subject;
        if (subject.kind == ReferenceSubjectKind::Address) {
            if (request.match != ReferenceMatch::Resolved) throw ValidationError("An address supports resolved incoming references only");
            query.mode = ReferenceQueryMode::TargetAddress; query.begin = subject.address;
            reference_subject.subject_address = subject.address;
            reference_subject.subject_name = reference_subject.raw_subject_name = address_text(std::uint64_t{model().image().image_base} + subject.address.value);
        } else if (subject.kind == ReferenceSubjectKind::Symbol) {
            if (request.match == ReferenceMatch::Touching) throw ValidationError("A symbol has no field range to intersect");
            const auto* target = target_entry(subject.id);
            reference_subject.subject_name = target ? target->name : text(subject.id);
            reference_subject.raw_subject_name = raw_target_name(subject.id);
            reference_subject.subject_address = target ? target->rva : std::nullopt;
            if (request.match == ReferenceMatch::Owned) {
                const auto found = symbols.find(subject.id);
                if (found == symbols.end()) throw ValidationError("Symbol not found: " + subject.id);
                const auto& symbol = model().symbols()[found->second];
                const auto owner = contributions.find(symbol.contribution_id);
                if (!symbol.rva || owner == contributions.end()) throw ValidationError("This symbol owns no bytes where relocations can be stored");
                const auto& points = points_of(symbol.contribution_id);
                const auto position = std::ranges::find(points, found->second);
                if (position == points.end()) throw ValidationError("This symbol owns no bytes where relocations can be stored");
                const auto end = symbol_end(points, static_cast<std::size_t>(position - points.begin()), model().contributions()[owner->second]);
                query.mode = ReferenceQueryMode::SourceOwner; query.id = symbol.contribution_id;
                const auto needle = request.search.trimmed().toCaseFolded();
                reference_handle = listing_view.query_references(query, [this, needle, begin = symbol.extent_start(), end](const ProjectReference& reference) {
                    return reference.source.value >= begin.value && reference.source.value < end
                        && (needle.isEmpty() || reference_matches(reference, needle));
                });
                active_reference_request = request_id;
                const auto selected = keep.empty() ? std::optional<std::size_t>{} : listing_view.reference_position(*reference_handle, keep);
                auto result = reference_results_page(selected ? *selected / 256 * 256 : 0, request_id);
                result.selected_index = selected; result.selection_missing = !keep.empty() && !selected;
                return result;
            }
            if (request.match == ReferenceMatch::Bound) {
                query.mode = ReferenceQueryMode::TargetIdentity; query.id = subject.id;
            } else {
                if (!reference_subject.subject_address) throw ValidationError("The symbol address is unknown");
                query.mode = ReferenceQueryMode::TargetAddress; query.begin = *reference_subject.subject_address;
            }
        } else {
            if (subject.kind != ReferenceSubjectKind::Contribution) throw ValidationError("Unknown reference subject kind");
            const auto owner = contributions.find(subject.id);
            if (owner == contributions.end()) throw ValidationError("Allocation not found: " + subject.id);
            const auto& value = model().contributions()[owner->second];
            const auto& names = owner_entries[owner->second];
            reference_subject.subject_name = names.name; reference_subject.raw_subject_name = names.raw_name;
            reference_subject.subject_address = value.rva;
            query.id = subject.id; query.begin = value.rva; query.end = std::uint64_t{value.rva.value} + value.size;
            switch (request.match) {
            case ReferenceMatch::Bound: query.mode = ReferenceQueryMode::TargetContribution; break;
            case ReferenceMatch::Resolved: query.mode = ReferenceQueryMode::TargetRange; break;
            case ReferenceMatch::Owned: query.mode = ReferenceQueryMode::SourceOwner; break;
            case ReferenceMatch::Touching: query.mode = ReferenceQueryMode::SourceFieldsTouching; break;
            default: throw ValidationError("Unknown reference matching mode");
            }
        }
        const auto needle = request.search.trimmed().toCaseFolded();
        std::function<bool(const ProjectReference&)> predicate;
        if (!needle.isEmpty()) predicate = [this, needle](const auto& reference) { return reference_matches(reference, needle); };
        reference_handle = listing_view.query_references(query, predicate);
        active_reference_request = request_id;
        const auto selected = keep.empty() ? std::optional<std::size_t>{} : listing_view.reference_position(*reference_handle, keep);
        auto result = reference_results_page(selected ? *selected / 256 * 256 : 0, request_id);
        result.selected_index = selected; result.selection_missing = !keep.empty() && !selected;
        return result;
    }
    SymbolView symbol_details(std::optional<Rva> address, const StableId& selected, std::uint64_t request, bool presentation)
    {
        auto& listing_view = view();
        SymbolView result;
        result.request_id = request; result.generation = generation; result.cursor = address;
        const auto symbol_rows = model().symbols();
        result.presentation_ready = presentation;
        if (presentation) { prepare_types(); result.types = type_entries; }
        auto chosen = selected;
        // A cursor move can invalidate an explicit symbol; commands need at most two fallback IDs.
        if (!chosen.empty() && (!symbols.contains(chosen)
            || (address && symbol_rows[symbols.at(chosen)].rva != address))) chosen.clear();
        std::vector<StableId> candidates;
        if (address) {
            if (presentation || chosen.empty())
                candidates = presentation ? listing_view.symbol_ids_at(*address) : listing_view.symbol_ids_at(*address, 2);
            if (presentation) {
                for (const auto& id : candidates) result.candidates.push_back(symbol_entries[symbols.at(id)]);
                std::ranges::sort(result.candidates, [](const auto& a, const auto& b) {
                    return std::tie(a.name, a.id) < std::tie(b.name, b.id);
                });
            }
            if (chosen.empty() && candidates.size() == 1) chosen = candidates.front();
            if (presentation) {
                const auto owners = listing_view.contribution_page(listing_view.query_owners(*address), 0, 256);
                for (const auto& contribution : owners.entries)
                    result.owners.push_back(owner_entries.at(contributions.at(contribution.id)));
            } else if (chosen.empty()) {
                // Only creation needs a default cursor owner. Preserve the full page's ordering.
                if (const auto owner = listing_view.first_contribution_at(*address))
                    result.owners.push_back(owner_entries.at(contributions.at(owner->id)));
            }
        }
        if (chosen.empty()) return result;
        const auto& symbol = symbol_rows[symbols.at(chosen)];
        const auto& entry = symbol_entries[symbols.at(chosen)];
        result.symbol = symbol;
        result.name = entry.name; result.raw_name = entry.raw_name;
        result.signature = entry.signature; result.module = entry.owner;
        // An absolute symbol has no allocation; its defining module, when the mapping has one, takes that place.
        if (!symbol.absolute_module_id.empty()) result.module = module_name(symbol.absolute_module_id);
        if (const auto owner = contributions.find(symbol.contribution_id); owner != contributions.end())
            result.owner = owner_entries[owner->second];
        if (!presentation) return result;
        if (symbol.rva && !symbol.absolute_value && result.owner) {
            const auto limit = symbol_growth_limit(model(), chosen);
            if (limit.allocated) {
                result.size_limit = limit.end - symbol.rva->value;
                if (limit.blocker) {
                    result.size_blocker = text(limit.blocker->reason);
                    result.size_blocker_name = text(limit.blocker->name);
                    result.size_blocker_rva = limit.blocker->rva;
                }
                for (const auto& claim : limit.claims)
                    result.size_claims.push_back({QStringLiteral("%1 at VA [0x%2, 0x%3)").arg(text(claim.id))
                        .arg(limit.image_base + claim.start.value, 0, 16).arg(limit.image_base + claim.end, 0, 16),
                        claim.start.value, claim.end});
            }
            if (image && symbol.kind == SymbolKind::Data) {
                // The offer is only a hint: a plan that cannot be made leaves it out instead of failing the tab.
                for (const bool wide : {false, true}) try {
                    const auto plan = plan_string_literal_name(model(), *image, chosen, wide);
                    auto& choice = wide ? result.wide_literal : result.narrow_literal;
                    choice.name = text(plan.after); choice.refusal = text(plan.refusal); choice.text = plan.text;
                    choice.available = plan.refusal.empty() && !plan.operations.empty() && plan.after != plan.before;
                } catch (const ValidationError&) {}
            }
        }
        if (!symbol.provenance.empty()) result.provenance = provenance_name(symbol.provenance);
        if (const auto type = type_positions.find(symbol.type_id); type != type_positions.end())
            result.type_name = type_entries.at(type->second).name;
        const auto counts = listing_view.symbol_reference_counts(chosen);
        result.bound_references = counts.bound;
        result.foreign_references = counts.foreign_accepted;
        if (const auto* roles = generated_role_index()) {
            const auto entry_of = [&](const StableId& id) -> std::optional<CatalogEntry> {
                const auto at = symbols.find(id);
                return at == symbols.end() ? std::nullopt : std::optional(symbol_entries[at->second]);
            };
            if (const auto found = roles->roles.find(chosen); found != roles->roles.end()) {
                result.generated_role = text(generated_role_name(found->second.role));
                if (!found->second.owner.empty()) result.generated_owner = entry_of(found->second.owner);
            }
            const auto [first, last] = generated_children.equal_range(chosen);
            for (auto at = first; at != last; ++at) {
                ++result.generated_total;
                if (result.generated.size() >= 64) continue;
                if (auto child = entry_of(at->second.first))
                    result.generated.push_back({text(generated_role_name(at->second.second)), std::move(*child)});
            }
        }
        return result;
    }
    // Recorded roles for the current generation; null without the feature or
    // when a record is malformed (validation reports that).
    const GeneratedRoles* generated_role_index()
    {
        if (generated_roles_generation != generation || !generated_roles_ready) {
            generated_roles_ready = true;
            generated_roles_generation = generation;
            generated_role_cache.reset();
            generated_children.clear();
            const auto& p = model();
            if (p.required_features().contains("generated-symbol-roles")) {
                try {
                    generated_role_cache = generated_roles(p);
                    for (const auto& [symbol, record] : generated_role_cache->roles)
                        if (!record.owner.empty()) generated_children.emplace(record.owner, std::pair{symbol, record.role});
                } catch (const ValidationError&) {
                    generated_role_cache.reset();
                }
            }
        }
        return generated_role_cache ? &*generated_role_cache : nullptr;
    }
    std::optional<GeneratedRoles> generated_role_cache;
    std::multimap<StableId, std::pair<StableId, GeneratedRole>> generated_children;
    std::uint64_t generated_roles_generation = 0;
    bool generated_roles_ready = false;
    const Contribution* contribution_at_cursor(const StableId& id, Rva cursor_address) const
    {
        const auto found = contributions.find(id);
        if (found == contributions.end()) return nullptr;
        const auto& candidate = model().contributions()[found->second];
        return cursor_address.value >= candidate.rva.value
            && std::uint64_t{cursor_address.value - candidate.rva.value} < candidate.size ? &candidate : nullptr;
    }
    ContributionView contribution_command_details(Rva cursor_address, const StableId& selected, std::uint64_t request)
    {
        auto& listing_view = view();
        ContributionView result;
        result.request_id = request; result.generation = generation; result.cursor = cursor_address;
        result.presentation_ready = false;
        if (const auto* chosen = contribution_at_cursor(selected, cursor_address)) result.contribution = *chosen;
        else result.contribution = listing_view.unique_contribution_at(cursor_address);
        if (!result.contribution) return result;
        const auto& allocation = *result.contribution;
        result.end = std::uint64_t{allocation.rva.value} + allocation.size;
        if (const auto next = listing_view.contribution_starting_at(result.end)) {
            result.next = owner_entries.at(contributions.at(next->id));
            result.mergeable = next->module_id == allocation.module_id && next->section_id == allocation.section_id
                && next->kind == allocation.kind;
        }
        return result;
    }
    ContributionView contribution_details(Rva cursor_address, const StableId& selected,
                                          std::size_t owner_offset, std::size_t symbol_offset, std::uint64_t request)
    {
        auto& listing_view = view();
        ContributionView result;
        result.request_id = request; result.generation = generation; result.cursor = cursor_address;
        result.has_image = image != nullptr;
        if (!owner_query || owner_query_address != cursor_address) {
            owner_query = listing_view.query_owners(cursor_address); owner_query_address = cursor_address;
        }
        const auto owners = listing_view.contribution_page(*owner_query, owner_offset, 256);
        result.owner_offset = owners.offset; result.owner_total = owners.total;
        if (!owners.total) {
            const auto here = listing_view.page(cursor_address, 1);
            if (!here.rows.empty()) result.gap_text = text(here.rows.front().text);
        }
        for (const auto& contribution : owners.entries)
            result.owners.push_back(owner_entries.at(contributions.at(contribution.id)));
        auto chosen = selected;
        // An edit can move the chosen allocation out from under the cursor; the address then decides.
        if (!chosen.empty() && !contribution_at_cursor(chosen, cursor_address)) chosen.clear();
        if (chosen.empty() && owners.total == 1) chosen = listing_view.contribution_page(*owner_query, 0, 1).entries.front().id;
        if (chosen.empty()) return result;
        const auto owner = contributions.find(chosen);
        if (owner == contributions.end()) throw ValidationError("Allocation not found: " + chosen);
        const auto& allocation = model().contributions()[owner->second];
        if (!contribution_summary || contribution_summary->facts.contribution.id != chosen)
            contribution_summary = inspect_project_contribution(model(), listing_view, chosen);
        const auto& summary = contribution_summary->facts;
        const auto& names = owner_entries[owner->second];
        result.contribution = summary.contribution;
        result.name = names.name; result.raw_name = names.raw_name; result.module = names.module; result.section = names.section;
        result.provenance = provenance_name(allocation.provenance); result.end = summary.end;
        result.file_offset = summary.file_offset; result.file_backed_bytes = summary.file_backed_bytes;
        result.virtual_bytes = summary.virtual_zero_fill_bytes; result.unbacked_bytes = summary.unbacked_bytes;
        result.outside_image_bytes = summary.outside_image_bytes; result.overlap_count = summary.overlapping_contribution_count;
        result.incoming_states = summary.incoming; result.outgoing_states = summary.outgoing; result.touching_states = summary.touching;
        result.incoming_count = summary.incoming.total(); result.outgoing_count = summary.outgoing.total();
        result.touching_count = summary.touching.total();
        if (!symbol_query || symbol_query_owner != chosen) {
            symbol_query = listing_view.query_owned_symbols(chosen); symbol_query_owner = chosen;
        }
        const auto& points = points_of(chosen);
        const auto cursor_position = symbol_under(points, cursor_address, allocation);
        if (symbol_offset == contribution_page_of_cursor) symbol_offset = cursor_position ? *cursor_position / 256 * 256 : 0;
        const auto owned_symbols = listing_view.symbol_page(*symbol_query, symbol_offset, 256);
        result.symbol_offset = owned_symbols.offset; result.symbol_total = owned_symbols.total;
        for (const auto& symbol : owned_symbols.entries) {
            auto entry = symbol_entries.at(symbols.at(symbol.id));
            // In a code record the list mixes functions with the tables they jump through.
            if (allocation.kind == SectionKind::Code)
                entry.note = entry.function ? QStringLiteral("Function") : entry.raw_name.startsWith(QStringLiteral("jpt_")) ? QStringLiteral("Jump table") : QStringLiteral("Data");
            result.symbols.push_back(std::move(entry));
        }
        if (const auto position = cursor_position) {
            const auto index = points[*position];
            const auto& symbol = model().symbols()[index];
            ContributionHere here;
            here.symbol = symbol_entries.at(index); here.start = symbol.extent_start(); here.end = symbol_end(points, *position, allocation);
            here.position = *position;
            if (allocation.kind == SectionKind::Code)
                here.symbol.note = here.symbol.function ? QStringLiteral("Function") : here.symbol.raw_name.startsWith(QStringLiteral("jpt_")) ? QStringLiteral("Jump table") : QStringLiteral("Data");
            here.incoming = listing_view.symbol_reference_counts(symbol.id).bound;
            if (here_outgoing_symbol != symbol.id) {
                here_outgoing = references_from_span(chosen, here.start, here.end);
                here_outgoing_symbol = symbol.id;
            }
            here.outgoing = here_outgoing;
            result.here = std::move(here);
        }
        if (contribution_summary->next)
            result.next = owner_entries.at(contributions.at(contribution_summary->next->id));
        result.mergeable = contribution_summary->mergeable;
        return result;
    }

    ReferenceInfo inspect(const StableId& id, std::uint64_t request, bool presentation)
    {
        const auto inspected = [&] {
            if (presentation) return inspect_project_reference(model(), view(), id, image.get());
            auto binding = inspect_reference_binding(view(), id);
            ReferenceInspection facts;
            facts.facts = std::move(binding.facts); facts.rebind_problem = std::move(binding.rebind_problem);
            return facts;
        }();
        const auto& found = inspected.facts;
        ReferenceInfo result;
        result.request_id = request; result.generation = generation; result.presentation_ready = presentation;
        result.reference = found.reference; result.anchor = found.anchor;
        result.intended = found.intended_target; result.absolute_anchor = found.absolute_anchor; result.absolute_intended = found.absolute_intended; result.problem = text(inspected.rebind_problem);
        result.image_target = inspected.image_target; result.absolute_image_target = inspected.absolute_image_target;
        if (!presentation) return result;
        result.target_name = target_name(result.reference.target_id);
        result.owner = owner_name(result.reference.contribution_id);
        result.source_label = source_name(result.reference); result.provenance_label = provenance_name(result.reference.provenance);
        result.raw_target_name = raw_target_name(result.reference.target_id);
        if (!result.reference.alias_id.empty()) result.alias_name = text(weak_external_name(model(), result.reference.alias_id));
        if (const auto target = symbols.find(result.reference.target_id); target != symbols.end())
            result.full_signature = symbol_entries[target->second].signature;
        return result;
    }
    ViewPage convert(ListingPage page)
    {
        ViewPage result;
        result.requested = page.requested; result.previous = page.previous; result.pending = page.pending;
        for (auto& source : page.rows) {
            ViewRow row;
            row.start = source.start; row.end = source.end; row.bytes = byte_text(source.bytes); row.text = text(source.text); row.preview = text(source.preview);
            row.kind = source.kind; row.backing = source.backing;
            row.file_offset = source.file_offset; row.owner_count = source.owner_count;
            row.relocation_field = source.relocation_field;
            row.tentative = source.tentative;
            row.analysis_stopped = source.analysis_stopped;
            row.conflict = source.kind == ListingRowKind::Overlap || source.owner_count > 1;
            row.owners = std::move(source.owner_ids); row.references = std::move(source.reference_ids);
            QStringList labels, owners, details, notes, bindings, raw_bindings;
            details.push_back(QStringLiteral("VA %1 .. %2 (exclusive)")
                .arg(va_text(row.start.value, model().image().image_base), va_text(row.end, model().image().image_base)));
            if (source.file_offset) details.push_back("File offset " + address_text(*source.file_offset));
            switch (source.kind) {
            case ListingRowKind::Instruction: notes.push_back("Instruction"); break;
            case ListingRowKind::Bytes: notes.push_back("Initialized bytes"); break;
            case ListingRowKind::Bss: notes.push_back("BSS"); break;
            case ListingRowKind::Gap:
                if (const auto explained = explained_gap(text(source.text)); !explained.name.isEmpty()) notes.push_back(explained.name);
                else notes.push_back("Unmapped gap");
                break;
            case ListingRowKind::Overlap: notes.push_back("Overlapping allocations"); break;
            case ListingRowKind::Metadata: notes.push_back("Metadata"); break;
            }
            switch (source.backing) {
            case ListingBacking::FileBytes: notes.push_back("Physically backed image bytes"); break;
            case ListingBacking::VirtualZeroFill: notes.push_back("Virtual zero-fill; no file bytes"); break;
            case ListingBacking::Unbacked: notes.push_back("No physical image backing"); break;
            case ListingBacking::NoImage: notes.push_back("Only metadata is loaded. Attach the matching executable to see the bytes."); break;
            }
            if (source.tentative && source.kind == ListingRowKind::Instruction && !row.conflict) {
                notes.push_back(row.owner_count == 0 && row.owners.empty()
                    ? "Code preview (unassigned); Decoded on request; no allocation owns these bytes"
                    : source.analysis_stopped ? "Not analysed; the analysis stopped before it got here, so this says nothing about whether the code is used"
                    : "Not reached; no analysed path leads here. These bytes belong to their allocation, and nothing needs doing");
            }
            for (const auto& note : source.notes) notes.push_back(text(note));
            row.kind_notes = notes.join("; ");
            details.append(notes);
            for (const auto& label : source.labels) {
                row.symbols.push_back(label.id);
                const auto found = symbols.find(label.id);
                if (found != symbols.end()) {
                    const auto& entry = symbol_entries[found->second];
                    row.anchors.push_back(entry); labels.push_back(entry.name);
                    details.push_back("Symbol: " + entry.name + "\nLinkage: " + entry.raw_name + "\nSymbol ID: " + text(entry.id));
                    if (entry.signature != entry.raw_name) details.push_back("Signature: " + entry.signature);
                } else {
                    labels.push_back(text(label.name));
                    row.anchors.push_back({label.id, text(label.name), {}, "symbol", label.rva, text(label.name), {}, {}});
                    details.push_back("Linkage: " + text(label.name) + "\nSymbol ID: " + text(label.id));
                }
            }
            for (const auto& id : row.owners) {
                const auto found = contributions.find(id);
                if (found == contributions.end()) continue;
                const auto& entry = contribution_entries[found->second];
                row.owner_records.push_back(owner_entries[found->second]);
                row.anchors.push_back(entry);
                if (std::ranges::find(row.module_ids, entry.module_id) == row.module_ids.end()) {
                    row.module_ids.push_back(entry.module_id); owners.push_back(entry.owner);
                }
                details.push_back("Owner: " + owner_name(id) + "\nAllocation ID: " + text(id) + "\nModule ID: " + text(entry.module_id));
            }
            row.labels = labels.join("; "); row.ownership = owners.join("; ");
            if (source.annotations_truncated) details.push_back(QStringLiteral("Annotations truncated: %1 labels, %2 owners, %3 references")
                .arg(source.label_count).arg(source.owner_count).arg(source.reference_count));
            for (const auto& target : source.instruction_targets) if (target.rva && !row.instruction_target) row.instruction_target = target.rva;
            for (const auto& id : row.references) {
                const auto found = view().reference_row(id);
                if (!found) continue;
                const auto& ref = model().references()[*found];
                const auto begin = std::max(std::uint64_t{row.start.value}, std::uint64_t{ref.source.value});
                const auto end = std::min({row.end, std::uint64_t{ref.source.value} + 4,
                    std::uint64_t{row.start.value} + source.bytes.size()});
                if (begin < end) {
                    row.fields.emplace_back(static_cast<unsigned>(begin - row.start.value), static_cast<unsigned>(end - begin));
                    row.field_states.push_back(ref.state);
                }
                row.reference_choices.push_back(reference_entry(ref));
                bindings.push_back(binding_name(ref));
                raw_bindings.push_back(binding_name(ref, true));
                details.push_back("Relocation: " + text(id) + "\nMapping: " + binding_name(ref)
                    + "\nTarget ID: " + text(ref.target_id) + "\nSource: " + address_text(std::uint64_t{model().image().image_base} + ref.source.value));
            }
            row.references_summary = bindings.join("; ");
            row.raw_references_summary = raw_bindings.join("; ");
            row.details = details.join('\n');
            result.rows.push_back(std::move(row));
        }
        if (!result.rows.empty() && !page.at_end && result.rows.back().end < model().image().image_size)
            result.next = Rva{static_cast<std::uint32_t>(result.rows.back().end)};
        return result;
    }
    std::optional<Rva> cached_before(Rva edge)
    {
        auto start = edge;
        for (std::size_t count = 0; count < 256; ++count) {
            const auto previous = view().previous(start);
            if (!previous || previous->value >= start.value) break;
            start = *previous;
        }
        return start == edge ? std::nullopt : std::optional<Rva>{start};
    }
    void begin_chunk(std::uint64_t request, Rva edge, bool before)
    {
        (void)view();
        if (edge.value > model().image().image_size) throw ValidationError(internal_error("Listing chunk edge is outside the image"));
        ChunkJob job;
        job.request_id = request; job.edge = edge; job.start = edge; job.before = before;
        job.rows.reserve(256);
        if (before && edge.value) {
            if (const auto cached = cached_before(edge)) job.start = *cached;
            else if (view().decode_seed(Rva{edge.value - 1})) {
                job.start = Rva{edge.value - 1}; job.phase = ChunkJob::Phase::Seek;
            } else {
                const auto boundary = std::lower_bound(listing_boundaries.begin(), listing_boundaries.end(), edge.value);
                if (boundary == listing_boundaries.begin()) throw ValidationError(internal_error("No preceding listing boundary"));
                job.start = Rva{*std::prev(boundary)}; job.phase = ChunkJob::Phase::Probe;
            }
        }
        chunk_job = std::move(job);
    }
    void clip_raw_row(ListingRow& row, std::uint32_t end)
    {
        if (row.kind == ListingRowKind::Instruction) throw ValidationError(internal_error("Listing chunk edge is inside a decoded instruction"));
        if (row.relocation_field) throw ValidationError(internal_error("Listing chunk edge is inside a reference field"));
        row.end = end;
        row.bytes.resize(std::min(row.bytes.size(), static_cast<std::size_t>(end - row.start.value)));
        if (row.text.starts_with("db ")) {
            QStringList operands;
            for (const auto byte : row.bytes) operands.push_back("0x" + QString::number(std::to_integer<unsigned>(byte), 16));
            row.text = utf8("db " + operands.join(", "));
        }
        if (row.kind == ListingRowKind::Bss) {
            std::erase(row.notes, std::string{"nonzero bytes in shown BSS backing"});
            if (std::ranges::any_of(row.bytes, [](auto byte) { return byte != std::byte{0}; }))
                row.notes.push_back("nonzero bytes in shown BSS backing");
        }
        std::erase_if(row.labels, [&](const auto& label) { return label.rva.value >= end; });
        std::erase_if(row.reference_ids, [&](const auto& id) { return model().references()[view().reference_row(id).value()].source.value >= end; });
        row.label_count = 0; row.reference_count = 0;
        for (const auto& symbol : model().symbols()) if (symbol.rva && symbol.rva->value >= row.start.value && symbol.rva->value < end)
            ++row.label_count;
        const auto first_reference = row.start.value >= 3 ? row.start.value - 3 : 0;
        for (const auto& reference : model().references()) if (reference.source.value >= first_reference && reference.source.value < end)
            ++row.reference_count;
        row.annotations_truncated = row.owner_count > row.owner_ids.size() || row.label_count > row.labels.size()
            || row.reference_count > row.reference_ids.size();
        if (!row.annotations_truncated) std::erase(row.notes, std::string{"additional annotations omitted due to the row limit"});
    }
    ViewChunk advance_chunk(std::uint64_t request)
    {
        if (!chunk_job || chunk_job->request_id != request) throw ValidationError("Listing chunk request was superseded");
        auto& job = *chunk_job;
        ViewChunk result;
        result.request_id = request; result.generation = generation; result.edge = job.edge; result.before = job.before;
        result.page.requested = job.edge; result.page.pending = true;
        if (job.before && job.edge.value == 0) {
            result.page.pending = false; chunk_job.reset(); return result;
        }
        const auto limit = job.phase == ChunkJob::Phase::Collect ? 256 - job.rows.size() : std::size_t{1};
        auto page = job.continuation ? view().resume(*job.continuation, limit) : view().page(job.start, limit);
        job.continuation = page.continuation;
        if (page.rows.empty() && page.pending) return result;
        if (job.phase == ChunkJob::Phase::Probe) {
            if (page.rows.empty()) throw ValidationError(internal_error("Could not read the preceding listing region"));
            const auto& first = page.rows.front();
            const bool code = first.owner_count == 1 && !first.owner_ids.empty() && first.backing == ListingBacking::FileBytes
                && model().contributions()[contributions.at(first.owner_ids.front())].kind == SectionKind::Code
                && model().contributions()[contributions.at(first.owner_ids.front())].rva == job.start;
            job.continuation.reset();
            if (code) {
                job.start = Rva{job.edge.value - 1}; job.phase = ChunkJob::Phase::Seek;
            } else {
                if (first.backing == ListingBacking::FileBytes && first.kind != ListingRowKind::Bss) {
                    const auto rows = (std::uint64_t{job.edge.value - job.start.value} + 15) / 16;
                    if (rows > 256) job.start.value += static_cast<std::uint32_t>((rows - 256) * 16);
                }
                job.phase = ChunkJob::Phase::Collect;
            }
            return result;
        }
        if (job.phase == ChunkJob::Phase::Seek) {
            if (page.rows.empty()) throw ValidationError(internal_error("Could not find the preceding instruction"));
            if (page.rows.front().end > job.edge.value && (page.rows.front().kind == ListingRowKind::Instruction || page.rows.front().relocation_field))
                throw ValidationError(internal_error("Listing chunk edge is inside a decoded instruction"));
            const auto previous = cached_before(job.edge);
            if (!previous) throw ValidationError(internal_error("Could not recover preceding instruction boundaries"));
            job.start = *previous; job.phase = ChunkJob::Phase::Collect; job.continuation.reset();
            return result;
        }
        bool reached_edge = false;
        for (auto& row : page.rows) {
            if (job.before && row.start.value >= job.edge.value) { reached_edge = true; break; }
            if (job.before && row.end > job.edge.value) clip_raw_row(row, job.edge.value);
            if (!job.rows.empty() && job.rows.back().end != row.start.value)
                throw ValidationError(internal_error("Listing chunk rows are not contiguous"));
            job.rows.push_back(std::move(row));
            if (job.before && job.rows.back().end == job.edge.value) { reached_edge = true; break; }
        }
        const bool finished = reached_edge || job.rows.size() == 256 || page.at_end;
        if (!finished) {
            if (!job.continuation) throw ValidationError(internal_error("Listing chunk stopped before its requested edge"));
            return result;
        }
        if (!job.rows.empty()) {
            if ((!job.before && job.rows.front().start != job.edge) || (job.before && job.rows.back().end != job.edge.value))
                throw ValidationError(internal_error("Listing chunk is not adjacent to the requested edge"));
        }
        ListingPage final_page;
        final_page.requested = job.edge; final_page.rows = std::move(job.rows);
        if (!final_page.rows.empty()) {
            final_page.previous = view().previous(final_page.rows.front().start);
            final_page.at_end = final_page.rows.back().end >= model().image().image_size;
        } else final_page.at_end = job.edge.value >= model().image().image_size;
        result.page = convert(std::move(final_page));
        chunk_job.reset();
        return result;
    }
    QString adopt()
    {
        if (!adoption) return {};
        const auto receipt = text(adoption->change_id);
        try { editor->mark_saved(adoption->snapshot); }
        catch (...) { save_problem = "Saved on disk; session refresh pending. Retry Save to adopt the saved snapshot."; throw; }
        listing.reset(); cursor.reset();
        external_digest = text(editor->base().project().digest); external_problem.clear(); stale = false;
        if (uncertain && uncertain->local_before() != uncertain->local_after()) {
            local_stale = false; external_local_configuration.reset();
        }
        metadata_hints.reset();
        adoption.reset(); uncertain.reset(); save_problem.clear(); ++generation;
        return receipt;
    }
    QString save(const QString& description, bool replace_bad_local = false)
    {
        (void)model();
        if (!conversion_problem.isEmpty()) throw ValidationError(utf8(conversion_problem));
        if (adoption) return adopt();
        if (uncertain) {
            adoption = recover_project_commit(editor->base(), *uncertain);
            if (adoption) return adopt();
            uncertain.reset(); save_problem.clear();
        }
        reconcile_external();
        if (stale) throw ValidationError("The project changed on disk. Your local edits are still available. Reload before saving.");
        if (!external_problem.isEmpty())
            throw ValidationError(utf8("Cannot verify the saved project: " + external_problem));
        if (!editor->base().project().diff_configuration.local_problem().empty()
            && model().diff_configuration().local_text() != editor->base().project().diff_configuration.local_text()
            && !replace_bad_local)
            throw ValidationError("This machine's settings have a problem. Confirm replacing .local/diff.toml before saving.");
        auto changes = editor->prepare_save(utf8(description));
        uncertain = changes;
        try { adoption.emplace(commit_project_changes(editor->base(), changes)); }
        catch (...) {
            const auto original = std::current_exception();
            save_problem = "Save outcome needs reconciliation. Retry Save; no edits will be overwritten automatically.";
            try {
                adoption = recover_project_commit(editor->base(), changes);
                if (!adoption) { uncertain.reset(); save_problem.clear(); }
            } catch (...) {}
            if (!adoption) std::rethrow_exception(original);
        }
        return adopt();
    }
};

// The pointer is accessed only on the metadata worker. Its QObject parent is
// the runner's worker context, which destroys the watcher before join returns.
struct Session::MetadataMonitor { MetadataWatcher* watcher = nullptr; };
struct Session::MetadataRequest {
    std::uint64_t id = 0, epoch = 0, generation = 0;
    std::filesystem::path root;
    std::string digest;
    std::optional<ProjectSnapshot> base;
    MetadataProbeState previous, result;
    std::shared_ptr<const SessionInfo> info;
    bool force = false, tracing = false, applied = false;
    std::int64_t enqueued_ns = 0;
    RequestTiming timing;
    std::shared_ptr<MetadataWatchTiming> watch_timing;
};
struct Session::CheckRequest {
    std::uint64_t id = 0, epoch = 0, generation = 0;
    StableId module;
    bool tracing = false, submitted = false;
    std::int64_t enqueued_ns = 0;
    RequestTiming timing;
    std::vector<DiagnosticEntry> diagnostics;
};
namespace {
std::int64_t check_ticks()
{
    return std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}
// Owned by the read runner's worker-only QObject context. It never borrows
// the editor's Listing or mutable indexes; destruction also runs there.
struct DiffReadState final : QObject {
    explicit DiffReadState(QObject* parent):QObject(parent) {}
    std::shared_ptr<const PeImage> image;
    std::unique_ptr<Listing> listing;
    diff::ProjectByteCache compiler_bytes;
    diff::ProjectWeakReads weak_reads;
    // The replicated definitions of one mapping revision, by its digest: every read of that revision uses them again.
    std::string replicated_digest;
    std::shared_ptr<const ReplicatedDefinitions> replicated;
};
DiffReadState& diff_read_state(QObject& context)
{
    for(auto* child:context.children())if(auto* state=dynamic_cast<DiffReadState*>(child))return *state;
    return *new DiffReadState(&context);
}
struct DiffReadTiming {
    std::shared_ptr<RequestTiming> value;
    ~DiffReadTiming(){if(value){value->native_finished_ns=check_ticks();value->operation_ms=(value->native_finished_ns-value->native_started_ns)/1.0e6;}}
};
struct CheckSnapshot {
    std::shared_ptr<const Project> project;
    std::shared_ptr<const PeImage> image;
    std::uint64_t generation = 0;
    std::exception_ptr error;
};
}
Session::Session(QObject* parent) : QObject(parent), worker_(std::make_shared<Worker>()),
    reference_query_request_(std::make_shared<std::atomic_uint64_t>(0)), contribution_request_(std::make_shared<std::atomic_uint64_t>(0)),
    gap_request_(std::make_shared<std::atomic_uint64_t>(0)),
    candidate_query_request_(std::make_shared<std::atomic_uint64_t>(0)),
    symbol_request_(std::make_shared<std::atomic_uint64_t>(0)), sweep_request_(std::make_shared<std::atomic_uint64_t>(0)),
    page_request_(std::make_shared<std::atomic_uint64_t>(0)), search_request_(std::make_shared<std::atomic_uint64_t>(0)),
    target_request_(std::make_shared<std::atomic_uint64_t>(0)), reference_request_(std::make_shared<std::atomic_uint64_t>(0)),
    preview_request_(std::make_shared<std::atomic_uint64_t>(0)), chunk_request_(std::make_shared<std::atomic_uint64_t>(0))
{
    executor_ = new QObject;
    executor_->moveToThread(&thread_);
    connect(&thread_, &QThread::finished, executor_, &QObject::deleteLater);
    thread_.start();
    auto* poll = new QTimer(this);
    poll->setInterval(1500);
    connect(poll, &QTimer::timeout, this, [this] { check_external_changes(false); });
    poll->start();
}
Session::~Session()
{
    shutting_down_ = true;
    ++*diff_unit_request_;
    ++*weak_decision_request_;
    ++*weak_declaration_request_;
    ++*diff_request_; diff_runner_.reset();
    thread_.requestInterruption();
    deferred_mutation_ = {}; ++*metadata_request_; metadata_runner_.reset(); metadata_monitor_.reset();
    check_request_.reset(); check_runner_.reset();
    // Joins a running export; publication completes before destruction returns.
    export_runner_.reset();
    if (discovery_stop_) discovery_stop_->request_stop();
    ++*discovery_request_;
    ++epoch_;
    thread_.quit();
    thread_.wait();
    diff::forget_symbol_pairing();
}
void Session::publish_info(std::shared_ptr<const SessionInfo> snapshot)
{
    if (!snapshot || published_info_ == snapshot) return;
    const auto& value = *snapshot;
    const bool generation_changed = info_.generation != value.generation;
    const bool changed = generation_changed || info_.loaded != value.loaded
        || info_.dirty != value.dirty || info_.save_problem != value.save_problem || info_.conversion_problem != value.conversion_problem
        || info_.name != value.name || info_.root != value.root || info_.digest != value.digest
        || info_.has_image != value.has_image || info_.image_path != value.image_path || info_.image_filename != value.image_filename
        || info_.image_base != value.image_base || info_.image_size != value.image_size || info_.image_sha256 != value.image_sha256
        || info_.first_address != value.first_address || info_.symbol_count != value.symbol_count
        || info_.contribution_count != value.contribution_count || info_.reference_count != value.reference_count
        || info_.can_undo != value.can_undo || info_.can_redo != value.can_redo
        || info_.undo_label != value.undo_label || info_.redo_label != value.redo_label
        || info_.modules.constData() != std::data(value.modules)
        || info_.module_summaries.constData() != std::data(value.module_summaries)
        || info_.sections.constData() != std::data(value.sections);
    const bool external_changed = info_.settings_problem != value.settings_problem || info_.conversion_problem != value.conversion_problem || info_.local_problem != value.local_problem || info_.local_stale != value.local_stale || info_.diff_configuration != value.diff_configuration
        || info_.stale != value.stale
        || info_.external_digest != value.external_digest || info_.external_problem != value.external_problem;
    info_ = value; published_info_ = snapshot;
    if (generation_changed && check_request_ && check_request_->submitted && check_request_->generation != value.generation)
        cancel_check();
    if (generation_changed) {
        clear_symbol_catalog();
        cancel_chunks(); clear_reference_query(); clear_candidates(); clear_contribution(); clear_symbol();
    }
    if (changed) emit infoChanged();
    if (external_changed) emit externalChangeChanged();
    if (generation_changed && value.loaded)
        QTimer::singleShot(0, this, [this] { check_external_changes(false); });
}
QThread::Priority Session::external_check_priority() const
{
    return metadata_runner_ ? metadata_runner_->priority() : QThread::LowPriority;
}
void Session::check_external_changes(bool force)
{
    if (shutting_down_ || !info_.loaded) return;
    if (busy_ || external_check_pending_) {
        external_check_again_ = external_check_again_ || force;
        return;
    }
    auto request = std::make_shared<MetadataRequest>();
    request->id = ++*metadata_request_; request->epoch = epoch_; request->generation = info_.generation;
    request->force = std::exchange(external_check_again_, false) || force;
    request->tracing = performance_tracing_;
    if (request->tracing) {
        request->enqueued_ns = check_ticks(); request->timing.sequence = ++trace_sequence_;
        request->timing.operation = QString::fromUtf8(std::source_location::current().function_name());
        request->timing.native_outcome = "not-started";
    }
    external_check_pending_ = true;
    const auto worker = worker_; const auto token = metadata_request_;
    // Capture is O(1) in model size. No filesystem access on the interactive worker.
    QMetaObject::invokeMethod(executor_, [this, worker, token, request] {
        if (token->load() == request->id && worker->editor && worker->generation == request->generation) {
            request->base = worker->editor->base();
            request->root = request->base->project().root; request->digest = request->base->project().digest;
            request->previous = worker->metadata_state();
        }
        QMetaObject::invokeMethod(this, [this, worker, token, request] {
            if (shutting_down_) return;
            if (!request->base || busy_ || token->load() != request->id || epoch_ != request->epoch
                || info_.generation != request->generation) {
                complete_metadata(request, std::make_exception_ptr(TaskCancelled{}), 0); return;
            }
            if (!metadata_runner_) {
                metadata_runner_ = std::make_unique<LatestTaskRunner>("metadata-check-worker", QThread::LowPriority);
                metadata_monitor_ = std::make_shared<MetadataMonitor>();
            }
            if (request->tracing) request->watch_timing = std::make_shared<MetadataWatchTiming>();
            metadata_runner_->submit_with_context([this, request, monitor = metadata_monitor_](std::stop_token stop, QObject& context) {
                if (request->tracing) {
                    request->timing.native_started_ns = check_ticks();
                    request->timing.queue_ms = (request->timing.native_started_ns - request->enqueued_ns) / 1.0e6;
                    emit requestStarted(request->timing.sequence, request->timing.operation);
                }
                NativeTaskControl control; control.stop_token = stop;
                try {
                    request->result = probe_metadata(*request->base, request->previous, request->force, &control,
                                                    request->tracing ? &request->timing.snapshot_refresh : nullptr,
                                                    request->tracing ? &request->timing.metadata_hint_paths_visited : nullptr);
                    detail::task_checkpoint(&control);
                    if (!monitor->watcher) {
                        monitor->watcher = new MetadataWatcher([this] {
                            QMetaObject::invokeMethod(this, [this] { check_external_changes(); }, Qt::QueuedConnection);
                        }, &context);
                    }
                    monitor->watcher->synchronize(request->root, request->result.watch_paths, &control, request->watch_timing.get(),
                        request->tracing ? std::function<void(std::uint64_t, std::uint64_t)>{[this, request](auto done, auto total) {
                            emit metadataWatchProgress(request->timing.sequence, done, total);
                        }} : std::function<void(std::uint64_t, std::uint64_t)>{}, request->result.recursive_watch_safe);
                } catch (...) {
                    request->base.reset(); request->previous = {}; throw;
                }
                request->base.reset(); request->previous = {}; // Release retained inputs off the GUI thread.
            }, [this, request](std::exception_ptr error, auto ended) {
                complete_metadata(request, error,
                    std::chrono::duration_cast<std::chrono::nanoseconds>(ended.time_since_epoch()).count());
            });
        }, Qt::QueuedConnection);
    }, Qt::QueuedConnection);
}
void Session::complete_metadata(const std::shared_ptr<MetadataRequest>& request, std::exception_ptr error, std::int64_t ended_ns)
{
    if (shutting_down_) return;
    if (request->tracing && ended_ns) {
        request->timing.native_finished_ns = ended_ns;
        request->timing.operation_ms = (ended_ns - request->timing.native_started_ns) / 1.0e6;
        request->timing.native_outcome = "completed";
        if (error) {
            try { std::rethrow_exception(error); }
            catch (const TaskCancelled&) { request->timing.native_outcome = "cancelled"; }
            catch (...) { request->timing.native_outcome = "failed"; }
        }
    }
    if (request->tracing) request->timing.metadata_watch = request->watch_timing;
    const auto worker = worker_; const auto token = metadata_request_;
    // Serialize adoption with editor state. Mutations remain deferred until this
    // acknowledgement, including cancellation during capture and stale results.
    QMetaObject::invokeMethod(executor_, [this, worker, token, request, error] {
        const auto started = request->tracing ? check_ticks() : 0;
        if (!error && token->load() == request->id && worker->editor && worker->generation == request->generation
            && worker->editor->base().project().root == request->root
            && worker->editor->base().project().digest == request->digest) {
            worker->adopt_metadata(std::move(request->result));
            request->info = worker->info(request->tracing ? &request->timing : nullptr); request->applied = true;
        }
        request->base.reset(); request->previous = {};
        // Stale vectors/maps are destroyed here, rather than in the GUI callback.
        if (!request->applied) request->result = {};
        const auto ready = request->tracing ? check_ticks() : 0;
        if (request->tracing) request->timing.info_ms = (ready - started) / 1.0e6;
        request->result = {}; // No watch plan or model inputs reach the GUI.
        QMetaObject::invokeMethod(this, [this, request, ready] {
            const auto started = request->tracing ? check_ticks() : 0;
            external_check_pending_ = false;
            if (metadata_runner_) metadata_runner_->set_priority(QThread::LowPriority);
            auto deferred = std::exchange(deferred_mutation_, {});
            const bool current = request->applied && metadata_request_->load() == request->id && epoch_ == request->epoch
                && info_.generation == request->generation && !busy_ && !shutting_down_;
            const auto publishing = request->tracing ? check_ticks() : 0;
            if (current && request->info) publish_info(request->info);
            if (request->tracing) request->timing.metadata_delivery.publish_ms = (check_ticks() - publishing) / 1.0e6;
            if (deferred) deferred();
            if (!current && !busy_ && info_.loaded && (request->epoch != epoch_ || request->generation != info_.generation))
                external_check_again_ = true;
            if (external_check_again_ && !busy_)
                QTimer::singleShot(0, this, [this] { check_external_changes(); });
            if (request->tracing) {
                request->timing.delivery_queue_ms = (started - ready) / 1.0e6;
                request->timing.delivery_ms = (check_ticks() - started) / 1.0e6;
                auto& measured = request->timing.metadata_delivery;
                measured.gui_turns = 1; measured.max_turn_ms = request->timing.delivery_ms; measured.span_ms = request->timing.delivery_ms;
                request->timing.outcome = current ? "delivered" : "superseded-at-delivery";
                emit requestMeasured(request->timing);
            }
        }, Qt::QueuedConnection);
    }, Qt::QueuedConnection);
}
void Session::reload()
{
    if (busy_ || !info_.loaded) return;
    release_diff_target();
    dispatch([](Worker& worker, Reply& reply) {
        Worker replacement;
        check_metadata_root(worker.editor->base().project().root);
        replacement.editor = std::make_unique<diffzilla::detail::RevisionEditor>(load_gui_snapshot(worker.editor->base().project().root));
        replacement.generation = worker.generation + 1;
        if (worker.image) {
            verify_project_image(replacement.model().image(), *worker.image);
            replacement.image = worker.image;
            replacement.image_path = worker.image_path;
        }
        replacement.index();
        replacement.editor->prepare_base_tables();
        for (const auto& diagnostic : replacement.project().diagnostics)
            reply.diagnostics.push_back({diagnostic, replacement.entity_rva(diagnostic.entity_id)});
        worker = std::move(replacement);
        reply.opened = true;
    }, [this](Reply& reply) {
        if (!reply.opened) return;
        clear_reference(); page_ = {}; catalog_.clear(); targets_.clear();
        diagnostics_ = std::move(reply.diagnostics);
        emit pageChanged(); emit catalogChanged(); emit targetsChanged(); emit diagnosticsChanged();
        emit reloaded();
        check_external_changes();
    }, true);
}
void Session::deliver_when_idle(std::function<void()> delivery)
{
    if (!busy_) { delivery(); return; }
    connect(this, &Session::busyChanged, this, [this, delivery = std::move(delivery)](bool) mutable {
        // Retry after signal handlers return. An idle notification precedes
        // publication and may admit another mutation reentrantly.
        QMetaObject::invokeMethod(this, [this, delivery = std::move(delivery)]() mutable {
            deliver_when_idle(std::move(delivery));
        }, Qt::QueuedConnection);
    }, Qt::SingleShotConnection);
}
// Says which relocations an edit left without the library alias they had. An undone edit needs no such message.
class AliasNotice {
public:
    explicit AliasNotice(const diffzilla::detail::RevisionEditor* editor) : editor_(editor)
    {
        if (editor_) before_ = editor_->draft();
    }
    QString text(const diffzilla::detail::RevisionEditor* editor) const
    {
        // Only Undo leaves something to redo. Another editor means that the project was loaded again.
        if (!editor_ || editor != editor_ || editor->can_redo()
            || diffzilla::detail::ProjectReadAccess::same_retained_rows(before_->references(), editor->draft().references())) return {};
        const auto cleared = diffzilla::cleared_reference_aliases(diffzilla::reference_aliases(*before_), editor->draft());
        if (cleared.empty()) return {};
        return cleared.size() == 1 ? QStringLiteral("1 relocation no longer has its library alias.")
                                   : QStringLiteral("%1 relocations no longer have their library aliases.").arg(cleared.size());
    }
private:
    const diffzilla::detail::RevisionEditor* editor_ = nullptr;
    std::optional<ProjectReadView> before_;
};

void Session::dispatch(Operation operation, Delivery delivery, bool mutation,
                       std::shared_ptr<std::atomic_uint64_t> token, std::uint64_t request, std::source_location location)
{
    if (mutation && busy_) return;
    using Clock = std::chrono::steady_clock;
    struct Trace {
        RequestTiming value;
        Clock::time_point enqueued, ready;
    };
    const auto trace = performance_tracing_ ? std::make_shared<Trace>() : nullptr;
    if (trace) {
        trace->value.sequence = ++trace_sequence_;
        trace->value.operation = QString::fromUtf8(location.function_name());
        trace->value.native_outcome = QStringLiteral("not-started");
        trace->enqueued = Clock::now();
    }
    const auto elapsed = [](Clock::time_point start, Clock::time_point end) {
        return std::chrono::duration<double, std::milli>(end - start).count();
    };
    if (mutation) { busy_ = true; cancel_diff_target(); cancel_check(); cancel_chunks(); emit busyChanged(true); }
    const auto epoch = epoch_;
    const auto expected = info_.generation;
    const auto worker = worker_;
    const auto reply = std::make_shared<Reply>();
    auto enqueue = [this, worker, operation = std::move(operation), delivery = std::move(delivery),
                    epoch, expected, mutation, token, request, reply, trace, elapsed]() mutable {
        QMetaObject::invokeMethod(executor_, [this, worker, operation = std::move(operation), delivery = std::move(delivery),
                                             epoch, expected, mutation, token, request, reply, trace, elapsed] {
            const auto started = trace ? Clock::now() : Clock::time_point{};
            if (trace) trace->value.queue_ms = elapsed(trace->enqueued, started);
            if (token && token->load() != request) {
                if (trace) {
                    trace->ready = Clock::now(); trace->value.outcome = QStringLiteral("superseded-before-execution");
                    QMetaObject::invokeMethod(this, [this, trace, elapsed] {
                        trace->value.delivery_queue_ms = elapsed(trace->ready, Clock::now());
                        emit requestMeasured(trace->value);
                    }, Qt::QueuedConnection);
                }
                return;
            }
            if (trace) {
                trace->value.native_started_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count();
                emit requestStarted(trace->value.sequence, trace->value.operation);
            }
            try {
                const RequestTraceScope preparation(trace ? &trace->value : nullptr);
                const AliasNotice aliases(mutation ? worker->editor.get() : nullptr);
                operation(*worker, *reply);
                if (const auto cleared = aliases.text(worker->editor.get()); !cleared.isEmpty())
                    reply->notice += (reply->notice.isEmpty() ? QString{} : QStringLiteral(" ")) + cleared;
                if (trace) trace->value.native_outcome = QStringLiteral("completed");
            }
            catch (const TaskCancelled& error) {
                reply->error = text(error.what());
                if (trace) trace->value.native_outcome = QStringLiteral("cancelled");
            }
            catch (const std::exception& error) {
                reply->error = text(error.what());
                if (trace) trace->value.native_outcome = QStringLiteral("failed");
            }
            const auto operated = trace ? Clock::now() : Clock::time_point{};
            if (trace) {
                trace->value.operation_ms = elapsed(started, operated);
                trace->value.native_finished_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(operated.time_since_epoch()).count();
            }
            reply->generation = worker->generation;
            try { reply->info = worker->info(trace ? &trace->value : nullptr); }
            catch (const std::exception& error) { reply->error = text(error.what()); }
            if (trace) { trace->ready = Clock::now(); trace->value.info_ms = elapsed(operated, trace->ready); }
            QMetaObject::invokeMethod(this, [this, reply, delivery, epoch, expected, mutation, token, request, trace, elapsed]() mutable {
                auto deliver = [this, reply, delivery = std::move(delivery), epoch, expected, mutation, token, request, trace, elapsed] {
                    const auto delivering = trace ? Clock::now() : Clock::time_point{};
                    if (trace) trace->value.delivery_queue_ms = elapsed(trace->ready, delivering);
                    const auto finish = [&](const QString& outcome) {
                        if (!trace) return;
                        trace->value.outcome = outcome;
                        trace->value.delivery_ms = elapsed(delivering, Clock::now());
                        emit requestMeasured(trace->value);
                    };
                    if (epoch != epoch_) { finish(QStringLiteral("old-epoch")); return; }
                    if (mutation) { busy_ = false; emit busyChanged(false); }
                    if (token && token->load() != request) { finish(QStringLiteral("superseded-at-delivery")); return; }
                    if (reply->generation < info_.generation) { finish(QStringLiteral("old-generation")); return; }
                    if (token && expected != info_.generation) { finish(QStringLiteral("changed-generation")); return; }
                    if (reply->info) publish_info(reply->info);
                    if (delivery) delivery(*reply);
                    if (reply->did_save) emit saved(reply->receipt);
                    if (!reply->export_directory.isEmpty()) emit exported(reply->export_id, reply->export_directory);
                    if (!reply->error.isEmpty()) {
                        if (trace)
                            qWarning().noquote() << trace->value.operation << reply->error;
                        emit errorOccurred(reply->error);
                    }
                    else if (!reply->notice.isEmpty()) emit noticeOccurred(reply->notice);
                    if (mutation && external_check_again_)
                        QTimer::singleShot(0, this, [this] { check_external_changes(); });
                    finish(reply->error.isEmpty() ? QStringLiteral("delivered") : QStringLiteral("error"));
                };
                if (!mutation && token && busy_ && token->load() == request
                    && epoch == epoch_ && expected == info_.generation) deliver_when_idle(std::move(deliver));
                else deliver();
            }, Qt::QueuedConnection);
        }, Qt::QueuedConnection);
    };
    if (mutation && external_check_pending_) {
        ++*metadata_request_; external_check_again_ = true;
        deferred_mutation_ = std::move(enqueue);
        // The user's edit waits on this worker now, so a busy machine mustn't starve it.
        if (metadata_runner_) { metadata_runner_->set_priority(QThread::NormalPriority); metadata_runner_->cancel(); }
    } else enqueue();
}
void Session::open(const QString& path, const QString& image)
{
    if (busy_) { emit errorOccurred("Nothing was opened: the last request is still running. Try again when it finishes."); return; }
    release_diff_target();
    cancel_discovery();
    clear_reference_query(); clear_contribution();
    ++epoch_; ++*page_request_; ++*search_request_; ++*target_request_; ++*reference_request_; ++*preview_request_;
    dispatch([path, image](Worker& worker, Reply& reply) {
        auto editor = std::make_unique<diffzilla::detail::RevisionEditor>(load_gui_snapshot(native_path(path)));
        worker.listing.reset(); worker.editor = std::move(editor); worker.image.reset(); worker.image_path.clear();
        worker.decode_seeds.clear();
        worker.formatted_names.clear();
        worker.adoption.reset(); worker.uncertain.reset(); worker.save_problem.clear();
        worker.metadata_hints.reset(); worker.watch_paths.clear(); worker.external_digest.clear();
        worker.external_problem.clear(); worker.stale = false; worker.local_stale = false; worker.external_local_configuration.reset();
        ++worker.generation;
        try { worker.discover_image(image); }
        catch (const std::exception& error) { reply.error = text(error.what()); }
        // Successful attachment prepares the final image-backed view. Discovery
        // failure or no candidate still needs a usable metadata-only revision.
        if (!worker.listing) worker.index();
        // Seal edit tables in the background so the first edit need not.
        worker.editor->prepare_base_tables();
        reply.opened = true;
        for (const auto& diagnostic : worker.project().diagnostics)
            reply.diagnostics.push_back({diagnostic, worker.entity_rva(diagnostic.entity_id)});
    }, [this](Reply& reply) {
        if (!reply.opened) return;
        clear_reference(); page_ = {}; catalog_.clear(); targets_.clear();
        diagnostics_ = std::move(reply.diagnostics);
        emit pageChanged(); emit catalogChanged(); emit targetsChanged(); emit diagnosticsChanged();
        emit projectOpened();
    }, true);
}
void Session::create(const QString& image, const QString& destination, const QString& name, bool seed)
{
    if (busy_) { emit errorOccurred("Nothing was created: the last request is still running. Try again when it finishes."); return; }
    release_diff_target();
    clear_reference_query(); clear_contribution();
    ++epoch_; ++*page_request_; ++*search_request_; ++*target_request_; ++*reference_request_; ++*preview_request_;
    dispatch([image, destination, name, seed](Worker& worker, Reply& reply) {
        const auto path = native_path(image);
        const auto parsed = load_pe(path);
        const auto bare = create_project(parsed, utf8(name), utf8(path_text(path.filename())));
        std::optional<Project> seeded;
        if (seed) {
            seeded = bare;
            (void)diffzilla::seed_imports(*seeded, parsed);
            validate_structure(*seeded);
        }
        save_project_new(bare, native_path(destination));
        auto editor = std::make_unique<diffzilla::detail::RevisionEditor>(load_project_snapshot(native_path(destination)));
        if (seed) {
            editor->apply("Seed imports", [&](Project& draft) {
                Project proposed = std::move(*seeded);
                proposed.root = draft.root;
                proposed.files = draft.files;
                proposed.digest = draft.digest;
                proposed.mapping_digest = draft.mapping_digest;
                draft = std::move(proposed);
            });
        }
        worker.listing.reset(); worker.editor = std::move(editor); worker.image.reset(); worker.image_path.clear();
        worker.decode_seeds.clear();
        worker.formatted_names.clear();
        worker.adoption.reset(); worker.uncertain.reset(); worker.save_problem.clear();
        worker.metadata_hints.reset(); worker.watch_paths.clear(); worker.external_digest.clear();
        worker.external_problem.clear(); worker.stale = false; worker.local_stale = false; worker.external_local_configuration.reset();
        ++worker.generation; worker.index();
        reply.opened = true;
        if (seed) {
            reply.receipt = worker.save("Seed imports");
            reply.did_save = true;
        }
        worker.attach(image);
    }, [this](Reply& reply) {
        if (!reply.opened) return;
        clear_reference(); page_ = {}; catalog_.clear(); targets_.clear(); diagnostics_.clear();
        emit pageChanged(); emit catalogChanged(); emit targetsChanged(); emit diagnosticsChanged();
    }, true);
}
void Session::seed_imports()
{
    dispatch([](Worker& worker, Reply&) {
        worker.require_editable(); (void)worker.view();
        if (!worker.image) throw ValidationError("Attach the executable before seeding its imports");
        const auto& parsed = *worker.image;
        if (worker.editor->apply("Seed imports", [&](Project& draft) { (void)diffzilla::seed_imports(draft, parsed); }, nullptr, worker.image.get())) {
            ++worker.generation; worker.index();
        }
    }, {}, true);
}
void Session::attach_image(const QString& path, std::function<void(const QString&)> done)
{
    release_diff_target();
    dispatch([path](Worker& worker, Reply&) {
        const auto checked = path_text(resolve_settings_path(std::filesystem::current_path(), utf8(path)));
        // The approval's own check of the path comes first, so it cannot fail once the image is attached.
        if (network_path(checked)) (void)settings_path(utf8(checked), DiffSettingsFile::ThisMachine);
        // Reading the image needs no approval, so a refused image leaves its network path unapproved.
        worker.attach(checked);
        QSettings settings;
        remember_network_path(settings, path_text(worker.model().root()), checked);
    }, done ? Delivery([done](Reply& reply) { done(reply.error); }) : Delivery{}, true);
}
void Session::navigate(Rva address, bool previous)
{
    cancel_chunks();
    const auto request = ++*page_request_;
    dispatch([address, previous, request](Worker& worker, Reply& reply) {
        auto& listing = worker.view();
        auto start = address;
        if (previous) start = listing.previous(address).value_or(Rva{address.value ? address.value - 1 : 0});
        auto page = listing.page(start);
        worker.cursor_request = request; worker.cursor = page.continuation;
        reply.page = worker.convert(std::move(page));
    }, [this, request](Reply& reply) {
        if (!reply.error.isEmpty()) { page_.pending = false; emit pageChanged(); return; }
        page_ = std::move(reply.page); emit pageChanged();
        if (page_.pending) QTimer::singleShot(0, this, [this, request] { resume_navigation(request); });
    }, false, page_request_, request);
}
void Session::resume_navigation(std::uint64_t request)
{
    if (page_request_->load() != request) return;
    dispatch([request](Worker& worker, Reply& reply) {
        if (worker.cursor_request != request || !worker.cursor) throw ValidationError("Listing request was superseded");
        auto page = worker.view().resume(*worker.cursor);
        worker.cursor = page.continuation;
        reply.page = worker.convert(std::move(page));
    }, [this, request](Reply& reply) {
        if (!reply.error.isEmpty()) { page_.pending = false; emit pageChanged(); return; }
        page_ = std::move(reply.page); emit pageChanged();
        if (page_.pending) QTimer::singleShot(0, this, [this, request] { resume_navigation(request); });
    }, false, page_request_, request);
}
void Session::cancel_chunks()
{
    ++*chunk_request_; chunk_ = {}; emit chunkChanged();
}
void Session::request_chunk(Rva edge, bool before)
{
    if (busy_ || !info_.loaded) return;
    const auto request = ++*chunk_request_;
    chunk_ = {}; chunk_.request_id = request; chunk_.generation = info_.generation;
    chunk_.edge = edge; chunk_.before = before; chunk_.page.requested = edge; chunk_.page.pending = true;
    emit chunkChanged();
    dispatch([request, edge, before](Worker& worker, Reply& reply) {
        worker.begin_chunk(request, edge, before);
        reply.chunk = worker.advance_chunk(request);
    }, [this, request](Reply& reply) {
        if (!reply.error.isEmpty()) {
            chunk_.problem = reply.error; chunk_.page.pending = false; chunk_.page.rows.clear(); emit chunkChanged(); return;
        }
        chunk_ = std::move(reply.chunk); emit chunkChanged();
        if (chunk_.page.pending) QTimer::singleShot(0, this, [this, request] { resume_chunk(request); });
    }, false, chunk_request_, request);
}
void Session::resume_chunk(std::uint64_t request)
{
    if (chunk_request_->load() != request) return;
    dispatch([request](Worker& worker, Reply& reply) { reply.chunk = worker.advance_chunk(request); },
        [this, request](Reply& reply) {
            if (!reply.error.isEmpty()) {
                chunk_.problem = reply.error; chunk_.page.pending = false; chunk_.page.rows.clear(); emit chunkChanged(); return;
            }
            chunk_ = std::move(reply.chunk); emit chunkChanged();
            if (chunk_.page.pending) QTimer::singleShot(0, this, [this, request] { resume_chunk(request); });
        }, false, chunk_request_, request);
}
void Session::clear_search(bool targets)
{
    if (targets) {
        ++*target_request_; targets_.clear(); target_matches_ = 0; clear_preview(); emit targetsChanged();
    } else {
        ++*search_request_; catalog_.clear(); emit catalogChanged();
    }
}
void Session::search(const QString& query, bool targets, const StableId& module)
{
    const auto token = targets ? target_request_ : search_request_;
    const auto request = ++*token;
    dispatch([query, targets, module](Worker& worker, Reply& reply) {
        reply.catalog = worker.search_catalog(query, targets, module, targets ? &reply.catalog_matches : nullptr);
    }, [this, targets](Reply& reply) {
        if (targets) { targets_ = std::move(reply.catalog); target_matches_ = reply.catalog_matches; emit targetsChanged(); }
        else { catalog_ = std::move(reply.catalog); emit catalogChanged(); }
    }, false, token, request);
}
void Session::clear_preview()
{
    ++*preview_request_; preview_ = {}; emit previewChanged();
}
void Session::clear_reference()
{
    ++*reference_request_; reference_pending_ = false; reference_.reset(); clear_preview(); emit referenceChanged();
}
void Session::inspect_reference(const StableId& id)
{
    const auto request = ++*reference_request_;
    reference_pending_ = true;
    ++*preview_request_; preview_ = {}; emit previewChanged();
    dispatch([id, request](Worker& worker, Reply& reply) { reply.reference = worker.inspect(id, request, true); },
        [this](Reply& reply) { reference_pending_ = false; reference_ = std::move(reply.reference); emit referenceChanged(); }, false, reference_request_, request);
}
void Session::inspect_reference_commands(const StableId& id)
{
    const auto request = ++*reference_request_;
    reference_pending_ = true;
    ++*preview_request_; preview_ = {}; emit previewChanged();
    dispatch([id, request](Worker& worker, Reply& reply) { reply.reference = worker.inspect(id, request, false); },
        [this](Reply& reply) { reference_pending_ = false; reference_ = std::move(reply.reference); emit referenceChanged(); }, false, reference_request_, request);
}
void Session::preview_rebind(const StableId& reference, const StableId& target)
{
    const auto request = ++*preview_request_;
    preview_ = {}; preview_.reference_id = reference; preview_.target_id = target; emit previewChanged();
    dispatch([reference, target](Worker& worker, Reply& reply) {
        auto& listing = worker.view();
        reply.preview.reference_id = reference; reply.preview.target_id = target; reply.preview.target_name = worker.target_name(target);
        try {
            auto binding = preview_reference_rebind(listing, reference, target);
            reply.preview.anchor = binding.anchor;
            reply.preview.intended = binding.intended;
            reply.preview.rebound = std::move(binding.reference);
        } catch (const std::exception& error) { reply.preview.problem = text(error.what()); }
    }, [this](Reply& reply) { preview_ = std::move(reply.preview); emit previewChanged(); }, false, preview_request_, request);
}
void Session::rebind(const StableId& reference, const StableId& target)
{
    dispatch([reference, target](Worker& worker, Reply&) {
        worker.require_editable(); (void)worker.view();
        auto rebound = rebound_project_reference(worker.view(), reference, target);
        const auto label = utf8("Change relocation target to " + worker.target_name(rebound.target_id));
        if (worker.editor->replace_references(label, {std::move(rebound)}, nullptr, worker.image.get())) {
            ++worker.generation; worker.index();
        }
    }, {}, true);
}
void Session::undo()
{
    dispatch([](Worker& worker, Reply&) {
        worker.require_editable();
        if (worker.editor->undo()) { ++worker.generation; worker.index(); }
    }, {}, true);
}
void Session::redo()
{
    dispatch([](Worker& worker, Reply&) {
        worker.require_editable();
        if (worker.editor->redo()) { ++worker.generation; worker.index(); }
    }, {}, true);
}
void Session::save(const QString& description, bool replace_bad_local)
{
    dispatch([description, replace_bad_local](Worker& worker, Reply& reply) { reply.receipt = worker.save(description, replace_bad_local); reply.did_save = true; }, {}, true);
}
void Session::apply_weak_repair(diff::WeakRepair review,diff::Object object,
    std::uint64_t expected_generation,std::uint64_t expected_epoch)
{
    const bool same_epoch=epoch_==expected_epoch;
    dispatch([review=std::move(review),object=std::move(object),expected_generation,same_epoch](Worker& worker,Reply&) {
        worker.require_editable();
        if(!same_epoch || worker.generation!=expected_generation || !worker.image)
            throw ValidationError("The weak review uses an out-of-date project or image");
        if(diff::apply_weak_repair(*worker.editor,review,worker.image,object)) {
            ++worker.generation;worker.index();
        }
    },{},true);
}
void Session::add_missing_references(std::vector<diffzilla::Operation> operations, std::string label,
    std::uint64_t expected_generation, std::uint64_t expected_epoch)
{
    const bool same_epoch = epoch_ == expected_epoch;
    dispatch([operations = std::move(operations), label = std::move(label), expected_generation, same_epoch](Worker& worker, Reply& reply) {
        worker.require_editable();
        if (!same_epoch || worker.generation != expected_generation || !worker.image)
            throw ValidationError("The references were found in an out-of-date mapping. Compare again and retry.");
        if (operations.empty()) return;
        if (!worker.editor->apply(operations, label, std::nullopt, worker.image.get()).changed) return;
        ++worker.generation; worker.index();
        reply.notice = operations.size() == 1 ? QStringLiteral("Added 1 reference to the mapping.")
                                              : QStringLiteral("Added %1 references to the mapping.").arg(operations.size());
    }, {}, true);
}
void Session::apply_weak_declaration_repair(diff::WeakDeclarationRepair review,diff::Object object,
    std::uint64_t expected_generation,std::uint64_t expected_epoch)
{
    const bool same_epoch=epoch_==expected_epoch;
    dispatch([review=std::move(review),object=std::move(object),expected_generation,same_epoch](Worker& worker,Reply&) {
        worker.require_editable();
        if(!same_epoch || worker.generation!=expected_generation || !worker.image)
            throw ValidationError("The weak declaration review uses an out-of-date project or image");
        if(diff::apply_weak_declaration_repair(*worker.editor,review,worker.image,object)) {
            ++worker.generation;worker.index();
        }
    },{},true);
}
void Session::apply_weak_removal(diff::WeakRemoval review,std::uint64_t expected_generation,std::uint64_t expected_epoch)
{
    const bool same_epoch=epoch_==expected_epoch;
    dispatch([review=std::move(review),expected_generation,same_epoch](Worker& worker,Reply&) {
        worker.require_editable();
        if(!same_epoch || worker.generation!=expected_generation || !worker.image)
            throw ValidationError("The weak removal review uses an out-of-date project or image");
        if(diff::apply_weak_removal(*worker.editor,review,worker.image)) {
            ++worker.generation;worker.index();
        }
    },{},true);
}
namespace {
NamesListPlan read_names_list_review(const Project& project, const PeImage& image, const std::filesystem::path& file)
{
    const auto bytes = detail::read_import_file(file, NamesListLimits{}.input_bytes);
    return review_names_list(project, image, parse_names_list(bytes),
                             utf8(QString::fromStdU16String(file.filename().u16string())));
}
}

void Session::preview_names_list(const QString &path,
                                 std::function<void(std::shared_ptr<NamesListPlan>, QString)> receive)
{
    auto plan = std::make_shared<NamesListPlan>();
    const auto file = native_path(path);
    auto preview_problem = std::make_shared<QString>();
    dispatch([file, plan, preview_problem](Worker &worker, Reply &) {
        worker.require_editable();
        if (!worker.image)
            throw ValidationError("Choose the original executable before importing a names list.");
        try {
            *plan = read_names_list_review(worker.project(), *worker.image, file);
        } catch (const ValidationError& failure) {
            // The open import review owns the explanation for an invalid list.
            *preview_problem = text(failure.what());
        }
    }, [plan, preview_problem, receive = std::move(receive)](Reply &reply) {
        receive(reply.error.isEmpty() ? plan : nullptr, reply.error.isEmpty() ? *preview_problem : reply.error);
    }, false);
}
void Session::import_names_list(const QString& path, std::string review_digest, std::vector<std::size_t> replacements,
                                std::uint64_t generation, std::uint64_t epoch)
{
    const bool same_epoch = epoch == epoch_;
    dispatch([file = native_path(path), review_digest = std::move(review_digest), replacements = std::move(replacements),
              generation, same_epoch](Worker &worker, Reply &) {
        worker.require_editable();
        if (!same_epoch || worker.generation != generation || !worker.image)
            throw ValidationError("The mapping changed. Import the names list again.");
        auto review = read_names_list_review(worker.project(), *worker.image, file);
        if (review.digest != review_digest)
            throw ValidationError("The names list or its inputs changed. Import the names list again.");
        auto plan = select_names_list_replacements(std::move(review), replacements);
        plan.confirmed = true;
        if (worker.editor->apply("Import names list", [&](Project &draft) {
                apply_names_list(draft, plan, nullptr, worker.image.get());
            }, nullptr, worker.image.get()))
        {
            ++worker.generation;
            worker.index();
        }
    }, {}, true);
}
void Session::apply_names(std::shared_ptr<const diff::NameProposalPlan> review, std::vector<std::size_t> ticked,
    std::uint64_t expected_generation, std::uint64_t expected_epoch, std::function<void(NamesApplyResult)> done)
{
    if (busy_) {
        const QString reason = "Wait for the mapping operation to finish, then review the names again.";
        if (done) done({false, {}, reason});
        else emit errorOccurred(reason);
        return;
    }
    const bool same_epoch = epoch_ == expected_epoch;
    dispatch([review = std::move(review), ticked = std::move(ticked), expected_generation, same_epoch](Worker& worker, Reply& reply) {
        worker.require_editable();
        if (!same_epoch || worker.generation != expected_generation || !worker.image || !review)
            throw ValidationError("The mapping changed. Compare again before applying names.");
        const auto plan = diff::selected_names(worker.project(), *worker.image, *review, ticked);
        for (const auto& row : plan.entries)
            if (row.outcome == NamesListOutcome::Skip)
                reply.names_apply.refused.push_back(text(row.name + ": " + row.reason));
        if (!plan.empty() && worker.editor->apply("Apply names in the mapping", [&](Project& draft) {
                apply_names_list(draft, plan, nullptr, worker.image.get());
            }, nullptr, worker.image.get())) {
            reply.names_apply.applied = true;
            ++worker.generation;
            worker.index();
        }
    }, [done = std::move(done)](Reply& reply) {
        if (done) {
            reply.names_apply.error = reply.error;
            done(std::move(reply.names_apply));
        }
    }, true);
}
void Session::apply_created_modules(diff::CreateModulePlan review, std::vector<StableId> ticked,
                                    std::uint64_t expected_generation, std::uint64_t expected_epoch,
                                    std::function<void(QString)> done)
{
    const bool same_epoch=epoch_==expected_epoch;
    dispatch([review=std::move(review),ticked=std::move(ticked),expected_generation,same_epoch](Worker& worker,Reply&){
        worker.require_editable();
        if(!same_epoch||worker.generation!=expected_generation||!worker.image) {
            // Says when only the settings files changed; any other edit since the review is a mapping change.
            const auto changed=same_epoch && worker.image ? diff::create_module_preview_changed(worker.model(),review,"Review") : std::string{};
            throw ValidationError(changed.empty() ? "The mapping changed. Review Create module again." : changed);
        }
        if(worker.editor->legacy([&](ProjectEditor& editor){
            const auto model = ProjectReadView::retain(editor.retain_revision());
            const auto selected = diff::select_create_module_symbols(model, *worker.image, review, ticked);
            diff::apply_create_module(editor, *worker.image, selected);
        })){++worker.generation;worker.index();}
    }, [done=std::move(done)](Reply& reply) { if(done) done(reply.error); }, true);
}
void Session::move_symbol_owner(diff::ImageInputSnapshot inputs, std::string object, StableId symbol,
                                std::uint64_t generation, std::uint64_t epoch)
{
    const bool same_epoch = epoch_ == epoch;
    dispatch([inputs = std::move(inputs), object = std::move(object), symbol = std::move(symbol), generation,
              same_epoch](Worker& worker, Reply&) {
        worker.require_editable();
        if (!same_epoch || worker.generation != generation || !worker.image)
            throw ValidationError("The mapping changed. Review the symbol move again.");
        if (worker.editor->legacy([&](ProjectEditor& editor) {
                diff::move_symbol_owner(editor, *worker.image, inputs, object, symbol);
            })) {
            ++worker.generation;
            worker.index();
        }
    }, {}, true);
}
void Session::apply_ordinary_repair(diff::OrdinaryRepair review,std::uint64_t expected_generation,std::uint64_t expected_epoch)
{
    const bool same_epoch=epoch_==expected_epoch;
    dispatch([review=std::move(review),expected_generation,same_epoch](Worker& worker,Reply&) {
        worker.require_editable();
        if(!same_epoch || worker.generation!=expected_generation || !worker.image)
            throw ValidationError("The relocation review uses an out-of-date project or image");
        if(diff::apply_ordinary_repair(*worker.editor,review,worker.image)) {
            ++worker.generation;worker.index();
        }
    },{},true);
}
void Session::adopt_replicated_policy(const diff::ReplicatedPolicyReview& review,ReplicatedPolicyAcknowledgements acknowledgements,
    std::uint64_t expected_generation,std::uint64_t expected_epoch)
{
    const bool same_epoch=epoch_==expected_epoch;
    dispatch([review,acknowledgements,expected_generation,same_epoch](Worker& worker,Reply&) {
        worker.require_editable();
        if(!same_epoch || worker.generation!=expected_generation || !worker.image)
            throw ValidationError("The replicated group review uses an out-of-date project or image");
        const auto before=worker.editor->draft();
        const auto planned=diff::prepare_replicated_policy_adoption(before,worker.image,review,acknowledgements);
        if(diff::apply_replicated_policy_adoption(*worker.editor,planned,worker.image)) {
            // The facts the review saw, for stale details later; the record stores only their digests.
            diff::save_replicated_review_facts(before.root(),planned.summary().comparison_digest,
                diff::replicated_review_facts(before,review));
            ++worker.generation;worker.index();
        }
    },{},true);
}
void Session::refresh_replicated_policies(std::uint64_t expected_generation,std::uint64_t expected_epoch)
{
    const bool same_epoch=epoch_==expected_epoch;
    dispatch([expected_generation,same_epoch](Worker& worker,Reply&) {
        worker.require_editable();
        if(!same_epoch || worker.generation!=expected_generation || !worker.image)
            throw ValidationError("The replicated group review uses an out-of-date project or image");
        const auto before=worker.editor->draft();
        const auto plan=diff::plan_replicated_policy_refresh(before,worker.image,std::nullopt);
        if(!plan.refreshed)
            throw ValidationError(plan.stale
                ? "no recorded policy has first-generation fingerprints that are still current; a stale one is "
                  "refused, so review it and choose Compare as one again"
                : "every recorded policy already has second-generation fingerprints");
        if(diff::apply_replicated_policy_refresh(*worker.editor,plan,worker.image)) {
            for(const auto& g:plan.groups)
                if(g.generation==1) diff::save_replicated_review_facts(before.root(),g.comparison_digest,g.facts);
            ++worker.generation;worker.index();
        }
    },{},true);
}
void Session::readopt_replicated_policies(std::shared_ptr<const diff::ReplicatedReadoption> previewed,
    std::uint64_t expected_generation,std::uint64_t expected_epoch)
{
    const bool same_epoch=epoch_==expected_epoch;
    dispatch([previewed=std::move(previewed),expected_generation,same_epoch](Worker& worker,Reply&) {
        worker.require_editable();
        if(!same_epoch || worker.generation!=expected_generation || !worker.image || !previewed)
            throw ValidationError("The replicated group review uses an out-of-date project or image");
        const auto before=worker.editor->draft();
        auto plan=*previewed;
        if(!diff::replicated_readoption_planned_on(plan,before)) {
            plan=diff::plan_replicated_policy_readoption(before,worker.image);
            if(diff::replicated_readoption_lines(plan,false)!=diff::replicated_readoption_lines(*previewed,false))
                throw ValidationError("the saved choices changed since the preview; preview the re-adoption again");
        }
        // Groups current again need no edit, so a plan with only those has nothing to apply.
        if(!plan.adopted() && plan.current_again())
            return;
        if(!plan.adopted())
            throw ValidationError("no stale saved choice passes its review again");
        if(diff::apply_replicated_policy_readoption(*worker.editor,plan,worker.image)) {
            // The facts each review saw, for stale details later; the records store only their digests.
            diff::save_replicated_readoption_facts(before.root(),plan);
            ++worker.generation;worker.index();
        }
    },{},true);
}
void Session::withdraw_replicated_policy(StableId group,std::uint64_t expected_generation,std::uint64_t expected_epoch)
{
    const bool same_epoch=epoch_==expected_epoch;
    dispatch([group=std::move(group),expected_generation,same_epoch](Worker& worker,Reply&) {
        worker.require_editable();
        if(!same_epoch || worker.generation!=expected_generation)
            throw ValidationError("The replicated group withdrawal uses an out-of-date project");
        const auto records=replicated_definitions(worker.editor->draft());
        const auto& definition=diff::replicated_group(records,group);
        const auto operations=diff::replicated_policy_withdrawal(worker.editor->draft(),definition.id);
        const auto result=worker.editor->apply(operations,"Withdraw replicated policy for "+definition.linkage_name,std::nullopt,worker.image.get());
        if(result.changed) { ++worker.generation;worker.index(); }
    },{},true);
}
void Session::update_diff_configuration(DiffConfiguration configuration, std::uint64_t expected_generation)
{
    dispatch([configuration = std::move(configuration), expected_generation](Worker& worker, Reply&) {
        worker.require_editable();
        if (worker.generation != expected_generation) throw ValidationError("The diff settings were changed on an out-of-date project. Refresh first");
        if (worker.editor->update_diff_configuration("Update diff settings", configuration)) {
            ++worker.generation; worker.index();
        }
    }, {}, true);
}
void Session::read_build_unit(StableId selector, std::function<void(BuildUnitCapture)> receive, bool exact_id,
                              BuildUnitChannel channel)
{
    Q_ASSERT(QThread::currentThread() == thread());
    if (shutting_down_) return;
    if (!channel) channel = std::make_shared<std::atomic_uint64_t>(0);
    const auto request = ++*channel;
    BuildUnitCapture result; result.epoch = epoch_; result.generation = info_.generation;
    if (busy_ || !info_.loaded || selector.empty() || selector.size() > 4096) {
        result.problem = busy_ ? "Mapping edit in progress" : !info_.loaded ? "Open a mapping project first"
                                                                                 : "Enter an object ID or name of up to 4096 characters.";
        receive(std::move(result)); return;
    }
    const auto token = std::move(channel); const auto worker = worker_;
    QMetaObject::invokeMethod(executor_, [this, worker, token, request, result = std::move(result),
        selector = std::move(selector), exact_id, receive = std::move(receive)]() mutable {
        try {
            if (token->load() != request || worker->generation != result.generation) throw TaskCancelled{};
            if (!worker->editor) throw ValidationError("Open a mapping project first");
            const auto revision = worker->model();
            result.unit = resolve_comparison_unit(revision, selector);
            if (exact_id && result.unit->id != selector)
                throw ValidationError("The selected object was removed. Choose an object to build.");
        } catch (const std::exception& error) { result.unit.reset(); result.problem = text(error.what()); }
        QMetaObject::invokeMethod(this, [this, token, request, result = std::move(result),
            receive = std::move(receive)]() mutable {
            if (shutting_down_ || token->load() != request) return;
            if (result.epoch != epoch_ || result.generation != info_.generation || busy_) {
                result.unit.reset(); result.problem = "The selected object changed. Choose an object to build.";
            }
            receive(std::move(result));
        }, Qt::QueuedConnection);
    }, Qt::QueuedConnection);
}
void Session::preview_image_rename(ImageReviewEdit edit, ImageContextCapture source,
                                   std::function<void(QString, bool)> receive)
{
    const bool same_epoch = epoch_ == source.epoch;
    auto result = std::make_shared<std::pair<QString, bool>>();
    dispatch([edit = std::move(edit), source = std::move(source), same_epoch, result](Worker &worker, Reply &) {
        try
        {
            worker.require_image_review(source, same_epoch);
            const auto row = worker.review_picked_rename(edit);
            *result = {text(row.conflict), row.selectable && !row.ticked};
        }
        catch (const std::exception &error)
        {
            result->first = text(error.what());
        }
    }, [result, receive = std::move(receive)](Reply &reply) {
        receive(reply.error.isEmpty() ? result->first : reply.error, result->second);
    }, false);
}
void Session::apply_image_review(ImageReviewEdit edit, ImageContextCapture source, std::function<void(QString)> done)
{
    const bool same_epoch = epoch_ == source.epoch;
    dispatch(
        [edit = std::move(edit), source = std::move(source), same_epoch](Worker& worker, Reply&) {
            worker.require_image_review(source, same_epoch);
            if (edit.kind == ImageReviewKind::NameAddress)
            {
                if (!edit.address)
                    throw ValidationError("Choose an address in the original.");
                if (edit.rebuilt_name.empty() || edit.rebuilt_name.size() > 4096)
                    throw ValidationError("Reviewed linkage name is empty or exceeds the name limit");
                if (std::ranges::none_of(worker.image->sections(), [&](const auto &section) {
                        return edit.address->value >= section.rva &&
                               edit.address->value - section.rva < loaded_section_size(section);
                    }))
                    throw ValidationError("Choose an address in the original.");
                if (std::ranges::any_of(worker.model().symbols(), [&](const auto &symbol) {
                        return symbol.rva == edit.address;
                    }))
                    throw ValidationError("This address already has a name in the mapping.");
                ProjectSymbol record;
                record.name = edit.rebuilt_name;
                record.rva = edit.address;
                record.kind = edit.symbol_kind;
                record.binding = edit.binding;
                (void)worker.editor->create_symbol("Add symbol at address", std::move(record), nullptr, worker.image.get());
                ++worker.generation;
                worker.index();
                return;
            }
            const auto found = worker.symbols.find(edit.symbol);
            if (found == worker.symbols.end())
                throw ValidationError("Reviewed image symbol no longer exists");
            const auto& symbol = worker.model().symbols()[found->second];
            if (edit.address && symbol.rva != edit.address)
                throw ValidationError("The original symbol moved. Choose its new address in Pair with.");
            bool changed = false;
            if (edit.kind == ImageReviewKind::PairSymbol) {
                if (!edit.unit.starts_with("object:")) {
                    const auto unit = resolve_comparison_unit(worker.model(), edit.unit);
                    if (unit.id != edit.unit)
                        throw ValidationError("To pair the symbols, select the ID of the object used in the comparison.");
                }
                changed = worker.editor->update_diff_configuration(
                    "Pair symbols in the mapping",
                    with_diff_pair(worker.model().diff_configuration(), edit.unit, edit.symbol, edit.rebuilt_name));
            } else {
                std::vector<diffzilla::Operation> operations;
                std::string label;
                std::optional<DiffConfiguration> unpaired;
                if (edit.kind == ImageReviewKind::RenameSymbol) {
                    if (symbol.kind != edit.symbol_kind || !symbol.rva)
                        throw ValidationError("Choose an original symbol of the same kind.");
                    if (edit.rebuilt_name.empty() || edit.rebuilt_name.size() > 4096)
                        throw ValidationError("Reviewed linkage name is empty or exceeds the name limit");
                    if (!edit.input_path.isEmpty())
                    {
                        const auto reviewed = worker.review_picked_rename(edit);
                        if (!reviewed.selectable || (!reviewed.ticked && !edit.allow_unchecked_rename))
                            throw ValidationError(reviewed.conflict);
                    }
                    SymbolPatch patch;
                    patch.name = edit.rebuilt_name;
                    operations.push_back(SymbolOperation{edit.symbol, EditMode::Update, std::move(patch)});
                    label = "Apply name in the mapping";
                    // A pair saved for the old name has nothing left to do once the names match: it goes in the
                    // same step, so Undo brings both back.
                    if (edit.replace_pairs && !edit.unit.empty()) {
                        const auto& configuration = worker.model().diff_configuration();
                        auto replaced = without_diff_pairs(configuration, edit.unit, edit.symbol);
                        if (!(replaced == configuration)) unpaired = std::move(replaced);
                    }
                } else if (edit.kind == ImageReviewKind::MoveAllocation) {
                    // Nothing to move yet. Add to module gives a paired symbol its allocation in the module;
                    // the mapper defines one for code or data at the symbol's address.
                    if (symbol.contribution_id.empty())
                        throw ValidationError(symbol.kind == SymbolKind::Function
                            ? "This function has no allocation yet, so there is none to move. Choose Add to module… for it, or Define function… in the mapper."
                            : "This data symbol has no allocation yet, so there is none to move. Choose Add to module… for it, or Define data… in the mapper.");
                    ContributionPatch patch;
                    patch.module_id = edit.module;
                    operations.push_back(
                        ContributionOperation{symbol.contribution_id, EditMode::Update, std::move(patch)});
                    label = "Move image allocation to module";
                } else
                    throw ValidationError("Unsupported image review action");
                if (unpaired)
                    changed = worker.editor->apply(label, [&](Project& project) {
                        const auto at = std::ranges::find(project.symbols, edit.symbol, &ProjectSymbol::id);
                        if (at == project.symbols.end())
                            throw ValidationError("Reviewed image symbol no longer exists");
                        at->name = edit.rebuilt_name;
                        project.diff_configuration = *unpaired;
                    }, nullptr, worker.image.get());
                else
                    changed = worker.editor->apply(operations, label, std::nullopt, worker.image.get()).changed;
            }
            if (changed) {
                ++worker.generation;
                worker.index();
            }
        },
        done ? Delivery([done = std::move(done)](Reply& reply) { done(reply.error); }) : Delivery{}, true);
}
void Session::apply_ownership_range(diff::OwnershipRangeReview review, ImageContextCapture source,
                                    bool reviewed_expressions)
{
    const bool same_epoch = epoch_ == source.epoch;
    dispatch(
        [review = std::move(review), source = std::move(source), same_epoch, reviewed_expressions](Worker& worker,
                                                                                                   Reply&) {
            worker.require_image_review(source, same_epoch);
            if (diff::apply_ownership_range(*worker.editor, review, worker.image, reviewed_expressions)) {
                ++worker.generation;
                worker.index();
            }
        },
        {}, true);
}
void Session::read_image_context(std::function<void(ImageContextCapture)> receive, DiffTargetSource source)
{
    Q_ASSERT(QThread::currentThread() == thread());
    if (shutting_down_)
        return;
    ImageContextCapture result;
    result.epoch = epoch_;
    result.generation = info_.generation;
    result.source = source;
    if (busy_ || !info_.loaded || !info_.has_image ||
        (source != DiffTargetSource::Applied && source != DiffTargetSource::Saved)) {
        result.problem =
            busy_ ? "Mapping edit in progress" : "Open a mapping and attach its verified original executable";
        receive(std::move(result));
        return;
    }
    const auto worker = worker_;
    QMetaObject::invokeMethod(
        executor_,
        [this, worker, result = std::move(result), receive = std::move(receive)]() mutable {
            try {
                if (worker->generation != result.generation || !worker->editor || !worker->image)
                    throw TaskCancelled{};
                result.revision = result.source == DiffTargetSource::Saved
                                      ? ProjectReadView::retain(ProjectRevision(worker->editor->base()))
                                      : worker->model();
                if (result.source == DiffTargetSource::Applied && worker->editor->is_dirty())
                    result.draft_base = worker->editor->base();
                result.image = worker->image;
            } catch (const std::exception& error) {
                result.problem = text(error.what());
            }
            QMetaObject::invokeMethod(
                this,
                [this, result = std::move(result), receive = std::move(receive)]() mutable {
                    if (shutting_down_)
                        return;
                    if (result.epoch != epoch_ || result.generation != info_.generation || busy_) {
                        result.problem = "Image context superseded; refresh required";
                    }
                    if (!result.problem.isEmpty()) {
                        result.revision = {};
                        result.image.reset();
                        result.draft_base.reset();
                    }
                    receive(std::move(result));
                },
                Qt::QueuedConnection);
        },
        Qt::QueuedConnection);
}
void Session::read_diff_unit(StableId selector, std::function<void(DiffUnitCapture)> receive,
                            DiffTargetSource source, bool exact_id)
{
    read_unit_metadata(std::move(selector),std::move(receive),source,exact_id,diff_unit_request_);
}
void Session::read_weak_decision_unit(StableId selector,std::function<void(DiffUnitCapture)> receive,bool exact_id)
{
    read_unit_metadata(std::move(selector),std::move(receive),DiffTargetSource::Applied,exact_id,weak_decision_request_);
}
void Session::read_weak_declaration_unit(StableId selector,std::function<void(DiffUnitCapture)> receive,bool exact_id)
{
    read_unit_metadata(std::move(selector),std::move(receive),DiffTargetSource::Applied,exact_id,weak_declaration_request_);
}
void Session::read_unit_metadata(StableId selector,std::function<void(DiffUnitCapture)> receive,
    DiffTargetSource source,bool exact_id,std::shared_ptr<std::atomic_uint64_t> token)
{
    Q_ASSERT(QThread::currentThread() == thread());
    if (shutting_down_) return;
    const auto request = ++*token;
    DiffUnitCapture result; result.epoch = epoch_; result.generation = info_.generation; result.source = source;
    if (busy_ || !info_.loaded || selector.empty() || selector.size() > 4096 ||
        (source != DiffTargetSource::Applied && source != DiffTargetSource::Saved)) {
        result.problem = busy_ ? "Mapping edit in progress" : !info_.loaded ? "Open a mapping project first"
            : "Enter an object ID or name.";
        receive(std::move(result)); return;
    }
    const auto worker = worker_;
    QMetaObject::invokeMethod(executor_, [this,worker,token,request,selector=std::move(selector),exact_id,
        result=std::move(result),receive=std::move(receive)]() mutable {
        try {
            if (token->load()!=request || worker->generation!=result.generation) throw TaskCancelled{};
            if (!worker->editor) throw ValidationError("Open a mapping project first");
            result.revision = result.source==DiffTargetSource::Saved
                ? ProjectReadView::retain(ProjectRevision(worker->editor->base())) : worker->model();
            result.image = worker->image;
            if (!exact_id) result.unit = resolve_comparison_unit(result.revision,selector);
            else {
                for (const auto& unit:result.revision.comparison_units())
                    if (unit.id==selector) {result.unit=unit;break;}
                if (!result.unit) {
                    for (const auto& module:result.revision.modules())
                        if (module.id==selector) {
                            bool explicit_units=false;
                            for (const auto& unit:result.revision.comparison_units())
                                explicit_units |= unit.module_id==module.id;
                            if (!explicit_units)
                                result.unit=ComparisonUnit{module.id,module.id,module.name,module.object_path,{},{},{}};
                            break;
                        }
                }
                if (!result.unit) throw ValidationError("No object has that ID. Choose an object again.");
            }
            if (token->load()!=request) throw TaskCancelled{};
        } catch (const std::exception& error) {
            result.unit.reset();result.revision={};result.image.reset();result.problem=text(error.what());
        }
        QMetaObject::invokeMethod(this,[this,token,request,result=std::move(result),
            receive=std::move(receive)]() mutable {
            if (shutting_down_ || token->load()!=request) return;
            if (result.epoch!=epoch_ || result.generation!=info_.generation || busy_) {
                result.unit.reset();result.revision={};result.image.reset();
                result.problem="The selected object changed. Press Refresh.";
            }
            receive(std::move(result));
        },Qt::QueuedConnection);
    },Qt::QueuedConnection);
}
void Session::cancel_diff_target()
{
    Q_ASSERT(QThread::currentThread()==thread());
    ++*diff_request_;
    if(diff_runner_)diff_runner_->cancel();
}
void Session::release_diff_target()
{
    Q_ASSERT(QThread::currentThread() == thread());
    ++*diff_request_;
    if (diff_runner_) diff_runner_->retire_context();
    // The quick comparison's stored pairing parts read the released mapping's rows.
    diff::forget_symbol_pairing();
}
void Session::read_diff_target(StableId selector, StableId module, std::function<void(DiffTargetCapture)> receive,
    bool exact_id, DiffTargetSource source, StableId comparison_unit, bool exact_unit)
{
    Q_ASSERT(QThread::currentThread()==thread());
    if(shutting_down_)return;
    cancel_diff_target();
    if(busy_||!info_.loaded){
        DiffTargetCapture result;result.source=source;
        result.problem=busy_?"Mapping edit in progress":"Open a mapping project first";receive(std::move(result));return;
    }
    const auto epoch=epoch_,generation=info_.generation,request=diff_request_->load();const auto token=diff_request_;
    const auto worker=worker_;auto result=std::make_shared<DiffTargetCapture>();
    result->epoch=epoch;result->generation=generation;result->source=source;
    struct Inputs {std::shared_ptr<const PeImage> image;std::exception_ptr error;};
    const auto inputs=std::make_shared<Inputs>();const auto delivered=std::make_shared<bool>(false);
    const auto timing=performance_tracing_?std::make_shared<RequestTiming>():nullptr;
    const auto enqueued=timing?check_ticks():0;
    if(timing){timing->sequence=++trace_sequence_;timing->operation="diff-capture";timing->native_outcome="not-started";}
    using Completion=std::function<void(std::exception_ptr,std::chrono::steady_clock::time_point)>;
    auto deliver=std::make_shared<Completion>([this,epoch,generation,request,token,result,delivered,timing,
        receive=std::move(receive)](std::exception_ptr error,auto finished) mutable {
        if(shutting_down_||std::exchange(*delivered,true))return;
        if(error){try{std::rethrow_exception(error);}catch(const diff::MissingMappedSymbol& e){result->problem=text(e.what());result->not_mapped=true;
                if(result->revision.valid())result->toolchain=result->revision.toolchain();}
            catch(const diff::ReplicatedDiffUnavailable& e){result->problem=text(e.detail());result->problem_kind=DiffTargetCapture::ProblemKind::ReplicatedUnavailable;}
            catch(const std::exception& e){result->problem=text(e.what());}
            catch(...){result->problem="Could not read comparison inputs";}}
        const bool current=token->load()==request&&epoch==epoch_&&generation==info_.generation&&!busy_
            &&(!result->revision.valid()||text(result->revision.digest())==info_.digest);
        if(!current){result->problem="The comparison inputs were replaced or the mapping changed. Refresh to compare again.";result->not_mapped=false;result->problem_kind=DiffTargetCapture::ProblemKind::Other;}
        if(!result->problem.isEmpty()){result->input.reset();result->image.reset();result->symbol.reset();result->revision={};}
        const auto started=timing?check_ticks():0;
        if(timing){
            timing->outcome=!current?"superseded-at-delivery":result->problem.isEmpty()?"delivered":"error";
            if(finished!=std::chrono::steady_clock::time_point{})timing->delivery_queue_ms=
                (started-std::chrono::duration_cast<std::chrono::nanoseconds>(finished.time_since_epoch()).count())/1.0e6;
        }
        QPointer<Session> alive(this);receive(std::move(*result));
        if(alive&&timing){timing->delivery_ms=(check_ticks()-started)/1.0e6;emit alive->requestMeasured(*timing);}
    });
    // The editor only lends an immutable model/image capability. All indexing,
    // source-proof replay and symbol capture run on the independent read worker.
    QMetaObject::invokeMethod(executor_,[this,worker,generation,request,token,result,inputs,deliver,timing,enqueued,
        selector=std::move(selector),module=std::move(module),exact_id,source,
        comparison_unit=std::move(comparison_unit),exact_unit]() mutable {
        try{
            if(token->load()!=request||worker->generation!=generation)throw TaskCancelled{};
            if(!worker->editor||!worker->image)throw ValidationError("Attach the verified original image for live diffing");
            if(source==DiffTargetSource::Saved)result->revision=ProjectReadView::retain(ProjectRevision(worker->editor->base()));
            else if(source==DiffTargetSource::Applied)result->revision=worker->model();
            else throw ValidationError("Unsupported diff target source");
            inputs->image=worker->image;result->image=inputs->image;
        }catch(...){inputs->error=std::current_exception();}
        QMetaObject::invokeMethod(this,[this,result,inputs,deliver,timing,enqueued,request,token,
            selector=std::move(selector),module=std::move(module),exact_id,source,
            comparison_unit=std::move(comparison_unit),exact_unit]() mutable {
            if(shutting_down_)return;
            if(inputs->error){(*deliver)(inputs->error,{});return;}
            if(token->load()!=request||result->epoch!=epoch_||result->generation!=info_.generation||busy_){
                (*deliver)(std::make_exception_ptr(TaskCancelled{}),{});return;
            }
            try{
                if(!diff_runner_)diff_runner_=std::make_unique<LatestTaskRunner>("mapping-diff-read-worker");
                diff_runner_->submit_with_context([this,result,inputs,timing,enqueued,selector=std::move(selector),
                    module=std::move(module),exact_id,source,comparison_unit=std::move(comparison_unit),exact_unit]
                    (std::stop_token stop,QObject& context){
                    DiffReadTiming measured{timing};
                    if(timing){timing->native_started_ns=check_ticks();timing->queue_ms=(timing->native_started_ns-enqueued)/1.0e6;
                        emit requestStarted(timing->sequence,timing->operation);}
                    DiffReadState* failed_state=nullptr;
                    try{
                        NativeTaskControl control;control.stop_token=stop;detail::task_checkpoint(&control);
                        auto& state=diff_read_state(context);failed_state=&state;
                        if(!state.listing||state.image!=inputs->image){state.listing.reset();state.image=inputs->image;
                            state.listing=std::make_unique<Listing>(result->revision,state.image.get());}
                        else state.listing->reset(result->revision,state.image.get());
                        auto input=diff::project_symbol_input(result->revision,*state.image,*state.listing,
                            selector,module,&control,exact_id,comparison_unit,{},nullptr,nullptr,nullptr,&state.compiler_bytes,nullptr,
                            &state.weak_reads);
                        if(const auto bytes=state.compiler_bytes.patches())result->compiler_patch_set_sha256=bytes->sha256();
                        if(exact_unit&&(comparison_unit.empty()||input.native_unit!=comparison_unit))
                            throw ValidationError("No comparison object has that ID. Choose an object again.");
                        diff::ReplicaIndex replicas(result->revision,*state.image,state.listing.get());
                        result->replicas=std::make_shared<const diff::ReplicaDiscovery>(replicas.inspect(input,nullptr,&control));
                        if(result->revision.required_features().contains("replicated-definitions")){
                            const auto digest=std::string(result->revision.digest());
                            if(!state.replicated||state.replicated_digest!=digest){
                                state.replicated.reset();
                                state.replicated=std::make_shared<const ReplicatedDefinitions>(replicated_definitions(result->revision,{},&control));
                                state.replicated_digest=digest;
                            }
                            if(auto member=diff::replicated_membership(*state.replicated,input.native_symbol))
                                result->replicated=std::make_shared<const diff::ReplicatedMembership>(std::move(*member));
                        }
                        result->input=std::make_shared<const diff::SymbolInput>(std::move(input));
                        if(source==DiffTargetSource::Applied&&result->input->native_member.empty()){
                            const auto& symbols=result->revision.symbols();const ProjectSymbol* selected=nullptr;
                            if(symbols.has_id_index())selected=symbols.find_id(result->input->native_symbol);
                            else for(const auto& symbol:symbols){detail::task_checkpoint(&control);
                                if(symbol.id==result->input->native_symbol){selected=&symbol;break;}}
                            if(selected)result->symbol=*selected;
                        }
                        detail::task_checkpoint(&control);if(timing)timing->native_outcome="completed";
                    }catch(const TaskCancelled&){if(failed_state)failed_state->listing.reset();if(timing)timing->native_outcome="cancelled";throw;}
                    catch(...){if(failed_state)failed_state->listing.reset();if(timing)timing->native_outcome="failed";throw;}
                },[this,deliver](std::exception_ptr error,auto finished){
                    // User delivery may close the project. It must not destroy
                    // the runner from inside its own completion stack.
                    QMetaObject::invokeMethod(this,[deliver,error,finished]{(*deliver)(error,finished);},Qt::QueuedConnection);
                });
            }catch(...){(*deliver)(std::current_exception(),{});}
        },Qt::QueuedConnection);
    },Qt::QueuedConnection);
}

void Session::check(const StableId& module)
{
    if (busy_) return;
    if (!check_runner_) check_runner_ = std::make_unique<LatestTaskRunner>();
    auto request = std::make_shared<CheckRequest>();
    request->id = ++next_check_; request->epoch = epoch_; request->generation = info_.generation; request->module = module;
    request->tracing = performance_tracing_;
    if (request->tracing) {
        request->enqueued_ns = check_ticks(); request->timing.sequence = ++trace_sequence_;
        request->timing.operation = QString::fromUtf8(std::source_location::current().function_name());
        request->timing.native_outcome = "not-started";
    }
    auto previous = std::exchange(check_request_, request);
    check_status_ = {request->id, info_.generation, true, false, {}};
    check_runner_->cancel();
    if (previous && !previous->submitted) finish_check(previous, std::make_exception_ptr(TaskCancelled{}), 0);
    if (check_request_ == request) { emit checkChanged(); capture_check(); }
}
void Session::cancel_check()
{
    if (!check_request_ && !check_status_.pending) return;
    auto previous = std::exchange(check_request_, {});
    check_status_.cancel_requested = true;
    check_status_.pending = check_runner_ && check_runner_->active();
    if (check_runner_) check_runner_->cancel();
    if (previous && !previous->submitted) finish_check(previous, std::make_exception_ptr(TaskCancelled{}), 0);
    if (!shutting_down_) emit checkChanged();
}
void Session::capture_check()
{
    if (!check_request_ || check_request_->submitted || check_capture_pending_ || shutting_down_) return;
    check_capture_pending_ = true;
    const auto epoch = epoch_; const auto worker = worker_;
    auto snapshot = std::make_shared<CheckSnapshot>();
    QMetaObject::invokeMethod(executor_, [this, worker, epoch, snapshot] {
        snapshot->generation = worker->generation;
        try {
            (void)worker->model();
            snapshot->project = worker->flat_draft(); snapshot->image = worker->image;
        } catch (...) { snapshot->error = std::current_exception(); }
        QMetaObject::invokeMethod(this, [this, epoch, snapshot] {
            check_capture_pending_ = false;
            auto request = check_request_;
            if (shutting_down_ || !request) return;
            if (epoch != epoch_ || request->epoch != epoch) { capture_check(); return; }
            if (busy_ || snapshot->generation != info_.generation) { cancel_check(); return; }
            request->generation = snapshot->generation; check_status_.generation = snapshot->generation;
            if (snapshot->error) { finish_check(request, snapshot->error, 0); return; }
            request->submitted = true;
            check_runner_->submit([this, request, snapshot](std::stop_token stop) {
                if (request->tracing) {
                    request->timing.native_started_ns = check_ticks();
                    request->timing.queue_ms = (request->timing.native_started_ns - request->enqueued_ns) / 1.0e6;
                    emit requestStarted(request->timing.sequence, request->timing.operation);
                }
                NativeTaskControl control; control.stop_token = stop;
                request->diagnostics = run_project_check(*snapshot->project, snapshot->image.get(), request->module, &control);
            }, [this, request](std::exception_ptr error, std::chrono::steady_clock::time_point ended) {
                finish_check(request, error, std::chrono::duration_cast<std::chrono::nanoseconds>(ended.time_since_epoch()).count());
            });
            if (check_request_ == request) emit checkChanged();
        }, Qt::QueuedConnection);
    }, Qt::QueuedConnection);
}
void Session::finish_check(const std::shared_ptr<CheckRequest>& request, std::exception_ptr error, std::int64_t ended_ns)
{
    if (shutting_down_) return;
    const auto delivering = request->tracing ? check_ticks() : 0;
    bool cancelled = false; QString problem;
    if (error) {
        try { std::rethrow_exception(error); }
        catch (const TaskCancelled&) { cancelled = true; }
        catch (const std::exception& failure) { problem = text(failure.what()); }
        catch (...) { problem = "Unknown mapping check failure"; }
    }
    const bool current = check_request_ == request && request->epoch == epoch_ && request->generation == info_.generation;
    QString outcome;
    if (request->epoch != epoch_) outcome = "old-epoch";
    else if (request->generation != info_.generation) outcome = "changed-generation";
    else if (!current) outcome = request->timing.native_started_ns ? "superseded-at-delivery" : "superseded-before-execution";
    else outcome = problem.isEmpty() && !cancelled ? "delivered" : cancelled ? "cancelled" : "error";
    bool diagnostics_changed = false, state_changed = false;
    if (check_request_ == request) {
        check_request_.reset(); check_status_.pending = false; state_changed = true;
        check_status_.cancel_requested = cancelled || !current;
        if (current && !cancelled) {
            check_status_.problem = problem;
            diagnostics_ = std::move(request->diagnostics); diagnostics_changed = true;
        }
    } else if (!check_request_ && check_status_.cancel_requested && check_runner_ && !check_runner_->active()) {
        check_status_.pending = false; state_changed = true;
    }
    if (diagnostics_changed) emit diagnosticsChanged();
    if (state_changed) emit checkChanged();
    if (current && !problem.isEmpty()) emit errorOccurred(problem);
    if (request->tracing) {
        auto& timing = request->timing;
        timing.native_outcome = !timing.native_started_ns ? "not-started" : cancelled ? "cancelled" : problem.isEmpty() ? "completed" : "failed";
        timing.native_finished_ns = timing.native_started_ns ? ended_ns : 0;
        if (timing.native_started_ns) {
            timing.operation_ms = (ended_ns - timing.native_started_ns) / 1.0e6;
            timing.delivery_queue_ms = (delivering - ended_ns) / 1.0e6;
        } else timing.queue_ms = (delivering - request->enqueued_ns) / 1.0e6;
        timing.outcome = outcome; timing.delivery_ms = (check_ticks() - delivering) / 1.0e6;
        emit requestMeasured(timing);
    }
}
void Session::export_module(const StableId& module, const QString& directory, const QString& rebuilt, bool save_first, ExportOptions options)
{
    if (export_status_.pending) { emit errorOccurred("Wait for the running export to finish"); return; }
    dispatch([module, directory, rebuilt, save_first, options](Worker& worker, Reply& reply) {
        if (save_first) { reply.receipt = worker.save("Save mapping"); reply.did_save = true; }
        worker.require_editable();
        if (worker.editor->is_dirty()) throw ValidationError("Save the draft before exporting");
        if (!worker.image) throw ValidationError("Attach the matching executable before exporting");
        auto job = std::make_shared<ExportJob>();
        job->base = worker.editor->base(); job->image = worker.image; job->module = module;
        job->directory = directory; job->rebuilt = rebuilt; job->options = options; job->generation = worker.generation;
        reply.export_job = std::move(job);
    }, [this](Reply& reply) {
        if (reply.export_job) start_export(std::move(reply.export_job));
        else deliver_export(reply);
    }, true);
}
void Session::export_project(const QString& directory, const QString& rebuilt_root, bool save_first, ExportOptions options)
{
    if (export_status_.pending) { emit errorOccurred("Wait for the running export to finish"); return; }
    dispatch([directory, rebuilt_root, save_first, options](Worker& worker, Reply& reply) {
        if (save_first) { reply.receipt = worker.save("Save mapping"); reply.did_save = true; }
        worker.require_editable();
        if (worker.editor->is_dirty()) throw ValidationError("Save the draft before exporting");
        if (!worker.image) throw ValidationError("Attach the matching executable before exporting");
        auto job = std::make_shared<ExportJob>();
        job->base = worker.editor->base(); job->image = worker.image; job->whole = true;
        job->directory = directory; job->rebuilt = rebuilt_root; job->options = options; job->generation = worker.generation;
        reply.export_job = std::move(job);
    }, [this](Reply& reply) {
        if (reply.export_job) start_export(std::move(reply.export_job));
        else deliver_export(reply);
    }, true);
}
// The saved snapshot and image are immutable: checks and export run off the
// interactive worker, so browsing and editing stay available meanwhile.
void Session::start_export(std::shared_ptr<ExportJob> job)
{
    if (shutting_down_) return;
    if (!export_runner_) export_runner_ = std::make_unique<LatestTaskRunner>("export-worker", QThread::LowPriority);
    job->epoch = epoch_;
    export_status_ = {}; export_status_.pending = true;
    emit exportStatusChanged();
    export_runner_->submit([job](std::stop_token stop) {
        NativeTaskControl control; control.stop_token = stop;
        const auto& project = job->base->project();
        auto diagnostics = check_project(project, job->whole ? std::string_view{} : std::string_view{job->module},
                                         job->image.get(), &control);
        // Diagnostic addresses: one traversal of the families they name.
        std::unordered_map<std::string_view, std::optional<Rva>> addresses;
        for (const auto& diagnostic : diagnostics) if (!diagnostic.entity_id.empty()) addresses.try_emplace(diagnostic.entity_id);
        if (!addresses.empty()) {
            const auto locate = [&](std::string_view id, std::optional<Rva> address) {
                const auto found = addresses.find(id);
                if (found != addresses.end() && !found->second) found->second = address;
            };
            for (const auto& symbol : project.symbols) locate(symbol.id, symbol.rva);
            for (const auto& contribution : project.contributions) locate(contribution.id, contribution.rva);
            for (const auto& reference : project.references) locate(reference.id, reference.source);
        }
        for (auto& diagnostic : diagnostics) {
            const auto found = addresses.find(diagnostic.entity_id);
            const auto address = found == addresses.end() ? std::nullopt : found->second;
            job->diagnostics.push_back({std::move(diagnostic), address});
        }
        const auto rebuilt = job->rebuilt.isEmpty() ? std::nullopt : std::optional<std::filesystem::path>{native_path(job->rebuilt)};
        const auto summary = job->whole
            ? diffzilla::export_project(*job->base, *job->image, native_path(job->directory), rebuilt, &control, job->options)
            : diffzilla::export_module(*job->base, *job->image, job->module, native_path(job->directory), rebuilt, &control, job->options);
        job->result = make_export_result(summary, job->directory, job->whole);
        if (job->result.export_id.size() != 64) throw ValidationError("Export completed, but its manifest ID could not be read");
    }, [this, job](std::exception_ptr error, std::chrono::steady_clock::time_point) {
        export_status_ = {};
        emit exportStatusChanged();
        if (shutting_down_ || job->epoch != epoch_) return;
        Reply reply;
        reply.diagnostics = std::move(job->diagnostics);
        if (error) {
            try { std::rethrow_exception(error); }
            catch (const TaskCancelled&) { reply.error = QStringLiteral("Export cancelled before publication"); }
            catch (const std::exception& failure) { reply.error = text(failure.what()); }
        } else {
            reply.export_result = std::move(job->result);
            reply.export_id = reply.export_result.export_id;
            reply.export_directory = job->directory;
        }
        deliver_export(reply);
        if (!reply.export_directory.isEmpty()) {
            export_.generation = job->generation;
            emit exported(reply.export_id, reply.export_directory);
        }
        if (!reply.error.isEmpty()) emit errorOccurred(reply.error);
    });
}
void Session::cancel_export()
{
    if (!export_status_.pending || export_status_.cancel_requested || !export_runner_) return;
    export_status_.cancel_requested = true;
    export_runner_->cancel();
    emit exportStatusChanged();
}
void Session::query_folds(std::string family, FoldQuery query, std::size_t offset)
{
    if (busy_ || !info_.loaded) return;
    dispatch([family, query, offset](Worker& worker, Reply& reply) {
        auto& result = reply.fold_view;
        result.family = family; result.query = query;
        result.page = query_fold_records(worker.project(), family, query, {offset, 128});
        if (result.page.entries.size() == 1) {
            StableId group;
            std::visit([&](const auto& record) {
                using T = std::decay_t<decltype(record)>;
                if constexpr (std::is_same_v<T, FoldGroup>) group = record.id;
                else if constexpr (std::is_same_v<T, FoldMember>) group = record.group_id;
                else if constexpr (std::is_same_v<T, FoldEmission>) {
                    const auto members = worker.model().fold_members();
                    const auto member = std::ranges::find(members, record.member_id, &FoldMember::id);
                    if (member != members.end()) group = member->group_id;
                }
            }, result.page.entries.front());
            if (!group.empty()) {
                const auto& project = worker.project();
                const auto g = std::ranges::find(project.fold_groups, group, &FoldGroup::id);
                const auto dependency_digest = fold_dependency_digest(project, group);
                result.details = "Physical body: " + text(g->body_symbol_id) + "\nAllocation: " + text(g->contribution_id)
                    + "\nOriginal span: " + va_text(g->start.value, project.image.image_base) + " + " + QString::number(g->size)
                    + "\nDependency digest: " + text(dependency_digest)
                    + "\nVerification: " + (g->verification_digest.empty() ? QString("requires review") : g->verification_digest == dependency_digest ? QString("current") : QString("out of date"))
                    + "\nReason: " + text(g->evidence_id) + "\nSource: " + text(g->provenance);
                for (const auto& table : project.extra_tables) if (table.header == metadata_schema(MetadataKind::Evidence).header)
                    for (const auto& row : table.rows) if (row[0] == g->evidence_id)
                        for (const auto& cell : row) result.details += "\n" + text(cell);
            }
        }
    }, [this](Reply& reply) {
        if (reply.error.isEmpty()) fold_view_ = std::move(reply.fold_view);
        else fold_view_.problem = reply.error;
        emit foldChanged();
    });
}
void Session::preview_fold(const StableId& group)
{
    dispatch([group](Worker& worker, Reply& reply) {
        if (!worker.image) throw ValidationError("Attach the matching executable for correspondence verification");
        reply.fold_view.verification = preview_fold_verification(worker.project(), *worker.image, group);
    }, [this](Reply& reply) {
        fold_view_.verification = std::move(reply.fold_view.verification);
        fold_view_.problem = reply.error;
        emit foldChanged();
    });
}
void Session::edit_folds(std::vector<diffzilla::Operation> operations, const QString& label)
{
    dispatch([operations = std::move(operations), label](Worker& worker, Reply&) {
        worker.require_editable();
        const auto result = worker.editor->apply(operations, utf8(label), std::nullopt, worker.image.get());
        if (result.changed) { ++worker.generation; worker.index(); }
    }, {}, true);
}
void Session::deliver_export(Reply& reply)
{
    diagnostics_ = std::move(reply.diagnostics);
    emit diagnosticsChanged();
    if (reply.export_directory.isEmpty()) return;
    export_ = std::move(reply.export_result);
    export_.generation = info_.generation;
}
void Session::clear_reference_query()
{
    ++*reference_query_request_; reference_pages_in_flight_.clear(); reference_page_ = {}; emit referencePageChanged();
}
void Session::query_references(const ReferenceQueryRequest& query, const StableId& retain_reference)
{
    if (busy_ || !info_.loaded) return;
    const auto request = ++*reference_query_request_;
    reference_pages_in_flight_.clear(); reference_page_ = {}; reference_page_.request_id = request; reference_page_.generation = info_.generation;
    reference_page_.pending = true; emit referencePageChanged();
    dispatch([query, retain_reference, request](Worker& worker, Reply& reply) {
        reply.references_page = worker.make_reference_query(query, retain_reference, request);
    }, [this, request](Reply& reply) {
        if (!reply.error.isEmpty()) {
            reference_page_.request_id = request; reference_page_.pending = false;
            reference_page_.rows.clear(); reference_page_.problem = reply.error;
        } else reference_page_ = std::move(reply.references_page);
        emit referencePageChanged();
    }, false, reference_query_request_, request);
}
bool Session::request_reference_page(std::size_t offset)
{
    if (busy_ || !info_.loaded || !reference_page_.request_id || reference_page_.pending
        || !reference_page_.problem.isEmpty()) return false;
    const auto request = reference_page_.request_id;
    if (request != reference_query_request_->load()) return false;
    if (std::ranges::find(reference_pages_in_flight_, offset) != reference_pages_in_flight_.end()) return true;
    if (reference_pages_in_flight_.size() >= 8) return false;
    reference_pages_in_flight_.push_back(offset);
    dispatch([offset, request](Worker& worker, Reply& reply) {
        reply.references_page = worker.reference_results_page(offset, request);
    }, [this, offset](Reply& reply) {
        std::erase(reference_pages_in_flight_, offset);
        if (!reply.error.isEmpty()) {
            reference_page_.rows.clear(); reference_page_.offset = offset;
            reference_page_.problem = reply.error; reference_page_.pending = false;
        } else reference_page_ = std::move(reply.references_page);
        emit referencePageChanged();
    }, false, reference_query_request_, request);
    return true;
}
void Session::clear_contribution()
{
    ++*contribution_request_; contribution_view_ = {}; emit contributionChanged();
}
void Session::inspect_contribution(Rva cursor, const StableId& selected,
                                   std::size_t owner_offset, std::size_t symbol_offset)
{
    request_contribution(cursor, selected, owner_offset, symbol_offset, true);
}
void Session::inspect_contribution_commands(Rva cursor, const StableId& selected)
{
    request_contribution(cursor, selected, 0, 0, false);
}
void Session::request_contribution(Rva cursor, const StableId& selected, std::size_t owner_offset,
                                   std::size_t symbol_offset, bool presentation, std::source_location location)
{
    if (busy_ || !info_.loaded) return;
    const auto request = ++*contribution_request_;
    contribution_view_ = {}; contribution_view_.request_id = request; contribution_view_.generation = info_.generation;
    contribution_view_.cursor = cursor; contribution_view_.presentation_ready = presentation;
    contribution_view_.pending = true; emit contributionChanged();
    dispatch([cursor, selected, owner_offset, symbol_offset, request, presentation](Worker& worker, Reply& reply) {
        reply.contribution_view = presentation
            ? worker.contribution_details(cursor, selected, owner_offset, symbol_offset, request)
            : worker.contribution_command_details(cursor, selected, request);
    }, [this](Reply& reply) {
        if (!reply.error.isEmpty()) {
            contribution_view_.pending = false; contribution_view_.problem = reply.error;
        } else contribution_view_ = std::move(reply.contribution_view);
        emit contributionChanged();
    }, false, contribution_request_, request, location);
}

void Session::create_module(const QString& name, const QString& object_path)
{
    dispatch([name, object_path](Worker& worker, Reply&) {
        worker.require_editable(); (void)worker.view();
        if (worker.editor->apply(utf8("Create module " + name), [&](Project& draft) {
            Module module;
            module.id = fresh_id(draft, "module", utf8(name));
            module.name = utf8(name);
            module.object_path = utf8(object_path);
            draft.modules.push_back(std::move(module));
        })) { ++worker.generation; worker.index(); }
    }, {}, true);
}
void Session::rename_module(const StableId& id, const QString& name, const std::optional<QString>& object_path)
{
    dispatch([id, name, object_path](Worker& worker, Reply&) {
        worker.require_editable(); (void)worker.view();
        if (!worker.modules.contains(id)) throw ValidationError("Module not found: " + id);
        ModulePatch patch; patch.name = utf8(name);
        std::vector<diffzilla::Operation> units;
        if (object_path) {
            const auto& model = worker.model();
            const auto old_path = model.modules()[worker.modules.at(id)].object_path;
            const auto new_path = utf8(*object_path);
            if (new_path != old_path) {
                patch.object_path = new_path;
                // With several units, the one at the module's path owns its layout. It moves too, or comparing any of them is refused.
                for (const auto& unit : model.comparison_units())
                    if (unit.module_id == id && unit.object_path == old_path)
                        units.emplace_back(ComparisonUnitOperation{unit.id, EditMode::Update, ComparisonUnitPatch{std::nullopt, std::nullopt, new_path}});
            }
        }
        std::vector<diffzilla::Operation> operations{ModuleOperation{id, EditMode::Update, std::move(patch)}};
        operations.insert(operations.end(), units.begin(), units.end());
        const auto& current=worker.model();
        auto configuration=current.diff_configuration();
        if(object_path) {
            const auto& old=current.modules()[worker.modules.at(id)].object_path;
            if(old!=utf8(*object_path)) {
                if(!configuration.units().empty() || !configuration.library_paths().empty() || !configuration.own().empty()) {
                    std::vector<StableId> ids;for(const auto& module:current.modules())ids.push_back(module.id);for(const auto& unit:current.comparison_units())ids.push_back(unit.id);
                    const auto resolved=resolved_object_settings(configuration,current);std::vector<std::string> keys;
                    const auto add_key=[&](const StableId& key){if(const auto found=resolved->keys.find(key);found!=resolved->keys.end())keys.push_back(found->second);};
                    add_key(id);for(const auto& unit:current.comparison_units())if(unit.module_id==id && unit.object_path==old)add_key(unit.id);
                    configuration=rekey_diff_object_settings(configuration,old,utf8(*object_path),ids,keys,current.root());
                    const auto new_path=utf8(*object_path);
                    const diffzilla::detail::PortablePathLess path_less;
                    bool has_units=false,canonical=false,fixed_read_path=false;
                    const auto fixed=[&](const StableId& unit) {
                        const auto found=resolved->units.find(unit);return resolved->conflicting_units.contains(unit) || (found!=resolved->units.end() && !found->second.object_path.empty());
                    };
                    for(const auto& unit:current.comparison_units())if(unit.module_id==id) {
                        has_units=true;if(unit.object_path==old){canonical=true;fixed_read_path=fixed_read_path || fixed(unit.id);}
                    }
                    if(!has_units)fixed_read_path=fixed(id);
                    if((!has_units || canonical) && !fixed_read_path && (path_less(old,new_path) || path_less(new_path,old))) {
                        configuration=rekey_object_decisions(configuration,diff::object_key(old),diff::object_key(new_path));
                        if(!current.diff_configuration().rebuilt_root().empty()) {
                            const auto root=resolve_settings_path(current.root(),current.diff_configuration().rebuilt_root());
                            const auto as_text=[](const auto& path){const auto u=path.generic_u8string();return std::string(reinterpret_cast<const char*>(u.data()),u.size());};
                            const auto before_path=resolve_settings_path(root,old).lexically_normal(),after_path=resolve_settings_path(root,new_path).lexically_normal();
                            configuration=rekey_object_decisions(configuration,diff::object_key(as_text(before_path)),diff::object_key(as_text(after_path)));
                        }
                    }
                }
            }
        }
        bool changed=false;
        if(configuration==current.diff_configuration())changed=worker.editor->apply(operations,utf8("Rename module "+name),std::nullopt,worker.image.get()).changed;
        else changed=worker.editor->apply(utf8("Rename module "+name),[&](Project& draft) {
            const auto found=std::ranges::find(draft.modules,id,&Module::id);
            const auto old=found->object_path;found->name=utf8(name);found->object_path=utf8(*object_path);
            for(auto& unit:draft.comparison_units)if(unit.module_id==id && unit.object_path==old)unit.object_path=found->object_path;
            draft.diff_configuration=configuration;
        });
        if(changed){++worker.generation;worker.index();}
    }, {}, true);
}
void Session::set_library_module(const StableId& id, LibraryMemberChoice choice)
{
    dispatch([id, choice = std::move(choice)](Worker& worker, Reply&) {
        worker.require_editable(); (void)worker.view();
        if (!worker.modules.contains(id)) throw ValidationError("Module not found: " + id);
        const auto operations = library_module_operations(worker.project(), id, choice);
        if (worker.editor->apply(operations, utf8("Set library of " + worker.module_name(id) + " to " + text(choice.archive)),
                                 std::nullopt, worker.image.get()).changed) {
            ++worker.generation; worker.index();
        }
    }, {}, true);
}
void Session::remove_library_module(const StableId& id)
{
    dispatch([id](Worker& worker, Reply&) {
        worker.require_editable(); (void)worker.view();
        if (!worker.modules.contains(id)) throw ValidationError("Module not found: " + id);
        const auto operations = remove_library_module_operations(worker.project(), id);
        if (!operations.empty() && worker.editor->apply(operations, utf8("Remove library of " + worker.module_name(id)),
                                                        std::nullopt, worker.image.get()).changed) {
            ++worker.generation; worker.index();
        }
    }, {}, true);
}
void Session::delete_module(const StableId& id)
{
    dispatch([id](Worker& worker, Reply&) {
        worker.require_editable(); (void)worker.view();
        const auto label = "Delete module " + worker.module_name(id);
        if (worker.editor->apply(utf8(label), [&](Project& draft) { diffzilla::remove_module(draft, id); })) {
            ++worker.generation; worker.index();
        }
    }, {}, true);
}
void Session::create_contribution(const StableId& module, const StableId& section, Rva start,
                                  std::uint64_t end, SectionKind kind, bool deliberate)
{
    dispatch([module, section, start, end, kind, deliberate](Worker& worker, Reply&) {
        worker.require_editable(); (void)worker.view();
        if (end <= start.value) throw ValidationError("An allocation must cover at least one byte");
        Contribution record;
        record.module_id = module; record.section_id = section;
        record.rva = start; record.size = end - start.value; record.kind = kind;
        (void)worker.editor->create_contribution("Create allocation", std::move(record), deliberate, nullptr, worker.image.get());
        ++worker.generation; worker.index();
    }, {}, true);
}
void Session::update_contribution(const ContributionEdit& edit)
{
    dispatch([edit](Worker& worker, Reply&) {
        worker.require_editable(); (void)worker.view();
        if (edit.end <= edit.start.value) throw ValidationError("An allocation must cover at least one byte");
        const auto found = worker.contributions.find(edit.contribution_id);
        if (found == worker.contributions.end()) throw ValidationError("Allocation not found: " + edit.contribution_id);
        auto replacement = worker.model().contributions()[found->second];
        replacement.module_id = edit.module_id; replacement.section_id = edit.section_id;
        replacement.kind = edit.kind; replacement.alignment = edit.alignment; replacement.comdat = edit.comdat; replacement.common = edit.common;
        replacement.rva = edit.start; replacement.size = edit.end - edit.start.value;
        if (worker.editor->update_contribution("Edit allocation", std::move(replacement), edit.deliberate, nullptr, worker.image.get())) {
            ++worker.generation; worker.index();
        }
    }, {}, true);
}
void Session::split_contribution(const StableId& id, Rva at)
{
    dispatch([id, at](Worker& worker, Reply&) {
        worker.require_editable(); (void)worker.view();
        (void)worker.editor->split_contribution("Split allocation", {id, at}, nullptr, worker.image.get());
        ++worker.generation; worker.index();
    }, {}, true);
}
void Session::merge_contribution(const StableId& id)
{
    dispatch([id](Worker& worker, Reply&) {
        worker.require_editable(); (void)worker.view();
        const auto owner = worker.contributions.find(id);
        if (owner == worker.contributions.end()) throw ValidationError("Allocation not found: " + id);
        const auto& allocation = worker.model().contributions()[owner->second];
        const auto end = std::uint64_t{allocation.rva.value} + allocation.size;
        const auto next = worker.view().contribution_starting_at(end);
        if (!next) throw ValidationError("No allocation starts where this one ends");
        const auto following = next->id;
        if (worker.editor->merge_contributions("Merge allocations", id, following, nullptr, worker.image.get())) {
            ++worker.generation; worker.index();
        }
    }, {}, true);
}
void Session::delete_contribution(const StableId& id)
{
    dispatch([id](Worker& worker, Reply&) {
        worker.require_editable(); (void)worker.view();
        if (worker.editor->apply("Delete allocation", [&](Project& draft) {
            diffzilla::remove_contribution(draft, id);
        }, nullptr, worker.image.get())) { ++worker.generation; worker.index(); }
    }, {}, true);
}
namespace {
QString sweep_summary(const ListingSweep& swept, std::uint32_t image_base)
{
    QString reason;
    switch (swept.reason) {
    case SweepEnd::Transfer: reason = "an unconditional transfer"; break;
    case SweepEnd::Padding: reason = "padding"; break;
    case SweepEnd::Invalid: reason = "an invalid encoding"; break;
    case SweepEnd::Backing: reason = "the end of its file backing"; break;
    case SweepEnd::Boundary: reason = "a mapping boundary"; break;
    case SweepEnd::Budget: reason = "the decode budget"; break;
    case SweepEnd::Table: reason = "a jump table"; break;
    }
    return QStringLiteral("%1 instructions to VA %2, ending at %3")
        .arg(swept.instructions).arg(va_text(swept.end, image_base), reason);
}
} // namespace

void Session::inspect_symbol(std::optional<Rva> cursor, const StableId& selected)
{
    request_symbol(cursor, selected, true);
}
void Session::inspect_symbol_commands(std::optional<Rva> cursor, const StableId& selected)
{
    request_symbol(cursor, selected, false);
}
void Session::request_symbol(std::optional<Rva> cursor, const StableId& selected, bool presentation,
                             std::source_location location)
{
    if (busy_ || !info_.loaded) return;
    const auto request = ++*symbol_request_;
    symbol_view_ = {}; symbol_view_.request_id = request; symbol_view_.generation = info_.generation;
    symbol_view_.cursor = cursor; symbol_view_.presentation_ready = presentation;
    symbol_view_.pending = true; emit symbolChanged();
    dispatch([cursor, selected, request, presentation](Worker& worker, Reply& reply) {
        reply.symbol_view = worker.symbol_details(cursor, selected, request, presentation);
    }, [this](Reply& reply) {
        if (!reply.error.isEmpty()) {
            symbol_view_.pending = false; symbol_view_.problem = reply.error;
        } else symbol_view_ = std::move(reply.symbol_view);
        emit symbolChanged();
    }, false, symbol_request_, request, location);
}
void Session::clear_symbol()
{
    ++*symbol_request_; symbol_view_ = {}; emit symbolChanged();
}
void Session::decode_from(Rva address)
{
    dispatch([address](Worker& worker, Reply&) {
        auto& listing_view = worker.view();
        if (!worker.image) throw ValidationError("Attach the executable before decoding its bytes");
        auto seeds = listing_view.decode_seeds();
        if (std::ranges::find(seeds, address) != seeds.end()) return;
        seeds.push_back(address);
        listing_view.set_decode_seeds(std::move(seeds));
        worker.decode_seeds = listing_view.decode_seeds();
        if (std::ranges::find(worker.decode_seeds, address) == worker.decode_seeds.end())
            throw ValidationError("Choose bytes in the original file that no module owns.");
        ++worker.generation;
    }, {}, true);
}
void Session::clear_decode(Rva address)
{
    dispatch([address](Worker& worker, Reply&) {
        auto& listing_view = worker.view();
        auto seeds = listing_view.decode_seeds();
        const auto covering = listing_view.decode_seed(address);
        if (!covering) return;
        std::erase(seeds, *covering);
        listing_view.set_decode_seeds(std::move(seeds));
        worker.decode_seeds = listing_view.decode_seeds();
        ++worker.generation;
    }, {}, true);
}
void Session::cancel_discovery()
{
    if (discovery_stop_) discovery_stop_->request_stop();
    ++*discovery_request_;
    discovery_ = {};
}
void Session::discover_function(Rva start)
{
    if (busy_ || !info_.loaded) return;
    auto stop = std::make_shared<std::stop_source>();
    if (discovery_stop_) discovery_stop_->request_stop();
    discovery_stop_ = stop;
    const auto request = ++*discovery_request_;
    discovery_ = {}; discovery_.request_id = request; discovery_.generation = info_.generation;
    discovery_.start = start; discovery_.pending = true; emit discoveryChanged();
    const auto token = discovery_request_;
    dispatch([start, request, token, stop](Worker& worker, Reply& reply) {
        NativeTaskControl control;
        control.stop_token = stop->get_token();
        control.progress = [token, request](const NativeTaskProgress&) {
            if (token->load() != request) throw TaskCancelled{};
        };
        auto proposal = worker.view().discover_function(start, {}, &control);
        QString summary = QStringLiteral("%1 instructions, %2 unique bytes. %3. %4.")
            .arg(proposal.executable.size()).arg(proposal.analyzed_bytes)
            .arg(proposal.complete ? "Supported exploration complete" : "Incomplete analysis")
            .arg(proposal.safe_layout ? "Verified inline layout" : "Storage layout requires review");
        for (const auto& table : proposal.tables)
            summary += QStringLiteral("\n%1 DWORD table %2..%3 (%4 entries)")
                .arg(table.confirmed ? "Confirmed inline" : "Tentative").arg(va_text(table.span.start.value, worker.model().image().image_base))
                .arg(va_text(table.span.end, worker.model().image().image_base)).arg(table.destinations.size());
        for (auto target : proposal.reused) summary += "\nReused/shared block " + va_text(target.value, worker.model().image().image_base);
        for (const auto& note : proposal.diagnostics) summary += "\n" + text(note);
        reply.discovery = {request, worker.generation, start, std::move(proposal), summary, {}, false};
    }, [this, start](Reply& reply) {
        if (!reply.error.isEmpty()) { discovery_.pending = false; discovery_.start = start; discovery_.problem = reply.error; }
        else discovery_ = std::move(reply.discovery);
        emit discoveryChanged();
    }, false, discovery_request_, request);
}
void Session::sweep(Rva start, bool stop_at_transfer)
{
    if (busy_ || !info_.loaded) return;
    const auto request = ++*sweep_request_;
    sweep_ = {}; sweep_.request_id = request; sweep_.generation = info_.generation;
    sweep_.start = start; sweep_.end = start.value; sweep_.pending = true; emit sweepChanged();
    dispatch([start, stop_at_transfer, request](Worker& worker, Reply& reply) {
        auto& listing_view = worker.view();
        if (!worker.image) throw ValidationError("Attach the executable before decoding its bytes");
        const auto swept = listing_view.sweep(start, stop_at_transfer);
        reply.sweep = {request, worker.generation, swept.start, swept.end, swept.instructions,
                       swept.reason, sweep_summary(swept, worker.model().image().image_base), false, {}};
    }, [this, start](Reply& reply) {
        if (!reply.error.isEmpty()) {
            sweep_.pending = false; sweep_.start = start; sweep_.problem = reply.error;
        } else sweep_ = std::move(reply.sweep);
        emit sweepChanged();
    }, false, sweep_request_, request);
}
void Session::clear_candidates()
{
    ++*candidate_query_request_; candidate_pages_in_flight_.clear(); candidate_page_ = {};
    emit candidatePageChanged();
}
void Session::query_candidates(const CandidateQuery& query, const StableId& retain_reference)
{
    if (busy_ || !info_.loaded) return;
    const auto request = ++*candidate_query_request_;
    candidate_pages_in_flight_.clear(); candidate_page_ = {};
    candidate_page_.request_id = request; candidate_page_.generation = info_.generation;
    candidate_page_.pending = true; emit candidatePageChanged();
    dispatch([query, retain_reference, request](Worker& worker, Reply& reply) {
        reply.references_page = worker.make_candidate_query(query, retain_reference, request);
    }, [this, request](Reply& reply) {
        if (!reply.error.isEmpty()) {
            candidate_page_.request_id = request; candidate_page_.pending = false;
            candidate_page_.rows.clear(); candidate_page_.problem = reply.error;
        } else candidate_page_ = std::move(reply.references_page);
        emit candidatePageChanged();
    }, false, candidate_query_request_, request);
}
bool Session::request_candidate_page(std::size_t offset)
{
    if (busy_ || !info_.loaded || !candidate_page_.request_id || candidate_page_.pending
        || !candidate_page_.problem.isEmpty()) return false;
    const auto request = candidate_page_.request_id;
    if (request != candidate_query_request_->load()) return false;
    if (std::ranges::find(candidate_pages_in_flight_, offset) != candidate_pages_in_flight_.end()) return true;
    if (candidate_pages_in_flight_.size() >= 8) return false;
    candidate_pages_in_flight_.push_back(offset);
    dispatch([offset, request](Worker& worker, Reply& reply) {
        reply.references_page = worker.candidate_results_page(offset, request);
    }, [this, offset](Reply& reply) {
        std::erase(candidate_pages_in_flight_, offset);
        if (!reply.error.isEmpty()) {
            candidate_page_.rows.clear(); candidate_page_.offset = offset;
            candidate_page_.problem = reply.error; candidate_page_.pending = false;
        } else candidate_page_ = std::move(reply.references_page);
        emit candidatePageChanged();
    }, false, candidate_query_request_, request);
    return true;
}
void Session::scan(const ScanRequest& request)
{
    if (busy_ || !info_.loaded) return;
    scan_ = {}; scan_.generation = info_.generation; scan_.pending = true; emit scanChanged();
    dispatch([request](Worker& worker, Reply& reply) {
        worker.require_editable();
        if (!worker.image) throw ValidationError("Attach the matching executable before scanning");
        (void)worker.view();
        ScanScope scope;
        scope.module_id = request.module_id; scope.contribution_id = request.contribution_id;
        scope.begin = request.begin; scope.end = request.end;
        QString label = QStringLiteral("Scan ");
        if (!request.module_id.empty()) label += worker.module_name(request.module_id);
        else if (!request.contribution_id.empty()) label += worker.owner_name(request.contribution_id);
        else label += address_text(std::uint64_t{worker.model().image().image_base} + request.begin->value)
            + ".." + address_text(std::uint64_t{worker.model().image().image_base} + request.end);
        ScanSummary summary;
        if (worker.editor->apply(utf8(label), [&](Project& draft) {
            summary = scan_references(draft, *worker.image, scope);
        }, nullptr, worker.image.get())) { ++worker.generation; worker.index(); }
        reply.scan.generation = worker.generation;
        reply.scan.summary = summary;
        reply.scan.label = label;
        reply.scan.text = text(scan_report(summary));
        for (const auto& note : summary.notes) reply.scan.notes.push_back(text(note));
    }, [this](Reply& reply) {
        if (!reply.error.isEmpty()) { scan_.pending = false; scan_.problem = reply.error; }
        else scan_ = std::move(reply.scan);
        emit scanChanged();
    }, true);
}
void Session::decide_references(std::vector<StableId> ids, ReferenceState state)
{
    dispatch([ids = std::move(ids), state](Worker& worker, Reply&) {
        worker.require_editable(); (void)worker.view();
        std::vector<StableId> stored;
        std::vector<ProjectReference> made;
        std::unordered_set<std::string_view> selected;
        for (const auto& id : ids) {
            if (!selected.insert(id).second) continue;
            const auto hint = worker.candidate_hints.find(id);
            if (hint == worker.candidate_hints.end()) stored.push_back(id);
            else {
                if (state != ReferenceState::Accepted)
                    throw ValidationError("Possible pointers are hints. Use Make relocation to add one to the mapping.");
                made.push_back(hint->second);
            }
        }
        auto replacements = diffzilla::detail::decided_references(worker.model(), stored, state);
        if (!made.empty()) {
            // One identity pass for an explicit Make group, never for a query.
            std::unordered_set<StableId> used_ids{worker.model().id(), worker.model().image().id};
            const auto add = [&](const auto& rows) { for (const auto& row : rows) used_ids.insert(row.id); };
            add(worker.model().sections()); add(worker.model().modules()); add(worker.model().contributions());
            add(worker.model().symbols()); add(worker.model().references()); add(worker.model().types());
            add(worker.model().fold_groups()); add(worker.model().fold_members()); add(worker.model().comparison_units());
            add(worker.model().fold_emissions()); add(worker.model().fold_choices());
            for (const auto& table : worker.model().extra_tables()) for (const auto& row : table.rows)
                if (!row.empty()) used_ids.insert(row[0]);
            worker.candidate_aliases.clear();
            for (auto& row : made) {
                const auto token = row.id;
                const auto key = row.contribution_id + ":" + std::to_string(row.source.value);
                row.id = derived_id(worker.model().image().sha256, "possible-pointer", key);
                for (unsigned suffix = 1; !used_ids.insert(row.id).second; ++suffix)
                    row.id = derived_id(worker.model().image().sha256, "possible-pointer", key + "#" + std::to_string(suffix));
                worker.candidate_aliases.emplace(token, row.id);
            }
        }
        const auto label = made.empty() ? decision_label(state, selected.size())
            : made.size() + replacements.size() == 1 ? QStringLiteral("Make relocation")
            : QStringLiteral("Make or restore %1 relocations").arg(made.size() + replacements.size());
        bool changed = false;
        if (made.empty()) changed = worker.editor->replace_references(utf8(label), std::move(replacements), nullptr, worker.image.get());
        else changed = worker.editor->apply(utf8(label), [&](Project& draft) {
            std::unordered_map<std::string_view, const ProjectReference*> changed_rows;
            for (const auto& row : replacements) changed_rows.emplace(row.id, &row);
            for (auto& row : draft.references)
                if (const auto found = changed_rows.find(row.id); found != changed_rows.end()) row = *found->second;
            draft.references.insert(draft.references.end(), made.begin(), made.end());
        }, nullptr, worker.image.get());
        if (changed) { ++worker.generation; worker.index(); }
    }, {}, true);
}
void Session::delete_reference(const StableId& id)
{
    dispatch([id](Worker& worker, Reply&) {
        worker.require_editable(); (void)worker.view();
        const auto row = worker.view().reference_row(id);
        if (!row) throw ValidationError("Relocation not found: " + id);
        const auto label = "Delete the relocation at "
            + address_text(std::uint64_t{worker.model().image().image_base}
                           + worker.model().references()[*row].source.value);
        if (worker.editor->apply(utf8(label), [&](Project& draft) {
            release_record(draft, id);
            std::erase_if(draft.references, [&](const ProjectReference& value) { return value.id == id; });
        }, nullptr, worker.image.get())) { ++worker.generation; worker.index(); }
    }, {}, true);
}
void Session::define(const Definition& definition)
{
    const bool same_epoch = !definition.image_review || epoch_ == definition.image_review->epoch;
    dispatch(
        [definition, same_epoch](Worker& worker, Reply&) {
            if (definition.image_review)
                worker.require_image_review(*definition.image_review, same_epoch);
            worker.require_editable();
            (void)worker.view();
            if (definition.end <= definition.start.value)
                throw ValidationError("A symbol must cover at least one byte");
            const auto name = definition.name.trimmed();
            if (definition.image_review && name != definition.name)
                throw ValidationError(
                    "Check the symbol name before creating it. diffzilla trims surrounding whitespace.");
            if (name.isEmpty())
                throw ValidationError("Enter a name before creating the symbol");
            DefineDescriptor request;
            request.kind = definition.kind;
            request.binding = definition.binding;
            request.start = definition.start;
            request.end = definition.end;
            request.module_id = definition.module_id;
            request.section_id = definition.section_id;
            request.name = utf8(name);
            request.storage = definition.storage;
            request.size = definition.size;
            request.deliberate = definition.deliberate;
            bool changed = false;
            if (definition.proposal) {
                if (!worker.image || definition.proposal_generation != worker.generation)
                    throw ValidationError("The function proposal is out of date. Discover and review it again");
                worker.editor->legacy([&](ProjectEditor& editor) {
                    changed = promote_function_proposal(editor, *worker.image,
                                                        {*definition.proposal, request, definition.review_uncertainty,
                                                         definition.detached_roots})
                                  .changed;
                });
            } else
                worker.editor->legacy(
                    [&](ProjectEditor& editor) { changed = define_project_record(editor, request, worker.image.get()).changed; });
            if (changed) {
                ++worker.generation;
                worker.index();
            }
        },
        {}, true);
}
void Session::create_symbol(const SymbolEdit& edit)
{
    dispatch([edit](Worker& worker, Reply&) {
        worker.require_editable(); (void)worker.view();
        const auto name = edit.name.trimmed();
        if (name.isEmpty()) throw ValidationError("Enter a name before creating the symbol");
        ProjectSymbol record;
        record.id = edit.symbol_id; record.name = utf8(name);
        record.display_name = utf8(edit.display_name.trimmed());
        record.contribution_id = edit.contribution_id; record.rva = edit.rva;
        record.binding = edit.binding; record.kind = edit.kind; record.size = edit.size;
        record.type_id = edit.type_id; record.absolute_value = edit.absolute_value;
        (void)worker.editor->create_symbol(utf8("Create symbol " + name), std::move(record), nullptr, worker.image.get());
        ++worker.generation; worker.index();
    }, {}, true);
}
void Session::update_symbol(const SymbolEdit& edit)
{
    dispatch([edit](Worker& worker, Reply& reply) {
        worker.require_editable(); (void)worker.view();
        const auto name = edit.name.trimmed();
        if (name.isEmpty()) throw ValidationError("A symbol needs a name");
        const auto& current = worker.model().symbols().at(worker.symbols.at(edit.symbol_id));
        const QString label = current.name == utf8(name) ? "Edit symbol " + worker.symbol_name(edit.symbol_id)
                                                         : "Rename symbol " + worker.symbol_name(edit.symbol_id);
        SymbolPatch patch;
        patch.name = utf8(name); patch.display_name = utf8(edit.display_name.trimmed());
        patch.contribution_id = edit.contribution_id;
        patch.rva = edit.rva ? OptionalPatch<Rva>{*edit.rva} : OptionalPatch<Rva>{ClearField{}};
        patch.binding = edit.binding; patch.kind = edit.kind;
        patch.size = edit.size ? OptionalPatch<std::uint64_t>{*edit.size} : OptionalPatch<std::uint64_t>{ClearField{}};
        patch.type_id = edit.type_id;
        if (edit.absolute_value != current.absolute_value)
            patch.absolute_value = edit.absolute_value ? OptionalPatch<std::uint32_t>{*edit.absolute_value} : OptionalPatch<std::uint32_t>{ClearField{}};
        std::vector<diffzilla::Operation> operations;
        // A larger size in the same place grows the allocation first, when the bytes after it are free.
        std::string grown;
        if (edit.size && current.rva && edit.rva == current.rva && edit.contribution_id == current.contribution_id
            && !current.absolute_value && edit.size != current.size) {
            const auto growth = plan_symbol_growth(worker.model(), edit.symbol_id, *edit.size);
            if (growth.blocker) throw ValidationError("The size does not fit the allocation. " + growth.blocker->reason);
            operations = growth.operations;
            grown = symbol_growth_text(growth);
        }
        operations.emplace_back(SymbolOperation{edit.symbol_id, EditMode::Update, std::move(patch)});
        if (worker.editor->apply(operations, utf8(label), std::nullopt, worker.image.get()).changed) {
            ++worker.generation; worker.index();
            if (!grown.empty()) reply.notice = text(grown);
        }
    }, {}, true);
}
void Session::name_string_literal(const StableId& id, bool wide)
{
    dispatch([id, wide](Worker& worker, Reply& reply) {
        worker.require_editable(); (void)worker.view();
        if (!worker.image) throw ValidationError("String literal names need the original image");
        const auto plan = plan_string_literal_name(worker.model(), *worker.image, id, wide);
        if (!plan.refusal.empty()) throw ValidationError(plan.refusal);
        if (plan.operations.empty()) { reply.notice = QStringLiteral("The symbol already has its string literal name."); return; }
        const auto label = "Name symbol " + worker.symbol_name(id) + (wide ? " as a wide string literal" : " as a string literal");
        if (!worker.editor->apply(plan.operations, utf8(label), std::nullopt, worker.image.get()).changed) return;
        ++worker.generation; worker.index();
        reply.notice = QStringLiteral("Renamed the symbol to %1.").arg(text(plan.after));
        if (plan.records_size) reply.notice += QStringLiteral(" Its size is now %1 bytes.").arg(plan.length);
        if (plan.grown) reply.notice += QStringLiteral(" The allocation grew by %1 %2 to fit the symbol.")
            .arg(plan.grown).arg(plan.grown == 1 ? "byte" : "bytes");
        if (!plan.removed_claims.empty()) reply.notice += ' ' + text(plan.removed_claims);
    }, {}, true);
}
void Session::delete_symbol(const StableId& id)
{
    dispatch([id](Worker& worker, Reply&) {
        worker.require_editable(); (void)worker.view();
        const auto label = "Delete symbol " + worker.symbol_name(id);
        if (worker.editor->remove_symbol(utf8(label), id, nullptr, worker.image.get())) {
            ++worker.generation; worker.index();
        }
    }, {}, true);
}
ExplainedGap explained_gap(const QString& row_text)
{
    if (row_text == text(listing_pe_headers))
        return {QStringLiteral("PE headers"), QStringLiteral("DOS stub, PE header and section table, as the file has them. The Headers tab of Linked exe compares them")};
    if (row_text == text(listing_section_padding))
        return {QStringLiteral("Section padding"), QStringLiteral("Pads the section to the file alignment. Loading does not map it")};
    if (row_text == text(listing_alignment_fill))
        return {QStringLiteral("Alignment fill"), QStringLiteral("Calculated: reserved or fill bytes up to an aligned start")};
    if (row_text == text(listing_outside_sections))
        return {QStringLiteral("Outside any section"), QStringLiteral("The loader leaves these addresses empty up to the next section's alignment. The file has no bytes for them")};
    return {};
}

void Session::request_gaps()
{
    if (busy_ || !info_.loaded) return;
    const auto request = ++*gap_request_;
    gaps_ = {}; gaps_.generation = info_.generation; gaps_.pending = true; emit gapsChanged();
    dispatch([](Worker& worker, Reply& reply) {
        auto& listing_view = worker.view();
        const auto& p = worker.project();
        std::unordered_map<StableId, QString> names;
        for (const auto& section : p.sections) names.emplace(section.id, text(section.name));
        constexpr std::size_t listed = 4096;
        // Every unowned span is read, so fill can't use up the rows real gaps need. There's at most one
        // per contribution and section. Overlapping pairs can be far more, so only the listed ones are made.
        const auto spans = allocation_gap_page(p, {{}, false}, 0, std::numeric_limits<std::size_t>::max());
        const auto conflicts = allocation_gap_page(p, {{}, true}, 0, listed);
        reply.gaps.generation = worker.generation;
        reply.gaps.total = spans.total + conflicts.total;
        const auto section_name = [&](const StableId& id) {
            const auto section = names.find(id);
            return section == names.end() ? QStringLiteral("Unknown section") : section->second;
        };
        std::size_t real_rows = 0, fill_rows = 0;
        for (const auto& gap : spans.entries) {
            const bool fill = worker.image && listing_view.contribution_starting_at(gap.end)
                && image_alignment_fill(*worker.image, gap.start.value, gap.end, p.toolchain);
            reply.gaps.fill_total += fill;
            if (fill ? fill_rows++ >= listed : real_rows++ >= listed) continue;
            reply.gaps.rows.push_back({gap.section_id, section_name(gap.section_id), gap.start, gap.end, false,
                fill ? QStringLiteral("Alignment fill") : QStringLiteral("Unassigned"), fill});
        }
        for (const auto& gap : conflicts.entries) {
            if (real_rows++ >= listed) break;
            reply.gaps.rows.push_back({gap.section_id, section_name(gap.section_id), gap.start, gap.end, true,
                worker.owner_name(gap.first_id) + " and " + worker.owner_name(gap.second_id)});
        }
    }, [this](Reply& reply) {
        if (!reply.error.isEmpty()) {
            gaps_.pending = false; gaps_.problem = reply.error;
        } else gaps_ = std::move(reply.gaps);
        emit gapsChanged();
    }, false, gap_request_, request);
}

namespace {
NativeTaskControl import_control(const std::shared_ptr<std::stop_source>& stop,
                                 const std::shared_ptr<std::atomic_uint64_t>& token, std::uint64_t request)
{
    NativeTaskControl control;
    control.stop_token = stop->get_token();
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    const auto checkpoint = [stop, token, request, deadline] {
        if (stop->stop_requested() || token->load() != request) throw TaskCancelled{};
        if (std::chrono::steady_clock::now() >= deadline) throw ValidationError("Import review exceeded the 30 second budget");
    };
    control.progress = [checkpoint](const NativeTaskProgress&) { checkpoint(); };
    control.publishing = checkpoint;
    return control;
}
}
void Session::clear_symbol_catalog()
{
    ++*symbol_catalog_request_; symbol_catalog_page_ = {}; emit symbolCatalogChanged();
}
void Session::query_symbol_catalog(const QString& search, const StableId& module, bool ownerless, bool functions, std::size_t offset)
{
    if (!info_.loaded || busy_) return;
    const auto request = ++*symbol_catalog_request_;
    symbol_catalog_page_ = {}; symbol_catalog_page_.request_id = request; symbol_catalog_page_.generation = info_.generation;
    symbol_catalog_page_.pending = true; emit symbolCatalogChanged();
    dispatch([search, module, ownerless, functions, offset, request](Worker& worker, Reply& reply) {
        (void)worker.view();
        const auto identity = utf8(search);
        if (!ownerless && !functions && (identity.starts_with("anchor:") || worker.view().reference_row(identity))) {
            reply.symbol_catalog.request_id = request; reply.symbol_catalog.generation = worker.generation;
            reply.symbol_catalog.rows = worker.search_catalog(search, false, module);
            reply.symbol_catalog.total = reply.symbol_catalog.rows.size();
            if (offset) reply.symbol_catalog.rows.clear();
            return;
        }
        if (!module.empty() && !worker.modules.contains(module))
            throw QueryError(QueryErrorCode::NotFound, "Module not found: " + module);
        if (!worker.symbol_catalog_index)
            worker.symbol_catalog_index = std::make_unique<SymbolCatalogIndex>(worker.model().symbols(),
                worker.symbol_entries, worker.symbol_search_folded);
        auto page = worker.symbol_catalog_index->page(search, module, ownerless, functions, {offset, 256});
        reply.symbol_catalog.request_id = request; reply.symbol_catalog.generation = worker.generation;
        reply.symbol_catalog.offset = page.offset; reply.symbol_catalog.total = page.total;
        reply.symbol_catalog.rows = std::move(page.entries);
    }, [this](Reply& reply) {
        if (!reply.error.isEmpty()) { symbol_catalog_page_.pending = false; symbol_catalog_page_.problem = reply.error; }
        else symbol_catalog_page_ = std::move(reply.symbol_catalog);
        emit symbolCatalogChanged();
    }, false, symbol_catalog_request_, request);
}

void Session::read_symbol_page(const QString& search, std::function<void(SymbolCatalogPage)> receive)
{
    if (!info_.loaded) return;
    dispatch([search](Worker& worker, Reply& reply) {
        (void)worker.view();
        if (!worker.symbol_catalog_index)
            worker.symbol_catalog_index = std::make_unique<SymbolCatalogIndex>(worker.model().symbols(),
                worker.symbol_entries, worker.symbol_search_folded);
        auto page = worker.symbol_catalog_index->page(search, {}, false, false, {0, 256});
        reply.symbol_catalog.generation = worker.generation;
        reply.symbol_catalog.total = page.total;
        reply.symbol_catalog.rows = std::move(page.entries);
    }, [receive = std::move(receive)](Reply& reply) {
        if (!reply.error.isEmpty()) reply.symbol_catalog.problem = reply.error;
        receive(std::move(reply.symbol_catalog));
    });
}
void Session::enqueue(std::function<void()> work)
{
    dispatch([work = std::move(work)](Worker&, Reply&) { work(); });
}
} // namespace diffzilla::gui
