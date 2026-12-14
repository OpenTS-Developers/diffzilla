#pragma once
#include "diffzilla/diff_report.hpp"
#include "diffzilla/diff_data_view.hpp"
#include "diff_unit_types.hpp"
#include "diff_unit_type_snapshot.hpp"
#include "diff_link_project.hpp"
#include "diff_measured_progress.hpp"
#include "diffzilla/project_read.hpp"
#include "json.hpp"
#include <functional>
namespace diffzilla::diff {
enum class ProjectUnitStage { Started, Compared };
// Owned current-run observations. Compared is local to this unit; final cross-unit
// checks and project totals remain pending. These packets are never final reports.
struct ProjectUnitUpdate {
    ProjectUnitStage stage = ProjectUnitStage::Started;
    StableId unit_id;
    std::string unit_name, input_id, json, problem;
    std::size_t unit_index = 0, unit_count = 0, completed_units = 0, row_count = 0;
    std::optional<MaskedReportTotals> totals;
    bool comparison_complete = false;
};
// The part of a linked report that reads only the mapping and the original image: each symbol's
// original-side capture, its function storage reads and its data view owner. None of it reads the
// linked exe, its MAP or the objects, so a relink leaves it valid. A caller that compares the same
// mapping revision again (the Linked exe page on refresh) passes the same cache to each report.
// A report that meets another revision, another original image or other capture limits empties the
// cache first, so every result taken from it is the one a new read would give. One report at a
// time: a report that finds the cache in use runs without it.
struct LinkedOriginalCacheData;
class LinkedOriginalCache {
public:
    LinkedOriginalCache();
    ~LinkedOriginalCache();
    LinkedOriginalCache(const LinkedOriginalCache&) = delete;
    LinkedOriginalCache& operator=(const LinkedOriginalCache&) = delete;
private:
    friend struct LinkedOriginalCacheAccess;
    std::unique_ptr<LinkedOriginalCacheData> data_;
};
struct ProjectReportOptions {
    std::optional<std::string> unit;
    std::optional<std::filesystem::path> rebuilt_root,rebuilt_object;
    // Directory holding the .lib files that library modules (plan 6.5) name.
    std::optional<std::filesystem::path> library_root;
    // Hands the finished tree to a caller that adds to it, so the report is never held as text and tree at once.
    bool keep_document = false;
    // Searched in order for an archive library_root does not hold.
    std::vector<std::filesystem::path> more_library_roots;
    std::optional<UnitTypeServers> type_servers;
    // Opt-in (plan P6): a unit without a selected PDB uses the type server its
    // object names, when a PDB found from it matches; see type_server_candidates.
    // Reports that discover are not stored in the persistent caches.
    bool discover_type_servers = false;
    std::optional<bool> masks;
    std::size_t row_limit=0,instruction_limit=100000,alignment_cells=1000000;
    std::optional<PaddingPolicy> padding;
    bool show_padding=false;
    // Renders this mapped symbol's data view (when it compares as data) into its
    // report row as "data_view"; rows are bounded by the view's own row_limit.
    std::optional<std::string> data_view_symbol;
    DataViewOptions data_view;
    // Raw original-image capture only; package input has its own admission.
    std::size_t original_image_byte_limit=64*1024*1024,original_image_reference_limit=100000;
    std::optional<LinkedProjectSource> linked_source;
    // An explicit mask file replaces decisions without replacing project criteria.
    std::optional<DiffConfiguration> mask_configuration;
    // Window-only criteria overrides; never edits saved defaults or pairing decisions.
    std::optional<DiffPreferences> preferences;
    std::optional<UnitTypeSnapshot> type_snapshot;
    // Synchronous owned delivery; consumers can apply stop-aware backpressure.
    // Observer errors and cancellation stop the report. Oversized presentation
    // returns a Compared packet with a problem and no JSON; full analysis continues.
    std::function<void(ProjectUnitUpdate)> unit_update;
    std::size_t update_bytes = 8 * 1024 * 1024;
    // Per-unit reuse (plan P9): each unit's rows, scopes and registry effects
    // are stored here, keyed like project_report_cache_key but with only that
    // unit's input bytes, and replayed when they match. Needs the same tool
    // identity; ignored when the whole-report key would be unavailable. Output
    // equals recomputation; a run that meets an aggregate limit after a replay
    // is recomputed without reuse.
    std::optional<std::filesystem::path> unit_cache;
    std::string unit_cache_tool;
    // A draft's content digest (detail::draft_content_digest). A draft keeps its
    // saved digest, so the unit cache keys a draft by this one; leave it empty
    // for a saved revision.
    std::string content_digest;
    // A draft's digest without its contribution, symbol and reference files
    // (detail::draft_layout_free_digest); computed here for a saved revision.
    // With it, and when the mapping uses no proof that reads across modules,
    // the unit cache keys each unit by the rows it reads instead of the whole
    // mapping, so a mapping edit invalidates only the units that read the edit
    // (plan 4.8). Without it a draft's units are keyed by content_digest.
    std::string layout_free_digest;
    // One retained, already typed object for a mapping-only refresh. No object or PDB is opened.
    // The path still supplies the same mask coordinates as the initial comparison.
    std::shared_ptr<const Object> rebuilt_capture;
    // Linked reports only: reuse what an earlier report read from the original (see LinkedOriginalCache).
    std::shared_ptr<LinkedOriginalCache> original_cache;
    // For tests: read the original again for every symbol taken from original_cache and stop the
    // report with std::logic_error when the two differ in any field.
    bool check_original_cache = false;
};
struct ProjectReport {
    std::string json,text;
    // With ProjectReportOptions::keep_document, the report's tree instead of its JSON text.
    std::optional<nlohmann::json> document;
    ReportTotals totals;
    std::optional<ReportTotals> effective_totals;
    bool threshold_ready=false;
    MeasuredProgress measured;
    std::size_t reused_units=0; // Units replayed from ProjectReportOptions::unit_cache.
    std::size_t unreadable_units=0; // Units whose object exists but could not be read: diff exits 1.
    // Scopes marked exact that failed a condition of the exact state. Each is counted in the state it failed to,
    // annotated and listed under action_required; the report is written and diff exits 1.
    std::size_t unproven_exact_scopes=0;
    // With ProjectReportOptions::original_cache: symbols whose original side came from the cache, and
    // symbols whose original side was read in this report.
    std::size_t original_reused=0, original_read=0;
};
ProjectReport project_report(const ProjectReadView&,const PeImage&,ProjectReportOptions={},const NativeTaskControl* =nullptr);
// Persistent report cache key (plan P9) for an unmodified loaded project: the
// project file digest, image, every option and the bytes of each unit's resolved
// object, archive and PDB, plus the caller's tool identity. Returns nothing when
// the options carry inputs the key cannot cover (linked sources, external masks,
// explicit type selections, window overrides or progress delivery).
std::optional<std::string> project_report_cache_key(const ProjectReadView&,const PeImage&,const ProjectReportOptions&,
                                                    std::string_view tool_identity,const NativeTaskControl* =nullptr);
} // namespace diffzilla::diff
