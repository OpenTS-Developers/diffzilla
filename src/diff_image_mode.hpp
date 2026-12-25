#pragma once
#include <chrono>
#include "diffzilla/diff.hpp"
#include "diff_name_proposals.hpp"
#include "diffzilla/diff_archive.hpp"
#include "diff_image_capture.hpp"
#include "diff_image_masks.hpp"
#include "diff_image_dependencies.hpp"
#include <limits>
#include <functional>
#include <set>
#include "diffzilla/project.hpp"
#include "diff_unit_types.hpp"
#include <filesystem>

namespace diffzilla::detail
{
class NameOwnership;
}
namespace diffzilla
{
class Listing;
}
namespace diffzilla::diff
{
inline constexpr std::uint32_t image_mode_report_version = 44;
inline constexpr std::uint32_t image_progress_schema_version = 2;
inline constexpr std::uint32_t image_pairing_policy_version = 11;
// Number of native pairing selections in this thread, for work-count tests.
std::uint64_t image_pairing_selections() noexcept;
struct ImageProjectScanStats {
    std::uint64_t reused_inputs = 0, computed_inputs = 0;
};
// Per-input project scan work in this thread, for reuse and invalidation tests.
ImageProjectScanStats image_project_scan_stats() noexcept;
struct ImageFinishCacheStats {
    std::uint64_t order_reused = 0, order_computed = 0;
    std::uint64_t figures_reused = 0, figures_computed = 0;
    std::uint64_t numbered_reused = 0, numbered_computed = 0;
};
// Model-only finish-report parts reused or computed in this thread.
ImageFinishCacheStats image_finish_cache_stats() noexcept;
// Entries visited while discovering and reusing captured objects in this thread.
std::uint64_t image_collect_work() noexcept;
struct CreateModuleCapture;
struct ImageInputSnapshotData;
struct ImageObjectResult;
struct ImageAnalysisProducer;
class ImageComparisonCache;
class ImageNormalizationCache;
class ImageComparisonWorkPool;
struct ImageObjectResults;
struct ImageModeOptions;
struct ImageModeReport;
struct ProjectFinishCache;
// Immutable object inventory and captures. Evicted inputs keep their name facts.
class ImageInputSnapshot
{
  public:
    bool valid() const noexcept { return bool(data_); }
    std::shared_ptr<const CreateModuleCapture> create_module_capture() const noexcept;
    ImageInputSnapshot without_create_module_capture() const;
    ImageInputSnapshot rebind_labels(const ProjectReadView&) const;
    std::size_t retained_bytes() const noexcept;
    // Required names and optional replay evidence: a separate 64 MiB ceiling.
    std::size_t metadata_bytes() const noexcept;
    std::size_t input_count() const noexcept;
    std::size_t resident_count() const noexcept;
    bool contains(std::string_view path, std::string_view member = {}) const noexcept;
    std::shared_ptr<const Object> object(std::string_view path, std::string_view member = {}) const noexcept;
    struct RejectedObject {
        std::string detail;
        bool unsupported_machine = false;
    };
    RejectedObject rejected_object(std::string_view path, std::string_view member) const;
    struct UnreadableInput {
        std::string path, error;
    };
    std::vector<UnreadableInput> unreadable_inputs() const;
    bool fully_resident() const noexcept;
    // Call for the same mapping revision, image and folder settings.
    bool folder_comparison_current(const ProjectReadView&, const ImageModeOptions&,
                                   const NativeTaskControl*, bool require_resident = true) const;
    bool published_object_current(const ProjectReadView&, const ImageModeOptions&, const ImageObjectResults&,
                                  std::string_view path, std::string_view member) const;
    bool object_comparison_current(std::string_view path, std::string_view member,
                                   const std::filesystem::path& file) const;
    // Empty when peer observations were unavailable for this focused input.
    std::string object_inventory_proof(std::string_view path, std::string_view member = {}) const;
    ImageInputSnapshot selected(std::string_view path, std::string_view member = {}, bool preserve_path = false) const;
    // Keep one inventory entry and its original path for a retained score trial.
    ImageInputSnapshot scoring_input(std::size_t index, std::string_view path) const;
    const std::string& context_sha256() const noexcept;

  private:
    // Empty when inputs were unreadable, unless `unreadable` allows them.
    std::string saved_header(bool unreadable = false) const;
    std::optional<std::pair<std::string, std::shared_ptr<const Object>>> saved_input(std::size_t) const;
    static ImageInputSnapshot restore_saved(const ProjectReadView&, std::string_view,
        const std::vector<std::pair<std::string, std::shared_ptr<const Object>>>&,
        std::vector<ImageObjectStamp>, const NativeTaskControl*);
    friend class ImageResultStore;
    std::shared_ptr<const ImageInputSnapshotData> data_;
    friend struct ImageAnalysisProducer;
    friend ImageModeReport image_mode_report(const ProjectReadView&, const PeImage&, ImageModeOptions,
                                             const NativeTaskControl*);
};
// One completed captured input. This is not an aggregate image report: Locate,
// missing definitions and physical coverage remain pending. Details use local
// symbol-row indices and are bound to this progress manifest, not a future report.
struct ImageInputUpdate {
    std::string json;
    ImageObjectStamp stamp;
    std::string content_sha256, defined_names;
    ImageDetailCollection details;
    ImageInputSnapshot inputs;
    std::size_t input_index = 0, input_count = 0, completed_inputs = 0, row_count = 0;
    bool inputs_reused = false, object_result_reused = false;
    std::size_t comparisons_reused = 0, comparisons_computed = 0;
    // Presentation-budget refusal: no JSON/details, full comparison continues.
    std::string problem;
    ImageInputDependencies dependencies;
    std::size_t normalizations_reused = 0, normalizations_computed = 0;
    std::optional<TypeServerDiscovery> type_discovery = TypeServerDiscovery{};
    // The whole-object result of a whole-project run, kept or computed, with its proof. The result store saves it
    // as soon as the object finishes, before the memory limit for results can drop it. Clear it once saved: a
    // kept update must not keep the result in memory.
    std::shared_ptr<const ImageObjectResult> object_result;
    ImageInputDependencies object_result_proof;
};
// Current-request prefix of one input. It provides no completed-input credit,
// dependency proof or cross-revision replay contract.
struct ImageDefinitionUpdate {
    std::string json;
    ImageDetailCollection details;
    ImageInputSnapshot inputs;
    std::size_t input_index = 0, input_count = 0, row_count = 0;
    std::size_t comparisons_reused = 0, comparisons_computed = 0;
    bool inputs_reused = false;
    std::string problem;
};
// Mode B (plan 3.2): rebuilt objects and archives against the original image,
// paired project-wide regardless of module ownership.
struct CreateModuleScore;
using ImageReportJsonSink = std::function<void(std::string_view)>;
using ImageReportJsonWriter = std::function<void(const ImageReportJsonSink&)>;
struct ImageModeOptions {
    // Every *.obj and *.lib below the root, or one object/archive.
    std::optional<std::filesystem::path> rebuilt_root, rebuilt_object;
    // Consent is supplied by the GUI; a file never grants it.
    std::function<bool(std::string_view)> library_path_allowed;
    std::function<void(const std::filesystem::path&)> library_path_check;
    // An object already captured by a reader. One standalone object only.
    std::shared_ptr<const Object> rebuilt_capture;
    // Tests lower these to reach the refusals. A project's own size refuses nothing.
    std::size_t max_inputs = std::numeric_limits<std::size_t>::max();
    std::size_t max_rows = std::numeric_limits<std::size_t>::max();
    std::size_t max_coverage_rows = std::numeric_limits<std::size_t>::max();
    // Rank candidates for unpaired rebuilt functions (plan 3.2 Locate).
    bool locate = false;
    bool capture_name_proposals = false;
    // Retain the exact original fields and extents for an explicit Create module preview.
    bool capture_create_module = false;
    // Optional owned post-normalization symbol inputs; presentation only.
    std::size_t detail_bytes = 0;
    // Internal single-input detail request. An empty report asks the caller to use full finishing.
    std::optional<std::size_t> detail_definition;
    // Window-local criteria/padding; project pairs, paths and types remain unchanged.
    std::optional<DiffPreferences> preferences;
    // Listed-mask reporting override. It changes no pairing, raw state or geometry.
    std::optional<bool> masks;
    // Nullopt uses defaults for known units; an engaged empty map disables them.
    std::optional<UnitTypeServers> type_servers;
    // Opt-in (plan P6): an input whose unit has no selected PDB uses the type
    // server its object names when a PDB found from it matches (see
    // type_server_candidates). Changed-only runs recapture inputs naming a PDB;
    // plain objects still use their stamps to reuse retained captures.
    bool discover_type_servers = false;
    // Explicit context for one standalone input, or one selected archive member.
    // Exact stable unit ID; this is not a filter on original-image pairing.
    std::optional<StableId> input_unit;
    std::optional<std::string> archive_member;
    // Per-object LRU budget. Eviction never refuses a comparison.
    std::size_t input_cache_bytes = 512 * 1024 * 1024;
    // Capture changed stamps only. Missing/evicted captures are read on this run.
    ImageInputSnapshot retained;
    bool changed_only = false;
    // Explicit single-object refresh within a retained project inventory. Other
    // changed outputs keep names only and are reported out of date, never read.
    std::optional<std::string> refresh_input;
    // Relative input path and exact archive member identity (empty for a standalone object).
    std::optional<std::pair<std::string, std::string>> focus_object;
    // Offer only a previous focused result whose mapping dependencies still hold.
    // Collection checks changed outputs before deciding whether to skip comparison.
    std::string previous_focus_inventory;
    // Retry only these pending files at the stamps observed by the caller.
    std::map<std::string, ImageObjectStamp, std::less<>> retry_writing;
    // Relative paths of files the caller still shows results for. One that is no longer on disk is reported
    // with the unfinished inputs, so its functions do not count as absent from your objects.
    std::set<std::string, std::less<>> expected_objects;
    // Immutable old inputs stay shared while their replacement is captured.
    ImageInputSnapshot previous_inputs;
    // Completed pre-finishing fragments. Independent of COFF and detail retention.
    std::shared_ptr<const ImageObjectResults> previous_object_results;
    std::size_t object_result_bytes = 0;
    // Previous completed scores, for changes since the last build. No output reads.
    std::shared_ptr<const std::string> previous_report;
    std::function<std::shared_ptr<const std::string>(const NativeTaskControl*)> load_previous_report;
    // Explicitly permit reuse only when the complete collection context agrees.
    bool reuse_inputs = false;
    // Reread evicted inputs whose file stamp still matches the retained inventory.
    bool reread_evicted = false;
    // Rebind retained objects to a trial mapping without consulting compiler outputs.
    bool rebind_retained = false;
    // Score a trial mapping using the existing pairing inventory. Only these
    // objects run comparison work, and the caller consumes their rows directly.
    std::set<std::pair<std::string, std::string>> score_objects;
    std::function<void(std::string_view, std::string_view, std::size_t, const CreateModuleScore&)> score_symbol;
    // Thread-safe pure comparison work, independently bounded per unit.
    std::shared_ptr<ImageComparisonCache> comparison_cache;
    // Independent owned-input jobs. Preference changes analysis order only.
    std::shared_ptr<ImageComparisonWorkPool> comparison_work;
    std::optional<std::uint64_t> comparison_epoch;
    // Ordered request authority within comparison_epoch; bookkeeping only.
    std::optional<std::uint64_t> comparison_revision;
    std::optional<StableId> preferred_unit;
    // Presentation priority through a unique current pairing; raw stable ID.
    // It changes processing order only, never the final report or pairing.
    std::optional<StableId> preferred_symbol;
    // Retained pre-comparison inputs, independently bounded and proof-checked.
    std::shared_ptr<ImageNormalizationCache> normalization_cache;
    std::optional<std::uint64_t> normalization_epoch, normalization_revision;
    // Owned synchronous delivery; consumers may apply backpressure. No callback
    // runs with pool/cache locks held. Observer errors/cancellation stop the report.
    std::function<void(ImageInputUpdate)> input_ready;
    std::function<std::shared_ptr<const ImageObjectResult>(
        std::string_view, std::string_view, std::string_view, ImageInputDependencies&, const NativeTaskControl*)> load_object_result;
    // Optional shared read-only mapping index for this model and image. The callback runs on the comparison worker.
    std::function<std::shared_ptr<const Listing>(const ProjectReadView&, const PeImage&)> listing;
    // Optional store for the finish-report parts that read only this model and image. Runs can share one.
    std::shared_ptr<ProjectFinishCache> finish_cache;
    std::size_t update_bytes = 32 * 1024 * 1024;
    // Opt in only for a consumer that revalidates input results across revisions.
    bool dependency_proofs = false;
    std::size_t dependency_bytes = 8 * 1024 * 1024;
    // When set, the finished JSON report goes here in pieces as it is written and the report's
    // json stays empty, so a large report is never held whole. No details or dependency proofs.
    ImageReportJsonSink json_sink;
    // A consumer can spool large reports and return an owned read-only view.
    // An empty result asks the engine to serialize into its usual string.
    std::function<std::shared_ptr<const std::string_view>(std::size_t rows, const ImageReportJsonWriter&)> spool_report_json;
    // Optional diagnostics for the final whole-report passes.
    std::function<void(std::string_view, std::chrono::nanoseconds, std::size_t, std::size_t)> finish_part;
    // Owned-run presentation only. Geometrically spaced current prefixes;
    // requires input updates and a nonzero definition scheduling quantum.
    bool definition_updates = false;
};
struct ImageReportLabelSites {
    struct Replica {
        std::size_t row, annotation;
        StableId unit;
        std::string group;
        bool omitted;
    };
    struct Text {
        std::size_t offset, size;
        StableId module;
    };
    std::vector<Replica> replicas;
    std::vector<Text> text;
    bool replica_policies_label_independent = false;
};
struct ImageModeReport {
    NameProposalPlan name_proposals;
    std::string json, text;
    std::shared_ptr<const std::string_view> spooled_json;
    std::string_view json_bytes() const noexcept { return spooled_json ? *spooled_json : std::string_view(json); }
    std::size_t ownership_disagreements = 0, not_built = 0;
    // Rows that differ, are incomplete or placed elsewhere, rebuilt definitions with no pair, and mapped symbols no
    // object defines: anything here makes diff exit 3.
    std::size_t findings = 0;
    // Inputs that could not be read: their symbols were not compared, so diff exits 1, not 3.
    std::size_t unreadable = 0;
    ImageDetailCollection details;
    ImageInputSnapshot inputs;
    std::vector<ImageObjectStamp> inventory; // Stat-only inventory, including archives with no COFF members.
    bool inputs_reused = false;
    std::size_t comparisons_reused = 0, comparisons_computed = 0;
    // Optional bounded proof for replaying an observationally unchanged report.
    // Source backing is retained and must be charged by a retaining consumer.
    ImageReportDependencies dependencies;
    std::size_t normalizations_reused = 0, normalizations_computed = 0;
    std::shared_ptr<const ImageObjectResults> object_results;
    std::size_t objects_reused = 0, objects_computed = 0, retained_object_result_bytes = 0;
    // Of objects_reused, those loaded from the saved results rather than kept in memory.
    std::size_t objects_loaded = 0;
    // Fresh inventory proved the previous focused result remains current.
    // Only inputs and inventory are returned in this case.
    bool focus_inventory_unchanged = false;
    bool writing_pending = false;
    std::vector<DiffSettingsProblem> settings_problems;
    std::shared_ptr<const ImageReportLabelSites> label_sites;
};
// The same named/reviewed pairing selection used by image-mode rows, without
// scoring other definitions or constructing coverage. Numbered links are supplied separately.
std::optional<SymbolPair> image_symbol_pair(const ProjectReadView&, const Object&, const SymbolInput&,
    const std::filesystem::path&, const NativeTaskControl* = nullptr);
// Drops what image_symbol_pair stored from the last mapping, with the mapping rows it was read from. Call it when a
// project is released.
void forget_symbol_pairing();
// Pairings in this thread that found the object's names through the mapping's name index, for tests.
std::uint64_t image_pairing_name_index_reads() noexcept;
// Reports each defined rebuilt symbol: its unit-scoped reviewed pair, exact or
// supported normalized raw name, score against the mapped extent and ownership. A
// non-COMDAT external whose object belongs to another module than the mapping's
// is an ownership disagreement with a suggested move; COMDAT copies are only
// "defined elsewhere". Mapped symbols of a supplied module's object that no
// input defines are "not built". Observations only: nothing is changed.
ImageModeReport image_mode_report(const ProjectReadView&, const PeImage&, ImageModeOptions,
                                  const NativeTaskControl* = nullptr);
// Resolve the native All symbols projection. GUI consumers neither classify nor count its rows.
std::string image_workspace_rows_json(const ProjectReadView&, const ImageModeReport&, const NativeTaskControl* = nullptr);
// The comparison unit a folder run rooted at `root` gives one rebuilt input, so
// the single comparison keys that input's saved pairs and masks as the folder
// run does: the unit whose configured object is the file below the root, or,
// for an archive's member, the unit of the library module that names it. None
// when no unit or several units name it. Configured objects may be outside the root.
struct FolderInputUnit {
    StableId id, module_id;
};
std::optional<FolderInputUnit> folder_input_unit(const ProjectReadView&, const std::filesystem::path& root,
                                                 const std::filesystem::path& file, const Archive* archive = nullptr,
                                                 std::optional<std::size_t> member = {},
                                                 const NativeTaskControl* = nullptr);
// The mask anchors a folder run gives one rebuilt input of this unit, or of no
// unit and this key: each of its definitions that pairs, as the folder run
// pairs it, with a symbol that a rebuilt-side symbol mask names. `masks`
// overrides the project's choice to apply masks.
std::vector<ImageMaskPair> folder_input_mask_anchors(const ProjectReadView&, const detail::NameOwnership&, const Object&,
                                                     std::string_view unit, std::string_view unit_module,
                                                     const std::optional<std::string>& key, std::optional<bool> masks,
                                                     const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
