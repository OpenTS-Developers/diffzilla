#pragma once

#include "diffzilla/service.hpp"
#include "diffzilla/scan.hpp"
#include "diffzilla/export.hpp"

#include <stop_token>
#include <variant>

namespace diffzilla {

struct JobHandle { std::string value; bool operator==(const JobHandle&) const = default; };
// Saved job records store these numbers; 4 belonged to a removed kind.
enum class JobKind { Scan, Check, Export, Repack, Diff = 5, ExportResources };
enum class JobState { Queued, Running, Publishing, Succeeded, Failed, Cancelled, Interrupted, ArtifactUnknown };
enum class JobPublication { None, Reserved, Publishing, Published, Unknown };

enum class ServiceJobPoint { BeforeRun, BeforePublish, AfterPublish, OutcomeStored };
using ServiceJobCheckpoint = std::function<void(ServiceJobPoint, JobHandle, JobKind)>;

struct ServiceJobLimits {
    std::size_t workers = 2, queued = 32, retained = 128;
    std::size_t result_rows = 65536, result_bytes = 16 * 1024 * 1024;
    std::size_t journal_bytes = 20 * 1024 * 1024, journal_entries_per_project = 128;
};
struct ServiceJobOptions {
    ServiceJobLimits limits;
    ServiceJobCheckpoint checkpoint;
};
struct JobProgress {
    std::string phase;
    std::size_t completed = 0;
    std::optional<std::size_t> total;
};
struct JobArtifact {
    std::string kind;
    std::filesystem::path path;
    std::string sha256;
    std::uint64_t bytes = 0;
};
// One row of the native diff report: kind "diff_summary", "diff_unit" or
// "diff_symbol", with the report's compact JSON object for that row.
struct JobDiffRow {
    std::string kind, json;
};
using JobResultRow = std::variant<Diagnostic, ProjectReference, ExportUnit, JobArtifact, JobDiffRow>;
struct JobInfo {
    JobHandle handle;
    JobKind kind = JobKind::Check;
    JobState state = JobState::Queued;
    JobPublication publication = JobPublication::None;
    StableId project_id;
    std::string input_digest;
    std::optional<std::filesystem::path> output;
    JobProgress progress;
    std::size_t result_rows = 0, result_bytes = 0;
    bool cancel_requested = false, can_cancel = false, scan_applicable = false;
    std::optional<ScanSummary> scan;
    std::optional<ExportSummary> export_summary;
    std::string error_code, error;
};
struct JobPage {
    JobInfo job;
    std::size_t total = 0, offset = 0;
    std::vector<JobResultRow> entries;
    std::optional<std::size_t> next_offset;
};
struct JobInfoPage {
    std::size_t total = 0, offset = 0;
    std::vector<JobInfo> entries;
    std::optional<std::size_t> next_offset;
};
struct JobScanApplyResult {
    DraftInfo draft;
    ScanSummary scan;
    OperationResult operation;
};

// The service must outlive the manager; queued jobs own their captured inputs.
class ServiceJobs {
public:
    explicit ServiceJobs(MappingService& service, ServiceJobOptions options = {});
    ~ServiceJobs();
    ServiceJobs(const ServiceJobs&) = delete;
    ServiceJobs& operator=(const ServiceJobs&) = delete;

    JobInfo start_scan(SnapshotHandle snapshot, const ScanScope& scope);
    // A full check proves every storage proof again; otherwise one whose inputs are unchanged stands.
    JobInfo start_check(SnapshotHandle snapshot, std::string module_id = {}, bool full = false);
    JobInfo start_export(SnapshotHandle snapshot, const std::filesystem::path& output,
                         std::string module_id = {},
                         const std::optional<std::filesystem::path>& rebuilt = std::nullopt,
                         const ExportOptions& options = {});
    JobInfo start_repack(SnapshotHandle snapshot, const std::filesystem::path& output);
    // The image's resources as a new .res file: the export the GUI and export-resources make.
    JobInfo start_export_resources(SnapshotHandle snapshot, const std::filesystem::path& output);
    // Read-only native diff of saved units against captured rebuilt objects.
    // Without rebuilt, every unit reports its object as missing; no configured
    // build path is read.
    struct DiffRequest {
        std::string unit_id, symbol_id; // symbol_id keeps only that symbol's rows
        std::optional<std::filesystem::path> rebuilt;
        std::size_t row_limit = 0; // comparison rows per symbol, at most 4096
        // With symbol_id: also render that data symbol's view (hex, words,
        // strings or typed), bounded by row_limit.
        std::string data_mode, string_encoding;
        unsigned word_size = 4;
        // With symbol_id: also list the mapping fixes that apply to that symbol
        // (record sizes, literal names, generated roles, alignment), unapplied.
        bool fixes = false;
    };
    JobInfo start_diff(SnapshotHandle snapshot, const DiffRequest& request = {});
    JobInfo status(JobHandle job) const;
    JobPage results(JobHandle job, PageRequest page = {}) const;
    JobInfoPage list(ProjectHandle project, PageRequest page = {});
    JobInfo cancel(JobHandle job);
    void close(JobHandle job);
    JobScanApplyResult apply_scan(JobHandle job, DraftHandle draft, std::uint64_t generation,
                                  std::string description);
private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace diffzilla
