#pragma once
#include "session.hpp"
#include "listing_models.hpp"
#include "latest_task_runner.hpp"
#include "diff_image_mode.hpp"
#include "diff_image_run.hpp"
#include "project_read_backing.hpp"
#include <QHash>
#include <QPointer>
#include <QJsonObject>
#include <QJsonArray>
#include <QByteArray>
#include <set>
#include <atomic>
#include <map>
#include <mutex>
#include <chrono>
#include <iterator>
namespace diffzilla::diff { class ImageResultStore; struct ProjectListingCache; struct ProjectFinishCache; }
namespace diffzilla::testing::compare { struct WorkerProbe; }
namespace diffzilla::gui {
const std::string& project_score_tool_identity();
class ProjectPage;
struct UnitSymbolScores;
struct ProjectScoreRow;
// The report owns the comparison facts. View fields are applied when a row is read.
class ProjectSymbolRows {
public:
    ProjectSymbolRows() = default;
    ProjectSymbolRows(const QJsonObject&, const NativeTaskControl&);
    void rebind_native(QJsonArray rows) { native_ = std::move(rows); }
    void append(QJsonObject);
    // Replaces a row that is not one of the report's own symbol rows.
    void replace_extra(qsizetype, QJsonObject);
    qsizetype size() const { return native_.size() + extra_.size(); }
    qsizetype native_count() const { return native_.size(); }
    qsizetype extra_count() const { return extra_.size(); }
    QJsonValue at(qsizetype) const;
    QJsonValue operator[](qsizetype n) const { return at(n); }
    QJsonValue value(qsizetype, QLatin1StringView) const;
    QJsonArray to_array() const;
    class const_iterator {
    public:
        using value_type = QJsonValue;
        using difference_type = qsizetype;
        using iterator_category = std::forward_iterator_tag;
        QJsonValue operator*() const { return rows->at(index); }
        const_iterator& operator++() { ++index; return *this; }
        const_iterator operator++(int) { const auto previous = *this; ++*this; return previous; }
        bool operator==(const const_iterator&) const = default;
        const ProjectSymbolRows* rows = nullptr;
        qsizetype index = 0;
    };
    const_iterator begin() const { return {this, 0}; }
    const_iterator end() const { return {this, size()}; }
private:
    QJsonArray native_, extra_;
    std::shared_ptr<const std::vector<QJsonObject>> native_fields_;
};
// Presentation fields are stored separately so the range table shares the report rows.
class ProjectOverviewRanges {
public:
    struct Description {
        std::optional<QString> module, symbol, first_bytes;
    };
    ProjectOverviewRanges() = default;
    ProjectOverviewRanges(QJsonArray, std::vector<Description>);
    const QJsonArray& raw() const { return rows_; }
    QJsonObject at(qsizetype) const;
    QJsonArray to_array() const;

private:
    QJsonArray rows_;
    std::shared_ptr<const std::vector<Description>> descriptions_;
};
struct ImageDiffFrame {
    diff::ImageModeOptions options;
    ImageContextCapture capture;
    DiffPreferences preferences;
    std::optional<bool> masks;
    QJsonObject document;
    std::shared_ptr<const diff::ImageModeReport> native_report;
    std::shared_ptr<const diff::ImageReportLabelSites> label_sites;
    std::shared_ptr<const std::string> report_text;
    std::string report_json_sha256;
    std::shared_ptr<const diff::ImageResultStore> store_label_basis;
    ProjectSymbolRows symbols;
    ProjectOverviewRanges overview, effective_overview;
    QHash<QPair<QString, QString>, std::vector<qsizetype>> object_rows;
    QHash<QString,QString> object_search;
    std::vector<diff::ImageObjectStamp> inventory;
    std::vector<DiffSettingsProblem> settings_problems;
    qint64 below_full = 0, no_pair_comdats = 0;
    std::size_t report_findings = 0;
    std::uint32_t image_base = 0;
    // Size-weighted over the paired definitions, for the headline.
    std::optional<double> data_percent;
    struct Original {
        Rva address;
        std::size_t index;
    };
    QHash<QString, Original> addresses;
    // Nine retained IDs mark an entry that exceeds the eight-function review limit.
    QHash<quint32, std::vector<StableId>> ownerless_entries;
    diff::ImageInputDependencies focus_dependencies;
    diff::ImageDetailCollection details;
    diff::ImageInputSnapshot inputs;
    std::uint64_t input_epoch = 0, input_selection_request = 0;
    // The score may be proven for a newer revision while its detail evidence stays frozen.
    std::uint64_t scores_generation = 0;
    bool inputs_reused = false, from_disk = false, inputs_restored_from_disk = false;
    bool explicit_refresh = false, metadata_only = false, unsaved_mapping = false, report_document_reused = false;
    std::shared_ptr<const ImageDiffFrame> metadata_basis;
    std::size_t comparisons_reused = 0, comparisons_computed = 0;
    std::size_t normalizations_reused = 0, normalizations_computed = 0;
    std::shared_ptr<const diff::ImageObjectResults> object_results;
    std::size_t objects_reused = 0, objects_computed = 0, retained_object_result_bytes = 0, objects_loaded = 0;
    QString selection_scope;
    std::string source_retention_problem;
    // The report of the last comparison with every object, while this one shows earlier results for some.
    std::optional<QJsonObject> complete_document;
    // Last scores of missing objects whose symbol the mapping no longer has, or another object defines now, with
    // their list on the Object page. They come back when the mapping edit is undone.
    struct SetAsideRow {
        QJsonObject row;
        QString group;
        // Another object already defined the symbol while the mapping had it.
        bool defined_twice = false;
    };
    std::vector<SetAsideRow> set_aside;
};
// The object to build before a comparison can complete the totals, as the start of a sentence: "one/item.obj is
// missing. Build it". Empty when no object is missing or unreadable, or while one is being written.
QString build_missing_object(const ImageDiffFrame&);
// The row of this frame that shows the same symbol of the object at path and member as `old`, or -1. A rebuild
// that adds or removes an earlier symbol moves the symbol's index in the COFF symbol table, and with it the row
// identity, so a failed identity match looks the symbol up again by its name. Of several rows with the name it
// prefers the same kind, then the same COMDAT state, then the nearest symbol table index.
qsizetype same_symbol_row(const ImageDiffFrame& frame, const QJsonObject& old, const QString& path, const QString& member);
// True when `old` paired the definition with an original symbol and `now`, the same definition in a later
// comparison, pairs it with none: a mapping edit, such as a rename of the original, broke the pair.
bool lost_pair(const QJsonObject& old, const QJsonObject& now);
// The linkage name of a row of your object, when the mapping can record it: not empty, at most 4096 bytes, no control
// characters, and the same as the hash the comparison wrote for it.
std::optional<std::string> editable_name(const QJsonObject& row);
// Why this frame has no comparison of the object at path and member as it is on disk now: it is still being
// written, it is missing, or it could not be read. Without a problem, a symbol with no row is not in the object.
struct InputReadProblem {
    enum class Kind { None, Writing, Missing, Unreadable };
    Kind kind = Kind::None;
    QString text;
    explicit operator bool() const { return kind != Kind::None; }
};
InputReadProblem input_read_problem(const ImageDiffFrame& frame, const QString& path, const QString& member);
// True for an entry of "writing_inputs" that is still being written, not missing or unreadable.
bool input_being_written(const QJsonObject& pending);
// The label of a row or an object with a "writing_problem", for a state column.
QString input_problem_label(const QJsonObject& facts);
// A rebuilt library gives a changed member a new identity. This is the identity of the member of the same name in
// this frame, or `member` when it is still there or no single member has the name.
QString current_member(const ImageDiffFrame& frame, const QString& path, const QString& member, const QString& name);

// Time spent in each part of a Project comparison. Tests and the timing tool turn it on; it is off otherwise.
struct ProjectRunTimes {
    struct Part { std::uint64_t count = 0; std::chrono::nanoseconds time{}; };
    std::mutex mutex;
    std::map<std::string, Part, std::less<>> parts;
    void add(std::string_view part, std::chrono::nanoseconds time, std::uint64_t count = 1);
    using MemorySample = std::function<void(std::string_view, const ImageDiffFrame*, const ImageDiffFrame*,
                                            std::size_t native_rows, std::size_t report_capacity)>;
    std::mutex memory_mutex;
    MemorySample memory;
    void sample(std::string_view phase, const ImageDiffFrame* current = nullptr,
                const ImageDiffFrame* previous = nullptr, std::size_t native_rows = 0,
                std::size_t report_capacity = 0)
    {
        std::lock_guard lock(memory_mutex);
        if (memory) memory(phase, current, previous, native_rows, report_capacity);
    }
};
class ProjectRunTimer {
public:
    ProjectRunTimer(std::shared_ptr<ProjectRunTimes> times, std::string_view part)
        : times_(std::move(times)), part_(part), start_(times_ ? std::chrono::steady_clock::now() : std::chrono::steady_clock::time_point{}) {}
    ~ProjectRunTimer() { stop(); }
    void rename(std::string_view part) { part_ = part; }
    // Records the time so far under the current part and goes on timing under another.
    void next(std::string_view part)
    {
        if (times_) {
            const auto now = std::chrono::steady_clock::now();
            times_->add(part_, now - start_);
            start_ = now;
        }
        part_ = part;
    }
    void stop()
    {
        if (times_) times_->add(part_, std::chrono::steady_clock::now() - start_);
        times_.reset();
    }
private:
    std::shared_ptr<ProjectRunTimes> times_;
    std::string_view part_;
    std::chrono::steady_clock::time_point start_;
};

struct ImageRunSlot {
    ~ImageRunSlot();
    std::shared_ptr<ImageDiffFrame> preparing;
    std::shared_ptr<const ImageDiffFrame> basis, complete;
    std::shared_ptr<const diff::ImageModeReport> native_report;
    diff::ImageModeOptions options;
    diff::ImageAnalysisRun run;
    std::unique_ptr<diff::ImageResultStore> store;
    std::shared_ptr<const diff::ImageModeReport> report_to_store;
    bool labels_replayed = false;
    std::stop_source stop;
    std::uint64_t request = 0, input_epoch = 0;
    QString policy;
    DiffConfiguration configuration;
    bool prepared = false, captured = false, finished = false, source_admitted = false;
    bool report_replay_tried = false, object_result_basis = false;
    bool focus_proven = false, metadata_replayed = false, metadata_declined = false;
    // The published results were shown again: the mapping, options and inputs are the ones they came from.
    bool republished = false;
    diff::ImageInputSnapshot fresh_focus_inventory;
    std::shared_ptr<const ImageDiffFrame> previous_focus;
    diff::ImageInputDependencies focus_dependencies;
    // Worker writes these only in Prepare; GUI reads them after completion.
    std::optional<QByteArray> stamp;
    std::vector<std::filesystem::path> directories;
    std::set<std::filesystem::path> unsettled;
    std::set<std::filesystem::path> released_writers;
    std::optional<diffzilla::detail::ProjectBackingCharge> source_charge;
    std::string source_problem;
    std::shared_ptr<const diff::ImageAnalysisContext> context;
    std::optional<diff::ImageAnalysisStep> step;
    std::optional<diff::ImageInputUpdate> replayed;
    std::map<std::size_t, std::shared_ptr<const diff::ImageInputUpdate>> cached;
    std::set<std::size_t> replay_tried, known;
    std::size_t cache_bytes = 0, input_count = 0;
};
struct ImageRunDriverState {
    std::shared_ptr<ImageRunSlot> current, background, active;
    diff::ImageInputSnapshot inputs;
    std::uint64_t inputs_epoch = 0;
    unsigned cadence = 0;
};
// Owns the project comparison, its retained inputs and its published result.
// Pages supply selection, presentation and their current-request fence.
struct ProjectScoreRow {
    std::shared_ptr<const ImageDiffFrame> frame;
    QJsonObject facts;
    QString path;
    DiffPreferences preferences;
    bool ignore_masks = false;
    std::shared_ptr<const diff::Object> object;
    diff::ImageSymbolCapture comparison;
    diff::ImageObjectStamp stamp;
    bool object_stamp_matches() const;
};
class ProjectScores final : public QObject {
    Q_OBJECT
public:
    ProjectScores();
    ~ProjectScores() override;
    std::shared_ptr<const ImageDiffFrame> frame() const { return published_; }
    std::shared_ptr<const ImageDiffFrame> frame_for(std::shared_ptr<const ImageDiffFrame>) const;
    std::shared_ptr<const ImageDiffFrame> focused_frame() const;
    bool affected_refresh_active() const { return !affected_driver_.isNull(); }
    bool project_row_actionable(const ProjectScoreRow&) const;
    std::vector<std::shared_ptr<const ImageDiffFrame>> focused_frames() const;
    std::shared_ptr<const ImageDiffFrame> focused_frame(const QString& path, const QString& member) const;
    std::shared_ptr<const ImageDiffFrame> frame_for_row(const ProjectScoreRow&) const;
    // Frees the frame on a background thread when this was its last owner. A large project's frame takes
    // a few hundred milliseconds to free.
    void release(std::shared_ptr<const ImageDiffFrame>);
    void reset();
    bool focused() const { return focused_; }
    const std::atomic_bool& input_focus() const { return focused_; }
    std::chrono::milliseconds write_wait_limit() const { return write_wait_limit_; }
    std::shared_ptr<const ProjectScoreRow> row(const QJsonObject&) const;
    std::shared_ptr<const ProjectScoreRow> row(std::shared_ptr<const ImageDiffFrame>,const QJsonObject&) const;
    void materialize(std::shared_ptr<const ProjectScoreRow>, std::function<void(std::shared_ptr<const ProjectScoreRow>, QString)>,
                     std::optional<DiffPreferences> local_preferences = {}, bool ignore_masks = false, QObject* owner = nullptr);
    bool refresh_after_mapping(const ImageDiffFrame&) const;
    enum class ActionPreparation { Names, ModuleReview };
    void prepare_actions(std::shared_ptr<const ImageDiffFrame>, QObject*,
        std::function<void(std::shared_ptr<const ImageDiffFrame>,QString)>, ActionPreparation = ActionPreparation::Names,
        std::function<bool()> admit = {}, std::function<void()> deferred = {});
    void recompare(ImageContextCapture, bool changed_outputs = false, std::shared_ptr<const ImageDiffFrame> basis = {}, QString refresh_input = {},
                   bool by_hand = false);
    static std::shared_ptr<const UnitSymbolScores> object_scores(const DiffTargetCapture&, std::shared_ptr<const diff::Object>,
                                                                const QString&, DiffPreferences, std::optional<bool>, std::stop_token);
    static std::shared_ptr<const UnitSymbolScores> object_scores(const ProjectScoreRow&);
    static StableId unit(const ProjectReadView&, const diff::SymbolInput&);
signals:
    void changed();
    void unavailable(QString);
private:
    void detached_publish(std::shared_ptr<ImageDiffFrame>);
    QPointer<ProjectPage> driver_;
    diff::ImageModeOptions last_options_;
    std::unique_ptr<LatestTaskRunner> detached_runner_;
    std::unique_ptr<LatestTaskRunner> store_runner_;
    std::uint64_t detached_request_ = 0, selection_request_ = 0;
    std::map<std::uint64_t, std::unique_ptr<LatestTaskRunner>> selections_;
private:
    friend class ProjectPage;
    friend struct diffzilla::testing::compare::WorkerProbe;
    bool allow_kept_ = true;
    bool use_image_store_ = true;
    std::atomic<std::size_t> selection_comparisons_{0};
    void stop(ProjectPage&, std::uint64_t, bool clear_normalization = true);
    void enqueue(ProjectPage&, std::shared_ptr<ImageDiffFrame>, diff::ImageModeOptions, std::uint64_t);
    void drive(ProjectPage&);
    void store_after_publish(ImageRunSlot&);
    std::shared_ptr<const ImageDiffFrame> published_;
    std::vector<std::shared_ptr<const ImageDiffFrame>> focused_frames_;
    diff::ImageInputSnapshot focused_inventory_;
    void remember_focused_frame(std::shared_ptr<const ImageDiffFrame>);
    std::shared_ptr<const ImageDiffFrame> retained_focused_frame(const QString& path, const QString& member) const;
    std::set<const ImageDiffFrame*> stale_focused_frames_;
    void invalidate_focused_frames(const QStringList& paths);
    void clear_focused_frames();
    QPointer<ProjectPage> affected_driver_;
    void cache_frame(std::shared_ptr<const ImageDiffFrame>,ProjectPage* = nullptr);
    QHash<QString,std::weak_ptr<const ImageDiffFrame>> frames_;
    QHash<QString,QPointer<ProjectPage>> drivers_;
    std::atomic_bool focused_{true};
    std::chrono::milliseconds write_wait_limit_{std::chrono::seconds(30)};
    std::shared_ptr<ProjectRunTimes> run_times_;
    std::shared_ptr<diff::ProjectListingCache> listing_cache_;
    std::shared_ptr<diff::ProjectFinishCache> finish_cache_;
    std::set<std::filesystem::path> blocked_inputs_;
    std::map<QObject*,std::function<void()>> deferred_selections_;
    std::optional<ImageContextCapture> deferred_capture_;
    std::shared_ptr<const ImageDiffFrame> deferred_basis_;
    bool deferred_outputs_ = false, deferred_by_hand_ = false;
    QString deferred_input_;
    class FrameRelease;
    std::unique_ptr<FrameRelease> frame_release_;
};
}
