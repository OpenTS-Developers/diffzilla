#pragma once
#include "diff_image_mode.hpp"
#include "project_context.hpp"
#include "diff_chrome.hpp"
#include "image_review_scope.hpp"
#include "latest_task_runner.hpp"
#include <QMainWindow>
#include <QPointer>
#include <functional>
#include <memory>
#include <vector>
class QAction;
class QMenuBar;
class QStatusBar;
class QDialog;
class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QMenu;
class QTabWidget;
class QPlainTextEdit;
class QProgressBar;
class QPushButton;
class QSortFilterProxyModel;
class QTableView;
class QTableWidget;
namespace diffzilla::diff
{
class ImageComparisonCache;
class ImageComparisonWorkPool;
class ImageNormalizationCache;
struct ImageInputUpdate;
struct ImageModeOptions;
}
namespace diffzilla::testing::compare { struct WorkerProbe; }
namespace diffzilla::gui
{
struct ImageDiffFrame;
struct ProjectScoreRow;
struct ImageRunDriverState;
class ProjectScores;
class ImageReportModel;
class DefinitionFilter;
class SourceChangeWatcher;
class ImageCoverageLegend;
class ImageCoverageStrip;
class ElidedLabel;
class OptionsWindow;
class SetupBanner;
class StatusChip;
enum class ChipLevel;
struct ImageReviewBridge {
    std::function<void(Rva, QString, StableId, SymbolBinding, ImageReviewScope*)> discover;
    std::function<void(std::shared_ptr<const ProjectScoreRow>)> open_row;
    // A row that shows the last scores of a missing or unreadable object.
    std::function<void(const QJsonObject&)> open_unread;
};
class ProjectPage;
class ProjectPage final : public QWidget
{
    Q_OBJECT
  public:
    ProjectPage(std::shared_ptr<ProjectContext>, std::function<void(Rva)> navigate, QMainWindow& host,
                  ImageReviewBridge bridge, std::uint64_t source_retention_bytes);
    ~ProjectPage() override;
    CompareActionList& action_list() const { return *chrome_; }
    void open_root(const QString&, bool explicit_full = false);
    void open_input(const QString&, const QString& unit = {}, const QString& member = {});
    bool reserve_selected_refresh();
    void set_affected_only(bool enabled);
    bool affected_only() const { return affected_only_; }
    bool project_scores_out_of_date() const { return project_scores_out_of_date_; }
    void set_focused_object(QString path = {}, QString member = {});
    // The object the workspace has open, on any page. Its last comparison stays when the object is missing: through
    // any refresh while a diff of it is open, and otherwise until a refresh by hand finds it still missing.
    struct OpenObject { QString path; bool diff = false; };
    void set_open_object(std::function<OpenObject()> open) { open_object_ = std::move(open); }
    // After a failed build, a refresh by hand does not drop the objects that build deleted. It drops one that was
    // missing before the build, or that was deleted after it.
    void set_build_failed(bool failed);
    void refresh_everything();
    bool run_in_flight() const;
    bool comparison_queued_or_running() const;
    bool has_object_notice() const { return object_notice_; }
    QString objects_folder_problem() const;
    void open_project_settings();
    void set_global_score_problem(const QString&);
    QProgressBar &comparison_progress() const { return *run_bar_; }
    void set_application_active(bool);
    void set_workspace_filter(const QString&, int);
    QString review_row(const QString& action, const QJsonObject& captured);
    // Both return why the row cannot be paired or marked now, or nothing when the edit went ahead.
    QString pick_pair(const QJsonObject &);
    QString toggle_own(const QJsonObject &);
    // Records the saved pair of the rebuilt row and the original row, both from captured, as one undo step.
    QString pair_rows(const std::shared_ptr<const ImageDiffFrame> &captured, const QJsonObject &rebuilt,
                      const QJsonObject &original);
    // Pair and rename original: checks that the original symbol of original may take the linkage name of rebuilt,
    // as Pair with…'s Apply name does. Returns why not at once, or nothing and later gives receive the refusal
    // (empty when the rename can be made) and whether only a second choice applies it anyway.
    QString check_original_rename(const std::shared_ptr<const ImageDiffFrame> &captured, const QJsonObject &rebuilt,
                                  const QJsonObject &original, std::function<void(QString, bool)> receive);
    // Renames the original symbol to the linkage name of rebuilt in the mapping as one undo step. done gets the
    // worker's refusal, or nothing once the rename is in the mapping.
    QString rename_original_rows(const std::shared_ptr<const ImageDiffFrame> &captured, const QJsonObject &rebuilt,
                                 const QJsonObject &original, bool unchecked, std::function<void(QString)> done);
    // Why Pair with… (own false) or Not in the original (own true) cannot change this row now, or nothing.
    QString row_edit_problem(const QJsonObject &, bool own) const;
    // What to do when the comparison shown is older than the mapping.
    QString stale_comparison_problem() const;
    std::pair<bool,QString> add_to_module_availability(
        const QJsonObject&) const;
    std::shared_ptr<const ImageDiffFrame> published_frame() const { return frame_; }
    std::optional<std::uint64_t> comparison_request(const ImageDiffFrame&) const;
    DiffTargetSource mapping_source() const;

  signals:
    void addToModuleRequested(QJsonObject row);
    void outputsChanged(QStringList paths);
    void comparisonActivityChanged(bool running);
    void comparisonQueueChanged();
    void objectNoticeChanged();
    void objectsFolderProblemChanged();
    // Whether mapping edits from the comparison results may have changed.
    void editStateChanged();
    // A current captured input finished; its rows wait for the complete report.
    void inputCompared(quint64 request, qsizetype completed, qsizetype total, qsizetype input, quint64 comparisons_computed);
    // Worker boundaries; no aggregate credit.
    void normalizationBoundary(quint64 request, qsizetype input, qsizetype definitions, bool current);
    void inputReused(quint64 request, qsizetype input);
    // A proven complete report has been adopted for the current request.
    void reportReused(quint64 request);
    void definitionsReused(quint64 request, qsizetype count);

  public:
    void shown();
    void closing();
    // The workspace calls this when it shows another page. A frame that arrives while the page is behind
    // fills the symbol and coverage tables when the page comes to the front.
    void set_in_front(bool);
    // The workspace calls this while the Linked exe page is in front or still comparing: no new comparison
    // starts here, and a change found meanwhile waits. `reason` ends "Scores out of date." on this page;
    // empty lets comparisons start again.
    void set_held(const QString& reason);

  private:
    ImageReviewEdit review_edit(const std::shared_ptr<const ImageDiffFrame> &, const QJsonObject &row,
                                const QString &input_path, const StableId &symbol, std::optional<Rva> address,
                                SymbolKind) const;
    // The edit of a choice in the pair list, or why the rows cannot change the mapping now.
    QString list_edit(const std::shared_ptr<const ImageDiffFrame> &captured, const QJsonObject &rebuilt,
                      const QJsonObject &original, ImageReviewEdit &edit);
    QMainWindow& host_;
    std::unique_ptr<CompareActionList> chrome_;
    QAction* review_separator_ = nullptr;
    QMenuBar* menuBar() const { return host_.menuBar(); }
    QStatusBar* statusBar() const { return host_.statusBar(); }
    friend struct diffzilla::testing::compare::WorkerProbe;
    friend class ProjectScores;
    void invalidate(const QString&, bool revoke_scope = true, bool retain_work = false, bool mark_project_stale = true,
                    bool clear_normalization = true);
    void schedule();
    bool may_replay_metadata() const;
    bool affected_only_ = false, full_refresh_pending_ = false;
    bool project_scores_out_of_date_ = false, focus_inventory_dirty_ = false;
    // In the default mode, a rebuild of the open object compares that object first and then the whole project.
    bool open_object_first_ = false, open_first_run_ = false;
    void repeat_open_object_first();
    // A file changed during a comparison or a check, which may have read it before the change.
    bool change_missed_ = false;
    void follow_missed_change();
    std::optional<diff::ImageObjectStamp> focused_stamp_;
    std::filesystem::path focused_file_;
    QString focused_path_, focused_member_;
    std::function<OpenObject()> open_object_;
    bool build_failed_ = false;
    QSet<QString> lost_in_build_;
    std::set<std::string, std::less<>> expected_objects(const QString& scope, bool by_hand) const;
    void advance_inputs(bool retain_inputs = false, bool retain_normalization = false);
    void stop_runs();
    void drive_runs();
    void queue_drive();
    void enqueue_run(std::shared_ptr<ImageDiffFrame>, diff::ImageModeOptions, std::uint64_t);
    void refresh(bool preserve_review = false, bool reread_inputs = true, bool by_hand = false);
    bool run_is_current(const ImageDiffFrame&, std::uint64_t request) const;
    void show_run_progress(const ImageDiffFrame&, std::size_t completed, std::size_t total);
    void adopt_frame(std::shared_ptr<const ImageDiffFrame>, std::uint64_t request);
    void show_tables(bool keep_marks);
    void show_row();
    void actions();
    QJsonObject selected_action_row() const;
    void update_chrome();
    void update_lower();
    void update_gap_rows();
    void watch_inputs(const std::vector<std::filesystem::path>& directories);
    void refresh_by_hand();
    void update_state_filter();
    void filter_coverage(int state);
    void report_problem(const QString&);
    void report_detail(const QString&);
    void copy_identifiers();
    void show_review_menu(QTableView&, QPoint);
    bool current() const;
    bool may_read() const;
    // Whether the next run that was not asked for by hand compares only the open object.
    bool next_run_focused() const;
    bool may_read_open_object() const;
    bool has_input() const;
    QString objects_folder_setting() const;
    void check_objects_folder(bool recheck = false);
    void recheck_missing_objects_folder();
    // A run already under way carries on while another application has focus.
    bool may_continue() const;
    void focus_returned(bool watcher = false);
    void remember_pending_writes(std::shared_ptr<const ImageDiffFrame>, const QStringList&);
    void mark_outputs_changed(const QStringList& paths);
    void retry_pending_writes();
    void arm_writer_retry();
    bool showing_retained_coverage() const;
    DiffPreferences preferences() const;
    void set_preferences(const DiffPreferences&);
    void show_original();
    void show_coverage();
    void show_candidate();
    void save_preferences();
    bool editable() const;
    void review_ownership();
    void review_partial_ownership();
    void review_add_to_module();
    QJsonObject module_row(const QJsonObject&) const;
    ImageReviewScope* begin_bridge_review();
    bool confirm_review(const QString& title, const QString& description, bool whole_allocation = false,
                        std::function<void()> review_symbol = {});
    void review_symbol_owner(std::shared_ptr<const ImageDiffFrame>, std::string object, StableId symbol);

    std::shared_ptr<ProjectContext> context_;
    Session& session_;
    ImageReviewBridge bridge_;
    QPointer<ImageReviewScope> bridge_scope_;
    std::function<void(Rva)> navigate_;
    std::uint64_t source_retention_bytes_;
    std::shared_ptr<ProjectScores> scores_;
    std::unique_ptr<LatestTaskRunner> runner_;
    std::unique_ptr<ImageRunDriverState> runs_;
    std::shared_ptr<diff::ImageComparisonCache> comparison_cache_;
    std::shared_ptr<diff::ImageComparisonWorkPool> comparison_work_;
    std::shared_ptr<diff::ImageNormalizationCache> normalization_cache_;
    std::shared_ptr<const ImageDiffFrame> frame_;
    QJsonObject action_row_;
    // What the inputs of the current run looked like before it read them.
    std::optional<QByteArray> input_stamp_;
    std::unique_ptr<SourceChangeWatcher> input_watch_;
    std::vector<std::filesystem::path> watched_directories_;
    StatusChip* changed_chip_ = nullptr;
    bool inputs_changed_ = false;
    bool other_outputs_changed_ = false;
    std::filesystem::path stamp_path_;
    bool stamp_tree_ = false;
    std::unique_ptr<LatestTaskRunner> stamp_runner_;
    std::uint64_t stamp_request_ = 0;
    std::uint64_t request_ = 0, displayed_request_ = 0, input_epoch_ = 0, input_selection_request_ = 0;
    bool suspended_ = false, pending_ = false, capturing_ = false, draining_ = false, preferences_override_ = false;
    std::shared_ptr<const ImageDiffFrame> writer_frame_;
    std::unique_ptr<LatestTaskRunner> writer_runner_;
    QTimer* writer_timer_ = nullptr;
    std::map<std::string, diff::ImageObjectStamp, std::less<>> writer_stamps_;
    std::chrono::seconds writer_delay_{2};
    bool reported_running_ = false;
    bool reported_queued_ = false;
    QString checked_folder_setting_, checked_folder_root_, checked_folder_problem_, announced_folder_problem_;
    bool object_notice_ = false;
    bool keeping_coverage_ = false;
    bool in_front_ = true, tables_behind_ = false;
    QString held_;
    // The selection in the tables before they last showed an older frame, restored when they show frame_.
    struct TableSelection {
        bool known = false;
        QString scope;
        QJsonObject row, range, input;
    } table_selection_;
    bool retain_failed_watch_ = false;
    bool review_loading_ = false, delivering_ = false, drive_queued_ = false;
    QPointer<QDialog> review_dialog_;
    QString root_;
    std::uint64_t observed_generation_ = 0, observed_epoch_ = 0;
    QTabWidget* tabs_ = nullptr;
    QWidget* run_panel_ = nullptr;
    QLabel* run_label_ = nullptr;
    QProgressBar* run_bar_ = nullptr;
    QTimer* debounce_ = nullptr;
    QLineEdit *path_ = nullptr, *unit_ = nullptr, *member_ = nullptr, *filter_ = nullptr;
    QComboBox *input_mode_ = nullptr, *source_ = nullptr, *padding_ = nullptr, *coverage_mode_ = nullptr;
    QCheckBox *locate_ = nullptr, *automatic_ = nullptr, *ignore_masks_ = nullptr, *discover_types_ = nullptr, *show_gaps_ = nullptr;
    QCheckBox *names_ = nullptr, *addresses_ = nullptr, *values_ = nullptr, *addends_ = nullptr;
    QCheckBox *storage_ = nullptr, *types_ = nullptr, *externs_ = nullptr;
    QPushButton *choose_ = nullptr, *run_ = nullptr, *cancel_ = nullptr, *save_defaults_ = nullptr;
    QAction *original_ = nullptr, *candidate_ = nullptr, *open_diff_ = nullptr;
    QAction *picker_ = nullptr, *own_ = nullptr, *ownership_ = nullptr, *add_to_module_ = nullptr,
            *partial_ = nullptr;
    QAction *details_action_ = nullptr, *copy_id_ = nullptr;
    QMenu* review_menu_ = nullptr;
    OptionsWindow *inputs_ = nullptr, *options_ = nullptr;
    SetupBanner* banner_ = nullptr;
    QPushButton *inputs_button_ = nullptr, *banner_inputs_ = nullptr, *network_use_ = nullptr;
    QPushButton *banner_settings_ = nullptr;
    QString problem_, empty_text_;
    QWidget *coverage_row_ = nullptr, *lower_ = nullptr, *locate_pane_ = nullptr, *details_pane_ = nullptr;
    ElidedLabel* input_summary_ = nullptr;
    QLabel* counts_ = nullptr;
    QLabel* headline_ = nullptr;
    struct CountChip {
        StatusChip* chip;
        const char* key;
        const char* one;
        const char* many;
        ChipLevel level;
        const char* tip;
    };
    std::vector<CountChip> count_chips_;
    StatusChip *masks_chip_ = nullptr, *normalization_chip_ = nullptr, *effective_chip_ = nullptr,
               *unsaved_chip_ = nullptr, *stale_chip_ = nullptr;
    QLabel *status_ = nullptr, *summary_ = nullptr, *coverage_ = nullptr;
    QTableView *symbols_ = nullptr, *ranges_ = nullptr;
    QTableWidget* candidates_ = nullptr;
    QPlainTextEdit* details_ = nullptr;
    ImageCoverageLegend* coverage_legend_ = nullptr;
    ImageCoverageStrip* coverage_strip_ = nullptr;
    ImageReportModel *symbol_model_ = nullptr, *range_model_ = nullptr;
    DefinitionFilter* proxy_ = nullptr;
    QComboBox* state_filter_ = nullptr;
    int coverage_filter_ = -1;
};
} // namespace diffzilla::gui
