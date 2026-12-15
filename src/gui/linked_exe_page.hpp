#pragma once
#include "project_context.hpp"
#include "diff_chrome.hpp"
#include "latest_task_runner.hpp"
#include "diffzilla/diff_mask_rules.hpp"
#include "diffzilla/task.hpp"
#include <QMainWindow>
#include <QPointer>
#include <QSet>
#include <array>
#include <chrono>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <vector>
class QAction;
class QMenuBar;
class QStatusBar;
class QDialog;
class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QProgressBar;
class QPushButton;
class QTabWidget;
class QTableView;
class QTableWidget;
class QTimer;
namespace diffzilla::diff
{
struct LinkedTodoReport;
struct LinkedTodoItem;
class LinkedOriginalCache;
}
namespace diffzilla::testing::compare { struct WorkerProbe; }
namespace diffzilla::gui
{
class ElidedLabel;
class ScoreLabel;
class OptionsWindow;
class SetupBanner;
class StatusChip;
class SourceChangeWatcher;
class LinkedSymbolModel;
class LinkedSectionLayoutView;
class FunctionDiffView;
class LinkedImportView;
class LinkedResourceView;
class LinkedTodoView;
class LinkedImageView;
class LinkedSymbolFilter;
struct LinkedSymbolRow;
class LinkedSymbolSnapshot;
struct LinkedUnitProgress;
struct LinkedWindowFrame;
struct LinkedWindowSymbol;
class LinkedExePage;
class LinkedExePage final : public QWidget
{
    Q_OBJECT
  public:
    LinkedExePage(std::shared_ptr<ProjectContext>, std::function<void(Rva)>, QMainWindow& host);
    ~LinkedExePage() override;
    CompareActionList& action_list() const { return *chrome_; }
    void open_inputs(const QString& image, const QString& map = {}, const QString& inputs = {},
                     const QString& resource_inputs = {});
    void follow_symbol(const StableId&);
    void set_application_active(bool);
    std::shared_ptr<const diff::LinkedTodoReport> to_do_report() const;
    // Whether the page is reading its inputs or comparing them, including work it will not show.
    bool comparing() const;

  signals:
    void comparisonPresented();
    void comparingChanged(bool comparing);
    // Emitted on the overview worker. Direct receivers must not access GUI state.
    void overviewStarted(quint64 request, bool mapped);
    // Overview worker notifications; direct receivers must not access GUI state.
    void unitUpdateQueued(quint64 request, QString unit, bool compared);
    void unitCompared(quint64 request, QString unit);

  public:
    void shown();
    void closing();

  private:
    QMainWindow& host_;
    std::unique_ptr<CompareActionList> chrome_;
    QMenuBar* menuBar() const { return host_.menuBar(); }
    QStatusBar* statusBar() const { return host_.statusBar(); }
    friend struct diffzilla::testing::compare::WorkerProbe;
    bool may_read() const;
    // A run already under way carries on while another application has focus.
    bool may_continue() const;
    bool run_current() const;
    void focus_returned();
    bool current() const;
    void invalidate(const QString&, bool artifacts = false);
    void schedule();
    void refresh(bool);
    void refresh_by_hand();
    // Refresh without what earlier runs read from the original: every symbol's original side is read again.
    void refresh_in_full();
    // The results on show, again, for a read that found every input the same; null when anything differs.
    std::shared_ptr<const LinkedWindowFrame> unchanged_frame(const std::shared_ptr<const LinkedWindowFrame>&) const;
    void watch_inputs();
    // `steps` are symbol lists made between the one on show and the frame's, oldest first.
    void adopt(std::shared_ptr<const LinkedWindowFrame>, std::uint64_t,
               std::span<const std::shared_ptr<const LinkedSymbolSnapshot>> steps = {});
    // Shows a mapped comparison's newest object progress, at most once per unit_progress_interval_.
    void show_unit_progress(const std::shared_ptr<LinkedUnitProgress>&, std::uint64_t request);
    void compare_raw(std::shared_ptr<const LinkedWindowFrame>, std::uint64_t, DiffPreferences, DiffMaskRules,
                     std::optional<bool>);
    void compare_mapped(std::shared_ptr<const LinkedWindowFrame>, std::uint64_t, DiffPreferences, std::optional<bool>);
    void build_browser(QWidget*);
    void update_units(bool all, std::span<const std::size_t> changed = {});
    void open_todo(const diff::LinkedTodoItem&);
    bool open_row(const std::string& id);
    bool select_browser_index(int source_row);
    void fill_headers();
    void update_headers_group();
    void browse_unit();
    void filter_browser();
    void select_browser();
    void compare_browser();
    void navigate_browser();
    const LinkedSymbolRow* browser_row() const;
    const LinkedSymbolRow* detail_browser_row() const;
    bool same_browser_comparison(const LinkedSymbolRow&) const;
    const LinkedSymbolRow* browser_comparison_row(const LinkedSymbolRow&) const;
    std::optional<int> browser_input(const LinkedSymbolRow&) const;
    void update_browser();
    void clear_symbol_details();
    void compare_symbol();
    void show_original();
    void explain();
    void difference(bool);
    void confirm_rules();
    void save_defaults();
    void actions();
    void update_chrome();
    void update_details();
    void report_problem(const QString&);
    void copy_identities();
    // The run line: what the comparison is doing now, on every tab. `counts` is done of total.
    void show_run(const QString&, std::optional<std::pair<std::uint64_t, std::uint64_t>> counts = {});
    // A worker's progress callback that posts the stage to the run line, at most every 100 ms.
    std::function<void(const NativeTaskProgress&)> run_progress(std::uint64_t request);
    // Whether To do, Objects and Code / data offer to prepare an objects list.
    bool needs_list() const;
    DiffPreferences preferences() const;
    void set_preferences(const DiffPreferences&);
    DiffMaskRules rules() const;
    std::shared_ptr<ProjectContext> context_;
    Session& session_;
    std::function<void(Rva)> navigate_;
    std::unique_ptr<LatestTaskRunner> runner_, symbol_runner_;
    std::shared_ptr<const LinkedWindowFrame> frame_;
    std::shared_ptr<const LinkedWindowSymbol> symbol_frame_;
    // What the mapped comparison read from the original, for the next run on the same mapping revision.
    std::shared_ptr<diff::LinkedOriginalCache> original_cache_;
    // When a mapped comparison last read the original for every symbol.
    QString last_full_;
    // Full comparison was asked for, and no comparison has finished since.
    bool full_pending_ = false;
    // How often the page shows a mapped comparison's object progress. Tests change it.
    std::chrono::milliseconds unit_progress_interval_{100};
    bool reported_comparing_ = false;
    QString requested_symbol_input_, requested_symbol_unit_, requested_symbol_base_, requested_symbol_selector_;
    std::shared_ptr<const char> requested_symbol_basis_;
    std::optional<std::pair<QString, QString>> detail_browser_scope_;
    bool symbol_pending_ = false;
    std::uint64_t request_ = 0, displayed_ = 0, artifact_epoch_ = 0, symbol_request_ = 0, observed_generation_ = 0,
                  observed_epoch_ = 0;
    std::unique_ptr<LatestTaskRunner> stamp_runner_ = std::make_unique<LatestTaskRunner>("linked-input-stamp");
    std::unique_ptr<LatestTaskRunner> draft_runner_ = std::make_unique<LatestTaskRunner>("linked-input-draft");
    SetupBanner *units_setup_ = nullptr, *symbols_setup_ = nullptr;
    QPushButton *units_draft_ = nullptr, *symbols_draft_ = nullptr;
    // A unit's row in the list, which has folders and follows the executable's order.
    std::vector<int> unit_rows_;
    QSet<QString> collapsed_unit_folders_;
    void layout_units();
    void update_unit_folder(const QString& name);
    void apply_unit_folders();
    QString draft_note_, draft_details_, draft_problem_;
    void draft_inputs();
    std::uint64_t stamp_request_ = 0;
    bool closing_ = false, suspended_ = false, pending_ = true, override_ = false, capturing_ = false,
         selector_is_id_ = false, paths_override_ = false;
    QString root_;
    QPointer<QDialog> confirmation_, chooser_;
    QTimer* debounce_;
    std::array<QLineEdit*, 4> paths_{};
    std::array<QCheckBox*, 7> criteria_{};
    std::array<QCheckBox*, diff_mask_rule_count> rule_boxes_{};
    std::array<bool, diff_mask_rule_count> confirmed_{};
    bool data_mode_chosen_ = false;
    QComboBox *source_, *padding_, *input_, *data_mode_;
    QCheckBox *ignore_masks_, *follow_, *show_padding_;
    QLineEdit *target_, *unit_, *base_;
    QLabel *status_, *summary_, *symbol_status_, *units_status_;
    QWidget* run_panel_ = nullptr;
    ElidedLabel* run_label_ = nullptr;
    QProgressBar* run_bar_ = nullptr;
    QPushButton *cancel_, *defaults_, *confirm_, *show_;
    QTableWidget *measures_, *headers_, *findings_, *ranges_, *artifacts_, *units_;
    QPlainTextEdit *report_, *explain_;
    QTabWidget* tabs_ = nullptr;
    QWidget *symbol_page_ = nullptr, *details_pane_ = nullptr, *manual_row_ = nullptr;
    QAction* details_action_ = nullptr;
    OptionsWindow *inputs_ = nullptr, *options_ = nullptr;
    SetupBanner* banner_ = nullptr;
    QPushButton *inputs_button_ = nullptr, *banner_inputs_ = nullptr, *network_use_ = nullptr;
    QPushButton *banner_settings_ = nullptr;
    QString problem_;
    bool proposed_ = false;
    ElidedLabel* verdict_ = nullptr;
    ScoreLabel* symbol_score_ = nullptr;
    StatusChip *masked_chip_ = nullptr, *mapped_chip_ = nullptr, *proposals_chip_ = nullptr, *optional_chip_ = nullptr,
               *unsaved_chip_ = nullptr, *stale_chip_ = nullptr, *symbol_chip_ = nullptr, *changed_chip_ = nullptr;
    std::unique_ptr<SourceChangeWatcher> input_watch_;
    std::vector<std::filesystem::path> watched_files_;
    bool inputs_changed_ = false;
    FunctionDiffView* symbol_view_ = nullptr;
    std::array<QWidget*, 2> step_buttons_{};
    LinkedSectionLayoutView* section_layout_ = nullptr;
    LinkedImportView* imports_ = nullptr;
    LinkedResourceView* resources_ = nullptr;
    LinkedTodoView* todo_ = nullptr;
    LinkedImageView* image_ = nullptr;
    QWidget* headers_page_ = nullptr;
    SetupBanner* rules_banner_ = nullptr;
    QPushButton* todo_draft_ = nullptr;
    bool follows_open_ = false;
    LinkedSymbolModel* browser_model_ = nullptr;
    LinkedSymbolFilter* browser_proxy_ = nullptr;
    QTableView* browser_ = nullptr;
    QLineEdit* browser_query_ = nullptr;
    QComboBox *browser_units_ = nullptr, *browser_state_ = nullptr, *browser_kind_ = nullptr;
    QCheckBox* browser_scopes_ = nullptr;
    QLabel* browser_counts_ = nullptr;
    QLabel* row_position_ = nullptr;
    QPlainTextEdit* browser_details_ = nullptr;
    QPushButton *browser_compare_ = nullptr, *browser_show_ = nullptr;
    QAction* browser_compare_action_ = nullptr;
    QTimer *browser_filter_timer_ = nullptr, *browser_preview_timer_ = nullptr;
    QString browser_unit_choice_;
};
} // namespace diffzilla::gui
