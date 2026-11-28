#pragma once

#include "listing_models.hpp"
#include "symbol_catalog.hpp"
#include "project_context.hpp"
#include "image_review_scope.hpp"
#include "latest_task_runner.hpp"

#include <QAbstractTableModel>
#include <QPoint>
#include <QPointer>

class QCheckBox;
class QAction;
class QDockWidget;
class QStackedWidget;
class QCloseEvent;
class QComboBox;
class QLabel;
class QLayout;
class QLineEdit;
class QPlainTextEdit;
class QProgressBar;
class QPushButton;
class QTableView;
class QTreeView;
class QTabWidget;
class QTextBrowser;
class QTimer;
class QToolButton;

namespace diffzilla::gui {

class ListingScroll;
struct MatchOutcome;
} // namespace diffzilla::gui
namespace diffzilla::diff { struct UnitOverview; struct OriginalSelection; }
namespace diffzilla::gui {
class CursorStatus;
class ReferenceBrowser;
class CandidateBrowser;
class ExportBrowser;
class ContributionInspector;
class SymbolInspector;
class ComboBox;
class SetupBanner;
class DiffWorkspace;

class MainWindow final : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;
    Session& session() noexcept { return session_; }
    std::shared_ptr<ProjectContext> project_context() const noexcept { return project_context_; }
    DiffWorkspace* comparison_workspace() const noexcept;
    void open_project(const QString& path, const QString& image = {});
    void navigate(Rva address, bool remember = true);
    void activate_reference(const StableId& id, Rva source);
    void activate_symbol(const StableId& id, Rva address);
    void activate_contribution(const StableId& id, Rva address);
    void show_references(ReferenceSubject subject, ReferenceMatch match = ReferenceMatch::Bound);
    // Opens two original-image definitions side by side; asks for the other one when empty.
    void compare_original_pair(const StableId& symbol, QString other = {});
    // An original address range against a definition or another range.
    void compare_original_range(Rva start, std::uint32_t size, QString other = {});
signals:
    void match_scores_activity(const QString &message, bool failed);
protected:
    void changeEvent(QEvent* event) override;
    void closeEvent(QCloseEvent* event) override;
    bool eventFilter(QObject* watched, QEvent* event) override;
private:
    friend class DiffWorkspace;
    void reveal_mapper();
    void navigate_from_comparison(Rva);
    bool close_comparison(DiffWorkspace&);
    void request_quit(QWidget&);
    bool finish_shutdown(QWidget&, bool closing);
    void resume_shutdown();
    void replace_project(std::function<void()> start);
    void open_original_pair(const diff::OriginalSelection& target, QString other);
    void make_ui();
    void refresh_info();
    void refresh_external_notice();
    void reload_project();
    void save_project();
    void refresh_actions();
    void refresh_check_activity();
    void refresh_page();
    void refresh_listing_status();
    void refresh_cursor_status();
    void refresh_reference();
    void request_reference();
    void refresh_preview();
    void close_target_picker();
    void refresh_legend();
    void select_row();
    void follow_selected();
    void choose_project();
    void choose_new_project();
    void choose_module();
    // A dialog's Module row: the choice, and a New module… button that opens New module and chooses the module it makes.
    QLayout* module_row(ComboBox& modules, QWidget& dialog, const char* button_name);
    void choose_contribution();
    void define_function();
    void define_data();
    struct ImageDefinitionHint {
        QPointer<ImageReviewScope> scope;
        QString name;
        StableId module;
        SymbolBinding binding = SymbolBinding::External;
    };
    bool image_review_current(const ImageReviewScope*) const;
    void review_image_function(Rva, QString, StableId, SymbolBinding, ImageReviewScope*);
    void open_definition(Rva start, std::uint64_t end, SectionKind storage, SymbolKind kind, const QString& note,
                         std::optional<FunctionProposal> proposal = {}, std::optional<ImageDefinitionHint> hint = {});
    void decode_at_cursor(bool decode);
    void scan_module();
    void scan_selection();
    void decide_inspected(ReferenceState state);
    const ViewRow* cursor_row() const;
    void refresh_modules();
    void choose_library_module();
    void refresh_gaps();
    StableId selected_module() const;
    void choose_image();
    void go_to();
    void choose_export();
    void show_folds();
    void show_replicated_groups();
    void show_diff();
    DiffWorkspace& diff_workspace();
    void show_diff_workspace();
    void show_image_diff();
    void show_linked_diff();
    void choose_project_export();
    void navigate_history(bool forward);
    void persist_settings();
    bool resolve_dirty(std::function<void()> continuation, QWidget* prompt_parent = nullptr);
    StableId module_id() const;
    struct NavigationEntry {
        Rva address;
        StableId symbol_id, reference_id, contribution_id;
        bool operator==(const NavigationEntry&) const = default;
    };
    void navigate_entry(NavigationEntry entry, bool remember);
    void inspect_explicit_reference(const StableId& id);
    void show_focused_references();
    std::optional<ReferenceSubject> reference_subject(QTableView* view) const;
    void install_reference_menu(QTableView* view);
    void show_reference_tab();

    void query_catalog(std::size_t offset = 0);
    void refresh_catalog();
    void refresh_catalog_scores();
    // Loads the next rows of the symbol list when the reader nears its end.
    void fetch_more_symbols();
    void refresh_diagnostics();
    // Runs the saved-project native report against the saved rebuilt root and
    // shows each symbol's worst score in the Symbols Match column.
    enum class MatchRefresh { Automatic, Manual };
    bool automatic_match_refresh_allowed() const;
    void refresh_match_scores(MatchRefresh source = MatchRefresh::Manual);
    void load_match_scores();
    void clear_match_scores();
    void apply_match_outcome(std::shared_ptr<MatchOutcome> outcome, std::uint64_t generation, QString status);
    std::unique_ptr<LatestTaskRunner> match_runner_;
    std::shared_ptr<const MatchScores> match_scores_;
    std::shared_ptr<const ReportSymbolScores> match_scores_by_name_;
    void show_match_status(const QString &message, bool running = false, bool failed = false,
                           bool settings_hint = false);
    QString match_activity_;
    bool match_activity_failed_ = false;
    // Per module ID: units fully matched / units, symbols fully matched / symbols.
    std::shared_ptr<const QHash<QString, std::array<std::size_t, 4>>> module_progress_;
    std::shared_ptr<const std::string> match_report_;
    std::uint64_t match_request_ = 0, match_generation_ = 0;
    // The shown scores came from a saved report that another build of the tool made.
    bool match_other_build_ = false;
    QLabel* match_status_ = nullptr;
    QPushButton *match_settings_ = nullptr;
    QAction* refresh_match_ = nullptr;
    QAction* import_names_list_ = nullptr;
    // Refreshes scores shortly after a mapping edit, once scores are shown. Each
    // refresh compares only the units the edits touched (the unit cache), and a
    // newer edit cancels the running one without losing its finished units.
    QAction* follow_match_ = nullptr;
    QTimer* follow_match_timer_ = nullptr;
    std::optional<MatchRefresh> match_waiting_for_compile_, match_waiting_for_focus_;
    bool match_capture_pending_ = false, match_suspended_ = false;
    // Units overview of the last match report: sortable per-unit progress.
    void refresh_units();
    void export_match_report();
    std::shared_ptr<const std::vector<diff::UnitOverview>> unit_overview_;
    std::optional<double> match_total_;
    QDockWidget* units_dock_ = nullptr;
    QTableView* units_view_ = nullptr;
    QLabel* units_totals_ = nullptr;
    QPushButton* export_units_report_ = nullptr;
    QCheckBox *ownerless_filter_ = nullptr, *function_filter_ = nullptr;
    std::size_t catalog_requested_offset_ = 0, catalog_total_ = 0, catalog_restore_rows_ = 0;
    int catalog_restore_scroll_ = 0;
    SetupBanner* image_banner_ = nullptr;
    SetupBanner* first_steps_ = nullptr;
    QSet<QString> expanded_diagnostics_;
    QLabel* catalog_status_ = nullptr;
    QPointer<DiffWorkspace> diff_workspace_;
    std::shared_ptr<ProjectContext> project_context_;
    Session& session_;
    ReferenceBrowser* reference_browser_ = nullptr;
    CandidateBrowser* candidate_browser_ = nullptr;
    ExportBrowser* export_browser_ = nullptr;
    ContributionInspector* contribution_inspector_ = nullptr;
    SymbolInspector* symbol_inspector_ = nullptr;
    QWidget* symbol_scroll_ = nullptr;
    QTabWidget* inspector_tabs_ = nullptr;
    bool inspector_visible_ = false;
    std::uint64_t reference_rendered_request_ = 0;
    bool reference_rendered_raw_ = false;
    QDockWidget* references_dock_ = nullptr;
    QDockWidget* candidates_dock_ = nullptr;
    QDockWidget* export_dock_ = nullptr;
    ListingScroll* listing_scroll_ = nullptr;
    ListingModel* listing_model_ = nullptr;
    CatalogModel* search_model_ = nullptr;
    CatalogModel* target_model_ = nullptr;
    QTableView* listing_view_ = nullptr;
    QTableView* search_view_ = nullptr;
    QTableView* target_view_ = nullptr;
    QTableView* diagnostics_view_ = nullptr;
    bool check_was_pending_ = false;
    bool check_opened_diagnostics_ = false;
    QTreeView* modules_view_ = nullptr;
    QSet<QString> collapsed_module_folders_;
    QTableView* gaps_view_ = nullptr;
    QDockWidget* modules_dock_ = nullptr;
    QDockWidget* gaps_dock_ = nullptr;
    QPushButton *create_module_ = nullptr, *rename_module_ = nullptr, *delete_module_ = nullptr, *library_module_ = nullptr;
    QPushButton *next_gap_ = nullptr, *next_conflict_ = nullptr;
    QCheckBox* gaps_show_fill_ = nullptr;
    QLabel* gaps_hidden_fill_ = nullptr;
    ComboBox* module_ = nullptr;
    ComboBox* references_ = nullptr;
    QLineEdit* search_ = nullptr;
    QLineEdit* target_search_ = nullptr;
    QPlainTextEdit* details_ = nullptr;
    QPlainTextEdit* messages_ = nullptr;
    QTextBrowser* reference_summary_ = nullptr;
    QWidget* target_picker_ = nullptr;
    QWidget* technical_details_ = nullptr;
    QToolButton* technical_toggle_ = nullptr;
    QPushButton* change_target_ = nullptr;
    QPushButton *accept_reference_ = nullptr, *reject_reference_ = nullptr;
    QPushButton *delete_reference_ = nullptr;
    QPushButton* back_source_ = nullptr;
    QStackedWidget* workspace_ = nullptr;
    QLabel* project_status_ = nullptr;
    SetupBanner* external_notice_ = nullptr;
    QPushButton* reload_button_ = nullptr;
    QPushButton* settings_problems_button_ = nullptr;
    QString all_settings_problems_;
    QAction* reload_ = nullptr;
    std::uint64_t displayed_generation_ = 0;
    QLabel* legend_ = nullptr;
    QDockWidget* diagnostics_dock_ = nullptr;
    QDockWidget* messages_dock_ = nullptr;
    QAction* raw_names_ = nullptr;
    QAction* references_action_ = nullptr;
    QTextBrowser* reference_text_ = nullptr;
    QLabel* preview_text_ = nullptr;
    QLabel* target_matches_ = nullptr;
    CursorStatus* cursor_status_ = nullptr;
    QLabel* page_status_ = nullptr;
    QToolButton* pick_ = nullptr;
    QPushButton* apply_ = nullptr;
    QProgressBar* progress_ = nullptr;
    QAction* show_bytes_ = nullptr;
    struct ListingColumnToggle { QAction* action; int column; const char* key; };
    std::vector<ListingColumnToggle> listing_columns_;
    QLabel* check_activity_ = nullptr;
    QPushButton* cancel_check_ = nullptr;
    QLabel* export_activity_ = nullptr;
    QPushButton* cancel_export_ = nullptr;
    QAction *new_ = nullptr, *open_ = nullptr, *attach_ = nullptr, *save_ = nullptr, *undo_ = nullptr, *redo_ = nullptr;
    QAction* seed_ = nullptr;
    QAction* folds_ = nullptr;
    QAction* replicated_ = nullptr;
    QPointer<QDialog> replicated_dialog_;
    QAction *create_contribution_ = nullptr, *split_contribution_ = nullptr;
    QAction *merge_contribution_ = nullptr, *delete_contribution_ = nullptr;
    QAction *decode_action_ = nullptr, *define_function_ = nullptr, *define_data_ = nullptr;
    QAction *rename_symbol_ = nullptr, *symbol_size_ = nullptr, *delete_symbol_ = nullptr;
    QAction *scan_module_ = nullptr, *scan_selection_ = nullptr;
    QPointer<QDialog> definition_dialog_;
    std::optional<Rva> pending_definition_;
    std::optional<ImageDefinitionHint> image_definition_;
    std::uint64_t pending_definition_epoch_ = 0;
    std::uint64_t pending_definition_request_ = 0, pending_definition_generation_ = 0;
    QAction *export_ = nullptr, *export_project_ = nullptr, *check_ = nullptr;
    QAction *back_ = nullptr, *forward_ = nullptr;
    QString loaded_root_;
    StableId inspected_reference_;
    Rva address_;
    std::optional<QPoint> listing_click_;
    StableId current_symbol_;
    bool reference_pinned_ = false;
    std::optional<NavigationEntry> pending_navigation_;
    std::vector<NavigationEntry> history_;
    std::size_t history_position_ = 0;
    std::function<void()> after_save_;
    bool mapper_dismissed_ = false;
    bool shutting_down_ = false;
    bool asking_to_save_ = false;
    bool quit_settings_pending_ = false, replace_settings_pending_ = false, quit_retry_queued_ = false;
    struct PendingQuit {
        std::uint64_t epoch;
        QPointer<QWidget> source;
    };
    void retry_shutdown(const PendingQuit&);
    std::optional<PendingQuit> pending_quit_;
    std::optional<std::size_t> pending_catalog_offset_;
    bool catalog_retry_queued_ = false;
};

} // namespace diffzilla::gui
