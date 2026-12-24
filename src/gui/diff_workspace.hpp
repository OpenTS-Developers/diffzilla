#pragma once
#include "diff_chrome.hpp"
#include "project_context.hpp"
#include <QJsonObject>
#include <array>
#include <atomic>
#include <optional>
#include <utility>
namespace diffzilla::testing::compare { struct WorkerProbe; }
class QTreeView;
class QLineEdit;
class QComboBox;
class QCheckBox;
class QStackedWidget;
class QToolButton;
class QTabBar;
class QTableView;
class QSplitter;
namespace diffzilla::gui
{
class ObjectTreeModel;
class ObjectTreeFilter;
class ProjectPage;
class LinkedExePage;
class SymbolPage;
class ObjectPage;
class MainWindow;
class ProjectSummary;
class LatestTaskRunner;
class PairCandidateList;
struct ProjectScoreRow;
struct ImageDiffFrame;
struct ImageReviewBridge;
class DiffWorkspace final : public QMainWindow
{
    Q_OBJECT
  public:
    enum Size
    {
        Project,
        Object,
        Symbol,
        LinkedExe
    };
    enum ProjectTab { SummaryTab, ObjectsTab, MissingTab, NoPairTab, AllSymbolsTab, CoverageTab };
    DiffWorkspace(std::shared_ptr<ProjectContext>, std::function<void(Rva)> follow_mapper_cursor, MainWindow *mapper = nullptr,
                  std::shared_ptr<ImageReviewBridge> = {});
    ~DiffWorkspace() override;
    QSize minimumSizeHint() const override;
    void setVisible(bool visible) override;
    void set_size(Size);
    Size size() const
    {
        return size_;
    }
    void refresh_tree();
    // False when the row cannot be opened now, as while its object is being written.
    bool open_row(std::shared_ptr<const ProjectScoreRow>);
    void open_mapper_selection(const StableId &symbol, const StableId &module);
    void follow_mapper_selection(const StableId &symbol, const StableId &module);
    SymbolPage *symbol_page() const { return symbol_; }
    LinkedExePage *linked_page() const { return linked_; }
    ProjectPage *project_page() const
    {
        return project_;
    }
    std::shared_ptr<const ImageDiffFrame> frame() const;
    // Shows the pair list for a row of your object: Pair with… from any page.
    void review_pair(const QJsonObject &facts);
    PairCandidateList *pair_list() const { return pair_list_; }

  protected:
    bool event(QEvent *) override;
    bool eventFilter(QObject*, QEvent*) override;
    void showEvent(QShowEvent *) override;
    void closeEvent(QCloseEvent *) override;

  private:
    std::shared_ptr<ProjectContext> context_;
    QPointer<MainWindow> mapper_;
    std::function<void(Rva)> follow_mapper_cursor_, navigate_;
    std::shared_ptr<ImageReviewBridge> review_bridge_;
    Breadcrumb *breadcrumb_;
    PillRow *pills_;
    QTreeView *tree_;
    ObjectTreeModel *model_;
    ObjectTreeFilter *filter_;
    QStackedWidget *pages_;
    QSplitter *splitter_;
    ProjectPage *project_;
    LinkedExePage *linked_;
    SymbolPage *symbol_;
    ObjectPage *object_;
    QWidget *project_container_;
    QWidget *project_notices_;
    QPointer<QWidget> project_banner_, project_progress_;
    void install_project_notices();
    void start_current_page();
    // No Project comparison starts while the Linked exe page is in front or still comparing.
    void update_project_hold();
    QTabBar *project_tabs_;
    QStackedWidget *project_tables_;
    ProjectSummary *summary_;
    bool summary_pending_ = false;
    // The Project tabs' tables show an older frame and fill when the Project page comes to the front.
    bool tabs_behind_ = false;
    void queue_summary();
    std::array<QTableView *, 3> tables_{};
    void refresh_tabs();
    void reset_pages();
    void update_object_frame();
    void follow_library_member(const ImageDiffFrame& frame);
    bool show_open_diff(const QJsonObject& facts);
    // While the open function's object is missing, the Symbol page offers the object that has the function now.
    void offer_function_elsewhere(bool missing);
    // Opens a row of a table. A row of a missing or unreadable object opens only the diff that is on the page
    // already; for any other a notice says why it cannot be opened.
    bool open_facts(std::shared_ptr<const ImageDiffFrame> frame, const QJsonObject& facts);
    QString unread_row_text_;
    void update_selection();
    std::shared_ptr<const ImageDiffFrame> display_frame(const QString&, const QString&) const;
    std::shared_ptr<const ImageDiffFrame> current_object_frame() const;
    void update_pills();
    void update_score_availability();
    void update_project_notices();
    void update_decision_warnings();
    void update_object_review_actions();
    void update_edit_actions();
    void restore_workspace_state();
    void save_workspace_state();
    QString workspace_settings_key() const;
    QString project_root_, objects_root_;
    bool reset_pending_ = false, symbol_gone_ = false;
    // The pair list shows in place of the Symbol page: for a symbol that lost its pair (Gone) or one the user
    // chose to pair (Chosen). Cancel returns to pair_return_.
    enum class Pairing { None, Gone, Chosen };
    Pairing pairing_ = Pairing::None;
    Size pair_return_ = Object;
    PairCandidateList *pair_list_ = nullptr;
    QPushButton *gone_back_ = nullptr;
    // After a pair is recorded, the list stays on the page, turned off, until the Symbol page shows the pair's
    // comparison, so the page is never empty in between.
    bool pair_handoff_ = false;
    std::uint64_t pair_handoff_request_ = 0;
    void end_pair_handoff();
    bool showing_pair_page() const { return symbol_gone_ || pairing_ == Pairing::Chosen || pair_handoff_; }
    // Shows the pair list for facts, a row of frame in the object at path and member. original_side says the
    // original symbol is to be paired, not your definition.
    void start_pairing(std::shared_ptr<const ImageDiffFrame>, const QJsonObject &facts, const QString &path,
                       const QString &member, bool original_side, Pairing);
    // Pair with… for a row of a comparison on screen; false when the row is in none of them.
    bool choose_pair(const QJsonObject &facts, bool original_side);
    void stop_pairing();
    void cancel_pairing();
    void finish_pairing(const QJsonObject &rebuilt, const QJsonObject &original);
    // Pair and rename original: the original symbol takes the name of your definition in the mapping.
    void finish_renaming(const QJsonObject &rebuilt, const QJsonObject &original);
    // After a pair or rename is on its way: the definition opens and is compared with the original symbol.
    void hand_off_pair(const std::shared_ptr<const ImageDiffFrame> &captured, const QJsonObject &rebuilt,
                       const QJsonObject &original, const QString &waiting);
    // The rename the user chose once although objects that use the old name were not compared; a second choice of
    // the same rows applies it while the warning is on screen.
    struct RenameConfirmation
    {
        QJsonObject rebuilt, original;
        QString warning;
    };
    std::optional<RenameConfirmation> rename_confirmation_;
    // Each rename check has a number; the list closing, filling again or another row makes the running one stale.
    std::uint64_t rename_request_ = 0, rename_pending_ = 0;
    void forget_rename_check();
    bool rename_current(std::uint64_t request, const std::shared_ptr<const ImageDiffFrame> &captured,
                        const QJsonObject &subject) const;
    QWidget *gone_page_;
    std::unique_ptr<CompareActionList> gone_chrome_;
    QLabel *gone_, *decisions_;
    SetupBanner *unreadable_notice_ = nullptr;
    QLabel *object_gone_, *tree_reason_, *row_notice_;
    SetupBanner* review_notice_ = nullptr;
    QPushButton* repeat_review_ = nullptr;
    QString review_path_, review_member_, review_message_, review_row_text_;
    void update_review_notice();
    void clear_review_notice();
    SetupBanner* build_notice_ = nullptr;
    QString failed_build_message_, failed_build_scores_;
    std::shared_ptr<const ImageDiffFrame> before_build_;
    void update_build_notice();
    bool pills_queued_ = false;
    int layout_minimum_width_ = 0;
    QList<StatusChip*> status_chips_;
    std::weak_ptr<const ImageDiffFrame> warnings_frame_;
    DiffConfiguration warnings_configuration_;
    Size warnings_size_ = Project;
    QString warnings_object_, warnings_member_;
    std::shared_ptr<const ImageDiffFrame> tree_frame_, object_frame_;
    struct RowAction
    {
        QString action;
        QJsonObject facts;
        std::uint64_t generation;
    };
    std::optional<RowAction> row_action_;
    void run_row_action(QString, QJsonObject);
    void row_presented(QJsonObject, QString);
    struct ObjectNamesReview;
    void apply_object_names();
    bool showing_object_names_review(const ObjectNamesReview&) const;
    QString object_names_review_problem(const ObjectNamesReview&) const;
    void reject_object_names_review(const ObjectNamesReview&, const QString&);
    std::uint64_t object_names_request_ = 0;
    void queue_pills();
    void update_tree_action();
    friend struct diffzilla::testing::compare::WorkerProbe;
    struct ModuleReviewRequest;
    void create_object_module(QString, QString, bool preview_only = false, QString symbol = {});
    void plan_object_module(QString, QString, QString, std::shared_ptr<const ImageDiffFrame>,
                            std::shared_ptr<const ModuleReviewRequest> = {}, bool prepared = false);
    bool can_open_module_review() const;
    QString module_review_problem(const ModuleReviewRequest&) const;
    void defer_module_review(std::shared_ptr<const ModuleReviewRequest>, std::function<void()>);
    void continue_module_review(std::shared_ptr<const ModuleReviewRequest>, std::function<void()>);
    std::function<bool()> admit_module_review_work(bool preparing_inputs);
    void revoke_module_review_launch();
    void cancel_module_review();
    QString module_preview_key_;
    // The comparison the tree action's count was made for: a refresh with the same mapping can still change it.
    std::weak_ptr<const ImageDiffFrame> module_preview_frame_;
    std::unique_ptr<LatestTaskRunner> module_runner_;
    std::uint64_t module_request_ = 0;
    // The full review a button asked for runs apart from the tree's count, so choosing another object does not drop
    // it. The notice says which review is being prepared until it opens.
    std::unique_ptr<LatestTaskRunner> review_runner_;
    std::uint64_t review_request_ = 0;
    QPushButton* open_module_review_ = nullptr;
    std::function<void()> pending_module_review_;
    std::shared_ptr<std::atomic_bool> module_review_launch_;
    std::function<void(bool, bool)> observe_module_review_work_;
    QString preparing_review_;
    void end_preparing_review();
    void configure_actions();
    void clear_selection(bool keep_review = false);
    QString mapping_edit_problem(const std::shared_ptr<const ImageDiffFrame>&) const;
    // Why Pair with… (own false) or Not in the original (own true) cannot change this row now, or nothing.
    QString no_pair_problem(const QJsonObject&, bool own) const;
    // Turns the No pair row buttons and menu actions off, with the reason as tooltip, while they cannot act.
    void update_no_pair_actions();
    std::array<QPointer<QPushButton>, 2> no_pair_buttons_;
    void show_edit_refusal(const QString&);
    QString edit_refusal_;
    void choose_input(QString, bool);
    QString pending_input_;
    QString direct_object_path_;
    bool direct_object_archive_ = false;
    void show_mapper();
    QPointer<QWidget> mapper_target_;
    QHash<QString, QAction *> shared_actions_;
    QString object_path_, object_member_, object_member_name_, symbol_context_;
    void open_object(QString, QString = {});
    QJsonObject selected_;
    QAction *tree_action_, *find_action_;
    QAction *refresh_open_object_only_;
    QAction *tree_show_mapper_ = nullptr, *tree_create_module_ = nullptr;
    CompareActionList *active_ = nullptr;
    std::array<QToolButton *, 4> sizes_{};
    std::array<bool, 4> tree_visible_{true, true, false, true};
    std::array<QByteArray, 4> dock_states_{};
    QString restored_project_;
    Size size_ = Project;
};
} // namespace diffzilla::gui
