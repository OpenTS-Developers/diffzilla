#pragma once

#include "project_context.hpp"
#include "diff_chrome.hpp"
#include "latest_task_runner.hpp"
#include "diffzilla/diff_package.hpp"
#include "diffzilla/diff_data_view.hpp"
#include "diffzilla/diff_records.hpp"
#include "listing_models.hpp"
#include <QByteArray>
#include <QJsonObject>
#include <QDateTime>
#include <QMainWindow>
#include <QPointer>
#include <QSet>
#include <QStringList>
#include <array>
#include <filesystem>
#include <optional>
#include <map>
#include <set>
#include <vector>

class QAction;
class QMenuBar;
class QStatusBar;
class QCheckBox;
class QDockWidget;
class QComboBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QPlainTextEdit;
class QPushButton;
class QTabBar;
class QTableView;

namespace diffzilla::diff { struct NameProposalPlan; struct ProjectMaskBinding;class Archive;struct RebuiltInput; }

namespace diffzilla::testing::compare { struct WorkerProbe; }
namespace diffzilla::gui {
class DiffModel;
class FunctionDiffView;
struct FunctionDiffFrame;
struct ObjectScoreTask;
struct ProjectScoreRow;
struct ImageDiffFrame;
class DiffDelegate;
class ArchiveMemberDialog;
class WeakRepairDialog;
class ReplicatedReviewDialog;
class WeakDeclarationDialog;
class OrdinaryRepairDialog;
class WeakRemovalDialog;
class UnitWeakDialog;
class BuildPanel;
class ElidedLabel;
class OptionsWindow;
class SetupBanner;
class ScoreLabel;
class StatusChip;
class MayChangeIndicator;
class SourceChangeWatcher;
class SymbolListDelegate;

} // namespace diffzilla::gui
namespace diffzilla::diff { struct UnitOverview; }
namespace diffzilla::gui {

class SymbolPage;
class SymbolPage final : public QWidget {
    Q_OBJECT
public:
    SymbolPage(std::shared_ptr<ProjectContext> context, std::function<void(Rva)> navigate, QMainWindow& host,
               std::function<void(Rva)> follow_mapper_cursor = {});
    ~SymbolPage() override;
    CompareActionList& action_list() const { return *chrome_; }
    void follow_symbol(const StableId& id, const StableId& module, bool explicitly_selected = false);
    void open_base(const QString& path);
    // Compares this symbol against this rebuilt object.
    void compare_with(const QString& path, const StableId& symbol);
    void compare_project_row(std::shared_ptr<const ProjectScoreRow>);
    // The pair list just paired this row of your object with the original symbol. The function is compared with it
    // at once, before the object's comparison has the pair.
    void set_pending_pair(const QJsonObject& rebuilt, const QString& symbol);
    // The page compares as if it were on screen while another page stands in for it, as the pair list does until
    // the pair's diff is ready.
    void set_reads_while_hidden(bool);
    // Compares the open row again now, while another page stands in for this one: the pair list after a mapping
    // edit broke the row's pair, or made it again.
    void refresh_open_row();
    bool has_comparison() const { return result_ != nullptr; }
    // The banner reports the last build, which failed and concerns the object on the page.
    bool reports_build_failure() const { return build_failure_here() && !build_active_; }
    // "missing" or "unreadable" while the object of the diff on the page is, or empty.
    QString object_problem_label() const;
    // While the objects folder is gone, no comparison runs that could say that the open object is missing.
    void set_objects_folder_problem(const QString& problem);
    // The object that has the function of the diff on the page, when the page's own object is missing. `open` opens
    // it there. Without a path the banner offers nothing.
    void set_function_elsewhere(const QString& path, std::function<void()> open = {});
    void set_application_active(bool);
    void clear_workspace_selection();
    void configure_workspace(bool previous_scores = false);
    // Whether Add to module can act on the facts of the row on screen, and the reason when it cannot.
    void set_module_availability(std::function<std::pair<bool, QString>(const QJsonObject&)> rule);
    // Reads the rule again, after a new comparison or a change on disk.
    void update_add_to_module();
    bool has_displayed_scores() const { return result_ && capture_.input; }
    void set_workspace_object(QString path, QString unit, std::shared_ptr<const diff::Object>);
    // Whether the name fixes for the shown comparison are still being worked out.
    bool names_pending() const;
signals:
    void projectRowPresented(QJsonObject facts, QString problem);
    // The banner began or stopped reporting a failed build.
    void buildReportChanged();
    // Rows of a comparison, or the reason there are none, are on the page.
    void comparisonShown();
    // The name fixes for the shown comparison are known, or could not be worked out.
    void namesPlanned();
    void workspaceInputRequested(QString path,bool archive);
    void directSymbolPresented(QString path, QString name, bool archive);
    void workspaceMemberRequested();
    void addToModuleRequested(QJsonObject facts);
public:
    void open_package(const QString& path);
    void open_type_pdb(const QString& path);
    // Selects the PDB the rebuilt object names (plan P6), as a window override.
    void find_type_pdb();
    void open_archive(const QString& path);
    // Display only. Shares the mapper's raw-name choice and last match scores.
    void share_raw_names(QAction* shared);
    void set_match_scores(std::shared_ptr<const ReportSymbolScores> scores);
    void set_unit_scores(std::shared_ptr<const std::vector<diff::UnitOverview>> units);
    // The mapper's own action, so both windows start the same run and agree whether one can start.
    void share_refresh_scores(QAction* shared);
    // What a run of that action is doing, for a window with no other sign of it. Empty when idle.
    void set_scores_activity(const QString& message, bool failed = false);
    // The banner shows the last failed build's error line for the object on the page.
    bool shows_build_error() const;
protected:
    bool eventFilter(QObject* watched, QEvent* event) override;
    void showEvent(QShowEvent*) override;
private:
    QMainWindow& host_;
    std::unique_ptr<CompareActionList> chrome_;
    QMenuBar* menuBar() const { return host_.menuBar(); }
    QStatusBar* statusBar() const { return host_.statusBar(); }
    friend struct diffzilla::testing::compare::WorkerProbe;
    void fill_symbols();
    void fill_units();
    std::set<StableId> complete_units() const;
    std::set<StableId> shown_complete_units_;
    void open_unit(const QString& id);
    // The sidebar's scores for the open object, once per object and mapping revision.
    void update_object_scores();
    bool automatic_reads_visible() const;
    QString object_score_key(const DiffTargetCapture&) const;
    std::shared_ptr<ObjectScoreTask> object_score_task(const DiffTargetCapture&);
    void before_object_scores(std::function<void()>);
    std::pair<unsigned,unsigned> object_score_work() const;
    DiffPreferences report_preferences(const ProjectReadView&) const;
    const UnitSymbolScores* list_scores(const QString& unit_id) const;
    // What the sidebar says about one of the open object's definitions.
    struct SymbolRowScore {
        std::optional<double> strict;
        QString state, note, tip;
    };
    SymbolRowScore symbol_score(const QString& raw_name, const QString& unit_id) const;
    // The report's unit for the open object, or an empty string if no unit reads this file.
    QString open_unit_id() const;
    // The name of the module the mapping gives this unit, or of the original symbol on screen when the unit is empty.
    QString module_name(QString unit_id = {}) const;
    // The open object's file name, with the library member when there is one.
    QString object_label() const;
    // Drops what is on screen when the selection that replaced it can't be compared.
    void clear_comparison();
    bool showing_another_selection() const;
    void show_rebuilt_only(std::size_t symbol, std::string toolchain);
    // Why a definition only this object has has no partner, in a sentence.
    QString rebuilt_only_reason(const QString& raw_name, const QString& unit_id) const;
    // What the rebuilt object and its PDB look like from outside, to see whether coming back needs a read.
    // Each file has its own stamp, so a PDB that is not there yet does not hide a change to the object.
    using BaseStamp = std::array<std::optional<QByteArray>, 2>;
    BaseStamp base_stamp() const;
    void mark_displayed_symbol();
    void show_row_menu(const QPoint& position);
    void copy_identifiers();
    void report_problem(const QString& message);
    void update_chrome();
    FunctionDiffFrame view_frame() const;
    void update_data_summary();
    QStringList row_lines(int row) const;
    void source_changed();
    void build_active_changed(bool);
    // The window could not read or compare: an error, not merely stale.
    enum class Failure { None, Comparison, ObjectRead, Replicated };
    void show_failure(const QString& reason, Failure kind = Failure::Comparison);
    void show_failure(std::exception_ptr error, Failure kind = Failure::Comparison);
    // The status line, and whether the scores on screen are out of date. The flag says so, never the words.
    void set_status(const QString& text, bool out_of_date, Failure kind = Failure::None, bool working = false);
    void set_working_status(const QString& text);
    // A step on the way, or a message, that changes nothing about the scores on screen: the flag stays as it was.
    void set_status(const QString& text);
    void update_build_context();
    void reload_inputs(bool by_hand = false);
    // The displayed rows as a unified diff on the clipboard.
    void copy_unified_diff();
    void load_package();
    void fill_package_symbols();
    void refresh_package();
    bool package_source() const;
    bool navigation_available() const;
    void load_base(bool prompt_for_member=false);
    void update_type_pdb_label();
    void apply_type_pdb(const QString& path);
    void use_unit_type_pdb();
    void build_types();
    void show_type_hint();
    void choose_archive_member();void load_archive_member(std::size_t);
    void adopt_base(const diff::RebuiltInput&, std::string selector, BaseStamp, const QDateTime& modified);
    void update_member_label();
    void refresh();
    void refresh_data_scope();
    void refresh_project_row(bool changed_outputs = false, bool by_hand = false);
    void install_project_row(std::shared_ptr<const ProjectScoreRow>, bool use_previous_object = false);
    // Shows the open row's last comparison, marked out of date, while it is not current.
    void show_last_comparison(const QString& status, bool out_of_date, bool working);
    struct LastComparisonStatus { QString text; bool out_of_date = true, working = false; };
    std::optional<LastComparisonStatus> last_comparison_status_;
    std::shared_ptr<const ProjectScoreRow> project_row_, project_row_basis_;
    std::weak_ptr<const ProjectScoreRow> displayed_project_row_;
    struct ProjectRowRefresh {
        std::uint64_t comparison_request;
        bool changed_outputs, by_hand;
    };
    std::shared_ptr<const ProjectRowRefresh> row_refresh_;
    bool adopt_project_options_ = false, project_options_pending_ = false;
    // While the open row waits for its object's comparison, the function alone is compared at once and shown,
    // marked provisional, until the row's own comparison replaces it.
    void compare_open_row_directly(bool read_object);
    bool provisional_eligible(const ProjectScoreRow&) const;
    bool pending_pair_matches(const QJsonObject&) const;
    QJsonObject pending_pair_row_;
    QString pending_pair_symbol_;
    bool application_inactive_ = false;
    // A step to another function of the object on screen leaves the last diff in the view, marked out of date, until
    // the new one replaces it. Anything that ends the step without new rows empties the view.
    bool held_rows_ = false;
    bool reads_while_hidden_ = false;
    void drop_held_rows();
    void set_waiting_status(const QString& what);
    std::unique_ptr<LatestTaskRunner> provisional_runner_;
    std::uint64_t provisional_request_ = 0;
    bool provisional_shown_ = false;
    // When the comparison on the page was made, for "shown: result from" while a new one runs.
    QTime compared_at_;
    // The list row last brought into view for the shown symbol.
    QString list_scrolled_to_;
    // Rename, pair and apply names: they need only a current comparison of the mapping, not the object's other rows.
    bool mapping_editable() const;
    void remember_preferences();
    void remember_pair();
    // Chooses which mapped symbol a rebuilt definition is, like objdiff's Map symbol, and remembers the pair.
    void pair_definition();
    void mask_bytes();
    void manage_masks();
    void edit_mask(DiffMask initial);
    void show_row();
    void update_data_view();
    void install_comparison_rows();
    void update_comparison_status();
    const diff::Line* original_row() const;
    std::optional<Rva> original_rva(std::uint64_t va) const;
    std::optional<Rva> operand_target(const diff::Line&, std::span<const diff::Reference* const> fields);
    std::weak_ptr<const PeImage> relocation_image_;
    std::vector<std::uint32_t> highlow_fields_;
    void visit_row();
    void visit_operand();
    void follow_row();
    const diff::Reference* current_field() const;
    void copy_field(bool address);
    void choose_field(int row, int column, const diff::Token* token);
    void next_difference(bool forward);
    // unmatched_only skips every symbol that scores 100%.
    void step_symbol(bool forward, bool unmatched_only = false);
    // Rows the difference buttons stop at, ascending.
    void update_name_fix();
    void update_name_fix_room();
    void release_name_fix_room();
    bool function_has_name_fix() const;
    std::vector<std::size_t> selected_names() const;
    // The original and object the suggestion's line is saved for, the object of the rows on screen, and the result
    // and names last checked for a suggestion.
    std::string name_fix_room_for_;
    QString name_fix_object_;
    const void* name_fix_checked_result_ = nullptr;
    const void* name_fix_checked_names_ = nullptr;
    void apply_names(bool selected_only = false);
    std::shared_ptr<const diff::NameProposalPlan> name_proposals_;
    QAction *apply_names_ = nullptr, *copy_mapping_name_ = nullptr;
    QAction *apply_names_row_ = nullptr, *mark_unit_done_ = nullptr, *row_separator_ = nullptr;
    // Around Mark relocation as weak and not weak in the row menu.
    QAction *weak_separator_ = nullptr, *weak_end_separator_ = nullptr;
    void rename_symbol();
    void accept_reference();
    void add_missing_references();
    void rebind_reference();
    void show_unit_weak();
    void show_weak_decisions();
    void review_weak_declaration(StableId declaration={},std::optional<std::uint32_t> raw_primary={});
    QString weak_declaration_stamp() const;
    std::pair<StableId,bool> weak_decision_selection() const;
    QString weak_decisions_stamp() const;
    void refresh_unit_weak();
    QString unit_weak_stamp() const;
    void repair_weak_reference();
    bool weak_repair_available() const;
    void review_ordinary_reference();
    void review_replicated_group();
    bool ordinary_repair_available() const;
    std::vector<const diff::Reference*> ordinary_repair_fields() const;
    bool current() const;
    bool editable() const;
    void actions();
    std::vector<const diff::Reference*> row_references() const;
    diff::CompareOptions options() const;

    std::shared_ptr<ProjectContext> context_;
    Session& session_;
    std::function<void(Rva)> navigate_, follow_mapper_cursor_;
    std::unique_ptr<LatestTaskRunner> runner_;
    std::unique_ptr<LatestTaskRunner> base_runner_, package_runner_, catalog_runner_, object_score_runner_, name_runner_;
    bool previous_workspace_scores_ = false;
    std::shared_ptr<ObjectScoreTask> scores_task_;
    QString scores_task_key_;
    std::map<QString,std::shared_ptr<ObjectScoreTask>> scores_tasks_;
    std::uint64_t scores_generation_=UINT64_MAX,scores_base_request_=UINT64_MAX;
    std::stop_source scores_stop_;
    FunctionDiffView* view_ = nullptr;
    std::shared_ptr<const diff::Package> package_, displayed_package_;
    std::shared_ptr<const diff::Object> base_;
    std::shared_ptr<const diff::Archive> archive_;std::optional<std::size_t> archive_member_;
    std::string member_selector_;bool base_is_archive_=false,pending_member_prompt_=false,deferred_archive_refresh_=false;
    QPointer<ArchiveMemberDialog> member_dialog_;
    QPointer<WeakRepairDialog> weak_dialog_;
    QPointer<ReplicatedReviewDialog> replicated_dialog_;
    QPointer<OrdinaryRepairDialog> ordinary_dialog_;
    QPointer<UnitWeakDialog> unit_weak_dialog_;
    QPointer<WeakRemovalDialog> weak_removal_dialog_;
    QPointer<WeakDeclarationDialog> declaration_dialog_;
    QString weak_declaration_stamp_;
    bool weak_declaration_loading_=false;
    QString weak_removal_stamp_,weak_decision_query_;
    StableId weak_decision_unit_id_;
    bool weak_decision_loading_=false;
    QString weak_unit_stamp_,weak_unit_query_;
    StableId weak_unit_id_;
    int weak_unit_source_=-1;
    QWidget* member_controls_=nullptr;QPushButton* member_button_=nullptr;QLabel* member_label_=nullptr;
    std::shared_ptr<const diff::Result> result_;
    std::shared_ptr<const diff::DataRecordComparison> record_comparison_;
    bool record_selected_ = false, displayed_full_allocation_ = false;
    std::shared_ptr<const diff::ProjectMaskBinding> mask_binding_;
    std::shared_ptr<const diff::SymbolInput> base_input_;
    QAction* copy_unified_ = nullptr;
    DiffTargetCapture capture_, object_score_capture_;
    StableId selector_, module_;
    StableId comparison_unit_;
    bool unit_is_id_ = false;
    bool reads_suspended_ = false, refresh_on_focus_ = false, remember_pair_after_compare_ = false;
    std::filesystem::path blocked_writer_;
    QAction* pair_definition_ = nullptr;
    QAction* add_to_module_ = nullptr;
    std::function<std::pair<bool, QString>(const QJsonObject&)> module_availability_;
    // The facts of the project row on screen while this page compares the applied mapping, else empty.
    QJsonObject add_to_module_facts() const;
    bool build_active_ = false;
    bool output_reader_draining_ = false;
    BuildPanel* build_panel_ = nullptr;
    std::string build_unit_id_, build_unit_object_, build_unit_name_, build_unit_selection_, build_unit_scope_;
    std::uint64_t build_unit_generation_ = 0;
    std::uint64_t workspace_object_request_=0;
    // The object open in the workspace, the build object when no symbol gives one.
    // Read again whenever the mapping generation changes or a read found the mapping busy.
    StableId workspace_unit_id_;
    QString workspace_unit_path_;
    std::optional<ComparisonUnit> workspace_unit_;
    std::uint64_t workspace_unit_generation_ = UINT64_MAX, workspace_unit_asked_ = UINT64_MAX;
    Session::BuildUnitChannel workspace_unit_channel_ = std::make_shared<std::atomic_uint64_t>(0);
    StableId mapping_selector_, mapping_module_, package_selector_;
    bool mapping_selector_is_id_ = false, package_mode_ = false, package_loading_ = false;
    QString package_path_;
    std::uint64_t base_request_ = 0, package_request_ = 0, catalog_request_ = 0;
    QString root_, path_,base_problem_,comparison_status_;
    Failure failure_ = Failure::None, base_failure_ = Failure::None;
    bool failure_shown_ = false;
    QString pdb_path_, captured_pdb_path_;
    bool pdb_failed_=false;
    bool pdb_override_ = false, pdb_default_refresh_ = false;
    QWidget* pdb_controls_=nullptr;
    QPushButton *pdb_choose_ = nullptr, *pdb_clear_ = nullptr, *pdb_default_ = nullptr, *pdb_find_ = nullptr;
    QLabel* pdb_label_=nullptr;
    // A published isolated type object; its type for the displayed rebuilt
    // symbol is shown as a hint and never enters the comparison.
    std::filesystem::path type_object_;
    QLabel* type_hint_ = nullptr;
    std::uint64_t request_ = 0, displayed_request_ = 0;
    std::optional<std::size_t> base_symbol_, displayed_base_symbol_;
    // The chosen symbol of your object while the object is read again: its name, and which of the symbols with that name it is.
    struct RereadChoice { std::string name; std::size_t occurrence = 0; };
    std::optional<RereadChoice> reread_choice_;
    // What the last object scores were read from, so a comparison only trusts their links for that.
    std::shared_ptr<const diff::Object> object_scores_base_;
    std::uint64_t object_scores_generation_ = 0;
    bool filling_ = false, loading_ = false, selector_is_id_ = false, explicit_base_ = false, have_preferences_ = false;
    DiffConfiguration preferences_configuration_;

    QLabel* view_status_ = nullptr;
    QLabel* record_scope_status_ = nullptr;
    QAction* build_now_=nullptr;
    QAction* build_everything_=nullptr;
    QWidget* package_controls_ = nullptr;
    QWidget* mapping_unit_controls_ = nullptr;
    QLineEdit* unit_filter_ = nullptr;
    QComboBox* package_unit_ = nullptr;
    QListWidget* package_symbols_ = nullptr;
    QLabel* package_matches_ = nullptr;
    QLineEdit *package_file_ = nullptr, *package_filter_ = nullptr;
    QAction* sort_by_match_ = nullptr;
    std::unique_ptr<SourceChangeWatcher> object_watch_;
    std::filesystem::path object_watch_directory_;
    bool object_changed_ = false;
    void watch_object();
    QDateTime base_built_, match_scores_time_;
    std::uint64_t match_scores_generation_ = 0;
    std::shared_ptr<const diff::Object> match_scores_base_;
    BaseStamp base_stamp_;
    QString base_built_path_, compared_score_, score_change_;
    std::string compared_symbol_;
    bool base_rebuilt_ = false, build_failed_ = false, build_finished_ = false, object_unchanged_ = false;
    // Why the object of the open row cannot be compared now. The rows on the page are an earlier comparison then.
    QString object_problem_;
    bool object_missing_ = false, build_reported_ = false;
    QString folder_problem_, elsewhere_path_;
    std::function<void()> open_elsewhere_;
    QPushButton* banner_elsewhere_ = nullptr;
    // The mapping no longer has the open row's original symbol, or its object is gone and another one has it.
    QString object_note() const;
    void show_object_problem(const QString& problem, bool missing);
    QListWidget* symbols_ = nullptr;
    QTabBar* sidebar_tabs_ = nullptr;
    QListWidget* units_list_ = nullptr;
    QLineEdit *filter_ = nullptr, *target_ = nullptr, *file_ = nullptr;
    QLabel *status_ = nullptr, *statistics_ = nullptr;
    QPlainTextEdit* explain_ = nullptr;
    QAction *follow_ = nullptr, *follow_rows_ = nullptr;
    QCheckBox* ignore_masks_ = nullptr;
    QComboBox* padding_policy_=nullptr;
    QCheckBox* show_padding_=nullptr;
    QDockWidget* details_dock_=nullptr;
    QAction* copy_field_name_=nullptr;
    QAction* copy_field_address_=nullptr;
    QAction *copy_bytes_ = nullptr, *copy_address_ = nullptr, *open_source_ = nullptr;
    // The failed build's first error line, on the banner with a button to open its file.
    QString build_error_text_;
    std::optional<std::filesystem::path> build_error_file_;
    std::uint32_t build_error_line_ = 0;
    // The text is a compiler or linker error line, not the panel's status.
    bool build_error_found_ = false;
    // The stable ID of the unit the failed build's command built; none after the project-wide command, which concerns
    // every object.
    std::optional<std::string> build_failure_unit_;
    QPushButton *banner_open_error_ = nullptr, *banner_copy_log_ = nullptr;
    void open_source();
    void open_build_error();
    // The last build failed and concerns the object on the page.
    bool build_failure_here() const;
    QCheckBox *names_ = nullptr, *addends_ = nullptr, *storage_ = nullptr, *types_ = nullptr, *externs_ = nullptr, *addresses_ = nullptr, *values_ = nullptr;
    QAction* unit_weak_button_=nullptr;
    QAction* weak_decisions_button_=nullptr;
    QAction* weak_declaration_button_=nullptr;
    QPushButton* masks_ = nullptr;
    QAction *mask_ = nullptr, *weak_repair_ = nullptr, *ordinary_repair_ = nullptr, *replicated_review_ = nullptr;
    QPushButton* banner_replicated_ = nullptr;
    QAction *visit_ = nullptr, *visit_operand_ = nullptr, *rename_ = nullptr, *accept_ = nullptr, *rebind_ = nullptr, *save_ = nullptr;
    QAction* add_missing_ = nullptr;
    QPushButton *preferences_ = nullptr, *pair_ = nullptr;
    QAction *undo_ = nullptr, *redo_ = nullptr, *copy_row_ = nullptr, *copy_id_ = nullptr, *details_action_ = nullptr, *raw_names_ = nullptr;
    OptionsWindow* options_ = nullptr;
    SetupBanner* banner_ = nullptr;
    QPushButton *banner_object_ = nullptr, *banner_library_ = nullptr, *banner_member_ = nullptr, *banner_unit_ = nullptr;
    QPushButton* banner_output_ = nullptr;
    QPushButton *banner_settings_ = nullptr;
    bool settings_hint_ = false;
    QString unit_open_problem_;
    QWidget* details_ = nullptr;
    // What the last rebuild of your object did to the score: "(was 64%)" or "unchanged by the build".
    ElidedLabel* status_summary_ = nullptr;
    QLabel* row_position_ = nullptr;
    // States of this window, in the status bar.
    QLabel *build_chip_ = nullptr, *unsaved_chip_ = nullptr, *criteria_chip_ = nullptr, *masks_chip_ = nullptr;
    bool status_out_of_date_ = false, base_problem_out_of_date_ = false, status_working_ = false;
    QString comparison_summary_, view_note_;
    std::shared_ptr<const ReportSymbolScores> match_scores_;
    std::shared_ptr<const UnitSymbolScores> object_scores_;
    QString object_scores_key_, object_scores_result_key_, opened_unit_;
    // The object's scores for the symbol list, worked out from one comparison of one object. Stepping to another
    // symbol of the same object in the same comparison uses them again instead of working them out once more.
    struct RowScoresMemo {
        std::weak_ptr<const ImageDiffFrame> frame;
        std::shared_ptr<const diff::Object> object;
        QString key;
        std::shared_ptr<const UnitSymbolScores> scores;
    } row_scores_memo_;
    // A definition with nothing to compare against shows one side and no score.
    enum class OneSide { None, OriginalOnly, RebuiltOnly } one_side_ = OneSide::None;
    QAction* refresh_scores_ = nullptr;
    QWidget* units_panel_ = nullptr;
    QComboBox* unit_order_ = nullptr;
    QPushButton* units_compare_ = nullptr;
    QLabel* scores_activity_ = nullptr;
    std::uint64_t object_scores_request_ = 0;
    std::shared_ptr<const diff::Object> symbol_labels_base_;
    std::vector<QString> symbol_labels_;
    QSet<int> collapsed_sections_;
    QSet<QString> collapsed_unit_folders_;
    std::shared_ptr<const std::vector<diff::UnitOverview>> unit_scores_;
    SymbolListDelegate* symbol_delegate_ = nullptr;
    std::optional<std::size_t> marked_symbol_;
};
} // namespace diffzilla::gui
