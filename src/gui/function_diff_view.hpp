#pragma once
#include "latest_task_runner.hpp"
#include "diffzilla/diff_data_view.hpp"
#include "diffzilla/diff_records.hpp"
#include "diffzilla/project_read.hpp"
#include <QJsonObject>
#include <QModelIndex>
#include <QWidget>
#include <QStringList>
#include <functional>
#include <optional>
class QLabel;
class QGridLayout;
class QVBoxLayout;
class QSplitter;
class QMenu;
class QLineEdit;
class QListWidget;
class QPushButton;
class QAction;
class QComboBox;
class QCheckBox;
class QTableView;
namespace diffzilla::diff { struct ProjectMaskBinding; struct ReplicaDiscovery; }
namespace diffzilla::testing::compare { struct WorkerProbe; }
namespace diffzilla::gui {
QString mask_details(const diff::ProjectMaskBinding*, const diff::Row* row = nullptr);
class DiffModel;
struct OriginalCallNotes;
class DiffDelegate;
class StatusChip;
class ElidedLabel;
class ScoreLabel;
class MayChangeIndicator;
class HeaderBar;
enum class FunctionDiffMode { Object, OriginalPair, LinkedExe };
enum class FunctionDiffSource { Applied, Saved, Package };
struct FunctionDiffFrame {
    std::shared_ptr<const diff::SymbolInput> original, yours;
    std::shared_ptr<const diff::Result> result;
    std::shared_ptr<const diff::ProjectMaskBinding> masks;
    std::shared_ptr<const diff::ReplicaDiscovery> replicas;
    std::shared_ptr<const diff::DataRecordComparison> records;
    ProjectReadView revision;
    std::uint64_t generation=0;
    std::string toolchain;
    bool extent_settled_by_layout = false;
    QJsonObject size_missing; // The project row's, if the size is unknown.
    std::shared_ptr<const PeImage> image;
};
struct FunctionDiffPresentation {
    bool active=false,raw_names=false,original_only=false,rebuilt_only=false;
    bool build_active=false,build_failed=false,object_unchanged=false,object_changed=false,loading=false,stale=false;
    QString file,path,module,status,score_change;
    bool has_replica=false,replica_recorded=false;
    std::uint64_t replica_copies=0;
    QString replica_name;
};
// Every request back to the page goes through these callbacks. The view owns
// presentation only and never reads the mapping or compiler outputs.
struct FunctionDiffHost {
    std::function<bool()> is_current, suspended;
    std::function<void()> row_changed;
    std::function<void(const QPoint&)> row_menu;
    std::function<void(const QString&, int)> message;
    std::function<void()> request_recompare;
    std::function<void(const QString&, bool)> presentation_changed;
    std::function<void()> show_details, show_options;
    std::function<void(bool)> step_symbol;
    std::function<void()> apply_name;
    std::function<std::uint64_t()> request;
    std::function<void()> source_changed,reload,build;
    std::function<void(Rva)> navigate_original;
};
class FunctionDiffView final : public QWidget {
    Q_OBJECT
public:
    FunctionDiffView(FunctionDiffHost, QWidget* parent, FunctionDiffMode = FunctionDiffMode::Object);
    void set_side_titles(const QString& original, const QString& other);
    QLabel* make_row_position(QWidget& parent, const char* name);
    void select_row(int row);
    void project_rows(std::shared_ptr<const diff::DataView>);
    void copy_row() const;
    ~FunctionDiffView() override;

private:
    struct Header {
        ElidedLabel* target_name;
        ElidedLabel* base_name;
        ElidedLabel* base_file;
        ScoreLabel* score;
        MayChangeIndicator* may_change;
        StatusChip* bytes_match_chip;
        StatusChip* storage_chip;
        StatusChip* stale_chip;
        StatusChip* build_failed_chip;
        StatusChip* object_unchanged_chip;
        StatusChip* object_changed_chip;
        StatusChip* original_only_chip;
        StatusChip* rebuilt_only_chip;
        StatusChip* replicated_chip;
        QLabel* score_change_label;
        QLabel* name_fix_text;
        QLabel* name_warning;
        QWidget* name_fix;
        QPushButton* name_fix_apply;
        std::vector<QWidget*> difference_buttons;
    };
    HeaderBar* make_header();
    void build_header();
public:
    void set_focus_anchors(QWidget& tabs,QWidget& filter,QWidget& symbols);
private:
    struct DataControls {
        QWidget* panel;
        QComboBox *scope, *mode, *word_size, *encoding;
        QCheckBox* realign;
        StatusChip* trailing;
        ElidedLabel* summary;
        QLabel* status;
    };
public:
    bool automatic_scope() const;
    QLabel* data_details() const;
    void update_data_controls(const FunctionDiffFrame&,bool active,bool suspended);
    void install(FunctionDiffFrame, bool show_padding);
    void compose(QWidget* banner,QWidget* package,QWidget* types);
    void present(const FunctionDiffFrame&,const FunctionDiffPresentation&);
    void present_data(const FunctionDiffFrame&,const QString& statistics,const QString& scope,const QString& scope_tip,const QString& note);
    void set_name_fix(int row,const QString&,bool enabled);
    // Saves the name suggestion's line while it is hidden. On for a function with a suggestion on any row.
    void reserve_name_fix(bool reserve);
    bool name_fix_reserved() const;
    void set_name_warning(const QString&);
    void set_name_apply_warning(const QString&);
    int source() const;
    void set_source(int, bool notify = true);
    void set_io_enabled(bool refresh,bool build);
    QAction* refresh_action(QObject* owner);
    void clear_highlight();
    QModelIndex selection() const;
    void select_first_row();
    int row_count() const;
    std::span<const diff::Row> projected_rows() const;
    std::optional<std::uint32_t> selected_field() const;
    struct OperandHit {
        bool explicit_hit = false;
        std::optional<std::uint32_t> field;
        bool operator==(const OperandHit&) const = default;
    };
    OperandHit original_operand_hit() const { return original_operand_hit_; }
    std::shared_ptr<const diff::Result> rendered_result() const;
    QStringList field_lines(int row) const;
    void set_original_title(const QString&);
    bool rows_have_focus() const;
    void focus_rows();
    QPoint global_point(const QPoint&) const;
    void set_empty_message(const QString&);
    QAction* add_bytes_action(QMenu&);
    QAction* call_target_action();
    void clear();
    void reset_selection() { view_selection_offset_.reset(); original_operand_hit_ = {}; }
    void render_data();
    bool busy() const { return view_runner_ && view_runner_->active(); }
    bool idle() const { return !view_runner_ || (!view_runner_->active() && !view_runner_->pending()); }
    void cancel();
    void shutdown();
    std::uint64_t revision() const { return view_request_; }
    const std::vector<int>& difference_rows() const { return difference_rows_; }
    void choose_field(int row, int column, const diff::Token* token);
    const diff::Reference* current_field() const;
    void copy_field(bool address);
    void copy_unified_diff();
    void next_difference(bool forward);
    void follow_branch();
    void branch_back();
    QStringList row_lines(int row) const;
    // Where a side's instruction is. The original, a linked exe and both sides of an original pair give an image
    // address. Your object is not linked yet, so it gives the offset in its section.
    struct RowPlace { QString shown, copied; bool section = false; };
    std::optional<RowPlace> row_place(int row, int column) const;
    // The hover's lines for each side's address and for immediates in decimal.
    QStringList place_lines(int row) const;
    QStringList decimal_lines(int row) const;
    // The side of the selected row that Copy bytes and Copy address use: the clicked column, else the other side.
    int copy_side() const;
    bool can_copy_row() const;
    void copy_bytes();
    void copy_address();
    // Your object's source line for the selected row's own instruction; with no row selected, the function's first.
    std::optional<std::uint32_t> selected_source_line() const;
    // The selected row is only in the original: your object has no instruction there.
    bool selected_original_only() const;
protected:
    bool eventFilter(QObject*, QEvent*) override;
private:
    struct CallTableCache;
    struct CallRowHeights {
        bool tall_by_default = false;
        std::vector<int> exceptions;
        bool operator==(const CallRowHeights&) const = default;
        static CallRowHeights from_annotated(int row_count, std::vector<int> annotated);
    };
    std::unique_ptr<CallTableCache> call_table_cache_;
    CallRowHeights call_row_heights_;
    OriginalCallNotes describe_original_calls(const diff::Result&, std::vector<int>& expanded);
    void set_call_row_heights(CallRowHeights);
    const diff::Line* original_call_line() const;
    void inspect_call_target();
    QAction* inspect_call_target_ = nullptr;
    friend struct diffzilla::testing::compare::WorkerProbe;
    const DataControls& build_data_controls(QWidget* label_parent);
    QList<QWidget*> header_tab_order_;
    QComboBox* source_=nullptr;
    QPushButton *refresh_=nullptr,*build_=nullptr;
    QVBoxLayout* layout_=nullptr;
    FunctionDiffHost host_;
    FunctionDiffMode mode_;
    FunctionDiffFrame frame_;
    std::unique_ptr<LatestTaskRunner> view_runner_;
    std::uint64_t view_request_ = 0;
    bool restoring_view_ = false, data_mode_chosen_ = false;
    bool show_padding_ = false;
    QString name_warning_, name_apply_warning_;
    void show_context_menu(QPoint, bool keyboard = false);
    QString side_name(int column) const;
    std::optional<std::uint32_t> view_selection_offset_;
    OperandHit original_operand_hit_;
    int view_selection_column_ = 0;
    std::vector<int> branch_trail_, difference_rows_;
    QTableView* table_;
    DiffModel* model_;
    DiffDelegate* delegate_;
    DataControls data_{};
    Header header_{};
    HeaderBar* header_widget_ = nullptr;
    QGridLayout* header_grid_ = nullptr;
};
} // namespace diffzilla::gui
