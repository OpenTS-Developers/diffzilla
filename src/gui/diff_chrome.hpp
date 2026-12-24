#pragma once

#include <QDialog>
#include <QFont>
#include <QFrame>
#include <QLabel>
#include <QMenu>
#include <QMainWindow>
#include <QPointer>
#include <initializer_list>
#include <memory>
#include <QStandardItem>
#include <QStyledItemDelegate>
#include <QTableWidgetItem>
#include <QTextBrowser>

#include "theme.hpp"

#include <functional>
#include <optional>
#include <vector>

class QAbstractButton;
class QAbstractItemView;
class QAbstractScrollArea;
class QAction;
class QBoxLayout;
class QCheckBox;
class QComboBox;
class QPushButton;
class QTableView;
class QTreeView;
class QToolButton;
class QHBoxLayout;
class QMenu;
class QVBoxLayout;
class QMainWindow;
class QDockWidget;
class QPainter;

namespace diffzilla::gui {

class Breadcrumb final : public QLabel {
public:
    explicit Breadcrumb(QWidget* parent = nullptr);
    void set_path(const QString& object = {}, const QString& symbol = {}, int position = 0, int total = 0);
    std::function<void(int)> navigate;
};
// The text drawn at this button width, including room for the style's padding.
QString pill_text_drawn(const QToolButton& pill, int button_width);
class PillRow final : public QWidget {
public:
    explicit PillRow(QWidget* parent = nullptr);
    QToolButton* set_pill(const QString& key, const QString& words, const QString& why, std::function<void()> fix,
                          const QString& keep_end = {});
private:
    QHBoxLayout* row_;
    QHash<QString, QToolButton*> pills_;
    QHash<QString, std::function<void()>> fixes_;
};

class CompareActionList;
// This builder holds a real menu and its ordered entries. It is deliberately
// not a QMenu subclass: calls cannot bypass the list through a base class.
class CompareActionMenu final {
public:
    CompareActionMenu(const QString&, QWidget*, CompareActionList&);
    ~CompareActionMenu();
    QMenu* widget() const { return menu_; }
    void setObjectName(const QString& name) { menu_->setObjectName(name); }
    void setToolTipsVisible(bool value) { menu_->setToolTipsVisible(value); }
    QAction* addAction(QAction* action);
    template<class... Args> QAction* addAction(Args&&... args) {
        auto* action = menu_->addAction(std::forward<Args>(args)...);
        menu_->removeAction(action);
        return addAction(action);
    }
    void addActions(const QList<QAction*>& actions) { for(auto* action:actions)addAction(action); }
    QAction* addSeparator();
    template<class Build> void append(Build build) {
        build(*menu_);
        const auto added = menu_->actions();
        for (auto* action : added) { menu_->removeAction(action); addAction(action); }
    }
    const QList<QAction*>& entries() const { return entries_; }
private:
    friend class CompareActionList;
    QPointer<QMenu> menu_;
    CompareActionList& owner_;
    QList<QAction*> entries_;
};
class CompareActionList final : public QObject {
public:
    CompareActionList(QMainWindow& host, QWidget& page) : QObject(&page), host_(host), page_(page) {}
    ~CompareActionList();
    CompareActionMenu* menu(const QString& title);
    void workspace_menu_order(bool add_mapping_placeholder = true);
    void dock(Qt::DockWidgetArea area, QDockWidget* dock);
    void status(QWidget* widget, int stretch = 0, bool permanent = false);
    void shortcut(QAction*);
    QAction* action(QAction*);
    QAction* separator();
    void context(QWidget& provider, const QList<QAction*>&);
    void popup(const QString& name, const QList<QAction*>&, const QPoint& global, bool tooltips = false);
    QList<QAction*> entries(const QMenu*) const;
    void replace(QAction* previous, QAction* replacement);
    void insert_before(const QString& menu, QAction* before, QAction* action);
    void install();
    void uninstall();
    void set_shortcut_scope(QWidget*);
    bool installed() const { return installed_; }
    std::function<void()> activated;
    QList<QMenu*> menus() const;
    const std::vector<std::unique_ptr<CompareActionMenu>>& menu_entries() const { return menus_; }
    struct Dock { Qt::DockWidgetArea area; QPointer<QDockWidget> widget; bool shown = false; };
    struct Status { QPointer<QWidget> widget; int stretch; bool permanent; };
    const std::vector<Dock>& docks() const { return docks_; }
    const std::vector<Status>& status_items() const { return status_; }
    const QList<QAction*>& shortcuts() const { return shortcuts_; }
    struct Context { QString name; QList<QAction*> entries; QPointer<QWidget> provider; QPointer<QMenu> popup; };
    const std::vector<Context>& contexts() const { return contexts_; }
private:
    friend class CompareActionMenu;
    void adopt(QAction*);
    void install_menu(CompareActionMenu&);
    void scope(QAction*);
    QMainWindow& host_;
    QWidget& page_;
    std::vector<std::unique_ptr<CompareActionMenu>> menus_;
    std::vector<Dock> docks_;
    std::vector<Status> status_;
    QList<QAction*> shortcuts_;
    std::vector<Context> contexts_;
    QByteArray state_;
    bool installed_ = false;
    QPointer<QWidget> shortcut_scope_;
    QList<QAction*> scoped_;
};

// Presentation shared by the unit, image and linked diff windows. Nothing here
// reads inputs or changes what a comparison measures.
using ui::diff_row_height;
using ui::result_row_height;

// The colour of a match score says only what the score is. Doubt about the score has its own
// marks, the chips in a header and the dot in a sidebar, so a warning never recolours a number.
// `incomplete`: the comparison stopped short, so a 100% may not last. Doubt about a size has its own word.
ui::TextTone score_tone(std::optional<double> percent, bool incomplete = false);
void configure_diff_rows(QTableView& view);
// One meaning per result word in every table: only what needs attention is coloured. Amber is for
// what is uncertain, so a word the list does not know takes the caller's choice.
// A result word as the window shows it. The report and the filter keep the stored word.
// A symbol only the original has is "not in your object"; Linked says "not in the linked exe".
enum class StateSides { Object, LinkedExe };
QString state_label(const QString& state, StateSides sides = StateSides::Object);
ui::TextTone state_tone(const QString& state, ui::TextTone unknown = ui::TextTone::Default);
// As tall as its text, for a text panel on a page that already scrolls: no scrollbar inside a scrollbar.
void fit_text_panel(QTextBrowser& panel);
// A table of results: compact rows, no grid, and one row highlight instead of one per cell.
void configure_result_table(QTableView& view);
// The same look for a list with folders.
void configure_result_tree(QTreeView& view);
// Fits a name column to its names, but no wider than ui::name_column_max_characters. The column can be dragged
// wider, and a width dragged by hand stays when the rows change. Call it again after the rows change.
void fit_name_column(QTableView& view, int column);
void fit_name_column(QTreeView& view, int column);
// Fits each column to its contents once, then lets it be dragged. Call it again after the rows change.
// Use it instead of QHeaderView::ResizeToContents on a list whose cells change after it is filled: such a section
// measures every row again for each changed cell.
void fit_columns_once(QTreeView& view, std::initializer_list<int> columns);
// The tooltip of a name cell: the whole name, which the column can cut.
QString name_tooltip(const QString& name);
// Right-clicking the header shows or hides columns first to last, by their titles.
void add_column_menu(QTableView& view, int first, int last);
void add_column_menu(QTreeView& view, int first, int last);
// The themes, generated from the list in theme_data.cpp, for each window's View menu.
void add_theme_menu(QMenu& menu);
// What an empty table or list says in its middle, until it has rows.
void set_empty_text(QAbstractItemView& view, const QString& text);
// A read-only text panel that sits on its parent's background, with no frame of its own.
void set_flat_text_panel(QAbstractScrollArea& view);

// Shows as much of its text as fits and never widens the window. Hovering shows the rest.
class ElidedLabel final : public QLabel {
public:
    using QLabel::QLabel;
    QSize minimumSizeHint() const override;
    QSize sizeHint() const override;
    // Where the text is cut. A path reads better cut in the middle.
    void set_elide_mode(Qt::TextElideMode mode) { mode_ = mode; update(); }
protected:
    void paintEvent(QPaintEvent* event) override;
    bool event(QEvent* event) override;
private:
    Qt::TextElideMode mode_ = Qt::ElideRight;
};

// A command or path to read, in the code font on a framed block. It wraps at spaces and can be selected.
class CodeBlock final : public QLabel {
public:
    explicit CodeBlock(QWidget* parent = nullptr, const char* object_name = nullptr);
    // Text that no longer applies, such as a command approved before: muted and struck through.
    void set_superseded(bool superseded);
protected:
    void paintEvent(QPaintEvent* event) override;
};
// The frame and fill of a code block, for a widget that draws its own text.
void paint_code_block(QPainter& painter, const QRect& rect);
// Buttons in one column or row get the width of the widest, so their edges line up.
void match_widths(std::initializer_list<QWidget*> widgets);

// Gives a status line the warning colour while it reports something to act on.
void set_warning_text(QLabel& label, bool warning);

// A number lines up on its last digit, in its cells and its column title alike.
inline constexpr Qt::Alignment number_alignment = Qt::AlignRight | Qt::AlignVCenter;

// A status bar line: the first segment of its text, and all of it on hover. text() stays whole.
class StatusLine final : public QLabel {
public:
    using QLabel::QLabel;
    QSize minimumSizeHint() const override;
    QSize sizeHint() const override;
protected:
    void paintEvent(QPaintEvent* event) override;
    bool event(QEvent* event) override;
private:
    QString segment() const;
};

// How loudly a chip speaks. Error: something failed. Warning: the result cannot be relied on, or something
// needs action. Caution: the result stands with a qualification. Info: a state of this window, not of the result.
enum class ChipLevel { Error, Warning, Caution, Info };

// A short state that is hidden while it does not apply.
class StatusChip : public QLabel {
    Q_OBJECT
public:
    StatusChip(const QString& text, const char* object_name, QWidget* parent, ChipLevel level = ChipLevel::Warning);
    void set_level(ChipLevel level);
    ChipLevel level() const { return level_; }
    void setText(const QString&);
    void setToolTip(const QString&);
    void setVisible(bool) override;
signals:
    void changed();
protected:
    void paintEvent(QPaintEvent* event) override;
private:
    ChipLevel level_;
};

// The reasons a score can still change, in the order the indicator lists them.
enum class MayChange { SizeUnconfirmed, ComparisonUnfinished, TrailingPadding, NumberedNames };
QString may_change_word(MayChange reason);
struct MayChangeReason {
    MayChange reason;
    QString why;
};
// One mark beside a score for every reason it may still change, hidden while there is none. It reads
// "may change: size unconfirmed", or "may change (2)" with several. Its tooltip, and a click, list each reason
// with why. It is a warning while the comparison is unfinished, since that score can't be relied on yet.
class MayChangeIndicator final : public StatusChip {
public:
    MayChangeIndicator(const char* object_name, QWidget* parent);
    void set_reasons(const std::vector<MayChangeReason>& reasons);
    // The reasons that apply, in glossary words.
    QStringList reasons() const { return words_; }
protected:
    void mouseReleaseEvent(QMouseEvent* event) override;
private:
    QStringList words_;
};

// The band under a menu bar: what is being compared and what can be done with it.
class HeaderBar final : public QWidget {
public:
    using QWidget::QWidget;
protected:
    void paintEvent(QPaintEvent* event) override;
};

// A comparison's strict score, the same size in every diff window. Its colour says only what the score is.
class ScoreLabel final : public QLabel {
public:
    ScoreLabel(const char* object_name, QWidget* parent);
    void set_score(std::optional<double> percent, const QString& shown, bool current = true, bool incomplete = false);
};

// Previous and next difference, the same in every diff window.
struct StepButtons {
    QToolButton* previous;
    QToolButton* next;
};
StepButtons add_step_buttons(QBoxLayout& row, QWidget* parent, const std::function<void(bool forward)>& step,
                             const char* previous_name = nullptr, const char* next_name = nullptr);

// Setup or stale state that needs action, with direct buttons for the fix.
class SetupBanner final : public QFrame {
public:
    SetupBanner(const char* object_name, QWidget* parent);
    SetupBanner(const char* object_name, QWidget* parent, const char* message_name);
    void set_message(const QString& message);
    QString message() const;
    void add_button(QPushButton* button);
    // Something failed, rather than something still to be done.
    void set_error(bool error);
    QSize minimumSizeHint() const override;
protected:
    void paintEvent(QPaintEvent* event) override;
    void resizeEvent(QResizeEvent* event) override;
    bool event(QEvent* event) override;
private:
    void place_buttons();
    QLabel* message_ = nullptr;
    QHBoxLayout* buttons_ = nullptr;
    bool error_ = false;
};

// One non-modal window for rare settings, so a change shows in the table behind it.
class OptionsWindow final : public QDialog {
public:
    OptionsWindow(const QString& title, const char* object_name, QWidget* parent);
    QVBoxLayout* section(const QString& title);
    void present();
    void setVisible(bool visible) override;
private:
    QVBoxLayout* sections_ = nullptr;
};

// The same comparison criteria, in the same order, in every diff window. Names may be null.
struct CriteriaNames {
    const char* name = nullptr;
    const char* mapped_address = nullptr;
    const char* data_value = nullptr;
    const char* addend = nullptr;
    const char* storage = nullptr;
    const char* type = nullptr;
    const char* relax_externals = nullptr;
};
struct CriteriaBoxes {
    QCheckBox* name;
    QCheckBox* mapped_address;
    QCheckBox* data_value;
    QCheckBox* addend;
    QCheckBox* storage;
    QCheckBox* type;
    QCheckBox* relax_externals;
};
CriteriaBoxes add_criteria(QVBoxLayout& section, QWidget* parent, const CriteriaNames& names = {});
// Also used where a review has its own storage controls.
extern const char* const storage_criterion_tip;
extern const char* const relax_externals_tip;
// The padding policy, labelled the same everywhere. Item data is the name the project format stores.
QComboBox* add_padding_choice(QBoxLayout& row, QWidget* parent, const char* object_name = nullptr);

// A menu entry for a button that lives elsewhere; it follows the button's enabled state.
QAction* mirror_button(QAbstractButton& button, QObject* parent, const QString& text = {});
// A menu entry that stays in step with a checkbox that lives elsewhere.
QAction* mirror_checkbox(QCheckBox& box, QObject* parent);

// A table cell whose text colour says something and follows the theme.
class ToneItem final : public QTableWidgetItem {
public:
    ToneItem(const QString& text, ui::TextTone tone) : QTableWidgetItem(text), tone_(tone) {}
    QVariant data(int role) const override;
    void set_tone(ui::TextTone tone) { tone_ = tone; }
    QTableWidgetItem* clone() const override { return new ToneItem(*this); }
private:
    ui::TextTone tone_;
};

// The same, for a QStandardItem model.
class ToneStandardItem final : public QStandardItem {
public:
    ToneStandardItem(const QString& text, ui::TextTone tone) : QStandardItem(text), tone_(tone) {}
    void set_tone(ui::TextTone tone) { if (tone_ != tone) { tone_ = tone; emitDataChanged(); } }
    QVariant data(int role) const override;
private:
    ui::TextTone tone_;
};

// Rows of the symbol sidebar: a match score column, then the name. Section rows
// carry a heading and no symbol.
class SymbolListDelegate final : public QStyledItemDelegate {
public:
    static constexpr int score_role = Qt::UserRole + 1;
    static constexpr int uncertain_role = Qt::UserRole + 2;
    static constexpr int section_role = Qt::UserRole + 3;
    static constexpr int incomplete_role = Qt::UserRole + 6;
    static constexpr int displayed_role = Qt::UserRole + 5;
    // A word at the row's right edge, for what a score can't say. It is never a colour of its own.
    static constexpr int note_role = Qt::UserRole + 7;
    // How deep a row sits in a folder tree.
    static constexpr int depth_role = Qt::UserRole + 8;
    // A mapped symbol with no rebuilt definition, by its stable ID.
    static constexpr int original_symbol_role = Qt::UserRole + 9;
    // A row's identity across refills of the list: its raw name and which one of that name it is.
    static constexpr int identity_role = Qt::UserRole + 10;
    using QStyledItemDelegate::QStyledItemDelegate;
    void paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const override;
    QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override;
    // The score column takes no room until a match report exists.
    void set_show_scores(bool show) { show_scores_ = show; }
private:
    bool show_scores_ = false;
};

} // namespace diffzilla::gui
