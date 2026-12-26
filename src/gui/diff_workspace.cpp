#include "about.hpp"
#include "settings_window.hpp"
#include "diffzilla/diff.hpp"
#include "diff_workspace.hpp"
#include <QCollator>
#include "apply_names_dialog.hpp"
#include "build_panel.hpp"
#include "create_module.hpp"
#include "diff_image_store.hpp"
#include "diff_linked_todo.hpp"
#include "symbol_page.hpp"
#include "function_diff_view.hpp"
#include "project_page.hpp"
#include "latest_task_runner.hpp"
#include "linked_exe_page.hpp"
#include "linked_image_view.hpp"
#include "names_list_dialog.hpp"
#include "object_page.hpp"
#include "object_tree_model.hpp"
#include "output_read_coordinator.hpp"
#include "pair_candidate_list.hpp"
#include "symbol_names.hpp"
#include "project_scores.hpp"
#include "project_summary.hpp"
#include "window.hpp"
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QCloseEvent>
#include <QComboBox>
#include <QCryptographicHash>
#include <QDataStream>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDockWidget>
#include <QFileDialog>
#include <QHeaderView>
#include <QJsonDocument>
#include <QLineEdit>
#include <QMouseEvent>
#include <QProgressBar>
#include <QMenuBar>
#include <QPushButton>
#include <QSaveFile>
#include <QScreen>
#include <QScrollBar>
#include <QSettings>
#include <QSignalBlocker>
#include <QSplitter>
#include <QStackedWidget>
#include <QStatusBar>
#include <QStyledItemDelegate>
#include <QTabBar>
#include <QTabWidget>
#include <QTableView>
#include <QTextDocument>
#include <QTimer>
#include <QToolButton>
#include <QTreeView>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <QWindow>
namespace diffzilla::gui
{
namespace
{
constexpr auto symbol_page_tip = "Open a symbol on the Object page to see its comparison.";
constexpr auto tree_no_module_tip = "This object has no module. Create a module before marking it done.";

class WorkspaceObjectTree final : public QTreeView {
public:
    using QTreeView::QTreeView;
    void opened_on_click(QString key) { opened_key_ = std::move(key); }

protected:
    void mousePressEvent(QMouseEvent* event) override
    {
        opened_key_.clear();
        skip_release_ = false;
        QTreeView::mousePressEvent(event);
    }
    void mouseDoubleClickEvent(QMouseEvent* event) override
    {
        if (event->button() == Qt::LeftButton) {
            const auto opened = std::exchange(opened_key_, {});
            // Page-wide warnings can come and go when the first click opens an object.
            // Do not turn the second half of that click into a press on a different row.
            if (!opened.isEmpty() && indexAt(event->position().toPoint()).data(ObjectTreeModel::KeyRole).toString() != opened) {
                skip_release_ = true;
                event->accept();
                return;
            }
        }
        QTreeView::mouseDoubleClickEvent(event);
    }
    void mouseReleaseEvent(QMouseEvent* event) override
    {
        if (event->button() == Qt::LeftButton && std::exchange(skip_release_, false)) {
            event->accept();
            return;
        }
        QTreeView::mouseReleaseEvent(event);
    }

private:
    QString opened_key_;
    bool skip_release_ = false;
};

class WorkspacePageStack final : public QStackedWidget {
public:
    using QStackedWidget::QStackedWidget;
    QSize minimumSizeHint() const override {
        if (const auto* page = currentWidget())
            return QStackedWidget::minimumSizeHint().boundedTo(page->minimumSizeHint().expandedTo(page->minimumSize()));
        return {};
    }
};

// QWidget::saveGeometry stores the normal rectangle after its version and frame rectangle.
QRect legacy_normal_bounds(const QByteArray& geometry)
{
    QDataStream stream(geometry);
    stream.setVersion(QDataStream::Qt_4_0);
    quint32 magic = 0;
    quint16 major = 0, minor = 0;
    QRect frame, normal;
    stream >> magic >> major >> minor >> frame >> normal;
    if (stream.status() != QDataStream::Ok || magic != 0x01D9D0CB || major < 1 || major > 3)
        return {};
    return normal;
}
class ReviewReasonDelegate final : public QStyledItemDelegate
{
  public:
    explicit ReviewReasonDelegate(QTreeWidget& rows) : QStyledItemDelegate(&rows), rows_(rows) {}

    QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override
    {
        auto size = QStyledItemDelegate::sizeHint(option, index);
        const auto words = index.data(Qt::DisplayRole).toString();
        if (words.isEmpty()) return size;
        const auto width = std::max(1, rows_.columnWidth(index.column()) - ui::cell_margins.left() - ui::cell_margins.right());
        const auto bounds = option.fontMetrics.boundingRect(0, 0, width, 0, Qt::TextWordWrap, words);
        size.setHeight(std::max(size.height(), bounds.height() + ui::spacing_row * 2));
        return size;
    }

  protected:
    void initStyleOption(QStyleOptionViewItem* option, const QModelIndex& index) const override
    {
        QStyledItemDelegate::initStyleOption(option, index);
        option->features |= QStyleOptionViewItem::WrapText;
        option->textElideMode = Qt::ElideNone;
    }

  private:
    QTreeWidget& rows_;
};
// The names get the width that they need as long as the reason keeps two fifths of a new window. A name that is cut
// off then has a tooltip, and the columns can be dragged.
void leave_room_for_reasons(QTreeWidget& rows)
{
    const int room = (ui::wide_review_width - ui::panel_margins.left() - ui::panel_margins.right() - rows.columnWidth(2) - rows.columnWidth(3)) * 3 / 5;
    const int first = rows.columnWidth(0), second = rows.columnWidth(1);
    if (first + second <= room) return;
    const int narrow = std::min({first, second, room / 2});
    rows.setColumnWidth(0, first <= second ? narrow : room - narrow);
    rows.setColumnWidth(1, first <= second ? room - narrow : narrow);
}
// "3 symbols and 12 relocations", "1 relocation" or "0 symbols": what Add to module adds.
QString review_count_text(qsizetype symbols, qsizetype relocations, qsizetype constants = 0)
{
    QStringList parts;
    if (symbols || !(relocations + constants)) parts << (symbols == 1 ? QString("1 symbol") : QString("%1 symbols").arg(symbols));
    if (constants) parts << (constants == 1 ? QString("1 range of constants") : QString("%1 ranges of constants").arg(constants));
    if (relocations) parts << (relocations == 1 ? QString("1 relocation") : QString("%1 relocations").arg(relocations));
    const auto last = parts.takeLast();
    return parts.isEmpty() ? last : parts.join(", ") + " and " + last;
}
QString no_module_rows_text()
{
    return "This object has no symbols or relocations to add to its module.";
}
// A target or a place in data as the review writes it: _g, _g+4, _h-10, hexadecimal.
QString review_target_text(const QString& name, qint64 addend)
{
    return addend > 0 ? QString("%1+%2").arg(name).arg(addend, 0, 16)
         : addend < 0 ? QString("%1-%2").arg(name).arg(-addend, 0, 16) : name;
}
class WorkspaceTable final : public QAbstractTableModel
{
  public:
    using QAbstractTableModel::QAbstractTableModel;
    QJsonArray rows;
    QStringList columns, keys;
    QSet<QString> changed_paths;
    QString score_problem;
    QHash<QPair<QString, QString>, QJsonObject> focused_inputs;
    std::vector<std::shared_ptr<const ImageDiffFrame>> focused_frames;
    std::uint32_t image_base = 0;
    bool missing_symbols = false;
    int sort_column = -1;
    Qt::SortOrder sort_order = Qt::AscendingOrder;
    static QJsonValue visible_value(const QJsonObject &row, const QString &key)
    {
        return key == "path"    ? object_display_name(row)
               : key == "input" ? row.value("input_display").toString(row[key].toString())
                                : row[key];
    }
    int rowCount(const QModelIndex &parent = {}) const override
    {
        return parent.isValid() ? 0 : static_cast<int>(rows.size());
    }
    int columnCount(const QModelIndex &parent = {}) const override
    {
        return parent.isValid() ? 0 : static_cast<int>(columns.size());
    }
    QVariant headerData(int n, Qt::Orientation orientation, int role) const override
    {
        if (orientation == Qt::Horizontal && role == Qt::TextAlignmentRole && number_column(keys.value(n)))
            return static_cast<int>(number_alignment);
        return orientation == Qt::Horizontal && role == Qt::DisplayRole ? columns.value(n) : QVariant{};
    }
    static bool number_column(const QString& key)
    {
        return key == "strict_percent" || key == "code_fuzzy" || key == "code_exact" ||
               key == "functions_exact" || key == "may_change" || key == "data" || key == "bytes" || key == "size";
    }
    QVariant data(const QModelIndex &index, int role) const override
    {
        if (!index.isValid())
            return {};
        auto row = rows[index.row()].toObject();
        const auto focused = focused_inputs.isEmpty() ? focused_inputs.cend() :
            focused_inputs.constFind({row["path"].toString(), row["member_identity"].toString()});
        if (focused != focused_inputs.cend())
            row = *focused;
        if (role == Qt::UserRole)
            return row;
        const auto key = keys.value(index.column());
        if (missing_symbols && key == "strict_percent")
            return {};
        const auto value = visible_value(row, key);
        const bool object = keys.value(0) == "path";
        const bool writing = object && row.contains("writing_problem");
        const bool out_of_date = object && (row["scores_out_of_date"].toBool() ||
            (focused == focused_inputs.cend() && ((!score_problem.isEmpty() &&
                (row["code_fuzzy"].isDouble() || row["code_exact"].isDouble() || row["data"].isDouble())) ||
                changed_paths.contains(row["path"].toString().replace(u'\\', u'/')))));
        const bool score = key == "code_fuzzy" || key == "code_exact" || key == "data" || key == "functions_exact";
        if (role == Qt::ToolTipRole && key == "path" && !row["member_identity"].toString().isEmpty())
        {
            const auto path = row["path"].toString();
            const auto member = row["member_name"].toString(row["member_identity"].toString());
            return path + " (" + member + ")";
        }
        if (role == Qt::ToolTipRole && key == "name")
            return name_tooltip(value.toString());
        if (role == Qt::ToolTipRole && key == "state" && out_of_date)
            return writing ? row["writing_problem"].toString().toHtmlEscaped()
                           : !score_problem.isEmpty() ? score_problem
                           : QString("This object changed on disk. Compare again to update its scores.");
        if (role == Qt::ForegroundRole && out_of_date && (key == "state" || score))
            return ui::tone_color(ui::TextTone::Warning);
        if (role == Qt::TextAlignmentRole && number_column(key))
            return static_cast<int>(number_alignment);
        if (role == Qt::ForegroundRole && ((key == "module_name" && value.toString().isEmpty()) || (key == "state" && value == "no-pair")))
            return ui::tone_color(ui::TextTone::Muted);
        if (role == Qt::ForegroundRole &&
            (key == "strict_percent" || key == "code_fuzzy" || key == "code_exact" || key == "data") &&
            value.isDouble())
            return ui::tone_color(score_tone(value.toDouble()));
        if (role == Qt::DisplayRole)
        {

            if (key == "state" && out_of_date)
                return writing ? input_problem_label(row) : QString("out of date");
            if (key == "rva")
                return value.isDouble() ? QString("0x%1").arg(value.toInteger() + image_base, 8, 16, QChar('0'))
                                        : QString{};
            if (key == "functions_exact" && !value.isDouble())
                return {};
            if (key == "functions_exact")
                return QString("%1 of %2").arg(value.toInteger()).arg(row["functions"].toInteger());
            if (key == "state")
                return value == "no-module" ? QString{}
                       : value == "no-code" ? QString("no code")
                                            : value.toString();
            if (key == "module_name" && value.toString().isEmpty())
                return QString("no module");
            if (key == "strict_percent" && row["state"] == "not-built")
                return {};
            if (key == "kind")
                return value == "code" ? QString("function") : QString("data");
            if ((key == "strict_percent" || key == "code_fuzzy" || key == "code_exact" || key == "data") &&
                value.isDouble())
                return QString::number(value.toDouble(), 'f', 2) + '%';
            return value.toVariant();
        }
        return {};
    }
    void sort(int column, Qt::SortOrder direction) override
    {
        if (column < 0 || column >= keys.size())
            return;
        sort_column = column;
        sort_order = direction;
        replace(rows);
    }
    QJsonArray sorted_rows(QJsonArray values) const
    {
        if (sort_column < 0 || values.isEmpty())
            return values;
        std::vector<QJsonValue> sorted;
        sorted.reserve(values.size());
        for (const auto &row : values)
            sorted.push_back(row);
        const auto key = keys[sort_column];
        const auto& names = object_name_order();
        std::ranges::stable_sort(
            sorted,
            [&](const auto &a, const auto &b)
            {
                const auto av = visible_value(a.toObject(), key), bv = visible_value(b.toObject(), key);
                const auto order =
                    av.isDouble() && bv.isDouble()
                        ? (av.toDouble() < bv.toDouble()   ? -1
                           : av.toDouble() > bv.toDouble() ? 1
                                                           : 0)
                        : names.compare(av.toVariant().toString(), bv.toVariant().toString());
                return sort_order == Qt::AscendingOrder ? order < 0 : order > 0;
            });
        QJsonArray ordered;
        for (auto &row : sorted)
            ordered.append(std::move(row));
        return ordered;
    }
    void replace(QJsonArray values)
    {
        values = sorted_rows(std::move(values));
        beginResetModel();
        rows = std::move(values);
        endResetModel();
    }
};
} // namespace
QString DiffWorkspace::mapping_edit_problem(const std::shared_ptr<const ImageDiffFrame>& frame) const
{
    if(output_reads().building())return "Wait for the build to finish before changing the mapping.";
    const auto& session=context_->session();
    if (project_->project_scores_out_of_date() ||
        (project_->affected_only() && frame && !project_->comparison_request(*frame)))
        return "Choose Compare everything before changing the mapping from comparison results.";
    if (session.busy())
        return "Wait for the mapping operation to finish.";
    if (frame && frame->capture.source != DiffTargetSource::Applied)
        return "Choose Applied mapping in Options before changing the mapping.";
    if (!frame || frame->capture.generation != session.info().generation || frame->capture.epoch != session.revision_epoch()) {
        if (!project_->comparison_queued_or_running() && !project_->objects_folder_problem().isEmpty())
            return "See the objects folder message above.";
        return project_->stale_comparison_problem();
    }
    return {};
}
QString DiffWorkspace::no_pair_problem(const QJsonObject& facts, bool own) const
{
    if (facts.isEmpty())
        return "Choose a symbol in the list first.";
    const auto problem = mapping_edit_problem(frame());
    return problem.isEmpty() ? project_->row_edit_problem(facts, own) : problem;
}
void DiffWorkspace::show_edit_refusal(const QString& problem)
{
    edit_refusal_ = problem;
    row_notice_->setText(problem);
    row_notice_->show();
}
void DiffWorkspace::update_no_pair_actions()
{
    if (!tables_[2])
        return;
    const auto facts = tables_[2]->currentIndex().data(Qt::UserRole).toJsonObject();
    for (const bool own : {false, true})
    {
        const auto problem = no_pair_problem(facts, own);
        const auto name = QString::fromLatin1(own ? "workspaceNoPairOwn" : "workspaceNoPairPair");
        if (auto *action = tables_[2]->findChild<QAction *>(name))
        {
            action->setEnabled(problem.isEmpty());
            action->setToolTip(problem);
        }
        if (auto *button = no_pair_buttons_[own ? 1 : 0].data())
        {
            button->setEnabled(problem.isEmpty());
            button->setToolTip(problem);
        }
    }
    // A refusal notice ends when mapping edits can start again.
    if (!edit_refusal_.isEmpty() && mapping_edit_problem(frame()).isEmpty())
    {
        if (row_notice_->text() == edit_refusal_)
            row_notice_->hide();
        edit_refusal_.clear();
    }
}
DiffWorkspace::DiffWorkspace(std::shared_ptr<ProjectContext> context, std::function<void(Rva)> follow_mapper_cursor,
                             MainWindow *mapper, std::shared_ptr<ImageReviewBridge> bridge_callbacks)
    : QMainWindow(nullptr, Qt::Window), context_(std::move(context)), mapper_(mapper),
      follow_mapper_cursor_(std::move(follow_mapper_cursor)),
      navigate_(mapper ? std::function<void(Rva)>([owner = mapper_, go = follow_mapper_cursor_](Rva at) {
          if (!owner) return;
          if (go) go(at);
          owner->reveal_mapper();
      }) : follow_mapper_cursor_),
      review_bridge_(bridge_callbacks ? std::move(bridge_callbacks) : std::make_shared<ImageReviewBridge>())
{
    setObjectName("diffWorkspace");
    setWindowTitle("Project - diffzilla");
    setAttribute(Qt::WA_DeleteOnClose);
    auto *central = new QWidget(this);
    setCentralWidget(central);
    auto *layout = new QVBoxLayout(central);
    layout->setContentsMargins(ui::flush_margins);
    layout->setSpacing(ui::no_spacing);
    auto *header = new HeaderBar(central);
    auto *row = new QHBoxLayout(header);
    row->setContentsMargins(ui::header_margins);
    row->setSpacing(ui::spacing_row);
    breadcrumb_ = new Breadcrumb(header);
    row->addWidget(breadcrumb_, 1);
    const QStringList words{"Project", "Object", "Symbol", "Linked exe"};
    for (int n = 0; n < 4; ++n)
    {
        auto *button = sizes_[n] = new QToolButton(header);
        button->setText(words[n]);
        button->setCheckable(true);
        button->setObjectName("workspaceSize" + QString::number(n));
        button->setEnabled(n == 0 || n == 3);
        button->setToolTip(n == Symbol ? QString::fromLatin1(symbol_page_tip)
                                       : n == Object ? QStringLiteral("Choose an object first")
                                                     : words[n] + QString(" (Ctrl+%1)").arg(n + 1));
        if (n == Symbol)
            button->setAccessibleDescription(symbol_page_tip);
        row->addWidget(button);
        connect(button, &QToolButton::clicked, this, [this, n] { set_size(static_cast<Size>(n)); });
        auto *action = mirror_button(*button, this);
        action->setObjectName("workspaceSizeAction" + QString::number(n));
        action->setShortcut(QKeySequence(Qt::CTRL | (Qt::Key_1 + n)));
        action->setShortcutContext(Qt::WidgetWithChildrenShortcut);
        addAction(action);
    }
    const auto header_button = [&](const char *words, const char *name, auto run)
    {
        auto *button = new QToolButton(header);
        button->setText(words);
        button->setObjectName(name);
        row->addWidget(button);
        connect(button, &QToolButton::clicked, this, run);
        return button;
    };
    header_button("Build", "workspaceBuild",
                  [this]
                  {
                      symbol_->findChild<QAction *>("diffBuildNow")->trigger();
                      if (auto *dock = findChild<QDockWidget *>("diffBuildDock"))
                      {
                          addDockWidget(Qt::BottomDockWidgetArea, dock);
                          dock->show();
                      }
                  })
        ->setToolTip("Builds the object open here; with none open, runs Build everything (F7).");
    header_button("Mapper", "workspaceShowMapper", [this] { show_mapper(); })
        ->setToolTip("Goes to the selected row's address in the mapper, or opens the mapper if the row has no address "
                     "or nothing is selected (Ctrl+M).");
    header_button("Settings\u2026", "workspaceSettings", [this] { project_->open_project_settings(); });
    layout->addWidget(header);
    pills_ = new PillRow(central);
    layout->addWidget(pills_);
    decisions_ = new StatusLine(central);
    decisions_->setObjectName("workspaceDecisionWarnings");
    decisions_->setContentsMargins(ui::banner_margins);
    ui::set_text_tone(*decisions_, ui::TextTone::Warning);
    decisions_->hide();
    layout->addWidget(decisions_);
    unreadable_notice_ = new SetupBanner("workspaceUnreadableObject", central);
    unreadable_notice_->set_error(true);
    layout->addWidget(unreadable_notice_);
    project_notices_ = new QWidget(central);
    project_notices_->setObjectName("workspaceProjectNotices");
    auto *notices = new QVBoxLayout(project_notices_);
    notices->setContentsMargins(ui::flush_margins);
    notices->setSpacing(ui::spacing_row);
    layout->addWidget(project_notices_);
    object_gone_ = new QLabel(central);
    object_gone_->setObjectName("workspaceObjectGone");
    object_gone_->setWordWrap(true);
    object_gone_->hide();
    layout->addWidget(object_gone_);
    row_notice_ = new StatusLine(central);
    row_notice_->setObjectName("workspaceRowNotice");
    row_notice_->setContentsMargins(ui::banner_margins);
    row_notice_->hide();
    layout->addWidget(row_notice_);
    review_notice_ = new SetupBanner("workspaceReviewNotice", central);
    repeat_review_ = new QPushButton("Review again…", review_notice_);
    review_notice_->add_button(repeat_review_);
    review_notice_->hide();
    layout->addWidget(review_notice_);
    connect(repeat_review_, &QPushButton::clicked, this, [this] {
        create_object_module(review_path_, review_member_);
    });
    open_module_review_ = new QPushButton("Open module review…", this);
    open_module_review_->setObjectName("workspaceOpenModuleReview");
    open_module_review_->hide();
    qApp->installEventFilter(this);
    connect(qApp, &QApplication::applicationStateChanged, this, [this](Qt::ApplicationState state) {
        if (state != Qt::ApplicationActive)
            revoke_module_review_launch();
    });
    connect(qApp, &QApplication::focusWindowChanged, this, [this](QWindow *window) {
        if (window != windowHandle())
            revoke_module_review_launch();
    });
    connect(open_module_review_, &QPushButton::clicked, this, [this] {
        if (!can_open_module_review() || !pending_module_review_)
            return;
        auto resume = std::exchange(pending_module_review_, {});
        statusBar()->removeWidget(open_module_review_);
        resume();
    });
    build_notice_ = new SetupBanner("workspaceBuildNotice", central);
    build_notice_->set_error(true);
    auto* show_build_output = new QPushButton("Show output", build_notice_);
    build_notice_->add_button(show_build_output);
    build_notice_->hide();
    layout->addWidget(build_notice_);
    connect(show_build_output, &QPushButton::clicked, this, [this] {
        if (auto* dock = symbol_->findChild<QDockWidget*>("diffBuildDock")) {
            addDockWidget(Qt::BottomDockWidgetArea, dock);
            dock->show();
        }
    });
    auto *split = splitter_ = new QSplitter(central);
    split->setObjectName("workspaceSplitter");
    layout->addWidget(split, 1);
    auto *sidebar = new QWidget(split);
    sidebar->setObjectName("workspaceTreePanel");
    sidebar->setMinimumWidth(ui::sidebar_min_width);
    auto *side = new QVBoxLayout(sidebar);
    side->setContentsMargins(ui::compact_margins);
    side->setSpacing(ui::spacing_row);
    auto *query = new QLineEdit(sidebar);
    query->setObjectName("workspaceFilter");
    query->setPlaceholderText("Filter objects and symbols");
    side->addWidget(query);
    auto *order = new QComboBox(sidebar);
    order->setObjectName("workspaceSort");
    order->addItems({"Sort: as in the original", "Sort: by match", "Sort: by name"});
    const auto saved_order = QSettings().value("diff/unitOrder", "binary").toString();
    order->setCurrentIndex(saved_order == "match" ? 1 : saved_order == "name" ? 2 : 0);
    side->addWidget(order);
    auto *hide = new QCheckBox("Hide exact objects", sidebar);
    hide->setObjectName("workspaceHideExact");
    side->addWidget(hide);
    tree_reason_ = new QLabel(tree_no_module_tip, sidebar);
    tree_reason_->setObjectName("workspaceTreeReason");
    tree_reason_->setWordWrap(true);
    // Reserve only the height needed at the sidebar's minimum width. A wrapped label's layout hint
    // can otherwise change when it becomes visible, even with RetainSizeWhenHidden.
    const auto reason_width = ui::sidebar_min_width - ui::compact_margins.left() - ui::compact_margins.right();
    tree_reason_->setFixedHeight(tree_reason_->heightForWidth(reason_width));
    auto reason_size = tree_reason_->sizePolicy();
    reason_size.setRetainSizeWhenHidden(true);
    tree_reason_->setSizePolicy(reason_size);
    tree_reason_->hide();
    side->addWidget(tree_reason_);
    auto* object_tree = new WorkspaceObjectTree(sidebar);
    tree_ = object_tree;
    tree_->setObjectName("workspaceTree");
    configure_result_tree(*tree_);
    side->addWidget(tree_, 1);
    model_ = new ObjectTreeModel(this);
    filter_ = new ObjectTreeFilter(this);
    filter_->setSourceModel(model_);
    tree_->setModel(filter_);
    tree_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    tree_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    connect(query, &QLineEdit::textChanged, filter_, &ObjectTreeFilter::set_query);
    connect(hide, &QCheckBox::toggled, filter_, &ObjectTreeFilter::hide_exact);
    connect(order, &QComboBox::currentIndexChanged, this,
            [this](int n)
            {
                filter_->set_order(n);
                QSettings().setValue("diff/unitOrder", n == 1 ? "match" : n == 2 ? "name" : "binary");
            });
    auto *find = find_action_ = new QAction("Find symbol", this);
    find->setObjectName("workspaceFind");
    find->setShortcut(QKeySequence::Find);
    find->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    addAction(find);
    connect(find, &QAction::triggered, this,
            [this, query]
            {
                tree_action_->setChecked(true);
                query->setFocus(Qt::ShortcutFocusReason);
            });
    pages_ = new WorkspacePageStack(split);
    split->setStretchFactor(1, 1);
    ImageReviewBridge bridge = *review_bridge_;
    bridge.open_row = [this](auto row) { open_row(std::move(row)); };
    bridge.open_unread = [this](const QJsonObject& facts) { open_facts(frame(), facts); };
    project_container_ = new QWidget(pages_);
    auto *project_layout = new QVBoxLayout(project_container_);
    project_layout->setContentsMargins(ui::flush_margins);
    project_layout->setSpacing(ui::no_spacing);
    project_tabs_ = new QTabBar(project_container_);
    project_tabs_->setObjectName("workspaceProjectTabs");
    project_tabs_->setExpanding(false);
    for (const auto *name : {"Summary", "Objects", "Not in any object", "No pair", "All symbols", "Coverage"})
        project_tabs_->addTab(name);
    project_layout->addWidget(project_tabs_);
    project_tables_ = new WorkspacePageStack(project_container_);
    project_layout->addWidget(project_tables_, 1);
    summary_ = new ProjectSummary(project_tables_);
    project_tables_->addWidget(summary_);
    summary_->open_settings = [this] { findChild<QToolButton *>("workspaceSettings")->click(); };
    summary_->import_names = [this] { import_names_list(context_->session(), *this); };
    summary_->open_object = [this](QString path, QString member) { open_object(std::move(path), std::move(member)); };
    summary_->open_symbol = [this](const QJsonObject &facts)
    {
        if (!facts.isEmpty())
            open_facts(frame(), facts);
    };
    connect(query, &QLineEdit::textChanged, this, &DiffWorkspace::queue_summary);
    connect(hide, &QCheckBox::toggled, this, &DiffWorkspace::queue_summary);
    connect(model_, &QAbstractItemModel::dataChanged, this, [this](const auto &, const auto &, const QList<int> &roles)
    {
        if (roles.contains(ObjectTreeModel::OutOfDateRole))
            queue_summary();
    });
    for (int n = 0; n < 3; ++n)
    {
        tables_[n] = new QTableView(project_tables_);
        tables_[n]->setObjectName(QString("workspaceProjectTable%1").arg(n));
        configure_result_table(*tables_[n]);
        auto *model = new WorkspaceTable(tables_[n]);
        if (n == 0)
        {
            model->columns = {"Object",          "Module",     "State", "Code fuzzy", "Code exact",
                              "Functions exact", "May change", "Data",  "Bytes"};
            model->keys = {"path",       "module_name", "state", "code_fuzzy", "code_exact", "functions_exact",
                           "may_change", "data",        "bytes"};
        }
        else
        {
            model->columns = {"Original", "Name", "Kind", "Object", "Match", "Notes"};
            model->keys = {"rva", "name", "kind", "input", "strict_percent", "difference_summary"};
        }
        tables_[n]->setModel(model);
        if (n == 1)
        {
            model->missing_symbols = true;
            auto *missing = new QWidget(project_tables_);
            auto *layout = new QVBoxLayout(missing);
            layout->setContentsMargins(ui::flush_margins);
            layout->setSpacing(ui::spacing_row);
            layout->addWidget(tables_[n], 1);
            auto *caption = new QLabel("Bytes of the original that no object writes", missing);
            caption->setContentsMargins(ui::cell_margins);
            caption->setToolTip("Adjacent bytes appear together in one range.");
            layout->addWidget(caption);
            auto *ranges = new QTableView(missing);
            ranges->setObjectName("workspaceMissingRanges");
            configure_result_table(*ranges);
            auto *native = new WorkspaceTable(ranges);
            native->columns = {"Original", "Bytes"};
            native->keys = {"rva", "size"};
            ranges->setModel(native);
            layout->addWidget(ranges, 1);
            project_tables_->addWidget(missing);
        }
        else
            project_tables_->addWidget(tables_[n]);
        if (n == 2)
        {
            set_empty_text(*tables_[n], "Every symbol of your objects is paired with the original or marked Not in the original.");
            model->columns.append(QString{});
            model->columns.append(QString{});
            model->keys.append(QString{});
            model->keys.append(QString{});
            connect(tables_[n]->selectionModel(), &QItemSelectionModel::currentChanged, this,
                    [this](const QModelIndex &current, const QModelIndex &previous)
                    {
                        for (int column = 6; column < 8; ++column)
                            if (previous.isValid())
                                tables_[2]->setIndexWidget(previous.siblingAtColumn(column), nullptr);
                        const auto facts = current.data(Qt::UserRole).toJsonObject();
                        if (facts.isEmpty())
                            return;
                        int column = 6;
                        for (const auto &command : {std::pair{"workspaceNoPairPair", "Pair with\u2026"},
                                                    std::pair{"workspaceNoPairOwn", "Mark not in the original"}})
                        {
                            auto *button = new QPushButton(QString::fromUtf8(command.second), tables_[2]);
                            button->setObjectName(QString::fromLatin1(command.first) + "Button");
                            no_pair_buttons_[column - 6] = button;
                            connect(button, &QPushButton::clicked, this,
                                    [this, facts, name = QString::fromLatin1(command.first)]
                                    {
                                        object_->review(name == "workspaceNoPairOwn" ? QString("workspaceOwn")
                                                                                     : QString("diffPairSearch"),
                                                        facts);
                                    });
                            tables_[2]->setIndexWidget(current.siblingAtColumn(column++), button);
                        }
                        update_no_pair_actions();
                        for (int column = 0; column < tables_[2]->model()->columnCount(); ++column)
                            if (column != 1)
                                tables_[2]->resizeColumnToContents(column);
                        fit_name_column(*tables_[2], 1);
                    });
        }
        if (n == 0)
        {
            tables_[n]->horizontalHeader()->setStretchLastSection(false);
            tables_[n]->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
            tables_[n]->setSortingEnabled(true);
            tables_[n]->sortByColumn(0, Qt::AscendingOrder);
        }
        connect(tables_[n], &QTableView::activated, this,
                [this, n](const QModelIndex &index)
                {
                    const auto row = index.data(Qt::UserRole).toJsonObject();
                    if (n == 0)
                        open_object(row["path"].toString(), row["member_identity"].toString());
                    else if (n == 1 && row["rva"].isDouble())
                        navigate_(Rva{static_cast<std::uint32_t>(row["rva"].toInteger())});
                    else
                        open_facts(this->frame(), row);
                });
    }
    project_ = new ProjectPage(context_, navigate_, *this, bridge, 512ull * 1024 * 1024);
    project_->set_open_object([this] {
        return ProjectPage::OpenObject{object_path_, symbol_ && symbol_->has_comparison() && selected_["input"].toString() == object_path_};
    });
    project_tables_->addWidget(project_);
    pages_->addWidget(project_container_);
    auto *project_commands = new QHBoxLayout;
    project_commands->setContentsMargins(ui::compact_margins);
    project_layout->insertLayout(1, project_commands);
    auto *compare_all = new QPushButton("Restart comparison", project_container_);
    const auto restart_width = compare_all->sizeHint().width();
    compare_all->setText("Compare everything");
    compare_all->setMinimumWidth(std::max(restart_width, compare_all->sizeHint().width()));
    compare_all->setObjectName("workspaceCompareEverything");
    mirror_button(*compare_all, compare_all);
    project_commands->addWidget(compare_all);
    auto* summary_compare = summary_->findChild<QPushButton*>("workspaceSummaryCompare");
    summary_->compare_everything = [compare_all] { compare_all->click(); };
    auto *cancel_comparison = new QPushButton("Cancel", project_container_);
    cancel_comparison->setObjectName("workspaceCancelComparison");
    auto cancel_size = cancel_comparison->sizePolicy();
    cancel_size.setRetainSizeWhenHidden(true);
    cancel_comparison->setSizePolicy(cancel_size);
    project_commands->addWidget(cancel_comparison);
    connect(cancel_comparison, &QPushButton::clicked, this,
            [this] { project_->findChild<QPushButton *>("imageDiffCancel")->click(); });
    auto *export_report = new QPushButton("Export object report…", project_container_);
    export_report->setObjectName("workspaceExportReport");
    project_commands->addWidget(export_report);
    project_commands->addStretch();
    const auto update_project_commands = [this, compare_all, cancel_comparison, export_report, summary_compare] {
        const bool running = project_->comparison_queued_or_running();
        const bool has_folder = !context_->session().info().diff_configuration.rebuilt_root().empty();
        compare_all->setText(running && has_folder ? "Restart comparison" : "Compare everything");
        summary_compare->setText(compare_all->text());
        if (auto* action = findChild<QAction*>("workspaceCompareEverythingAction"))
            action->setText(compare_all->text());
        compare_all->setToolTip(has_folder ? QString{} : QString("Shows how to choose the objects folder in Settings."));
        cancel_comparison->setVisible(running && project_tabs_->currentIndex() < AllSymbolsTab);
        const auto completed = frame();
        const bool can_export = completed && completed->native_report;
        const auto export_tip = can_export ? QString("Exports the last completed comparison.")
                                           : QString("Compare your objects to get a report.");
        export_report->setEnabled(can_export);
        export_report->setToolTip(export_tip);
        if (auto* action = findChild<QAction*>("workspaceExportReportAction")) {
            action->setEnabled(can_export);
            action->setToolTip(export_tip);
        }
        set_empty_text(*tables_[0], running ? "Results appear when the comparison finishes."
            : !project_->objects_folder_problem().isEmpty() ? "Choose an existing objects folder in Settings to list your objects."
            : has_folder ? "No object compared yet. Press Compare everything to list your objects."
                         : "Choose the objects folder in Settings to list your objects.");
    };
    connect(project_, &ProjectPage::comparisonActivityChanged, this, update_project_commands);
    connect(project_, &ProjectPage::comparisonActivityChanged, this, &DiffWorkspace::update_tree_action);
    connect(project_, &ProjectPage::comparisonQueueChanged, this, update_project_commands);
    connect(project_, &ProjectPage::comparisonQueueChanged, this, &DiffWorkspace::update_tree_action);
    connect(project_, &ProjectPage::objectsFolderProblemChanged, this, update_project_commands);
    connect(project_, &ProjectPage::objectsFolderProblemChanged, this, &DiffWorkspace::update_tree_action);
    connect(project_, &ProjectPage::objectsFolderProblemChanged, this, &DiffWorkspace::queue_summary);
    connect(project_tabs_, &QTabBar::currentChanged, this, update_project_commands);
    connect(context_->project_scores().get(), &ProjectScores::changed, this, update_project_commands);
    update_project_commands();
    connect(compare_all, &QPushButton::clicked, this,
            [this]
            {
                const auto &info = context_->session().info();
                const auto root = info.diff_configuration.rebuilt_root();
                if (root.empty())
                {
                    row_notice_->setText("Set the objects folder in Settings.");
                    row_notice_->show();
                    return;
                }
                project_->open_root(
                    QString::fromStdU16String(resolve_settings_path(native_path(info.root), root).u16string()), true);
            });
    connect(export_report, &QPushButton::clicked, this,
            [this]
            {
                const auto captured = frame();
                if (!captured || !captured->native_report)
                    return;
                const auto path = QFileDialog::getSaveFileName(this, "Export object report", {}, "JSON report (*.json)");
                if (path.isEmpty())
                    return;
                QSaveFile file(path);
                if (!file.open(QIODevice::WriteOnly) ||
                    file.write(QByteArray::fromStdString(captured->native_report->json)) < 0 || !file.commit())
                {
                    row_notice_->setText("The report could not be written. Choose another file and try again.");
                    row_notice_->show();
                }
            });
    tables_[2]->setContextMenuPolicy(Qt::ActionsContextMenu);
    const auto no_pair_action = [&](const char *name, const char *words, const char *destination)
    {
        auto *action = new QAction(words, tables_[2]);
        action->setObjectName(name);
        tables_[2]->addAction(action);
        connect(action, &QAction::triggered, this,
                [this, destination]
                {
                    object_->review(QString::fromLatin1(destination),
                                    tables_[2]->currentIndex().data(Qt::UserRole).toJsonObject());
                });
        return action;
    };
    tables_[2]->setToolTip("Right-click a symbol to pair it with the original or mark it Not in the original.");
    no_pair_action("workspaceNoPairPair", "Pair with…", "diffPairSearch");
    no_pair_action("workspaceNoPairOwn", "Not in the original", "workspaceOwn")->setCheckable(true);
    project_->setProperty("workspacePage", true);
    connect(project_, &ProjectPage::addToModuleRequested, this, [this](const QJsonObject &row) {
        create_object_module(row["input"].toString(), row["member_identity"].toString(), false,
                             row["symbol_id"].toString());
    });
    project_->findChild<QTabWidget *>("imageDiffTabs")->tabBar()->hide();
    install_project_notices();
    connect(project_tabs_, &QTabBar::currentChanged, this,
            [this](int n)
            {
                project_tables_->setCurrentIndex(std::min(n, static_cast<int>(AllSymbolsTab)));
                if (n >= AllSymbolsTab)
                    project_->findChild<QTabWidget *>("imageDiffTabs")->setCurrentIndex(n - AllSymbolsTab);
                if (n == SummaryTab)
                    queue_summary();
            });
    linked_ = new LinkedExePage(context_, navigate_, *this);
    linked_->setProperty("workspacePage", true);
    pages_->addWidget(linked_);
    symbol_ = new SymbolPage(context_, navigate_, *this, follow_mapper_cursor_);
    pages_->addWidget(symbol_);
    symbol_->configure_workspace();
    gone_page_ = new QWidget(pages_);
    auto *gone_layout = new QVBoxLayout(gone_page_);
    gone_layout->setContentsMargins(ui::panel_margins);
    gone_layout->setSpacing(ui::spacing_row);
    gone_chrome_ = std::make_unique<CompareActionList>(*this, *gone_page_);
    for (const auto *name : {"File", "Edit", "View", "Compare"})
        gone_chrome_->menu(name)->setObjectName("workspaceGone" + QString::fromLatin1(name) + "Menu");
    gone_ = new QLabel(gone_page_);
    gone_->setObjectName("workspaceSymbolGone");
    gone_->setWordWrap(true);
    gone_layout->addWidget(gone_);
    pair_list_ = new PairCandidateList(gone_page_);
    pair_list_->hide();
    gone_layout->addWidget(pair_list_, 1);
    pair_list_->pair = [this](const QJsonObject &rebuilt, const QJsonObject &original) { finish_pairing(rebuilt, original); };
    pair_list_->pair_and_rename = [this](const QJsonObject &rebuilt, const QJsonObject &original) {
        finish_renaming(rebuilt, original);
    };
    pair_list_->choice_changed = [this] { forget_rename_check(); };
    pair_list_->cancel = [this] { cancel_pairing(); };
    pair_list_->search_original = [this](const QJsonObject &facts) {
        // The dialog searches every name of the mapping, an address, and similar code in the whole original.
        auto &session = context_->session();
        const auto generation = session.info().generation;
        const auto captured = pair_list_->subject().frame;
        if (const auto problem = project_->pick_pair(facts); !problem.isEmpty())
            pair_list_->set_problem(problem);
        else if (session.busy() || session.info().generation != generation)
        {
            // The dialog recorded a pair: the definition opens and is compared with it.
            const auto row = context_->project_scores()->row(captured, facts);
            stop_pairing();
            if (row)
                open_row(row);
            else
                set_size(sizes_[Object]->isEnabled() ? Object : Project);
        }
    };
    auto *back = gone_back_ = new QPushButton("Return to Object", gone_page_);
    back->setObjectName("workspaceReturnToObject");
    gone_layout->addWidget(back);
    gone_layout->addStretch();
    connect(back, &QPushButton::clicked, this, [this] { set_size(sizes_[Object]->isEnabled() ? Object : Project); });
    pages_->addWidget(gone_page_);
    object_ = new ObjectPage(*this);
    object_->module_availability = [this](const QJsonObject &row)
    { return project_->add_to_module_availability(row); };
    connect(&context_->session(), &Session::infoChanged, object_, [object = object_] {
        if (object->isVisible())
            object->update_actions();
    });
    pages_->addWidget(object_);
    object_->open = [this](auto facts) {
        if (!show_open_diff(facts))
            open_facts(current_object_frame(), facts);
    };
    object_->apply_name = [this](auto facts) { run_row_action("diffApplyNames", std::move(facts)); };
    object_->refresh = [this] { project_->findChild<QAction *>("imageDiffRefreshAction")->trigger(); };
    object_->create_module = [this] { create_object_module(object_path_, object_member_); };
    object_->apply_names = [this] { apply_object_names(); };
    object_->review = [this](QString destination, QJsonObject facts)
    {
        const bool own = destination == "workspaceOwn", search = destination == "diffPairSearch";
        const bool pair = destination == "diffPairDefinition" || search;
        // A refused edit says why: its row can still look ready after the comparison went out of date.
        auto problem = own || pair ? no_pair_problem(facts, own)
                       : destination != "imageDiffShowOriginal" && destination != "imageDiffCopyId" &&
                               project_->affected_only()
                           ? mapping_edit_problem(frame())
                           : QString{};
        if (problem.isEmpty() && own)
            problem = project_->toggle_own(facts);
        // Pair with… lists the symbols of the row's object in place; the No pair tab searches the whole original.
        else if (problem.isEmpty() && pair && (search || !choose_pair(facts, false)))
            problem = project_->pick_pair(facts);
        if (!problem.isEmpty())
            show_edit_refusal(problem);
        if (own || pair || !problem.isEmpty())
        {
            update_no_pair_actions();
            return;
        }
        if (destination.startsWith("diff"))
        {
            run_row_action(std::move(destination), std::move(facts));
            return;
        }
        const auto reason = project_->review_row(destination, facts);
        row_notice_->setText(reason);
        row_notice_->setVisible(!reason.isEmpty());
    };
    object_->choose_pair = [this](QJsonObject facts) { return choose_pair(facts, facts["state"] == "not-built"); };
    refresh_open_object_only_ = new QAction("Automatically refresh only the open object", this);
    refresh_open_object_only_->setObjectName("workspaceRefreshOpenObjectOnly");
    refresh_open_object_only_->setCheckable(true);
    refresh_open_object_only_->setToolTip("Refresh an affected object when you open it. Compare everything updates the project totals.");
    refresh_open_object_only_->setChecked(QSettings().value("diff/refreshOpenObjectOnly", false).toBool());
    connect(refresh_open_object_only_, &QAction::toggled, this, [this](bool enabled) {
        QSettings().setValue("diff/refreshOpenObjectOnly", enabled);
        project_->set_affected_only(enabled);
    });
    tree_action_ = new QAction("Object tree", this);
    tree_action_->setObjectName("workspaceTreeAction");
    tree_action_->setCheckable(true);
    tree_action_->setChecked(true);
    connect(tree_action_, &QAction::toggled, this,
            [this](bool shown)
            {
                tree_visible_[size_] = shown;
                tree_->parentWidget()->setVisible(shown);
                if (shown)
                    update_tree_action();
            });
    for (auto *list : {&project_->action_list(), &symbol_->action_list(), &linked_->action_list(),
                       &object_->action_list(), gone_chrome_.get()})
    {
        for (const auto &menu : list->menu_entries())
            if (menu->widget()->title() == "View")
                menu->addAction(tree_action_);
    }
    const auto tree_action = [&](const char *words, const char *name, auto run)
    {
        auto *action = new QAction(words, this);
        action->setObjectName(name);
        connect(action, &QAction::triggered, this, run);
        tree_->addAction(action);
        return action;
    };
    tree_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(tree_, &QTreeView::customContextMenuRequested, this, [this](const QPoint& point) {
        const auto index = tree_->indexAt(point);
        if (!index.isValid())
            return;
        tree_->setCurrentIndex(index);
        const bool object = index.data(ObjectTreeModel::KindRole).toInt() == 2;
        QMenu menu(tree_);
        menu.setToolTipsVisible(true);
        for (auto* action : tree_->actions())
            if (object || action->isEnabled() || action->objectName() == "workspaceOpenObject" || action->objectName() == "workspaceCopyObjectId")
                menu.addAction(action);
        if (!menu.isEmpty())
            menu.exec(tree_->viewport()->mapToGlobal(point));
    });
    tree_action("Open", "workspaceOpenObject",
                [this]
                {
                    const auto index = tree_->currentIndex();
                    if (index.isValid())
                        emit tree_->activated(index);
                });
    tree_show_mapper_ = tree_action("Show in mapper", "workspaceTreeShowMapper",
                [this]
                {
                    const auto address = tree_->currentIndex().data(ObjectTreeModel::OriginalRole).toLongLong();
                    if (address >= 0 && address <= std::numeric_limits<std::uint32_t>::max())
                        navigate_(Rva{static_cast<std::uint32_t>(address)});
                });
    tree_action(
        "Copy ID", "workspaceCopyObjectId",
        [this] { QApplication::clipboard()->setText(tree_->currentIndex().data(ObjectTreeModel::IdRole).toString()); });
    auto *done =
        tree_action("Mark object done", "workspaceMarkObjectDone",
                    [this]
                    {
                        const auto frame = this->frame();
                        if (!frame || !mapping_edit_problem(frame).isEmpty())
                            return;
                        const auto path = tree_->currentIndex().data(ObjectTreeModel::PathRole).toString(),
                                   member = tree_->currentIndex().data(ObjectTreeModel::MemberRole).toString();
                        for (const auto &value : frame->document["inputs"].toArray())
                        {
                            const auto row = value.toObject();
                            if (row["path"] != path || row["member_identity"].toString() != member)
                                continue;
                            const auto unit = utf8(row["unit_id"].toString());
                            if (unit.empty() || row["unit_context_ambiguous"].toBool())
                                return;
                            auto configuration =
                                with_diff_unit_complete(context_->session().info().diff_configuration, unit,
                                                        shared_actions_["workspaceMarkObjectDone"]->isChecked());
                            context_->session().update_diff_configuration(std::move(configuration),
                                                                          context_->session().info().generation);
                            return;
                        }
                    });
    done->setCheckable(true);
    shared_actions_.insert("workspaceMarkObjectDone", done);
    auto* compare_object = tree_action("Compare this object again", "workspaceCompareObject",
                [this]
                {
                    const auto captured = frame();
                    const auto path = tree_->currentIndex().data(ObjectTreeModel::PathRole).toString();
                    if (!captured || path.isEmpty())
                        return;
                    if (project_->affected_only()) {
                        const auto member = tree_->currentIndex().data(ObjectTreeModel::MemberRole).toString();
                        open_object(path, member);
                        project_->findChild<QAction*>("imageDiffRefreshAction")->trigger();
                        return;
                    }
                    if (!project_->reserve_selected_refresh())
                        return;
                    const auto scores = context_->project_scores();
                    context_->session().read_image_context(
                        [captured, path, scores](ImageContextCapture context)
                        { scores->recompare(std::move(context), true, captured, path); }, captured->capture.source);
                });
    const auto compare_availability = [this, compare_object] {
        const bool running = project_->run_in_flight();
        const bool selected = frame() && tree_->currentIndex().data(ObjectTreeModel::KindRole).toInt() == 2;
        const auto folder_problem = project_->objects_folder_problem();
        compare_object->setEnabled(selected && !running && folder_problem.isEmpty());
        compare_object->setToolTip(running ? "Wait for the project comparison to finish." :
                                   !folder_problem.isEmpty() ? folder_problem :
                                   selected ? QString{} : QString("Choose an object first."));
    };
    connect(project_, &ProjectPage::comparisonActivityChanged, this, compare_availability);
    connect(project_, &ProjectPage::objectsFolderProblemChanged, this, compare_availability);
    connect(tree_->selectionModel(), &QItemSelectionModel::currentChanged, this, compare_availability);
    connect(context_->project_scores().get(), &ProjectScores::changed, this, compare_availability);
    compare_availability();
    tree_create_module_ = tree_action("Create module…", "workspaceTreeCreateModule",
                [this]
                {
                    const auto index = tree_->currentIndex();
                    create_object_module(index.data(ObjectTreeModel::PathRole).toString(),
                                         index.data(ObjectTreeModel::MemberRole).toString());
                });
    configure_actions();
    const auto open_tree_object = [this](const QModelIndex& index) {
        const auto path = index.data(ObjectTreeModel::PathRole).toString();
        const auto member = index.data(ObjectTreeModel::MemberRole).toString();
        if (size_ == Object && path == object_path_ && member == object_member_)
            return false;
        open_object(path, member);
        return size_ == Object && path == object_path_ && member == object_member_;
    };
    connect(tree_, &QTreeView::clicked, this, [object_tree, open_tree_object](const QModelIndex& index) {
        if (index.data(ObjectTreeModel::KindRole).toInt() == 2) {
            const auto key = index.data(ObjectTreeModel::KeyRole).toString();
            if (open_tree_object(index))
                object_tree->opened_on_click(key);
        }
    });
    connect(tree_, &QTreeView::activated, this,
            [this, open_tree_object](const QModelIndex &index)
            {
                if (index.data(ObjectTreeModel::KindRole).toInt() == 7)
                    set_size(LinkedExe);
                else if (index.data(ObjectTreeModel::KindRole).toInt() == 2)
                    open_tree_object(index);
                else
                {
                    set_size(Project);
                    if (index.data(ObjectTreeModel::KindRole).toInt() == 6)
                        project_tabs_->setCurrentIndex(MissingTab);
                }
            });
    connect(tree_->selectionModel(), &QItemSelectionModel::currentChanged, this,
            [this](const QModelIndex &index)
            {
                model_->acknowledge(filter_->mapToSource(index));
                update_tree_action();
            });
    breadcrumb_->navigate = [this](int segment)
    {
        if (segment == 1 && !object_path_.isEmpty())
            set_size(Object);
        else
            set_size(Project);
    };
    connect(context_->project_scores().get(), &ProjectScores::changed, this, &DiffWorkspace::refresh_tree);
    project_root_ = context_->session().info().root;
    objects_root_ = text(context_->session().info().diff_configuration.rebuilt_root());
    const auto reset = [this]
    {
        if (reset_pending_)
            return;
        reset_pending_ = true;
        QTimer::singleShot(0, this,
                           [this]
                           {
                               reset_pending_ = false;
                               reset_pages();
                           });
    };
    connect(&context_->session(), &Session::reloaded, this, reset);
    connect(&context_->session(), &Session::infoChanged, this,
            [this, reset]
            {
                const auto &info = context_->session().info();
                if (info.root != project_root_ || text(info.diff_configuration.rebuilt_root()) != objects_root_)
                    reset();
            });
    auto update_completed_units = [this, previous = std::shared_ptr<const ResolvedObjectSettings>{}]() mutable {
        const auto& settings = context_->session().info().object_settings;
        if (settings == previous)
            return;
        previous = settings;
        QSet<QString> completed;
        if (settings)
            for (const auto& [unit, facts] : settings->units)
                if (facts.complete)
                    completed.insert(text(unit));
        model_->setProperty("liveCompletedUnits", settings ? QVariant::fromValue(completed) : QVariant{});
        tree_->viewport()->update();
    };
    update_completed_units();
    connect(&context_->session(), &Session::infoChanged, this, [this, update_completed_units = std::move(update_completed_units)]() mutable {
        update_completed_units();
        update_edit_actions();
        queue_summary();
        queue_pills();
        if (tree_->isVisible() && tree_->currentIndex().isValid())
            update_tree_action();
    });
    connect(&context_->session(), &Session::busyChanged, this, &DiffWorkspace::update_edit_actions);
    connect(&context_->session(), &Session::infoChanged, this, &DiffWorkspace::update_no_pair_actions);
    connect(&context_->session(), &Session::busyChanged, this, &DiffWorkspace::update_no_pair_actions);
    connect(project_, &ProjectPage::editStateChanged, this, &DiffWorkspace::update_no_pair_actions);
    connect(&output_reads(), &OutputReadCoordinator::buildActivityChanged, this, &DiffWorkspace::update_no_pair_actions);
    connect(&output_reads(), &OutputReadCoordinator::buildActivityChanged, this, [this](bool){
        update_tree_action();
        queue_pills();
    });
    connect(qApp, &QGuiApplication::applicationStateChanged, this,
            [this](Qt::ApplicationState state)
            {
                if (state == Qt::ApplicationActive)
                {
                    update_tree_action();
                }
            });
    refresh_tree();
    set_size(Project);
    update_edit_actions();
    resize(ui::listing_min_width + ui::sidebar_min_width, ui::text_panel_height * 4);
}
DiffWorkspace::~DiffWorkspace()
{
    if (isVisible())
        save_workspace_state();
    qApp->removeEventFilter(this);
    disconnect(qApp, nullptr, this, nullptr);
    revoke_module_review_launch();
    module_runner_.reset();
    review_runner_.reset();
    if (active_)
        active_->uninstall();
    active_ = nullptr;
    delete object_;
    delete symbol_;
    delete linked_;
    delete project_;
}
QSize DiffWorkspace::minimumSizeHint() const
{
    return QMainWindow::minimumSizeHint().expandedTo(minimumSize());
}
bool DiffWorkspace::event(QEvent* event)
{
    const auto handled = QMainWindow::event(event);
    if (event->type() == QEvent::LayoutRequest) {
        const auto next_minimum = minimumSizeHint().width();
        const auto previous_minimum = std::exchange(layout_minimum_width_, next_minimum);
        if (isVisible() && !isMaximized() && width() == previous_minimum && next_minimum < previous_minimum)
            resize(next_minimum, height());
    }
    return handled;
}
bool DiffWorkspace::eventFilter(QObject *watched, QEvent *event)
{
    if (module_review_launch_) {
        const auto type = event->type();
        if (watched == this && (type == QEvent::WindowDeactivate || type == QEvent::Hide))
            revoke_module_review_launch();
        if (type == QEvent::WindowBlocked && watched == windowHandle())
            revoke_module_review_launch();
        if (type == QEvent::Show)
            if (auto *widget = qobject_cast<QWidget *>(watched); widget && widget->isWindow() && widget->isModal())
                revoke_module_review_launch();
    }
    return QMainWindow::eventFilter(watched, event);
}
void DiffWorkspace::install_project_notices()
{
    auto* compare_all = findChild<QAction*>("workspaceCompareEverythingAction");
    for (const auto& menu : project_->action_list().menu_entries())
        if (menu->widget()->title() == "Compare") {
            menu->addAction(compare_all);
            break;
        }
    auto* tabs = project_->findChild<QTabWidget*>("imageDiffTabs");
    connect(tabs, &QTabWidget::currentChanged, this, [this](int page) {
        if (project_tabs_->currentIndex() >= AllSymbolsTab)
            project_tabs_->setCurrentIndex(page + AllSymbolsTab);
    });
    project_banner_ = project_->findChild<QWidget *>("imageDiffBanner");
    project_notices_->layout()->addWidget(project_banner_);
    connect(project_, &ProjectPage::objectNoticeChanged, this, &DiffWorkspace::update_project_notices);
    connect(project_, &ProjectPage::objectsFolderProblemChanged, this, [this] {
        symbol_->set_objects_folder_problem(project_->objects_folder_problem());
    });
    connect(&context_->session(), &Session::infoChanged, this, &DiffWorkspace::update_decision_warnings);
    project_progress_ = project_->findChild<QWidget *>("imageDiffRunPanel");
    project_progress_->layout()->setContentsMargins(ui::flush_margins);
    statusBar()->addPermanentWidget(project_progress_, 1);
}
void DiffWorkspace::update_project_notices()
{
    project_notices_->setVisible(size_ == Project ||
        ((size_ == Object || size_ == Symbol) && project_->has_object_notice()));
}
void DiffWorkspace::showEvent(QShowEvent *event)
{
    QMainWindow::showEvent(event);
    start_current_page();
    queue_pills();
    update_decision_warnings();
    update_tree_action();
}
void DiffWorkspace::setVisible(bool visible)
{
    if (visible)
        restore_workspace_state();
    QMainWindow::setVisible(visible);
}
void DiffWorkspace::closeEvent(QCloseEvent *event)
{
    if (mapper_ && !mapper_->close_comparison(*this)) {
        event->ignore();
        return;
    }
    cancel_module_review();
    save_workspace_state();
    QMainWindow::closeEvent(event);
}
QString DiffWorkspace::workspace_settings_key() const
{
    const auto digest = QCryptographicHash::hash(project_root_.toUtf8(), QCryptographicHash::Sha256).toHex();
    return "workspace/projects/" + QString::fromLatin1(digest);
}
void DiffWorkspace::restore_workspace_state()
{
    if (project_root_.isEmpty() || restored_project_ == project_root_)
        return;
    restored_project_ = project_root_;
    QSettings settings;
    const auto key = workspace_settings_key();
    const auto legacy = size_ == LinkedExe ? QStringLiteral("linkedDiffWindow")
                       : size_ == Project ? QStringLiteral("imageDiffWindow") : QStringLiteral("diffWindow");
    auto geometry = settings.value(key + "/geometry").toByteArray();
    const bool import_legacy = geometry.isEmpty();
    if (import_legacy)
        geometry = settings.value(legacy + "/geometry", settings.value("window/geometry")).toByteArray();
    const bool restored_geometry = !geometry.isEmpty() && restoreGeometry(geometry);
    const auto split = settings.value(key + "/splitter").toByteArray();
    if (!split.isEmpty())
        splitter_->restoreState(split);
    for (unsigned n = 0; n < dock_states_.size(); ++n)
        dock_states_[n] = settings.value(key + "/dock-" + QString::number(n)).toByteArray();
    if (import_legacy && dock_states_[size_].isEmpty())
        dock_states_[size_] = settings.value(legacy + "/state").toByteArray();
    // Legacy layouts have no workspace tree. Start with the space they left for their page.
    if (import_legacy && !dock_states_[size_].isEmpty())
        tree_visible_[size_] = false;
    for (unsigned n = 0; n < tree_visible_.size(); ++n)
        tree_visible_[n] = settings.value(key + "/tree-" + QString::number(n), tree_visible_[n]).toBool();
    tree_->parentWidget()->setVisible(tree_visible_[size_]);
    {
        const QSignalBlocker block(tree_action_);
        tree_action_->setChecked(tree_visible_[size_]);
    }
    if (!dock_states_[size_].isEmpty() && restoreState(dock_states_[size_], 3) &&
        import_legacy && restored_geometry && settings.contains(legacy + "/geometry") &&
        size_ == Symbol && !isMaximized() && !isFullScreen()) {
        // Retain space for docked tools from the old Symbol layout. Qt may clamp the
        // initial width before it knows which docks will be visible.
        const auto normal = legacy_normal_bounds(geometry);
        const auto docks = findChildren<QDockWidget*>(QString{}, Qt::FindDirectChildrenOnly);
        if (normal.isValid() && std::ranges::any_of(docks, [](const auto* dock) {
                return !dock->isHidden() && !dock->isFloating();
            }))
            resize(std::max(width(), normal.width()), height());
    }
    const auto restore_tab = [&](auto& tabs, const QString& field) {
        const auto index = settings.value(key + field, tabs.currentIndex()).toInt();
        if (index >= 0 && index < tabs.count())
            tabs.setCurrentIndex(index);
    };
    if (settings.contains(key + "/project-summary-tab"))
        restore_tab(*project_tabs_, "/project-summary-tab");
    else if (settings.contains(key + "/project-tab"))
        project_tabs_->setCurrentIndex(settings.value(key + "/project-tab").toInt() + ObjectsTab);
    restore_tab(*linked_->findChild<QTabWidget*>("linkedDiffTabs"), "/linked-tab");
    const auto saved_bounds = settings.value(key + "/bounds").toRect();
    if (saved_bounds.isValid() && screen() && !isMaximized() &&
        settings.value(key + "/screen").toRect() == screen()->availableGeometry()) {
        layout()->activate();
        setGeometry(saved_bounds);
    }
}
void DiffWorkspace::save_workspace_state()
{
    if (project_root_.isEmpty())
        return;
    QSettings settings;
    const auto key = workspace_settings_key();
    settings.setValue(key + "/geometry", saveGeometry());
    settings.setValue(key + "/bounds", isMaximized() || isFullScreen() || isMinimized() ? normalGeometry() : geometry());
    if (screen())
        settings.setValue(key + "/screen", screen()->availableGeometry());
    settings.setValue(key + "/splitter", splitter_->saveState());
    dock_states_[size_] = saveState(3);
    for (unsigned n = 0; n < dock_states_.size(); ++n)
        if (!dock_states_[n].isEmpty())
            settings.setValue(key + "/dock-" + QString::number(n), dock_states_[n]);
    for (unsigned n = 0; n < tree_visible_.size(); ++n)
        settings.setValue(key + "/tree-" + QString::number(n), tree_visible_[n]);
    settings.setValue(key + "/project-summary-tab", project_tabs_->currentIndex());
    settings.setValue(key + "/linked-tab", linked_->findChild<QTabWidget*>("linkedDiffTabs")->currentIndex());
}
void DiffWorkspace::start_current_page()
{
    if (!isVisible())
        return;
    if (size_ == LinkedExe)
    {
        linked_->setProperty("workspaceLinkedStarted", true);
        linked_->shown();
    }
    else if (size_ != Symbol || project_->property("workspaceProjectStarted").toBool())
    {
        project_->setProperty("workspaceProjectStarted", true);
        project_->shown();
    }
}
void DiffWorkspace::update_project_hold()
{
    if (!project_ || !linked_)
        return;
    project_->set_held(size_ == LinkedExe    ? QString("They refresh when you leave the Linked exe page.")
                       : linked_->comparing() ? QString("They refresh when the Linked exe comparison finishes.")
                                              : QString{});
}
void DiffWorkspace::open_mapper_selection(const StableId &symbol, const StableId &module)
{
    if (symbol.empty() && context_->session().info().loaded)
    {
        sizes_[Object]->setEnabled(true);
        sizes_[Object]->setToolTip("Object (Ctrl+2)");
        set_size(Object);
        return;
    }
    selected_ = {};
    symbol_gone_ = false;
    if (pairing_ != Pairing::None)
        stop_pairing();
    sizes_[Symbol]->setEnabled(true);
    sizes_[Symbol]->setToolTip("Symbol (Ctrl+3)");
    set_size(Symbol);
    breadcrumb_->set_path({}, text(symbol));
    symbol_->follow_symbol(symbol, module, true);
}
void DiffWorkspace::follow_mapper_selection(const StableId &symbol, const StableId &module)
{
    if (!isVisible())
        return;
    if (size_ == Symbol)
        symbol_->follow_symbol(symbol, module);
    else if (size_ == LinkedExe)
        linked_->follow_symbol(symbol);
}
void DiffWorkspace::set_size(Size size)
{
    if (!sizes_[size]->isEnabled())
        return;
    if (size == Object && object_path_.isEmpty() && !direct_object_path_.isEmpty()) {
        choose_input(direct_object_path_, direct_object_archive_);
        return;
    }
    const auto old_size = size_;
    // Another page ends a Pair with… the user started; the list for a symbol that lost its pair comes back with it.
    if (pairing_ == Pairing::Chosen && size != Symbol)
        stop_pairing();
    // A rename still being checked for the list does not apply once the user has left it.
    if (size != Symbol)
        forget_rename_check();
    if (active_ && size != old_size && !restored_project_.isEmpty())
        dock_states_[old_size] = saveState(3);
    size_ = size;
    if (size == Object || (size == Symbol && !selected_.isEmpty()))
        project_->set_focused_object(object_path_, object_member_);
    else
        project_->set_focused_object();
    if (old_size == Object && size != Object) {
        ++object_names_request_;
        object_->set_names_notice({});
        clear_review_notice();
    }
    setWindowTitle(QStringLiteral("%1 - diffzilla").arg(sizes_[size]->text()));
    if (size_ == Project)
        queue_summary();
    update_project_notices();
    update_decision_warnings();
    if (active_)
        active_->uninstall();
    // Leaving the Linked View menu must not unregister the workspace shortcut.
    if (!actions().contains(find_action_))
        addAction(find_action_);
    auto *page = size == LinkedExe ? static_cast<QWidget *>(linked_)
                 : size == Symbol  ? (showing_pair_page() ? gone_page_ : static_cast<QWidget *>(symbol_))
                 : size == Object  ? static_cast<QWidget *>(object_)
                                   : project_container_;
    active_ = size == LinkedExe ? &linked_->action_list()
              : size == Symbol  ? (showing_pair_page() ? gone_chrome_.get() : &symbol_->action_list())
              : size == Object  ? &object_->action_list()
                                : &project_->action_list();
    project_->set_in_front(size == Project);
    update_project_hold();
    if (size == Project && tabs_behind_)
        refresh_tabs();
    pages_->setCurrentWidget(page);
    pages_->updateGeometry();
    active_->install();
    if (size != old_size && !dock_states_[size].isEmpty())
        restoreState(dock_states_[size], 3);
    for (int n = 0; n < 4; ++n)
        sizes_[n]->setChecked(n == size);
    tree_->parentWidget()->setVisible(tree_visible_[size]);
    {
        const QSignalBlocker block(tree_action_);
        tree_action_->setChecked(tree_visible_[size]);
    }
    if (size == Project || size == LinkedExe)
        breadcrumb_->set_path();
    if (size == Object) {
        object_->update_actions();
        breadcrumb_->set_path(
            model_->find(object_path_, object_member_).data(ObjectTreeModel::DisplayPathRole).toString());
    }
    if (size == Symbol)
        update_selection();
    update_build_notice();
    // Which chips the page shows itself depends on the page.
    queue_pills();
    if (size != old_size)
        update_tree_action();
    update_object_review_actions();
    start_current_page();
}
bool DiffWorkspace::show_open_diff(const QJsonObject& facts)
{
    // A row of an object that is missing or being written opens nothing, except the diff that is still on the
    // Symbol page.
    if (!facts.contains("writing_problem") || !symbol_->has_comparison() || symbol_gone_ || selected_.isEmpty())
        return false;
    for (const auto* key : {"input", "member_identity", "name_sha256", "symbol_id", "base_symbol_index"})
        if (facts[key] != selected_[key])
            return false;
    set_size(Symbol);
    return true;
}
bool DiffWorkspace::open_row(std::shared_ptr<const ProjectScoreRow> row)
{
    row_action_.reset();
    if (!row)
        return false;
    open_object(row->facts["input"].toString(), row->facts["member_identity"].toString());
    const auto object = model_->find(object_path_, object_member_);
    if (!unread_row_text_.isEmpty() && row_notice_->text() == unread_row_text_)
        row_notice_->hide();
    unread_row_text_.clear();
    if (row->facts.contains("writing_problem") ||
        (project_->affected_only() && object.data(ObjectTreeModel::OutOfDateRole).toBool()))
        return false;
    selected_ = row->facts;
    symbol_context_ = selected_["input_display"].toString(selected_["input"].toString());
    symbol_gone_ = false;
    if (pairing_ != Pairing::None)
        stop_pairing();
    sizes_[Symbol]->setEnabled(true);
    sizes_[Symbol]->setToolTip("Symbol (Ctrl+3)");
    symbol_->compare_project_row(row);
    set_size(Symbol);
    breadcrumb_->set_path(selected_["input"].toString(),
                          selected_["original_name"].toString(selected_["name"].toString()),
                          selected_["object_position"].toInt(), selected_["object_total"].toInt());
    return true;
}
void DiffWorkspace::open_object(QString path, QString member)
{
    if (!frame())
        return;
    if (const auto scoped = display_frame(path, member); scoped && scoped->options.focus_object)
        member = text(scoped->options.focus_object->second);
    if (path != object_path_ || member != object_member_)
        clear_selection(path == review_path_ && member == review_member_);
    object_gone_->hide();
    object_path_ = std::move(path);
    object_member_ = std::move(member);
    update_score_availability();
    update_object_frame();
    // The tree's count of rows to add replaces the page's own when the tree shows this object.
    update_tree_action();
    model_->acknowledge(model_->find(object_path_, object_member_));
    sizes_[Object]->setEnabled(true);
    sizes_[Object]->setToolTip("Object (Ctrl+2)");
    set_size(Object);
}

void DiffWorkspace::update_object_frame()
{
    const auto frame = current_object_frame();
    if (!frame || frame == object_frame_ || object_path_.isEmpty())
        return;
    object_frame_ = frame;
    const auto scope = frame->document["comparison_scope"].toObject();
    const auto member = scope.isEmpty() ? object_member_ : scope["member_identity"].toString();
    object_->show_object(frame, object_path_, member);
    for (const auto &value : frame->document["inputs"].toArray())
    {
        const auto input = value.toObject();
        if (input["path"] == object_path_ && input["member_identity"].toString() == member)
        {
            object_member_name_ = input["member_name"].toString();
            const auto path = frame->options.rebuilt_root ? *frame->options.rebuilt_root / native_path(object_path_)
                                                          : *frame->options.rebuilt_object;
            symbol_->set_workspace_object(QString::fromStdU16String(path.u16string()), input["unit_id"].toString(),
                                           frame->inputs.object(utf8(object_path_), utf8(member)));
            break;
        }
    }
}
void DiffWorkspace::clear_selection(bool keep_review)
{
    ++object_names_request_;
    row_action_.reset();
    selected_ = {};
    project_->set_focused_object();
    object_path_.clear();
    object_member_.clear();
    object_member_name_.clear();
    object_frame_.reset();
    direct_object_path_.clear();
    symbol_gone_ = false;
    if (pairing_ != Pairing::None)
        stop_pairing();
    symbol_->clear_workspace_selection();
    object_->clear();
    object_gone_->hide();
    row_notice_->hide();
    // A review being prepared still opens after another object is chosen, so its notice stays.
    if (!preparing_review_.isEmpty()) {
        row_notice_->setText(preparing_review_);
        row_notice_->show();
    }
    if (!keep_review)
        clear_review_notice();
    sizes_[Object]->setEnabled(false);
    sizes_[Symbol]->setEnabled(false);
    sizes_[Object]->setToolTip("Choose an object first");
    sizes_[Symbol]->setToolTip(symbol_page_tip);
}
void DiffWorkspace::choose_input(QString path, bool archive)
{
    (void)archive;
    clear_selection();
    pending_input_ = path;
    set_size(Project);
    project_->open_input(path);
}
void DiffWorkspace::refresh_tree()
{
    const auto current = frame();
    update_build_notice();
    update_score_availability();
    update_decision_warnings();
    if (current == tree_frame_ && model_->rowCount() > 0)
    {
        update_object_frame();
        update_tree_action();
        update_selection();
        symbol_->update_add_to_module();
        queue_pills();
        return;
    }
    if (current && tree_frame_ && current->selection_scope != tree_frame_->selection_scope)
    {
        clear_selection();
        set_size(Project);
    }
    QSet<QString> expanded;
    const std::function<void(QModelIndex)> save = [&](QModelIndex parent)
    {
        for (int n = 0; n < filter_->rowCount(parent); ++n)
        {
            const auto item = filter_->index(n, 0, parent);
            if (tree_->isExpanded(item))
            {
                expanded.insert(item.data(ObjectTreeModel::KeyRole).toString());
                save(item);
            }
        }
    };
    save({});
    const auto selected_path = tree_->currentIndex().data(ObjectTreeModel::PathRole).toString();
    const auto selected_member = tree_->currentIndex().data(ObjectTreeModel::MemberRole).toString();
    const auto scroll = tree_->verticalScrollBar()->value();
    tree_frame_ = current;
    model_->set_frame(current);
    update_score_availability();
    filter_->set_order(findChild<QComboBox *>("workspaceSort")->currentIndex());
    const std::function<void(QModelIndex)> restore = [&](QModelIndex parent)
    {
        for (int n = 0; n < filter_->rowCount(parent); ++n)
        {
            const auto item = filter_->index(n, 0, parent);
            if (expanded.contains(item.data(ObjectTreeModel::KeyRole).toString()))
            {
                tree_->expand(item);
                restore(item);
            }
        }
    };
    restore({});
    if (expanded.isEmpty())
        tree_->expand(filter_->index(0, 0));
    const auto restored = filter_->mapFromSource(model_->find(selected_path, selected_member));
    {
        const QSignalBlocker block(tree_->selectionModel());
        tree_->setCurrentIndex(restored.isValid() ? restored : filter_->index(0, 0));
    }
    tree_->verticalScrollBar()->setValue(scroll);
    update_tree_action();
    symbol_->update_add_to_module();
    refresh_tabs();
    queue_summary();
    if (current && !object_path_.isEmpty())
    {
        follow_library_member(*current);
        if (model_->find(object_path_, object_member_).isValid()) {
            object_gone_->hide();
            sizes_[Object]->setEnabled(true);
            update_object_frame();
            update_tree_action();
        }
        else
        {
            object_frame_.reset();
            object_->clear();
            sizes_[Object]->setEnabled(false);
            object_gone_->setText(object_path_ + " is gone. Choose another object.");
            object_gone_->show();
            if (size_ == Object)
                set_size(Project);
        }
    }
    update_selection();
    queue_pills();
    if (current && !pending_input_.isEmpty() && current->options.rebuilt_object &&
        current->options.rebuilt_object->lexically_normal() == native_path(pending_input_).lexically_normal())
    {
        pending_input_.clear();
        const auto objects = current->document["workspace"].toObject()["objects"].toObject();
        if (objects["count"].toInteger() == 1)
        {
            const auto index = objects["rows"].toArray().first().toInteger();
            const auto input = current->document["inputs"].toArray()[index].toObject();
            open_object(input["path"].toString(), input["member_identity"].toString());
        }
    }
}
void DiffWorkspace::follow_library_member(const ImageDiffFrame& frame)
{
    // A rebuilt library gives the open member a new identity.
    if (object_member_.isEmpty() || model_->find(object_path_, object_member_).isValid())
        return;
    const auto member = current_member(frame, object_path_, object_member_, object_member_name_);
    if (member == object_member_ || !model_->find(object_path_, member).isValid())
        return;
    if (!selected_.isEmpty() && selected_["input"].toString() == object_path_)
        selected_["member_identity"] = member;
    object_member_ = member;
    object_->follow_member(member);
    if (size_ == Object || (size_ == Symbol && !selected_.isEmpty()))
        project_->set_focused_object(object_path_, object_member_);
}
bool DiffWorkspace::open_facts(std::shared_ptr<const ImageDiffFrame> frame, const QJsonObject& facts)
{
    const auto problem = facts["writing_problem"].toString();
    if (problem.isEmpty())
        return open_row(context_->project_scores()->row(std::move(frame), facts));
    if (show_open_diff(facts))
        return true;
    open_object(facts["input"].toString(), facts["member_identity"].toString());
    unread_row_text_ = QString("The diff of %1 cannot be opened. %2")
        .arg(printable_symbol_name(readable_symbol_name(facts["original_name"].toString(facts["name"].toString()))), problem);
    row_notice_->setText(unread_row_text_);
    row_notice_->show();
    return false;
}
void DiffWorkspace::offer_function_elsewhere(bool missing)
{
    const auto find = [this](const ImageDiffFrame& frame) {
        const auto id = selected_["symbol_id"].toString();
        if (!id.isEmpty())
            for (qsizetype n = 0; n < frame.symbols.native_count(); ++n)
                if (frame.symbols.value(n, QLatin1StringView("symbol_id")).toString() == id)
                    if (const auto row = frame.symbols.at(n).toObject(); row["base_symbol_index"].isDouble() &&
                        row["input"].toString() != selected_["input"].toString())
                        return row;
        return QJsonObject{};
    };
    // After a failed build the missing object can still come back with the function.
    const auto current = frame();
    const auto row = missing && failed_build_message_.isEmpty() && current ? find(*current) : QJsonObject{};
    if (row.isEmpty())
        return symbol_->set_function_elsewhere({});
    symbol_->set_function_elsewhere(row["input_display"].toString(row["input"].toString()), [this, find] {
        if (const auto now = frame())
            if (const auto facts = find(*now); !facts.isEmpty())
                open_row(context_->project_scores()->row(now, facts));
    });
}
std::shared_ptr<const ImageDiffFrame> DiffWorkspace::frame() const
{
    const auto basis = project_->published_frame();
    return basis ? context_->project_scores()->frame_for(basis) : nullptr;
}
std::shared_ptr<const ImageDiffFrame> DiffWorkspace::display_frame(const QString& path, const QString& member) const
{
    // In the default mode a focused frame exists only from a rebuild of the open object until the project
    // comparison that follows it is shown, so it is the newer result.
    if (!path.isEmpty())
        if (const auto selected = context_->project_scores()->focused_frame(path, member);
            selected && selected->capture.source == project_->mapping_source())
            return selected;
    return frame();
}

std::shared_ptr<const ImageDiffFrame> DiffWorkspace::current_object_frame() const
{
    return display_frame(object_path_, object_member_);
}

void DiffWorkspace::queue_pills()
{
    if (!isVisible() || pills_queued_)
        return;
    pills_queued_ = true;
    QTimer::singleShot(16, this,
                       [this]
                       {
                           pills_queued_ = false;
                           update_pills();
                       });
}
void DiffWorkspace::update_tree_action()
{
    update_review_notice();
    if (project_->affected_only() && !module_preview_key_.isEmpty()) {
        module_preview_key_.clear();
        module_preview_frame_.reset();
        ++module_request_;
        if (module_runner_)
            module_runner_->cancel();
    }
    const auto index = tree_->currentIndex();
    auto *done = shared_actions_.value("workspaceMarkObjectDone");
    if (!done || !tree_->isVisible())
        return;
    const auto edit_problem=mapping_edit_problem(frame());
    const bool available = edit_problem.isEmpty() && index.data(ObjectTreeModel::KindRole).toInt() == 2 &&
                           !index.data(ObjectTreeModel::UnitRole).toString().isEmpty();
    {
        const QSignalBlocker block(done);
        done->setChecked(index.data(ObjectTreeModel::DoneRole).toBool());
    }
    done->setEnabled(available);
    const auto reason = !edit_problem.isEmpty() ? edit_problem : available ? QString{}
                        : index.data(ObjectTreeModel::KindRole).toInt() == 2
                            ? QString::fromLatin1(tree_no_module_tip)
                            : QString("Choose an object first");
    done->setToolTip(reason);
    tree_reason_->setVisible(size_ == Object && edit_problem.isEmpty() &&
        index.data(ObjectTreeModel::KindRole).toInt() == 2 && !reason.isEmpty());
    if (auto *show = tree_show_mapper_)
    {
        const auto address = index.data(ObjectTreeModel::OriginalRole).toLongLong();
        show->setEnabled(index.isValid() && address >= 0 && address <= std::numeric_limits<std::uint32_t>::max());
        show->setToolTip(show->isEnabled() ? QString{} : QString("This row has no address in the original."));
    }
    if (auto *create = tree_create_module_)
    {
        const bool selected_object_is_open = !object_path_.isEmpty() && index.data(ObjectTreeModel::PathRole).toString() == object_path_ &&
            index.data(ObjectTreeModel::MemberRole).toString() == object_member_;
        if(!edit_problem.isEmpty()) {
            create->setEnabled(false);create->setToolTip(edit_problem);
            if (selected_object_is_open)
                object_->set_module_action(create->text(), false, edit_problem, review_notice_->isHidden());
            return;
        }
        const bool object = index.data(ObjectTreeModel::KindRole).toInt() == 2;
        if (!object || index.data(ObjectTreeModel::ModuleRole).toString().isEmpty())
        {
            module_preview_key_.clear();
            const auto facts = index.data(ObjectTreeModel::FactsRole).toJsonObject();
            const bool paired = facts["figures"].toObject()["counts"].toObject()["paired"].toInteger() > 0;
            const bool can_create = object && !facts.contains("writing_problem");
            create->setEnabled(can_create);
            create->setText("Create module…");
            create->setToolTip(!object ? QString("Choose an object first.") :
                facts.contains("writing_problem") ? facts["writing_problem"].toString() :
                paired ? QString{} : QString("Create module can review an empty module. Pair a symbol before adding it."));
            if (object && selected_object_is_open) object_->set_module_action(create->text(), can_create, create->toolTip());
        }
        else if (const auto facts = index.data(ObjectTreeModel::FactsRole).toJsonObject(); facts.contains("writing_problem"))
        {
            // An object being written has no current symbols to count, as without a module.
            module_preview_key_.clear();
            create->setText(QString("Add symbols to module %1…").arg(facts["module_name"].toString()));
            create->setEnabled(false);
            create->setToolTip(facts["writing_problem"].toString());
            if (selected_object_is_open) object_->set_module_action(create->text(), false, create->toolTip());
        }
        else if (project_->affected_only())
        {
            create->setText("Add symbols to module…");
            create->setEnabled(true);
            create->setToolTip("Open a review of the symbols and relocations that can be added.");
            if (selected_object_is_open)
                object_->set_module_action(create->text(), true, create->toolTip());
        }
        else
        {
            const auto path = index.data(ObjectTreeModel::PathRole).toString(),
                       member = index.data(ObjectTreeModel::MemberRole).toString();
            const auto current = frame();
            const auto key = path + QChar(0) + member + QChar(0) + QString::number(current->capture.generation);
            if (module_preview_key_ != key || module_preview_frame_.lock() != current)
            {
                module_preview_key_ = key;
                module_preview_frame_ = current;
                create->setProperty("cachedPreviewEligible", {});
                create->setText("Checking symbols to add\u2026");
                create->setEnabled(false);
                create->setToolTip("The symbols to add are being checked.");
                if (selected_object_is_open) object_->set_module_action(create->text(), false, create->toolTip());
                create_object_module(path, member, true);
            }
            else if (const auto eligible = create->property("cachedPreviewEligible"); eligible.isValid()) {
                create->setEnabled(eligible.toBool());
                create->setToolTip(create->isEnabled() ? QString{} : no_module_rows_text());
                if (selected_object_is_open) object_->set_module_action(create->text(), create->isEnabled(), create->toolTip());
            }
        }
    }
}
void DiffWorkspace::clear_review_notice()
{
    if (!review_row_text_.isEmpty() && row_notice_->text() == review_row_text_) {
        row_notice_->hide();
        row_notice_->clear();
    }
    review_path_.clear();
    review_member_.clear();
    review_message_.clear();
    review_row_text_.clear();
    review_notice_->hide();
}
void DiffWorkspace::end_preparing_review()
{
    if (!preparing_review_.isEmpty() && row_notice_->text() == preparing_review_) {
        row_notice_->hide();
        row_notice_->clear();
    }
    preparing_review_.clear();
}
void DiffWorkspace::update_review_notice()
{
    const bool same_object = size_ == Object && object_path_ == review_path_ && object_member_ == review_member_;
    review_notice_->setVisible(same_object && !review_message_.isEmpty());
    if (review_message_.isEmpty())
        return;
    const bool comparing = project_->comparison_queued_or_running() || context_->session().busy();
    const auto problem = mapping_edit_problem(frame());
    repeat_review_->setEnabled(problem.isEmpty() && !comparing);
    const QString next_step = output_reads().building() ? "Wait for the build to finish, then review again."
        : project_->comparison_queued_or_running() ? "Wait for the comparison to finish, then review again."
        : context_->session().busy() ? "Wait for the mapping change to finish, then review again."
        : !problem.isEmpty() ? "Compare your objects again to reopen the review." : QString{};
    repeat_review_->setToolTip(next_step);
    review_notice_->set_message(next_step.isEmpty() ? review_message_ : review_message_ + " " + next_step);
    // Project and Symbol have no review banner, so a review that closed there says why on the row notice.
    if ((size_ == Project || size_ == Symbol) && (row_notice_->text().isEmpty() || row_notice_->text() == review_row_text_)) {
        review_row_text_ = review_message_ + " Open the object to review again.";
        row_notice_->setText(review_row_text_);
        row_notice_->show();
    } else if (!review_row_text_.isEmpty() && row_notice_->text() == review_row_text_) {
        row_notice_->hide();
    }
}
void DiffWorkspace::update_build_notice()
{
    const bool building = output_reads().gui_building();
    // The Symbol page's own banner says more of a failed build of the open object.
    build_notice_->setVisible(building || (!failed_build_message_.isEmpty() &&
        !(size_ == Symbol && !showing_pair_page() && symbol_->reports_build_failure())));
    build_notice_->set_error(!building);
    if (building) {
        build_notice_->set_message("Scores out of date. Waiting for the running build to finish.");
        return;
    }
    if (failed_build_message_.isEmpty())
        return;
    const auto current = frame();
    if (current && current == before_build_)
        failed_build_scores_ = " Scores shown are from before the failed build.";
    else if (current && before_build_ && !project_->run_in_flight() && !current->inventory.empty()) {
        failed_build_scores_ = current->inventory == before_build_->inventory
            ? " The comparison after the build used the same objects."
            : " The comparison after the build used the objects found on disk.";
        before_build_.reset();
    }
    else if (!current && failed_build_scores_.isEmpty())
        failed_build_scores_ = " No project scores are shown. Comparing again reads the objects on disk.";
    qsizetype missing = 0, unreadable = 0;
    if (current && current != before_build_)
        for (const auto& value : current->document["writing_inputs"].toArray()) {
            missing += value.toObject()["missing"].toBool();
            unreadable += value.toObject()["unreadable"].toBool();
        }
    const auto count = [](qsizetype objects, const QString& problem) {
        return objects == 0 ? QString{}
            : objects == 1 ? QString(" 1 object is %1; its last scores are shown.").arg(problem)
                           : QString(" %1 objects are %2; their last scores are shown.").arg(objects).arg(problem);
    };
    const auto unread = count(missing, "missing") + count(unreadable, "unreadable");
    build_notice_->set_message(failed_build_message_ + (unread.isEmpty() ? failed_build_scores_ : unread));
}
struct DiffWorkspace::ObjectNamesReview {
    std::uint64_t request;
    std::optional<std::uint64_t> comparison;
    std::shared_ptr<const ImageDiffFrame> basis;
    QString path, member;
};

bool DiffWorkspace::showing_object_names_review(const ObjectNamesReview& review) const
{
    return isVisible() && size_ == Object && object_path_ == review.path && object_member_ == review.member &&
        object_names_request_ == review.request;
}

QString DiffWorkspace::object_names_review_problem(const ObjectNamesReview& review) const
{
    if (!showing_object_names_review(review))
        return "The object selection changed. Open the name review again.";
    if (const auto problem = mapping_edit_problem(review.basis); !problem.isEmpty())
        return problem;
    if (project_->mapping_source() != DiffTargetSource::Applied)
        return "Choose Applied mapping in Options before changing the mapping.";
    if (!review.comparison || frame() != review.basis || project_->comparison_request(*review.basis) != review.comparison)
        return "The comparison changed. Compare again and open the name review again.";
    return {};
}

void DiffWorkspace::reject_object_names_review(const ObjectNamesReview& review, const QString& problem)
{
    if (showing_object_names_review(review))
        object_->set_names_notice(problem);
    else if (isVisible())
        statusBar()->showMessage(QString("Name review for %1 canceled. %2").arg(review.path, problem), 5000);
}

void DiffWorkspace::apply_object_names()
{
    if (!isVisible() || size_ != Object || object_path_.isEmpty())
        return;
    const auto captured = frame();
    const ObjectNamesReview review{++object_names_request_, captured ? project_->comparison_request(*captured) : std::nullopt,
                                   captured, object_path_, object_member_};
    object_->set_names_notice({});
    if (const auto problem = object_names_review_problem(review); !problem.isEmpty()) {
        reject_object_names_review(review, problem);
        return;
    }
    QPointer<DiffWorkspace> self(this);
    context_->project_scores()->prepare_actions(captured, object_,
        [self, review](std::shared_ptr<const ImageDiffFrame> prepared, QString problem) {
            if (!self || !self->isVisible()) return;
            if (const auto stale = self->object_names_review_problem(review); !stale.isEmpty()) {
                self->reject_object_names_review(review, stale);
                return;
            }
            if (!problem.isEmpty() || !prepared || !prepared->native_report) {
                self->object_->set_names_notice(problem.isEmpty() ? QString("Compare again before reviewing names.") : problem);
                return;
            }
            std::vector<std::size_t> selected;
            for (const auto& value : prepared->document["inputs"].toArray()) {
                const auto input = value.toObject();
                if (input["path"] != review.path || input["member_identity"].toString() != review.member)
                    continue;
                for (const auto& index : input["apply_names_rows"].toArray())
                    selected.push_back(index.toInteger());
                break;
            }
            if (selected.empty()) {
                self->object_->set_names_notice("There are no names to apply for this object.");
                return;
            }
            const auto plan = std::make_shared<const diff::NameProposalPlan>(prepared->native_report->name_proposals);
            QPointer<ApplyNamesDialog> dialog = new ApplyNamesDialog(*plan, prepared->image_base, selected, self);
            const auto accepted = dialog->exec() == QDialog::Accepted;
            auto ticked = dialog && accepted ? dialog->ticked() : std::vector<std::size_t>{};
            delete dialog.data();
            if (!self || !self->isVisible() || ticked.empty()) return;
            if (const auto stale = self->object_names_review_problem(review); !stale.isEmpty()) {
                self->reject_object_names_review(review, stale);
                return;
            }
            const auto& basis = review.basis->capture;
            self->context_->session().apply_names(plan, std::move(ticked), basis.generation, basis.epoch,
                [self, review](Session::NamesApplyResult outcome) {
                    if (!self || !self->showing_object_names_review(review) ||
                        self->project_->mapping_source() != DiffTargetSource::Applied ||
                        self->context_->session().revision_epoch() != review.basis->capture.epoch)
                        return;
                    const auto message = outcome.error.isEmpty() ? outcome.refused.join("; ")
                        : (outcome.applied ? QStringLiteral("Names were applied, but the view could not update: ")
                                           : QStringLiteral("Names were not applied: ")) + outcome.error;
                    self->object_->set_names_notice(message);
                });
        });
}

struct DiffWorkspace::ModuleReviewRequest {
    std::uint64_t serial, comparison;
    std::shared_ptr<const ImageDiffFrame> basis;
    QString path, member;
};

bool DiffWorkspace::can_open_module_review() const
{
    return isVisible() && isActiveWindow() && context_->project_scores()->focused() &&
        !QApplication::activeModalWidget();
}

void DiffWorkspace::revoke_module_review_launch()
{
    if (module_review_launch_) {
        module_review_launch_->store(false);
        module_review_launch_.reset();
    }
}

std::function<bool()> DiffWorkspace::admit_module_review_work(bool preparing_inputs)
{
    // Revocation is one-way for each queued job, even if focus returns before the worker starts it.
    revoke_module_review_launch();
    module_review_launch_ = std::make_shared<std::atomic_bool>(can_open_module_review());
    return [permit = module_review_launch_, observer = observe_module_review_work_, preparing_inputs] {
        if (observer) observer(preparing_inputs, false);
        if (!permit->exchange(false)) return false;
        if (observer) observer(preparing_inputs, true);
        return true;
    };
}

void DiffWorkspace::cancel_module_review()
{
    ++review_request_;
    revoke_module_review_launch();
    if (review_runner_)
        review_runner_->cancel();
    if (std::exchange(pending_module_review_, {}))
        statusBar()->removeWidget(open_module_review_);
    end_preparing_review();
}

QString DiffWorkspace::module_review_problem(const ModuleReviewRequest& review) const
{
    const auto &basis = review.basis;
    const auto &session = context_->session();
    if (session.info().generation != basis->capture.generation || session.revision_epoch() != basis->capture.epoch)
        return QString("The mapping changed while the review of %1 was prepared. Open the review again.").arg(review.path);
    if (frame() != basis || project_->comparison_request(*basis) != review.comparison)
        return "The comparison changed while the review was prepared. Compare again and open a new review.";
    if (auto reason = mapping_edit_problem(basis); !reason.isEmpty())
        return reason;
    const auto facts = model_->find(review.path, review.member).data(ObjectTreeModel::FactsRole).toJsonObject();
    if (const auto writing = facts["writing_problem"].toString(); !writing.isEmpty())
        return writing;
    const auto &options = basis->options;
    const auto file = options.rebuilt_root ? *options.rebuilt_root / native_path(review.path)
                                           : options.rebuilt_object.value_or(std::filesystem::path{});
    auto path = review.path;
    path.replace(u'\\', u'/');
    const auto at = std::ranges::find(basis->inventory, utf8(review.path), &diff::ImageObjectStamp::path);
    if (model_->changed_paths().contains(path) || facts["scores_out_of_date"].toBool() ||
        file.empty() || at == basis->inventory.end() || !at->valid ||
        diff::image_object_stamp(file, at->path, at->member) != *at)
        return QString("%1 changed or moved after the preview. Compare this object again and open a new preview.").arg(review.path);
    return {};
}

void DiffWorkspace::defer_module_review(std::shared_ptr<const ModuleReviewRequest> review, std::function<void()> next)
{
    if (review->serial != review_request_ || !isVisible())
        return;
    open_module_review_->setToolTip(QString("Open the review of %1.").arg(review->path));
    const bool insert_button = !pending_module_review_;
    pending_module_review_ = [this, review = std::move(review), next = std::move(next)]() mutable {
        continue_module_review(std::move(review), std::move(next));
    };
    // QStatusBar reserves height for registered widgets even when they are hidden.
    if (insert_button)
        statusBar()->addPermanentWidget(open_module_review_);
    open_module_review_->show();
}

void DiffWorkspace::continue_module_review(std::shared_ptr<const ModuleReviewRequest> review, std::function<void()> next)
{
    if (review->serial != review_request_ || !isVisible())
        return;
    if (!can_open_module_review()) {
        defer_module_review(std::move(review), std::move(next));
        return;
    }
    const auto problem = module_review_problem(*review);
    if (!problem.isEmpty()) {
        row_notice_->setText(problem);
        row_notice_->show();
        return;
    }
    next();
}

void DiffWorkspace::create_object_module(QString path, QString member, bool preview_only, QString symbol)
{
    if (!preview_only)
        cancel_module_review();
    const auto captured = frame();
    const auto problem = mapping_edit_problem(captured);
    if (!problem.isEmpty()) {
        if (!preview_only) {
            row_notice_->setText(problem);
            row_notice_->show();
        }
        return;
    }
    if (preview_only) {
        if (context_->project_scores()->focused())
            plan_object_module(path, member, symbol, captured);
        return;
    }
    if (path == review_path_ && member == review_member_)
        clear_review_notice();
    const auto comparison = project_->comparison_request(*captured);
    if (!comparison) {
        row_notice_->setText("The comparison no longer matches Inputs or Options. Compare again before opening a review.");
        row_notice_->show();
        return;
    }
    const auto review = std::make_shared<const ModuleReviewRequest>(ModuleReviewRequest{
        review_request_, *comparison, captured, path, member});
    continue_module_review(review, [this, path, member, symbol, captured, review] {
        plan_object_module(path, member, symbol, captured, review);
    });
}

void DiffWorkspace::plan_object_module(QString path, QString member, QString symbol,
                                      std::shared_ptr<const ImageDiffFrame> captured,
                                      std::shared_ptr<const ModuleReviewRequest> review, bool prepared)
{
    const bool preview_only = !review;
    if (preview_only && project_->affected_only())
        return;
    const auto recipe = captured->inputs.create_module_capture();
    if (!recipe)
    {
        if (!prepared && captured->inputs.fully_resident()) {
            QPointer<DiffWorkspace> self(this);
            std::function<void()> deferred;
            if (review)
                deferred = [self, review, captured, path, member, symbol] {
                    self->defer_module_review(review, [self, review, captured, path, member, symbol] {
                        self->plan_object_module(path, member, symbol, captured, review);
                    });
                };
            context_->project_scores()->prepare_actions(captured, this,
                [self, captured, path, member, symbol, review](std::shared_ptr<const ImageDiffFrame> source, QString problem) {
                    if (!self) return;
                    auto resume = [self, source = std::move(source), path, member, symbol, review, problem = std::move(problem)] {
                        if (source) self->plan_object_module(path, member, symbol, source, review, true);
                        else if (review) {
                            self->row_notice_->setText(problem);
                            self->row_notice_->show();
                        }
                    };
                    if (review)
                        self->continue_module_review(review, std::move(resume));
                    else if (self->context_->project_scores()->focused() && captured == self->frame())
                        resume();
                }, ProjectScores::ActionPreparation::ModuleReview,
                review ? admit_module_review_work(true) : std::function<bool()>{}, std::move(deferred));
            return;
        }
        if (preview_only)
        {
            auto *action = tree_create_module_;
            action->setText("Add symbols to module\u2026");
            action->setToolTip("Compare this object again to prepare Add to module.");
        }
        else
        {
            row_notice_->setText("Compare this object again to prepare Create module.");
            row_notice_->show();
        }
        return;
    }
    std::vector<std::string> keys;
    for (const auto &input : recipe->objects)
        if (text(input.path) == path && text(input.member) == member)
        {
            keys.push_back(input.key);
            break;
        }
    if (keys.empty())
        return;
    auto &runner = preview_only ? module_runner_ : review_runner_;
    if (!runner)
        runner = std::make_unique<LatestTaskRunner>(preview_only ? "workspace-module-count" : "workspace-module-review",
                                                    QThread::LowPriority);
    auto plan = std::make_shared<diff::CreateModulePlan>();
    const auto request = preview_only ? ++module_request_ : review->serial;
    if (!preview_only) {
        preparing_review_ = QString("Preparing the review of %1…").arg(path);
        row_notice_->setText(preparing_review_);
        row_notice_->show();
    }
    QPointer<DiffWorkspace> self(this);
    auto finish =
        [self, captured, plan, path, member, preview_only, review, symbol_id = symbol](std::exception_ptr error)
        {
            if (error) {
                if (!preview_only) {
                    try {
                        std::rethrow_exception(error);
                    } catch (const std::exception &problem) {
                        self->row_notice_->setText(QString::fromUtf8(problem.what()));
                        self->row_notice_->show();
                    }
                }
                return;
            }
            const auto preview = QJsonDocument::fromJson(QByteArray::fromStdString(plan->preview().dump())).object();
            const auto counts = preview["counts"].toObject();
            if (preview_only)
            {
                // A count made for a comparison that a refresh has replaced is not shown; the tree counts again.
                if (self->tree_->currentIndex().data(ObjectTreeModel::PathRole).toString() != path ||
                    self->tree_->currentIndex().data(ObjectTreeModel::MemberRole).toString() != member ||
                    self->module_preview_frame_.lock() != self->frame())
                    return;
                const auto objects = preview["objects"].toArray();
                auto name =
                    objects.isEmpty() ? QString{} : objects.first().toObject()["module"].toObject()["name"].toString();
                if (name.isEmpty())
                    for (const auto &value : captured->document["inputs"].toArray())
                    {
                        const auto input = value.toObject();
                        if (input["path"] == path && input["member_identity"].toString() == member)
                        {
                            name = input["module_name"].toString();
                            break;
                        }
                    }
                auto *action = self->tree_create_module_;
                const auto rows = objects.isEmpty() ? QJsonArray{} : objects.first().toObject()["review_rows"].toArray();
                // Symbols and constants to add, and relocations your object proves for data the module already owns.
                qsizetype available = 0, relocations = 0, constants = 0;
                for (const auto &value : rows) {
                    const auto row = value.toObject();
                    (row.contains("constants") ? constants : available) += row["selectable"].toBool();
                    for (const auto &relocation : row["relocations"].toArray())
                        relocations += relocation.toObject()["selectable"].toBool();
                }
                const bool any = available + relocations + constants > 0;
                action->setProperty("cachedPreviewEligible", any);
                action->setText(!any ? QString("Add symbols to module %1…").arg(name)
                                    : QString("Add %1 to module %2…").arg(review_count_text(available, relocations, constants), name));
                action->setEnabled(any);
                action->setToolTip(action->isEnabled() ? QString{} : no_module_rows_text());
                if (self->object_path_ == path && self->object_member_ == member)
                    self->object_->set_module_action(action->text(), action->isEnabled(), action->toolTip());
                return;
            }
            const auto inputs = captured->document["inputs"].toArray();
            const auto corresponding = std::ranges::find_if(inputs, [&](const auto& value) {
                const auto input = value.toObject();
                return input["path"] == path && input["member_identity"].toString() == member;
            });
            const auto input = corresponding == inputs.end() ? QJsonObject{} : (*corresponding).toObject();
            const bool creating = !input["module_id"].isString();
            const bool has_pairs = input["figures"].toObject()["counts"].toObject()["paired"].toInteger() > 0;
            const bool can_create = counts["modules"].toInteger() > 0;
            const auto objects = preview["objects"].toArray();
            const auto module = objects.isEmpty() ? QJsonObject{} : objects.first().toObject()["module"].toObject();
            const auto proposed_name = module["name"].toString();
            const auto suggested = QString::fromStdU16String(native_path(path).replace_extension().generic_u16string());
            const auto module_name = proposed_name.isEmpty()
                ? (creating ? suggested : input["module_name"].toString()) : proposed_name;
            const auto module_id = utf8(module["id"].toString());
            const auto &summaries = self->context_->session().info().module_summaries;
            const auto target = std::ranges::find(summaries, module_id, &ModuleSummary::id);
            const auto previous_module = target == summaries.end() ? std::nullopt : std::optional(*target);
            QPointer<QDialog> dialog = new QDialog(self);
            dialog->setObjectName("workspaceCreateModuleReview");
            dialog->setWindowModality(Qt::WindowModal);
            dialog->setWindowTitle(creating ? QString("Create module") : QString("Add to module"));
            dialog->setMinimumWidth(ui::wide_review_width);
            auto *layout = new QVBoxLayout(dialog);
            layout->setContentsMargins(ui::panel_margins);
            layout->setSpacing(ui::spacing_group);
            const auto review_rows = objects.isEmpty() ? QJsonArray{} : objects.first().toObject()["review_rows"].toArray();
            const bool symbols_to_tick = std::ranges::any_of(review_rows, [](const auto& row) {
                return row.toObject()["selectable"].toBool() && !row.toObject().contains("constants");
            });
            const bool constants_to_tick = std::ranges::any_of(review_rows, [](const auto& row) {
                return row.toObject()["selectable"].toBool() && row.toObject().contains("constants");
            });
            const bool relocations_to_tick = std::ranges::any_of(review_rows, [](const auto& row) {
                return std::ranges::any_of(row.toObject()["relocations"].toArray(), [](const auto& relocation) {
                    return relocation.toObject()["selectable"].toBool();
                });
            });
            // One symbol's review, for data the module already owns, with nothing your object proves that is new.
            const auto owned_data = [&]() -> QString {
                if (creating || symbol_id.isEmpty() || symbols_to_tick || relocations_to_tick || review_rows.size() != 1) return {};
                const auto& revision = captured->capture.revision;
                const auto* original = find_by_id(nullptr, revision.symbols(), std::string_view(utf8(symbol_id)));
                const auto* owner = original && !original->contribution_id.empty()
                    ? find_by_id(nullptr, revision.contributions(), original->contribution_id) : nullptr;
                if (!owner || owner->module_id != utf8(input["module_id"].toString()) || original->kind == SymbolKind::Function)
                    return {};
                return review_rows.first().toObject()["object_name"].toString();
            }();
            auto *note = new QLabel(creating
                ? QString(constants_to_tick ? "Create module adds %1 to the mapping. The module will own the ticked symbols and constants."
                                            : "Create module adds %1 to the mapping. The module will own the ticked symbols.").arg(module_name)
                : !owned_data.isEmpty()
                    ? QString("Your object proves no relocations for %1 that the mapping does not already have.").arg(owned_data)
                : constants_to_tick
                    ? QString("Add the ticked %1 to module %2 in the mapping.")
                          .arg(symbols_to_tick && relocations_to_tick ? "symbols, constants and relocations"
                               : symbols_to_tick ? "symbols and constants" : relocations_to_tick ? "constants and relocations" : "constants", module_name)
                : relocations_to_tick && symbols_to_tick
                    ? QString("Add the ticked symbols and relocations to module %1 in the mapping.").arg(module_name)
                : relocations_to_tick ? QString("Add the ticked relocations to module %1 in the mapping.").arg(module_name)
                : QString("Add the ticked symbols to module %1 in the mapping.").arg(module_name), dialog);
            note->setTextFormat(Qt::PlainText);
            note->setWordWrap(true);
            if (creating && std::ranges::none_of(review_rows, [](const auto& row) {
                    return row.toObject()["selectable"].toBool();
                })) {
                note->setText((has_pairs
                    ? QString("No paired symbols can be added to %1. See the reason beside each symbol.")
                    : QString("None of this object's symbols are paired with the original. Use Pair with… first to add symbols to module \"%1\"."))
                    .arg(module_name));
            }
            layout->addWidget(note);
            if (creating) {
                if (!proposed_name.isEmpty() && proposed_name != suggested) {
                    auto* collision = new QLabel(
                        QString("A module named %1 already exists. The new module will be called %2.").arg(suggested, module_name),
                        dialog);
                    collision->setTextFormat(Qt::PlainText);
                    collision->setWordWrap(true);
                    layout->addWidget(collision);
                }
            }
            // Pointers of ticked symbols that stay numbers: Export module writes the original's bytes there.
            auto *numbers = new QLabel(dialog);
            numbers->setObjectName("workspaceCreateModuleNumbers");
            numbers->setTextFormat(Qt::PlainText);
            numbers->setWordWrap(true);
            ui::set_text_tone(*numbers, ui::TextTone::Warning);
            layout->addWidget(numbers);
            auto *rows = new QTreeWidget(dialog);
            rows->setObjectName("workspaceCreateModuleRows");
            rows->setHeaderLabels({"Name in the mapping", "Name in your object", "Before", "After", "Reason"});
            configure_result_tree(*rows);
            rows->setItemDelegateForColumn(4, new ReviewReasonDelegate(*rows));
            connect(rows->header(), &QHeaderView::sectionResized, rows, [rows](int column) {
                if (column == 4) rows->doItemsLayout();
            }, Qt::QueuedConnection);
            layout->addWidget(rows, 1);
            // Leaf rows that can be ticked: symbols, and relocations your object proves for data the module owns.
            std::vector<QTreeWidgetItem *> choices, relocations;
            // Of the choices, the ranges of constants without a name.
            QSet<const QTreeWidgetItem *> constant_rows;
            // Pointers left as numbers of each symbol row that can be ticked, and of rows that cannot.
            QHash<const QTreeWidgetItem *, qsizetype> row_numbers;
            qsizetype fixed_numbers = 0;
            // A symbol row's stored pointers to statics this object adds, by the static's symbol ID: each is left as a
            // number while its static is not ticked, as Apply then does.
            QHash<const QTreeWidgetItem *, QStringList> row_statics;
            QHash<QString, const QTreeWidgetItem *> choice_by_id;
            std::vector<const QTreeWidgetItem *> number_rows;
            // Symbol rows that cannot be ticked themselves, with the relocation rows under them that can. Their box
            // shows and sets only those rows; a muted row has no box.
            QHash<QTreeWidgetItem *, std::vector<QTreeWidgetItem *>> groups;
            const auto group_state = [](const std::vector<QTreeWidgetItem *> &leaves) {
                const auto on = std::ranges::count_if(leaves, [](const auto *leaf) { return leaf->checkState(0) == Qt::Checked; });
                return on == 0 ? Qt::Unchecked : on == std::ssize(leaves) ? Qt::Checked : Qt::PartiallyChecked;
            };
            const auto score = [](const QJsonValue &value) {
                return value.isDouble() ? QString::fromStdString(diff::format_percent(std::clamp(value.toDouble(), 0.0, 100.0))) + '%' : QString("Defined, no score");
            };
            QSet<QString> marked;
            for (const auto index : captured->object_rows.value({path, member})) {
                const auto symbol = captured->symbols[index].toObject();
                if (symbol["own"].toBool())
                    marked.insert(symbol["name"].toString());
            }
            for (const auto &value : preview["objects"].toArray())
            {
                const auto object = value.toObject();
                auto *parent =
                    new QTreeWidgetItem(rows, {object["module"].toObject()["name"].toString(), path});
                for (const auto &item : object["review_rows"].toArray())
                {
                    const auto symbol = item.toObject();
                    const auto name = symbol["object_name"].toString();
                    const bool selectable = symbol["selectable"].toBool();
                    const bool would_drop = symbol["score_drops"].toBool() && !symbol["ticked"].toBool();
                    const auto before = symbol["before"];
                    const auto after = symbol[would_drop ? "included_after" : "after"];
                    // The core's sentence for the row's code, as the command line and the service show it, without the
                    // object's path that this review already shows.
                    auto reason = symbol["reason"].toString();
                    if (reason.startsWith(path + ": "))
                        reason.remove(0, path.size() + 2);
                    // The mark is the GUI's own pointer: the core reports such a symbol only by its code.
                    if (marked.contains(name))
                        reason = QString("%1 is marked Not in the original, so the module will leave it out.").arg(name);
                    if (would_drop && symbol["code"].toString() != "owner-not-certain")
                        reason = QString("Match drops from %1 to %2. Tick the row to include it.").arg(score(before), score(after));
                    // The note on pointers left as numbers is the reason's second line.
                    const auto note_text = symbol["note"].toString();
                    const auto shown = note_text.isEmpty() ? reason : reason.isEmpty() ? note_text : reason + "\n" + note_text;
                    QStringList explained;
                    for (const auto &line : {reason, note_text})
                        if (!line.isEmpty()) explained << line.toHtmlEscaped();
                    const auto left = symbol["left_as_numbers"].toArray();
                    for (const auto &number : left)
                        explained << number.toObject()["reason"].toString().toHtmlEscaped();
                    const auto explanation = explained.join("<br>");
                    const bool constants = symbol.contains("constants");
                    auto *row = new QTreeWidgetItem(parent, {constants ? QString("(no name)") : symbol["mapping_name"].toString(),
                        symbol["object_name"].toString(), constants ? QString{} : score(before), constants ? QString{} : score(after), shown});
                    for (int column = 0; column < 2; ++column)
                        row->setToolTip(column, name_tooltip(row->text(column)));
                    if (!constants) {
                        row->setToolTip(2, QString("Match, excusing mapping: %1").arg(score(symbol["before_code"])));
                        row->setToolTip(3, QString("Match, excusing mapping: %1")
                            .arg(score(symbol[would_drop ? "included_after_code" : "after_code"])));
                    }
                    if (before.isDouble()) row->setForeground(2, ui::tone_color(score_tone(before.toDouble())));
                    if (after.isDouble()) row->setForeground(3, ui::tone_color(would_drop ? ui::TextTone::Warning : score_tone(after.toDouble())));
                    row->setToolTip(4, explanation);
                    const auto proven = symbol["relocations"].toArray();
                    const bool tickable_relocations = std::ranges::any_of(proven, [](const auto &relocation) {
                        return relocation.toObject()["selectable"].toBool();
                    });
                    if (selectable) {
                        row->setCheckState(0, symbol["ticked"].toBool() ? Qt::Checked : Qt::Unchecked);
                        row->setFlags(row->flags() | Qt::ItemIsUserCheckable);
                        row->setData(0, Qt::UserRole, symbol["symbol"].toString());
                        // A pointer to a static of this object counts only while that static is not ticked: one
                        // stored now and dropped by an untick, or one left as a number until the static is ticked.
                        QStringList statics;
                        for (const auto &pointer : symbol["pointers_to_statics"].toArray())
                            statics << pointer.toObject()["static"].toString();
                        qsizetype own_numbers = 0;
                        for (const auto &number : left) {
                            const auto target = number.toObject()["static"].toString();
                            if (target.isEmpty()) ++own_numbers;
                            else statics << target;
                        }
                        row_numbers.insert(row, own_numbers);
                        if (!statics.isEmpty()) row_statics.insert(row, statics);
                        if (!left.isEmpty() || !statics.isEmpty()) number_rows.push_back(row);
                        choice_by_id.insert(symbol["symbol"].toString(), row);
                        choices.push_back(row);
                        if (constants) constant_rows.insert(row);
                    } else {
                        fixed_numbers += left.size();
                        // A row with relocations to tick stays enabled, since a disabled row disables its children. Its
                        // box follows those rows only (no automatic tristate, which would count the muted ones).
                        row->setFlags(tickable_relocations
                            ? (row->flags() | Qt::ItemIsUserCheckable) & ~Qt::ItemIsSelectable
                            : row->flags() & ~(Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsUserCheckable));
                        for (int column = 0; column < rows->columnCount(); ++column) {
                            row->setForeground(column, ui::tone_color(ui::TextTone::Muted));
                            row->setToolTip(column, explanation);
                        }
                    }
                    // Relocations your object proves for data the module already owns, one row per place.
                    const auto place_name = symbol["mapping_name"].toString(symbol["object_name"].toString());
                    for (const auto &proof : proven) {
                        const auto relocation = proof.toObject();
                        const auto target_text = review_target_text(relocation["target_name"].toString(),
                                                               relocation["addend"].toInteger());
                        const auto earlier = relocation["before"].toString();
                        const auto other = relocation["before_target"].toString();
                        const bool tickable = relocation["selectable"].toBool();
                        auto reason_text = relocation["reason"].toString();
                        if (relocation["score_drops"].toBool()) reason_text += " Tick the row to include it.";
                        auto *child = new QTreeWidgetItem(row, {
                            QString("%1 +%2").arg(place_name).arg(relocation["offset"].toInteger(), 0, 16), target_text,
                            earlier == "number" ? QString("Number") : earlier == "no-target" ? QString("Relocation with no target")
                                : other.isEmpty() ? QString("Relocation") : QString("Relocation to %1").arg(other),
                            relocation["change"].toString() == "none" ? QString("No change") : QString("Relocation to %1").arg(target_text),
                            reason_text});
                        if (tickable) {
                            child->setFlags(child->flags() | Qt::ItemIsUserCheckable);
                            child->setCheckState(0, relocation["ticked"].toBool() ? Qt::Checked : Qt::Unchecked);
                            child->setData(0, Qt::UserRole, relocation["id"].toString());
                            if (!reason_text.isEmpty()) child->setToolTip(4, reason_text.toHtmlEscaped());
                            relocations.push_back(child);
                            if (!selectable) groups[row].push_back(child);
                        } else {
                            child->setFlags(child->flags() & ~(Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsUserCheckable));
                            for (int column = 0; column < rows->columnCount(); ++column) {
                                child->setForeground(column, ui::tone_color(ui::TextTone::Muted));
                                child->setToolTip(column, reason_text.toHtmlEscaped());
                            }
                        }
                    }
                    if (const auto group = groups.constFind(row); group != groups.constEnd())
                        row->setCheckState(0, group_state(*group));
                }
            }
            // Only the reason goes over several lines. A long name is cut at its end instead of behind its first word.
            rows->setWordWrap(false);
            rows->setUniformRowHeights(false);
            // Relocation rows are laid out when their symbol is opened.
            rows->expandToDepth(0);
            // Sized once: ticking a group changes every row in it.
            fit_columns_once(*rows, {2, 3});
            for (int column = 0; column < 2; ++column)
                fit_name_column(*rows, column);
            leave_room_for_reasons(*rows);
            rows->setMinimumHeight(rows->fontMetrics().height() * ui::names_review_min_rows * 3);
            auto *counts_line = new QLabel(dialog);
            counts_line->setObjectName("workspaceCreateModuleCounts");
            counts_line->setTextFormat(Qt::PlainText);
            counts_line->setWordWrap(true);
            layout->addWidget(counts_line);
            auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, dialog);
            auto *apply = buttons->addButton(QString{}, QDialogButtonBox::AcceptRole);
            apply->setObjectName("workspaceCreateModuleConfirm");
            apply->setProperty("primary", true);
            // Running counts: each change of a leaf row's tick moves them by one, so ticking a symbol with N
            // relocations costs N.
            QHash<const QTreeWidgetItem *, bool> ticked_rows;
            qsizetype ticked_symbols = 0, ticked_relocations = 0, ticked_constants = 0;
            for (const auto *row : choices) {
                const bool on = row->checkState(0) == Qt::Checked;
                ticked_rows.insert(row, on);
                (constant_rows.contains(row) ? ticked_constants : ticked_symbols) += on;
            }
            for (const auto *row : relocations) {
                const bool on = row->checkState(0) == Qt::Checked;
                ticked_rows.insert(row, on);
                ticked_relocations += on;
            }
            const auto in_mapping = counts["relocations_in_mapping"].toInteger();
            const auto update_count = [&] {
                const auto selected = review_count_text(ticked_symbols, ticked_relocations, ticked_constants);
                apply->setText(creating ? QString("Create module with %1").arg(review_count_text(ticked_symbols, 0, ticked_constants))
                                        : QString("Add %1 to module %2").arg(selected, module_name));
                apply->setEnabled(can_create || ticked_symbols + ticked_relocations + ticked_constants > 0);
                // Pointers of ticked rows left as numbers: their own, and those to statics that are not ticked.
                qsizetype warned = 0, warned_rows = 0;
                const QTreeWidgetItem *warned_row = nullptr;
                for (const auto *row : number_rows) {
                    if (row->checkState(0) != Qt::Checked) continue;
                    auto count = row_numbers.value(row);
                    for (const auto &id : row_statics.value(row)) {
                        const auto *target = choice_by_id.value(id);
                        count += !target || target->checkState(0) != Qt::Checked;
                    }
                    if (!count) continue;
                    warned += count;
                    ++warned_rows;
                    warned_row = row;
                }
                const auto left = fixed_numbers + warned;
                QStringList line;
                if (ticked_symbols + ticked_relocations + ticked_constants) line << selected + " ticked.";
                if (left) line << (left == 1 ? QString("1 pointer is left as a number.")
                                             : QString("%1 pointers are left as numbers.").arg(left));
                if (in_mapping) line << (in_mapping == 1 ? QString("1 relocation is already in the mapping.")
                                                         : QString("%1 relocations are already in the mapping.").arg(in_mapping));
                counts_line->setText(line.join(' '));
                counts_line->setVisible(!line.isEmpty());
                const auto symbol_name = warned_rows == 1 ? warned_row->text(1) : QString{};
                numbers->setText(warned == 0 ? QString{}
                    : warned == 1 ? QString("1 pointer in %1 is left as a number. Export module writes the original's bytes there.").arg(symbol_name)
                    : warned_rows == 1
                        ? QString("%1 pointers in %2 are left as numbers. Export module writes the original's bytes there.").arg(warned).arg(symbol_name)
                        : QString("%1 pointers in %2 data symbols are left as numbers. Export module writes the original's bytes there.")
                              .arg(warned).arg(warned_rows));
                numbers->setVisible(warned != 0);
            };
            update_count();
            bool syncing = false;
            connect(rows, &QTreeWidget::itemChanged, dialog, [&](QTreeWidgetItem *item, int column) {
                if (column != 0) return;
                if (const auto group = groups.constFind(item); group != groups.constEnd()) {
                    // A click on a symbol row's box ticks or unticks the relocation rows under it that can be ticked.
                    const auto state = item->checkState(0);
                    if (syncing || state == group_state(*group)) return;
                    syncing = true;
                    for (auto *leaf : *group) leaf->setCheckState(0, state == Qt::Unchecked ? Qt::Unchecked : Qt::Checked);
                    item->setCheckState(0, group_state(*group));
                    syncing = false;
                    return;
                }
                // Only leaf rows count.
                const auto known = ticked_rows.find(item);
                if (known == ticked_rows.end()) return;
                const bool on = item->checkState(0) == Qt::Checked;
                if (*known == on) return;
                *known = on;
                const bool is_symbol = item->data(0, Qt::UserRole).isValid() && row_numbers.contains(item);
                (constant_rows.contains(item) ? ticked_constants : is_symbol ? ticked_symbols : ticked_relocations) += on ? 1 : -1;
                if (auto *parent = item->parent(); !syncing && groups.contains(parent)) {
                    syncing = true;
                    parent->setCheckState(0, group_state(groups.value(parent)));
                    syncing = false;
                }
                update_count();
            });
            layout->addWidget(buttons);
            connect(buttons, &QDialogButtonBox::accepted, dialog, &QDialog::accept);
            connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
            connect(&self->context_->session(), &Session::infoChanged, dialog, [self, dialog, captured, previous_module, path, member] {
                if (!self || !dialog) return;
                const auto &session = self->context_->session();
                if (session.info().generation == captured->capture.generation &&
                    session.revision_epoch() == captured->capture.epoch) return;
                bool module_changed = false;
                if (previous_module) {
                    const auto &current = session.info().module_summaries;
                    const auto target = std::ranges::find(current, previous_module->id, &ModuleSummary::id);
                    module_changed = target == current.end() || target->name != previous_module->name ||
                        target->object_path != previous_module->object_path || target->units != previous_module->units ||
                        target->library != previous_module->library || target->contributions != previous_module->contributions ||
                        target->start != previous_module->start || target->bytes != previous_module->bytes;
                }
                self->review_path_ = path;
                self->review_member_ = member;
                self->review_message_ = module_changed ? "The module changed while the review was open."
                                                       : "The mapping changed while the review was open.";
                if (self->row_notice_->isHidden())
                    self->row_notice_->clear();
                self->update_tree_action();
                dialog->reject();
            });
            const auto outcome = dialog->exec();
            // Symbol IDs and relocation row IDs in one list. Ticks equal to the preview's go through unchanged.
            std::vector<StableId> ticked;
            if (dialog && outcome == QDialog::Accepted)
                for (const auto &leaves : {choices, relocations})
                    for (const auto *row : leaves)
                        if (row->checkState(0) == Qt::Checked) ticked.push_back(utf8(row->data(0, Qt::UserRole).toString()));
            delete dialog.data();
            if (!self || outcome != QDialog::Accepted || review->serial != self->review_request_ || !self->isVisible())
                return;
            if (const auto problem = self->module_review_problem(*review); !problem.isEmpty()) {
                self->row_notice_->setText(problem);
                self->row_notice_->show();
                return;
            }
            self->context_->session().apply_created_modules(*plan, std::move(ticked), captured->capture.generation,
                captured->capture.epoch, [self](QString reason) {
                    if (!self) return;
                    self->row_notice_->setText(reason);
                    self->row_notice_->setVisible(!reason.isEmpty());
                });
        };
    auto deferred = std::make_shared<bool>(false);
    auto admit = review ? admit_module_review_work(false) : std::function<bool()>{};
    runner->submit(
        [captured, keys = std::move(keys), plan, symbol, preview_only, admit = std::move(admit), deferred](std::stop_token stop)
        {
            if (admit && !admit()) {
                *deferred = true;
                return;
            }
            NativeTaskControl control;
            control.stop_token = stop;
            // A click in the tree only counts the rows for the action's text, so it runs no score trial.
            *plan = diff::plan_create_module(captured->capture.revision, *captured->capture.image, captured->inputs,
                                             keys, &control, utf8(symbol),
                                             preview_only ? diff::CreateModulePreview::CountOnly
                                                          : diff::CreateModulePreview::Full);
        },
        [self, request, captured, review, path, member, symbol, deferred,
         finish = std::move(finish)](std::exception_ptr error, auto)
        {
            if (!self || request != (review ? self->review_request_ : self->module_request_))
                return;
            if (review) {
                self->end_preparing_review();
                if (*deferred) {
                    self->defer_module_review(review, [self, captured, review, path, member, symbol] {
                        self->plan_object_module(path, member, symbol, captured, review);
                    });
                } else {
                    self->continue_module_review(review, [finish, error] { finish(error); });
                }
            } else if (self->context_->session().info().generation == captured->capture.generation &&
                       self->context_->session().revision_epoch() == captured->capture.epoch) {
                finish(error);
            }
        });
}
void DiffWorkspace::run_row_action(QString action, QJsonObject facts)
{
    if (const auto problem = mapping_edit_problem(frame()); !problem.isEmpty() && project_->affected_only()) {
        row_notice_->setText(problem);
        row_notice_->show();
        return;
    }
    const auto row = context_->project_scores()->row(display_frame(facts["input"].toString(), facts["member_identity"].toString()), facts);
    if (!row)
    {
        row_notice_->setText("This action is not available for this row. Choose its current row and try again.");
        row_notice_->show();
        return;
    }
    open_row(row);
    row_action_ = RowAction{std::move(action), facts, context_->session().info().generation};
    const auto shown = symbol_->property("projectRowFacts").toJsonObject();
    if (!shown.isEmpty())
        row_presented(shown, {});
}
void DiffWorkspace::row_presented(QJsonObject facts, QString problem)
{
    if (!facts.isEmpty() && facts != symbol_->property("projectRowFacts").toJsonObject())
        return;
    if (!facts.isEmpty() && size_ == Symbol)
    {
        selected_ = facts;
        const auto path = facts["input"].toString();
        auto member = facts["member_identity"].toString();
        if (const auto scoped = display_frame(path, member); scoped && scoped->options.focus_object)
            member = text(scoped->options.focus_object->second);
        if (object_path_ != path || object_member_ != member) {
            object_frame_.reset();
            object_member_name_ = facts["member_name"].toString();
        }
        object_path_ = path;
        object_member_ = std::move(member);
        project_->set_focused_object(object_path_, object_member_);
        update_object_frame();
        update_selection();
    }
    if (row_action_)
    {
        const auto request = std::exchange(row_action_, {});
        if (!problem.isEmpty() || request->generation != context_->session().info().generation ||
            request->facts != facts)
        {
            row_notice_->setText(
                problem.isEmpty()
                    ? QString("This action is not available for this row. Choose its current row and try again.")
                    : problem);
            row_notice_->show();
        }
        else if (const auto *apply = symbol_->findChild<QAction *>(request->action);
                 request->action == "diffApplyNames" && symbol_->names_pending() && apply && !apply->isEnabled())
            // The names to apply are worked out after the comparison is shown. The action runs when they are known.
            row_action_ = request;
        else if (auto *action = symbol_->findChild<QAction *>(request->action); action && action->isEnabled())
        {
            row_notice_->hide();
            action->trigger();
        }
        else
        {
            row_notice_->setText(
                request->action == "diffApplyNames"
                    ? QString("There are no names to apply for this row.")
                    : QString("This action is not available for this row. Choose its current row and try again."));
            row_notice_->show();
        }
    }
    queue_pills();
}

void DiffWorkspace::reset_pages()
{
    ++object_names_request_;
    const bool project_changed = project_root_ != context_->session().info().root;
    if (project_changed) {
        failed_build_message_.clear();
        failed_build_scores_.clear();
        before_build_.reset();
        update_build_notice();
    }
    const bool previous_scores = !project_changed && !objects_root_.isEmpty() &&
        context_->session().info().diff_configuration.rebuilt_root().empty() && symbol_->has_displayed_scores();
    if (project_changed && isVisible())
        save_workspace_state();
    if (project_changed)
        dock_states_ = {};
    symbol_context_.clear();
    ++module_request_;
    if (module_runner_)
        module_runner_->cancel();
    cancel_module_review();
    module_preview_key_.clear();
    if (active_)
        active_->uninstall();
    active_ = nullptr;
    delete symbol_;
    delete linked_;
    delete project_;
    if (project_progress_)
    {
        statusBar()->removeWidget(project_progress_);
        delete project_progress_;
    }
    delete project_banner_;
    const bool focused = context_->project_scores()->focused();
    context_->project_scores()->reset();
    tree_frame_.reset();
    object_frame_.reset();
    row_action_.reset();
    ImageReviewBridge bridge = *review_bridge_;
    bridge.open_row = [this](auto row) { open_row(std::move(row)); };
    project_ = new ProjectPage(context_, navigate_, *this, bridge, 512ull * 1024 * 1024);
    project_->set_open_object([this] {
        return ProjectPage::OpenObject{object_path_, symbol_ && symbol_->has_comparison() && selected_["input"].toString() == object_path_};
    });
    project_->setProperty("workspacePage", true);
    project_tables_->addWidget(project_);
    project_->findChild<QTabWidget *>("imageDiffTabs")->tabBar()->hide();
    install_project_notices();
    symbol_ = new SymbolPage(context_, navigate_, *this, follow_mapper_cursor_);
    symbol_->configure_workspace(previous_scores);
    pages_->addWidget(symbol_);
    linked_ = new LinkedExePage(context_, navigate_, *this);
    linked_->setProperty("workspacePage", true);
    pages_->addWidget(linked_);
    for (auto *list : {&project_->action_list(), &symbol_->action_list(), &linked_->action_list()})
        for (const auto &menu : list->menu_entries())
            if (menu->widget()->title() == "View")
                menu->addAction(tree_action_);
    configure_actions();
    selected_ = {};
    object_path_.clear();
    object_member_.clear();
    pending_input_.clear();
    symbol_gone_ = false;
    if (pairing_ != Pairing::None)
        stop_pairing();
    sizes_[Object]->setEnabled(false);
    sizes_[Symbol]->setEnabled(false);
    sizes_[Object]->setToolTip("Choose an object first");
    sizes_[Symbol]->setToolTip(symbol_page_tip);
    project_root_ = context_->session().info().root;
    objects_root_ = text(context_->session().info().diff_configuration.rebuilt_root());
    object_->clear();
    object_gone_->hide();
    row_notice_->hide();
    clear_review_notice();
    model_->set_frame({});
    for (auto *table : tables_)
        static_cast<WorkspaceTable *>(table->model())->replace({});
    model_->set_linked("not compared");
    tree_->setCurrentIndex(filter_->index(0, 0));
    project_tabs_->setCurrentIndex(SummaryTab);
    project_tables_->setCurrentIndex(SummaryTab);
    queue_summary();
    set_size(Project);
    if (project_changed && isVisible())
        restore_workspace_state();
    symbol_->set_application_active(focused);
    project_->set_application_active(focused);
    linked_->set_application_active(focused);
    project_->shown();
}
void DiffWorkspace::update_object_review_actions()
{
    const auto problem = project_->affected_only() ? mapping_edit_problem(frame()) : QString{};
    const bool ready = size_ == Object && pending_input_.isEmpty() && problem.isEmpty();
    for (const auto* name : {"diffUnitWeak", "diffWeakDecisions", "diffWeakDeclaration"}) {
        auto* alias = shared_actions_.value(QString::fromLatin1(name) + "FromObject");
        if (!alias)
            continue;
        const auto* source = symbol_->findChild<QAction*>(name);
        alias->setEnabled(ready && source && source->isEnabled());
        if (!problem.isEmpty())
            alias->setToolTip(problem);
        else if (source)
            alias->setToolTip(source->toolTip());
    }
}

void DiffWorkspace::configure_actions()
{
    project_->set_affected_only(refresh_open_object_only_->isChecked());
    if (!symbol_->property("workspaceHooks").toBool())
    {
        symbol_->setProperty("workspaceHooks", true);
        connect(symbol_, &SymbolPage::buildReportChanged, this, &DiffWorkspace::update_build_notice);
    connect(symbol_, &SymbolPage::projectRowPresented, this, &DiffWorkspace::row_presented);
        connect(symbol_, &SymbolPage::comparisonShown, this, &DiffWorkspace::end_pair_handoff);
        connect(symbol_, &SymbolPage::namesPlanned, this, [this] {
            if (row_action_)
                row_presented(symbol_->property("projectRowFacts").toJsonObject(), {});
        });
        connect(symbol_, &SymbolPage::workspaceInputRequested, this, &DiffWorkspace::choose_input);
        // The Object row's route and rule, for the one symbol on screen.
        connect(symbol_, &SymbolPage::addToModuleRequested, this, [this](const QJsonObject& row) {
            create_object_module(row["input"].toString(), row["member_identity"].toString(), false,
                                 row["symbol_id"].toString());
        });
        symbol_->set_module_availability([this](const QJsonObject& row) { return project_->add_to_module_availability(row); });
        connect(symbol_, &SymbolPage::directSymbolPresented, this, [this](const QString& path, const QString& name, bool archive) {
            if (size_ != Symbol || !selected_.isEmpty())
                return;
            direct_object_path_ = path;
            direct_object_archive_ = archive;
            sizes_[Object]->setEnabled(true);
            sizes_[Object]->setToolTip("Object (Ctrl+2)");
            breadcrumb_->set_path(QFileInfo(path).fileName(), name);
        });
        connect(symbol_, &SymbolPage::workspaceMemberRequested, this,
                [this]
                {
                    set_size(Project);
                    tree_action_->setChecked(true);
                    findChild<QCheckBox *>("workspaceHideExact")->setChecked(false);
                    findChild<QLineEdit *>("workspaceFilter")->clear();
                    const auto index = filter_->mapFromSource(model_->find(object_path_, object_member_));
                    for (auto parent = index.parent(); parent.isValid(); parent = parent.parent())
                        tree_->expand(parent);
                    tree_->setCurrentIndex(index);
                    tree_->scrollTo(index);
                    tree_->setFocus(Qt::ShortcutFocusReason);
                });
        connect(linked_, &LinkedExePage::comparisonPresented, this, &DiffWorkspace::queue_pills);
        connect(linked_, &LinkedExePage::comparingChanged, this, &DiffWorkspace::update_project_hold);
        connect(project_, &ProjectPage::outputsChanged, this, [this](const QStringList& paths) {
            model_->set_changed(paths);
            update_score_availability();
            symbol_->update_add_to_module();
            update_tree_action();
            auto* objects = static_cast<WorkspaceTable*>(tables_[0]->model());
            objects->changed_paths = model_->changed_paths();
            if (objects->rowCount())
                emit objects->dataChanged(objects->index(0, 0),
                                          objects->index(objects->rowCount() - 1, objects->columnCount() - 1));
            queue_summary();
            queue_pills();
        });
        connect(project_, &ProjectPage::comparisonActivityChanged, this, &DiffWorkspace::queue_summary);
        connect(project_, &ProjectPage::comparisonActivityChanged, this, &DiffWorkspace::queue_pills);
        connect(project_, &ProjectPage::comparisonQueueChanged, this, &DiffWorkspace::queue_pills);
        connect(&project_->comparison_progress(), &QProgressBar::valueChanged, this, &DiffWorkspace::queue_summary);
        const bool active = context_->project_scores()->focused();
        symbol_->set_application_active(active);
        project_->set_application_active(active);
        linked_->set_application_active(active);
    }
    status_chips_ = findChildren<StatusChip *>();
    for (auto *chip : status_chips_)
        if (!chip->property("workspaceHooks").toBool())
        {
            chip->setProperty("workspaceHooks", true);
            connect(chip, &StatusChip::changed, this, &DiffWorkspace::queue_pills);
        }
    if (auto *panel = symbol_->findChild<BuildPanel *>(); panel && !panel->property("workspaceFailureHook").toBool())
    {
        panel->setProperty("workspaceFailureHook", true);
        connect(panel, &BuildPanel::activeChanged, this, [this](bool active) {
            if (active) {
                before_build_ = frame();
                failed_build_message_.clear();
                failed_build_scores_.clear();
                update_build_notice();
            }
        });
        connect(panel, &BuildPanel::finished, this,
                [this, panel](bool success)
                {
                    failed_build_message_ = success ? QString{} : panel->status_text();
                    project_->set_build_failed(!success);
                    if (success)
                        before_build_.reset();
                    update_build_notice();
                    // On the Symbol page an error line shows in its banner and the diff stays in view. Other pages
                    // don't show it, so the Build panel opens.
                    if (!success && !(size() == Symbol && symbol_->shows_build_error()))
                        if (auto *dock = findChild<QDockWidget *>("diffBuildDock"))
                        {
                            addDockWidget(Qt::BottomDockWidgetArea, dock);
                            dock->show();
                        }
                });
    }
    const auto shared = [this](const char *name, const char *words, const QKeySequence &key, auto run)
    {
        if (shared_actions_.contains(name))
            return shared_actions_.value(name);
        auto *action = new QAction(words, this);
        action->setObjectName(name);
        action->setShortcut(key);
        action->setShortcutContext(Qt::WidgetWithChildrenShortcut);
        connect(action, &QAction::triggered, this, run);
        shared_actions_.insert(name, action);
        return action;
    };
    auto *save = shared("workspaceSave", "Save", QKeySequence::Save,
                        [this]
                        {
                            if (!context_->session().busy())
                                context_->session().save();
                        });
    auto *undo = shared("workspaceUndo", "Undo", QKeySequence::Undo,
                        [this]
                        {
                            if (!context_->session().busy())
                                context_->session().undo();
                        });
    auto *redo = shared("workspaceRedo", "Redo", QKeySequence::Redo,
                        [this]
                        {
                            if (!context_->session().busy())
                                context_->session().redo();
                        });
    auto *close = shared("workspaceClose", "Close", QKeySequence::Close, [this] { QWidget::close(); });
    auto *quit = mapper_ ? shared("workspaceQuit", "Quit", QKeySequence(Qt::CTRL | Qt::Key_Q),
                                  [this] { if (mapper_) mapper_->request_quit(*this); }) : nullptr;
    auto *refresh = shared("workspaceRefresh", "Refresh", QKeySequence(Qt::Key_F5),
                           [this]
                           {
                               auto *page = size_ == LinkedExe ? static_cast<QWidget *>(linked_)
                                            : size_ == Symbol  ? static_cast<QWidget *>(symbol_)
                                                               : static_cast<QWidget *>(project_);
                               const auto *name = size_ == LinkedExe ? "linkedDiffRefreshAction"
                                                  : size_ == Symbol  ? "diffRefreshAction"
                                                                     : "imageDiffRefreshAction";
                               page->findChild<QAction *>(name)->trigger();
                           });
    auto *show = shared("workspaceShowMapperAction", "Show in mapper", QKeySequence(Qt::CTRL | Qt::Key_M),
                        [this] { show_mapper(); });
    auto *mapper = mapper_ ? shared("workspaceMapper", "Mapper", {}, [this] {
        if (mapper_)
            mapper_->reveal_mapper();
    }) : nullptr;
    auto *build = shared("workspaceBuildNow", "Build the open object", QKeySequence(Qt::Key_F7),
                         [this] { findChild<QToolButton *>("workspaceBuild")->click(); });
    auto *build_everything = shared("workspaceBuildEverything", "Build everything", QKeySequence(Qt::CTRL | Qt::Key_F7),
                                    [this]
                                    {
                                        symbol_->findChild<QAction *>("diffBuildEverything")->trigger();
                                        if (auto *dock = findChild<QDockWidget *>("diffBuildDock"))
                                        {
                                            addDockWidget(Qt::BottomDockWidgetArea, dock);
                                            dock->show();
                                        }
                                    });
    auto *settings = shared("workspaceSettingsAction", "Settings\u2026", {},
                            [this] { findChild<QToolButton *>("workspaceSettings")->click(); });
    auto *cycle = shared(
        "workspaceCycleFocus", "Move focus between tree and rows", QKeySequence(Qt::Key_F6),
        [this]
        {
            if (tree_->hasFocus() || findChild<QLineEdit *>("workspaceFilter")->hasFocus())
            {
                if (size_ == Symbol && showing_pair_page())
                {
                    if (pairing_ != Pairing::None)
                        pair_list_->setFocus(Qt::ShortcutFocusReason);
                    else
                        findChild<QPushButton *>("workspaceReturnToObject")->setFocus(Qt::ShortcutFocusReason);
                    return;
                }
                QAbstractItemView *target =
                    size_ == Symbol ? static_cast<QAbstractItemView *>(symbol_->findChild<QTableView *>("diffRows"))
                    : size_ == Object
                        ? static_cast<QAbstractItemView *>(object_->findChild<QTreeView *>("workspaceObjectRows"))
                    : size_ == Project
                        ? (project_tabs_->currentIndex() == SummaryTab
                               ? summary_->findChild<QAbstractItemView *>("summaryClosest")
                               : project_tabs_->currentIndex() < AllSymbolsTab
                                     ? static_cast<QAbstractItemView *>(tables_[project_tabs_->currentIndex() - ObjectsTab])
                                     : project_->findChild<QTableView *>(project_tabs_->currentIndex() == AllSymbolsTab
                                                                           ? "imageDiffSymbols" : "imageDiffRanges"))
                        : linked_->findChild<QTabWidget *>("linkedDiffTabs")
                              ->currentWidget()
                              ->findChild<QAbstractItemView *>();
                if (target)
                    target->setFocus(Qt::ShortcutFocusReason);
            }
            else
            {
                tree_action_->setChecked(true);
                tree_->setFocus(Qt::ShortcutFocusReason);
            }
        });
    auto *options = shared("workspaceObjectOptions", "Options…", QKeySequence(Qt::CTRL | Qt::Key_Comma),
                           [this] { if(auto* window=dynamic_cast<OptionsWindow*>(symbol_->findChild<QDialog*>("diffOptions")))window->present(); });
    auto *export_report = shared("workspaceExportReportAction", "Export object report…", {},
                                 [this] { findChild<QPushButton *>("workspaceExportReport")->click(); });
    const auto* export_button = findChild<QPushButton *>("workspaceExportReport");
    export_report->setEnabled(export_button->isEnabled());
    export_report->setToolTip(export_button->toolTip());
    auto *raw = findChild<QAction *>("showRawNamesAction");
    if (!raw)
    {
        raw = new QAction("Show raw symbol names", this);
        raw->setObjectName("showRawNamesAction");
        raw->setCheckable(true);
        if (mapper_)
            if (auto *original = mapper_->findChild<QAction *>("showRawNamesAction"))
            {
                raw->setChecked(original->isChecked());
                connect(raw, &QAction::toggled, original, &QAction::setChecked);
                connect(original, &QAction::toggled, raw, &QAction::setChecked);
            }
    }
    symbol_->share_raw_names(raw);
    for (const auto& menu : object_->action_list().menu_entries())
        if (menu->widget()->title() == "Mapping") {
            for (const auto* name : {"diffUnitWeak", "diffWeakDecisions", "diffWeakDeclaration"}) {
                auto* source = symbol_->findChild<QAction*>(name);
                const QString key = QString::fromLatin1(name) + "FromObject";
                auto* action = shared_actions_.value(key);
                if (!action) {
                    action = new QAction(source->text(), this);
                    action->setObjectName(key);
                    action->setProperty("workspaceActionAlias", QString::fromLatin1(name));
                    shared_actions_.insert(key, action);
                    menu->addAction(action);
                }
                connect(action, &QAction::triggered, source, &QAction::trigger);
                connect(source, &QAction::changed, action, [this, action, source] {
                    action->setEnabled(size_ == Object && pending_input_.isEmpty() && source->isEnabled());
                    action->setToolTip(source->toolTip());
                });
            }
        }
    update_object_review_actions();
    const std::array<QList<const char *>, 5> old{
        {{"diffSave", "imageDiffSave", "linkedDiffSaveAction"},
         {"diffUndo", "imageDiffUndo", "linkedDiffUndoAction"},
         {"diffRedo", "imageDiffRedo", "linkedDiffRedoAction"},
         {"diffCloseAction", "imageDiffCloseAction", "linkedDiffCloseAction", "workspaceObjectClose"},
         {"diffRefreshAction", "imageDiffRefreshAction", "linkedDiffRefreshAction", "workspaceObjectRefresh"}}};
    const std::array<QAction *, 5> replacements{save, undo, redo, close, refresh};
    auto *linked_find = linked_->findChild<QAction *>("linkedDiffFindSymbolAction");
    linked_find->setText("Find in linked symbols");
    linked_find->setShortcut({});
    linked_->findChild<QLineEdit *>("linkedSymbolsSearch")->setPlaceholderText("Filter symbols");
    linked_->action_list().insert_before("linkedDiffViewMenu", linked_find, find_action_);
    auto *about = about_action(*this);
    for (auto *list : {&project_->action_list(), &symbol_->action_list(), &linked_->action_list(),
                       &object_->action_list(), gone_chrome_.get()})
    {
        list->set_shortcut_scope(this);
        for (std::size_t n = 0; n < old.size(); ++n)
            for (const auto *name : old[n])
                if (auto *action = findChild<QAction *>(name))
                {
                    action->setShortcut({});
                    list->replace(action, replacements[n]);
                }
        if (list == &symbol_->action_list())
            if (auto *old_cycle = symbol_->findChild<QAction *>("diffMoveFocusBetweenSymbolsAndRowsAction"))
            {
                old_cycle->setShortcut({});
                list->replace(old_cycle, cycle);
            }
        for (const auto &menu : list->menu_entries())
        {
            if (list != &linked_->action_list() && menu->widget()->title() == "View" &&
                !menu->entries().contains(refresh_open_object_only_))
                menu->addAction(refresh_open_object_only_);
            if (menu->widget()->title() == "View" && !menu->entries().contains(cycle))
                menu->addAction(cycle);
            if (menu->widget()->title() == "File" && !menu->entries().contains(export_report))
                menu->addAction(export_report);
            if (list == &object_->action_list() || list == gone_chrome_.get())
            {
                if (menu->widget()->title() == "File" && !menu->entries().contains(save))
                    list->insert_before(menu->widget()->objectName(),
                                        menu->entries().isEmpty() ? nullptr : menu->entries().front(), save);
                if (menu->widget()->title() == "Edit" && !menu->entries().contains(undo))
                    menu->addActions({undo, redo});
                if (menu->widget()->title() == "Compare" && !menu->entries().contains(options))
                    menu->addAction(options);
                if (list == gone_chrome_.get() && menu->widget()->title() == "File" &&
                    !menu->entries().contains(refresh))
                    menu->addActions({refresh, close});
            }
            if (quit && menu->widget()->title() == "File" && !menu->entries().contains(quit))
                menu->addAction(quit);
        }
        for (const auto &menu : list->menu_entries())
            if (menu->widget()->title() == "View")
            {
                if (mapper && !menu->entries().contains(mapper))
                    menu->addAction(mapper);
                if (!menu->entries().contains(show))
                    menu->addAction(show);
                if (!menu->entries().contains(raw))
                    menu->addAction(raw);
            }
        CompareActionMenu *build_menu = nullptr;
        for (const auto &menu : list->menu_entries())
            if (menu->widget()->title() == "Object" || menu->widget()->title() == "Build")
            {
                menu->widget()->setTitle("Build");
                build_menu = menu.get();
                break;
            }
        if (!build_menu)
            build_menu = list->menu("Build");
        build_menu->setObjectName(list == &symbol_->action_list()    ? "diffObjectMenu"
                                  : list == &project_->action_list() ? "workspaceProjectBuildMenu"
                                  : list == &object_->action_list()  ? "workspaceObjectBuildMenu"
                                                                     : "workspaceLinkedBuildMenu");
        if (!build_menu->entries().contains(build))
            build_menu->addAction(build);
        if (!build_menu->entries().contains(build_everything))
            build_menu->addAction(build_everything);
        if (!build_menu->entries().contains(settings))
            build_menu->addAction(settings);
        list->workspace_menu_order(list != &linked_->action_list());
        if (std::ranges::none_of(list->menu_entries(), [](const auto &menu) { return menu->widget()->title() == "Help"; }))
            list->menu("Help")->addAction(about);
    }
    if (auto *sidebar = symbol_->findChild<QAction *>("diffSidebarAction"))
    {
        sidebar->setChecked(false);
        symbol_->action_list().replace(sidebar, tree_action_);
    }
    for (auto *action : findChildren<QAction *>())
        if (action != show && action->shortcut() == show->shortcut() && action->shortcutContext() != Qt::WidgetShortcut)
            action->setShortcut({});
    for (auto *button : findChildren<QAbstractButton *>())
        if (button->shortcut() == show->shortcut())
            button->setShortcut({});
    for (const auto *name : {"diffBuildNow", "diffBuildEverything"})
        if (auto *action = symbol_->findChild<QAction *>(name))
            action->setShortcut({});
    for (const auto *name :
         {"diffFindSymbolAction", "imageDiffFindSymbolAction", "imageDiffFindAction"})
        if (auto *action = findChild<QAction *>(name))
        {
            action->setShortcut({});
            QObject::disconnect(action, &QAction::triggered, nullptr, nullptr);
            connect(action, &QAction::triggered, find_action_, &QAction::trigger);
        }
    for (const auto *name : {"diffShowInMapper", "imageDiffShowOriginal", "linkedDiffShowOriginal"})
        if (auto *action = findChild<QAction *>(name))
            action->setShortcut({});
    if (!property("workspaceMapperFocusHook").toBool())
    {
        setProperty("workspaceMapperFocusHook", true);
        connect(qApp, &QApplication::focusChanged, this,
                [this](QWidget *, QWidget *next)
                {
                    if (next && pages_->isAncestorOf(next))
                        mapper_target_ = next;
                    bool local = false;
                    if (next && isAncestorOf(next))
                        for (auto *action : next->actions())
                            if (action->shortcutContext() == Qt::WidgetShortcut &&
                                action->shortcut() == QKeySequence(Qt::CTRL | Qt::Key_M))
                                local = true;
                    if (auto *action = shared_actions_.value("workspaceShowMapperAction"))
                        action->setShortcut(local ? QKeySequence{} : QKeySequence(Qt::CTRL | Qt::Key_M));
                });
    }
}
void DiffWorkspace::show_mapper()
{
    if (size_ == Symbol && !symbol_gone_)
    {
        if (auto *action = symbol_->findChild<QAction *>("diffShowInMapper"); action && action->isEnabled())
            action->trigger();
    }
    else if (size_ == Project)
    {
        if (auto *action = project_->findChild<QAction *>("imageDiffShowOriginal"); action && action->isEnabled())
            action->trigger();
    }
    else if (size_ == LinkedExe)
    {
        bool local = false;
        if (mapper_target_ && linked_->isAncestorOf(mapper_target_))
            for (auto *action : mapper_target_->actions())
                if (action->objectName() == "linkedImageShowOriginal" && action->isEnabled())
                {
                    action->trigger();
                    local = true;
                    break;
                }
        const auto *name = mapper_target_ && mapper_target_->objectName() == "linkedSymbols"
                               ? "linkedSymbolsShowOriginal"
                               : "linkedDiffShowOriginal";
        if (!local)
            if (auto *button = linked_->findChild<QPushButton *>(name); button && button->isEnabled())
                button->click();
    }
    if (size_ == Object)
    {
        const auto row = object_->selected_facts();
        const auto rva = row["original_rva"];
        if (rva.isDouble() && navigate_)
            navigate_(Rva{static_cast<std::uint32_t>(rva.toInteger())});
    }
    if (mapper_)
        mapper_->reveal_mapper();
}
void DiffWorkspace::update_selection()
{
    if (selected_.isEmpty())
        return;
    const auto current_frame = current_object_frame();
    if (!current_frame)
        return;
    const auto scope = current_frame->document["comparison_scope"].toObject();
    const auto path = selected_["input"].toString();
    const auto previous_member = selected_["member_identity"].toString();
    const auto member = scope.isEmpty() ? current_member(*current_frame, path, previous_member, selected_["member_name"].toString())
                                        : scope["member_identity"].toString();
    QJsonObject current;
    if (const auto index = same_symbol_row(*current_frame, selected_, path, member); index >= 0)
        current = current_frame->symbols[index].toObject();
    // A mapping edit that leaves the definition without its pair, such as a rename of the original symbol, lists
    // what the original can pair with, as a rename in your source does. The definition alone is not opened: it has
    // nothing to compare with.
    const bool pair_lost = lost_pair(selected_, current);
    if (pair_lost)
        current = {};
    const auto name = current.isEmpty() ? selected_["original_name"].toString(selected_["name"].toString())
                                        : current["original_name"].toString(current["name"].toString());
    if (!current.isEmpty())
        selected_ = current;
    symbol_gone_ = current.isEmpty();
    // Only an object that was read whole can say that a symbol is gone. While it is missing, unreadable or still
    // being written, the Symbol page goes on showing the last diff and says so.
    const auto unread = symbol_gone_ ? input_read_problem(*current_frame, path, member) : InputReadProblem{};
    offer_function_elsewhere(unread.kind == InputReadProblem::Kind::Missing);
    if (unread && symbol_->has_comparison() && pairing_ != Pairing::Chosen)
        symbol_gone_ = false;
    gone_->setProperty("waitingForBuild", unread.kind == InputReadProblem::Kind::Writing);
    if (unread && unread.kind != InputReadProblem::Kind::Writing)
        gone_->setText(unread.text);
    else if (unread)
        gone_->setText(QString("Waiting for the build to finish writing %1. %2 is compared again when it is done.")
                           .arg(selected_["input_display"].toString(object_path_), name));
    else if (symbol_gone_)
        gone_->setText(name + " is gone from " + selected_["input_display"].toString(object_path_) +
                       ". Return to Object.");
    if (pairing_ == Pairing::Gone && !symbol_gone_ && !unread && !symbol_->has_comparison())
    {
        // The mapping pairs the symbol again, as after an undo of the rename that broke the pair. The list stays,
        // turned off, until the diff is ready, so the page is never empty.
        pair_list_->set_waiting("Paired again. Comparing the pair…");
        pairing_ = Pairing::None;
        pair_handoff_ = true;
        symbol_->set_reads_while_hidden(true);
        const auto request = ++pair_handoff_request_;
        QTimer::singleShot(3000, this, [this, request] {
            if (pair_handoff_ && request == pair_handoff_request_)
                end_pair_handoff();
        });
        symbol_->refresh_open_row();
    }
    else if (pairing_ == Pairing::Gone && (!symbol_gone_ || unread))
        stop_pairing();
    // A symbol that lost its pair, such as a function renamed in your source, lists what it can pair with now.
    if (symbol_gone_ && !unread && pairing_ != Pairing::Chosen && !selected_["symbol_id"].toString().isEmpty())
    {
        auto original = selected_;
        if (const auto indices = current_frame->object_rows.constFind({path, member}); indices != current_frame->object_rows.cend())
            for (const auto index : *indices)
                if (const auto row = current_frame->symbols[index].toObject(); row["symbol_id"] == selected_["symbol_id"])
                {
                    original = row;
                    break;
                }
        start_pairing(current_frame, original, path, member, true, Pairing::Gone);
    }
    if (size_ == Symbol)
    {
        breadcrumb_->set_path(current["input_display"].toString(selected_["input_display"].toString(object_path_)),
                              name, current["object_position"].toInt(), current["object_total"].toInt());
        auto *chrome = showing_pair_page() ? gone_chrome_.get() : &symbol_->action_list();
        if (active_ != chrome)
        {
            if (active_)
                active_->uninstall();
            active_ = chrome;
            active_->install();
        }
        pages_->setCurrentWidget(showing_pair_page() ? gone_page_ : static_cast<QWidget *>(symbol_));
        findChild<QPushButton *>("workspaceReturnToObject")
            ->setText(sizes_[Object]->isEnabled() ? QString("Return to Object") : QString("Return to Project"));
        // With the pair list on screen, the Symbol page lets go of the last diff it kept until now.
        if (pair_lost && showing_pair_page() && symbol_->has_comparison())
            symbol_->refresh_open_row();
        update_build_notice();
    }
}

void DiffWorkspace::review_pair(const QJsonObject &facts)
{
    object_->review("diffPairDefinition", facts);
}
bool DiffWorkspace::choose_pair(const QJsonObject &facts, bool original_side)
{
    const auto path = facts["input"].toString();
    if (path.isEmpty() || !facts["_native_row"].isDouble())
        return false;
    // The row's own comparison: the open object's, or the Project page's.
    for (const auto &captured : {current_object_frame(), frame(), project_->published_frame()})
    {
        const auto index = facts["_native_row"].toInteger(-1);
        if (!captured || index < 0 || index >= captured->symbols.size() || captured->symbols[index].toObject() != facts)
            continue;
        start_pairing(captured, facts, path, facts["member_identity"].toString(), original_side, Pairing::Chosen);
        return true;
    }
    return false;
}
void DiffWorkspace::start_pairing(std::shared_ptr<const ImageDiffFrame> captured, const QJsonObject &facts,
                                  const QString &path, const QString &member, bool original_side, Pairing mode)
{
    const auto previous = size_;
    if (mode == Pairing::Chosen && (path != object_path_ || member != object_member_))
        open_object(path, member);
    PairCandidateList::Subject subject;
    subject.frame = captured;
    subject.row = facts;
    subject.side = original_side ? PairCandidateList::Side::Original : PairCandidateList::Side::Rebuilt;
    subject.path = path;
    subject.member = member;
    subject.object = captured->inputs.object(utf8(path), utf8(member));
    if (captured->options.rebuilt_root)
        subject.object_path = *captured->options.rebuilt_root / native_path(path);
    else if (captured->options.rebuilt_object)
        subject.object_path = *captured->options.rebuilt_object;
    const auto name = readable_symbol_name(original_side ? facts["original_name"].toString(facts["name"].toString())
                                                         : facts["name"].toString());
    const auto object = facts["input_display"].toString(path);
    // The user opened the list with Pair with… or a row with no pair, so a click on a symbol is their second click
    // and pairs. A list that opens because a pair broke needs two clicks on the symbol.
    if (!pair_list_->shows(captured.get(), facts, subject.side))
    {
        forget_rename_check();
        pair_list_->show_subject(std::move(subject),
            mode == Pairing::Gone ? QString("%1 is gone from %2. Choose its definition in your object to pair them. "
                                            "The best match is first.").arg(name, object)
            : original_side ? QString("Choose the definition in %1 to pair with %2. The best match is first.").arg(object, name)
                            : QString("Choose the original symbol to pair with %1. The best match is first.").arg(name),
            mode == Pairing::Chosen);
    }
    else if (mode == Pairing::Chosen)
        pair_list_->set_one_click();
    if (mode == Pairing::Chosen && pairing_ != Pairing::Chosen)
        pair_return_ = previous;
    pairing_ = mode;
    gone_->hide();
    gone_back_->hide();
    pair_list_->show();
    if (mode == Pairing::Chosen)
    {
        sizes_[Symbol]->setEnabled(true);
        sizes_[Symbol]->setToolTip("Symbol (Ctrl+3)");
        set_size(Symbol);
        breadcrumb_->set_path(object, name, facts["object_position"].toInt(), facts["object_total"].toInt());
    }
    if (size_ == Symbol)
        pair_list_->setFocus(Qt::OtherFocusReason);
}
void DiffWorkspace::stop_pairing()
{
    pairing_ = Pairing::None;
    pair_handoff_ = false;
    forget_rename_check();
    symbol_->set_reads_while_hidden(false);
    pair_list_->clear();
    pair_list_->hide();
    gone_->show();
    gone_back_->show();
}
void DiffWorkspace::cancel_pairing()
{
    // Nothing changed in the mapping: the page before the list comes back as it was.
    const auto mode = pairing_;
    const auto back = pair_return_;
    stop_pairing();
    if (mode == Pairing::Chosen && sizes_[back]->isEnabled())
        set_size(back);
    else
        set_size(sizes_[Object]->isEnabled() ? Object : Project);
}
void DiffWorkspace::finish_pairing(const QJsonObject &rebuilt, const QJsonObject &original)
{
    // Pair is the choice now: a rename still being checked does not follow it.
    forget_rename_check();
    const auto captured = pair_list_->subject().frame;
    // The object's own comparison is enough; the rest of the project need not be compared again first.
    auto problem = output_reads().building() ? QString("Wait for the build to finish before changing the mapping.")
                                             : project_->pair_rows(captured, rebuilt, original);
    if (!problem.isEmpty())
    {
        pair_list_->set_problem(problem);
        return;
    }
    hand_off_pair(captured, rebuilt, original, "Pair recorded. Comparing the pair…");
}
void DiffWorkspace::forget_rename_check()
{
    // A check still running answers for rows the list no longer shows, and a warning that is gone confirms nothing.
    ++rename_request_;
    rename_pending_ = 0;
    rename_confirmation_.reset();
}
bool DiffWorkspace::rename_current(std::uint64_t request, const std::shared_ptr<const ImageDiffFrame> &captured,
                                   const QJsonObject &subject) const
{
    // The answer is for the list on screen: the same check, the Symbol page in front, and the same subject.
    return request == rename_request_ && rename_pending_ == request && size_ == Symbol && pair_list_->isVisible() &&
           pair_list_->subject().frame == captured && pair_list_->subject().row == subject;
}
void DiffWorkspace::finish_renaming(const QJsonObject &rebuilt, const QJsonObject &original)
{
    if (rename_pending_)
        return;
    const auto captured = pair_list_->subject().frame;
    const auto subject = pair_list_->subject().row;
    const auto shown = readable_symbol_names(original["original_name"].toString(original["name"].toString()),
                                             rebuilt["name"].toString());
    const auto apply = [this, captured, subject, rebuilt, original, old_name = shown.first,
                        new_name = shown.second](bool unchecked) {
        rename_confirmation_.reset();
        const auto request = ++rename_request_;
        rename_pending_ = request;
        // Success is announced, and the list handed over, only once the worker has the rename in the mapping.
        const auto problem = output_reads().building()
            ? QString("Wait for the build to finish before changing the mapping.")
            : project_->rename_original_rows(captured, rebuilt, original, unchecked,
                  [self = QPointer<DiffWorkspace>(this), request, captured, subject, rebuilt, original, old_name,
                   new_name](const QString &error) {
                      if (!self)
                          return;
                      const bool current = self->rename_current(request, captured, subject);
                      if (self->rename_pending_ == request)
                          self->rename_pending_ = 0;
                      if (!error.isEmpty())
                      {
                          self->pair_list_->set_busy(false);
                          if (current)
                              self->pair_list_->set_problem(error);
                          return;
                      }
                      const auto done = QString("Renamed %1 to %2 in the mapping.").arg(old_name, new_name);
                      self->statusBar()->showMessage(done + " Undo restores the old name.", 8000);
                      if (current)
                          self->hand_off_pair(captured, rebuilt, original, done + " Comparing them…");
                      else
                          self->pair_list_->set_busy(false);
                  });
        if (!problem.isEmpty())
        {
            rename_pending_ = 0;
            pair_list_->set_problem(problem);
            return;
        }
        pair_list_->set_busy(true, QString("Renaming %1 to %2 in the mapping…").arg(old_name, new_name));
    };
    // A second choice of the same rows applies a rename that the first choice was told is not fully checked, while
    // that warning is still on screen.
    if (rename_confirmation_ && rename_confirmation_->rebuilt == rebuilt && rename_confirmation_->original == original &&
        pair_list_->problem() == rename_confirmation_->warning)
    {
        apply(true);
        return;
    }
    forget_rename_check();
    const auto request = rename_request_;
    const auto problem = output_reads().building()
        ? QString("Wait for the build to finish before changing the mapping.")
        : project_->check_original_rename(captured, rebuilt, original,
              [self = QPointer<DiffWorkspace>(this), request, captured, subject, rebuilt, original, apply](QString note,
                                                                                                         bool unchecked) {
                  // The list closed or was hidden, was filled again, or the user chose another row or another page
                  // while the name was checked.
                  if (!self || !self->rename_current(request, captured, subject))
                      return;
                  self->rename_pending_ = 0;
                  if (note.isEmpty())
                  {
                      apply(false);
                      return;
                  }
                  if (unchecked)
                      note.replace("tick this name to apply it.", "choose Pair and rename original again to apply it.");
                  self->pair_list_->set_problem(note);
                  if (unchecked)
                      self->rename_confirmation_ = RenameConfirmation{rebuilt, original, note};
              });
    if (!problem.isEmpty())
    {
        pair_list_->set_problem(problem);
        return;
    }
    rename_pending_ = request;
}void DiffWorkspace::hand_off_pair(const std::shared_ptr<const ImageDiffFrame> &captured, const QJsonObject &rebuilt,
                                  const QJsonObject &original, const QString &waiting)
{
    // The definition opens at once and is compared with the symbol it was just paired with. Until its rows are
    // ready the list stays on the page, turned off, so the page is never empty.
    forget_rename_check();
    const auto row = context_->project_scores()->row(captured, rebuilt);
    symbol_->set_pending_pair(rebuilt, original["symbol_id"].toString());
    pair_list_->set_waiting(waiting);
    pairing_ = Pairing::None;
    pair_handoff_ = true;
    symbol_->set_reads_while_hidden(true);
    const auto request = ++pair_handoff_request_;
    const bool opened = open_row(row);
    if (!pair_handoff_)
        return;
    if (!opened || size_ != Symbol)
    {
        end_pair_handoff();
        return;
    }
    // A comparison that takes longer than this shows the Symbol page with its own banner.
    QTimer::singleShot(3000, this, [this, request] {
        if (pair_handoff_ && request == pair_handoff_request_)
            end_pair_handoff();
    });
}
void DiffWorkspace::end_pair_handoff()
{
    if (!pair_handoff_)
        return;
    stop_pairing();
    if (size_ == Symbol)
        update_selection();
}
void DiffWorkspace::update_score_availability()
{
    const auto captured = frame();
    const auto& session = context_->session();
    const auto scores_current = [&](const ImageDiffFrame& frame) {
        const auto generation = frame.scores_generation ? frame.scores_generation : frame.capture.generation;
        return generation == session.info().generation && frame.capture.epoch == session.revision_epoch() &&
            frame.capture.source == project_->mapping_source();
    };
    std::vector<std::shared_ptr<const ImageDiffFrame>> overlays;
    if (!output_reads().gui_building())
        for (const auto& frame : context_->project_scores()->focused_frames())
            if (scores_current(*frame))
                overlays.push_back(frame);
    model_->set_overlays(overlays);
    auto* objects = static_cast<WorkspaceTable*>(tables_[0]->model());
    const bool overlay_changed = objects->focused_frames != overlays;
    if (overlay_changed) {
        objects->focused_frames = overlays;
        objects->focused_inputs.clear();
        for (auto at = overlays.rbegin(); at != overlays.rend(); ++at) {
            const auto& overlay = *at;
            const auto scope = overlay->document["comparison_scope"].toObject();
            const auto inputs = overlay->document["inputs"].toArray();
            for (const auto& value : inputs) {
                auto input = value.toObject();
                if (input["path"] != scope["path"] || input["member_identity"].toString() != scope["member_identity"].toString())
                    continue;
                if (!scope["peer_inventory_complete"].toBool(true))
                    input["scores_out_of_date"] = true;
                const auto path = input["path"].toString();
                const auto member = input["member_identity"].toString();
                objects->focused_inputs.insert({path, member}, input);
                if (overlay->options.focus_object)
                    objects->focused_inputs.insert({path, text(overlay->options.focus_object->second)}, input);
                break;
            }
        }
    }
    QString score_problem;
    bool project_only_stale = false;
    if (captured) {
        if (output_reads().gui_building())
            score_problem = "Waiting for the build to finish.";
        else if (!failed_build_message_.isEmpty() && captured == before_build_)
            score_problem = "These scores are from before the failed build.";
        else if (captured->capture.generation != context_->session().info().generation ||
                 captured->capture.epoch != context_->session().revision_epoch())
            score_problem = "The mapping has changed since these scores were measured.";
        else if (project_->affected_only() && captured->capture.source != project_->mapping_source())
            score_problem = "The mapping source has changed since these scores were measured.";
    }
    if (score_problem.isEmpty() && project_->project_scores_out_of_date()) {
        project_only_stale = true;
        const auto shown = current_object_frame();
        const auto build = shown ? build_missing_object(*shown) : QString{};
        score_problem = build.isEmpty() ? QString("Choose Compare everything to update project totals and coverage.")
                                        : build + ", then choose Compare everything to update project totals and coverage.";
    }
    const bool score_changed = model_->score_problem() != score_problem ||
        model_->project_only_stale() != project_only_stale;
    if (score_changed || overlay_changed) {
        model_->set_score_problem(score_problem, project_only_stale);
        tree_->viewport()->update();
        objects->score_problem = project_only_stale ? QString{} : score_problem;
        if (objects->rowCount())
            emit objects->dataChanged(objects->index(0, 0),
                                      objects->index(objects->rowCount() - 1, objects->columnCount() - 1));
        project_->set_global_score_problem(score_problem);
        queue_summary();
    }
    if (!object_path_.isEmpty()) {
        const auto object = model_->find(object_path_, object_member_);
        const auto shown = current_object_frame();
        const bool fresh = std::ranges::find(overlays, shown) != overlays.end() &&
            !object.data(ObjectTreeModel::OutOfDateRole).toBool();
        QString object_problem = project_only_stale || fresh ? QString{} : score_problem;
        if (shown && !shown->document["comparison_scope"].toObject()["peer_inventory_complete"].toBool(true))
            object_problem = "Some inputs were unavailable during the comparison. These scores are out of date.";
        else if (object_problem.isEmpty() && object.data(ObjectTreeModel::OutOfDateRole).toBool())
            object_problem = object.data(ObjectTreeModel::FactsRole).toJsonObject()["writing_problem"].toString(
                "This object changed on disk. Compare again to update its scores.");
        object_->set_score_problem(object_problem);
        object_->set_edit_problem(project_->affected_only() ? mapping_edit_problem(captured) : QString{});
    }
    if (project_->affected_only())
        update_object_review_actions();
}

void DiffWorkspace::update_pills()
{
    if (!isVisible())
        return;
    update_score_availability();
    const auto& score_problem = model_->score_problem();
    const auto shown = symbol_->property("projectRowFacts").toJsonObject();
    const auto linked_report = linked_->to_do_report();
    if (linked_report)
        model_->set_linked(QString("%1 to do").arg(linked_report->to_fix()));
    pills_->set_pill("workspaceLinkedUnexplained",
                     linked_report && linked_report->unexplained()
                         ? QString("%1 unexplained bytes").arg(linked_report->unexplained())
                         : QString{},
                     "Open Whole image to review the bytes no rule explains.",
                     [this]
                     {
                         set_size(LinkedExe);
                         linked_->findChild<QTabWidget *>("linkedDiffTabs")->setCurrentIndex(3);
                         if (auto *view =
                                 dynamic_cast<LinkedImageView *>(linked_->findChild<QWidget *>("linkedImagePage")))
                             view->show_unexplained();
                     });
    const auto fix = [this]
    {
        set_size(Project);
        if (project_->affected_only())
            findChild<QPushButton*>("workspaceCompareEverything")->click();
        else
            project_->findChild<QAction *>("imageDiffRefreshAction")->trigger();
    };
    // A focused run updates an object while the aggregate still describes the last full comparison.
    const auto changed = project_->affected_only() && !score_problem.isEmpty()
        ? QSet<QString>{} : model_->changed_paths();
    const bool comparing_changed_objects = project_->comparison_queued_or_running();
    // A few names, then how many more: after a full build outside diffzilla the list can be every object.
    auto changed_names = QStringList(changed.values());
    changed_names.sort();
    const auto names_text = [&](qsizetype shown) {
        return changed_names.size() <= shown ? changed_names.join(", ")
            : QString("%1 and %2 more").arg(changed_names.mid(0, shown).join(", ")).arg(changed_names.size() - shown);
    };
    const QString keep_end = comparing_changed_objects ? QString(" again…") : QString(" changed on disk · Compare again");
    auto* changed_pill = pills_->set_pill("workspaceCompareAgain",
        changed.isEmpty() ? QString{} :
            comparing_changed_objects ? QString("Comparing %1 again…").arg(names_text(2))
                                     : names_text(2) + keep_end,
        comparing_changed_objects ? QString("The comparison is already running.")
            : changed.isEmpty() ? QString{} :
                QString("%1 changed on disk. Compare again to update the scores.").arg(names_text(10)),
        fix, keep_end);
    changed_pill->setEnabled(!comparing_changed_objects);
    changed_pill->setProperty("warningPill", true);
    auto* stale = pills_->set_pill("workspaceGlobalScoresOutOfDate",
        score_problem.isEmpty() ? QString{} :
            project_->affected_only() ? QString("project stale") : QString("stale"),
        score_problem, fix);
    stale->setProperty("warningPill", true);
    // The Symbol page reads the problem of its object only while it is in front.
    auto unread = symbol_->object_problem_label();
    QString unread_reason;
    if (const auto captured = frame(); unread.isEmpty() && captured && symbol_->has_comparison() && !shown.isEmpty()) {
        const auto problem = input_read_problem(*captured, shown["input"].toString(), shown["member_identity"].toString());
        switch (problem.kind) {
        case InputReadProblem::Kind::Missing: unread = "missing"; break;
        case InputReadProblem::Kind::Unreadable: unread = "unreadable"; break;
        default: break;
        }
        if (!unread.isEmpty()) unread_reason = problem.text;
    }
    for (auto *chip : status_chips_)
        {
            const auto name = chip->objectName();
            // The stale chip of a diff whose object is missing or unreadable says so on the other pages.
            const auto object_problem = name == "diffChipStale" ? unread : QString{};
            const bool needs = !object_problem.isEmpty() || chip->level() == ChipLevel::Warning || chip->level() == ChipLevel::Error ||
                               name == "diffChipObjectChanged" || name == "diffChipStorage" ||
                               name == "diffChipReplicated";
            const auto open = [this, name, fix]
            {
                if (name.contains("Changed") || name.contains("Stale"))
                    fix();
                else if (name.startsWith("image"))
                {
                    set_size(Project);
                    project_tabs_->setCurrentIndex(AllSymbolsTab);
                }
                else if (name.startsWith("linked"))
                    set_size(LinkedExe);
                else
                    set_size(Symbol);
            };
            const auto symbol_path = shown["input_display"].toString(shown["input"].toString(symbol_context_));
            const auto context =
                (name == "diffChipObjectChanged" || name == "diffChipStale" || name == "diffMayChange") &&
                        !symbol_path.isEmpty()
                    ? symbol_path + ": "
                    : QString{};
            const bool in_current_header = (size_ == Symbol || size_ == LinkedExe) && chip->isVisibleTo(this) &&
                name != "diffChipObjectChanged";
            const auto label = object_problem.isEmpty() ? chip->text() : object_problem;
            // The page does not notice the problem while another one is in front, so its chip can still be hidden.
            const bool unnoticed = !object_problem.isEmpty() && chip->isHidden() && size_ != Symbol;
            const auto words = needs && (!chip->isHidden() || unnoticed) && !in_current_header &&
                    (name != "diffChipObjectChanged" || unread.isEmpty()) &&
                    (!name.contains("Stale") || (changed.isEmpty() && score_problem.isEmpty()))
                    ? context + label : QString{};
            const bool contextual = !context.isEmpty() && !words.isEmpty();
            auto tip = unnoticed ? unread_reason : chip->toolTip();
            if (contextual) {
                if (!tip.isEmpty() && !Qt::mightBeRichText(tip))
                    tip = "<p>" + tip.toHtmlEscaped() + "</p>";
                tip.prepend("<p>" + words.toHtmlEscaped() + "</p>");
            }
            auto* button = pills_->set_pill("workspace_" + name, words, tip, open,
                                          contextual ? " " + label : QString{});
            const auto accessible_name = contextual ? words : QString{};
            if (button->accessibleName() != accessible_name)
                button->setAccessibleName(accessible_name);
            const bool error = chip->level() == ChipLevel::Error;
            button->setProperty("errorPill", error);
            ui::set_text_tone(*button, error ? ui::TextTone::Error : ui::TextTone::Warning);
        }
}

void DiffWorkspace::update_decision_warnings()
{
    const auto frame = size_ == Object ? current_object_frame() : this->frame();
    const auto& info = context_->session().info();
    const auto object = size_ == Object || size_ == Symbol ? object_path_ : QString{};
    const auto member = size_ == Object && frame && frame->options.focus_object
        ? frame->document["comparison_scope"].toObject()["member_identity"].toString()
        : size_ == Object || size_ == Symbol ? object_member_ : QString{};
    if (frame == warnings_frame_.lock() && warnings_size_ == size_ && warnings_object_ == object &&
        warnings_member_ == member && warnings_configuration_ == info.diff_configuration &&
        (frame || decisions_->isHidden()))
        return;
    warnings_frame_ = frame;
    warnings_configuration_ = info.diff_configuration;
    warnings_size_ = size_;
    warnings_object_ = object;
    warnings_member_ = member;
    QStringList warnings, unreadable;
    QString selected_unit, selected_module;
    const auto inputs = frame ? frame->document["inputs"].toArray() : QJsonArray{};
    if (!object.isEmpty()) {
        for (const auto& value : inputs) {
            const auto input = value.toObject();
            if (input["path"] == object && input["member_identity"].toString() == member) {
                selected_unit = input["unit_id"].toString();
                selected_module = input["module_id"].toString();
                break;
            }
        }
    }
    if (frame && (size_ == Project || size_ == Object))
    {
        const bool project = size_ == Project;
        const auto applies_to_object = [&](const QString& key) {
            return project || (!object.isEmpty() && (key == "object:" + object ||
                (!selected_unit.isEmpty() && key == selected_unit)));
        };
        std::optional<QHash<QString, QString>> object_labels;
        const auto object_label = [&](QString key)
        {
            if (key.startsWith("object:"))
                return key.mid(7);
            if (key.isEmpty())
                return QString("the original");
            if (!object_labels)
            {
                object_labels.emplace();
                for (const auto &value : inputs)
                {
                    const auto input = value.toObject();
                    (*object_labels)[input["unit_id"].toString()] =
                        input["object_display"].toString(input["path"].toString());
                }
            }
            return object_labels->value(key, "the saved object");
        };
        const auto symbol_label = [&](const QString &id)
        {
            const auto found = frame->addresses.constFind(id);
            return found == frame->addresses.cend() ? QString("the saved symbol")
                                                    : text(frame->capture.revision.symbols()[found->index].name);
        };
        for (const auto &value : frame->document["unused_object_decisions"].toArray())
        {
            const auto row = value.toObject();
            if (!applies_to_object(row["object"].toString()))
                continue;
            const auto label = QString("Saved %1 for %2: %3")
                                   .arg(row["kind"].toString(), object_label(row["object"].toString()),
                                        row["kind"] == "mask" ? symbol_label(row["name"].toString()) : row["name"].toString());
            if (const auto reason = row["reason"].toString(); !reason.isEmpty())
                warnings << label + " is " + reason + ".";
            else if (row["from_last_complete_run"].toBool())
                warnings << label + " did not apply in the last complete comparison. Review the saved decision in the mapping.";
            else if (row["from_previous_run"].toBool())
                warnings << label + " did not apply in the previous comparison of this object. Review the saved decision in the mapping.";
            else
                warnings << label + " no longer applies. Review the saved decision in the mapping.";
        }
        const auto summary = frame->document["summary"].toObject();
        const auto unused = summary["unused_library_members"].toInteger();
        if (project && unused)
            warnings << (unused == 1
                             ? QString("1 object in a library the original does not use")
                             : QString("%1 objects in libraries the original does not use").arg(unused));
        const auto ambiguous = project ? summary["ambiguous_libraries"].toObject() : QJsonObject{};
        for (auto it = ambiguous.begin(); it != ambiguous.end(); ++it)
            warnings
                << QString(
                       "%1: %2 %3 more than one possible object. Choose the object in the tree to review it.")
                       .arg(it.key())
                       .arg(it.value().toInteger())
                       .arg(it.value().toInteger() == 1 ? QString("object in a library has")
                                                        : QString("objects in libraries have"));
        for (const auto &value : frame->document["not_compared_inputs"].toArray())
            if (project || (!object.isEmpty() && value == object))
                warnings << value.toString() + ": not compared. Choose Compare everything to include it.";
        for (const auto &value : frame->document["unused_own"].toArray())
        {
            const auto row = value.toObject();
            if (!applies_to_object(row["object"].toString()))
                continue;
            warnings << QString("%1 in %2 is marked Not in the original, but the mark no longer applies. Review the "
                                "mark in the mapping.")
                            .arg(row["symbol"].toString(), object_label(row["object"].toString()));
        }
        const auto masks = frame->document["masking"].toObject();
        if (masks["enabled"].toBool())
            for (const auto &value : masks["definitions"].toArray())
            {
                const auto mask = value.toObject();
                if (mask["usefulness"] == "not-applied" && applies_to_object(mask["unit"].toString()))
                    warnings
                        << QString("%1 for %2 in %3 is not applied. Open Options… and choose Masks\u2026 to review it.")
                               .arg(mask["note"].toString().isEmpty() ? QString("Mask") : mask["note"].toString(),
                                    symbol_label(mask["symbol"].toString()), object_label(mask["unit"].toString()));
            }
        for (const auto &value : frame->document["stranded_object_decisions"].toArray())
        {
            const auto row = value.toObject();
            if (!project && (object.isEmpty() || row["input"] != object))
                continue;
            warnings << row["input"].toString() + ": saved pairs and masks no longer apply to " +
                            row["name"].toString() + ". Review the saved decision in the mapping.";
        }
        for (const auto &value : frame->document["rejected_inputs"].toArray())
        {
            const auto row = value.toObject();
            if (row.contains("error")) {
                const auto path = row["path"].toString();
                if (!project && (object.isEmpty() || path != object))
                    continue;
                const auto rejection = frame->inputs.rejected_object(utf8(path), utf8(row["member_identity"].toString()));
                const auto reason = rejection.detail.empty() ? row["error"].toString() : text(rejection.detail);
                unreadable << (rejection.unsupported_machine
                    ? QString("%1 is not an i386 COFF object. Rebuild it or remove it from the objects folder.").arg(path)
                    : QString("%1 could not be read. Rebuild it or check its path.").arg(path));
                unreadable_notice_->setToolTip(reason.toHtmlEscaped());
                break;
            }
        }
    }
    if (size_ != LinkedExe) {
        const auto object_key = utf8(object);
        const auto applies_to_settings = [&](const DiffSettingsProblem& problem) {
            if (size_ == Project)
                return true;
            if (problem.object_key.empty())
                return !problem.file.empty();
            const auto key = text(problem.object_key);
            if (key == selected_unit || key == selected_module)
                return true;
            if (info.object_settings && !selected_unit.isEmpty()) {
                const auto configured = info.object_settings->keys.find(utf8(selected_unit));
                if (configured != info.object_settings->keys.end() && configured->second == problem.object_key)
                    return true;
            }
            return !object_key.empty() && object_settings_path_key(object_key) == object_settings_path_key(problem.object_key);
        };
        const auto add = [&](const DiffSettingsProblem& problem) {
            if (!applies_to_settings(problem))
                return;
            const auto file = text(problem.file);
            warnings << (file.isEmpty() ? QString{} : file + " line " + QString::number(problem.line) + ": ")
                + text(problem.message);
        };
        if (frame) {
            for (const auto& problem : frame->settings_problems)
                add(problem);
            if (frame->settings_problems.empty())
                for (const auto& value : frame->document["settings_problems"].toArray()) {
                    const auto row = value.toObject();
                    DiffSettingsProblem problem{utf8(row["file"].toString()), static_cast<std::size_t>(row["line"].toInteger()),
                        utf8(row["message"].toString())};
                    if (info.object_settings)
                        for (const auto& [key, where] : info.object_settings->locations)
                            if (problem.file == where.file && problem.line == where.line) {
                                problem.object_key = key;
                                break;
                            }
                    add(problem);
                }
        }
        for (const auto& problem : info.diff_configuration.problems())
            add(problem);
        if (info.object_settings)
            for (const auto& problem : info.object_settings->problems)
                add(problem);
        warnings.removeDuplicates();
    }
    decisions_->setText(warnings.join('\n'));
    decisions_->setVisible(!warnings.isEmpty());
    decisions_->setTextFormat(Qt::PlainText);
    unreadable_notice_->set_message(unreadable.isEmpty() ? QString{} : unreadable.front());
    unreadable_notice_->setVisible(!unreadable.isEmpty());
}
void DiffWorkspace::update_edit_actions()
{
    if (shared_actions_.contains("workspaceSave"))
    {
        const auto &info = context_->session().info();
        const bool busy = context_->session().busy();
        shared_actions_["workspaceSave"]->setEnabled(info.dirty && !busy);
        shared_actions_["workspaceUndo"]->setEnabled(info.can_undo && !busy);
        shared_actions_["workspaceRedo"]->setEnabled(info.can_redo && !busy);
        shared_actions_["workspaceSave"]->setToolTip(
            busy         ? QString("A mapping operation is running. Wait for it to finish.")
            : info.dirty ? QString("Saves the mapping (Ctrl+S).")
                         : QString("The mapping has no unsaved edits."));
        shared_actions_["workspaceUndo"]->setToolTip(
            busy            ? QString("A mapping operation is running. Wait for it to finish.")
            : info.can_undo ? QString("Undoes the last mapping edit (Ctrl+Z).")
                            : QString("No mapping edit is available to undo."));
        shared_actions_["workspaceRedo"]->setToolTip(
            busy            ? QString("A mapping operation is running. Wait for it to finish.")
            : info.can_redo ? QString("Redoes the last undone mapping edit.")
                            : QString("No mapping edit is available to redo."));
    }
}
void DiffWorkspace::queue_summary()
{
    if (summary_pending_)
        return;
    summary_pending_ = true;
    QTimer::singleShot(0, this, [this]
    {
        summary_pending_ = false;
        const auto &progress = project_->comparison_progress();
        summary_->refresh(*filter_, tree_frame_, context_->session().info(), project_->run_in_flight(),
                         progress.value(), progress.maximum(), project_->objects_folder_problem());
    });
}

void DiffWorkspace::refresh_tabs()
{
    const auto current = this->frame();
    if (!current)
        return;
    tabs_behind_ = size_ != Project;
    if (tabs_behind_)
        return;
    const auto lists = current->document["workspace"].toObject();
    const auto selected_rows = [](const QJsonArray &indices, const QJsonArray &source)
    {
        QJsonArray result;
        for (const auto &value : indices)
            result.append(source[value.toInteger()]);
        return result;
    };
    const auto objects = lists["objects"].toObject(), missing = lists["not_in_any_object"].toObject();
    project_tabs_->setTabText(ObjectsTab, QString("Objects (%1)").arg(objects["count"].toInteger()));
    project_tabs_->setTabText(MissingTab, missing["count"].isDouble()
                                     ? QString("Not in any object (%1)").arg(missing["count"].toInteger())
                                     : QString("Not in any object (\u2013)"));
    const auto build = build_missing_object(*current);
    project_tabs_->setTabToolTip(MissingTab, missing["count"].isDouble() ? QString{}
        : !build.isEmpty() ? build + " to count these symbols."
        : QString("The count needs a complete project comparison. Choose Compare everything to count these symbols."));
    QJsonArray no_pair_rows;
    for (qsizetype n = 0; n < current->symbols.size(); ++n)
        if (current->symbols.value(n, QLatin1StringView("state")).toString() == QLatin1StringView("unpaired") &&
            !current->symbols.value(n, QLatin1StringView("own")).toBool())
            no_pair_rows.append(current->symbols.at(n));
    project_tabs_->setTabText(NoPairTab, QString("No pair (%1)").arg(no_pair_rows.size()));
    project_tabs_->setTabText(AllSymbolsTab, QString("All symbols (%1)").arg(lists["all_symbols"].toObject()["count"].toInteger()));
    project_tabs_->setTabText(CoverageTab, QString("Coverage (%1)").arg(lists["coverage"].toObject()["count"].toInteger()));
    const std::array<QJsonArray, 3> rows{
        selected_rows(objects["rows"].toArray(), current->document["inputs"].toArray()), missing["rows"].toArray(),
        no_pair_rows};
    for (int n = 0; n < 3; ++n)
    {
        auto *model = static_cast<WorkspaceTable *>(tables_[n]->model());
        // The rows are replaced, so keep the selected row, or the row now in its place, and the scroll position.
        const auto kept = tables_[n]->currentIndex();
        const bool selected = kept.isValid();
        const int kept_row = kept.row(), kept_column = kept.column();
        const auto identity = kept.data(Qt::UserRole).toJsonObject()["row_identity"].toString();
        const int scroll = tables_[n]->verticalScrollBar()->value();
        model->image_base = current->image_base;
        model->changed_paths = model_->changed_paths();
        model->replace(rows[n]);
        if (!selected || !model->rowCount())
            continue;
        int row = std::min(kept_row, model->rowCount() - 1);
        if (!identity.isEmpty())
            for (int at = 0; at < model->rowCount(); ++at)
                if (model->index(at, 0).data(Qt::UserRole).toJsonObject()["row_identity"].toString() == identity)
                {
                    row = at;
                    break;
                }
        tables_[n]->setCurrentIndex(model->index(row, kept_column));
        tables_[n]->verticalScrollBar()->setValue(scroll);
    }
    update_no_pair_actions();
    if (auto *ranges = findChild<QTableView *>("workspaceMissingRanges"))
    {
        auto *model = static_cast<WorkspaceTable *>(ranges->model());
        model->image_base = current->image_base;
        model->replace(missing["ranges"].toArray());
        ranges->setToolTip(missing["ranges_complete"].toBool()
                               ? QString{}
                               : !build.isEmpty() ? "Ranges are not complete. " + build + " to update them."
                               : QString("Ranges are not complete. Choose Compare everything to count what is missing."));
    }
}
} // namespace diffzilla::gui
