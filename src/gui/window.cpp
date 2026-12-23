#include "about.hpp"
#include "settings_window.hpp"
#include "diff_workspace.hpp"
#include "image_locations.hpp"
#include "window.hpp"
#include "match_scores.hpp"
#include "names_list_dialog.hpp"
#include "theme.hpp"
#include "fold_editor.hpp"
#include "replicated_review_dialog.hpp"
#include "listing_scroll.hpp"
#include "cursor_status.hpp"
#include "candidate_browser.hpp"
#include "export_browser.hpp"
#include "reference_browser.hpp"
#include "contribution_inspector.hpp"
#include "symbol_inspector.hpp"
#include "combo_box.hpp"
#include "diff_chrome.hpp"
#include "disclosure.hpp"
#include "creation_defaults.hpp"
#include "icons.hpp"
#include "symbol_page.hpp"
#include "project_page.hpp"
#include "project_scores.hpp"
#include "archive_member_dialog.hpp"
#include "linked_exe_page.hpp"
#include "original_pair_window.hpp"
#include "output_read_coordinator.hpp"
#include "input_settling.hpp"
#include <QGuiApplication>
#include "diffzilla/pe_imports.hpp"
#include "diff_report_project.hpp"
#include "diff_score_deltas.hpp"
#include "input_path_metadata.hpp"
#include "portable_path.hpp"
#include "import_io.hpp"
#include "diffzilla/changes.hpp"

#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QCloseEvent>
#include <QFileInfo>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QDockWidget>
#include <QFileDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QSet>
#include <QHeaderView>
#include <QGridLayout>
#include <QHash>
#include <QInputDialog>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QMenuBar>
#include <QPointer>
#include <QRegularExpression>
#include <QSaveFile>
#include <QScopedValueRollback>
#include <QSortFilterProxyModel>
#include <QTime>

#include <fstream>
#include <QMessageBox>
#include <QMouseEvent>
#include <QMenu>
#include <QSignalBlocker>
#include <QTabWidget>
#include <QScrollArea>
#include <QScrollBar>
#include <QStackedWidget>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QSettings>
#include <QStandardItemModel>
#include <QStatusBar>
#include <QTableView>
#include <QTreeView>
#include <QTextBrowser>
#include <QTimer>
#include <QToolBar>
#include <QToolButton>
#include <QVBoxLayout>
#include <algorithm>
#include <map>
#include <utility>

namespace diffzilla::gui {
namespace { constexpr auto diagnostics_not_checked = "Not checked yet. Check mapping lists any problems here."; }
namespace {
QString maybe_address(const std::optional<Rva>& rva, std::uint32_t base)
{
    return rva ? va_text(rva->value, base) : "unknown";
}
QString link_address(const std::optional<Rva>& rva, std::uint32_t base)
{
    if (!rva) return "unknown";
    return QStringLiteral("<a href=\"rva:%1\">%2</a> (RVA %3)").arg(rva->value)
        .arg(maybe_address(rva, base).toHtmlEscaped(), address_text(rva->value));
}
constexpr int module_name_role = Qt::UserRole + 2, module_folder_role = Qt::UserRole + 3;
QHBoxLayout* export_field_row(QLineEdit& edit, QPushButton& button)
{
    auto* row = new QHBoxLayout;
    row->setSpacing(ui::spacing_row);
    row->addWidget(&edit, 1);
    row->addWidget(&button);
    return row;
}
// The object path New module gives a name: other characters than letters, digits, '_', '.' and '-' become '_'.
QString default_object_path(const QString& name)
{
    auto stem = name.trimmed();
    stem.replace(QRegularExpression("[^A-Za-z0-9_.-]"), "_");
    return stem.isEmpty() ? QString{} : stem + ".obj";
}
// Why Rename cannot give module id this object path, or empty. Other modules and their units keep their paths, and
// case does not count. This module's units at its old path move with it. An unchanged path changes nothing, as in apply.
QString module_path_problem(const QList<ModuleSummary>& modules, const StableId& id, const QString& old_path, const QString& path)
{
    if (path == old_path) return {};
    if (!detail::portable_path_error(path.toStdString()).empty())
        return QStringLiteral("Use a path inside the objects folder, with / between folders, such as sub/unit.obj.");
    const auto used = [](const ModuleSummary& module, const QString& taken) {
        return QStringLiteral("Module %1 already uses %2. Choose another object path.").arg(module.name, taken);
    };
    for (const auto& module : modules) {
        if (module.id != id && module.object_path.compare(path, Qt::CaseInsensitive) == 0) return used(module, module.object_path);
        for (const auto& [unit, unit_path] : module.units)
            if (!(module.id == id && unit_path == old_path) && unit_path.compare(path, Qt::CaseInsensitive) == 0)
                return used(module, unit_path);
    }
    return {};
}
// OK waits until both fields have text.
void require_text(QDialogButtonBox& buttons, std::initializer_list<QLineEdit*> fields)
{
    auto* ok = buttons.button(QDialogButtonBox::Ok);
    const auto update = [ok, fields = std::vector<QLineEdit*>(fields)] {
        ok->setEnabled(std::ranges::all_of(fields, [](const QLineEdit* field) { return !field->text().trimmed().isEmpty(); }));
    };
    for (auto* field : fields) QObject::connect(field, &QLineEdit::textChanged, ok, update);
    update();
}
QTableView* table(QWidget* parent, const char* name)
{
    auto* view = new QTableView(parent);
    view->setObjectName(name); view->setEditTriggers(QAbstractItemView::NoEditTriggers);
    configure_result_table(*view);
    return view;
}
}
MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent),
    project_context_(std::make_shared<ProjectContext>()), session_(project_context_->session())
{
    set_settings_owner(session_, *this);
    setObjectName("mainWindow"); setWindowTitle("diffzilla"); setWindowIcon(application_icon()); resize(1500, 950); make_ui();
    connect(&session_, &Session::infoChanged, this, &MainWindow::refresh_info);
    connect(&session_, &Session::projectOpened, this, [this] {
        mapper_dismissed_ = false;
        if (!session_.info().diff_configuration.rebuilt_root().empty()) {
            show_image_diff();
            hide();
        } else {
            reveal_mapper();
        }
    });
    connect(&session_, &Session::externalChangeChanged, this, &MainWindow::refresh_external_notice);
    connect(&session_, &Session::reloaded, this, [this] {
        set_empty_text(*diagnostics_view_, diagnostics_not_checked);
        if (definition_dialog_) definition_dialog_->reject();
        loaded_root_.clear(); displayed_generation_ = 0;
        reference_browser_->clear_query();
        refresh_info();
    });
    connect(&session_, &Session::pageChanged, this, &MainWindow::refresh_page);
    connect(project_context_->project_scores().get(), &ProjectScores::changed, this, &MainWindow::refresh_catalog_scores);
    connect(&session_, &Session::catalogChanged, this, [this] {
        search_model_->set_entries(session_.catalog(), session_.info().image_base);
        const auto query = search_->text().trimmed();
        set_empty_text(*search_view_, !session_.info().loaded ? QString("Open a project to see its symbols.") :
            !query.isEmpty() ? QString("No symbol matches %1. Clear the filter or include symbols owned by a module.").arg(query) :
            !session_.info().symbol_count ? QString("No symbols yet. Choose File > Import names list… to add names.") :
            QString("No symbols fit these filters. Clear a filter to see more."));
    });
    connect(&session_, &Session::symbolCatalogChanged, this, &MainWindow::refresh_catalog);
    connect(&session_, &Session::targetsChanged, this, [this] {
        if (!pick_->isChecked()) target_model_->set_entries(session_.targets(), session_.info().image_base);
        // The list holds the first matches only; say how many there are, so a missing target is not a mystery.
        const auto shown = session_.targets().size(), matches = session_.target_matches();
        target_matches_->setText(QString("Showing %1 of %2 matches. Type more of the name to narrow them.").arg(shown).arg(matches));
        target_matches_->setVisible(!pick_->isChecked() && matches > shown);
    });
    connect(&session_, &Session::referenceChanged, this, &MainWindow::refresh_reference);
    connect(&session_, &Session::previewChanged, this, &MainWindow::refresh_preview);
    connect(&session_, &Session::busyChanged, this, [this](bool busy) {
        refresh_check_activity(); refresh_actions();
        if (!busy && pending_catalog_offset_ && !catalog_retry_queued_) {
            catalog_retry_queued_ = true;
            // Busy clears before the mutation publishes its final revision.
            QTimer::singleShot(0, this, [this] {
                catalog_retry_queued_ = false;
                if (pending_catalog_offset_) query_catalog(*pending_catalog_offset_);
            });
        }
        if (!busy) resume_shutdown();
    });
    connect(&session_, &Session::errorOccurred, this, [this](const QString& message) {
        messages_->appendPlainText(message); messages_dock_->show(); messages_dock_->raise(); statusBar()->showMessage(message); after_save_ = {};
    });
    connect(&session_, &Session::noticeOccurred, this, [this](const QString& message) { statusBar()->showMessage(message); });
    connect(&session_, &Session::saved, this, [this](const QString& receipt) {
        messages_->appendPlainText(receipt.isEmpty() ? "Saved current snapshot (no new receipt reported)." : "Saved change " + receipt);
        if (after_save_ && !session_.info().dirty && session_.info().save_problem.isEmpty()) { auto continuation = std::move(after_save_); after_save_ = {}; QTimer::singleShot(0, this, std::move(continuation)); }
    });
    connect(&session_, &Session::exported, this, [this](const QString& id, const QString& directory) {
        const auto& result = session_.export_result();
        QString summary = "Export " + id + "\n" + directory + "\nMapping " + session_.info().digest
            + "\n" + QString::number(result.exported) + " of " + QString::number(result.units.size())
            + " modules exported, " + QString::number(result.blocked) + " blocked";
        for (const auto& note : result.notes) summary += "\nWarning: " + note;
        messages_->appendPlainText(summary);
        export_browser_->receive();
        if (result.blocked || result.scope == "project") { export_dock_->show(); export_dock_->raise(); }
        messages_dock_->show(); messages_dock_->raise(); statusBar()->showMessage("Exported to " + directory);
    });
    connect(&session_, &Session::diagnosticsChanged, this, [this] { expanded_diagnostics_.clear(); refresh_diagnostics(); });
    QSettings settings; restoreGeometry(settings.value("window/geometry").toByteArray()); restoreState(settings.value("window/state").toByteArray(), 3);
    output_reads().register_reader(this, [this] {
        return !match_capture_pending_ && (!match_runner_ || (!match_runner_->active() && !match_runner_->pending()));
    });
    connect(qApp, &QGuiApplication::applicationStateChanged, this, [this](Qt::ApplicationState state) {
        match_suspended_ = state != Qt::ApplicationActive;
        if (!match_suspended_ && match_waiting_for_focus_) refresh_match_scores(*match_waiting_for_focus_);
    });
    refresh_actions();
}
MainWindow::~MainWindow()
{
    delete diff_workspace_.data();
    match_runner_.reset();
    output_reads().remove_reader(this);
    // Auxiliary tasks and their navigation callbacks must stop before members.
    // Qt destroys child widgets after Session and the other C++ members.
    // Their teardown signals must not reenter callbacks that use those members.
    QObject::disconnect(&session_, nullptr, this, nullptr);
    for (auto* child : findChildren<QObject*>()) QObject::disconnect(child, nullptr, this, nullptr);
}

void MainWindow::make_ui()
{
    auto action = [this](const QString& label, const char* name, const QKeySequence& key, auto slot) {
        auto* result = new QAction(label, this); result->setObjectName(name); result->setShortcut(key); connect(result, &QAction::triggered, this, slot); return result;
    };
    new_ = action("New project…", "newProjectAction", QKeySequence::New, &MainWindow::choose_new_project);
    open_ = action("Open project…", "openAction", QKeySequence::Open, &MainWindow::choose_project);
    attach_ = action("Choose executable…", "attachAction", {}, &MainWindow::choose_image);
    seed_ = action("Seed imports", "seedImportsAction", {}, [this] { session_.seed_imports(); });
    create_contribution_ = action("Create allocation…", "createContributionAction", {}, &MainWindow::choose_contribution);
    split_contribution_ = action("Split allocation at cursor", "splitContributionAction", {},
                                 [this] { contribution_inspector_->split(); });
    merge_contribution_ = action("Merge allocation with next", "mergeContributionAction", {},
                                 [this] { contribution_inspector_->merge(); });
    delete_contribution_ = action("Delete allocation", "deleteContributionAction", {},
                                  [this] { contribution_inspector_->remove(); });
    decode_action_ = action("Decode as code", "decodeAsCodeAction", QKeySequence(Qt::Key_C),
                            [this](bool decode) { decode_at_cursor(decode); });
    decode_action_->setCheckable(true);
    define_function_ = action("Define function…", "defineFunctionAction", QKeySequence(Qt::Key_P),
                              &MainWindow::define_function);
    define_data_ = action("Define data…", "defineDataAction", QKeySequence(Qt::Key_D), &MainWindow::define_data);
    rename_symbol_ = action("Rename or create symbol…", "renameSymbolAction", QKeySequence(Qt::Key_N),
                            [this] { symbol_inspector_->rename(); inspector_tabs_->setCurrentWidget(symbol_scroll_); });
    symbol_size_ = action("Set symbol size…", "setSymbolSizeAction", {}, [this] { symbol_inspector_->set_size(); });
    delete_symbol_ = action("Delete symbol", "deleteSymbolAction", {}, [this] { symbol_inspector_->remove(); });
    scan_module_ = action("Scan module for relocations", "scanModuleAction", {}, &MainWindow::scan_module);
    scan_selection_ = action("Scan selection for relocations", "scanSelectionAction", {},
                             &MainWindow::scan_selection);
    scan_selection_->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    for (auto* shortcut : {decode_action_, define_function_, define_data_, rename_symbol_})
        shortcut->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    save_ = action("Save", "saveAction", QKeySequence::Save, [this] { save_project(); });
    reload_ = action("Reload saved project…", "reloadProjectAction", {}, &MainWindow::reload_project);
    undo_ = action("Undo", "undoAction", QKeySequence::Undo, [this] { session_.undo(); });
    redo_ = action("Redo", "redoAction", QKeySequence::Redo, [this] { session_.redo(); });
    undo_->setIcon(undo_icon()); redo_->setIcon(redo_icon());
    export_ = action("Export module…", "exportAction", {}, &MainWindow::choose_export);
    export_project_ = action("Export project…", "exportProjectAction", {}, &MainWindow::choose_project_export);
    check_ = action("Check mapping", "checkAction", {}, [this] {
        check_opened_diagnostics_ = diagnostics_dock_->isHidden();
        diagnostics_dock_->show(); diagnostics_dock_->raise(); session_.check(module_id());
    });
    back_ = action("Back", "backAction", QKeySequence(Qt::ALT | Qt::Key_Left), [this] { navigate_history(false); });
    forward_ = action("Forward", "forwardAction", QKeySequence(Qt::ALT | Qt::Key_Right), [this] { navigate_history(true); });
    auto* go = action("Go to address…", "gotoAction", QKeySequence(Qt::CTRL | Qt::Key_G), &MainWindow::go_to);
    go->setToolTip("Goes to a hexadecimal VA or RVA you type (G in the listing, or Ctrl+G).");
    auto* file = menuBar()->addMenu("File");
    file->addActions({new_, open_, attach_, save_, reload_, export_, export_project_});
    import_names_list_ = file->addAction("Import names list\u2026", this, [this] { import_names_list(session_, *this); });
    import_names_list_->setObjectName("mapperImportNamesList");
    file->addAction("Settings\u2026", this, [this] { open_settings(session_, this); })->setObjectName("mapperSettingsAction");
    file->addSeparator(); file->addAction("Close", QKeySequence::Close, this, &QWidget::close);
    file->addAction("Quit", QKeySequence(Qt::CTRL | Qt::Key_Q), this, [this] { request_quit(*this); })
        ->setObjectName("mapperQuitAction");
    folds_ = action("Reviewed folded functions…", "foldsAction", {}, &MainWindow::show_folds);
    replicated_ = action("Replicated groups…", "replicatedGroupsAction", {}, &MainWindow::show_replicated_groups);
    replicated_->setToolTip("Reviews definitions the original repeats in multiple modules and chooses how to compare each group.");
    auto* edit = menuBar()->addMenu("Edit"); edit->addActions({undo_, redo_}); edit->addSeparator(); edit->addAction(seed_);
    edit->addSeparator();
    edit->addActions({create_contribution_, split_contribution_, merge_contribution_, delete_contribution_});
    edit->addSeparator();
    edit->addActions({decode_action_, define_function_, define_data_, rename_symbol_, symbol_size_, delete_symbol_});
    edit->addSeparator();
    edit->addActions({scan_module_, scan_selection_, folds_, replicated_});
    references_action_ = action("Show relocations", "showReferencesAction", QKeySequence(Qt::Key_X), &MainWindow::show_focused_references);
    references_action_->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    auto* navigation = menuBar()->addMenu("Navigate"); navigation->addActions({go, back_, forward_, references_action_});
    auto* view = menuBar()->addMenu("View");
    menuBar()->addMenu("Help")->addAction(about_action(*this));
    view->addAction("Comparison", this, &MainWindow::show_diff_workspace)->setObjectName("mapperComparison");
    auto* diff = view->addAction("Compare this symbol", QKeySequence(Qt::CTRL | Qt::Key_1), this, &MainWindow::show_diff);
    diff->setObjectName("showDiffAction");
    diff->setToolTip("Compares a symbol or opens an export package.");
    view->addAction("Compare objects", QKeySequence(Qt::CTRL | Qt::Key_2), this, &MainWindow::show_image_diff)->setObjectName("showImageDiffAction");
    view->addAction("Compare linked exe", QKeySequence(Qt::CTRL | Qt::Key_3), this, &MainWindow::show_linked_diff)
        ->setObjectName("showLinkedDiffAction");
    view->addSeparator();
    refresh_match_ = view->addAction("Refresh match scores", this, [this] { refresh_match_scores(); });
    refresh_match_->setObjectName("refreshMatchScoresAction");
    refresh_match_->setToolTip("Compares the objects folder and shows each symbol's score under Symbols.");
    follow_match_ = view->addAction("Refresh match scores after edits");
    follow_match_->setObjectName("followMatchScoresAction");
    follow_match_->setCheckable(true);
    follow_match_->setToolTip("While match scores are shown, compare again after mapping edits. "
                              "The open-object-only preference pauses these automatic score refreshes.");
    // Tests and captures run offscreen, with no user's compiler to wait for.
    if (QGuiApplication::platformName() != QLatin1String("offscreen"))
        output_reads().set_compile_probe(compiler_running);
    connect(&output_reads(), &OutputReadCoordinator::buildActivityChanged, this, [this](bool active) {
        if (!active && match_waiting_for_compile_) refresh_match_scores(*match_waiting_for_compile_);
    });
    follow_match_timer_ = new QTimer(this);
    follow_match_timer_->setObjectName("followMatchScoresTimer");
    follow_match_timer_->setSingleShot(true);
    follow_match_timer_->setInterval(1500);
    connect(follow_match_timer_, &QTimer::timeout, this, [this] {
        if (match_scores_ && automatic_match_refresh_allowed()) refresh_match_scores(MatchRefresh::Automatic);
    });
    view->addSeparator();
    auto* show_rva = view->addAction("Show RVA column"); show_rva->setCheckable(true);
    auto* show_bytes = view->addAction("Show bytes"); show_bytes->setCheckable(true); show_bytes_ = show_bytes;
    // These two rarely decide anything, and with them the listing doesn't fit beside the panels.
    for (const auto& [label, column, key] : {std::tuple{"Show symbols column", 5, "window/showSymbolsColumn"}, std::tuple{"Show module column", 6, "window/showModuleColumn"}}) {
        auto* show = view->addAction(label); show->setCheckable(true);
        connect(show, &QAction::toggled, this, [this, column, key](bool shown) {
            listing_view_->setColumnHidden(column, !shown); QSettings().setValue(key, shown);
        });
        listing_columns_.push_back({show, column, key});
    }
    raw_names_ = view->addAction("Show raw symbol names"); raw_names_->setObjectName("showRawNamesAction"); raw_names_->setCheckable(true);
    auto* show_legend = view->addAction("Show legend"); show_legend->setObjectName("showLegendAction"); show_legend->setCheckable(true);
    view->addSeparator();
    auto* panels = view->addMenu("Panels");
    add_theme_menu(*view);
    auto* toolbar = addToolBar("Project"); toolbar->setObjectName("projectToolbar"); toolbar->setMovable(false);
    toolbar->addActions({back_, forward_, go}); toolbar->addSeparator();
    toolbar->addActions({save_, undo_, redo_}); toolbar->addSeparator(); toolbar->addAction(check_);
    toolbar->addSeparator();
    for (const char* name : {"showDiffAction", "showImageDiffAction", "showLinkedDiffAction"}) toolbar->addAction(findChild<QAction*>(name));
    check_->setToolTip("Validates the mapping in this module and lists any problems under Diagnostics.");
    // A toolbar tip that only repeats the label says more with the shortcut beside it.
    for (auto* tool : toolbar->actions())
        if (!tool->isSeparator() && !tool->shortcut().isEmpty() && tool->toolTip() == tool->text())
            tool->setToolTip(QString("%1 (%2)").arg(tool->text(), tool->shortcut().toString(QKeySequence::NativeText)));
    for (auto* edit_action : {undo_, redo_}) if (auto* button = qobject_cast<QToolButton*>(toolbar->widgetForAction(edit_action))) {
        button->setToolButtonStyle(Qt::ToolButtonIconOnly);
        button->setAccessibleName(edit_action->text());
        button->setObjectName(edit_action == undo_ ? "undoToolButton" : "redoToolButton");
    }

    auto* browser = new QWidget(this); auto* browser_layout = new QVBoxLayout(browser);
    browser_layout->setContentsMargins(ui::compact_margins); browser_layout->setSpacing(ui::spacing_compact);
    module_ = new ComboBox(browser); module_->setObjectName("moduleSelector"); module_->set_bounded_width(); module_->addItem("All modules", QString{});
    module_->set_hint("Module to browse, check and export"); browser_layout->addWidget(module_);
    module_->setToolTip("Choose a module to browse, check and export. The listing shows all addresses and highlights the selected module.");
    search_ = new QLineEdit(browser); search_->setObjectName("symbolSearch"); search_->setPlaceholderText("Filter symbols"); search_->setToolTip("Shows symbols whose name or stable ID contains this text."); browser_layout->addWidget(search_);
    auto* catalog_filters = new QHBoxLayout;
    ownerless_filter_ = new QCheckBox("Not owned by a module", browser); ownerless_filter_->setObjectName("ownerlessSymbolFilter");
    ownerless_filter_->setToolTip("Show symbols without a module across the whole project.");
    function_filter_ = new QCheckBox("Functions only", browser); function_filter_->setObjectName("functionSymbolFilter");
    catalog_filters->addWidget(ownerless_filter_, 0, Qt::AlignLeft); catalog_filters->addWidget(function_filter_, 0, Qt::AlignLeft); catalog_filters->addStretch(); browser_layout->addLayout(catalog_filters);
    search_view_ = table(browser, "symbolResults"); search_model_ = new CatalogModel(search_view_); search_view_->setModel(search_model_);
    set_empty_text(*search_view_, "Open a project to see its symbols.");
    search_view_->horizontalHeader()->setToolTip("Double-click a symbol to go there.");
    search_view_->horizontalHeader()->setStretchLastSection(false);
    search_view_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    search_view_->setColumnWidth(1, search_view_->fontMetrics().horizontalAdvance("0x00400000") + 18);
    search_view_->hideColumn(2); search_view_->hideColumn(3); search_view_->hideColumn(catalog_match_column);
    search_view_->setColumnWidth(catalog_match_column, search_view_->fontMetrics().horizontalAdvance("100.00%") + 18);
    browser_layout->addWidget(search_view_);
    connect(search_view_->verticalScrollBar(), &QScrollBar::valueChanged, this, &MainWindow::fetch_more_symbols);
    connect(search_view_->verticalScrollBar(), &QScrollBar::rangeChanged, this, &MainWindow::fetch_more_symbols);
    catalog_status_ = new QLabel(browser); catalog_status_->setObjectName("symbolCatalogStatus"); catalog_status_->setTextFormat(Qt::PlainText); catalog_status_->setWordWrap(true); catalog_status_->setContentsMargins(ui::header_text_margins); browser_layout->addWidget(catalog_status_);
    match_status_ = new QLabel(browser); match_status_->setObjectName("matchScoreStatus"); match_status_->setTextFormat(Qt::PlainText); match_status_->setWordWrap(true); match_status_->setContentsMargins(ui::header_text_margins); match_status_->hide(); browser_layout->addWidget(match_status_);
    auto* open_settings_button = new QPushButton("Open settings", browser); open_settings_button->setObjectName("matchOpenSettings"); browser_layout->addWidget(open_settings_button);
    match_settings_ = open_settings_button;
    open_settings_button->hide();
    connect(open_settings_button, &QPushButton::clicked, this, [this] { open_settings(session_, this); });
    connect(ownerless_filter_, &QCheckBox::toggled, this, [this] { query_catalog(); });
    connect(function_filter_, &QCheckBox::toggled, this, [this] { query_catalog(); });
    auto* browser_dock = new QDockWidget("Symbols", this); browser_dock->setObjectName("browserDock"); browser_dock->setWidget(browser);
    addDockWidget(Qt::LeftDockWidgetArea, browser_dock); panels->addAction(browser_dock->toggleViewAction());

    auto* modules = new QWidget(this); auto* modules_layout = new QVBoxLayout(modules);
    modules_view_ = new QTreeView(modules);
    modules_view_->setObjectName("modulesView"); modules_view_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    configure_result_tree(*modules_view_);
    // The model is replaced after every edit, so what's folded is kept here.
    connect(modules_view_, &QTreeView::collapsed, this, [this](const QModelIndex& index) { collapsed_module_folders_.insert(index.data(module_folder_role).toString()); });
    connect(modules_view_, &QTreeView::expanded, this, [this](const QModelIndex& index) { collapsed_module_folders_.remove(index.data(module_folder_role).toString()); });
    // The contribution count stays a right-click on the header away, so the name keeps its width.
    add_column_menu(*modules_view_, 1, 3);
    modules_view_->header()->setToolTip("Each module owns allocations and exports as one object. Folders follow the slashes in module names.");
    modules_layout->setContentsMargins(ui::compact_margins); modules_layout->setSpacing(ui::spacing_compact);
    modules_layout->addWidget(modules_view_);
    auto* module_buttons = new QGridLayout;
    create_module_ = new QPushButton("New…", modules); create_module_->setObjectName("createModuleButton");
    rename_module_ = new QPushButton("Rename…", modules); rename_module_->setObjectName("renameModuleButton");
    delete_module_ = new QPushButton("Delete", modules); delete_module_->setObjectName("deleteModuleButton");
    library_module_ = new QPushButton("Set library…", modules); library_module_->setObjectName("libraryModuleButton");
    library_module_->setToolTip("Records the library and the object in it that this module was linked from.");
    module_buttons->addWidget(create_module_, 0, 0); module_buttons->addWidget(rename_module_, 0, 1);
    module_buttons->addWidget(delete_module_, 1, 0); module_buttons->addWidget(library_module_, 1, 1);
    modules_layout->addLayout(module_buttons);
    auto* module_reason = new QLabel(modules);
    module_reason->setObjectName("mapperModuleActionsReason");
    module_reason->setWordWrap(true);
    module_reason->hide();
    modules_layout->addWidget(module_reason);
    modules_dock_ = new QDockWidget("Modules", this); modules_dock_->setObjectName("modulesDock"); modules_dock_->setWidget(modules);
    addDockWidget(Qt::LeftDockWidgetArea, modules_dock_); tabifyDockWidget(browser_dock, modules_dock_);
    panels->addAction(modules_dock_->toggleViewAction()); browser_dock->raise();

    workspace_ = new QStackedWidget(this);
    auto* welcome = new QWidget(workspace_); auto* welcome_layout = new QVBoxLayout(welcome);
    welcome_layout->addStretch(); auto* heading = new QLabel("Create or open a project", welcome);
    heading->setFont(ui::heading_font(heading->font())); heading->setWordWrap(true);
    welcome_layout->addWidget(heading);
    auto* welcome_text = new QLabel("A project maps one original executable. Create a project from that executable or open a saved project.", welcome);
    welcome_text->setWordWrap(true); welcome_layout->addWidget(welcome_text);
    auto* welcome_new = new QPushButton("New project…", welcome); welcome_new->setObjectName("welcomeNewProjectButton");
    welcome_new->setMaximumWidth(ui::welcome_button_width);
    ui::set_primary(*welcome_new);
    connect(welcome_new, &QPushButton::clicked, this, &MainWindow::choose_new_project); welcome_layout->addWidget(welcome_new);
    auto* welcome_open = new QPushButton("Open project…", welcome); welcome_open->setMaximumWidth(ui::welcome_button_width);
    connect(welcome_open, &QPushButton::clicked, this, &MainWindow::choose_project); welcome_layout->addWidget(welcome_open); welcome_layout->addStretch();
    workspace_->addWidget(welcome);
    auto* center = new QWidget(workspace_); auto* center_layout = new QVBoxLayout(center); center_layout->setContentsMargins(ui::flush_margins); center_layout->setSpacing(ui::no_spacing);
    first_steps_ = new SetupBanner("mapperFirstSteps", center);
    first_steps_->set_message("This mapping has no modules yet. Import a names list to name addresses, or compare your objects with the original to create modules.");
    for (const auto& [label, command] : {std::pair{"Import names list…", import_names_list_},
                                        std::pair{"Compare objects", findChild<QAction*>("showImageDiffAction")}}) {
        auto* button = new QPushButton(label, first_steps_);
        connect(button, &QPushButton::clicked, command, &QAction::trigger);
        connect(command, &QAction::changed, button, [button, command] { button->setEnabled(command->isEnabled()); });
        first_steps_->add_button(button);
    }
    center_layout->addWidget(first_steps_);
    external_notice_ = new SetupBanner("externalChangeNotice", center, "externalChangeText");
    reload_button_ = new QPushButton("Reload…", external_notice_); reload_button_->setObjectName("reloadProjectButton");
    connect(reload_button_, &QPushButton::clicked, this, &MainWindow::reload_project);
    settings_problems_button_ = new QPushButton("Show all problems", external_notice_);
    settings_problems_button_->setObjectName("settingsProblemsButton");
    connect(settings_problems_button_, &QPushButton::clicked, this,
            [this] { open_settings(session_, this)->set_project_problems(all_settings_problems_); });
    external_notice_->add_button(settings_problems_button_);
    external_notice_->add_button(reload_button_);
    center_layout->addWidget(external_notice_);
    project_status_ = new QLabel(this); project_status_->setObjectName("projectStatus");
    project_status_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    project_status_->setMinimumWidth(0); project_status_->setMaximumWidth(ui::path_field_width);
    statusBar()->addPermanentWidget(project_status_, 1); project_status_->hide();
    connect(project_status_, &QLabel::linkActivated, this, [this] { choose_image(); });
    image_banner_ = new SetupBanner("noImageBanner", center); center_layout->addWidget(image_banner_); image_banner_->hide();
    image_banner_->set_message("Choose the original executable to see its bytes and instructions.");
    auto* image_button = new QPushButton("Choose executable…", image_banner_); image_button->setObjectName("noImageChoose");
    connect(image_button, &QPushButton::clicked, this, &MainWindow::choose_image); image_banner_->add_button(image_button);
    legend_ = new QLabel(center); legend_->setObjectName("listingLegend"); legend_->setWordWrap(true); legend_->setContentsMargins(ui::panel_margins); center_layout->addWidget(legend_); refresh_legend();
    listing_view_ = table(center, "listingView"); listing_view_->setFont(ui::code_font());
    listing_view_->setSelectionMode(QAbstractItemView::ExtendedSelection); listing_model_ = new ListingModel(listing_view_); listing_view_->setModel(listing_model_);
    configure_listing_view(listing_view_); listing_view_->setMinimumWidth(ui::listing_min_width);
    const int headed_row_height = listing_view_->verticalHeader()->defaultSectionSize() + listing_view_->fontMetrics().height() + 6;
    listing_view_->setMinimumHeight(ui::listing_min_rows * headed_row_height + listing_view_->horizontalHeader()->sizeHint().height()
        + listing_view_->horizontalScrollBar()->sizeHint().height() + 2 * listing_view_->frameWidth());
    listing_view_->installEventFilter(this); listing_view_->viewport()->installEventFilter(this); center_layout->addWidget(listing_view_);
    listing_scroll_ = new ListingScroll(session_, *listing_model_, *listing_view_, this);
    connect(listing_scroll_, &ListingScroll::stateChanged, this, &MainWindow::refresh_listing_status);
    // A status message hides the bar's left side until it ends, and the cursor line has to stay.
    cursor_status_ = new CursorStatus(this); cursor_status_->setMaximumWidth(ui::cursor_line_width); statusBar()->insertPermanentWidget(0, cursor_status_, 1);
    page_status_ = new QLabel(this); page_status_->setObjectName("pageStatus"); page_status_->setContentsMargins(ui::status_item_margins); statusBar()->addWidget(page_status_, 1);
    workspace_->addWidget(center); setCentralWidget(workspace_);

    inspector_tabs_ = new QTabWidget(this); inspector_tabs_->setObjectName("inspectorTabs");
    // Scroll arrows would hide a tab in a narrow panel; a shortened title still shows it is there.
    inspector_tabs_->setUsesScrollButtons(false); inspector_tabs_->setElideMode(Qt::ElideRight);
    contribution_inspector_ = new ContributionInspector(session_, inspector_tabs_);
    auto* contribution_scroll = new QScrollArea(inspector_tabs_);
    contribution_scroll->setObjectName("contributionScroll"); contribution_scroll->setWidgetResizable(true);
    contribution_scroll->setFrameShape(QFrame::NoFrame); contribution_scroll->setWidget(contribution_inspector_);
    auto* contribution_page = new QWidget(inspector_tabs_); auto* contribution_layout = new QVBoxLayout(contribution_page);
    contribution_layout->setContentsMargins(ui::flush_margins); contribution_layout->setSpacing(ui::no_spacing);
    contribution_layout->addWidget(contribution_scroll, 1); contribution_layout->addWidget(contribution_inspector_->actions());
    inspector_tabs_->addTab(contribution_page, "Allocation");
    auto* inspector = new QWidget(inspector_tabs_); auto* inspector_layout = new QVBoxLayout(inspector);
    inspector_layout->setContentsMargins(ui::compact_margins); inspector_layout->setSpacing(ui::spacing_compact);
    references_ = new ComboBox(inspector); references_->setObjectName("referenceSelector"); references_->set_bounded_width(); inspector_layout->addWidget(references_); references_->hide();
    reference_summary_ = new QTextBrowser(inspector); reference_summary_->setObjectName("referenceSummary"); reference_summary_->setOpenLinks(false);
    set_flat_text_panel(*reference_summary_); reference_summary_->setMinimumHeight(ui::compact_text_height); reference_summary_->setMaximumHeight(ui::tall_text_height);
    reference_summary_->setHtml("<b>Relocation</b><p>Choose a row in the listing to see where its relocation points.</p>"); inspector_layout->addWidget(reference_summary_);
    change_target_ = new QPushButton("Change relocation target\u2026", inspector); change_target_->setObjectName("changeTargetButton"); inspector_layout->addWidget(change_target_);
    change_target_->setToolTip("Makes this relocation point to another symbol. The destination address is unchanged.");
    auto* decisions = new QGridLayout;
    accept_reference_ = new QPushButton("Restore relocation", inspector); accept_reference_->setObjectName("acceptReferenceButton");
    reject_reference_ = new QPushButton("Strike out relocation", inspector); reject_reference_->setObjectName("rejectReferenceButton");
    delete_reference_ = new QPushButton("Delete relocation", inspector); delete_reference_->setObjectName("deleteReferenceButton");
    accept_reference_->setToolTip("Restores this struck out relocation in the mapping.");
    reject_reference_->setToolTip("Marks this relocation as not an address.");
    decisions->addWidget(accept_reference_, 0, 0); decisions->addWidget(reject_reference_, 0, 1);
    decisions->addWidget(delete_reference_, 1, 1);
    inspector_layout->addLayout(decisions);
    connect(accept_reference_, &QPushButton::clicked, this, [this] { decide_inspected(ReferenceState::Accepted); });
    connect(reject_reference_, &QPushButton::clicked, this, [this] { decide_inspected(ReferenceState::Rejected); });
    connect(delete_reference_, &QPushButton::clicked, this, [this] {
        if (!inspected_reference_.empty()) session_.delete_reference(inspected_reference_);
    });
    target_picker_ = new QWidget(inspector); target_picker_->setObjectName("targetPicker"); auto* target_layout = new QVBoxLayout(target_picker_); target_layout->setContentsMargins(ui::picker_margins);
    auto* target_hint = new QLabel("Choose a symbol. The offset leaves the destination address unchanged.", target_picker_); target_hint->setWordWrap(true); target_layout->addWidget(target_hint);
    target_search_ = new QLineEdit(target_picker_); target_search_->setObjectName("targetSearch"); target_search_->setPlaceholderText("Find a symbol or allocation in any module"); target_layout->addWidget(target_search_);
    auto* picking = new QHBoxLayout;
    pick_ = new QToolButton(target_picker_); pick_->setObjectName("pickTarget"); pick_->setText("Pick from listing"); pick_->setCheckable(true); picking->addWidget(pick_);
    back_source_ = new QPushButton("Back to source", target_picker_); back_source_->setObjectName("backToSourceButton"); picking->addWidget(back_source_); target_layout->addLayout(picking);
    target_view_ = table(target_picker_, "targetResults"); target_model_ = new CatalogModel(target_view_); target_view_->setModel(target_model_);
    target_view_->setMinimumHeight(ui::compact_text_height); target_view_->setMaximumHeight(ui::tall_text_height); target_view_->setColumnWidth(0, 210); target_view_->setColumnWidth(1, 100); target_view_->setColumnWidth(2, 92); target_view_->setColumnWidth(3, 100); target_view_->horizontalHeader()->moveSection(2, 1); target_layout->addWidget(target_view_);
    target_matches_ = new QLabel(target_picker_); target_matches_->setObjectName("targetMatches"); target_matches_->setWordWrap(true); target_matches_->setTextFormat(Qt::PlainText); target_matches_->hide(); target_layout->addWidget(target_matches_);
    preview_text_ = new QLabel(target_picker_); preview_text_->setObjectName("bindingPreview"); preview_text_->setWordWrap(true); preview_text_->setTextFormat(Qt::PlainText);
    preview_text_->setTextInteractionFlags(Qt::TextSelectableByMouse); target_layout->addWidget(preview_text_);
    auto* target_buttons = new QHBoxLayout;
    apply_ = new QPushButton("Change relocation target", target_picker_); apply_->setObjectName("applyRebind"); target_buttons->addWidget(apply_);
    auto* cancel = new QPushButton("Cancel", target_picker_); cancel->setObjectName("cancelTargetButton"); target_buttons->addWidget(cancel); target_layout->addLayout(target_buttons);
    inspector_layout->addWidget(target_picker_); target_picker_->hide();
    technical_details_ = new QWidget(inspector); technical_details_->setObjectName("technicalDetails"); auto* technical_layout = new QVBoxLayout(technical_details_); technical_layout->setContentsMargins(ui::flush_margins);
    technical_toggle_ = make_disclosure("Technical details", "technicalDetailsToggle", *technical_details_, inspector); inspector_layout->addWidget(technical_toggle_);
    reference_text_ = new QTextBrowser(technical_details_); reference_text_->setObjectName("referenceDetails"); reference_text_->setOpenLinks(false); reference_text_->setMinimumHeight(ui::tall_text_height); technical_layout->addWidget(reference_text_);
    details_ = new QPlainTextEdit(technical_details_); details_->setObjectName("selectionDetails"); details_->setReadOnly(true); details_->setMaximumHeight(ui::text_panel_height); technical_layout->addWidget(details_);
    inspector_layout->addWidget(technical_details_); inspector_layout->addStretch();
    auto* inspector_scroll = new QScrollArea(this); inspector_scroll->setObjectName("referenceScroll");
    inspector_scroll->setWidgetResizable(true); inspector_scroll->setFrameShape(QFrame::NoFrame); inspector_scroll->setWidget(inspector);
    inspector_tabs_->addTab(inspector_scroll, "Relocation");
    symbol_inspector_ = new SymbolInspector(session_, inspector_tabs_);
    auto* symbol_scroll = new QScrollArea(inspector_tabs_);
    symbol_scroll->setObjectName("symbolScroll"); symbol_scroll->setWidgetResizable(true);
    symbol_scroll->setFrameShape(QFrame::NoFrame); symbol_scroll->setWidget(symbol_inspector_);
    symbol_scroll_ = symbol_scroll;
    inspector_tabs_->addTab(symbol_scroll, "Symbol"); inspector_tabs_->setCurrentIndex(0);
    auto* inspector_dock = new QDockWidget("Inspector", this); inspector_dock->setObjectName("inspectorDock"); inspector_dock->setWidget(inspector_tabs_);
    addDockWidget(Qt::RightDockWidgetArea, inspector_dock); panels->addAction(inspector_dock->toggleViewAction());
    symbol_inspector_->set_presentation_active(false);
    contribution_inspector_->set_presentation_active(false);
    connect(inspector_dock, &QDockWidget::visibilityChanged, this, [this](bool visible) {
        inspector_visible_ = visible;
        symbol_inspector_->set_presentation_active(visible && inspector_tabs_->currentIndex() == 2);
        contribution_inspector_->set_presentation_active(visible && inspector_tabs_->currentIndex() == 0);
        request_reference();
    });
    connect(inspector_tabs_, &QTabWidget::currentChanged, this, [this](int tab) {
        symbol_inspector_->set_presentation_active(inspector_visible_ && tab == 2);
        contribution_inspector_->set_presentation_active(inspector_visible_ && tab == 0);
        request_reference();
    });

    // Everything a dock holds sits the same distance from its edge.
    const auto inset = [this](QWidget* content) {
        auto* page = new QWidget(this); auto* page_layout = new QVBoxLayout(page);
        page_layout->setContentsMargins(ui::compact_margins); page_layout->addWidget(content);
        return page;
    };
    diagnostics_view_ = table(this, "diagnosticsView");
    set_empty_text(*diagnostics_view_, diagnostics_not_checked);
    diagnostics_dock_ = new QDockWidget("Diagnostics", this); diagnostics_dock_->setObjectName("diagnosticsDock"); diagnostics_dock_->setWidget(inset(diagnostics_view_)); addDockWidget(Qt::BottomDockWidgetArea, diagnostics_dock_); panels->addAction(diagnostics_dock_->toggleViewAction());
    messages_ = new QPlainTextEdit(this); messages_->setObjectName("operationMessages"); messages_->setReadOnly(true);
    messages_->setPlaceholderText("Messages from saves and other operations appear here.");
    messages_dock_ = new QDockWidget("Operations", this); messages_dock_->setObjectName("operationsDock"); messages_dock_->setWidget(inset(messages_)); addDockWidget(Qt::BottomDockWidgetArea, messages_dock_); tabifyDockWidget(diagnostics_dock_, messages_dock_); panels->addAction(messages_dock_->toggleViewAction());
    auto* gaps = new QWidget(this); auto* gaps_layout = new QVBoxLayout(gaps);
    gaps_layout->setContentsMargins(ui::compact_margins); gaps_layout->setSpacing(ui::spacing_compact);
    gaps_view_ = table(gaps, "gapsView"); gaps_layout->addWidget(gaps_view_);
    auto* gap_buttons = new QHBoxLayout;
    next_gap_ = new QPushButton("Next gap", gaps); next_gap_->setObjectName("nextGapButton");
    next_gap_->setToolTip("Goes to the first listed gap after the cursor. Hidden alignment fill is skipped.");
    next_conflict_ = new QPushButton("Next conflict", gaps); next_conflict_->setObjectName("nextConflictButton");
    next_conflict_->setToolTip("Goes to the first listed conflict after the cursor.");
    gaps_show_fill_ = new QCheckBox("Show alignment fill", gaps); gaps_show_fill_->setObjectName("gapsShowFill");
    gaps_show_fill_->setToolTip("Alignment fill is calculated: fewer than 16 fill or reserved bytes up to an owned, 16-aligned start.");
    gaps_hidden_fill_ = new QLabel(gaps); gaps_hidden_fill_->setObjectName("gapsHiddenFill"); gaps_hidden_fill_->hide();
    gap_buttons->addWidget(next_gap_); gap_buttons->addWidget(next_conflict_); gap_buttons->addWidget(gaps_show_fill_);
    gap_buttons->addWidget(gaps_hidden_fill_); gap_buttons->addStretch();
    gaps_layout->addLayout(gap_buttons);
    gaps_dock_ = new QDockWidget("Gaps", this); gaps_dock_->setObjectName("gapsDock"); gaps_dock_->setWidget(gaps);
    addDockWidget(Qt::BottomDockWidgetArea, gaps_dock_); tabifyDockWidget(diagnostics_dock_, gaps_dock_);
    panels->addAction(gaps_dock_->toggleViewAction()); gaps_dock_->hide();
    auto* units = new QWidget(this); auto* units_layout = new QVBoxLayout(units);
    units_layout->setContentsMargins(ui::compact_margins); units_layout->setSpacing(ui::spacing_compact);
    units_totals_ = new QLabel("Refresh match scores to compare every object.", units);
    units_totals_->setObjectName("unitsTotals"); units_totals_->setTextFormat(Qt::PlainText); units_totals_->setWordWrap(true);
    units_layout->addWidget(units_totals_);
    units_view_ = table(units, "unitsOverview"); units_view_->setSortingEnabled(true); units_layout->addWidget(units_view_);
    auto* unit_buttons = new QHBoxLayout;
    auto* refresh_units = new QPushButton("Refresh", units); refresh_units->setObjectName("refreshUnitsButton");
    refresh_units->setToolTip("Compares the objects again and updates their scores.");
    export_units_report_ = new QPushButton("Export match report…", units); export_units_report_->setObjectName("exportUnitsReportButton");
    export_units_report_->setToolTip("Saves this report as JSON, the same file the diffzilla diff command writes with --format json --report.");
    export_units_report_->setEnabled(false);
    unit_buttons->addWidget(refresh_units); unit_buttons->addWidget(export_units_report_); unit_buttons->addStretch();
    units_layout->addLayout(unit_buttons);
    units_dock_ = new QDockWidget("Objects", this); units_dock_->setObjectName("unitsDock"); units_dock_->setWidget(units);
    addDockWidget(Qt::BottomDockWidgetArea, units_dock_); tabifyDockWidget(diagnostics_dock_, units_dock_);
    panels->addAction(units_dock_->toggleViewAction()); units_dock_->hide();
    connect(refresh_units, &QPushButton::clicked, this, [this] { refresh_match_scores(); });
    connect(export_units_report_, &QPushButton::clicked, this, &MainWindow::export_match_report);
    connect(units_view_, &QTableView::doubleClicked, this, [this](const QModelIndex& index) {
        const auto module = index.siblingAtColumn(1).data(Qt::UserRole).toString();
        for (const auto& summary : session_.info().module_summaries)
            if (text(summary.id) == module && summary.start) { navigate(*summary.start); return; }
        statusBar()->showMessage("This module owns no allocation to open.");
    });
    reference_browser_ = new ReferenceBrowser(session_, this);
    references_dock_ = new QDockWidget("Relocations", this); references_dock_->setObjectName("referencesDock"); references_dock_->setWidget(reference_browser_);
    addDockWidget(Qt::BottomDockWidgetArea, references_dock_); tabifyDockWidget(diagnostics_dock_, references_dock_);
    panels->addAction(references_dock_->toggleViewAction());
    candidate_browser_ = new CandidateBrowser(session_, this);
    candidates_dock_ = new QDockWidget("Possible pointers", this); candidates_dock_->setObjectName("candidatesDock");
    candidates_dock_->setWidget(candidate_browser_);
    addDockWidget(Qt::BottomDockWidgetArea, candidates_dock_); tabifyDockWidget(diagnostics_dock_, candidates_dock_);
    panels->addAction(candidates_dock_->toggleViewAction());
    export_browser_ = new ExportBrowser(session_, this);
    export_dock_ = new QDockWidget("Export", this); export_dock_->setObjectName("exportDock");
    export_dock_->setWidget(export_browser_);
    addDockWidget(Qt::BottomDockWidgetArea, export_dock_); tabifyDockWidget(diagnostics_dock_, export_dock_);
    panels->addAction(export_dock_->toggleViewAction());
    connect(export_browser_, &ExportBrowser::moduleActivated, this, [this](const StableId& id) {
        const auto index = module_->findData(text(id));
        if (index >= 0) module_->setCurrentIndex(index);
    });
    diagnostics_dock_->hide(); messages_dock_->hide(); references_dock_->hide(); candidates_dock_->hide();
    export_dock_->hide();
    connect(candidate_browser_, &CandidateBrowser::referenceActivated, this, &MainWindow::activate_reference);
    connect(candidate_browser_, &CandidateBrowser::referenceSelected, this, [this](const StableId& id) {
        if (!pick_->isChecked()) inspect_explicit_reference(id);
    });
    connect(&session_, &Session::scanChanged, this, [this] {
        const auto& result = session_.scan_result();
        if (result.pending) return;
        messages_dock_->show();
        if (!result.problem.isEmpty()) { messages_->appendPlainText(result.problem); return; }
        messages_->appendPlainText(result.label + ": " + result.text);
        for (const auto& note : result.notes) messages_->appendPlainText("  " + note);
        candidates_dock_->show(); candidates_dock_->raise();
        candidate_browser_->show_module(utf8(module_->currentData().toString()));
    });
    connect(reference_browser_, &ReferenceBrowser::referenceActivated, this, &MainWindow::activate_reference);
    connect(reference_browser_, &ReferenceBrowser::referenceSelected, this, [this](const StableId& id) { if (!pick_->isChecked()) inspect_explicit_reference(id); });
    connect(reference_browser_, &ReferenceBrowser::addressActivated, this, [this](Rva address) { navigate(address); });
    connect(reference_browser_, &ReferenceBrowser::subjectActivated, this, [this](ReferenceSubject subject, Rva address) {
        if (subject.kind == ReferenceSubjectKind::Symbol) activate_symbol(subject.id, address);
        else if (subject.kind == ReferenceSubjectKind::Contribution) activate_contribution(subject.id, address);
        else navigate(address);
    });
    connect(contribution_inspector_, &ContributionInspector::allocationChanged, this, &MainWindow::refresh_actions);
    connect(contribution_inspector_, &ContributionInspector::selectionChanged, this, &MainWindow::refresh_actions);
    connect(contribution_inspector_, &ContributionInspector::symbolActivated, this, &MainWindow::activate_symbol);
    connect(contribution_inspector_, &ContributionInspector::queryRequested, this, &MainWindow::show_references);
    connect(contribution_inspector_, &ContributionInspector::addressActivated, this, [this](Rva address) { navigate(address); });
    connect(symbol_inspector_, &SymbolInspector::symbolChanged, this, &MainWindow::refresh_actions);
    connect(symbol_inspector_, &SymbolInspector::addressActivated, this, [this](Rva address) { navigate(address); });
    connect(&session_, &Session::discoveryChanged, this, [this] {
        const auto& found = session_.discovery_result();
        if (!pending_definition_ || found.pending || found.start != *pending_definition_ ||
            found.request_id != pending_definition_request_ || found.generation != pending_definition_generation_ ||
            found.generation != session_.info().generation || pending_definition_epoch_ != session_.revision_epoch() ||
            address_ != found.start)
            return;
        const auto start = *pending_definition_; pending_definition_.reset();
        auto hint = std::move(image_definition_);
        image_definition_.reset();
        if (hint && !image_review_current(hint->scope))
            return;
        if (!found.problem.isEmpty() || found.proposal.primary.end <= start.value) {
            if (hint && hint->scope) {
                hint->scope->revoke();
                hint->scope->deleteLater();
            }
            messages_dock_->show(); messages_->appendPlainText(found.problem.isEmpty() ? "Could not find the end of the function. Enter the allocation bounds yourself." : found.problem);
            return;
        }
        open_definition(start, found.proposal.primary.end, SectionKind::Code, SymbolKind::Function, found.summary,
                        found.proposal, std::move(hint));
    });
    for (auto* reference_view : {listing_view_, search_view_, contribution_inspector_->symbol_view(), reference_browser_->view()}) reference_view->addAction(references_action_);
    listing_view_->addActions({decode_action_, define_function_, define_data_, rename_symbol_});
    auto* go_key = new QAction(listing_view_); go_key->setShortcut(Qt::Key_G); go_key->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    connect(go_key, &QAction::triggered, this, &MainWindow::go_to); listing_view_->addAction(go_key);
    connect(search_view_->selectionModel(), &QItemSelectionModel::currentRowChanged, this,
            [this](const QModelIndex& current) {
        const auto* entry = search_model_->entry(current.row());
        if (entry && entry->kind == "symbol") symbol_inspector_->set_cursor(entry->rva, entry->id);
    });
    install_reference_menu(listing_view_); install_reference_menu(search_view_); install_reference_menu(contribution_inspector_->symbol_view());
    install_reference_menu(reference_browser_->view());
    progress_ = new QProgressBar(this); progress_->setRange(0, 0); progress_->setMaximumWidth(ui::short_field_width); statusBar()->addPermanentWidget(progress_); progress_->hide();
    check_activity_ = new QLabel(this); check_activity_->setObjectName("checkActivity"); check_activity_->hide();
    cancel_check_ = new QPushButton("Cancel check", this); cancel_check_->setObjectName("cancelCheckButton"); cancel_check_->hide();
    statusBar()->addPermanentWidget(check_activity_); statusBar()->addPermanentWidget(cancel_check_);
    connect(cancel_check_, &QPushButton::clicked, &session_, &Session::cancel_check);
    connect(&session_, &Session::checkChanged, this, [this] { refresh_check_activity(); refresh_actions(); });
    export_activity_ = new QLabel(this); export_activity_->setObjectName("exportActivity"); export_activity_->hide();
    cancel_export_ = new QPushButton("Cancel export", this); cancel_export_->setObjectName("cancelExportButton"); cancel_export_->hide();
    statusBar()->addPermanentWidget(export_activity_); statusBar()->addPermanentWidget(cancel_export_);
    connect(cancel_export_, &QPushButton::clicked, &session_, &Session::cancel_export);
    connect(&session_, &Session::exportStatusChanged, this, [this] {
        refresh_check_activity(); refresh_actions();
        resume_shutdown();
    });
    resizeDocks({browser_dock, inspector_dock}, {260, 360}, Qt::Horizontal); resizeDocks({diagnostics_dock_}, {160}, Qt::Vertical);
    connect(show_rva, &QAction::toggled, this, [this](bool shown) { listing_view_->setColumnHidden(1, !shown); });
    connect(show_bytes, &QAction::toggled, this, [this](bool shown) { listing_view_->setColumnHidden(7, !shown || !session_.info().has_image); });
    connect(raw_names_, &QAction::toggled, this, [this](bool raw) {
        search_model_->set_raw_names(raw); target_model_->set_raw_names(raw); listing_model_->set_raw_names(raw);
        reference_browser_->set_raw_names(raw); candidate_browser_->set_raw_names(raw);
        contribution_inspector_->set_raw_names(raw);
        symbol_inspector_->set_raw_names(raw); refresh_reference(); refresh_cursor_status();
    });
    show_rva->setChecked(QSettings().value("window/showRva", false).toBool()); listing_view_->setColumnHidden(1, !show_rva->isChecked());
    for (const auto& [show, column, key] : listing_columns_) {
        show->setChecked(QSettings().value(key, false).toBool()); listing_view_->setColumnHidden(column, !show->isChecked());
    }
    show_bytes->setChecked(QSettings().value("window/showBytesV2", true).toBool()); listing_view_->setColumnHidden(7, !show_bytes->isChecked());
    connect(show_legend, &QAction::toggled, legend_, &QWidget::setVisible);
    show_legend->setChecked(QSettings().value("window/showLegend", false).toBool()); legend_->setVisible(show_legend->isChecked());
    raw_names_->setChecked(QSettings().value("window/rawNames", false).toBool());
    follow_match_->setChecked(QSettings().value("window/followMatchScores", true).toBool());
    connect(change_target_, &QPushButton::clicked, this, [this] {
        show_reference_tab(); target_picker_->show(); change_target_->hide(); session_.clear_preview(); session_.clear_search(true);
        session_.search(target_search_->text(), true); target_search_->setFocus(); target_search_->selectAll();
    });
    connect(cancel, &QPushButton::clicked, this, &MainWindow::close_target_picker);
    connect(back_source_, &QPushButton::clicked, this, [this] {
        if (session_.reference() && !session_.reference_pending()
            && session_.reference()->generation == session_.info().generation
            && session_.reference()->reference.id == inspected_reference_) {
            const auto reference = session_.reference()->reference;
            if (pick_->isChecked()) navigate(reference.source);
            else activate_reference(reference.id, reference.source);
        }
    });
    auto* search_timer = new QTimer(this); search_timer->setSingleShot(true); search_timer->setInterval(40);
    connect(search_, &QLineEdit::textChanged, this, [this, search_timer] { session_.clear_symbol_catalog(); search_timer->start(); });
    connect(search_timer, &QTimer::timeout, this, [this] { query_catalog(); });
    auto* target_timer = new QTimer(this); target_timer->setSingleShot(true); target_timer->setInterval(120);
    connect(target_search_, &QLineEdit::textChanged, this, [this, target_timer] {
        pick_->blockSignals(true); pick_->setChecked(false); pick_->blockSignals(false);
        session_.clear_search(true); target_timer->start();
    });
    connect(target_timer, &QTimer::timeout, this, [this] { if (session_.info().loaded && target_picker_->isVisible()) session_.search(target_search_->text(), true); });
    connect(module_, &QComboBox::currentIndexChanged, this, [this] {
        refresh_actions(); if (!session_.info().loaded) return;
        query_catalog();
        const auto selected = module_id(); const auto found = std::ranges::find(session_.info().modules, selected, &CatalogEntry::id);
        if (found != session_.info().modules.end() && found->rva) navigate(*found->rva);
        if (!selected.empty()) session_.check(selected); else refresh_page();
    });
    connect(search_view_, &QTableView::doubleClicked, this, [this](const QModelIndex& index) {
        const auto* entry = search_model_->entry(index.row()); if (!entry || !entry->rva) return;
        if (entry->kind == "relocation") activate_reference(entry->id, *entry->rva);
        else if (entry->kind == "symbol") activate_symbol(entry->id, *entry->rva);
        else navigate(*entry->rva);
    });
    connect(listing_view_->selectionModel(), &QItemSelectionModel::currentRowChanged, this, [this] {
        if (!pick_->isChecked()) { reference_pinned_ = false; current_symbol_.clear(); }
        select_row();
    });
    connect(listing_view_, &QTableView::clicked, this, [this](const QModelIndex& index) {
        const auto* row = listing_model_->row(index.row()); if (!row) return;
        address_ = row->start;
        if (index.column() == 7 && listing_click_) {
            if (const auto byte = listing_byte_offset_at(listing_view_, index, *listing_click_)) address_.value += *byte;
        }
        listing_click_.reset();
        if (!pick_->isChecked()) { inspected_reference_.clear(); reference_pinned_ = false; current_symbol_.clear(); }
        select_row();
        if (!pick_->isChecked()) {
            if ((index.column() == 4 || index.column() == 7) && !row->references.empty()) show_reference_tab();
            else inspector_tabs_->setCurrentIndex(0);
        }
    });
    connect(listing_view_, &QTableView::doubleClicked, this, [this] { follow_selected(); });
    connect(references_, &QComboBox::currentIndexChanged, this, [this] {
        if (references_->currentIndex() < 0 || pick_->isChecked()) return;
        inspected_reference_ = utf8(references_->currentData().toString());
        if (!inspected_reference_.empty()) { reference_pinned_ = true; show_reference_tab(); request_reference(); }
    });
    connect(target_view_->selectionModel(), &QItemSelectionModel::currentRowChanged, this, [this](const QModelIndex& index) {
        const auto* entry = target_model_->entry(index.row());
        if (target_picker_->isVisible() && entry && !inspected_reference_.empty()) session_.preview_rebind(inspected_reference_, entry->id);
        else session_.clear_preview();
    });
    connect(target_view_, &QTableView::clicked, this, [this](const QModelIndex& index) {
        const auto* entry = target_model_->entry(index.row());
        if (target_picker_->isVisible() && entry && !inspected_reference_.empty() && (session_.preview().target_id != entry->id
            || session_.preview().reference_id != inspected_reference_)) session_.preview_rebind(inspected_reference_, entry->id);
    });
    connect(pick_, &QToolButton::toggled, this, [this](bool checked) {
        if (checked) { statusBar()->showMessage("Choose a listing row, then choose its symbol or allocation in the relocation target table."); select_row(); }
        else if (session_.info().loaded && target_picker_->isVisible()) session_.search(target_search_->text(), true);
    });
    connect(apply_, &QPushButton::clicked, this, [this] {
        const auto preview = session_.preview();
        if (preview.rebound && preview.reference_id == inspected_reference_ && session_.reference()
            && !session_.reference_pending() && session_.reference()->generation == session_.info().generation
            && session_.reference()->reference.id == inspected_reference_) {
            address_ = session_.reference()->reference.source;
            close_target_picker(); session_.rebind(preview.reference_id, preview.target_id);
        }
    });
    auto follow_link = [this](const QUrl& url) {
        if (url.scheme() != "rva") return;
        bool ok = false; const auto address = url.path().toUInt(&ok); if (ok) navigate(Rva{address});
    };
    connect(reference_text_, &QTextBrowser::anchorClicked, this, follow_link);
    connect(reference_summary_, &QTextBrowser::anchorClicked, this, follow_link);
    connect(diagnostics_view_, &QTableView::doubleClicked, this, [this](const QModelIndex& index) {
        if (const auto group = index.siblingAtColumn(0).data(Qt::UserRole + 1).toString(); !group.isEmpty()) {
            expanded_diagnostics_.insert(group); refresh_diagnostics(); return;
        }
        const auto value = index.siblingAtColumn(0).data(Qt::UserRole); if (value.isValid()) navigate(Rva{value.toUInt()});
    });
    connect(create_module_, &QPushButton::clicked, this, &MainWindow::choose_module);
    connect(rename_module_, &QPushButton::clicked, this, [this] {
        const auto selected = selected_module(); if (selected.empty()) return;
        const auto current = modules_view_->currentIndex().siblingAtColumn(0).data(module_name_role).toString();
        const auto modules = session_.info().module_summaries;
        QString current_path;
        // An object path in the settings is read in place of the module's, so the dialog says so.
        const auto& settings = session_.info().object_settings?session_.info().object_settings->units:session_.info().diff_configuration.units();
        QString overridden;
        const auto override_of = [&](const StableId& key) {
            if (const auto found = settings.find(key); overridden.isEmpty() && found != settings.end())
                overridden = QString::fromStdString(found->second.object_path);
        };
        override_of(selected);
        for (const auto& summary : modules)
            if (summary.id == selected) {
                current_path = summary.object_path;
                for (const auto& unit : summary.units) override_of(unit.first);
            }
        QDialog dialog(this); dialog.setObjectName("renameModuleDialog"); dialog.setWindowTitle("Rename module");
        QFormLayout layout(&dialog); QLineEdit name(current, &dialog); name.setObjectName("moduleName");
        QLineEdit path(current_path, &dialog); path.setObjectName("moduleObjectPath");
        path.setPlaceholderText("Path under the objects folder");
        path.setToolTip("Where this module's object is, in the objects folder. While it is the name plus .obj, it changes with the name.");
        QDialogButtonBox buttons(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
        QLabel override_note(&dialog); override_note.setObjectName("renameModuleOverride");
        override_note.setTextFormat(Qt::PlainText); override_note.setWordWrap(true);
        override_note.setText(QStringLiteral("Settings reads this object from %1 instead. Change it there to use the new path.").arg(overridden));
        QLabel problem(&dialog); problem.setObjectName("renameModuleProblem");
        problem.setTextFormat(Qt::PlainText); problem.setWordWrap(true); problem.hide();
        layout.addRow("Name", &name); layout.addRow("Object path", &path);
        if (overridden.isEmpty()) override_note.hide(); else layout.addRow(&override_note);
        layout.addRow(&problem); layout.addRow(&buttons);
        // The path follows the name only while it is the old name's default and nobody has typed in it.
        const bool follows = !current_path.isEmpty() && current_path.compare(default_object_path(current), Qt::CaseInsensitive) == 0;
        auto followed = current_path;
        connect(&name, &QLineEdit::textChanged, &dialog, [&](const QString& value) {
            const auto next = default_object_path(value);
            if (!follows || next.isEmpty() || path.text() != followed) return;
            followed = next; path.setText(next);
        });
        require_text(buttons, {&name, &path});
        // A path the mapping would refuse keeps the dialog open and says why, so nothing is applied.
        const auto chosen = [&] { return QDir::fromNativeSeparators(path.text().trimmed()); };
        connect(&buttons, &QDialogButtonBox::accepted, &dialog, [&] {
            if (name.text().trimmed().isEmpty() || chosen().isEmpty()) return;
            const auto refusal = module_path_problem(modules, selected, current_path, chosen());
            if (refusal.isEmpty()) { dialog.accept(); return; }
            problem.setText(refusal); problem.show();
        });
        connect(&buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        if (dialog.exec() == QDialog::Accepted) session_.rename_module(selected, name.text().trimmed(), chosen());
    });
    connect(delete_module_, &QPushButton::clicked, this, [this] {
        const auto selected = selected_module(); if (selected.empty()) return;
        const auto name = modules_view_->currentIndex().siblingAtColumn(0).data(module_name_role).toString();
        for (const auto& module : session_.info().module_summaries)
            if (module.id == selected && module.contributions > 0) {
                QMessageBox::information(this, "Delete module",
                    name + " still owns allocations. Move or delete them with Edit allocation in the Inspector, then delete the module.");
                return;
            }
        QMessageBox confirm(QMessageBox::Warning, "Delete module",
                            QString("Delete module %1 from the mapping? Undo can restore it.").arg(name),
                            QMessageBox::Cancel, this);
        auto* remove = confirm.addButton("Delete module", QMessageBox::DestructiveRole);
        remove->setAutoDefault(false);
        confirm.setDefaultButton(QMessageBox::Cancel);
        confirm.exec();
        if (confirm.clickedButton() == remove)
            session_.delete_module(selected);
    });
    connect(library_module_, &QPushButton::clicked, this, &MainWindow::choose_library_module);
    const auto select_module = [this](const QModelIndex& index) {
        const auto id = index.siblingAtColumn(0).data(Qt::UserRole).toString();
        // A folder is no module, and an empty ID would find Whole image.
        const auto selected = id.isEmpty() ? -1 : module_->findData(id);
        if (selected >= 0) module_->setCurrentIndex(selected);
        refresh_actions();
    };
    connect(modules_view_, &QTreeView::doubleClicked, this, [this, select_module](const QModelIndex& index) {
        // A folder folds, which the view does by itself.
        if (!index.siblingAtColumn(0).data(Qt::UserRole).isValid()) return;
        select_module(index);
        const auto value = index.siblingAtColumn(0).data(Qt::UserRole + 1);
        if (value.isValid()) navigate(Rva{value.toUInt()});
    });
    connect(modules_view_, &QTreeView::clicked, this, select_module);
    connect(&session_, &Session::gapsChanged, this, &MainWindow::refresh_gaps);
    connect(gaps_show_fill_, &QCheckBox::toggled, this, &MainWindow::refresh_gaps);
    connect(gaps_dock_, &QDockWidget::visibilityChanged, this, [this](bool visible) {
        if (visible && session_.info().loaded && session_.gaps().generation != session_.info().generation) session_.request_gaps();
    });
    connect(gaps_view_, &QTableView::doubleClicked, this, [this](const QModelIndex& index) {
        const auto value = index.siblingAtColumn(0).data(Qt::UserRole); if (value.isValid()) navigate(Rva{value.toUInt()});
    });
    const auto jump = [this](bool conflict) {
        for (const auto& row : session_.gaps().rows) {
            if (row.conflict != conflict || row.start.value <= address_.value || (row.fill && !gaps_show_fill_->isChecked())) continue;
            navigate(row.start); return;
        }
        statusBar()->showMessage(conflict ? "No conflict follows this address" : "No gap follows this address");
    };
    connect(next_gap_, &QPushButton::clicked, this, [jump] { jump(false); });
    connect(next_conflict_, &QPushButton::clicked, this, [jump] { jump(true); });
}
StableId MainWindow::selected_module() const
{
    const auto index = modules_view_->currentIndex();
    return index.isValid() ? utf8(index.siblingAtColumn(0).data(Qt::UserRole).toString()) : StableId{};
}
void MainWindow::choose_library_module()
{
    const auto id = selected_module();
    if (id.empty()) return;
    const ModuleSummary* module = nullptr;
    for (const auto& summary : session_.info().module_summaries) if (summary.id == id) module = &summary;
    if (!module) return;
    const auto name = module->name, object_path = module->object_path, current = module->library;
    QPointer<MainWindow> self(this);
    if (!current.isEmpty()) {
        QMessageBox ask(QMessageBox::Question, "Module library", name + " is recorded from " + current + ".", QMessageBox::Cancel, this);
        ask.setObjectName("libraryModuleChoice");
        auto* replace = ask.addButton("Choose another object…", QMessageBox::AcceptRole);
        auto* remove = ask.addButton("Remove library record", QMessageBox::DestructiveRole);
        ask.exec();
        if (!self) return;
        if (ask.clickedButton() == remove) { session_.remove_library_module(id); return; }
        if (ask.clickedButton() != replace) return;
    }
    QSettings settings;
    const auto path = QFileDialog::getOpenFileName(this, "Choose the static library of " + name,
        settings.value("modules/lastLibrary").toString(), "Static libraries (*.lib)");
    if (!self || path.isEmpty()) return;
    settings.setValue("modules/lastLibrary", path);
    std::optional<diff::Archive> archive;
    try {
        QApplication::setOverrideCursor(Qt::WaitCursor);
        archive.emplace(diff::load_archive(native_path(path)));
        QApplication::restoreOverrideCursor();
    } catch (const std::exception& error) {
        QApplication::restoreOverrideCursor();
        QMessageBox::warning(this, "Module library", "Could not read the library: " + QString::fromUtf8(error.what()));
        return;
    }
    const auto file = native_path(path).filename().u8string();
    const auto file_name = std::string(file.begin(), file.end());
    const auto slash = object_path.lastIndexOf(QRegularExpression("[/\\\\]"));
    QPointer<ArchiveMemberDialog> picker = new ArchiveMemberDialog(*archive, object_path.mid(slash + 1), this);
    const auto outcome = picker->exec();
    const auto selected = picker ? picker->selected() : std::optional<std::size_t>{};
    if (picker) picker->deleteLater();
    if (!self || outcome != QDialog::Accepted || !selected) return;
    const auto members = archive->members();
    const auto& member = members[*selected];
    const auto repeated = std::ranges::count_if(members, [&](const auto& other) { return other.name == member.name; }) > 1;
    LibraryMemberChoice choice{file_name, archive->sha256(), repeated ? "id:" + member.identity : archive->record_name(*selected),
                               members.size(), *selected};
    const auto note = QString("Module: %1\nLibrary: %2\nObject: %3\nLibrary SHA-256: %4\n\nComparisons of this module will "
                              "use this object in the library. Set its folder under Library paths. "
                              "Only the library file name is recorded.")
        .arg(name, QString::fromStdString(choice.archive), QString::fromStdString(choice.selector),
             QString::fromStdString(choice.archive_sha256));
    QMessageBox review(QMessageBox::Question, "Record module library", note, QMessageBox::Ok | QMessageBox::Cancel, this);
    review.setObjectName("libraryModuleReview");
    if (review.exec() != QMessageBox::Ok || !self) return;
    session_.set_library_module(id, std::move(choice));
}
void MainWindow::refresh_modules()
{
    auto* model = new QStandardItemModel(0, 4, modules_view_);
    model->setHorizontalHeaderLabels({"Module", "Allocations", "Bytes", "Exact"});
    for (const int column : {1, 2}) model->horizontalHeaderItem(column)->setTextAlignment(number_alignment);
    // One level of folders per slash, every level in the order things start in the executable.
    struct Folder {
        std::map<QString, Folder> folders;
        std::vector<const ModuleSummary*> modules;
        std::optional<std::uint32_t> start;
        std::uint64_t bytes = 0, contributions = 0;
        std::size_t matched = 0, symbols = 0, units_matched = 0, units = 0;
        bool compared = false;
    };
    const auto progress_of = [this](const ModuleSummary& module) -> const std::array<std::size_t, 4>* {
        if (!module_progress_) return nullptr;
        const auto found = module_progress_->constFind(text(module.id));
        return found == module_progress_->cend() ? nullptr : &*found;
    };
    const auto leaf = [](const QString& name) { const auto parts = name.split(u'/', Qt::SkipEmptyParts); return parts.isEmpty() ? name : parts.last(); };
    Folder root;
    for (const auto& module : session_.info().module_summaries) {
        const auto parts = module.name.split(u'/', Qt::SkipEmptyParts);
        auto* at = &root;
        for (qsizetype n = 0;; ++n) {
            at->bytes += module.bytes; at->contributions += module.contributions;
            if (module.start && (!at->start || module.start->value < *at->start)) at->start = module.start->value;
            if (const auto* found = progress_of(module)) { at->units_matched += (*found)[0]; at->units += (*found)[1]; at->matched += (*found)[2]; at->symbols += (*found)[3]; at->compared = true; }
            if (n + 1 >= parts.size()) { at->modules.push_back(&module); break; }
            at = &at->folders[parts[n]];
        }
    }
    const auto add_row = [&](QStandardItem* parent, QStandardItem* name, std::uint64_t contributions, std::uint64_t size, QStandardItem* matched) {
        name->setData(QSize(0, result_row_height), Qt::SizeHintRole);
        auto* count = new QStandardItem(QString::number(contributions));
        auto* bytes = new QStandardItem(QStringLiteral("0x%1").arg(size, 0, 16));
        count->setTextAlignment(number_alignment); bytes->setTextAlignment(number_alignment);
        matched->setTextAlignment(number_alignment);
        parent->appendRow({name, count, bytes, matched});
    };
    const auto stale = [this] { return match_generation_ != session_.info().generation ? ui::TextTone::Muted : ui::TextTone::Default; };
    QList<QModelIndex> folded;
    const auto add_folder = [&](const auto& self, QStandardItem* parent, const Folder& folder, const QString& path) -> void {
        struct Entry { const QString* folder_name; const Folder* folder; const ModuleSummary* module; std::uint32_t start; QString order; };
        std::vector<Entry> entries;
        for (const auto& [name, child] : folder.folders) entries.push_back({&name, &child, nullptr, child.start.value_or(UINT32_MAX), name});
        for (const auto* module : folder.modules) entries.push_back({nullptr, nullptr, module, module->start ? module->start->value : UINT32_MAX, leaf(module->name)});
        // A row with no address goes last: nothing says where it belongs. Names settle every tie.
        std::ranges::sort(entries, [](const Entry& a, const Entry& b) {
            return a.start != b.start ? a.start < b.start : QString::compare(a.order, b.order, Qt::CaseInsensitive) < 0;
        });
        for (const auto& entry : entries) {
            if (entry.folder) {
                const auto folder_path = path.isEmpty() ? *entry.folder_name : path + u'/' + *entry.folder_name;
                auto* name = new QStandardItem(*entry.folder_name);
                name->setData(folder_path, module_folder_role);
                name->setToolTip(folder_path);
                auto* matched = new ToneStandardItem(entry.folder->compared ? QStringLiteral("%1/%2 symbols").arg(entry.folder->matched).arg(entry.folder->symbols) : QStringLiteral("\u2014"), stale());
                matched->setToolTip(entry.folder->compared ? QStringLiteral("%1 of %2 objects exact").arg(entry.folder->units_matched).arg(entry.folder->units) : QStringLiteral("Not compared yet."));
                add_row(parent, name, entry.folder->contributions, entry.folder->bytes, matched);
                self(self, name, *entry.folder, folder_path);
                continue;
            }
            const auto& module = *entry.module;
            auto* name = new QStandardItem(entry.order);
            name->setData(text(module.id), Qt::UserRole);
            name->setData(module.name, module_name_role);
            if (module.start) name->setData(module.start->value, Qt::UserRole + 1);
            name->setToolTip(module.library.isEmpty() ? module.name + "\n" + module.object_path
                                                      : module.name + "\n" + module.object_path + "\nLibrary: " + module.library);
            if (!module.library.isEmpty()) name->setText(entry.order + " [" + module.library.section(':', 0, 0) + "]");
            const auto* found = progress_of(module);
            auto* matched = new ToneStandardItem(!found ? QStringLiteral("\u2014") : QStringLiteral("%1/%2 symbols").arg((*found)[2]).arg((*found)[3]), stale());
            matched->setToolTip(!found ? QStringLiteral("Not compared yet.")
                                       : QStringLiteral("%1 of %2 objects exact").arg((*found)[0]).arg((*found)[1]));
            add_row(parent, name, module.contributions, module.bytes, matched);
        }
    };
    add_folder(add_folder, model->invisibleRootItem(), root, {});
    // Without folders there is nothing to expand, so the names keep the room.
    modules_view_->setRootIsDecorated(!root.folders.empty());
    const bool counts_hidden = !modules_view_->model() || modules_view_->isColumnHidden(1);
    auto* old = modules_view_->model();
    modules_view_->setModel(model);
    connect(modules_view_->selectionModel(), &QItemSelectionModel::currentChanged, this, &MainWindow::refresh_actions);
    if (old) old->deleteLater();
    modules_view_->setColumnHidden(1, counts_hidden);
    const auto restore_folds = [&](const auto& self, const QModelIndex& parent) -> void {
        for (int row = 0; row < model->rowCount(parent); ++row) {
            const auto index = model->index(row, 0, parent);
            if (!model->hasChildren(index)) continue;
            modules_view_->setExpanded(index, !collapsed_module_folders_.contains(index.data(module_folder_role).toString()));
            self(self, index);
        }
    };
    restore_folds(restore_folds, {});
    // The name takes what the numbers leave, so the dock needs no horizontal scrollbar.
    modules_view_->header()->setStretchLastSection(false);
    modules_view_->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
    modules_view_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    const auto& entries = session_.info().modules;
    bool membership_changed = module_->count() != static_cast<int>(entries.size()) + 1;
    for (qsizetype i = 0; !membership_changed && i < entries.size(); ++i)
        membership_changed = module_->itemData(static_cast<int>(i) + 1).toString() != text(entries[i].id);
    const auto chosen = module_->currentData().toString();
    const QSignalBlocker module_signals(module_);
    if (membership_changed) {
        module_->clear(); module_->addItem("All modules", QString{});
        for (const auto& entry : entries) module_->addItem(entry.name, text(entry.id));
    }
    QHash<QString, int> names;
    for (const auto& entry : entries) ++names[entry.name];
    for (qsizetype i = 0; i < entries.size(); ++i) {
        const auto& entry = entries[i]; const auto row = static_cast<int>(i) + 1;
        const auto label = names[entry.name] > 1 ? entry.name + " [" + text(entry.id) + "]" : entry.name;
        if (module_->itemText(row) != label) module_->setItemText(row, label);
        module_->setItemData(row, entry.name, Qt::UserRole + 1);
        module_->setItemData(row, text(entry.id), Qt::ToolTipRole);
    }
    module_->setCurrentIndex(std::max(0, module_->findData(chosen)));
    refresh_actions();
}
void MainWindow::refresh_gaps()
{
    const auto& page = session_.gaps();
    auto* model = new QStandardItemModel(0, 4, gaps_view_);
    model->setHorizontalHeaderLabels({"Start", "End", "Size", "Owner"});
    const auto base = std::uint64_t{session_.info().image_base};
    const bool show_fill = gaps_show_fill_->isChecked();
    for (const auto& row : page.rows) {
        if (row.fill && !show_fill) continue;
        auto* start = new QStandardItem(address_text(base + row.start.value));
        start->setData(row.start.value, Qt::UserRole);
        start->setText(row.section + " " + start->text());
        model->appendRow({start, new QStandardItem(address_text(base + row.end)),
                          new QStandardItem(QStringLiteral("0x%1").arg(row.end - row.start.value, 0, 16)),
                          new QStandardItem(row.detail)});
    }
    auto* old = gaps_view_->model(); gaps_view_->setModel(model); if (old) old->deleteLater();
    gaps_view_->resizeColumnToContents(0);
    gaps_hidden_fill_->setVisible(page.fill_total && !show_fill);
    gaps_hidden_fill_->setText(QStringLiteral("%1 alignment fill %2 hidden").arg(page.fill_total).arg(page.fill_total == 1 ? "span" : "spans"));
    const auto total = page.total - (show_fill ? 0 : page.fill_total);
    const auto shown = static_cast<std::size_t>(model->rowCount());
    if (!page.problem.isEmpty()) statusBar()->showMessage(page.problem);
    else if (shown < total) {
        statusBar()->showMessage(QStringLiteral("Showing %1 of %2 unassigned spans and conflicts").arg(shown).arg(total));
    }
}
void MainWindow::choose_module()
{
    if (session_.busy()) return;
    QDialog dialog(this); dialog.setObjectName("newModuleDialog"); dialog.setWindowTitle("New module");
    dialog.setMinimumWidth(ui::dialog_min_width);
    QFormLayout layout(&dialog);
    QLineEdit name(&dialog); name.setObjectName("moduleName"); name.setPlaceholderText("Module name");
    QLineEdit path(&dialog); path.setObjectName("moduleObjectPath"); path.setPlaceholderText("Path under the objects folder");
    QDialogButtonBox buttons(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    layout.addRow("Name", &name); layout.addRow("Object path", &path); layout.addRow(&buttons);
    connect(&name, &QLineEdit::textChanged, &dialog, [&](const QString& value) { path.setText(default_object_path(value)); });
    require_text(buttons, {&name, &path});
    connect(&buttons, &QDialogButtonBox::accepted, &dialog, [&] {
        if (!name.text().trimmed().isEmpty() && !path.text().trimmed().isEmpty()) dialog.accept();
    });
    connect(&buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() == QDialog::Accepted) session_.create_module(name.text().trimmed(), path.text().trimmed());
}
QLayout* MainWindow::module_row(ComboBox& modules, QWidget& dialog, const char* button_name)
{
    auto* row = new QHBoxLayout;
    row->addWidget(&modules, 1);
    auto* button = new QPushButton("New module…", &dialog); button->setObjectName(button_name);
    button->setToolTip("Opens New module. The module it makes is chosen here.");
    row->addWidget(button);
    // The modules known before New module opened, so the one it makes can be chosen once the mapping has it.
    auto before = std::make_shared<std::optional<QSet<QString>>>();
    // Modules the mapping gains while the dialog is open are offered too.
    connect(&session_, &Session::infoChanged, &modules, [this, &modules, before] {
        const auto& info = session_.info();
        QStringList ids, shown;
        for (const auto& entry : info.modules) ids << text(entry.id);
        for (int n = 0; n < modules.count(); ++n) shown << modules.itemData(n).toString();
        if (ids == shown) return;
        auto chosen = modules.currentData().toString();
        if (*before)
            for (const auto& id : ids)
                if (!(*before)->contains(id)) { chosen = id; before->reset(); break; }
        modules.clear();
        for (const auto& entry : info.modules) modules.addItem(entry.name, text(entry.id));
        modules.setCurrentIndex(modules.findData(chosen));
    });
    connect(button, &QPushButton::clicked, &dialog, [this, before] {
        QSet<QString> ids;
        for (const auto& entry : session_.info().modules) ids.insert(text(entry.id));
        *before = std::move(ids);
        choose_module();
        // Nothing is being made, so a module that appears later is not this one.
        if (!session_.busy()) before->reset();
    });
    return row;
}
void MainWindow::choose_contribution()
{
    if (session_.busy() || !session_.info().loaded) return;
    auto start = address_;
    auto end = std::uint64_t{address_.value} + 1;
    std::optional<SectionKind> proposed;
    const auto rows = listing_view_->selectionModel()->selectedRows();
    // Past the section's stored bytes loading fills zeros: storage there is BSS in the original.
    bool zero_filled = !rows.isEmpty();
    for (const auto& index : rows) {
        const auto* row = listing_model_->row(index.row()); if (!row) continue;
        if (index == rows.front()) { start = row->start; proposed = row->kind == ListingRowKind::Instruction ? SectionKind::Code
            : row->kind == ListingRowKind::Bss ? SectionKind::Bss : SectionKind::Data; }
        end = std::max(end, row->end);
        zero_filled = zero_filled && row->backing == ListingBacking::VirtualZeroFill && row->kind != ListingRowKind::Instruction;
    }
    if (zero_filled) proposed = SectionKind::Bss;
    const auto& info = session_.info();
    CreationDefaults defaults(info.root, "contribution");
    QDialog dialog(this); dialog.setObjectName("createContributionDialog"); dialog.setWindowTitle("Create allocation");
    dialog.setMinimumWidth(ui::dialog_min_width);
    QFormLayout layout(&dialog);
    ComboBox module(&dialog); module.setObjectName("contributionModule");
    for (const auto& entry : info.modules) module.addItem(entry.name, text(entry.id));
    module.setCurrentIndex(module.findData(defaults.module(info, module_->currentData().toString())));
    ComboBox section(&dialog); section.setObjectName("contributionSection");
    for (const auto& entry : info.sections)
        section.addItem(entry.name + " " + va_text(entry.start.value, info.image_base), text(entry.id));
    const auto chosen_section = defaults.section(info, start, end);
    if (!chosen_section.isEmpty()) section.setCurrentIndex(section.findData(chosen_section));
    ComboBox kind(&dialog); kind.setObjectName("contributionKind");
    for (const auto value : {SectionKind::Code, SectionKind::ReadOnlyData, SectionKind::Data, SectionKind::Bss}) {
        kind.addItem(value == SectionKind::Code ? "Code" : value == SectionKind::ReadOnlyData ? "Read-only data"
                     : value == SectionKind::Data ? "Data" : "BSS", static_cast<int>(value));
    }
    const auto fallback = static_cast<int>(proposed.value_or(SectionKind::Data));
    const auto remembered = zero_filled ? -1 : kind.findData(defaults.choice("storage", fallback));
    kind.setCurrentIndex(remembered >= 0 ? remembered : kind.findData(fallback));
    QLineEdit first(va_text(start.value, info.image_base), &dialog); first.setObjectName("contributionStart");
    QLineEdit last(va_text(end, info.image_base), &dialog); last.setObjectName("contributionEnd");
    auto* conflicts = new QCheckBox("Allow overlaps and section crossings", &dialog);
    conflicts->setToolTip("Lets the allocation cover bytes another module owns or extend past its section. Check reports both problems.");
    conflicts->setObjectName("allowConflictsCheck");
    QLabel problem(&dialog); problem.setWordWrap(true);
    QDialogButtonBox buttons(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    layout.addRow("Module", module_row(module, dialog, "contributionNewModule")); layout.addRow("Section", &section); layout.addRow("Kind", &kind);
    layout.addRow("Start VA", &first); layout.addRow("End VA (exclusive)", &last); layout.addRow(conflicts);
    layout.addRow(&problem); layout.addRow(&buttons);
    std::uint64_t begin = 0, finish = 0;
    connect(&buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(&buttons, &QDialogButtonBox::accepted, &dialog, [&] {
        const auto from = rva_from_va(first.text(), info.image_base);
        const auto to = rva_from_va(last.text(), info.image_base);
        if (module.currentData().isNull()) {
            problem.setText(module.count() ? "Choose a module." : "There is no module yet. Press New module… to make one."); return;
        }
        if (!from || !to || *to <= *from || *to > info.image_size) {
            problem.setText("Enter hexadecimal VAs inside the image, with an end above the start."); return;
        }
        begin = *from; finish = *to;
        dialog.accept();
    });
    if (dialog.exec() != QDialog::Accepted) return;
    const auto storage = static_cast<SectionKind>(kind.currentData().toInt());
    defaults.remember(module.currentData().toString(), section.currentData().toString(), storage, SymbolBinding::External);
    session_.create_contribution(utf8(module.currentData().toString()), utf8(section.currentData().toString()),
                                 Rva{static_cast<std::uint32_t>(begin)}, finish, storage, conflicts->isChecked());
}
const ViewRow* MainWindow::cursor_row() const
{
    return listing_model_->row(listing_model_->row_for_address(address_));
}
void MainWindow::decode_at_cursor(bool decode)
{
    if (session_.busy() || !session_.info().loaded) return;
    if (decode) session_.decode_from(address_);
    else session_.clear_decode(address_);
}
void MainWindow::define_function()
{
    if (session_.busy() || !session_.info().loaded || definition_dialog_) return;
    if (image_definition_ && image_definition_->scope)
        image_definition_->scope->revoke();
    image_definition_.reset();
    pending_definition_ = address_;
    pending_definition_epoch_ = session_.revision_epoch();
    pending_definition_generation_ = session_.info().generation;
    session_.discover_function(address_);
    pending_definition_request_ = session_.discovery_result().request_id;
}
void MainWindow::scan_module()
{
    if (session_.busy() || module_id().empty()) return;
    ScanRequest request;
    request.module_id = module_id();
    session_.scan(request);
}
void MainWindow::scan_selection()
{
    if (session_.busy() || !session_.info().loaded) return;
    const auto rows = listing_view_->selectionModel()->selectedRows();
    if (rows.isEmpty()) return;
    auto start = address_;
    auto end = std::uint64_t{address_.value} + 1;
    for (const auto& index : rows) {
        const auto* row = listing_model_->row(index.row()); if (!row) continue;
        if (index == rows.front()) start = row->start;
        end = std::max(end, row->end);
    }
    ScanRequest request;
    request.begin = start;
    request.end = end;
    session_.scan(request);
}
void MainWindow::decide_inspected(ReferenceState state)
{
    if (session_.busy() || inspected_reference_.empty()) return;
    session_.decide_references({inspected_reference_}, state);
}
void MainWindow::define_data()
{
    if (session_.busy() || !session_.info().loaded || definition_dialog_) return;
    auto start = address_;
    auto end = std::uint64_t{address_.value} + 1;
    auto storage = SectionKind::Data;
    const auto rows = listing_view_->selectionModel()->selectedRows();
    bool zero_filled = !rows.isEmpty();
    for (const auto& index : rows) {
        const auto* row = listing_model_->row(index.row()); if (!row) continue;
        if (index == rows.front()) {
            start = row->start;
            storage = row->kind == ListingRowKind::Bss ? SectionKind::Bss : SectionKind::Data;
        }
        end = std::max(end, row->end);
        zero_filled = zero_filled && row->backing == ListingBacking::VirtualZeroFill;
    }
    // Past the section's stored bytes loading fills zeros: storage there is BSS in the original.
    if (zero_filled) storage = SectionKind::Bss;
    open_definition(start, end, storage, SymbolKind::Data, {});
}
void MainWindow::open_definition(Rva start, std::uint64_t end, SectionKind storage, SymbolKind kind,
                                 const QString& note, std::optional<FunctionProposal> proposal,
                                 std::optional<ImageDefinitionHint> hint)
{
    if (definition_dialog_ || !session_.info().loaded || (hint && !image_review_current(hint->scope)))
        return;
    auto* dialog = new QDialog(this);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setObjectName("defineDialog");
    dialog->setWindowTitle(kind == SymbolKind::Function ? "Define function" : "Define data");
    definition_dialog_ = dialog;
    if (hint) {
        connect(hint->scope, &ImageReviewScope::invalidated, dialog, &QDialog::reject);
        connect(dialog, &QDialog::finished, hint->scope, &QObject::deleteLater);
    }
    connect(dialog, &QObject::destroyed, this, [this] { refresh_actions(); }, Qt::QueuedConnection);
    auto* layout = new QFormLayout(dialog);
    const auto& info = session_.info();
    const auto action = kind == SymbolKind::Function ? QStringLiteral("function") : QStringLiteral("data");
    CreationDefaults defaults(info.root, action);
    auto* module = new ComboBox(dialog); module->setObjectName("defineModule");
    for (const auto& entry : info.modules) module->addItem(entry.name, text(entry.id));
    module->setCurrentIndex(module->findData(defaults.module(info, module_->currentData().toString())));
    if (hint && module->findData(text(hint->module)) >= 0)
        module->setCurrentIndex(module->findData(text(hint->module)));
    auto* section = new ComboBox(dialog); section->setObjectName("defineSection");
    for (const auto& entry : info.sections)
        section->addItem(entry.name + " " + va_text(entry.start.value, info.image_base), text(entry.id));
    const auto chosen_section = defaults.section(info, start, end);
    if (!chosen_section.isEmpty()) section->setCurrentIndex(section->findData(chosen_section));
    auto* storage_box = new ComboBox(dialog); storage_box->setObjectName("defineStorage");
    for (const auto value : {SectionKind::Code, SectionKind::ReadOnlyData, SectionKind::Data, SectionKind::Bss}) {
        if (kind == SymbolKind::Function && value != SectionKind::Code) continue;
        storage_box->addItem(value == SectionKind::Code ? "Code" : value == SectionKind::ReadOnlyData ? "Read-only data"
                             : value == SectionKind::Data ? "Data" : "BSS", static_cast<int>(value));
    }
    const auto remembered = storage_box->findData(defaults.choice("storage", static_cast<int>(storage)));
    storage_box->setCurrentIndex(remembered >= 0 ? remembered : std::max(0, storage_box->findData(static_cast<int>(storage))));
    storage_box->setEnabled(kind != SymbolKind::Function);
    const auto base = std::uint64_t{info.image_base};
    auto* name = new QLineEdit(QStringLiteral("%1_%2").arg(kind == SymbolKind::Function ? "func" : "data")
                                   .arg(base + start.value, 8, 16, QLatin1Char('0')), dialog);
    name->setObjectName("defineName");
    if (hint)
        name->setText(hint->name);
    auto* binding = new ComboBox(dialog); binding->setObjectName("defineBinding");
    binding->addItem("External", static_cast<int>(SymbolBinding::External));
    binding->addItem("Local", static_cast<int>(SymbolBinding::Local));
    binding->setCurrentIndex(std::max(0, binding->findData(defaults.choice("binding", static_cast<int>(SymbolBinding::External)))));
    if (hint)
        binding->setCurrentIndex(binding->findData(static_cast<int>(hint->binding)));
    auto* first = new QLineEdit(va_text(start.value, info.image_base), dialog); first->setObjectName("defineStart");
    auto* last = new QLineEdit(va_text(end, info.image_base), dialog); last->setObjectName("defineEnd");
    auto* conflicts = new QCheckBox("Allow overlaps and section crossings", dialog);
    conflicts->setObjectName("allowConflictsCheck");
    const auto proposal_generation = info.generation;
    auto* manual = new QCheckBox("Use manual contiguous definition", dialog); manual->setObjectName("manualDefinition");
    auto* reviewed = new QCheckBox("I reviewed uncertain membership, exits, gaps and the edited extent", dialog);
    reviewed->setObjectName("reviewDiscovery");
    manual->setVisible(proposal.has_value()); reviewed->setVisible(proposal.has_value());
    conflicts->setEnabled(!proposal.has_value());
    connect(manual, &QCheckBox::toggled, conflicts, [conflicts](bool enabled) {
        conflicts->setEnabled(enabled); if (!enabled) conflicts->setChecked(false);
    });
    std::vector<std::pair<Rva, QCheckBox*>> detached;
    if (proposal) for (auto root : proposal->detached) {
        auto* check = new QCheckBox("Include detached candidate " + va_text(root.value, info.image_base), dialog);
        check->setObjectName("detachedCandidate"); check->setChecked(false); detached.emplace_back(root, check);
    }
    auto* status = new QLabel(hint ? "Similar code suggests a name and an entry point. The size below comes from "
                                     "analyzing the original executable.\n" +
                                         note
                                   : note,
                              dialog);
    status->setTextFormat(Qt::PlainText);
    status->setObjectName("defineStatus");
    status->setWordWrap(true);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, dialog);
    layout->addRow("Name", name); layout->addRow("Module", module_row(*module, *dialog, "defineNewModule")); layout->addRow("Section", section);
    layout->addRow("Storage", storage_box); layout->addRow("Binding", binding);
    layout->addRow("Start VA", first); layout->addRow("End VA (exclusive)", last); layout->addRow(conflicts);
    if (proposal) {
        layout->addRow(manual); layout->addRow(reviewed);
        for (const auto& [root, check] : detached) { (void)root; layout->addRow(check); }
    }
    layout->addRow(status); layout->addRow(buttons);
    connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, dialog, [=, this] {
        if (hint && !image_review_current(hint->scope)) {
            dialog->reject();
            return;
        }
        const auto begin = rva_from_va(first->text(), session_.info().image_base);
        const auto finish = rva_from_va(last->text(), session_.info().image_base);
        if (module->currentData().isNull()) {
            status->setText(module->count() ? "Choose a module." : "There is no module yet. Press New module… to make one.");
            return;
        }
        if (!begin || !finish || *finish <= *begin || *finish > session_.info().image_size) {
            status->setText("Enter hexadecimal VAs inside the image, with an end above the start.");
            return;
        }
        if (name->text().trimmed().isEmpty()) {
            status->setText("Enter a name before creating the symbol.");
            return;
        }
        if (hint && name->text() != name->text().trimmed()) {
            status->setText(
                "diffzilla trims surrounding whitespace. Edit the proposed name before Apply.");
            return;
        }
        if (session_.busy()) {
            status->setText("Wait for the running operation to finish.");
            return;
        }
        if (proposal && !manual->isChecked()
            && (*begin != proposal->primary.start.value || *finish < proposal->primary.end)) {
            status->setText("The interval must include the entry point and all inline code and table bytes. To use a "
                            "different interval, choose manual definition.");
            return;
        }
        if (proposal && !manual->isChecked() && session_.info().generation != proposal_generation) {
            status->setText("This proposal is out of date. Close the dialog and discover the function again.");
            return;
        }
        if (proposal && !manual->isChecked()
            && (!proposal->complete || !proposal->safe_layout || proposal->membership_ambiguous || *finish != proposal->primary.end)
            && !reviewed->isChecked()) {
            status->setText("Review the reported uncertainty and check the review box, or choose a manual definition.");
            return;
        }
        Definition definition;
        if (proposal && !manual->isChecked()) {
            definition.proposal = proposal;
            definition.proposal_generation = proposal_generation;
            definition.review_uncertainty = reviewed->isChecked();
            for (const auto& [root, check] : detached)
                if (check->isChecked())
                    definition.detached_roots.push_back(root);
        }
        definition.module_id = utf8(module->currentData().toString());
        definition.section_id = utf8(section->currentData().toString());
        definition.start = Rva{static_cast<std::uint32_t>(*begin)};
        definition.end = *finish;
        definition.storage = static_cast<SectionKind>(storage_box->currentData().toInt());
        definition.name = name->text();
        definition.binding = static_cast<SymbolBinding>(binding->currentData().toInt());
        definition.kind = kind;
        definition.deliberate = conflicts->isChecked();
        CreationDefaults accepted(session_.info().root, action);
        accepted.remember(module->currentData().toString(), section->currentData().toString(), definition.storage, definition.binding);
        if (hint) {
            if (!hint->scope->consume()) {
                dialog->reject();
                return;
            }
            definition.image_review = hint->scope->source();
        }
        session_.define(definition);
        inspector_tabs_->setCurrentWidget(symbol_scroll_);
        dialog->accept();
    });
    dialog->open();
}
StableId MainWindow::module_id() const { return utf8(module_->currentData().toString()); }
void MainWindow::refresh_check_activity()
{
    const auto& check = session_.check_status();
    check_activity_->setText(check.cancel_requested ? "Cancelling check…" : "Checking mapping…");
    check_activity_->setVisible(check.pending); cancel_check_->setVisible(check.pending);
    if (check_was_pending_ && !check.pending && !check.cancel_requested && check.problem.isEmpty()) {
        const bool checked_original = session_.info().has_image;
        set_empty_text(*diagnostics_view_, checked_original ? "No problems at the last check."
                                                          : "No mapping problems. Choose the original to check its bytes.");
        if (session_.diagnostics().empty()) {
            if (checked_original && check_opened_diagnostics_)
                diagnostics_dock_->hide();
            statusBar()->showMessage(checked_original ? "No problems at the last check."
                                                      : "Choose the original to check its bytes.");
        }
    }
    check_was_pending_ = check.pending;
    cancel_check_->setEnabled(check.pending && !check.cancel_requested);
    const auto& exporting = session_.export_status();
    export_activity_->setText(exporting.cancel_requested ? "Cancelling export…" : "Exporting…");
    export_activity_->setVisible(exporting.pending); cancel_export_->setVisible(exporting.pending);
    cancel_export_->setEnabled(exporting.pending && !exporting.cancel_requested);
    progress_->setVisible(session_.busy() || check.pending || exporting.pending);
}
void MainWindow::refresh_actions()
{
    const auto& info = session_.info();
    const bool idle = !session_.busy(), editable = idle && info.loaded && info.save_problem.isEmpty();
    // Exports read a captured snapshot; only project replacement and a second export wait for them.
    const bool exporting = session_.export_status().pending;
    references_action_->setEnabled(idle && info.loaded);
    findChild<QAction*>("gotoAction")->setEnabled(info.loaded);
    auto* toolbar = findChild<QToolBar*>("projectToolbar");
    const auto* cursor = cursor_row();
    // A gap has no symbol: the Symbol page would open empty.
    const bool gap = info.loaded && current_symbol_.empty() && cursor && cursor->kind == ListingRowKind::Gap && cursor->symbols.empty();
    for (const auto* name : {"showDiffAction", "showImageDiffAction", "showLinkedDiffAction"}) {
        auto* compare = findChild<QAction*>(name);
        const bool symbol = compare->objectName() != QLatin1String("showDiffAction") || !gap;
        compare->setEnabled(idle && symbol);
        if (auto* button = toolbar->widgetForAction(compare))
            button->setEnabled(idle && info.loaded && symbol);
    }
    auto* compare_symbol = findChild<QAction*>("showDiffAction");
    const auto symbol_tip = gap ? QString("This row is a gap; there is no symbol to compare.")
                                : QString("Compares a symbol or opens an export package.");
    compare_symbol->setToolTip(symbol_tip);
    compare_symbol->setStatusTip(gap ? symbol_tip : QString{});
    open_->setEnabled(idle && !exporting); new_->setEnabled(idle && !exporting); attach_->setEnabled(idle && info.loaded);
    import_names_list_->setEnabled(editable && info.has_image);
    folds_->setEnabled(editable);
    replicated_->setEnabled(editable);
    seed_->setEnabled(editable && info.has_image); module_->setEnabled(idle && info.loaded);
    reload_->setEnabled(idle && info.loaded && !exporting); reload_button_->setEnabled(idle && info.loaded && !exporting);
    save_->setEnabled(idle && info.loaded && (info.dirty || !info.save_problem.isEmpty()));
    undo_->setEnabled(editable && info.can_undo); redo_->setEnabled(editable && info.can_redo);
    undo_->setToolTip(info.undo_label.isEmpty() ? "Undo (Ctrl+Z)" : "Undo " + info.undo_label + " (Ctrl+Z)");
    redo_->setToolTip(info.redo_label.isEmpty() ? "Redo (Ctrl+Y)" : "Redo " + info.redo_label + " (Ctrl+Y)");
    check_->setEnabled(idle && info.loaded); export_->setEnabled(editable && !exporting && info.has_image && !module_id().empty());
    export_project_->setEnabled(editable && !exporting && info.has_image);
    create_contribution_->setEnabled(editable);
    const auto* row = cursor_row();
    const bool unowned = row && listing_row_is_unassigned(*row) && !row->conflict && row->kind != ListingRowKind::Overlap;
    decode_action_->setEnabled(idle && info.loaded && info.has_image && unowned
                               && row->backing == ListingBacking::FileBytes);
    decode_action_->setToolTip(decode_action_->isEnabled()?QString("Decode the selected range as code."):QString("Choose an unassigned range of original file bytes before decoding as code."));
    decode_action_->setChecked(unowned && row->tentative);
    define_function_->setEnabled(editable && info.has_image && unowned);
    define_function_->setToolTip(define_function_->isEnabled() ? QString{} : QString("Choose an unassigned range in the original before defining a function."));
    define_data_->setEnabled(editable && unowned);
    define_data_->setToolTip(define_data_->isEnabled() ? QString{} : QString("Choose an unassigned range in the original before defining data."));
    rename_symbol_->setEnabled(symbol_inspector_->can_edit() || symbol_inspector_->can_create());
    symbol_size_->setEnabled(symbol_inspector_->can_edit());
    delete_symbol_->setEnabled(symbol_inspector_->can_edit());
    split_contribution_->setEnabled(contribution_inspector_->can_split());
    merge_contribution_->setEnabled(contribution_inspector_->can_merge());
    delete_contribution_->setEnabled(contribution_inspector_->can_edit());
    scan_module_->setEnabled(editable && info.has_image && !module_id().empty());
    scan_selection_->setEnabled(editable && info.has_image
                                && !listing_view_->selectionModel()->selectedRows().isEmpty());
    const auto* inspected = session_.reference()
        && session_.reference()->generation == info.generation && session_.reference()->reference.id == inspected_reference_
        ? &session_.reference()->reference : nullptr;
    accept_reference_->setEnabled(editable && inspected && inspected->state == ReferenceState::Rejected);
    accept_reference_->setToolTip("Only a struck-out relocation can be restored.");
    reject_reference_->setEnabled(editable && inspected && inspected->state == ReferenceState::Accepted);
    delete_reference_->setEnabled(editable && inspected);
    create_module_->setEnabled(editable);
    rename_module_->setEnabled(editable && !selected_module().empty());
    delete_module_->setEnabled(editable && !selected_module().empty());
    library_module_->setEnabled(editable && !selected_module().empty());
    auto* module_reason = findChild<QLabel*>("mapperModuleActionsReason");
    const auto selected_module_problem = !info.loaded || rename_module_->isEnabled() ? QString{} :
        !idle ? QString("Wait for the mapping operation to finish.") :
        !info.save_problem.isEmpty() ? QString("Resolve the save problem before changing a module.") :
        QString("Choose a module row to use these actions.");
    module_reason->setText(selected_module_problem);
    module_reason->setVisible(!selected_module_problem.isEmpty());
    next_gap_->setEnabled(idle && info.loaded); next_conflict_->setEnabled(idle && info.loaded);
    const auto* selected_target = target_model_->entry(target_view_->currentIndex().row());
    apply_->setEnabled(editable && inspected && session_.preview().rebound.has_value() && session_.preview().reference_id == inspected_reference_
        && selected_target && selected_target->id == session_.preview().target_id);
    const bool can_rebind = info.loaded && inspected
        && session_.reference()->problem.isEmpty();
    change_target_->setEnabled(editable && can_rebind);
    back_source_->setEnabled(inspected != nullptr);
    pick_->setEnabled(can_rebind); target_search_->setEnabled(can_rebind); target_view_->setEnabled(can_rebind);
    // Before a reference is chosen there is nothing to act on, so only the prompt shows.
    const bool reference_chosen = !inspected_reference_.empty();
    for (QWidget* control : std::array<QWidget*, 5>{change_target_, accept_reference_, reject_reference_, delete_reference_, technical_toggle_})
        control->setVisible(reference_chosen);
    technical_details_->setVisible(reference_chosen && technical_toggle_->isChecked());
    back_->setEnabled(history_position_ > 0); forward_->setEnabled(history_position_ + 1 < history_.size());

}
void MainWindow::save_project()
{
    const bool replace = session_.info().replacing_bad_local;
    if (replace && QMessageBox::warning(this, "Replace This machine's settings",
        "This machine's settings have a problem. Replace .local/diff.toml with your changes?",
        QMessageBox::Save | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Save) {
        after_save_ = {}; return;
    }
    session_.save(QStringLiteral("Save mapping"), replace);
}
namespace {
struct ExternalNotice { QString text, settings; bool has_settings_problems; };
ExternalNotice external_notice_text(const SessionInfo& info,const std::shared_ptr<const ImageDiffFrame>& frame)
{
    QStringList notices, settings;QSet<QString> seen;
    const auto add=[&](QStringList& into,const QString& text) {
        for(const auto& line:text.split('\n',Qt::SkipEmptyParts))if(!seen.contains(line)){seen.insert(line);into.push_back(line);}
    };
    if(info.local_stale)add(notices,"This machine's settings changed on disk. [Reload them]");
    if(!info.external_problem.isEmpty())add(notices,"Cannot verify changes on disk. Your local edits are still available. "+info.external_problem);
    else if(info.stale)add(notices,"The project changed on disk. Local edits and unapplied values are still available. Reload to use the saved project.");
    add(notices,info.conversion_problem);
    QStringList settings_summary, settings_for_dialog;
    bool malformed = false;
    const auto add_setting = [&](const QString& line, DiffSettingsProblemCode code = DiffSettingsProblemCode::Other) {
        if (code == DiffSettingsProblemCode::CommentsRemoved) {
            add(notices, line);
            return;
        }
        const auto before = settings.size();
        add(settings, line);
        for (auto n = before; n < settings.size(); ++n) {
            if (code == DiffSettingsProblemCode::MalformedToml) {
                malformed = true;
                settings_summary.push_back("This machine's settings could not be read. Values in .local/diff.toml were skipped.");
            } else {
                settings_summary.push_back(settings[n]);
                settings_for_dialog.push_back(settings[n]);
            }
        }
    };
    const auto add_problem = [&](const DiffSettingsProblem& problem) {
        const auto file = QString::fromStdString(problem.file);
        add_setting((file.isEmpty() ? QString{} : file + " line " + QString::number(problem.line) + ": ") +
            QString::fromStdString(problem.message), problem.code);
    };
    if (info.object_settings)
        for (const auto& problem : info.object_settings->problems)
            add_problem(problem);
    for (const auto& problem : info.local_settings_configuration.problems())
        if (problem.file == ".local/diff.toml")
            add_problem(problem);
    add_setting(QString::fromStdString(info.local_settings_configuration.local_read_problem()));
    for (const auto& problem : info.diff_configuration.problems())
        add_problem(problem);
    add_setting(QString::fromStdString(info.diff_configuration.local_read_problem()));
    if (frame && frame->capture.generation == info.generation && frame->capture.revision.root() == native_path(info.root)
        && frame->capture.revision.diff_configuration() == info.diff_configuration) {
        for (const auto& problem : frame->settings_problems)
            add_problem(problem);
    }
    notices.append(settings_summary.mid(0, 3));
    if (settings.size() > 3)
        notices.push_back(QString("and %1 more").arg(settings.size() - 3));
    if (malformed)
        notices.push_back("Fix the settings file listed above, then press Reload.");
    return {notices.join('\n'), settings_for_dialog.join('\n'), !settings.isEmpty()};
}
}
void MainWindow::refresh_external_notice()
{
    const auto& info=session_.info();
    reload_button_->setText(info.local_stale ? "Reload them" : "Reload\u2026");
    const auto notice=external_notice_text(info,project_context_->project_scores()->frame());
    external_notice_->set_message(notice.text);
    external_notice_->set_error(notice.has_settings_problems);
    external_notice_->setVisible(info.loaded && !notice.text.isEmpty());
    session_.setProperty("projectSettingsProblems", notice.settings);
    all_settings_problems_=notice.settings;settings_problems_button_->setVisible(notice.has_settings_problems);
    refresh_actions();
}
void MainWindow::reload_project()
{
    reload_saved_project(session_, this);
}
void MainWindow::refresh_info()
{
    const auto& info = session_.info();
    const bool generation_changed = displayed_generation_ != info.generation;
    displayed_generation_ = info.generation;
    setWindowTitle(info.loaded ? info.name + (info.dirty ? " *" : "") + " - diffzilla" : "diffzilla");
    if (info.loaded && loaded_root_ != info.root) {
        loaded_root_ = info.root; inspected_reference_.clear(); current_symbol_.clear(); reference_pinned_ = false; pending_navigation_.reset();
        history_.clear(); history_position_ = 0; address_ = info.first_address.value_or(Rva{});
        contribution_inspector_->clear(); symbol_inspector_->clear(); inspector_tabs_->setCurrentIndex(0);
        module_->blockSignals(true); module_->clear(); module_->addItem("All modules", QString{});
        QHash<QString, int> names;
        for (const auto& entry : info.modules) ++names[entry.name];
        for (const auto& entry : info.modules) {
            module_->addItem(names[entry.name] > 1 ? entry.name + " [" + text(entry.id) + "]" : entry.name, text(entry.id));
            module_->setItemData(module_->count() - 1, entry.name, Qt::UserRole + 1);
            module_->setItemData(module_->count() - 1, text(entry.id), Qt::ToolTipRole);
        }
        module_->blockSignals(false);
        close_target_picker(); technical_toggle_->setChecked(false);
        messages_->clear(); details_->clear(); reference_text_->clear(); preview_text_->clear(); cursor_status_->clear();
        export_browser_->clear();
        search_model_->set_entries({}, info.image_base); target_model_->set_entries({}, info.image_base); target_matches_->hide();
        clear_match_scores();
        load_match_scores();
    }
    workspace_->setCurrentIndex(info.loaded ? 1 : 0);
    first_steps_->setVisible(info.loaded && info.module_summaries.isEmpty());
    if (generation_changed) { refresh_modules(); refresh_units(); }
    if (generation_changed && info.loaded && match_scores_ && match_generation_ != info.generation &&
        automatic_match_refresh_allowed())
        follow_match_timer_->start();
    if (generation_changed && info.loaded && gaps_dock_->isVisible() && session_.gaps().generation != info.generation) session_.request_gaps();
    project_status_->setVisible(info.loaded);
    image_banner_->setVisible(info.loaded && !info.has_image);
    const auto expected_image = text(info.diff_configuration.original());
    image_banner_->set_message(expected_image.isEmpty() ? QString("No original executable is attached. Choose it to see bytes and instructions.")
        : QString("Could not attach %1. Choose the original executable to see its bytes and instructions.")
            .arg(QDir::toNativeSeparators(expected_image)));
    // Nothing to show in it, and the rows beside it need the width.
    if (info.loaded) listing_view_->setColumnHidden(7, !info.has_image || !show_bytes_->isChecked());
    if (!info.loaded) { project_status_->clear(); project_status_->setToolTip({}); }
    if (info.loaded) {
        const auto saved = info.dirty ? QStringLiteral("Unsaved changes") : QStringLiteral("Saved");
        const auto name = project_status_->fontMetrics().elidedText(info.name, Qt::ElideMiddle, 160);
        project_status_->setText("<b>" + name.toHtmlEscaped() + "</b> &middot; " + saved
            + (info.has_image ? QString{} : QStringLiteral(" &middot; <a href=\"image\">Choose executable</a>")));
        project_status_->setMaximumWidth(std::min(420, project_status_->sizeHint().width()));
        project_status_->setToolTip(info.name + "\n" + info.root + "\n" + saved + "\n"
            + (info.has_image ? info.image_filename + " · verified image" : QStringLiteral("Metadata only · Choose executable"))
            + QStringLiteral("\n%1 modules · %2 symbols · %3 references").arg(info.modules.size()).arg(info.symbol_count).arg(info.reference_count));
        if (generation_changed) {
            if (history_.empty()) { history_.push_back({address_, current_symbol_, inspected_reference_}); history_position_ = 0; }
            pending_navigation_ = NavigationEntry{address_, current_symbol_, reference_pinned_ ? inspected_reference_ : StableId{}, contribution_inspector_->selected_contribution()};
            listing_scroll_->begin_seek(); session_.navigate(address_);
            // The symbol list comes back with the rows that were loaded, at the same place.
            catalog_restore_rows_ = static_cast<std::size_t>(search_model_->rowCount());
            catalog_restore_scroll_ = search_view_->verticalScrollBar()->value();
            query_catalog();
            if (!inspected_reference_.empty()) request_reference();
        }
        if (!info.save_problem.isEmpty()) messages_->appendPlainText(info.save_problem);
        QSettings settings; settings.setValue("recent/project", info.root);
    }
    refresh_external_notice();
}
void MainWindow::refresh_page()
{
    {
        const QSignalBlocker selection(listing_view_->selectionModel());
        listing_scroll_->set_page(session_.page(), session_.info().image_base, text(module_id()));
    }
    if (!session_.page().pending && !session_.page().rows.empty()) {
        StableId selected_contribution;
        if (pending_navigation_ && session_.page().requested == pending_navigation_->address) {
            address_ = pending_navigation_->address; current_symbol_ = pending_navigation_->symbol_id;
            selected_contribution = pending_navigation_->contribution_id;
            if (!pick_->isChecked() && !pending_navigation_->reference_id.empty()) {
                inspected_reference_ = pending_navigation_->reference_id; reference_pinned_ = true;
            }
            pending_navigation_.reset();
        }
        select_row();
        if (!selected_contribution.empty()) contribution_inspector_->set_cursor(address_, selected_contribution);
    }
    refresh_listing_status(); refresh_cursor_status(); refresh_actions();
}
void MainWindow::refresh_listing_status()
{
    if (!page_status_ || !listing_scroll_) return;
    const auto status = listing_scroll_->status();
    if (!status.isEmpty()) { page_status_->setText(status); return; }
    page_status_->clear();
}
void MainWindow::refresh_cursor_status()
{
    if (!cursor_status_) return;
    const auto* row = listing_model_->row(listing_model_->row_for_address(address_));
    if (!row) return;
    cursor_status_->set_position(*row, address_, session_.info().image_base, raw_names_->isChecked());
}
void MainWindow::select_row()
{
    const auto* row = listing_model_->row(listing_view_->currentIndex().row()); if (!row) return;
    if (address_.value < row->start.value || address_.value >= row->end) address_ = row->start;
    auto detail = row->details;
    if (address_.value >= row->start.value && address_.value < row->end && address_.value != row->start.value)
        detail += "\nSelected byte offset +0x" + QString::number(address_.value - row->start.value, 16);
    details_->setPlainText(detail);
    refresh_cursor_status(); contribution_inspector_->set_cursor(address_);
    symbol_inspector_->set_cursor(address_, current_symbol_);
    if (pick_->isChecked()) {
        session_.clear_preview();
        target_model_->set_entries(row->anchors, session_.info().image_base); target_matches_->hide(); return;
    }
    references_->blockSignals(true); references_->clear();
    for (const auto& choice : row->reference_choices) references_->addItem(choice.name, text(choice.id));
    if (row->reference_choices.empty()) for (const auto& id : row->references) references_->addItem("Relocation", text(id));
    references_->setVisible(references_->count() > 1);
    auto previous = references_->findData(text(inspected_reference_));
    if (reference_pinned_ && !inspected_reference_.empty() && previous < 0) {
        references_->addItem("Selected relocation",text(inspected_reference_)); previous = references_->count() - 1;
    }
    if (previous >= 0) references_->setCurrentIndex(previous);
    else for (std::size_t i = 0; i < row->reference_choices.size(); ++i) {
        const auto& choice = row->reference_choices[i];
        if (choice.rva && address_.value >= choice.rva->value && std::uint64_t{address_.value} < std::uint64_t{choice.rva->value} + 4) {
            references_->setCurrentIndex(static_cast<int>(i)); break;
        }
    }
    references_->blockSignals(false);
    if (reference_pinned_ && !inspected_reference_.empty()) request_reference();
    else if (!row->references.empty()) { inspected_reference_ = utf8(references_->currentData().toString()); request_reference(); }
    else { close_target_picker(); inspected_reference_.clear(); session_.clear_reference(); }
}
void MainWindow::request_reference()
{
    if (!session_.info().loaded) return;
    if (inspected_reference_.empty()) { refresh_reference(); return; }
    const bool presentation = inspector_visible_ && inspector_tabs_->currentIndex() == 1;
    const auto& current = session_.reference();
    if (current && current->reference.id == inspected_reference_ && current->generation == session_.info().generation
        && (!presentation || current->presentation_ready) && (!session_.reference_pending() || current->presentation_ready)) {
        refresh_reference(); return;
    }
    if (presentation) session_.inspect_reference(inspected_reference_);
    else session_.inspect_reference_commands(inspected_reference_);
    refresh_reference();
}
void MainWindow::refresh_reference()
{
    const bool visible = inspector_visible_ && inspector_tabs_->currentIndex() == 1;
    if (session_.reference_pending()) {
        const auto& current = session_.reference();
        const bool complete = current && current->reference.id == inspected_reference_
            && current->generation == session_.info().generation && current->presentation_ready;
        if (!complete) {
            if (visible) {
                reference_rendered_request_ = 0;
                reference_text_->clear(); reference_summary_->setHtml("<b>Loading relocation…</b>");
            }
            refresh_actions(); return;
        }
    }
    if (!session_.reference() || session_.reference()->generation != session_.info().generation
        || session_.reference()->reference.id != inspected_reference_) {
        if (!visible) { refresh_actions(); return; }
        reference_rendered_request_ = 0;
        reference_text_->clear();
        reference_summary_->setHtml("<b>Relocation</b><p>Choose a row in the listing to see where its relocation points.</p>");
        refresh_actions(); return;
    }
    const auto& info = *session_.reference(); const auto& ref = info.reference; const auto base = session_.info().image_base;
    if (!pick_->isChecked() && !history_.empty() && history_[history_position_].address == address_
        && address_.value >= ref.source.value && std::uint64_t{address_.value} < std::uint64_t{ref.source.value} + 4) {
        history_[history_position_].reference_id = ref.id;
    }
    if (!visible) { refresh_actions(); return; }
    if (!info.presentation_ready) { request_reference(); return; }
    if (reference_rendered_request_ == info.request_id && reference_rendered_raw_ == raw_names_->isChecked()) {
        refresh_actions(); return;
    }
    reference_rendered_request_ = info.request_id; reference_rendered_raw_ = raw_names_->isChecked();
    const auto display_name = raw_names_->isChecked() && !info.raw_target_name.isEmpty() ? info.raw_target_name : info.target_name;
    const auto binding = display_name + (ref.addend ? signed_offset(ref.addend) : QString{});
    auto short_link = [base](const std::optional<Rva>& rva) {
        return rva ? QStringLiteral("<a href=\"rva:%1\">%2</a>").arg(rva->value).arg(address_text(std::uint64_t{base} + rva->value)) : QStringLiteral("unknown");
    };
    QString summary = "At " + short_link(ref.source) + " (" + info.source_label.toHtmlEscaped() + ")"
        + "<p>Points to <b>" + binding.toHtmlEscaped() + "</b> = "
        + (info.absolute_intended ? "fixed " + address_text(*info.absolute_intended) : short_link(info.intended)) + "</p>";
    if ((ref.observed_target && info.intended && ref.observed_target != info.intended)
        || (info.image_target && info.intended && info.image_target != info.intended)
        || (ref.observed_absolute_value && info.absolute_intended && ref.observed_absolute_value != info.absolute_intended)
        || (info.absolute_image_target && info.absolute_intended && info.absolute_image_target != info.absolute_intended))
        summary += "<p><b>Saved destination differs from an observed target.</b> See Technical details.</p>";
    if (!info.problem.isEmpty()) summary += "<p>" + info.problem.toHtmlEscaped() + "</p>";
    reference_summary_->setHtml(summary);
    reference_summary_->document()->setTextWidth(reference_summary_->viewport()->width());
    reference_summary_->setMaximumHeight(std::clamp(static_cast<int>(reference_summary_->document()->size().height()) + 2 * ui::spacing_group, ui::text_panel_height, ui::summary_max_height));
    QString html = "<b>Relocation ID</b><br>" + text(ref.id).toHtmlEscaped() + "<br>Source: " + link_address(ref.source, base) + "<br>";
    html += QString(ref.kind == RelocationKind::Dir32 ? "DIR32" : "REL32") + " &middot; "
        + (ref.state == ReferenceState::Accepted ? "accepted" : ref.state == ReferenceState::Rejected ? "rejected" : "unresolved") + "<br>";
    html += "Owner: " + info.owner.toHtmlEscaped() + "<br><br>Binding: <b>" + binding.toHtmlEscaped() + "</b><br>";
    html += "Linkage: " + info.raw_target_name.toHtmlEscaped() + "<br>" + info.full_signature.toHtmlEscaped();
    if (!info.alias_name.isEmpty()) html += "<br>Library alias: " + info.alias_name.toHtmlEscaped() + " (the name that the original object used)";
    html += "<br>Anchor: " + link_address(info.anchor, base) + "<br>Intended: " + link_address(info.intended, base);
    html += "<br>Stored observation: " + link_address(ref.observed_target, base) + "<br>Image field target: " + link_address(info.image_target, base);
    if (info.absolute_anchor) html += "<br>Fixed target: " + address_text(*info.absolute_anchor);
    if (info.absolute_intended) html += "<br>Fixed destination: " + address_text(*info.absolute_intended);
    if (ref.observed_absolute_value) html += "<br>Stored fixed observation: " + address_text(*ref.observed_absolute_value);
    if (info.absolute_image_target) html += "<br>Image field value: " + address_text(*info.absolute_image_target);
    if (!ref.provenance.empty()) html += "<br>Source: " + info.provenance_label.toHtmlEscaped();
    if (!info.problem.isEmpty()) html += "<br>" + info.problem.toHtmlEscaped();
    reference_text_->setHtml(html); refresh_actions();
}
void MainWindow::refresh_preview()
{
    const auto& preview = session_.preview();
    if (!preview.problem.isEmpty()) preview_text_->setText(preview.problem);
    else if (preview.rebound) {
        const auto& reference = session_.reference();
        const auto before = reference ? reference->target_name + signed_offset(reference->reference.addend) : QString{};
        preview_text_->setText("Current: " + before + "\nNew: " + preview.target_name + signed_offset(preview.rebound->addend)
            + "\nUnchanged destination: " + (preview.intended && preview.intended->absolute ? "fixed " + address_text(preview.intended->value)
                : maybe_address(preview.intended ? std::optional<Rva>{Rva{preview.intended->value}} : std::nullopt, session_.info().image_base)));
    } else preview_text_->setText("Select a target to preview its calculated offset.");
    refresh_actions();
}
void MainWindow::close_target_picker()
{
    pick_->blockSignals(true); pick_->setChecked(false); pick_->blockSignals(false);
    target_picker_->hide(); change_target_->show(); session_.clear_search(true); session_.clear_preview();
    target_model_->set_entries({}, session_.info().image_base); target_matches_->hide();
}
void MainWindow::refresh_legend()
{
    if (legend_) legend_->setText(listing_legend());
}
void MainWindow::changeEvent(QEvent* event)
{
    QMainWindow::changeEvent(event);
    if (event->type() == QEvent::PaletteChange) {
        refresh_legend();
        if (listing_view_) listing_view_->viewport()->update();
    }
}
void MainWindow::navigate(Rva address, bool remember)
{
    navigate_entry({address, {}, {}}, remember);
}
void MainWindow::navigate_entry(NavigationEntry entry, bool remember)
{
    if (pending_definition_) {
        pending_definition_.reset();
        session_.cancel_discovery();
        if (image_definition_ && image_definition_->scope)
            image_definition_->scope->revoke();
        image_definition_.reset();
    }
    if (!session_.info().loaded || entry.address.value >= session_.info().image_size) { statusBar()->showMessage("Address is outside this image"); return; }
    if (remember && (history_.empty() || history_[history_position_] != entry)) {
        if (!history_.empty()) history_.resize(history_position_ + 1);
        history_.push_back(entry); history_position_ = history_.size() - 1;
    }
    current_symbol_ = entry.symbol_id;
    if (diff_workspace_ && !entry.symbol_id.empty())
        diff_workspace_->follow_mapper_selection(entry.symbol_id, module_id());
    if (!pick_->isChecked()) {
        close_target_picker(); inspected_reference_ = entry.reference_id; reference_pinned_ = !entry.reference_id.empty(); session_.clear_reference();
        inspector_tabs_->setCurrentIndex(reference_pinned_ ? 1 : 0);
    }
    pending_navigation_ = entry;
    address_ = entry.address; listing_scroll_->begin_seek(); session_.navigate(entry.address); refresh_actions();
}
void MainWindow::activate_reference(const StableId& id, Rva source)
{
    navigate_entry({source, {}, pick_->isChecked() ? StableId{} : id}, true);
}
DiffWorkspace* MainWindow::comparison_workspace() const noexcept { return diff_workspace_; }
void MainWindow::reveal_mapper()
{
    mapper_dismissed_ = false;
    setWindowState(windowState() & ~Qt::WindowMinimized);
    show();
    raise();
    activateWindow();
}
void MainWindow::navigate_from_comparison(Rva address)
{
    navigate(address);
    reveal_mapper();
}
DiffWorkspace& MainWindow::diff_workspace()
{
    if (!diff_workspace_) {
        const QPointer<MainWindow> self(this);
        auto bridge = std::make_shared<ImageReviewBridge>();
        bridge->discover = [self](Rva rva, QString name, StableId module, SymbolBinding binding,
                                   ImageReviewScope* scope) {
            if (self) self->review_image_function(rva, std::move(name), std::move(module), binding, scope);
        };
        diff_workspace_ = new DiffWorkspace(project_context_, [self](Rva address) { if (self) self->navigate(address); },
                                            this, std::move(bridge));
        auto* symbol = diff_workspace_->symbol_page();
        symbol->share_refresh_scores(refresh_match_);
        symbol->set_match_scores(match_scores_by_name_);
        symbol->set_unit_scores(unit_overview_);
        symbol->set_scores_activity(match_activity_, match_activity_failed_);
        connect(this, &MainWindow::match_scores_activity, symbol, &SymbolPage::set_scores_activity);
    }
    return *diff_workspace_;
}
void MainWindow::show_diff_workspace()
{
    auto& window = diff_workspace();
    window.setWindowState(window.windowState() & ~Qt::WindowMinimized);
    window.show();
    window.raise();
    window.activateWindow();
}
void MainWindow::show_linked_diff()
{
    diff_workspace().set_size(DiffWorkspace::LinkedExe);
    show_diff_workspace();
    diff_workspace_->follow_mapper_selection(current_symbol_, module_id());
}
void MainWindow::show_image_diff()
{
    diff_workspace().set_size(DiffWorkspace::Project);
    show_diff_workspace();
}
bool MainWindow::image_review_current(const ImageReviewScope* scope) const
{
    if (!scope || !scope->valid() || session_.busy() || !session_.info().loaded || !session_.info().has_image ||
        output_reads().building())
        return false;
    const auto& source = scope->source();
    return source.source == DiffTargetSource::Applied && source.revision.valid() && source.image &&
           source.epoch == session_.revision_epoch() && source.generation == session_.info().generation &&
           text(source.revision.digest()) == session_.info().digest &&
           text(source.image->sha256()) == session_.info().image_sha256 &&
           QString::fromStdU16String(source.revision.root().u16string()) == session_.info().root;
}
void MainWindow::review_image_function(Rva rva, QString name, StableId module, SymbolBinding binding,
                                       ImageReviewScope* scope)
{
    if (!image_review_current(scope) || definition_dialog_ || pending_definition_) {
        scope->revoke();
        return;
    }
    navigate(rva);
    define_function();
    if (!pending_definition_) {
        scope->revoke();
        return;
    }
    image_definition_ = ImageDefinitionHint{scope, std::move(name), std::move(module), binding};
    connect(scope, &ImageReviewScope::invalidated, this, [this, scope] {
        if (!image_definition_ || image_definition_->scope != scope)
            return;
        image_definition_.reset();
        pending_definition_.reset();
        session_.cancel_discovery();
        scope->deleteLater();
    });
}
void MainWindow::show_diff()
{
    auto selection = current_symbol_;
    if (selection.empty())
        if (const auto* row = cursor_row(); row && !row->symbols.empty())
            selection = row->symbols.front();
    diff_workspace().open_mapper_selection(selection, module_id());
    show_diff_workspace();
}

void MainWindow::activate_symbol(const StableId& id, Rva address)
{
    navigate_entry({address, id, {}}, true);
}
void MainWindow::activate_contribution(const StableId& id, Rva address)
{
    navigate_entry({address, {}, {}, id}, true);
}
void MainWindow::inspect_explicit_reference(const StableId& id)
{
    if (id.empty() || pick_->isChecked()) return;
    close_target_picker(); inspected_reference_ = id; reference_pinned_ = true;
    show_reference_tab(); request_reference();
}
void MainWindow::show_reference_tab() { inspector_tabs_->setCurrentIndex(1); }
void MainWindow::navigate_history(bool forward)
{
    if (forward) { if (history_position_ + 1 >= history_.size()) return; ++history_position_; }
    else { if (history_position_ == 0) return; --history_position_; }
    navigate_entry(history_[history_position_], false);
}
void MainWindow::show_references(ReferenceSubject subject, ReferenceMatch match)
{
    references_dock_->show(); references_dock_->raise();
    reference_browser_->pin_query(std::move(subject), match);
}
std::optional<ReferenceSubject> MainWindow::reference_subject(QTableView* view) const
{
    if (view == listing_view_) {
        const auto* row = listing_model_->row(view->currentIndex().row()); if (!row) return {};
        const auto cursor = address_.value >= row->start.value && address_.value < row->end ? address_ : row->start;
        return ReferenceSubject{ReferenceSubjectKind::Address, {}, cursor};
    }
    const CatalogEntry* entry = view == search_view_ ? search_model_->entry(view->currentIndex().row())
        : view == contribution_inspector_->symbol_view() ? contribution_inspector_->current_symbol() : nullptr;
    if (entry) {
        if (entry->kind == "symbol") return ReferenceSubject{ReferenceSubjectKind::Symbol, entry->id, entry->rva.value_or(Rva{})};
        if (entry->kind == "contribution") return ReferenceSubject{ReferenceSubjectKind::Contribution, entry->id, entry->rva.value_or(Rva{})};
        if (entry->rva) return ReferenceSubject{ReferenceSubjectKind::Address, {}, *entry->rva};
    }
    if (view == reference_browser_->view()) {
        if (const auto* ref = reference_browser_->current_reference(); ref && !ref->reference.target_id.empty()) {
            auto id = ref->reference.target_id;
            if (id.starts_with("anchor:")) return ReferenceSubject{ReferenceSubjectKind::Contribution, id.substr(7), ref->anchor.value_or(Rva{})};
            return ReferenceSubject{ReferenceSubjectKind::Symbol, id, ref->anchor.value_or(Rva{})};
        }
    }
    return {};
}
void MainWindow::show_focused_references()
{
    auto* focus = QApplication::focusWidget();
    for (auto* view : {listing_view_, search_view_, contribution_inspector_->symbol_view(), reference_browser_->view()}) {
        if (focus == view || (focus && view->isAncestorOf(focus))) {
            if (const auto subject = reference_subject(view)) show_references(*subject,
                subject->kind == ReferenceSubjectKind::Address ? ReferenceMatch::Resolved : ReferenceMatch::Bound);
            return;
        }
    }
}
void MainWindow::install_reference_menu(QTableView* view)
{
    view->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(view, &QTableView::customContextMenuRequested, this, [this, view](const QPoint& point) {
        const auto index = view->indexAt(point); if (!index.isValid()) return;
        view->setCurrentIndex(index);
        if (view == listing_view_) {
            const auto* row = listing_model_->row(index.row()); if (!row) return;
            address_ = row->start;
            if (index.column() == 7) if (const auto byte = listing_byte_offset_at(view, index, point)) address_.value += *byte;
            select_row();
        }
        const auto subject = reference_subject(view); if (!subject) return;
        const auto generation = session_.info().generation;
        QMenu menu(view);
        if (view == listing_view_) {
            menu.addActions({decode_action_, define_function_, define_data_, rename_symbol_, scan_selection_});
            menu.addSeparator();
        }
        auto* incoming = menu.addAction("Incoming relocations");
        incoming->setObjectName("listingIncomingReferences");
        QAction* outgoing = subject->kind != ReferenceSubjectKind::Address ? menu.addAction("Outgoing relocations") : nullptr;
        if (outgoing) outgoing->setObjectName("listingOutgoingReferences");
        QAction* compare = nullptr;
        QAction* compare_range = nullptr;
        StableId compared;
        std::optional<std::pair<Rva, std::uint64_t>> selected_bytes;
        if (view == listing_view_ && session_.info().has_image) {
            if (const auto* row = listing_model_->row(index.row()); row && !row->symbols.empty()) {
                compared = row->symbols.front();
                menu.addSeparator();
                compare = menu.addAction("Compare with another original symbol…");
                compare->setObjectName("compareOriginalPairAction");
            }
            for (const auto& selected : listing_view_->selectionModel()->selectedRows()) {
                const auto* row = listing_model_->row(selected.row());
                if (!row || row->end <= row->start.value) continue;
                if (!selected_bytes) selected_bytes.emplace(row->start, row->end);
                selected_bytes->first.value = std::min(selected_bytes->first.value, row->start.value);
                selected_bytes->second = std::max(selected_bytes->second, row->end);
            }
            if (selected_bytes && selected_bytes->second - selected_bytes->first.value <= UINT32_MAX) {
                if (!compare) menu.addSeparator();
                compare_range = menu.addAction("Compare selected bytes with…");
                compare_range->setObjectName("compareOriginalRangeAction");
            }
        }
        const auto bind_references = [this, generation](QAction* action, ReferenceSubject target, ReferenceMatch match) {
            connect(action, &QAction::triggered, this, [this, generation, target = std::move(target), match] {
                if (generation == session_.info().generation) show_references(target, match);
            });
        };
        bind_references(incoming, *subject,
            subject->kind == ReferenceSubjectKind::Address ? ReferenceMatch::Resolved : ReferenceMatch::Bound);
        if (outgoing) bind_references(outgoing, *subject, ReferenceMatch::Owned);
        if (compare) connect(compare, &QAction::triggered, this, [this, generation, compared] {
            if (generation == session_.info().generation) compare_original_pair(compared);
        });
        if (compare_range) connect(compare_range, &QAction::triggered, this, [this, generation, selected_bytes] {
            if (generation == session_.info().generation)
                compare_original_range(selected_bytes->first,
                    static_cast<std::uint32_t>(selected_bytes->second - selected_bytes->first.value));
        });
        if (view == listing_view_) {
            const auto* row = listing_model_->row(index.row());
            if (row) for (const auto& owner : row->owner_records) {
                auto* owner_menu = menu.addMenu(owner.name + " / " + owner.module);
                const ReferenceSubject target{ReferenceSubjectKind::Contribution, owner.id, owner.start};
                owner_menu->setObjectName("listingOwner_" + text(owner.id));
                auto* owner_incoming = owner_menu->addAction("Incoming relocations");
                owner_incoming->setObjectName("listingOwnerIncoming_" + text(owner.id));
                auto* owner_outgoing = owner_menu->addAction("Outgoing relocations");
                owner_outgoing->setObjectName("listingOwnerOutgoing_" + text(owner.id));
                bind_references(owner_incoming, target, ReferenceMatch::Bound);
                bind_references(owner_outgoing, target, ReferenceMatch::Owned);
            }
        }
        if (!menu.isEmpty())
            menu.exec(view->viewport()->mapToGlobal(point));
    });
}
void MainWindow::compare_original_pair(const StableId& symbol, QString other)
{
    open_original_pair(diff::OriginalSelection{symbol, std::nullopt}, std::move(other));
}
void MainWindow::compare_original_range(Rva start, std::uint32_t size, QString other)
{
    open_original_pair(diff::OriginalSelection{{}, diff::OriginalRange{start, size}}, std::move(other));
}
void MainWindow::open_original_pair(const diff::OriginalSelection& target, QString other)
{
    QPointer<MainWindow> self(this);
    if (other.isEmpty()) {
        QPointer<QInputDialog> dialog(new QInputDialog(this));
        dialog->setObjectName("compareOriginalDefinitionsDialog");
        dialog->setWindowTitle("Compare original definitions");
        dialog->setLabelText("Other definition (symbol name or stable ID), or address range (RVA+SIZE in hexadecimal):");
        if (dialog->exec() == QDialog::Accepted && dialog)
            other = dialog->textValue().trimmed();
        delete dialog.data();
        if (!self || other.isEmpty()) return;
    }
    const auto spelled = utf8(other);
    diff::OriginalSelection base{spelled, diff::parse_original_range(spelled)};
    if (base.range) base.symbol.clear();
    session_.read_image_context([self, target, base](ImageContextCapture capture) {
        if (!self) return;
        auto* window = new OriginalPairWindow(self->project_context_, std::move(capture), target, base,
                                              [self](Rva rva) { if (self) self->navigate_from_comparison(rva); }, self);
        window->show();
    });
}
void MainWindow::follow_selected()
{
    const auto* row = listing_model_->row(listing_view_->currentIndex().row()); if (!row) return;
    const auto& inspected = session_.reference();
    const bool current = inspected && inspected->reference.id == inspected_reference_
        && inspected->generation == session_.info().generation;
    const bool exact_field = current && address_.value >= inspected->reference.source.value
        && std::uint64_t{address_.value} < std::uint64_t{inspected->reference.source.value} + 4;
    if (current && inspected->intended && (exact_field
        || std::ranges::find(row->references, inspected->reference.id) != row->references.end())) navigate(*inspected->intended);
    else if (row->instruction_target) navigate(*row->instruction_target);
}
bool MainWindow::resolve_dirty(std::function<void()> continuation, QWidget* prompt_parent)
{
    if (!session_.info().dirty && session_.info().save_problem.isEmpty()) return true;
    if (asking_to_save_ || after_save_) return false;
    const QScopedValueRollback asking(asking_to_save_, true);
    const auto choice = QMessageBox::question(prompt_parent ? prompt_parent : this, "Unsaved mapping", "Save the changes to the mapping before closing?",
        QMessageBox::Save | QMessageBox::Discard | QMessageBox::Cancel, QMessageBox::Save);
    if (choice == QMessageBox::Discard) return true;
    if (choice == QMessageBox::Save) { after_save_ = std::move(continuation); save_project(); }
    return false;
}
void MainWindow::replace_project(std::function<void()> start)
{
    if (shutting_down_ || session_.busy() || pending_quit_ || quit_settings_pending_ || replace_settings_pending_ ||
        asking_to_save_ || after_save_)
        return;
    const auto epoch = session_.revision_epoch();
    const auto retry = [this, epoch, start] {
        if (session_.revision_epoch() == epoch) replace_project(start);
    };
    if (auto* page = qobject_cast<SettingsWindow*>(session_.property("settingsPage").value<QObject*>());
        page && !page->confirm_close([this, retry](bool discarded) {
            if (!discarded) { replace_settings_pending_ = false; return; }
            QTimer::singleShot(0, this, [this, retry] {
                if (!std::exchange(replace_settings_pending_, false)) return;
                retry();
            });
        })) {
        replace_settings_pending_ = true;
        return;
    }
    if (resolve_dirty(retry)) start();
}
void MainWindow::open_project(const QString& path, const QString& image)
{
    const auto resolved_project = QDir(path).absolutePath();
    replace_project([this, resolved_project, image] {
        reference_browser_->clear_query(); contribution_inspector_->clear();
        session_.open(resolved_project, image);
    });
}
void MainWindow::choose_project()
{
    QFileDialog dialog(this, "Open project", QSettings().value("recent/project").toString());
    dialog.setFileMode(QFileDialog::Directory);
    dialog.setOption(QFileDialog::ShowDirsOnly);
    dialog.resize(ui::wide_review_width, dialog.height());
    if (dialog.exec() == QDialog::Accepted && !dialog.selectedFiles().isEmpty())
        open_project(dialog.selectedFiles().front());
}
void MainWindow::query_catalog(std::size_t offset)
{
    if (!session_.info().loaded) { pending_catalog_offset_.reset(); return; }
    if (session_.busy()) { pending_catalog_offset_ = offset; return; }
    pending_catalog_offset_.reset();
    catalog_requested_offset_ = offset;
    session_.query_symbol_catalog(search_->text(), ownerless_filter_->isChecked() ? StableId{} : module_id(),
        ownerless_filter_->isChecked(), function_filter_->isChecked(), offset);
}
void MainWindow::fetch_more_symbols()
{
    constexpr int rows_ahead = 64;
    const auto loaded = static_cast<std::size_t>(search_model_->rowCount());
    if (session_.symbol_catalog_page().pending || pending_catalog_offset_ || !loaded || loaded >= catalog_total_) return;
    const int bottom = search_view_->rowAt(search_view_->viewport()->height() - 1);
    if (!catalog_restore_rows_ && bottom >= 0 && bottom + rows_ahead < search_model_->rowCount()) return;
    query_catalog(loaded);
}
void MainWindow::refresh_diagnostics()
{
    auto* model = new QStandardItemModel(0, 3, diagnostics_view_); model->setHorizontalHeaderLabels({"Severity", "Code", "Message"});
    const auto key = [](const auto& entry) { return text(entry.diagnostic.code) + u'\n' + text(entry.diagnostic.message); };
    QHash<QString, std::size_t> counts;
    for (const auto& entry : session_.diagnostics()) ++counts[key(entry)];
    QSet<QString> shown;
    for (const auto severity_shown : {Severity::Error, Severity::Warning})
        for (const auto& entry : session_.diagnostics()) {
            if (entry.diagnostic.severity != severity_shown) continue;
            const auto group = key(entry);
            const auto count = counts.value(group);
            // The same message many times says one thing: it stays one row until asked for.
            const bool folded = count > 1 && !expanded_diagnostics_.contains(group);
            if (folded && shown.contains(group)) continue;
            shown.insert(group);
            auto* severity = new QStandardItem(severity_shown == Severity::Error ? "Error" : "Warning");
            severity->setForeground(ui::tone_color(severity_shown == Severity::Error ? ui::TextTone::Error : ui::TextTone::Warning));
            if (folded) severity->setData(group, Qt::UserRole + 1);
            else if (entry.rva) severity->setData(entry.rva->value, Qt::UserRole);
            auto* code = new QStandardItem(text(entry.diagnostic.code));
            auto* message = new QStandardItem(folded ? QString("%1 (%2 places)").arg(text(entry.diagnostic.message)).arg(count) : text(entry.diagnostic.message));
            const auto tip = folded ? QStringLiteral("Double-click to list each place.") : text(entry.diagnostic.entity_id);
            message->setToolTip(text(entry.diagnostic.code) + (tip.isEmpty() ? QString{} : "\n" + tip));
            model->appendRow({severity, code, message});
        }
    auto* old = diagnostics_view_->model(); diagnostics_view_->setModel(model); if (old) old->deleteLater();
    diagnostics_view_->hideColumn(1);
    for (int column : {0, 1}) diagnostics_view_->resizeColumnToContents(column);
}
void MainWindow::clear_match_scores()
{
    if (match_runner_) match_runner_->cancel();
    follow_match_timer_->stop();
    ++match_request_;
    match_capture_pending_ = false;
    match_waiting_for_compile_.reset();
    match_waiting_for_focus_.reset();
    const bool had_progress = module_progress_ != nullptr;
    match_scores_.reset();
    match_scores_by_name_.reset();
    if (diff_workspace_) {
        diff_workspace_->symbol_page()->set_match_scores(nullptr);
        diff_workspace_->symbol_page()->set_unit_scores(nullptr);
    }
    match_report_.reset();
    module_progress_.reset();
    unit_overview_.reset();
    match_total_.reset();
    if (had_progress) refresh_modules();
    refresh_units();
    search_model_->set_scores(nullptr, false);
    search_view_->hideColumn(catalog_match_column);
    show_match_status({});
}

struct MatchOutcome {
    std::shared_ptr<const std::string> report;
    std::shared_ptr<MatchScores> scores = std::make_shared<MatchScores>();
    std::shared_ptr<ReportSymbolScores> scores_by_name = std::make_shared<ReportSymbolScores>();
    std::shared_ptr<QHash<QString, std::array<std::size_t, 4>>> progress =
        std::make_shared<QHash<QString, std::array<std::size_t, 4>>>();
    std::string mapping_digest;
    // The build of the tool that made saved scores; they are current only for this build.
    std::string tool;
    bool same_tool = true;
    QString deltas, problem;
    std::shared_ptr<std::vector<diff::UnitOverview>> units = std::make_shared<std::vector<diff::UnitOverview>>();
    std::optional<double> total;
    std::size_t reused_units = 0;
    // Scopes marked exact that failed the exact check: the report lists them under action_required.
    std::size_t unproven = 0;
    QString first_unproven;
};

namespace {
// The last refreshed native report, kept beside other local tool state so the
// Match column and per-build deltas survive reopening the project.
std::filesystem::path match_report_path(const std::filesystem::path& root)
{
    return root / ".local" / "diffzilla" / "diff" / "match-report.json";
}
// Refreshes keep each unit's comparison here, keyed by its inputs, and take
// unchanged units from it (diff_report_project.hpp).
std::filesystem::path match_unit_cache_path(const std::filesystem::path& root)
{
    return root / ".local" / "diffzilla" / "diff" / "cache" / "units";
}
// Cached comparisons belong to the exact executable that computed them.
const std::string& match_tool_identity()
{
    return project_score_tool_identity();
}
void read_match_report(MatchOutcome& out, const nlohmann::json& report, const std::string* previous)
{
    // The fields below are read by name, so only the report version they were written for is read.
    if (!report.is_object() || report.value("schema", std::string{}) != "diffzilla.diff-report"
        || report.value("schema_version", 0) != diff::unit_report_version)
        throw std::runtime_error("it is not a match report this version reads; refresh the scores");
    for (const auto& [module, value] : diff::module_progress(report))
        out.progress->insert(QString::fromStdString(module),
                             {value.complete_units, value.units, value.matched_symbols, value.symbols});
    for (const auto& [id, score] : diff::symbol_scores(report))
        out.scores->insert(QString::fromStdString(id), MatchScore{score.strict, QString::fromStdString(score.state)});
    // A scope whose exact mark failed counts in the state it failed to; its symbol's tooltip says why.
    if (const auto rows = report.find("symbols"); rows != report.end() && rows->is_array())
        for (const auto& row : *rows)
            if (const auto why = report_row_unproven(row); !why.isEmpty())
                if (const auto id = row.find("symbol_id"); id != row.end() && id->is_string())
                    if (const auto found = out.scores->find(QString::fromStdString(id->get<std::string>()));
                        found != out.scores->end() && found->unproven.isEmpty())
                        found->unproven = why;
    if (const auto actions = report.find("action_required"); actions != report.end() && actions->is_array())
        for (const auto& action : *actions)
            if (action.is_object() && action.value("kind", std::string{}) == "unproven-exact") {
                if (!out.unproven++) out.first_unproven = QString::fromStdString(action.value("text", std::string{}));
            }
    read_report_symbol_scores(report, *out.scores_by_name);
    *out.units = diff::unit_overview(report);
    if (const auto summary = report.find("summary"); summary != report.end() && summary->is_object()
        && summary->contains("strict_percent") && summary->at("strict_percent").is_number())
        out.total = summary->at("strict_percent").get<double>();
    const auto digest = report.contains("project") ? report.at("project").find("mapping_digest") : report.end();
    if (report.contains("project") && digest != report.at("project").end() && digest->is_string())
        out.mapping_digest = digest->get<std::string>();
    if (const auto tool = report.find("tool"); tool != report.end() && tool->is_string()) out.tool = tool->get<std::string>();
    if (!previous) return;
    try {
        const auto before = nlohmann::json::parse(*previous);
        const auto same = [&](const char* group, const char* field) {
            const auto a = before.find(group), b = report.find(group);
            const auto missing = [](const auto& json, const auto& at) { return at == json.end() || !at->is_object(); };
            if (missing(before, a) || missing(report, b)) return missing(before, a) && missing(report, b);
            return a->value(field, nlohmann::json()) == b->value(field, nlohmann::json());
        };
        if (before.value("mode", std::string{}) != report.value("mode", std::string{}) || !same("project", "id")
            || !same("image", "sha256")) {
            out.deltas = QStringLiteral("The previous scores came from another project, mode or image; no deltas.");
            return;
        }
        const auto deltas = diff::score_deltas(before, report, 0);
        out.deltas = QStringLiteral("Since the previous refresh: %1 newly exact, %2 lost exact, %3 improved, "
                                    "%4 regressed, %5 added, %6 removed.")
                         .arg(deltas.newly_exact).arg(deltas.lost_exact).arg(deltas.improved)
                         .arg(deltas.regressed).arg(deltas.added).arg(deltas.removed);
    } catch (const std::exception& e) {
        out.deltas = QStringLiteral("The previous scores could not be compared, so no deltas: %1").arg(QString::fromUtf8(e.what()));
    }
}
// The saved scores say which build of the tool made them, so that another build does not show them as current.
void save_match_report(const std::filesystem::path& root, nlohmann::json parsed)
{
    parsed["tool"] = match_tool_identity();
    const auto report = parsed.dump();
    const auto path = match_report_path(root);
    std::filesystem::create_directories(path.parent_path());
    auto staged = path;
    staged += ".tmp";
    {
        std::ofstream out(staged, std::ios::binary | std::ios::trunc);
        out.write(report.data(), static_cast<std::streamsize>(report.size()));
        if (!out.flush()) throw std::runtime_error("cannot write the match report");
    }
    std::filesystem::rename(staged, path);
}
} // namespace

void MainWindow::apply_match_outcome(std::shared_ptr<MatchOutcome> outcome, std::uint64_t generation, QString status)
{
    match_report_ = outcome->report;
    match_scores_ = outcome->scores;
    match_scores_by_name_ = outcome->scores_by_name;
    if (diff_workspace_) diff_workspace_->symbol_page()->set_match_scores(match_scores_by_name_);
    match_generation_ = generation;
    match_other_build_ = !outcome->same_tool;
    module_progress_ = outcome->progress;
    unit_overview_ = outcome->units;
    if (diff_workspace_) diff_workspace_->symbol_page()->set_unit_scores(unit_overview_);
    match_total_ = outcome->total;
    refresh_units();
    refresh_catalog_scores();
    search_view_->showColumn(catalog_match_column);
    refresh_modules();
    if (outcome->reused_units)
        status += QStringLiteral("\n%1 unchanged objects reused from the last run.").arg(outcome->reused_units);
    if (outcome->unproven)
        status += QStringLiteral("\n%1 marked exact failed the exact check and count as not exact. First: %2")
                      .arg(outcome->unproven == 1 ? QStringLiteral("1 scope") : QStringLiteral("%1 scopes").arg(outcome->unproven), outcome->first_unproven);
    if (!outcome->deltas.isEmpty()) status += '\n' + outcome->deltas;
    if (!outcome->problem.isEmpty()) status += '\n' + outcome->problem;
    show_match_status(status);
}
void MainWindow::show_match_status(const QString &message, bool running, bool failed, bool settings_hint)
{
    match_status_->setText(message);
    match_status_->setVisible(!message.isEmpty());
    match_settings_->setVisible(!message.isEmpty() && settings_hint);
    // The Diff window has no other sign of a run; once one has finished cleanly its results say so.
    match_activity_ = running || failed ? message : QString{};
    match_activity_failed_ = failed;
    emit match_scores_activity(match_activity_, failed);
}

void MainWindow::refresh_units()
{
    const auto score = [](const std::optional<double>& value) {
        return value && std::isfinite(*value) ? text(diff::format_percent(std::clamp(*value, 0.0, 100.0))) + QLatin1Char('%') : QStringLiteral("-");
    };
    auto* model = new QStandardItemModel(0, 9, units_view_);
    // The same column names as the workspace's Objects table.
    model->setHorizontalHeaderLabels({"Object", "Module", "State", "Code fuzzy", "Code exact", "Functions exact", "May change", "Data", "Bytes"});
    for (int column = 3; column < 9; ++column) model->horizontalHeaderItem(column)->setTextAlignment(number_alignment);
    model->horizontalHeaderItem(3)->setToolTip("How much of this object's code matches, weighted by function size.");
    model->horizontalHeaderItem(4)->setToolTip("The share of this object's code in exact functions.");
    model->horizontalHeaderItem(6)->setToolTip("Functions whose score can change because a size is unconfirmed or the comparison stopped before the end.");
    QHash<QString, QString> modules;
    for (const auto& summary : session_.info().module_summaries) modules.insert(text(summary.id), summary.name);
    const bool stale = match_generation_ != session_.info().generation;
    std::size_t matched = 0, built = 0, unscored = 0, objects = 0;
    diff::MeasuredProgress measured;
    if (unit_overview_)
        for (const auto& unit : *unit_overview_) {
            matched += unit.state == "matched";
            const bool object = unit.state != "library" && (unit.origin.empty() || unit.state == "matched" || unit.state == "differs" || unit.state == "incomplete");
            objects += object;
            built += object && unit.state != "not-built";
            unscored += object && !unit.measured.match_percent();
            if (unit.state != "library") measured += unit.measured;
            const auto item = [&](const QString& shown, QVariant sort) {
                auto* value = new ToneStandardItem(shown, stale ? ui::TextTone::Muted : ui::TextTone::Default);
                value->setData(std::move(sort), Qt::UserRole + 2);
                return value;
            };
            const auto number = [&](const QString& shown, QVariant sort) {
                auto* value = item(shown, std::move(sort));
                value->setTextAlignment(number_alignment);
                return value;
            };
            const auto percent = [&](const std::optional<double>& v) { return number(score(v), v ? *v : -1.0); };
            auto* name = item(QString::fromStdString(unit.name), QString::fromStdString(unit.name));
            name->setToolTip(QString::fromStdString(unit.id) + (unit.diagnostics ? QStringLiteral("; %1 diagnostics").arg(unit.diagnostics) : QString{}));
            const auto module_id = QString::fromStdString(unit.module_id);
            auto* module = item(modules.value(module_id, module_id), modules.value(module_id, module_id));
            module->setData(module_id, Qt::UserRole);
            const auto& own = unit.measured;
            auto* code = percent(own.match_percent());
            code->setToolTip(QStringLiteral("%1 match · %2 of %3 symbols exact").arg(score(unit.strict)).arg(unit.matched_symbols).arg(unit.symbols));
            model->appendRow({name, module, item(state_label(QString::fromStdString(unit.state)), QString::fromStdString(unit.state)),
                              code, percent(own.exact_percent()),
                              number(own.functions ? QStringLiteral("%1/%2").arg(own.functions_full).arg(own.functions) : QStringLiteral("-"),
                                   own.functions ? double(own.functions_full) / double(own.functions) : -1.0),
                              number(own.not_settled ? QString::number(own.not_settled) : QString{}, qulonglong(own.not_settled)),
                              percent(unit.data),
                              number(QString::number(unit.code_bytes + unit.data_bytes), qulonglong(unit.code_bytes + unit.data_bytes))});
        }
    auto* proxy = new QSortFilterProxyModel(units_view_);
    proxy->setSourceModel(model);
    model->setParent(proxy);
    proxy->setSortRole(Qt::UserRole + 2);
    auto* old = units_view_->model(); units_view_->setModel(proxy); if (old) old->deleteLater();
    export_units_report_->setEnabled(match_report_ != nullptr);
    if (!unit_overview_) {
        units_totals_->setText("Refresh match scores to compare every object.");
        return;
    }
    auto progress = QStringLiteral("Code fuzzy %1 · Code exact %2 · %3 of %4 functions")
                        .arg(score(measured.match_percent())).arg(score(measured.exact_percent())).arg(measured.functions_full).arg(measured.functions);
    auto certainty = QStringLiteral("%1 exact · %2 may change").arg(measured.confirmed).arg(measured.not_settled);
    if (unscored) certainty += QStringLiteral(" · %1 %2 with no score").arg(unscored).arg(unscored == 1 ? "object" : "objects");
    if (stale)
        certainty += match_other_build_ ? QStringLiteral(" · scores out of date: made by another build of diffzilla")
                                        : QStringLiteral(" · scores out of date: computed before the latest mapping change");
    units_totals_->setText(progress + '\n' + certainty);
    units_totals_->setToolTip(QStringLiteral("Exact means 100% with nothing left to check. May change means the score can still change, because a size is unconfirmed or the comparison stopped short. "
                                             "These states leave the score as shown.\n\nProject match %1, which counts an unfinished comparison as zero; %2 of %3 objects exact, %4 built.")
                                  .arg(score(match_total_)).arg(matched).arg(objects).arg(built));
}

void MainWindow::export_match_report()
{
    if (!match_report_) return;
    const auto path = QFileDialog::getSaveFileName(this, "Export match report", {}, "JSON reports (*.json)");
    if (path.isEmpty()) return;
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly)
        || file.write(match_report_->data(), static_cast<qint64>(match_report_->size())) != static_cast<qint64>(match_report_->size())
        || !file.commit())
        QMessageBox::warning(this, "Export match report", "The report could not be written: " + file.errorString());
}

void MainWindow::load_match_scores()
{
    const auto& info = session_.info();
    if (!info.loaded) return;
    const auto path = match_report_path(native_path(info.root));
    std::error_code error;
    if (!std::filesystem::is_regular_file(path, error)) return;
    if (!match_runner_) match_runner_ = std::make_unique<LatestTaskRunner>("match-score-worker", QThread::LowPriority);
    const auto request = ++match_request_;
    const auto root = info.root;
    const auto when = QFileInfo(QString::fromStdU16String(path.u16string())).lastModified().toString("yyyy-MM-dd HH:mm");
    auto outcome = std::make_shared<MatchOutcome>();
    QPointer<MainWindow> self(this);
    match_runner_->submit(
        [path, outcome](std::stop_token) {
            std::ifstream in(path, std::ios::binary);
            auto report = std::make_shared<std::string>();
            char buffer[65536];
            while (in.read(buffer, sizeof buffer) || in.gcount()) {
                report->append(buffer, static_cast<std::size_t>(in.gcount()));
            }
            read_match_report(*outcome, nlohmann::json::parse(*report), nullptr);
            outcome->same_tool = !outcome->tool.empty() && outcome->tool == match_tool_identity();
            outcome->report = std::move(report);
        },
        [self, request, root, when, outcome](std::exception_ptr error, std::chrono::steady_clock::time_point) {
            if (!self || request != self->match_request_ || self->session_.info().root != root) return;
            try {
                if (error) std::rethrow_exception(error);
            } catch (const TaskCancelled&) {
                return;
            } catch (const std::exception& failure) {
                self->show_match_status(QStringLiteral("The saved match scores could not be read: ") + QString::fromUtf8(failure.what()), false, true);
                return;
            }
            const auto& info = self->session_.info();
            // Saved scores are current only for the saved mapping they were computed from, and only for the
            // build of the tool that computed them.
            const bool same_mapping = !info.dirty && outcome->mapping_digest == utf8(info.mapping_digest);
            const bool current = same_mapping && outcome->same_tool;
            self->apply_match_outcome(outcome, current ? info.generation : 0,
                                      QStringLiteral("Match scores for %1 symbols from the refresh at %2%3.")
                                          .arg(outcome->scores->size()).arg(when)
                                          .arg(!outcome->same_tool ? QStringLiteral(", made by another build of diffzilla")
                                               : same_mapping      ? QString{}
                                                                   : QStringLiteral(", before later mapping changes")));
        });
}

void MainWindow::refresh_catalog_scores()
{
    const auto& info = session_.info();
    const auto notice=external_notice_text(info,project_context_->project_scores()->frame());
    external_notice_->set_message(notice.text);
    external_notice_->set_error(notice.has_settings_problems);
    external_notice_->setVisible(info.loaded && !notice.text.isEmpty());
    session_.setProperty("projectSettingsProblems", notice.settings);
    all_settings_problems_=notice.settings;settings_problems_button_->setVisible(notice.has_settings_problems);
    search_model_->set_scores(match_scores_, match_generation_ != info.generation, match_other_build_);
}
bool MainWindow::automatic_match_refresh_allowed() const
{
    return follow_match_->isChecked() && !QSettings().value("diff/refreshOpenObjectOnly", false).toBool();
}

void MainWindow::refresh_match_scores(MatchRefresh source)
{
    if (!session_.info().loaded) return;
    if (match_waiting_for_compile_ == MatchRefresh::Manual || match_waiting_for_focus_ == MatchRefresh::Manual)
        source = MatchRefresh::Manual;
    match_waiting_for_compile_.reset();
    match_waiting_for_focus_.reset();
    if (source == MatchRefresh::Automatic && !automatic_match_refresh_allowed()) {
        show_match_status({});
        return;
    }
    follow_match_timer_->stop();
    if (match_suspended_) {
        match_waiting_for_focus_ = source;
        show_match_status("Match scores refresh when you return to diffzilla.", true);
        return;
    }
    if (!blocked_network_paths(session_.info().diff_configuration, session_.info().root).isEmpty()) {
        show_match_status("Network path from the settings file. Open settings and press Use it.", false,
                          false, true);
        return;
    }
    if (session_.info().diff_configuration.rebuilt_root().empty())
    {
        show_match_status("Choose the objects folder to compare. Open settings.", false, true, true);
        return;
    }
    if (output_reads().building() || output_reads().check_outside_compile()) {
        // Starts when the compile ends, through the same signal that starts the other windows' reads.
        match_waiting_for_compile_ = source;
        show_match_status(output_reads().wait_text(), true);
        return;
    }
    if (!match_runner_) match_runner_ = std::make_unique<LatestTaskRunner>("match-score-worker", QThread::LowPriority);
    const auto request = ++match_request_;
    show_match_status("Comparing your objects…", true);
    QPointer<MainWindow> self(this);
    match_capture_pending_ = true;
    session_.read_image_context([self, request, source](ImageContextCapture capture) {
        if (!self || request != self->match_request_) return;
        self->match_capture_pending_ = false;
        if (source == MatchRefresh::Automatic && !self->automatic_match_refresh_allowed()) {
            self->show_match_status({});
            return;
        }
        if (self->match_suspended_) {
            self->match_waiting_for_focus_ = source;
            self->show_match_status("Match scores refresh when you return to diffzilla.", true);
            return;
        }
        if (output_reads().building()) {
            self->match_waiting_for_compile_ = source;
            self->show_match_status(output_reads().wait_text(), true);
            return;
        }
        try {
            if (!capture.problem.isEmpty()) throw ValidationError(utf8(capture.problem));
            if (!capture.image) throw ValidationError("Attach the original image first");
            if (!blocked_network_paths(capture.revision.diff_configuration(), QString::fromStdU16String(capture.revision.root().u16string())).isEmpty())
                throw ValidationError("Network path from the settings file. Open settings and press Use it.");
            const auto& root = capture.revision.diff_configuration().rebuilt_root();
            if (root.empty())
                throw ValidationError("Choose the objects folder to compare. Open settings.");
            const auto path = detail::absolute_input_selection(resolve_settings_path(capture.revision.root(), root));
            const auto generation = capture.generation;
            auto shared = std::make_shared<ImageContextCapture>(std::move(capture));
            auto outcome = std::make_shared<MatchOutcome>();
            self->match_runner_->submit(
                [self, request, shared, path, outcome, previous = self->match_report_](std::stop_token stop) {
                    NativeTaskControl control{stop};
                    // Queued, because it reports from this worker and a late one must do nothing.
                    control.progress = [self, request](const NativeTaskProgress& progress) {
                        if (progress.phase != "report-unit") return;
                        QMetaObject::invokeMethod(self.data(), [self, request, done = progress.completed, total = progress.total.value_or(0)] {
                            if (self && request == self->match_request_)
                                self->show_match_status(QStringLiteral("Comparing your objects… %1 of %2").arg(done).arg(total), true);
                        }, Qt::QueuedConnection);
                    };
                    diff::ProjectReportOptions options;
                    options.rebuilt_root = path;
                    options.unit_cache = match_unit_cache_path(shared->revision.root());
                    options.unit_cache_tool = match_tool_identity();
                    if (shared->draft_base) {
                        // A draft that cannot be serialized (it would not save either) is
                        // compared without the unit cache rather than not at all.
                        try {
                            options.content_digest =
                                detail::draft_content_digest(*shared->draft_base, shared->revision, &control);
                            options.layout_free_digest =
                                detail::draft_layout_free_digest(*shared->draft_base, shared->revision, &control);
                        } catch (const TaskCancelled&) {
                            throw;
                        } catch (const std::exception&) {
                            options.unit_cache.reset();
                        }
                    }
                    auto computed = diff::project_report(shared->revision, *shared->image, std::move(options), &control);
                    outcome->reused_units = computed.reused_units;
                    auto report = std::make_shared<const std::string>(std::move(computed.json));
                    auto parsed = nlohmann::json::parse(*report);
                    read_match_report(*outcome, parsed, previous.get());
                    outcome->report = report;
                    try {
                        save_match_report(shared->revision.root(), std::move(parsed));
                    } catch (const std::exception& failure) {
                        outcome->problem = QStringLiteral("The scores were not saved for the next session: ") + QString::fromUtf8(failure.what());
                    }
                },
                [self, request, generation, outcome](std::exception_ptr error, std::chrono::steady_clock::time_point) {
                    if (!self || request != self->match_request_) return;
                    try {
                        if (error) std::rethrow_exception(error);
                    } catch (const TaskCancelled&) {
                        return;
                    } catch (const std::exception& failure) {
                        self->show_match_status(QStringLiteral("Match scores failed: ") + QString::fromUtf8(failure.what()), false, true);
                        return;
                    }
                    self->apply_match_outcome(outcome, generation,
                                              QStringLiteral("Match scores for %1 symbols, computed at %2.")
                                                  .arg(outcome->scores->size())
                                                  .arg(QTime::currentTime().toString("HH:mm:ss")));
                });
        } catch (const std::exception& failure) {
            self->show_match_status(QStringLiteral("Match scores failed: ") + QString::fromUtf8(failure.what()), false, true);
        }
    });
}

void MainWindow::refresh_catalog()
{
    const auto& page = session_.symbol_catalog_page();
    // Later rows extend the list. While the first rows are on their way, what is loaded stays if it is coming back.
    const bool extending = catalog_requested_offset_ > 0 && catalog_requested_offset_ == static_cast<std::size_t>(search_model_->rowCount());
    if (page.pending) {
        if (!extending && !catalog_restore_rows_) { search_model_->set_entries({}, session_.info().image_base); catalog_total_ = 0; catalog_status_->setText("Loading symbols…"); }
        refresh_actions();
        return;
    }
    if (extending) search_model_->append_entries(page.rows);
    else search_model_->set_entries(page.rows, session_.info().image_base);
    catalog_total_ = page.total;
    refresh_catalog_scores();
    const auto loaded = static_cast<std::size_t>(search_model_->rowCount());
    if (catalog_restore_rows_ && (loaded >= catalog_restore_rows_ || loaded >= page.total || page.rows.empty())) {
        search_view_->verticalScrollBar()->setValue(catalog_restore_scroll_);
        catalog_restore_rows_ = 0;
    }
    catalog_status_->setText(!page.problem.isEmpty() ? page.problem : (page.total == 1 ? QString("1 symbol") : QString("%1 symbols").arg(page.total)));
    refresh_actions();
    // The list may not fill its view yet, and the rows just added can be near the end of it already.
    QTimer::singleShot(0, this, &MainWindow::fetch_more_symbols);
}
void MainWindow::choose_image()
{
    const auto path = QFileDialog::getOpenFileName(this, "Attach matching PE32 executable", session_.info().image_path, "Executables (*.exe);;All files (*)");
    if (!path.isEmpty()) session_.attach_image(path);
}
void MainWindow::go_to()
{
    if (!session_.info().loaded) return;
    QDialog dialog(this); dialog.setObjectName("gotoDialog"); dialog.setWindowTitle("Go to address");
    dialog.setMinimumWidth(ui::dialog_min_width);
    QFormLayout layout(&dialog); ComboBox kind(&dialog); kind.setObjectName("addressKind"); kind.addItems({"Virtual address (VA)", "Relative virtual address (RVA)"});
    QLineEdit address(va_text(address_.value, session_.info().image_base), &dialog); address.setObjectName("addressInput");
    QLabel error(&dialog); error.setWordWrap(true); error.hide();
    ui::set_text_tone(error, ui::TextTone::Error);
    QDialogButtonBox buttons(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    layout.addRow("Address is", &kind); layout.addRow("Hex address", &address); layout.addRow(&error); layout.addRow(&buttons);
    connect(&buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    const auto destination = [&] {
        return kind.currentIndex() == 0 ? rva_from_va(address.text(), session_.info().image_base)
                                        : parse_hexadecimal(address.text());
    };
    const auto validate = [&] {
        const auto value = destination();
        const bool valid = value && *value < session_.info().image_size;
        buttons.button(QDialogButtonBox::Ok)->setEnabled(valid);
        error.setText(valid ? QString{} : QString("Enter a hex address inside the original, such as 0x00401000."));
        error.setVisible(!valid);
    };
    connect(&address, &QLineEdit::textChanged, &dialog, validate);
    connect(&kind, &QComboBox::currentIndexChanged, &dialog, validate);
    connect(&buttons, &QDialogButtonBox::accepted, &dialog, [&] {
        if (const auto value = destination(); value && *value < session_.info().image_size) {
            navigate(Rva{static_cast<std::uint32_t>(*value)});
            dialog.accept();
        }
    });
    validate();
    // Ready to type over: the kind stays one Tab away.
    address.setFocus(); address.selectAll(); dialog.exec();
}
void MainWindow::choose_new_project()
{
    if (session_.busy()) return;
    QDialog dialog(this); dialog.setObjectName("newProjectDialog"); dialog.setWindowTitle("New project");
    dialog.setMinimumWidth(ui::dialog_min_width);
    QFormLayout layout(&dialog);
    layout.setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    QLineEdit image(&dialog); image.setObjectName("newProjectImage"); image.setPlaceholderText("Choose the original executable");
    QPushButton browse_image("Choose…", &dialog); browse_image.setObjectName("browseImageButton");
    QLineEdit destination(&dialog); destination.setObjectName("newProjectDestination");
    destination.setPlaceholderText("A new folder for the project");
    QPushButton browse_destination("Choose…", &dialog); browse_destination.setObjectName("browseDestinationButton");
    QLineEdit name(&dialog); name.setObjectName("newProjectName"); name.setPlaceholderText("Project name");
    auto* seed = new QCheckBox("Add names for functions the original imports from DLLs", &dialog);
    seed->setObjectName("seedImportsCheck"); seed->setChecked(true);
    bool seed_requested = true;
    connect(seed, &QCheckBox::clicked, &dialog, [&](bool checked) { seed_requested = checked; });
    QLabel summary(&dialog); summary.setObjectName("newProjectSummary"); summary.setWordWrap(true);
    summary.setTextFormat(Qt::PlainText);
    auto summary_policy = summary.sizePolicy();
    summary_policy.setHorizontalPolicy(QSizePolicy::Ignored); summary_policy.setVerticalPolicy(QSizePolicy::Minimum);
    summary_policy.setHeightForWidth(true); summary.setSizePolicy(summary_policy);
    QDialogButtonBox buttons(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    const auto field = [](QLineEdit& edit, QPushButton& choose) {
        auto* row = new QHBoxLayout;
        row->setSpacing(ui::spacing_row);
        row->addWidget(&edit, 1);
        row->addWidget(&choose);
        return row;
    };
    layout.addRow("Original", field(image, browse_image));
    layout.addRow("Project folder", field(destination, browse_destination));
    layout.addRow("Name", &name); layout.addRow(seed); layout.addRow(&summary); layout.addRow(&buttons);

    QString executable_summary, executable_problem;
    const auto update = [&] {
        const auto target = destination.text().trimmed();
        const bool exists = !target.isEmpty() && QFileInfo::exists(target);
        auto problem = executable_problem;
        if (problem.isEmpty() && exists)
            problem = QString("The folder %1 already exists. Enter a new folder for the project.")
                .arg(QDir::toNativeSeparators(target));
        summary.setText(problem.isEmpty() ? executable_summary : problem);
        ui::set_text_tone(summary, problem.isEmpty() ? ui::TextTone::Default : ui::TextTone::Error);
        buttons.button(QDialogButtonBox::Ok)->setEnabled(problem.isEmpty() && !image.text().trimmed().isEmpty() &&
                                                         !target.isEmpty() && !name.text().trimmed().isEmpty());
        summary.updateGeometry(); layout.invalidate(); layout.activate();
        const auto height = layout.totalHeightForWidth(dialog.width());
        if (height >= 0) dialog.resize(dialog.width(), std::max(dialog.height(), height));
    };
    const auto describe = [&] {
        const auto chosen = image.text().trimmed();
        executable_problem.clear();
        seed->setEnabled(true);
        seed->setChecked(seed_requested);
        seed->setToolTip({});
        executable_summary = "Choose the original executable.";
        if (chosen.isEmpty()) { update(); return; }
        if (!QFileInfo::exists(chosen)) {
            executable_problem = QString("%1 does not exist. Choose the original executable.").arg(QDir::toNativeSeparators(chosen));
            update();
            return;
        }
        try {
            const auto parsed = load_pe(native_path(QDir::cleanPath(chosen)));
            auto imports = QString("unreadable imports");
            try {
                const auto captured = inspect_pe_imports(parsed);
                const auto& observed = captured.normal();
                if (observed.import_count) {
                    const bool no_imports = *observed.import_count == 0 && captured.delay().import_count == 0;
                    seed->setEnabled(!no_imports);
                    if (no_imports) seed->setChecked(false);
                    seed->setToolTip(no_imports ? QString("This executable imports no functions.") : QString{});
                    imports = QString::number(static_cast<qulonglong>(*observed.import_count)) +
                              (*observed.import_count == 1 ? " imported function" : " imported functions");
                    if (!observed.identities_complete)
                        imports += " (identities unavailable)";
                    const auto& delayed = captured.delay();
                    if (delayed.import_count && *delayed.import_count)
                        imports += " · " + QString::number(static_cast<qulonglong>(*delayed.import_count)) +
                                   (*delayed.import_count == 1 ? " delayed import" : " delayed imports");
                }
            }
            catch (const std::exception&) {}
            executable_summary = QString::number(parsed.sections().size()) + " sections · entry point "
                                 + va_text(parsed.entry_point().value, parsed.image_base()) + " · " + imports;
            if (name.text().trimmed().isEmpty()) name.setText(QFileInfo(chosen).completeBaseName());
        } catch (const std::exception& error) {
            executable_problem = QString("%1 could not be read as an executable. Check the path or choose another file.")
                .arg(QDir::toNativeSeparators(chosen));
            summary.setToolTip(text(error.what()));
        }
        update();
    };
    connect(&image, &QLineEdit::textChanged, &dialog, describe);
    connect(&destination, &QLineEdit::textChanged, &dialog, update);
    connect(&name, &QLineEdit::textChanged, &dialog, update);
    connect(&browse_image, &QPushButton::clicked, &dialog, [&] {
        const auto value = QFileDialog::getOpenFileName(&dialog, "Executable to map", {},
                                                        "Executables (*.exe *.dll);;All files (*)");
        if (!value.isEmpty()) image.setText(QDir::toNativeSeparators(value));
    });
    connect(&browse_destination, &QPushButton::clicked, &dialog, [&] {
        const auto value = QFileDialog::getExistingDirectory(&dialog, "Choose where to create the project folder");
        if (!value.isEmpty()) destination.setText(QDir::toNativeSeparators(
            QDir(value).filePath(name.text().trimmed().isEmpty() ? "mapping" : name.text().trimmed())));
    });
    connect(&buttons, &QDialogButtonBox::accepted, &dialog, [&] {
        update();
        if (buttons.button(QDialogButtonBox::Ok)->isEnabled())
            dialog.accept();
    });
    connect(&buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    dialog.resize(640, dialog.sizeHint().height()); describe();
    if (dialog.exec() != QDialog::Accepted) return;
    const auto executable = QDir::cleanPath(image.text().trimmed());
    const auto target = QDir::cleanPath(destination.text().trimmed());
    const auto label = name.text().trimmed();
    const bool wanted = seed->isEnabled() && seed->isChecked();
    replace_project([this, executable, target, label, wanted] { session_.create(executable, target, label, wanted); });
}
void MainWindow::show_folds()
{
    auto* dialog = new FoldEditor(session_, this, inspected_reference_);
    dialog->setAttribute(Qt::WA_DeleteOnClose); dialog->open();
}
void MainWindow::show_replicated_groups()
{
    if (replicated_dialog_) { replicated_dialog_->raise(); replicated_dialog_->activateWindow(); return; }
    auto* dialog = new ReplicatedReviewDialog(session_, {}, this);
    dialog->setAttribute(Qt::WA_DeleteOnClose); replicated_dialog_ = dialog; dialog->show();
}
void MainWindow::choose_export()
{
    if (module_id().empty()) return;
    QDialog dialog(this); dialog.setObjectName("exportDialog"); dialog.setWindowTitle("Export module " + module_->currentText());
    dialog.setMinimumWidth(ui::dialog_min_width);
    QFormLayout layout(&dialog); QLineEdit destination(&dialog); destination.setObjectName("exportDirectory"); destination.setPlaceholderText("Output folder");
    auto* intro = new QLabel("Export writes a package for comparing this module with the original.", &dialog);
    intro->setWordWrap(true);
    layout.addRow(intro);
    QLineEdit rebuilt(&dialog); rebuilt.setObjectName("rebuiltObject"); rebuilt.setPlaceholderText(".obj file (optional)");
    QPushButton parent("Choose…", &dialog), choose_rebuilt("Choose…", &dialog);
    parent.setToolTip("Choose where to create the module export folder.");
    choose_rebuilt.setToolTip("Choose the object to include in the export.");
    connect(&parent, &QPushButton::clicked, &dialog, [&] {
        const auto value = QFileDialog::getExistingDirectory(&dialog, "Export parent directory"); if (!value.isEmpty()) destination.setText(value + "/" + module_->currentText() + "-export");
    });
    connect(&choose_rebuilt, &QPushButton::clicked, &dialog, [&] {
        const auto value = QFileDialog::getOpenFileName(&dialog, "Your object", {}, "COFF objects (*.obj);;All files (*)"); if (!value.isEmpty()) rebuilt.setText(value);
    });
    QComboBox mode(&dialog); mode.setObjectName("exportMode"); mode.addItems({"Compare before folding", "Physical allocation"});
    QLineEdit units(&dialog); units.setObjectName("exportComparisonUnits"); units.setPlaceholderText("All objects");
    units.setToolTip("To export specific objects, enter their IDs separated by commas.");
    QLineEdit emissions(&dialog); emissions.setObjectName("exportEmissions"); emissions.setPlaceholderText("All compiler copies");
    emissions.setToolTip("To export specific compiler copies, enter up to 256 IDs separated by commas.");
    layout.addRow("Mode", &mode); layout.addRow("Objects", &units); layout.addRow("Compiler copies", &emissions);
    QDialogButtonBox buttons(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    auto* export_button = buttons.button(QDialogButtonBox::Ok);
    export_button->setText("Export");
    export_button->setEnabled(false);
    connect(&destination, &QLineEdit::textChanged, &dialog, [export_button](const QString& path) {
        export_button->setEnabled(!path.trimmed().isEmpty());
    });
    layout.addRow("Output folder", export_field_row(destination, parent));
    layout.addRow("Your object", export_field_row(rebuilt, choose_rebuilt));
    layout.addRow(&buttons);
    connect(&buttons, &QDialogButtonBox::accepted, &dialog, [&] { if (!destination.text().trimmed().isEmpty()) dialog.accept(); });
    connect(&buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() != QDialog::Accepted) return;
    const bool save_first = session_.info().dirty;
    if (save_first) {
        QMessageBox question(QMessageBox::Question, "Save before export", "Export uses a saved mapping snapshot.", QMessageBox::Cancel, this);
        auto* save_export = question.addButton("Save and export", QMessageBox::AcceptRole); question.exec(); if (question.clickedButton() != save_export) return;
    }
    ExportOptions options; options.mode = mode.currentIndex() == 0 ? ExportMode::Unfolded : ExportMode::Physical;
    for (const auto& id : units.text().split(',', Qt::SkipEmptyParts)) options.comparison_units.push_back(utf8(id.trimmed()));
    for (const auto& id : emissions.text().split(',', Qt::SkipEmptyParts)) options.emissions.push_back(utf8(id.trimmed()));
    session_.export_module(module_id(), destination.text(), rebuilt.text(), save_first, options);
}
void MainWindow::choose_project_export()
{
    QDialog dialog(this);
    dialog.setObjectName("exportProjectDialog");
    dialog.setWindowTitle("Export project");
    dialog.setMinimumWidth(ui::dialog_min_width);
    QFormLayout layout(&dialog);
    auto* intro = new QLabel("Export writes a package for comparing your objects with the saved mapping and original.", &dialog);
    intro->setWordWrap(true);
    layout.addRow(intro);
    QLineEdit destination(&dialog);
    destination.setObjectName("exportDirectory");
    destination.setPlaceholderText("Output folder");
    QLineEdit rebuilt(&dialog);
    rebuilt.setObjectName("rebuiltRoot");
    rebuilt.setPlaceholderText("Objects folder (optional)");
    QPushButton parent("Choose…", &dialog), choose_root("Choose…", &dialog);
    connect(&parent, &QPushButton::clicked, &dialog, [&] {
        const auto value = QFileDialog::getExistingDirectory(&dialog, "Export parent directory");
        if (!value.isEmpty()) destination.setText(value + "/project-export");
    });
    connect(&choose_root, &QPushButton::clicked, &dialog, [&] {
        const auto value = QFileDialog::getExistingDirectory(&dialog, "Objects folder");
        if (!value.isEmpty()) rebuilt.setText(value);
    });
    QComboBox mode(&dialog); mode.setObjectName("exportMode"); mode.addItems({"Compare before folding", "Physical allocation"});
    QLineEdit units(&dialog); units.setObjectName("exportComparisonUnits"); units.setPlaceholderText("All objects");
    units.setToolTip("To export specific objects, enter their IDs separated by commas.");
    QLineEdit emissions(&dialog); emissions.setObjectName("exportEmissions"); emissions.setPlaceholderText("All compiler copies");
    emissions.setToolTip("To export specific compiler copies, enter their IDs separated by commas.");
    layout.addRow("Mode", &mode); layout.addRow("Objects", &units); layout.addRow("Compiler copies", &emissions);
    QDialogButtonBox buttons(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    auto* export_button = buttons.button(QDialogButtonBox::Ok);
    export_button->setText("Export");
    export_button->setEnabled(false);
    connect(&destination, &QLineEdit::textChanged, &dialog, [export_button](const QString& path) {
        export_button->setEnabled(!path.trimmed().isEmpty());
    });
    layout.addRow("Output folder", export_field_row(destination, parent));
    layout.addRow("Objects folder", export_field_row(rebuilt, choose_root));
    layout.addRow(&buttons);
    connect(&buttons, &QDialogButtonBox::accepted, &dialog, [&] {
        if (!destination.text().trimmed().isEmpty()) dialog.accept();
    });
    connect(&buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() != QDialog::Accepted) return;
    const bool save_first = session_.info().dirty;
    if (save_first) {
        QMessageBox question(QMessageBox::Question, "Save before export",
                             "Export uses a saved mapping snapshot.", QMessageBox::Cancel, this);
        auto* save_export = question.addButton("Save and export", QMessageBox::AcceptRole);
        question.exec();
        if (question.clickedButton() != save_export) return;
    }
    ExportOptions options; options.mode = mode.currentIndex() == 0 ? ExportMode::Unfolded : ExportMode::Physical;
    for (const auto& id : units.text().split(',', Qt::SkipEmptyParts)) options.comparison_units.push_back(utf8(id.trimmed()));
    for (const auto& id : emissions.text().split(',', Qt::SkipEmptyParts)) options.emissions.push_back(utf8(id.trimmed()));
    session_.export_project(destination.text(), rebuilt.text(), save_first, options);
}
void MainWindow::persist_settings()
{
    QSettings settings; settings.setValue("window/geometry", saveGeometry()); settings.setValue("window/state", saveState(3));
    settings.setValue("window/showRva", !listing_view_->isColumnHidden(1));
    settings.setValue("window/showBytesV2", show_bytes_->isChecked());
    settings.setValue("window/showLegend", !legend_->isHidden());
    settings.setValue("window/rawNames", raw_names_->isChecked());
    settings.setValue("window/followMatchScores", follow_match_->isChecked());
}
void MainWindow::request_quit(QWidget& source)
{
    finish_shutdown(source, false);
}
void MainWindow::retry_shutdown(const PendingQuit& request)
{
    if (request.epoch != session_.revision_epoch()) return;
    auto* source = request.source.data();
    if (!source) source = diff_workspace_ && diff_workspace_->isVisible() ? static_cast<QWidget*>(diff_workspace_.data()) : this;
    request_quit(*source);
}
void MainWindow::resume_shutdown()
{
    if (!pending_quit_ || quit_retry_queued_ || session_.busy() || session_.export_status().pending) return;
    quit_retry_queued_ = true;
    QTimer::singleShot(0, this, [this] {
        quit_retry_queued_ = false;
        if (session_.busy() || session_.export_status().pending) return;
        const auto request = std::exchange(pending_quit_, {});
        if (!request) return;
        if (auto* window = qobject_cast<QMainWindow*>(request->source.data());
            window && window->statusBar()->currentMessage() == "Waiting for the active operation to finish…")
            window->statusBar()->clearMessage();
        retry_shutdown(*request);
    });
}
bool MainWindow::finish_shutdown(QWidget& source, bool closing)
{
    if (shutting_down_) return true;
    if (asking_to_save_ || quit_settings_pending_ || pending_quit_) return false;
    const PendingQuit request{session_.revision_epoch(), &source};
    const QPointer<SettingsWindow> settings(qobject_cast<SettingsWindow*>(session_.property("settingsPage").value<QObject*>()));
    if ((session_.busy() || session_.export_status().pending) && !(settings && settings->asking_to_discard())) {
        pending_quit_ = request;
        if (auto* window = qobject_cast<QMainWindow*>(&source))
            window->statusBar()->showMessage("Waiting for the active operation to finish…");
        return false;
    }
    // Quit takes precedence over a project replacement still waiting on the same Settings question.
    replace_settings_pending_ = false;
    const auto retry = [this, request] { retry_shutdown(request); };
    if (settings && !settings->confirm_close([this, retry](bool discarded) {
        if (!discarded) { quit_settings_pending_ = false; return; }
        QTimer::singleShot(0, this, [this, retry] { quit_settings_pending_ = false; retry(); });
    })) {
        quit_settings_pending_ = true;
        return false;
    }
    if (!resolve_dirty(retry, &source)) return false;

    shutting_down_ = true;
    persist_settings();
    if (settings) settings->hide();
    if (!closing || &source != this) close();
    if (diff_workspace_ && (!closing || &source != diff_workspace_.data())) diff_workspace_->close();
    return true;
}
bool MainWindow::close_comparison(DiffWorkspace& workspace)
{
    if (shutting_down_ || comparison_workspace() != &workspace) return true;
    if (pending_quit_ || asking_to_save_) return false;
    if (isVisible()) return true;
    // Opening a project directly into comparison still offers the mapper on Close.
    if (!mapper_dismissed_) {
        reveal_mapper();
        return true;
    }
    return finish_shutdown(workspace, true);
}
void MainWindow::closeEvent(QCloseEvent* event)
{
    if (shutting_down_) { event->accept(); return; }
    if (pending_quit_ || asking_to_save_) { event->ignore(); return; }
    if (isVisible() && diff_workspace_ && diff_workspace_->isVisible()) {
        mapper_dismissed_ = true;
        persist_settings();
        event->accept();
        return;
    }
    event->setAccepted(finish_shutdown(*this, true));
}
bool MainWindow::eventFilter(QObject* watched, QEvent* event)
{
    if (watched == listing_view_->viewport()) {
        if (event->type() == QEvent::MouseButtonRelease) {
            const auto* mouse = static_cast<QMouseEvent*>(event);
            if (mouse->button() == Qt::LeftButton) listing_click_ = mouse->position().toPoint();
        }
        return QMainWindow::eventFilter(watched, event);
    }
    if (watched != listing_view_ || event->type() != QEvent::KeyPress) return QMainWindow::eventFilter(watched, event);
    const auto* key = static_cast<QKeyEvent*>(event);
    if (key->matches(QKeySequence::Copy)) {
        QStringList lines; auto rows = listing_view_->selectionModel()->selectedRows();
        std::ranges::sort(rows, [](const auto& a, const auto& b) { return a.row() < b.row(); });
        for (const auto& index : rows) {
            QStringList columns;
            for (int visual = 0; visual < listing_model_->columnCount(); ++visual) {
                const int column = listing_view_->horizontalHeader()->logicalIndex(visual);
                if (!listing_view_->isColumnHidden(column)) columns.push_back(listing_model_->index(index.row(), column).data().toString());
            }
            lines.push_back(columns.join('\t'));
        }
        QApplication::clipboard()->setText(lines.join('\n')); return true;
    }
    if (key->key() == Qt::Key_Return || key->key() == Qt::Key_Enter) { follow_selected(); return true; }
    return QMainWindow::eventFilter(watched, event);
}
} // namespace diffzilla::gui
