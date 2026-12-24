#include "diff_fixture.hpp"
#include "diff_link_symbol_fixture.hpp"
#include "diff_pdb_fixture.hpp"
#include "gui/image_locations.hpp"
#include "gui_compare_access.hpp"
#include "gui_reachability.hpp"
#include "gui_workspace_action_audit.hpp"
#include "gui_reachability_probe.hpp"
#include "gui_workspace_fixture.hpp"
#include "gui_action_effect_fixtures.hpp"
#include "path_probe.hpp"
#include "output_reads.hpp"
#if __has_include("gui/workspace_actions.hpp")
#include "gui/workspace_actions.hpp"
#define HAS_WORKSPACE_MAP 1
#endif
#include "diff_score_deltas.hpp"
#include "gui/build_approval_settings.hpp"
#include "gui/build_diagnostics.hpp"
#include "gui/build_panel.hpp"
#include <QUrl>
#include "gui/diff_chrome.hpp"
#include "gui/diff_rows.hpp"
#include "gui/symbol_page.hpp"
#include "gui/project_page.hpp"
#include "gui/linked_exe_page.hpp"
#include "gui/linked_image_view.hpp"
#include "gui/original_pair_window.hpp"
#include "gui/output_read_coordinator.hpp"
#include "gui/settings_window.hpp"
#include "gui/window.hpp"
#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QCheckBox>
#include <QComboBox>
#include <QCoreApplication>
#include <QDialog>
#include <QDir>
#include <QDockWidget>
#include <QFile>
#include <QFileInfo>
#include <QInputDialog>
#include <QLabel>
#include <QElapsedTimer>
#include <QMainWindow>
#include <QScopeGuard>
#include <QStatusBar>
#include <QLineEdit>
#include <QListWidget>
#include <QMap>
#include <QMenu>
#include <QMenuBar>
#include <QProcess>
#include <QThread>
#include <QPushButton>
#include <QSettings>
#include <QStandardItemModel>
#include <QTabBar>
#include <QTabWidget>
#include <QTableView>
#include <QTableWidget>
#include <QTemporaryDir>
#include <cstdio>
#include <QTimer>
#include <QToolButton>
#include <QTreeView>
#include <QtTest>
#include <atomic>

using namespace diffzilla;
using namespace diffzilla::gui;
using namespace diffzilla::testing::reachability;

static std::atomic_size_t audit_network_probes{0};
namespace
{
QString path_text(const std::filesystem::path &path)
{
    return QString::fromStdU16String(path.u16string());
}
// Build one object and Build everything from diff.toml, both running this program as a no-op.
DiffConfiguration inventory_build_settings()
{
    const auto app = "\"" + QDir::toNativeSeparators(QCoreApplication::applicationFilePath()).toStdString() + "\"";
    const auto quoted = [](const std::string& text) { return "'" + text + "'"; };
    return parse_diff_configuration(
        {{"diff.toml", "schema_version=1\nrebuilt_root='..'\nsource_root='..'\n[build]\nobject_command=" +
                           quoted(app + " --inventory-no-op {object_id}") + "\ncommand=" + quoted(app + " --inventory-no-op") +
                           "\n[units.unit]\nobject_path='rebuilt.obj'\nsource_path='u.cpp'\n"}});
}
void active()
{
    QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                              Q_ARG(Qt::ApplicationState, Qt::ApplicationActive));
}
void select(QAbstractItemView &view)
{
    if (auto *list = qobject_cast<QListWidget *>(&view))
    {
        for (int n = 0; n < list->count(); ++n)
            if (!list->item(n)->data(SymbolListDelegate::section_role).toBool())
            {
                list->setCurrentRow(n);
                return;
            }
    }
    else if (view.model()->rowCount())
        view.setCurrentIndex(view.model()->index(0, 0));
}
void observe_pages(Inventory &inventory, QWidget &root, const QString &surface,
                   const std::function<void(QAction &)> &visitor = {})
{
    const auto guarded = []<typename T>(const QList<T *> &children) {
        QList<QPointer<T>> result;
        result.reserve(children.size());
        for (auto *child : children)
            result.append(child);
        return result;
    };
    for (const char *name : {"diffOptionsButton", "imageDiffInputsButton", "imageDiffOptionsButton",
                             "linkedDiffInputsButton", "linkedDiffOptionsButton"})
        if (auto *button = root.findChild<QPushButton *>(name); button && button->isEnabled() && button->isVisible())
        {
            button->click();
            bool opened = false;
            for (const auto &options : guarded(root.findChildren<QDialog *>()))
                if (dynamic_cast<OptionsWindow *>(options.data()) && options->isVisible())
                {
                    opened = true;
                    observe(inventory, root, surface, visitor);
                    if (options)
                        options->close();
                }
            if (!opened)
                throw std::runtime_error(std::string("Options button did not open its window: ") + name);
        }
    QList<QPointer<QAction>> opened_docks;
    for (const auto &dock : guarded(root.findChildren<QDockWidget *>()))
    {
        if (!dock)
            continue;
        const QPointer<QAction> action = dock->toggleViewAction();
        const bool shown = action->isChecked();
        if (!shown)
        {
            action->trigger();
            opened_docks += action;
        }
        observe(inventory, root, surface, visitor);
    }
    QList<QPointer<QAction>> restored;
    for (const char *name :
         {"diffDetailsAction", "imageDiffDetailsAction", "linkedDiffDetailsAction", "linkedDiffManualAction"})
        if (auto *action = root.findChild<QAction *>(name); action && action->isCheckable() && !action->isChecked())
        {
            restored += action;
            action->trigger();
        }
    const std::function<void(QWidget *)> visit = [&](QWidget *node)
    {
        if (!node || (node != &root && qobject_cast<QMainWindow *>(node)))
            return;
        if (const QPointer<QTabWidget> tabs = qobject_cast<QTabWidget *>(node))
        {
            const int selected = tabs->currentIndex();
            for (int n = 0; tabs && n < tabs->count(); ++n)
            {
                tabs->setCurrentIndex(n);
                observe(inventory, root, surface, visitor);
                if (tabs)
                    visit(tabs->widget(n));
            }
            if (tabs)
                tabs->setCurrentIndex(selected);
            return;
        }
        for (const auto &child : guarded(node->findChildren<QWidget *>(QString{}, Qt::FindDirectChildrenOnly)))
            visit(child);
    };
    visit(&root);
    observe(inventory, root, surface, visitor);
    for (const auto &action : opened_docks)
        if (action)
            action->trigger();
    for (const auto &action : restored)
        if (action)
            action->trigger();
    observe(inventory, root, surface, visitor);
}

} // namespace
class ActionInventoryTests final : public QObject
{
    Q_OBJECT
  private slots:
    void dialog_receipts_identify_the_dialog()
    {
        QFile file(QFileInfo(DIFFZILLA_COMPARE_BASELINE).dir().filePath("workspace-action-effects.json"));
        QVERIFY(file.open(QIODevice::ReadOnly));
        const auto contracts = QJsonDocument::fromJson(file.readAll()).object();
        QVERIFY(!contracts.isEmpty());
        QStringList unnamed;
        for (auto at = contracts.begin(); at != contracts.end(); ++at)
            for (const auto& value : at.value().toObject()["checks"].toArray()) {
                const auto check = value.toObject();
                if (check.contains("dialog_prefix") && check["dialog_prefix"].toString().section(':', 0, 0).isEmpty())
                    unnamed << at.key();
            }
        QVERIFY2(unnamed.isEmpty(), qPrintable(unnamed.join('\n')));
    }
    void workspace_menu_requires_a_triggered_child_effect()
    {
        QWidget host;
        host.show();
        QMenu menu("Test", &host);
        menu.setObjectName("testMenu");
        auto *child = menu.addAction("Unwired");
        child->setObjectName("testChild");
        WorkspaceActionAudit audit;
        audit.action(*menu.menuAction(), "symbol");
        QCOMPARE(audit.errors(), QStringList{"No triggered child effect: symbol/menu/testMenu"});
    }
    void settings_apply_has_a_specific_effect()
    {
        testing::workspace::Fixture fixture;
        auto *page = open_settings(fixture.context->session(), fixture.window.get());
        auto *field = page->findChild<QLineEdit *>("settings_objects_folder");
        QVERIFY(field);
        field->setText("../settings-objects");
        page->findChild<QComboBox *>("settingsFile_objects_folder")->setCurrentIndex(0);
        WorkspaceActionAudit audit;
        audit.set_scope(page);
        audit.expect_effect("settings/button/settingsApply_objects_folder",
                            "Objects folder changed on This machine", [&] {
                                return fixture.context->session().info().diff_configuration.rebuilt_root() ==
                                       "../settings-objects";
                            });
        auto *apply = page->findChild<QPushButton *>("settingsApply_objects_folder");
        QVERIFY(apply);
        Entry entry{"settings", "control", "button", "settingsApply_objects_folder", "Apply", {}, true,
                    true,       true,      apply};
        audit.control(entry);
        QVERIFY2(audit.errors().isEmpty(), qPrintable(audit.errors().join('\n')));
        QVERIFY(fixture.context->session().info().dirty);
        audit.expect_effect("settings/button/settingsUndo", "Objects folder edit undone", [&] {
            return fixture.context->session().info().diff_configuration.rebuilt_root() == "../objects";
        });
        entry.name = "settingsUndo";
        entry.control = page->findChild<QPushButton *>("settingsUndo");
        audit.control(entry);
        QVERIFY2(audit.errors().isEmpty(), qPrintable(audit.errors().join('\n')));
    }
    void workspace_row_menu_cannot_resolve_from_the_menu_bar()
    {
        testing::workspace::Fixture f;
        f.open();
        f.ready();
        Inventory actual;
        observe(actual, *f.window, "symbol");
        const Inventory baseline{{"diff", "context/diffRows", "action", "diffCopyRow", "Copy row", {}, true}};
        const WorkspaceAction mapping[] = {
            {"diff", "action", "diffCopyRow", "diffCopyRow", "Symbol/context/diffRows", WorkspacePlace::Symbol, true}};
        QCOMPARE(workspace_problems(baseline, mapping, actual), QStringList{"unreachable: diffCopyRow"});
    }
    void workspace_menu_route_cannot_resolve_from_a_shortcut()
    {
        testing::workspace::Fixture f;
        f.open();
        f.ready();
        const Inventory baseline{{"diff", "menu/File", "action", "diffSave", "Save", "Ctrl+S", true}};
        const WorkspaceAction mapping[] = {
            {"diff", "action", "diffSave", "workspaceSave", "Symbol/menu/File", WorkspacePlace::Symbol, false}};
        auto *save = f.window->findChild<QAction *>("workspaceSave");
        QVERIFY(save);
        Inventory before;
        observe(before, *f.window, "symbol");
        QCOMPARE(workspace_problems(baseline, mapping, before), QStringList{});
        for (auto *owner : save->associatedObjects())
            if (auto *menu = qobject_cast<QMenu *>(owner))
                menu->removeAction(save);
        f.window->addAction(save);
        Inventory shortcut;
        observe(shortcut, *f.window, "symbol");
        QVERIFY(std::ranges::any_of(shortcut, [](const auto &row)
                                    { return row.name == "workspaceSave" && row.place == "shortcut"; }));
        QCOMPARE(workspace_problems(baseline, mapping, shortcut), QStringList{"unreachable: workspaceSave"});
    }
    void workspace_hidden_header_provider_is_not_observed()
    {
        testing::workspace::Fixture f;
        f.open();
        f.ready();
        QCOMPARE(f.window->size(), DiffWorkspace::Symbol);
        Inventory actual;
        observe(actual, *f.window, "project");
        const Inventory baseline{
            {"image", "context/imageDiffSymbolsColumns", "action", "imageDiffSymbolsColumn1", "State", {}, true}};
        const WorkspaceAction mapping[] = {{"image", "action", "imageDiffSymbolsColumn1", "imageDiffSymbolsColumn1",
                                            "Project/context/imageDiffSymbolsColumns", WorkspacePlace::Project, true}};
        QCOMPARE(workspace_problems(baseline, mapping, actual), QStringList{"unreachable: imageDiffSymbolsColumn1"});
    }
    void mapper_row_action_dispatches_its_captured_owner()
    {
        QTemporaryDir dir;
        testing::DiffFixture fixture(native_path(dir.path()), true);
        MainWindow mapper;
        mapper.show();
        mapper.open_project(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.activate_symbol("entry", Rva{0x1000});
        auto *view = mapper.findChild<QTableView *>("listingView");
        QTRY_VERIFY_WITH_TIMEOUT(view->model()->rowCount() > 0, 15000);
        select(*view);
        auto *dock = mapper.findChild<QDockWidget *>("referencesDock");
        dock->hide();
        bool found = false;
        Inventory actual;
        observe_provider(actual, *view, "mapper",
                         [&](QAction &action)
                         {
                             if (action.objectName() == "listingOwnerOutgoing_code")
                             {
                                 found = true;
                                 action.trigger();
                             }
                         });
        QCOMPARE(found, true);
        QCOMPARE(dock->isVisible(), true);
        QCOMPARE(mapper.findChild<QComboBox *>("referenceDirection")->currentText(), QString("Outgoing"));
    }
    void workspace_column_oracle_rejects_an_unwired_toggle()
    {
        QTableView view;
        QStandardItemModel model(1, 3);
        view.setObjectName("syntheticRows");
        view.setModel(&model);
        view.show();
        view.setCurrentIndex(model.index(0, 0));
        QAction unwired("Second column", &view);
        unwired.setObjectName("syntheticRowsColumn1");
        unwired.setCheckable(true);
        unwired.setChecked(true);
        WorkspaceActionAudit audit;
        audit.action(unwired, "project");
        QCOMPARE(view.isColumnHidden(1), false);
        QCOMPARE(audit.errors(), QStringList{"Column visibility did not change: project/action/syntheticRowsColumn1"});
    }
    void workspace_nested_window_header_is_not_attributed_to_its_parent()
    {
        QMainWindow host;
        host.setObjectName("syntheticHost");
        host.show();
        QMainWindow child(&host, Qt::Window);
        auto *view = new QTableView(&child);
        QStandardItemModel model(1, 2);
        view->setObjectName("syntheticChildRows");
        view->setModel(&model);
        configure_result_table(*view);
        add_column_menu(*view, 1, 1);
        child.setCentralWidget(view);
        child.show();
        Inventory actual;
        observe(actual, host, "project");
        QCOMPARE(std::count_if(actual.begin(), actual.end(),
                               [](const auto &row) { return row.name == "syntheticChildRowsColumn1"; }),
                 0);
    }
    void workspace_live_removal_and_duplicate_are_detected()
    {
        testing::workspace::Fixture f;
        f.open();
        f.ready();
        const Inventory baseline{{"diff", "menu/File", "action", "diffSave", "Save", "Ctrl+S", true}};
        const WorkspaceAction mapping[] = {
            {"diff", "action", "diffSave", "workspaceSave", "File", WorkspacePlace::Symbol, false}};
        Inventory before;
        observe(before, *f.window, "symbol");
        QVERIFY(workspace_problems(baseline, mapping, before).isEmpty());
        auto *save = f.window->findChild<QAction *>("workspaceSave");
        QVERIFY(save);
        for (auto *owner : save->associatedObjects())
            if (auto *widget = qobject_cast<QWidget *>(owner))
                widget->removeAction(save);
        Inventory removed;
        observe(removed, *f.window, "symbol");
        QCOMPARE(workspace_problems(baseline, mapping, removed), QStringList{"unreachable: workspaceSave"});
        f.window->addAction(save);
        QMenu *file_menu = nullptr;
        for (auto *action : f.window->menuBar()->actions())
            if (action->text() == "File")
                file_menu = action->menu();
        QVERIFY(file_menu);
        file_menu->addAction(save);
        save->setEnabled(true);
        QCOMPARE(save->shortcut(), QKeySequence::Save);
        auto *duplicate = new QAction("Duplicate", f.window.get());
        duplicate->setObjectName("testDuplicateSave");
        duplicate->setShortcut(save->shortcut());
        duplicate->setShortcutContext(Qt::WidgetWithChildrenShortcut);
        f.window->addAction(duplicate);
        f.window->findChild<QTableView *>("diffRows")->setFocus();
        Inventory doubled;
        observe(doubled, *f.window, "symbol");
        QCOMPARE(workspace_problems(baseline, mapping, doubled), QStringList{"duplicate shortcut: symbol/Ctrl+S"});
    }
    void workspace_hidden_page_shortcut_does_not_fire()
    {
        testing::workspace::Fixture f;
        f.open();
        f.ready();
        auto *action = f.window->findChild<QAction *>("diffShowBytes");
        QVERIFY(action);
        QVERIFY(!action->shortcut().isEmpty());
        QSignalSpy fired(action, &QAction::triggered);
        f.window->set_size(DiffWorkspace::Project);
        QTest::keySequence(f.window.get(), action->shortcut());
        QCOMPARE(fired.count(), 0);
        f.window->set_size(DiffWorkspace::Symbol);
        QTest::keySequence(f.window.get(), action->shortcut());
        QCOMPARE(fired.count(), 1);
    }
    void below_100_keys_are_free_in_the_workspace_and_the_mapper()
    {
        const QKeySequence down(Qt::CTRL | Qt::SHIFT | Qt::Key_Down), up(Qt::CTRL | Qt::SHIFT | Qt::Key_Up);
        const auto owners = [&](const Inventory& actual, const QKeySequence& key) {
            QStringList names;
            for (const auto& entry : actual)
                if (entry.kind == "action" && entry.shortcuts.split(';').contains(key.toString(QKeySequence::PortableText)))
                    names << entry.name;
            names.removeDuplicates();
            return names;
        };
        testing::workspace::Fixture f;
        f.open();
        f.ready();
        QCOMPARE(f.window->size(), DiffWorkspace::Symbol);
        auto* next = f.window->findChild<QAction*>("diffNextUnmatchedSymbol");
        auto* previous = f.window->findChild<QAction*>("diffPreviousUnmatchedSymbol");
        QVERIFY(next && previous);
        f.window->findChild<QTableView*>("diffRows")->setFocus();
        // The Symbol, Object and Project pages: one owner for each key, and no shortcut with two owners.
        for (const auto size : {DiffWorkspace::Symbol, DiffWorkspace::Object, DiffWorkspace::Project}) {
            f.window->set_size(size);
            Inventory actual;
            observe(actual, *f.window, "workspace");
            QStringList duplicates;
            for (const auto& problem : workspace_problems({}, {}, actual))
                if (problem.startsWith("duplicate shortcut:"))
                    duplicates << problem;
            QVERIFY2(duplicates.isEmpty(), qPrintable(duplicates.join('\n')));
            const auto down_owners = owners(actual, down), up_owners = owners(actual, up);
            QVERIFY2(down_owners.size() <= 1, qPrintable(down_owners.join(',')));
            QVERIFY2(up_owners.size() <= 1, qPrintable(up_owners.join(',')));
            if (size == DiffWorkspace::Symbol) {
                QCOMPARE(down_owners, QStringList{"diffNextUnmatchedSymbol"});
                QCOMPARE(up_owners, QStringList{"diffPreviousUnmatchedSymbol"});
            }
        }
        // The keys reach the actions on the Symbol page, so no other command takes them first.
        f.window->set_size(DiffWorkspace::Symbol);
        active();
        f.window->window()->activateWindow();
        QVERIFY(QTest::qWaitForWindowActive(f.window->window()));
        f.window->findChild<QTableView*>("diffRows")->setFocus();
        QTRY_VERIFY(next->isEnabled() && previous->isEnabled());
        QSignalSpy forward(next, &QAction::triggered), backward(previous, &QAction::triggered);
        QTest::keySequence(f.window.get(), down);
        QTest::keySequence(f.window.get(), up);
        QCOMPARE(forward.count(), 1);
        QCOMPARE(backward.count(), 1);
        // The mapper has no command on either key, in a menu or anywhere else.
        QTemporaryDir dir;
        testing::DiffFixture fixture(native_path(dir.path()), true);
        MainWindow mapper;
        mapper.show();
        mapper.open_project(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        QVERIFY(!mapper.comparison_workspace());
        for (auto* action : mapper.findChildren<QAction*>())
            if (action->shortcuts().contains(down) || action->shortcuts().contains(up))
                QFAIL(qPrintable("The mapper uses a below 100% key: " + action->objectName() + ' ' + action->text()));
        Inventory mapped;
        observe(mapped, mapper, "mapper");
        QVERIFY(!mapped.isEmpty());
        QCOMPARE(owners(mapped, down), QStringList{});
        QCOMPARE(owners(mapped, up), QStringList{});
        QStringList duplicates;
        for (const auto& problem : workspace_problems({}, {}, mapped))
            if (problem.startsWith("duplicate shortcut:"))
                duplicates << problem;
        QVERIFY2(duplicates.isEmpty(), qPrintable(duplicates.join('\n')));
    }
    void workspace_missing_on_demand_control_is_an_error()
    {
        const Inventory baseline{{"diff", "context/diffRows", "action", "diffCopyRow", "Copy row", {}, true, true}};
        const WorkspaceAction mapping[] = {
            {"diff", "action", "diffCopyRow", "diffCopyRow", "Symbol/context/diffRows", WorkspacePlace::Symbol, true}};
        const auto errors = workspace_problems(baseline, mapping, {});
        QCOMPARE(errors, QStringList{"unreachable: diffCopyRow"});
    }
    void workspace_symbol_action_map() { verify_workspace_inventory(AuditPart::Symbol, false); }
    void workspace_project_action_map() { verify_workspace_inventory(AuditPart::Project, false); }
    void workspace_linked_action_map() { verify_workspace_inventory(AuditPart::Linked, false); }
    void workspace_other_action_map() { verify_workspace_inventory(AuditPart::Other, false); }
    void workspace_symbol_action_effects() { verify_workspace_inventory(AuditPart::Symbol, true); }
    void workspace_symbol_control_effects() { verify_workspace_inventory(AuditPart::SymbolControls, true); }
    void workspace_project_action_effects() { verify_workspace_inventory(AuditPart::Project, true); }
    void workspace_linked_action_effects() { verify_workspace_inventory(AuditPart::Linked, true); }
    void workspace_linked_control_effects() { verify_workspace_inventory(AuditPart::LinkedControls, true); }
    void workspace_other_action_effects() { verify_workspace_inventory(AuditPart::Other, true); }
    void workspace_enabled_baseline_requires_a_triggered_effect()
    {
        WorkspaceActionAudit audit;
        QAction action("Synthetic action");
        action.setObjectName("syntheticAction");
        action.setToolTip("Choose a synthetic row to use this action.");
        action.setEnabled(false);
        QSignalSpy fired(&action, &QAction::triggered);
        audit.require_effect("symbol", action.objectName());
        audit.action(action, "symbol");
        QCOMPARE(fired.count(), 0);
        QVERIFY(!audit.contains("symbol", action.objectName()));
        QVERIFY(!audit.has_effect("symbol", action.objectName()));
    }
    void workspace_action_parts_cover_each_baseline_line_once()
    {
        QFile file(DIFFZILLA_COMPARE_BASELINE);
        QVERIFY(file.open(QIODevice::ReadOnly));
        const auto baseline = parse(QString::fromUtf8(file.readAll()));
        // The three Review entries merge into one on each of the three surfaces.
        QCOMPARE(baseline.size(), 590);
        Inventory combined;
        for (const auto part : {AuditPart::Symbol, AuditPart::SymbolControls, AuditPart::Project,
                                AuditPart::Linked, AuditPart::LinkedControls, AuditPart::Other})
        {
            const auto rows = audit_part(baseline, part);
            QVERIFY(!rows.isEmpty());
            combined += rows;
        }
        QCOMPARE(serialize(combined), serialize(baseline));
    }
    void workspace_auditor_rejects_unwired_fields_and_choices()
    {
        QWidget host;host.show();
        QComboBox combo(&host);combo.setObjectName("testUnwiredChoice");combo.addItems({"First","Second"});combo.show();
        QLineEdit field(&host);field.setObjectName("testUnwiredField");field.show();
        WorkspaceActionAudit audit;
        Entry entry;entry.surface="symbol";entry.kind="combo";entry.name=combo.objectName();entry.control=&combo;
        audit.control(entry);
        entry.kind="field";entry.name=field.objectName();entry.control=&field;audit.control(entry);
        QCOMPARE(audit.errors(),QStringList({"No observable effect: symbol/combo/testUnwiredChoice","No observable effect: symbol/field/testUnwiredField"}));
    }
    void workspace_auditor_rejects_an_unrelated_state_change()
    {
        testing::workspace::Fixture f;f.open();f.ready();
        QLabel unrelated("before",f.window.get());unrelated.setObjectName("unrelatedAuditLabel");
        QAction wrong("Tree",f.window.get());wrong.setObjectName("workspaceTreeAction");
        connect(&wrong,&QAction::triggered,&unrelated,[&]{unrelated.setText("after");});
        WorkspaceActionAudit audit;audit.action(wrong,"symbol");
        QCOMPARE(audit.errors(),QStringList{"No expected effect: symbol/action/workspaceTreeAction"});
    }
    void workspace_auditor_rejects_an_unwired_live_action()
    {
        testing::workspace::Fixture f;
        f.open();
        f.ready();
        WorkspaceActionAudit audit;
        QAction inert("Inert", f.window.get());
        inert.setObjectName("testUnwiredAction");
        f.window->addAction(&inert);
        audit.action(inert, "symbol");
        QCOMPARE(audit.errors(), QStringList{"No observable effect: symbol/action/testUnwiredAction"});
    }
    void workspace_auditor_rejects_hidden_interactive_controls()
    {
        QWidget host;
        host.show();
        QComboBox hidden(&host);
        hidden.setObjectName("testHiddenChoice");
        hidden.addItems({"First", "Second"});
        hidden.hide();
        Entry entry;
        entry.surface = "symbol";
        entry.kind = "combo";
        entry.name = hidden.objectName();
        entry.control = &hidden;
        WorkspaceActionAudit hidden_audit;
        hidden_audit.control(entry);
        QCOMPARE(hidden_audit.errors(), QStringList{"Control is hidden: symbol/combo/testHiddenChoice"});
    }
    void workspace_auditor_rejects_disabled_controls_without_a_reason()
    {
        QWidget host;
        host.show();
        QComboBox disabled(&host);
        disabled.setObjectName("testDisabledChoice");
        disabled.addItems({"First", "Second"});
        disabled.setEnabled(false);
        disabled.show();
        Entry entry;
        entry.surface = "symbol";
        entry.kind = "combo";
        entry.name = disabled.objectName();
        entry.control = &disabled;
        WorkspaceActionAudit audit;
        audit.control(entry);
        QCOMPARE(audit.errors(), QStringList{"No disabled reason: symbol/combo/testDisabledChoice"});
    }

  private:
    enum class AuditPart { Symbol, SymbolControls, Project, Linked, LinkedControls, Other };

    static void audit_shared_row_menu(Inventory& inventory, QWidget& page, const QString& surface,
                                      WorkspaceActionAudit* audit = nullptr)
    {
        auto* view = page.findChild<FunctionDiffView*>();
        QVERIFY(view);
        auto* rows = view->findChild<QTableView*>(surface == "linked" ? "linkedDiffRows" : "originalPairRows");
        QVERIFY(rows);
        const auto retained = testing::compare::WorkerProbe::symbol_frame(*view);
        const auto restore = qScopeGuard([&] { view->install(retained, false); });
        auto result = std::make_shared<diff::Result>();
        diff::Row jump, land, data;
        jump.target = diff::Line{0, 5, {{"jz", diff::TokenKind::Mnemonic}}};
        jump.target->branch_row = 1;
        jump.base = jump.target;
        land.target = land.base = diff::Line{5, 1, {{"ret", diff::TokenKind::Mnemonic}}};
        data.target = diff::Line{6, 4, {{"dd", diff::TokenKind::Mnemonic}}};
        data.target->kind = diff::Line::Kind::Data;
        data.base = data.target;
        result->rows = {jump, land, data};
        result->row_count = result->rows.size();
        auto input = std::make_shared<diff::SymbolInput>();
        input->name = "Entry";
        input->native_symbol = "entry";
        input->bytes.resize(10);
        input->size = input->bytes.size();
        diff::Reference reference;
        reference.offset = 6;
        reference.target_name = "Destination";
        reference.target_address = 0x401234;
        input->references.push_back(reference);
        FunctionDiffFrame frame;
        frame.result = result;
        frame.original = frame.yours = input;
        view->install(frame, false);
        rows->setCurrentIndex(rows->model()->index(0, 0));
        view->follow_branch();
        rows->setCurrentIndex(rows->model()->index(0, 0));
        const auto visit = [&](QAction& action) {
            if (!audit) return;
            const auto name = action.objectName();
            const auto key = surface + "/action/" + name;
            if (name.endsWith("BranchBack")) {
                rows->setCurrentIndex(rows->model()->index(1, 0));
                audit->expect_effect(key, "Returned to the branch", [rows] { return rows->currentIndex().row() == 0; });
            } else if (name.endsWith("FollowBranch")) {
                audit->expect_effect(key, "Selected the branch destination", [rows] { return rows->currentIndex().row() == 1; });
            } else if (name.endsWith("ShowBytes")) {
                const auto* model = dynamic_cast<const DiffModel*>(rows->model());
                QVERIFY(model);
                const auto before = model->show_bytes;
                audit->expect_effect(key, "Toggled the raw bytes", [model, before] { return model->show_bytes != before; });
            } else {
                rows->setCurrentIndex(rows->model()->index(name.contains("CopyField") ? 2 : 0, 0));
                audit->expect_effect(key, "Copied the selected comparison details", [name] {
                    const auto copied = QApplication::clipboard()->text();
                    if (name.endsWith("CopyFieldAddress")) return copied == "0x401234";
                    if (name.endsWith("CopyFieldName")) return copied == "Destination";
                    if (name.endsWith("CopyId")) return copied == "entry\nentry";
                    if (name.endsWith("CopyUnified")) return copied.contains("--- ") && copied.contains("+++ ");
                    if (name.endsWith("CopyBytes")) return copied == "00 00 00 00 00";
                    if (name.endsWith("CopyAddress")) return copied == "0x0";
                    return copied.contains("jz");
                });
            }
            audit->action(action, surface);
        };
        observe_provider(inventory, *rows, surface, visit);
        rows->setCurrentIndex(rows->model()->index(2, 0));
        observe_provider(inventory, *rows, surface, visit);
    }

    static bool symbol_part(AuditPart part)
    {
        return part == AuditPart::Symbol || part == AuditPart::SymbolControls;
    }

    static bool linked_part(AuditPart part)
    {
        return part == AuditPart::Linked || part == AuditPart::LinkedControls;
    }

    static AuditPart action_part(WorkspacePlace place)
    {
        switch (place)
        {
        case WorkspacePlace::Object:
        case WorkspacePlace::Symbol: return AuditPart::Symbol;
        case WorkspacePlace::Project: return AuditPart::Project;
        case WorkspacePlace::LinkedExe: return AuditPart::Linked;
        case WorkspacePlace::Mapper:
        case WorkspacePlace::OriginalPair:
        case WorkspacePlace::Dialog: return AuditPart::Other;
        }
        throw std::logic_error("Unknown workspace action size");
    }

    static Inventory audit_part(const Inventory &baseline, AuditPart part)
    {
        Inventory result;
        for (const auto &entry : baseline)
        {
            const auto map = std::ranges::find_if(workspace_actions, [&](const auto &row) {
                return entry.surface == QLatin1String(row.surface) &&
                       entry.kind == QLatin1String(row.kind) && entry.name == QLatin1String(row.name);
            });
            if (map == std::end(workspace_actions))
                continue;
            auto destination_part = action_part(map->size);
            if (destination_part == AuditPart::Symbol && entry.kind != "action" && entry.kind != "menu")
                destination_part = AuditPart::SymbolControls;
            if (destination_part == AuditPart::Linked && entry.kind != "action" && entry.kind != "menu")
                destination_part = AuditPart::LinkedControls;
            if (destination_part == part)
                result.push_back(entry);
        }
        return result;
    }

    static QStringList moved_control_contracts(const Inventory& baseline, const Inventory& actual)
    {
        // PLAN-C action tables A, B and C, identified by the old control name.
        const QMap<QString, QString> planned_labels{
            {"diffPairDefinition", "Pair with…"},                 // A: Pair with a mapped symbol
            {"diffBannerOutput", "Build panel…"},               // A: Unit › Build panel
            {"diffBannerReplicated", "Review replicated group…"}, // A: Review replicated group
            {"diffUnitOrder", "Sort: as in the original;Sort: by match;Sort: by name;"}, // A: Units list
            {"diffSidebarTabs", ""},                            // A: Sidebar tabs → object list and tree filter
            {"diffObjectMenu", "Build"},                        // A: Unit commands move to Build
            {"diffMoveFocusBetweenSymbolsAndRowsAction", "Move focus between tree and rows"}, // A: F6 cycles tree, page list, rows
            {"diffSidebarAction", "Object tree"},               // A: View › Sidebar
            {"imageDiffFindAction", "Find symbol"},              // B: View › Find Ctrl+F → tree filter
            {"linkedDiffFindSymbolAction", "Find in linked symbols"}, // C: Browser search separate from the workspace shortcut
            {"linkedSymbolsShowOriginal", "Show in mapper"},     // C: Symbol browser, existing context action
        };
        QStringList errors;
        for (const auto& entry : baseline) {
            if (entry.surface != "diff" && entry.surface != "image" && entry.surface != "linked")
                continue;
            const auto mapping = std::ranges::find_if(workspace_actions, [&](const WorkspaceAction& row) {
                return entry.surface == row.surface && entry.kind == row.kind && entry.name == row.name;
            });
            if (mapping == std::end(workspace_actions)) {
                errors << "No workspace destination: " + entry.key();
                continue;
            }
            const auto destination = QString::fromLatin1(mapping->destination);
            const auto label = planned_labels.value(entry.name, entry.text);
            auto shortcuts = entry.shortcuts;
            if (destination == "workspaceRefresh") // A, B, C: merged Refresh on F5
                shortcuts = "F5";
            if (entry.name == "diffBannerOptions") // A: Compare › Options merged with banner shortcut
                shortcuts = "Ctrl+,";
            const auto same_page = [&](const Entry& live) {
                switch (mapping->size) {
                case WorkspacePlace::Project: return live.surface == "project" || live.surface == "image";
                case WorkspacePlace::Symbol: return live.surface == "symbol" || live.surface == "diff";
                case WorkspacePlace::Object: return live.surface == "object" || live.surface == "diff";
                case WorkspacePlace::LinkedExe: return live.surface == "linked";
                case WorkspacePlace::Mapper: return live.surface == "mapper";
                case WorkspacePlace::OriginalPair: return live.surface == "original-pair";
                case WorkspacePlace::Dialog: return live.surface == "apply-names-dialog";
                }
                return false;
            };
            const auto matches = [&](const Entry& live) {
                return same_page(live) && live.name == destination;
            };
            const auto equivalent_label = [&](QString live) {
                if (live == label)
                    return true;
                if (entry.name == "diffShowInMapper")
                    return live == "Show instruction in mapper" || live == "Show original bytes in mapper";
                if (entry.name == "diffApplyNames") // A: Mapping › Apply N names to the mapping
                    return QRegularExpression("^Apply (1 name|[0-9]+ names) to the mapping…$").match(live).hasMatch();
                if (entry.name == "diffApplyNamesRow") // A: Apply name, with the selected operand
                    return live.startsWith(label + ": ");
                if (entry.name == "imageDiffTabs") { // B: Project surfaces with result counts
                    live.remove(QRegularExpression(R"( \(([0-9]+|not counted|–)\))"));
                    return live == "Summary;Objects;Not in any object;No pair;All symbols;Coverage;";
                }
                return false;
            };
            const auto equivalent_shortcut = [&](const Entry& live) {
                if (entry.name == "linkedDiffFindSymbolAction")
                    return live.shortcuts.isEmpty() && std::ranges::any_of(actual, [&](const Entry& shortcut) {
                        return same_page(shortcut) && shortcut.name == "workspaceFind" && shortcut.place == "menu/View" &&
                               shortcut.shortcuts == shortcuts && shortcut.shortcut_active;
                    });
                if (live.shortcuts == shortcuts)
                    return true;
                if ((entry.name == "diffShowInMapper" || entry.name == "linkedDiffShowOriginal" ||
                     entry.name == "diffBuildNow" || entry.name == "diffBuildEverything") &&
                    live.shortcuts.isEmpty()) // A and C: scoped through the workspace shortcut
                    return std::ranges::any_of(actual, [&](const Entry& shortcut) {
                        const auto* workspace = entry.name == "diffBuildNow"          ? "workspaceBuildNow"
                                                : entry.name == "diffBuildEverything" ? "workspaceBuildEverything"
                                                                                      : "workspaceShowMapperAction";
                        return same_page(shortcut) && shortcut.name == workspace && shortcut.shortcuts == shortcuts;
                    });
                return false;
            };
            if (std::ranges::any_of(actual, [&](const Entry& live) {
                    return matches(live) && equivalent_label(live.text) && equivalent_shortcut(live) &&
                           live.enabled == entry.enabled;
                }))
                continue;
            QSet<QString> observed;
            for (const auto& live : actual)
                if (matches(live))
                    observed.insert(QString("%1 [%2], enabled=%3").arg(live.text, live.shortcuts).arg(live.enabled));
            auto states = observed.values();
            states.sort();
            errors << QString("%1 -> %2 expected %3 [%4], enabled=%5; found %6")
                      .arg(entry.key(), destination, entry.text, entry.shortcuts)
                      .arg(entry.enabled).arg(states.join("; "));
        }
        return errors;
    }

    void verify_workspace_inventory(AuditPart part, bool exercise)
    {
#ifndef HAS_WORKSPACE_MAP
        QFAIL("The workspace action map is missing");
#else
        try
        {
            QFile file(DIFFZILLA_COMPARE_BASELINE);
            QVERIFY(file.open(QIODevice::ReadOnly));
            const auto full_baseline = parse(QString::fromUtf8(file.readAll()));
            auto baseline = audit_part(full_baseline, part);
            if (!exercise && part == AuditPart::Symbol)
                baseline += audit_part(full_baseline, AuditPart::SymbolControls);
            if (!exercise && part == AuditPart::Linked)
                baseline += audit_part(full_baseline, AuditPart::LinkedControls);
            QVERIFY(!baseline.isEmpty());
            QTemporaryDir fixture_receipts;
            struct EffectFixture { const char* suite; QStringList cases; };
            std::vector<EffectFixture> effect_fixtures;
            std::vector<std::unique_ptr<QProcess>> fixture_processes;
            if (exercise) {
                QVERIFY(fixture_receipts.isValid());
                if (symbol_part(part)) {
                    effect_fixtures.push_back({"gui_archive", {"duplicate_refresh_requires_choice"}});
                    effect_fixtures.push_back({"gui_pdb", {"find_pdb_uses_the_named_file_beside_the_object"}});
                    effect_fixtures.push_back({"gui_workspace", {"symbol_page_opens_the_source_and_shows_a_failed_builds_first_error"}});
                    if (part == AuditPart::Symbol) {
                        effect_fixtures.push_back({"gui_diff", {"data_presentations",
                            "weak_repair_is_reviewed_atomic_and_saved_explicitly",
                            "restore_relocation_has_its_name_and_restores_a_strike_out"}});
                        effect_fixtures.push_back({"gui_workspace_revision", {"symbol_page_add_to_module_opens_the_one_symbol_review"}});
                    } else {
                        effect_fixtures.push_back({"gui_image_diff", {"row_typed_symbol_retains_pdb_and_allocation_scope"}});
                        effect_fixtures.push_back({"gui_action_inventory", {"conditional_build_controls_are_reachable"}});
                    }
                } else if (part == AuditPart::Project) {
                    effect_fixtures.push_back({"gui_image_diff", {"locate_name_and_pair_are_reviewed_by_exact_id_and_share_undo",
                        "ownership_review_moves_the_complete_allocation_with_one_undo",
                        "partial_ownership_reviews_original_boundaries_and_all_expression_changes",
                        "unmapped_discovery_uses_original_extent_and_one_draft_group",
                        "add_to_module_from_all_symbols_preserves_the_original_identity",
                        "locate_candidates_remain_advisory_and_tied", "focus_and_global_build_barrier_defer_input_reads"}});
                } else if (linked_part(part)) {
                    effect_fixtures.push_back({"gui_linked_diff", {"todo_lists_causes_and_opens_the_place",
                        "symbol_browser_selects_exact_bindings_without_output_reads_or_saved_pairs",
                        "large_rule_confirmation_and_modal_teardown", "cancel_action_stops_a_running_linked_capture"}});
                } else if (part == AuditPart::Other) {
                    effect_fixtures.push_back({"gui_presentation", {"defining_with_no_module_asks_for_one_first",
                        "owned_unverified_code_does_not_offer_unassigned_actions"}});
                }
                for (const auto& fixture : effect_fixtures) {
                    const auto file_prefix = fixture_receipts.filePath(QString::fromLatin1(fixture.suite));
                    auto& process = *fixture_processes.emplace_back(std::make_unique<QProcess>());
                    auto environment = QProcessEnvironment::systemEnvironment();
                    environment.insert("DIFFZILLA_ACTION_EFFECT_PROBE", file_prefix + ".tsv");
                    environment.remove("DIFFZILLA_ACTION_PROBE");
                    process.setProcessEnvironment(environment);
                    process.setProcessChannelMode(QProcess::MergedChannels);
                    process.start(QDir(QCoreApplication::applicationDirPath()).filePath(
                                      QString("diffzilla_%1_tests.exe").arg(fixture.suite)), fixture.cases);
                    QVERIFY(process.waitForStarted());
                }
            }
            MainWindow mapper;
            testing::workspace::Fixture f(false, false, true);
            f.window.reset();
            mapper.open_project(path_text(f.data.root), path_text(f.data.image_path));
            QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
            f.context = mapper.project_context();
            mapper.findChild<QAction *>("showImageDiffAction")->trigger();
            f.window.reset(mapper.comparison_workspace());
            QVERIFY(f.window);
            f.window->setAttribute(Qt::WA_DeleteOnClose, false);
            f.window->show();
            active();
            f.ready();
            DiffMask audit_mask;
            audit_mask.id = "audit-mask";
            audit_mask.image_sha256 = f.data.project.image.sha256;
            audit_mask.unit = "unit";
            audit_mask.symbol = "entry";
            audit_mask.offset = 1;
            audit_mask.size = 1;
            audit_mask.note = "Synthetic audit mask";
            f.context->session().update_diff_configuration(
                with_diff_mask(f.context->session().info().diff_configuration, audit_mask),
                f.context->session().info().generation);
            f.ready();
            f.write("Entry", "_ChangedData");
            f.refresh();
            f.open();
            f.ready();
            Inventory actual;
            WorkspaceActionAudit audit;
            if (exercise && (symbol_part(part) || linked_part(part))) {
                audit.request_receipt("apply-names-dialog", "applyNamesRows");
                audit.request_receipt("apply-names-dialog", "applyNamesApply");
                for (const auto& entry : baseline)
                    for (const auto& row : workspace_actions)
                        if (entry.surface == row.surface && entry.kind == row.kind && entry.name == row.name)
                            audit.request_receipt(row.size == WorkspacePlace::Object ? "object" :
                                                  row.size == WorkspacePlace::LinkedExe ? "linked" : "symbol",
                                                  QLatin1String(row.destination));
            }
            audit.allow_dialogs(true);
            detail::path_probe_observer = +[](const std::filesystem::path &path)
            {
                if (network_path(path_text(path))) {
                    ++audit_network_probes;
                    throw ValidationError("Synthetic network probe stopped");
                }
            };
            const auto network_probe_guard = qScopeGuard([] { detail::path_probe_observer = nullptr; });
            std::optional<testing::workspace::Fixture> network_fixture;
            const auto network_state = [&](testing::workspace::Fixture &fixture, DiffWorkspace::Size size,
                                           const QString &surface, const QString &name)
            {
                const auto local = fixture.data.root / ".local";
                std::filesystem::create_directories(local);
                {
                    std::ofstream out(local / "diff.toml");
                    out << "schema_version=1\n";
                    if (size == DiffWorkspace::LinkedExe)
                        out << "[linked]\nimage_path='//synthetic/share/linked.exe'\n";
                    else
                        out << "objects_folder='//synthetic/share/project-objects'\n";
                }
                const QPointer<ProjectPage> old_page = fixture.window->project_page();
                fixture.context->session().reload();
                testing::workspace::wait([&] { return !old_page && !fixture.context->session().busy(); },
                                         "Network pages did not reset");
                fixture.window->set_size(size);
                const auto reason = QString("Conditional network control %1 is hidden.").arg(name).toStdString();
                testing::workspace::wait([&] { return fixture.window->findChild<QPushButton *>(name)->isVisible(); },
                                         reason.c_str());
                Inventory observed;
                auto *button = fixture.window->findChild<QPushButton *>(name);
                observe(observed, *button->parentWidget(), surface);
                for (const auto &entry : observed)
                    if (entry.name == name)
                    {
                        actual.push_back(entry);
                        if (exercise)
                        {
                            audit.allow_dialogs(false);
                            audit.set_scope(fixture.window.get());
                            const auto before = audit_network_probes.load();
                            audit.expect_effect(surface + "/button/" + name,
                                "Saved consent and attempted to read the selected network input",
                                [&fixture, before] {
                                    const auto& info = fixture.context->session().info();
                                    return blocked_network_paths(info.diff_configuration, info.root).isEmpty() &&
                                           audit_network_probes.load() > before;
                                });
                            audit.control(entry);
                            audit.allow_dialogs(true);
                        }
                    }
            };
            WorkspaceActionAudit::trace("phase: network_state");
            if (part == AuditPart::Project)
                network_state(network_fixture.emplace(false, false, true), DiffWorkspace::Project,
                              "project", "imageDiffUseNetworkPath");
            else if (linked_part(part))
                network_state(network_fixture.emplace(false, false, true), DiffWorkspace::LinkedExe,
                              "linked", "linkedDiffUseNetworkPath");
            // With a build command the Symbol page shows the command line, with its copy actions on.
            bool dock_was_shown = false;
            const auto set_build_command = [&](bool on)
            {
                auto *dock = f.window->findChild<QDockWidget *>("diffBuildDock");
                QVERIFY(dock);
                if (on && !dock->isVisible())
                {
                    dock_was_shown = false;
                    dock->show();
                }
                else if (on)
                    dock_was_shown = true;
                else
                    dock->setVisible(dock_was_shown);
                auto &session = f.context->session();
                const auto before = session.info().generation;
                session.update_diff_configuration(
                    with_diff_setting(session.info().diff_configuration, {"build", "object_command"},
                                      on ? DiffSettingValue{std::string("echo audit-line")} : DiffSettingValue{},
                                      DiffSettingsFile::ThisMachine),
                    before);
                QTRY_VERIFY_WITH_TIMEOUT(!session.busy(), 15000);
                auto *line = f.window->findChild<QLabel *>("diffBuildLine");
                QVERIFY(line);
                if (on)
                    QTRY_VERIFY_WITH_TIMEOUT(line->isVisible() && line->text().startsWith("echo audit-line"), 15000);
                else
                    QTRY_VERIFY_WITH_TIMEOUT(!line->isVisible(), 15000);
                f.ready();
                QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*f.window->findChild<SymbolPage *>()), 15000);
            };
            const std::function<void(QAction &)> header_visit =
                exercise ? std::function<void(QAction &)>(
                               [&](QAction &action)
                               {
                                   audit.action(action, action.objectName().startsWith("image")    ? "project"
                                                        : action.objectName().startsWith("linked") ? "linked"
                                                                                                   : "symbol");
                               })
                         : std::function<void(QAction &)>{};
            const auto collect_provider = [&](QWidget &provider, const QString &surface)
            {
                if (auto *view = qobject_cast<QAbstractItemView *>(&provider); view && !view->currentIndex().isValid())
                    select(*view);
                observe_provider(actual, provider, surface);
            };
            // Open source file and the build error's Open button would start the program Windows has for .cpp files.
            const auto source_opener = set_source_opener([](const QUrl &) { return true; });
            const auto restore_source_opener = qScopeGuard([&] { set_source_opener(source_opener); });
            QObject run_panel_observer;
            QComboBox* data_mode = nullptr;
            OriginalPairWindow* pair = nullptr;
            if (!exercise || !linked_part(part)) {
                WorkspaceActionAudit::trace("phase: f.window->set_size");
                f.window->set_size(DiffWorkspace::Symbol);
                testing::compare::WorkerProbe::empty_type_pdb_override(*f.window->findChild<SymbolPage *>());
                observe_pages(actual, *f.window, "symbol");
                f.open();
                f.ready();
                // The command line shows only when a build command is set. Set one for the length of a look.
                if (symbol_part(part)) {
                    set_build_command(true);
                    observe_pages(actual, *f.window, "symbol");
                    set_build_command(false);
                }
                connect(f.window->project_page(), &ProjectPage::inputCompared, &run_panel_observer,
                        [&]
                        {
                            // Capture the run panel's state without opening context menus
                            // from the input-delivery callback.
                            auto* panel = f.window->findChild<QWidget*>("imageDiffRunPanel");
                            if (panel)
                                actual.push_back({"project", "control", "panel", panel->objectName(), {}, {},
                                                  panel->isEnabled(), probe_visible(panel), false, panel});
                        });
                for (const auto size : {DiffWorkspace::Project, DiffWorkspace::Object, DiffWorkspace::Symbol})
                {
                    f.window->set_size(size);
                    const auto surface = size == DiffWorkspace::Project  ? "project"
                                         : size == DiffWorkspace::Object ? "object"
                                                                         : "symbol";
                    observe_pages(actual, *f.window, surface, header_visit);
                    if (size == DiffWorkspace::Symbol)
                    {
                        auto *rows = f.window->findChild<QTableView *>("diffRows");
                        QTRY_VERIFY_WITH_TIMEOUT(rows->model()->rowCount() > 0, 15000);
                        collect_provider(*rows, surface);
                    }
                    if (size == DiffWorkspace::Symbol)
                    {
                        auto *tree = f.window->findChild<QTreeView *>("workspaceTree");
                        f.window->findChild<QAction *>("workspaceTreeAction")->setChecked(true);
                        tree->setCurrentIndex(
                            static_cast<ObjectTreeFilter *>(tree->model())->mapFromSource(f.tree().find("one/item.obj")));
                        collect_provider(*tree, surface);
                        observe(actual, *f.window, surface);
                    }
                    if (size == DiffWorkspace::Object)
                    {
                        auto *rows = f.window->findChild<QTreeView *>("workspaceObjectRows");
                        rows->setCurrentIndex(rows->model()->index(0, 0, rows->model()->index(0, 0)));
                        collect_provider(*rows, surface);
                    }
                    if (size == DiffWorkspace::Project)
                    {
                        for (const auto [tab, name] : {std::pair{DiffWorkspace::AllSymbolsTab, "imageDiffSymbols"}, std::pair{DiffWorkspace::CoverageTab, "imageDiffRanges"}})
                        {
                            f.window->findChild<QTabBar *>("workspaceProjectTabs")->setCurrentIndex(tab);
                            observe_pages(actual, *f.window, surface, header_visit);
                            collect_provider(*f.window->findChild<QTableView *>(name), surface);
                        }
                    }
                }
                f.window->set_size(DiffWorkspace::Symbol);
                auto *apply = f.window->findChild<QAction *>("diffApplyNames");
                QTRY_VERIFY_WITH_TIMEOUT(apply->isEnabled(), 15000);
                bool names = false;
                QTimer::singleShot(0,
                                   [&]
                                   {
                                       if (auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget()))
                                       {
                                           observe(actual, *dialog, "apply-names-dialog");
                                           if (exercise)
                                           {
                                               audit.set_scope(dialog);
                                               auto *rows = dialog->findChild<QTableWidget *>("applyNamesRows");
                                               QVERIFY(rows);
                                               for (int row = 0; row < rows->rowCount(); ++row)
                                                   if (rows->item(row, 0)->flags() & Qt::ItemIsEnabled)
                                                       rows->item(row, 0)->setCheckState(Qt::Checked);
                                               Inventory dialog_controls;
                                               observe(dialog_controls, *dialog, "apply-names-dialog");
                                               for (const auto &control : dialog_controls)
                                                   if (control.name == "applyNamesRows") audit.control(control);
                                               QCOMPARE(dialog->result(), int(QDialog::Rejected));
                                               audit.expect_effect("apply-names-dialog/button/applyNamesApply", "Apply names accepts exactly the reviewed dialog", [dialog]{return dialog->result()==QDialog::Accepted;});
                                               for (const auto &control : dialog_controls)
                                                   if (control.name == "applyNamesApply") audit.control(control);
                                           }
                                           names = true;
                                           if (dialog->isVisible())
                                               dialog->reject();
                                       }
                                   });
                apply->trigger();
                QVERIFY(names);
                f.ready();
                if (exercise && symbol_part(part)) {
                    const auto committed_name = [&] {
                        const auto symbols = f.window->frame()->capture.revision.symbols();
                        const auto symbol = std::ranges::find(symbols, StableId("external"), &ProjectSymbol::id);
                        return symbol != symbols.end() && symbol->name == "_ChangedData";
                    };
                    QVERIFY(committed_name());
                    audit.accept_fixture_effect("symbol/action/diffApplyNames",
                                                "Applied the reviewed name _ChangedData to external.");
                    mapper.session().undo();
                    f.ready();
                    for (const auto* name : {"diffApplyNamesRow", "diffApplyNameFix", "diffCopyMappingName"}) {
                        f.open("Entry");
                        auto* page = f.window->symbol_page();
                        QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page), 15000);
                        auto* lines = page->findChild<QTableView*>("diffRows");
                        lines->setCurrentIndex(lines->model()->index(0, 0));
                        auto* action = page->findChild<QAction*>(name);
                        auto* button = page->findChild<QPushButton*>(name);
                        QVERIFY((action && action->isEnabled()) || (button && button->isEnabled()));
                        if (QStringView(u"diffCopyMappingName") == QString::fromLatin1(name)) {
                            QApplication::clipboard()->clear();
                            action->trigger();
                            QCOMPARE(QApplication::clipboard()->text(), QString("_External"));
                            audit.accept_fixture_effect("symbol/action/diffCopyMappingName", "Copied the selected mapping name _External.");
                            continue;
                        }
                        bool reviewed = false;
                        QTimer::singleShot(0, [&] {
                            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
                            if (!dialog)
                                return;
                            auto* commit = dialog->findChild<QPushButton*>("applyNamesApply");
                            if (commit && commit->isEnabled()) {
                                reviewed = true;
                                commit->click();
                            } else
                                dialog->reject();
                        });
                        if (action)
                            action->trigger();
                        else
                            button->click();
                        QVERIFY(reviewed);
                        f.ready();
                        QVERIFY(committed_name());
                        audit.accept_fixture_effect(QString("symbol/%1/%2").arg(action ? "action" : "button", name),
                                                    "Applied the selected row's reviewed name _ChangedData to external.");
                        mapper.session().undo();
                        f.ready();
                    }
                }
                audit.set_scope(f.window.get());
                WorkspaceActionAudit::trace("phase: f.open");
                {auto bytes=read_binary(f.data.object_path);const auto raw=[&](std::size_t at){std::uint32_t value=0;for(unsigned n=0;n<4;++n)value|=std::uint32_t(std::to_integer<unsigned char>(bytes.at(at+n)))<<(8*n);return value;};
                 bytes.at(raw(40)+5)=std::byte{0x90};bytes.at(raw(80))^=std::byte{1};testing::PdbDiffFixture::write(f.data.object_path,bytes);}
                f.refresh();
                f.open("_ChangedData");
                f.ready();
                data_mode = f.window->findChild<QComboBox *>("diffDataMode");
                QVERIFY(data_mode && data_mode->isEnabled());
                for (const auto mode : {0, 1, 2, 3})
                {
                    data_mode->setCurrentIndex(mode);
                    QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*f.window->findChild<SymbolPage *>()),
                                             15000);
                    observe_pages(actual, *f.window, "symbol", header_visit);
                }
                auto *source = f.window->findChild<QComboBox *>("diffTargetSource");
                source->setCurrentIndex(2);
                observe_pages(actual, *f.window, "symbol", header_visit);
                source->setCurrentIndex(0);
                f.open();
                f.ready();
                f.window->set_size(DiffWorkspace::Project);
                f.window->findChild<QAction *>("imageDiffRefreshAction")->trigger();
                f.ready();
                f.window->set_size(DiffWorkspace::Project);
                auto *locate = f.window->findChild<QCheckBox *>("imageDiffLocate");
                QVERIFY(locate);
                locate->setChecked(true);
                f.ready();
                observe_pages(actual, *f.window, "project", header_visit);
                f.window->set_size(DiffWorkspace::Symbol);
                BuildDiagnosticPane *diagnostics = nullptr;
                for (auto *widget : f.window->findChildren<QWidget *>())
                    if (auto *pane = dynamic_cast<BuildDiagnosticPane *>(widget))
                        diagnostics = pane;
                QVERIFY(diagnostics);
                diagnostics->reset(f.data.root);
                diagnostics->append(true, "unit.cpp(1): error C1000: synthetic diagnostic\n");
                diagnostics->finish();
                diagnostics->flush();
                observe_pages(actual, *f.window, "symbol", header_visit);
                // A failed build shows its first error on the Symbol page banner, with Open and Copy log.
                auto *build_panel = f.window->findChild<BuildPanel *>();
                QVERIFY(build_panel);
                testing::compare::WorkerProbe::exit_code_failure(*build_panel, true);
                QVERIFY(QMetaObject::invokeMethod(build_panel, "finished", Qt::DirectConnection, Q_ARG(bool, false)));
                QTRY_VERIFY_WITH_TIMEOUT(f.window->findChild<QPushButton *>("diffBannerOpenError")->isVisible(), 15000);
                observe_pages(actual, *f.window, "symbol", header_visit);
                WorkspaceActionAudit::trace("phase: mapper.show");
                mapper.show();
                observe_pages(actual, mapper, "mapper", header_visit);
                mapper.activate_symbol("entry", Rva{0x1000});
                auto *listing = mapper.findChild<QTableView *>("listingView");
                QTRY_VERIFY_WITH_TIMEOUT(listing->model()->rowCount() > 0, 15000);
                select(*listing);
                collect_provider(*listing, "mapper");
                if (part == AuditPart::Other) {
                    mapper.compare_original_range(Rva{0x1000}, 6, "1010+6");
                    QTRY_VERIFY_WITH_TIMEOUT((pair = mapper.findChild<OriginalPairWindow *>()), 15000);
                    pair->setAttribute(Qt::WA_DeleteOnClose, false);
                    auto *pair_score = pair->findChild<QLabel *>("originalPairScore");
                    QVERIFY(pair_score);
                    QTRY_VERIFY_WITH_TIMEOUT(pair_score->text().contains("Match"), 15000);
                    observe(actual, *pair, "original-pair");
                    audit_shared_row_menu(actual, *pair, "original-pair");
                }
            }
            MainWindow linked_mapper;
            QTemporaryDir linked_directory;
            const auto linked_root = native_path(linked_directory.path()) / "linked";
            if (linked_part(part)) {
                testing::emit_link_symbol_fixture(linked_root);
                auto linked_project = load_project_snapshot(linked_root / "project").project();
                linked_project.diff_configuration = with_diff_build_paths(linked_project.diff_configuration, {"", "..", {}, {}, {}});
                save_project_new(linked_project, linked_root / "audit-project");
                linked_mapper.open_project(path_text(linked_root / "audit-project"), path_text(linked_root / "original.exe"));
                QTRY_VERIFY_WITH_TIMEOUT(linked_mapper.session().info().loaded && !linked_mapper.session().busy(), 15000);
            }
            DiffWorkspace linked_workspace(
                linked_mapper.project_context(), [&](Rva address) { linked_mapper.navigate(address); }, &linked_mapper);
            auto *linked = linked_workspace.linked_page();
            auto *linked_status = linked_workspace.findChild<QLabel *>("linkedDiffStatus");
            auto *section = linked->findChild<QComboBox *>("linkedImageSection");
            auto *linked_tabs = linked->findChild<QTabWidget *>("linkedDiffTabs");
            QCheckBox *records = nullptr;
            if (linked_part(part)) {
                linked_workspace.setAttribute(Qt::WA_DeleteOnClose, false);
                linked_workspace.show();
                active();
                linked_workspace.set_size(DiffWorkspace::LinkedExe);
                linked->open_inputs(path_text(linked_root / "linked.exe"), path_text(linked_root / "linked.map"), {});
                QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*linked), 15000);
                observe_pages(actual, linked_workspace, "linked", header_visit);
                linked->open_inputs(path_text(linked_root / "linked.exe"), path_text(linked_root / "linked.map"),
                                    path_text(linked_root / "inputs.json"));
                QVERIFY(linked_status);
                QTRY_VERIFY_WITH_TIMEOUT(linked_status->text().startsWith("Ready:"), 15000);
                linked->follow_symbol("entry");
                QTRY_VERIFY_WITH_TIMEOUT(linked->findChild<QTableView *>("linkedDiffRows")->model()->rowCount() > 0, 15000);
                linked_tabs->setCurrentIndex(2);
                audit_shared_row_menu(actual, *linked, "linked");
                observe_pages(actual, linked_workspace, "linked", header_visit);
                linked->findChild<QCheckBox *>("linkedRule_coff_timestamp")->setChecked(true);
                QTRY_VERIFY_WITH_TIMEOUT(linked_status->text().startsWith("Ready:"), 15000);
                observe_pages(actual, linked_workspace, "linked", header_visit);
                auto *browser = linked->findChild<QAbstractItemView *>("linkedSymbols");
                QVERIFY(browser);
                select(*browser);
                observe_pages(actual, linked_workspace, "linked", header_visit);
                records = linked->findChild<QCheckBox *>("linkedImportsAllRecords");
                if (!records)
                    for (auto *box : linked->findChildren<QCheckBox *>())
                        if (box->text() == "All records")
                            records = box;
                QVERIFY(records);
                records->setChecked(true);
                QVERIFY(section);
                section->setCurrentIndex(section->count() - 1);
                observe_pages(actual, linked_workspace, "linked", header_visit);
                linked->follow_symbol("data");
                QTRY_VERIFY_WITH_TIMEOUT(linked->findChild<QComboBox *>("linkedDiffDataMode")->isEnabled(), 15000);
                observe_pages(actual, linked_workspace, "linked", header_visit);
                for (const auto [tab, name] :
                     {std::pair{1, "linkedDiffUnits"}, std::pair{2, "linkedSymbols"}, std::pair{3, "linkedImageRows"}})
                {
                    linked_tabs->setCurrentIndex(tab);
                    if (tab == 3)
                    {
                        section->setCurrentIndex(0);
                        QTRY_VERIFY_WITH_TIMEOUT(
                            linked->findChild<QTableView *>("linkedImageRows")->model()->rowCount() > 0, 15000);
                    }
                    collect_provider(*linked->findChild<QAbstractItemView *>(name), "linked");
                }
            }
            if (const auto output = qEnvironmentVariable("DIFFZILLA_WORKSPACE_ACTION_EVIDENCE"); !output.isEmpty())
            {
                QFile evidence(output + "." + QTest::currentTestFunction() + ".inventory.tsv");
                QVERIFY(evidence.open(QIODevice::WriteOnly));
                evidence.write(serialize(actual).toUtf8());
            }
            NativeEffectViews native_views;
            const auto audit_package=native_views.package(f.data.project,load_pe(f.data.image_path));
            audit.observe_mapping([&]{return testing::compare::WorkerProbe::audit_mapping((audit.scope()==&linked_workspace?linked_mapper:mapper).session());});
            audit.observe_navigation([&]{
                if(audit.scope()==&native_views.resources || audit.scope()==&native_views.imports)return native_views.navigated?QString::number(native_views.navigated->value):QString{};
                return QString::number((audit.scope()==&linked_workspace?linked_mapper:mapper).session().page().requested.value);
            });
            const auto failures = workspace_problems(baseline, workspace_actions, actual);
            QVERIFY2(failures.isEmpty(), qPrintable(failures.join('\n')));
            if (part == AuditPart::Project || linked_part(part))
                native_views.replace_controls(actual, part == AuditPart::Project);
            std::vector<std::byte> audit_saved_object,audit_saved_linked;
            const auto audit_alias=[&](const QString& display) {
                SymbolEdit edit;edit.symbol_id="entry";edit.name="Entry";edit.display_name=display;edit.contribution_id="code";
                edit.rva=Rva{0x1000};edit.binding=SymbolBinding::External;edit.kind=SymbolKind::Function;edit.size=6;
                mapper.session().update_symbol(edit);
            };
            const auto highlight=[&](QTableView* rows) {
                rows->window()->activateWindow();rows->setFocus();QApplication::processEvents();
                const auto index=rows->model()->index(0,0);rows->setCurrentIndex(index);rows->scrollTo(index);QApplication::processEvents();
                auto* delegate=dynamic_cast<DiffDelegate*>(rows->itemDelegate());QVERIFY(delegate);
                if(testing::compare::WorkerProbe::highlighted(*delegate))return;
                const auto area=rows->visualRect(index);bool clicked=false;
                for(int x=area.left();x<area.right();++x)if(const auto* token=delegate->token_at(index,QPointF(x,area.center().y()));token && token->kind!=diff::TokenKind::Text){
                    QTest::mouseClick(rows->viewport(),Qt::LeftButton,Qt::NoModifier,QPoint(x,area.center().y()));clicked=true;break;
                }
                QVERIFY(clicked);QVERIFY(testing::compare::WorkerProbe::highlighted(*delegate));
            };
            const auto check_difference_direction = [&](QTableView& rows, const QString& key, bool forward) {
                auto* model = dynamic_cast<DiffModel*>(rows.model());
                QVERIFY(model && model->result && !model->result->rows.empty());
                auto example = std::make_shared<diff::Result>(*model->result);
                example->rows.resize(3, example->rows.front());
                for (auto& row : example->rows)
                    row.masked_change.reset();
                example->rows[0].change = example->rows[2].change = diff::Change::Opcode;
                example->rows[1].change = diff::Change::Equal;
                model->install(std::move(example));
                rows.setCurrentIndex(model->index(1, 0));
                audit.expect_effect(key, forward ? "Stepped forwards from row 1 to difference 2"
                                                 : "Stepped backwards from row 1 to difference 0",
                                    [&rows, forward] { return rows.currentIndex().row() == (forward ? 2 : 0); });
            };
            audit.prepare_actions([&](QAction& action){
                const auto name=action.objectName();
                if(name=="workspaceRedo") {
                    auto& session=(audit.scope()==&linked_workspace?linked_mapper:mapper).session();
                    auto preferences=session.info().diff_configuration.preferences();preferences.name=true;
                    session.update_diff_configuration(with_diff_preferences(session.info().diff_configuration,preferences),session.info().generation);
                    QTRY_VERIFY_WITH_TIMEOUT(!session.busy(),15000);preferences.name=false;
                    session.update_diff_configuration(with_diff_preferences(session.info().diff_configuration,preferences),session.info().generation);
                    QTRY_VERIFY_WITH_TIMEOUT(!session.busy()&&session.info().can_undo,15000);session.undo();
                    QTRY_VERIFY_WITH_TIMEOUT(!session.busy()&&session.info().can_redo&&session.info().diff_configuration.preferences().name,15000);
                    const auto before=session.info().generation;auto* observed=&session;
                    audit.expect_effect("*/action/workspaceRedo","Redid exactly name=false in the active mapping",[observed,before]{return observed->info().generation==before+1&&!observed->info().can_redo&&!observed->info().diff_configuration.preferences().name;});
                }
                if(name=="imageDiffAutomaticAction")f.window->findChild<QCheckBox*>("imageDiffAutomatic")->setChecked(false);
                if(name=="linkedDiffDetailsAction")linked_tabs->setCurrentIndex(0);
                if(name=="linkedDiffCopyAction") {
                    linked->findChild<QCheckBox*>("linkedDiffFollowMapper")->setChecked(true);linked->follow_symbol("entry");QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*linked),15000);
                    linked_tabs->setCurrentIndex(2);
                    auto* rows=linked->findChild<QTableView*>("linkedDiffRows");rows->setCurrentIndex(rows->model()->index(0,0));
                    rows->setFocus();
                }
                if (name == "diffManageMasksAction")
                {
                    active();
                    auto *page = f.window->symbol_page();
                    page->follow_symbol("entry", "unit");
                    page->open_base(path_text(f.data.object_path));
                    QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page) && action.isEnabled(), 15000);
                }
                if(name=="diffRememberPairAction") {
                    auto files=mapper.session().info().diff_configuration.files();files.erase("diff/pairs.csv");
                    active();
                    mapper.session().update_diff_configuration(parse_diff_configuration(files,mapper.session().info().diff_configuration.local_text()),mapper.session().info().generation);
                    QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy(), 15000);
                    active();
                    auto *page = f.window->symbol_page();
                    page->follow_symbol("entry", "unit");
                    page->open_base(path_text(f.data.object_path));
                    QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page) && action.isEnabled(), 15000);
                    audit.expect_effect("symbol/action/diffRememberPairAction","Remembered exactly unit / entry / Entry",[&]{const auto pairs=mapper.session().info().diff_configuration.pairs();return pairs.size()==1&&pairs[0].unit=="unit"&&pairs[0].target=="entry"&&pairs[0].base_symbol=="Entry";});
                }
                if(name=="diffRememberPreferencesAction") {
                    auto preferences=mapper.session().info().diff_configuration.preferences();preferences.name=true;
                    active();
                    mapper.session().update_diff_configuration(with_diff_preferences(mapper.session().info().diff_configuration,preferences),mapper.session().info().generation);
                    QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy(), 15000);
                    active();
                    auto *page = f.window->symbol_page();
                    page->follow_symbol("entry", "unit");
                    page->open_base(path_text(f.data.object_path));
                    auto* box=f.window->findChild<QCheckBox*>("diffCompareName");box->setChecked(true);box->setChecked(false);
                    QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page) && action.isEnabled(), 15000);
                    const auto before=mapper.session().info().generation;
                    audit.expect_effect("symbol/action/diffRememberPreferencesAction","Saved name=false in mapping preferences",[&,before]{return mapper.session().info().generation>before&&!mapper.session().info().diff_configuration.preferences().name;});
                }
                if(name=="workspaceSave" && audit.scope()==f.window.get() && !mapper.session().info().dirty) {
                    mapper.session().update_diff_configuration(with_diff_unit_complete(mapper.session().info().diff_configuration,"unit",false),mapper.session().info().generation);f.ready();
                }
                if(name=="showDiffAction" || name=="showImageDiffAction" || name=="showLinkedDiffAction") {
                    const auto size = name == "showDiffAction" ? DiffWorkspace::Symbol
                                    : name == "showImageDiffAction" ? DiffWorkspace::Project
                                                                     : DiffWorkspace::LinkedExe;
                    f.window->hide();
                    if (size == DiffWorkspace::Symbol)
                        mapper.activate_symbol("entry", Rva{0x1000});
                    audit.expect_effect("mapper/action/" + name, "Opened the requested workspace size",
                                        [&, size] { return f.window->isVisible() && f.window->size() == size; });
                }
                if(name=="diffDetailsAction" || name=="linkedDiffDetailsAction")action.setChecked(false);
                if(name=="workspaceFind" || name=="workspaceCycleFocus") {
                    auto* root=qobject_cast<DiffWorkspace*>(audit.scope());if(root){for(auto* dock:root->findChildren<QDockWidget*>())if(dock->isFloating())dock->hide();root->activateWindow();root->setFocus();QApplication::processEvents();}
                }
                if(name=="linkedDiffManualAction"){linked_tabs->setCurrentIndex(2);action.setChecked(false);}
                if(name=="linkedDiffSaveDefaultsAction") {
                    auto prefs=linked_mapper.session().info().diff_configuration.preferences();prefs.name=true;
                    linked_mapper.session().update_diff_configuration(with_diff_preferences(linked_mapper.session().info().diff_configuration,prefs),linked_mapper.session().info().generation);
                    QTRY_VERIFY_WITH_TIMEOUT(!linked_mapper.session().busy(),15000);
                    linked->findChild<QComboBox*>("linkedDiffSource")->setCurrentIndex(0);
                    auto* box=linked->findChild<QCheckBox*>("linkedCriterion_name");box->setChecked(true);box->setChecked(false);QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*linked),15000);
                    const auto before=linked_mapper.session().info().generation;
                    audit.expect_effect("linked/action/linkedDiffSaveDefaultsAction","Saved name=false in mapping preferences",[&,before]{return linked_mapper.session().info().generation>before&&!linked_mapper.session().info().diff_configuration.preferences().name;});
                }
                if(name=="diffShortcut_Esc") {f.open("Entry");f.ready();QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*f.window->findChild<SymbolPage*>()),15000);highlight(f.window->findChild<QTableView*>("diffRows"));}
                if(name=="originalPairShortcut_Esc")highlight(pair->findChild<QTableView*>("originalPairRows"));
                if(name=="diffFollowBranch" || name=="diffBranchBack") {
                    auto* view = f.window->symbol_page()->findChild<FunctionDiffView*>();
                    QVERIFY(view);
                    auto result = std::make_shared<diff::Result>();
                    diff::Row jump,land;jump.target=diff::Line{0,2,{{"jz",diff::TokenKind::Mnemonic}}};jump.target->branch_row=1;jump.base=jump.target;
                    land.target=diff::Line{2,1,{{"ret",diff::TokenKind::Mnemonic}}};land.base=land.target;result->rows={jump,land};result->row_count=2;
                    FunctionDiffFrame frame;frame.result=result;view->install(frame,false);auto* rows=f.window->findChild<QTableView*>("diffRows");rows->setCurrentIndex(rows->model()->index(0,0));
                    if(name=="diffBranchBack")f.window->findChild<QAction*>("diffFollowBranch")->trigger();
                }
                if(name=="refreshMatchScoresAction") {
                    f.ready();audit_saved_object=read_binary(f.data.object_path);
                    const auto revision=f.window->frame()->capture.revision;
                    const auto symbols=revision.symbols();
                    const auto function=std::ranges::find(symbols,StableId("entry"),&ProjectSymbol::id)->name;
                    const auto datum=std::ranges::find(symbols,StableId("external"),&ProjectSymbol::id)->name;
                    f.write(function.c_str(),datum.c_str());f.refresh();f.ready();
                    auto* rows=mapper.findChild<QTableView*>("symbolResults");auto* model=dynamic_cast<CatalogModel*>(rows->model());QVERIFY(model);model->set_scores({},false,false);
                    audit.expect_effect("mapper/action/refreshMatchScoresAction","Entry match score populated as 100.00%",[rows]{return rows->model()->index(0,catalog_match_column).data().toString()=="100.00%";});
                }
                if(name=="showRawNamesAction") {
                    action.setChecked(false);audit_alias("Audit alias");
                    QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy(),15000);
                    auto* rows=mapper.findChild<QTableView*>("symbolResults");
                    QTRY_COMPARE_WITH_TIMEOUT(rows->model()->index(0,0).data().toString(),QString("Audit alias"),15000);
                    audit.expect_effect("*/action/showRawNamesAction","Catalog displays Entry instead of Audit alias",[rows]{return rows->model()->index(0,0).data().toString()=="Entry";});
                }
                if(name=="followMatchScoresAction") {
                    action.setChecked(false);auto* timer=mapper.findChild<QTimer*>("followMatchScoresTimer");timer->stop();auto phase=std::make_shared<int>(0);
                    audit.expect_effect("mapper/action/followMatchScoresAction","Mapping edits schedule score refresh when on and leave its timer stopped when off",[&,timer,phase,command=&action]{
                        if(*phase==0){audit_alias("Timer alias");*phase=1;return false;}
                        if(*phase==1){if(mapper.session().busy() || !timer->isActive())return false;timer->stop();command->trigger();audit_alias({});*phase=2;return false;}
                        return !mapper.session().busy() && !timer->isActive();
                    });
                }
                if(name=="diffFollowMapper") {
                    action.setChecked(true);f.open("Entry");f.ready();auto* page=f.window->findChild<SymbolPage*>();auto phase=std::make_shared<int>(0);
                    audit.expect_effect("*/action/diffFollowMapper","Mapper selection leaves Entry displayed when off and opens _External when on",[&,page,phase,command=&action]{
                        if(*phase==0){page->follow_symbol("external","unit");if(testing::compare::WorkerProbe::audit_effects(*page).value("symbol/selected definition")!="entry")return false;command->trigger();page->follow_symbol("external","unit");*phase=1;}
                        return testing::compare::WorkerProbe::audit_effects(*page).value("symbol/selected definition")=="_External";
                    });
                }
                if (name == "workspaceRefresh" && audit.scope() == f.window.get() && f.window->size() == DiffWorkspace::Symbol) {
                    f.open("Entry");
                    f.ready();
                    const auto before = f.window->frame();
                    audit.expect_effect("symbol/action/workspaceRefresh", "Published a fresh capture of the selected object's comparison", [&, before] {
                        const auto current = f.window->frame();
                        return current && current != before && current->capture.generation == before->capture.generation &&
                               !f.facts("Entry").isEmpty();
                    });
                }
                if(name=="diffFollowRows") {
                    action.setChecked(true);f.open("Entry");f.ready();auto* rows=f.window->findChild<QTableView*>("diffRows");rows->setCurrentIndex({});mapper.navigate(Rva{0x1010});auto phase=std::make_shared<int>(0);
                    audit.expect_effect("*/action/diffFollowRows","Row selection leaves RVA 4112 when off and opens RVA 4096 when on",[&,rows,phase,command=&action]{
                        if(*phase==0){rows->setCurrentIndex(rows->model()->index(0,0));if(mapper.session().page().requested.value!=0x1010)return false;command->trigger();rows->setCurrentIndex({});rows->setCurrentIndex(rows->model()->index(0,0));*phase=1;}
                        return mapper.session().page().requested.value==0x1000;
                    });
                }
                if(name=="listingIncomingReferences" || name=="listingOwnerIncoming_code" || name=="listingOwnerOutgoing_code")mapper.findChild<QDockWidget*>("referencesDock")->hide();
                if(name=="diffBuildCopyCommand" || name=="diffBuildCopyFolder") {
                    // The command is set for this action and taken away again once its effect is read.
                    set_build_command(true);
                    QApplication::clipboard()->clear();
                    const auto text=f.window->findChild<QLabel*>("diffBuildLine")->text();
                    const bool command=name=="diffBuildCopyCommand";
                    const auto expected=command?text.section("\nin ",0,0):text.section("\nin ",1);
                    audit.expect_effect("symbol/action/"+name,command?"Copied the command the build runs":"Copied the folder the build runs in",[&,expected]{
                        const bool copied=QApplication::clipboard()->text()==expected;
                        if(copied)set_build_command(false);
                        return copied;});
                }
                if(name=="diffBuildPanelAction" || name=="diffBuildNow" || name=="diffBuildEverything") {
                    auto* dock=f.window->findChild<QDockWidget*>("diffBuildDock");dock->hide();
                    audit.expect_effect("*/action/"+name,"Build panel shown",[dock]{return !dock->isHidden();});
                }
                if(name=="diffShowInMapper" || name=="workspaceObjectShowMapper" || name=="imageDiffShowOriginal"){mapper.navigate(Rva{0x1010});QTRY_COMPARE_WITH_TIMEOUT(mapper.session().page().requested.value,0x1010u,15000);}
                if(name=="linkedSymbolsShowOriginalAction"){linked_mapper.navigate(Rva{0x1010});QTRY_COMPARE_WITH_TIMEOUT(linked_mapper.session().page().requested.value,0x1010u,15000);}
                if(name=="workspaceFind")f.window->findChild<QLineEdit*>("workspaceFilter")->clearFocus();
            });

            WorkspaceActionAudit::trace("phase: if");
            if (exercise)
            {
                const auto destination_surface = [](WorkspacePlace place) -> QString {
                    switch (place) {
                    case WorkspacePlace::Project: return "project";
                    case WorkspacePlace::Object: return "object";
                    case WorkspacePlace::Symbol: return "symbol";
                    case WorkspacePlace::LinkedExe: return "linked";
                    case WorkspacePlace::Mapper: return "mapper";
                    case WorkspacePlace::OriginalPair: return "original-pair";
                    default: return "apply-names-dialog";
                    }
                };
                const auto needs_effect = [](const Entry& entry) {
                    return entry.enabled && (entry.kind == "menu" || entry.kind == "action" || entry.kind == "button" ||
                        entry.kind == "combo" || entry.kind == "tabs" || entry.kind == "field" ||
                        entry.kind == "rows" || entry.kind == "check");
                };
                for (const auto& entry : baseline)
                    if (needs_effect(entry))
                        for (const auto& map : workspace_actions)
                            if (entry.surface == map.surface && entry.kind == map.kind && entry.name == map.name)
                                audit.require_effect(destination_surface(map.size), QLatin1String(map.destination));
                for (std::size_t n = 0; n < effect_fixtures.size(); ++n) {
                    const auto& fixture = effect_fixtures[n];
                    auto& process = *fixture_processes[n];
                    QVERIFY2(process.state() == QProcess::NotRunning || process.waitForFinished(65000), process.readAll().constData());
                    const auto log = process.readAll();
                    QVERIFY2(process.exitStatus() == QProcess::NormalExit && process.exitCode() == 0, log.constData());
                    QFile receipt(fixture_receipts.filePath(QString::fromLatin1(fixture.suite) + ".tsv"));
                    QVERIFY(receipt.open(QIODevice::ReadOnly | QIODevice::Text));
                    const auto effects = receipt.readAll();
                    for (const auto& line : QString::fromUtf8(effects).split('\n', Qt::SkipEmptyParts)) {
                        const auto fields = line.split('\t');
                        QCOMPARE(fields.size(), 3);
                        QCOMPARE(fields[1], QString("effect"));
                        QVERIFY(!fields[0].isEmpty() && !fields[2].isEmpty());
                        audit.accept_fixture_effect(fields[0], fields[2]);
                    }
                    if (const auto output = qEnvironmentVariable("DIFFZILLA_WORKSPACE_ACTION_EVIDENCE"); !output.isEmpty()) {
                        QFile saved(output + "." + QTest::currentTestFunction() + "." + fixture.suite + ".effects");
                        QVERIFY(saved.open(QIODevice::WriteOnly));
                        QCOMPARE(saved.write(effects), qint64(effects.size()));
                    }
                }
                audit.allow_dialogs(false);
                const auto popup = [&](QAbstractItemView &rows, const QString &surface)
                {
                    if ((surface == "linked" && !linked_part(part)) ||
                        (surface == "project" && part != AuditPart::Project) ||
                        ((surface == "symbol" || surface == "object") && !symbol_part(part)) ||
                        (surface == "mapper" && part != AuditPart::Other))
                        return;
                    if (!rows.currentIndex().isValid())
                        select(rows);
                    rows.setFocus();
                    audit.set_scope(surface=="linked"?static_cast<QWidget*>(&linked_workspace):surface=="mapper"?static_cast<QWidget*>(&mapper):static_cast<QWidget*>(f.window.get()));
                    observe_provider(
                        actual, rows, surface,
                        [&](QAction &action)
                        {
                            if (surface == "object")
                            {
                                f.window->set_size(DiffWorkspace::Object);
                                auto *view = f.window->findChild<QTreeView *>("workspaceObjectRows");
                                view->setCurrentIndex(view->model()->index(0, 0, view->model()->index(0, 0)));
                            }
                            audit.action(action, surface);
                            if (surface == "object")
                            {
                                testing::workspace::wait(
                                    [&]
                                    {
                                        return testing::compare::WorkerProbe::idle(
                                                   *f.window->findChild<SymbolPage *>()) &&
                                               !QApplication::activeModalWidget() && !f.context->session().busy();
                                    },
                                    "Object row command did not finish");
                            }
                        });
                };
                f.window->set_size(DiffWorkspace::Symbol);
                popup(*f.window->findChild<QTableView *>("diffRows"), "symbol");
                f.window->set_size(DiffWorkspace::Object);
                auto *object_rows = f.window->findChild<QTreeView *>("workspaceObjectRows");
                object_rows->setCurrentIndex(object_rows->model()->index(0, 0, object_rows->model()->index(0, 0)));
                popup(*object_rows, "object");
                f.window->set_size(DiffWorkspace::Project);
                for (const auto [tab, name] : {std::pair{DiffWorkspace::AllSymbolsTab, "imageDiffSymbols"}, std::pair{DiffWorkspace::CoverageTab, "imageDiffRanges"}})
                {
                    f.window->findChild<QTabBar *>("workspaceProjectTabs")->setCurrentIndex(tab);
                    popup(*f.window->findChild<QTableView *>(name), "project");
                }
                if (part == AuditPart::Other) {
                    mapper.show();
                    popup(*mapper.findChild<QTableView*>("listingView"), "mapper");
                }
                if (linked_part(part))
                    for (const auto [tab, name] :
                         {std::pair{1, "linkedDiffUnits"}, std::pair{2, "linkedSymbols"}, std::pair{3, "linkedImageRows"}})
                    {
                        linked_tabs->setCurrentIndex(tab);
                        if (tab == 3)
                            section->setCurrentIndex(0);
                        popup(*linked->findChild<QAbstractItemView *>(name), "linked");
                    }
                if (part == AuditPart::Other) {
                    pair->show();
                    audit.set_scope(pair);
                    audit_shared_row_menu(actual, *pair, "original-pair", &audit);
                }
                if (part == AuditPart::Linked) {
                    linked_tabs->setCurrentIndex(2);
                    audit.set_scope(&linked_workspace);
                    audit_shared_row_menu(actual, *linked, "linked", &audit);
                }
                QStringList unverified;
                QStringList covered;
                for (const auto &entry : baseline)
                {
                    const auto map = std::ranges::find_if(workspace_actions,
                                                          [&](const auto &row)
                                                          {
                                                              return entry.surface == QLatin1String(row.surface) &&
                                                                     entry.kind == QLatin1String(row.kind) &&
                                                                     entry.name == QLatin1String(row.name);
                                                          });
                    QVERIFY(map != std::end(workspace_actions));
                    const QString surface = destination_surface(map->size);
                    covered << entry.key() + "\t" + surface + "/" + QLatin1String(map->destination);
                    if (audit.contains(surface, QLatin1String(map->destination)))
                        continue;
                    WorkspaceActionAudit::trace("select " + surface + '/' + QLatin1String(map->destination));
                    audit.set_scope(map->size==WorkspacePlace::LinkedExe?static_cast<QWidget*>(&linked_workspace):map->size==WorkspacePlace::Mapper?static_cast<QWidget*>(&mapper):map->size==WorkspacePlace::OriginalPair?static_cast<QWidget*>(pair):static_cast<QWidget*>(f.window.get()));
                    if (map->size == WorkspacePlace::Project)
                        f.window->set_size(DiffWorkspace::Project);
                    if (map->size == WorkspacePlace::Object)
                        f.window->set_size(DiffWorkspace::Object);
                    if (map->size == WorkspacePlace::Symbol)
                        f.window->set_size(DiffWorkspace::Symbol);
                    if (map->size == WorkspacePlace::LinkedExe)
                        linked_workspace.set_size(DiffWorkspace::LinkedExe);
                    if (map->size == WorkspacePlace::Mapper)
                        mapper.show();
                    else if (map->size == WorkspacePlace::OriginalPair)
                        pair->show();
                    else if (map->size == WorkspacePlace::LinkedExe)
                        linked_workspace.show();
                    else
                        f.window->show();
                    active();
                    if (map->size == WorkspacePlace::LinkedExe &&
                        QString::fromLatin1(map->destination) == "linkedDiffCompareSymbol")
                        linked_workspace.findChild<QAction *>("linkedDiffManualAction")->setChecked(true);
                    if (map->size == WorkspacePlace::Project)
                        f.window->findChild<QTabBar *>("workspaceProjectTabs")
                            ->setCurrentIndex(QString::fromLatin1(map->destination) == "imageDiffShowGaps" ? DiffWorkspace::CoverageTab : DiffWorkspace::AllSymbolsTab);
                    if (map->size == WorkspacePlace::OriginalPair) {
                        if(pair->findChild<QLabel*>("originalPairStatus")->text().contains("mapping changed")) {
                            delete pair;mapper.compare_original_range(Rva{0x1000},6,"1010+6");
                            QTRY_VERIFY_WITH_TIMEOUT(mapper.findChild<OriginalPairWindow*>(),15000);pair=mapper.findChild<OriginalPairWindow*>();pair->setAttribute(Qt::WA_DeleteOnClose,false);
                            QTRY_VERIFY_WITH_TIMEOUT(pair->findChild<QLabel*>("originalPairScore")->text().contains("Match"),15000);
                            for(auto& control:actual)if(control.surface=="original-pair")control.control=pair->findChild<QObject*>(control.name);
                            audit.set_scope(pair);
                        }
                        select(*pair->findChild<QTableView *>("originalPairRows"));
                    }
                    const auto found_live = std::ranges::find_if(actual, [&](const auto &row) {
                        return row.surface == surface && row.name == QLatin1String(map->destination) &&
                               row.control;
                    });
                    if (found_live == actual.end())
                    {
                        unverified << surface + ':' + QLatin1String(map->destination);
                        continue;
                    }
                    // A comparison completion can append inventory while the fixture waits.
                    const Entry retained = *found_live;
                    const auto *live = &retained;
                    if (auto *widget = qobject_cast<QWidget *>(live->control))
                    {
                        const auto destination = QString::fromLatin1(map->destination);
                        audit.allow_dialogs(true);
                        QList<QWidget *> ancestors;
                        for (auto *at = widget; at; at = at->parentWidget())
                            ancestors.prepend(at);
                        for (auto *at : ancestors)
                        {
                            if (auto *options = dynamic_cast<OptionsWindow *>(at))
                                options->present();
                            if (at->parentWidget())
                            {
                                auto *parent = qobject_cast<QTabWidget *>(at->parentWidget());
                                if (!parent && at->parentWidget()->parentWidget())
                                    parent = qobject_cast<QTabWidget *>(at->parentWidget()->parentWidget());
                                if (parent)
                                {
                                    const auto index = parent->indexOf(at);
                                    if (index >= 0)
                                        parent->setCurrentIndex(index);
                                }
                                if (auto *dock = qobject_cast<QDockWidget *>(at))
                                    if (!dock->toggleViewAction()->isChecked())
                                        dock->toggleViewAction()->trigger();
                            }
                        }
                        // Menus start hidden. The audit opens them through their own
                        // route, so visibility here does not imply a missing symbol.
                        if (map->size == WorkspacePlace::Symbol && !qobject_cast<QMenu *>(widget) &&
                            ((widget->isEnabled() && !widget->isVisible()) || destination.startsWith("diffPackage") || destination == "diffWordSize" ||
                             destination == "diffStringEncoding" || destination == "diffDataRealign"))
                        {
                            const bool package = destination.startsWith("diffPackage");
                            auto *target_source = f.window->findChild<QComboBox *>("diffTargetSource");
                            target_source->setCurrentIndex(package ? 2 : 0);
                            if(package) {
                                f.window->findChild<SymbolPage*>()->open_package(path_text(audit_package));
                                auto* units=f.window->findChild<QComboBox*>("diffPackageUnit");
                                QTRY_COMPARE_WITH_TIMEOUT(units->count(),2,15000);
                                units->setCurrentIndex(units->findText("unit"));
                                auto* symbols=f.window->findChild<QListWidget*>("diffPackageSymbols");
                                QTRY_COMPARE_WITH_TIMEOUT(symbols->count(),2,15000);
                                for(int n=0;n<symbols->count();++n)if(symbols->item(n)->data(Qt::UserRole).toString()=="entry")symbols->setCurrentRow(n);
                            }
                            if (!package)
                            {
                                if (!f.window->frame() ||
                                    f.window->frame()->capture.generation != mapper.session().info().generation)
                                    f.refresh();
                                const bool data = destination.startsWith("diffData") || destination == "diffWordSize" ||
                                                  destination == "diffStringEncoding";
                                f.open(data ? "_ChangedData" : "Entry");
                                f.ready();
                                QTRY_VERIFY_WITH_TIMEOUT(
                                    testing::compare::WorkerProbe::idle(*f.window->findChild<SymbolPage *>()), 15000);
                                if (data)
                                {
                                    data_mode->setCurrentIndex(destination == "diffStringEncoding" ? 2 : 1);
                                    QTRY_VERIFY_WITH_TIMEOUT(
                                        testing::compare::WorkerProbe::idle(*f.window->findChild<SymbolPage *>()), 15000);
                                }
                            }
                        }
                        if (map->size == WorkspacePlace::LinkedExe)
                        {
                            if (destination == "linkedDiffImportPairs")
                                records->setChecked(false);
                            if (destination == "linkedDiffImports")
                                records->setChecked(true);
                            if (destination == "linkedDiffMeasures" || destination == "linkedDiffRanges")
                                section->setCurrentIndex(section->count() - 1);
                            if (destination == "linkedImageRows")
                            {
                                linked->open_inputs(path_text(linked_root / "linked.exe"),
                                                    path_text(linked_root / "linked.map"),
                                                    path_text(linked_root / "inputs.json"));
                                QTRY_VERIFY_WITH_TIMEOUT(linked_status->text().startsWith("Ready:") &&
                                                             testing::compare::WorkerProbe::idle(*linked),
                                                         15000);
                                linked_tabs->setCurrentIndex(3);
                                auto *whole =
                                    dynamic_cast<LinkedImageView *>(linked->findChild<QWidget *>("linkedImagePage"));
                                QVERIFY(whole);
                                QVERIFY(whole->show_place(0x1000, 0x1000));
                            }
                            if (destination == "linkedDiffResourceFilter" || destination == "linkedDiffResourcePreview")
                                linked->findChild<QTabWidget *>("linkedResourceTabs")->setCurrentIndex(0);
                        }
                        audit.allow_dialogs(false);
                        if (destination == "diffBuild")
                            if (auto *dock = f.window->findChild<QDockWidget *>("diffBuildDock"))
                                dock->hide();
                        if (destination == "diffNextDifference" || destination == "diffPreviousDifference")
                            f.window->findChild<QTableView *>("diffRows")->setCurrentIndex({});
                        if (destination == "linkedDiffNextDifference" || destination == "linkedDiffPreviousDifference")
                        {
                            linked_tabs->setCurrentIndex(2);
                            linked->findChild<QTableView *>("linkedDiffRows")->setCurrentIndex({});
                        }
                    }
                    const auto command = QString::fromLatin1(map->destination);
                    WorkspaceActionAudit::trace("prepare " + surface + '/' + command);
                    if (command == "linkedDiffExe" || command == "linkedDiffMap" || command == "linkedDiffInputs" ||
                        command == "linkedDiffResourceInputs" || command == "linkedDiffBase" || command == "linkedDiffUnit") {
                        linked->open_inputs(path_text(linked_root / "linked.exe"), path_text(linked_root / "linked.map"),
                                            path_text(linked_root / "inputs.json"));
                        QTRY_VERIFY_WITH_TIMEOUT(linked_status->text().startsWith("Ready:") &&
                                                     testing::compare::WorkerProbe::idle(*linked), 15000);
                        if (command == "linkedDiffBase" || command == "linkedDiffUnit") {
                            linked->findChild<QCheckBox*>("linkedDiffFollowMapper")->setChecked(true);
                            linked->follow_symbol("entry");
                            QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*linked), 15000);
                        }
                    }
                    if (command == "linkedDiffCompareSymbol") {
                        linked_tabs->setCurrentIndex(2);
                        auto* target = linked->findChild<QLineEdit*>("linkedDiffTarget");
                        target->setText("data");
                        linked->findChild<QLineEdit*>("linkedDiffBase")->clear();
                        linked->findChild<QLineEdit*>("linkedDiffUnit")->clear();
                        auto* status = linked->findChild<QLabel*>("linkedDiffSymbolStatus");
                        audit.expect_effect("linked/button/linkedDiffCompareSymbol",
                            "Compared selected data from the linked executable", [linked, status] {
                                const auto result = testing::compare::WorkerProbe::audit_effects(*linked);
                                return result.value("linked/selected symbol compared") == "true" &&
                                       status->text().startsWith("Data ") &&
                                       status->text().contains("Selected-symbol scope.");
                            });
                    }
                    if (command == "diffRememberPair" || command == "diffRememberPreferences" ||
                        command == "diffManageMasks") {
                        auto config = mapper.session().info().diff_configuration;
                        if (command == "diffRememberPair") {
                            auto files = config.files();
                            files.erase("diff/pairs.csv");
                            config = parse_diff_configuration(files, config.local_text());
                        } else if (command == "diffRememberPreferences") {
                            auto preferences = config.preferences();
                            preferences.name = true;
                            config = with_diff_preferences(config, preferences);
                        }
                        mapper.session().update_diff_configuration(config, mapper.session().info().generation);
                        f.ready();
                        f.open("Entry");
                        auto* page = f.window->symbol_page();
                        auto* button = page->findChild<QPushButton*>(command);
                        if (auto* options = dynamic_cast<OptionsWindow*>(page->findChild<QDialog*>("diffOptions")))
                            options->present();
                        if (command == "diffRememberPreferences")
                            page->findChild<QCheckBox*>("diffCompareName")->setChecked(false);
                        QTRY_VERIFY_WITH_TIMEOUT(button && button->isVisible() && button->isEnabled() &&
                            testing::compare::WorkerProbe::idle(*page), 15000);
                        if (command == "diffRememberPair")
                            audit.expect_effect("symbol/button/diffRememberPair", "Remembered the exact Entry pair in unit.", [&] {
                                const auto pairs = mapper.session().info().diff_configuration.pairs();
                                return pairs.size() == 1 && pairs[0].unit == "unit" &&
                                       pairs[0].target == "entry" && pairs[0].base_symbol == "Entry";
                            });
                        else if (command == "diffRememberPreferences")
                            audit.expect_effect("symbol/button/diffRememberPreferences", "Saved name=false in project defaults.", [&] {
                                return !mapper.session().busy() && !mapper.session().info().diff_configuration.preferences().name;
                            });
                    }
                    if (command == "diffIgnoreMasks") {
                        f.window->findChild<QCheckBox*>("diffIgnoreMasks")->setChecked(false);
                        f.open("Entry");
                        auto* page = f.window->symbol_page();
                        QTRY_COMPARE_WITH_TIMEOUT(testing::compare::WorkerProbe::audit_effects(*page).value("symbol/result masked"),
                                                  QString("true"), 15000);
                    }
                    if(command=="diffDataRealign")f.window->findChild<QCheckBox*>("diffDataRealign")->setChecked(true);
                    if(command=="imageDiffMember" || command=="imageDiffUnit") {
                        auto* page=f.window->findChild<ProjectPage*>();
                        f.window->findChild<QComboBox*>("imageDiffInputMode")->setCurrentIndex(1);
                        const auto before=testing::compare::WorkerProbe::audit_effects(*page).value("project/comparison request").toULongLong();
                        audit.expect_effect("project/field/"+command,"Changed single-input selector invalidates exactly one comparison request",[page,status=f.window->findChild<QLabel*>("imageDiffStatus"),before]{return testing::compare::WorkerProbe::audit_effects(*page).value("project/comparison request").toULongLong()==before+1 && status && status->text().contains("Objects changed. Press Refresh.");});
                    }
                    if(command=="imageDiffSaveDefaultsAction" || command=="imageDiffSaveDefaults") {
                        auto preferences=mapper.session().info().diff_configuration.preferences();preferences.name=true;
                        mapper.session().update_diff_configuration(with_diff_preferences(mapper.session().info().diff_configuration,preferences),mapper.session().info().generation);
                        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy(),15000);
                        f.window->findChild<QComboBox*>("imageDiffSource")->setCurrentIndex(0);
                        auto* box=f.window->findChild<QCheckBox*>("imageDiffName");box->setChecked(true);box->setChecked(false);
                        f.window->findChild<ProjectPage*>()->open_input(path_text(f.data.object_path),"unit");
                        QTRY_VERIFY_WITH_TIMEOUT(f.window->findChild<QPushButton*>("imageDiffSaveDefaults")->isEnabled(),15000);
                        const auto before=mapper.session().info().generation;
                        audit.expect_effect("project/"+live->kind+"/"+command,"Saved name=false in Shared comparison preferences",[&,before]{return mapper.session().info().generation==before+1&&!mapper.session().info().diff_configuration.preferences().name;});
                    }
                    if (command == "imageDiffProjectDefaults" || command == "imageDiffProjectDefaultsAction") {
                        auto* page = f.window->project_page();
                        auto* name = page->findChild<QCheckBox*>("imageDiffName");
                        auto* masks = page->findChild<QCheckBox*>("imageDiffIgnoreMasks");
                        const auto& configuration = mapper.session().info().diff_configuration;
                        const auto defaults = configuration.preferences();
                        const auto saved = testing::compare::WorkerProbe::audit_criteria("project/result criteria", defaults);
                        const auto masks_enabled = configuration.mask_policy().enabled;
                        name->setChecked(!defaults.name);
                        masks->setChecked(true);
                        audit.expect_effect("project/" + live->kind + "/" + command,
                            "Restored the saved criteria, padding and mask policy in the comparison result",
                            [page, name, masks, defaults, saved, masks_enabled] {
                                const auto options = testing::compare::WorkerProbe::audit_effects(*page);
                                return !masks->isChecked() && name->isChecked() == defaults.name &&
                                       options.value("project/uses saved preferences") == "true" &&
                                       options.value("project/result padding policy") == QString::fromStdString(defaults.padding) &&
                                       options.value("project/result masks enabled") == (masks_enabled ? "true" : "false") &&
                                       std::ranges::all_of(saved.asKeyValueRange(), [&](const auto& item) {
                                           return options.value(item.first) == item.second;
                                       });
                            });
                    }
                    if(command=="imageDiffAutomatic")f.window->findChild<QCheckBox*>("imageDiffAutomatic")->setChecked(false);
                    if (command == "imageDiffDiscoverTypes")
                        f.window->findChild<QCheckBox*>("imageDiffDiscoverTypes")->setChecked(true);
                    if(command=="imageDiffSymbols") {f.refresh();f.ready();f.window->findChild<QTableView*>("imageDiffSymbols")->setCurrentIndex({});}
                    if(command=="originalPairShowBase" || command=="originalPairShowTarget"){mapper.navigate(Rva{0x2000});QTRY_COMPARE_WITH_TIMEOUT(mapper.session().page().requested.value,0x2000u,15000);}
                    if(command=="imageDiffRanges") {f.refresh();f.ready();f.window->findChild<QTableView*>("imageDiffRanges")->setCurrentIndex({});}
                    if(command=="linkedDiffNextDifference" || command=="linkedDiffPreviousDifference" || command=="linkedDiffNextDifferenceAction" || command=="linkedDiffPreviousDifferenceAction" || command=="linkedDiffRows") {
                        audit_saved_linked=read_binary(linked_root/"linked.exe");auto bytes=audit_saved_linked;bytes.at(0x210)=std::byte{0x90};testing::PdbDiffFixture::write(linked_root/"linked.exe",bytes);
                        linked->open_inputs(path_text(linked_root/"linked.exe"),path_text(linked_root/"linked.map"),path_text(linked_root/"inputs.json"));
                        linked->findChild<QCheckBox*>("linkedDiffFollowMapper")->setChecked(true);linked->follow_symbol("entry");QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*linked),15000);
                        linked_tabs->setCurrentIndex(2);auto* rows=linked->findChild<QTableView*>("linkedDiffRows");rows->setFocus();rows->setCurrentIndex({});
                    }
                    if(command=="linkedDiffUnits" || command=="linkedTodo" || command=="linkedImageRows") {
                        linked->open_inputs(path_text(linked_root/"linked.exe"),path_text(linked_root/"linked.map"),path_text(linked_root/"inputs.json"));QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*linked),15000);
                        if(command=="linkedDiffUnits")linked_tabs->setCurrentIndex(1);else if(command=="linkedTodo")linked_tabs->setCurrentIndex(0);
                    }
                    if(command=="refreshUnitsButton") {
                        f.ready();audit_saved_object=read_binary(f.data.object_path);const auto symbols=f.window->frame()->capture.revision.symbols();
                        const auto function=std::ranges::find(symbols,StableId("entry"),&ProjectSymbol::id)->name;
                        const auto datum=std::ranges::find(symbols,StableId("external"),&ProjectSymbol::id)->name;f.write(function.c_str(),datum.c_str());f.refresh();f.ready();
                        auto* rows=mapper.findChild<QTableView*>("symbolResults");dynamic_cast<CatalogModel*>(rows->model())->set_scores({},false,false);
                        audit.expect_effect("mapper/button/refreshUnitsButton","Entry match score populated as 100.00%",[rows]{return rows->model()->index(0,catalog_match_column).data().toString()=="100.00%";});
                    }
                    if(command=="originalPairRows")pair->findChild<QTableView*>("originalPairRows")->setCurrentIndex({});
                    if(command=="unitsOverview"){mapper.navigate(Rva{0x1010});QTRY_COMPARE_WITH_TIMEOUT(mapper.session().page().requested.value,0x1010u,15000);}
                    if(command=="diffRows") {f.open("Entry");f.ready();QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*f.window->findChild<SymbolPage*>()),15000);f.window->findChild<QTableView*>("diffRows")->setCurrentIndex({});}
                    if(command=="workspaceTree") {auto* tree=f.window->findChild<QTreeView*>("workspaceTree");tree->setCurrentIndex({});}
                    if(command=="buildOutputTabs")f.window->findChild<QTabWidget*>("buildOutputTabs")->setCurrentIndex(0);
                    if(command=="setUpDiffBuild" || command=="diffBuildMenu") {
                        f.window->findChild<QComboBox*>("diffTargetSource")->setCurrentIndex(0);f.open("Entry");f.ready();
                        QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*f.window->findChild<SymbolPage*>()),15000);
                    }
                    if(command=="runDiffBuild") {
                        // With no command yet, Build says so and puts the cursor in the setup strip.
                        auto* status=f.window->findChild<QLabel*>("diffBuildStatus");QVERIFY(status);status->clear();
                        auto* strip=f.window->findChild<QLineEdit*>("diffBuildSetupCommand");
                        audit.expect_effect(surface+"/"+live->kind+"/"+command,"Asked for the command that builds one object",[status,strip]{
                            return status->text().startsWith("No build command yet") && strip && strip->isVisible();});
                    }
                    if(command=="diffBuildMenu") {
                        // The menu runs its own event loop: close it once it shows.
                        auto* list=f.window->findChild<QMenu*>("diffBuildMenuList");QVERIFY(list);
                        auto shown=std::make_shared<bool>(false);
                        auto* closer=new QTimer(list);closer->setInterval(10);
                        QObject::connect(closer,&QTimer::timeout,list,[list,shown,closer]{
                            if(!list->isVisible())return;
                            *shown=list->actions().size()>=3;closer->stop();list->close();closer->deleteLater();});
                        closer->start();
                        audit.expect_effect(surface+"/"+live->kind+"/"+command,"Opened the Build menu: the open object, everything, and set up",[shown]{return *shown;});
                    }
                    if(command=="buildDiagnostics") {
                        {std::ofstream diagnostic_source(f.objects/"audit-source.cpp");diagnostic_source<<"first\nsecond\nthird\n";}
                        for(auto* widget:f.window->findChildren<QWidget*>())if(auto* pane=dynamic_cast<BuildDiagnosticPane*>(widget)) {
                            pane->reset(f.objects);pane->append(true,"audit-source.cpp(2): error C1000: synthetic diagnostic\n");pane->finish();pane->flush();break;
                        }
                    }
                    if(command=="diffBuild" || command=="diffBuildPanelAction") {
                        auto* dock=f.window->findChild<QDockWidget*>("diffBuildDock");dock->hide();
                        audit.expect_effect(surface+"/"+live->kind+"/"+command,"Build panel shown",[dock]{return !dock->isHidden();});
                    }
                    if(command=="diffShowInMapper" || command=="workspaceObjectShowMapper" || command=="imageDiffShowOriginal"){mapper.navigate(Rva{0x1010});QTRY_COMPARE_WITH_TIMEOUT(mapper.session().page().requested.value,0x1010u,15000);}
                    if(command=="linkedDiffShowOriginal") {
                        linked->findChild<QCheckBox*>("linkedDiffFollowMapper")->setChecked(true);linked->follow_symbol("entry");
                        QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*linked),15000);
                        linked_tabs->setCurrentIndex(2);linked->findChild<QTableView*>("linkedDiffRows")->setCurrentIndex(linked->findChild<QTableView*>("linkedDiffRows")->model()->index(0,0));
                        QTRY_VERIFY_WITH_TIMEOUT(linked->findChild<QPushButton*>("linkedDiffShowOriginal")->isEnabled(),15000);
                        linked_mapper.navigate(Rva{0x1010});QTRY_COMPARE(linked_mapper.session().page().requested.value,0x1010u);
                        audit.expect_effect("linked/button/linkedDiffShowOriginal","Opened Entry at RVA 4096",[&]{return linked_mapper.session().page().requested.value==0x1000;});
                    }
                    if(command=="linkedSymbolsShowOriginalAction"){linked_mapper.navigate(Rva{0x1010});QTRY_COMPARE_WITH_TIMEOUT(linked_mapper.session().page().requested.value,0x1010u,15000);}
                    if(command=="workspaceFind")f.window->findChild<QLineEdit*>("workspaceFilter")->clearFocus();
                    if(command=="diffNextSymbol" || command=="diffNextSymbolAction" || command=="diffPreviousSymbol" || command=="diffPreviousSymbolAction" || command.endsWith("UnmatchedSymbol")) {
                        f.open("_External");f.ready();f.window->set_size(DiffWorkspace::Symbol);
                        auto* page = f.window->symbol_page();
                        QTRY_COMPARE_WITH_TIMEOUT(testing::compare::WorkerProbe::audit_effects(*page).value("symbol/selected definition"),QString("_External"),15000);
                        const bool forward = command.contains("Next");
                        audit.expect_effect("symbol/" + live->kind + '/' + command,
                                            forward ? "Selected _ChangedData after _External" : "Selected Entry before _External",
                                            [page, forward] {
                                                const auto result = testing::compare::WorkerProbe::audit_effects(*page);
                                                return result.value("symbol/selected rebuilt name") == (forward ? "_ChangedData" : "Entry");
                                            });
                    }
                    if(command.contains("Difference") && command.startsWith("diff")) {
                        f.open("Entry");f.ready();auto* page=f.window->findChild<SymbolPage*>();
                        QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*page),15000);
                        check_difference_direction(*f.window->findChild<QTableView*>("diffRows"),
                                                   "symbol/" + live->kind + '/' + command, command.contains("Next"));
                    }
                    if(command.startsWith("originalPair") && (command.contains("Difference") || command.contains("Ctrl+Up") || command.contains("Ctrl+Down")))pair->findChild<QTableView*>("originalPairRows")->setCurrentIndex({});
                    if(command=="linkedDiffNextDifferenceAction" || command=="linkedDiffPreviousDifferenceAction" || command=="linkedDiffRows") {
                        linked->findChild<QCheckBox*>("linkedDiffFollowMapper")->setChecked(true);linked->follow_symbol("entry");QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*linked),15000);
                        linked_tabs->setCurrentIndex(2);auto* rows=linked->findChild<QTableView*>("linkedDiffRows");rows->setFocus();rows->setCurrentIndex({});
                    }
                    if (command.startsWith("linkedDiff") && command.contains("Difference"))
                        check_difference_direction(*linked->findChild<QTableView*>("linkedDiffRows"),
                                                   "linked/" + live->kind + '/' + command, command.contains("Next"));

                    if(command=="linkedDiffDataMode") {
                        linked->open_inputs(path_text(linked_root/"linked.exe"),path_text(linked_root/"linked.map"),path_text(linked_root/"inputs.json"));
                        linked->findChild<QLineEdit*>("linkedDiffUnit")->clear();linked->findChild<QLineEdit*>("linkedDiffBase")->clear();linked->findChild<QCheckBox*>("linkedDiffFollowMapper")->setChecked(true);linked->follow_symbol("data");
                        auto* mode = linked->findChild<QComboBox*>("linkedDiffDataMode");
                        QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*linked) && mode->isEnabled(),15000);
                        mode->setCurrentIndex(mode->findText("Hex"));
                        QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*linked) && mode->currentText() == "Hex", 15000);
                    }
                    if(command=="linkedSymbolsState")NativeEffectViews::scope_rows(*linked,true);
                    if(command=="linkedSymbolsScopes")NativeEffectViews::scope_rows(*linked);
                    if(command=="linkedSymbolsUnit")NativeEffectViews::scope_rows(*linked,true);
                    if(command=="linkedDiffInput") {
                        std::filesystem::copy_file(linked_root/"unit.obj",linked_root/"peer.obj",std::filesystem::copy_options::overwrite_existing);
                        {std::ofstream manifest(linked_root/"inputs.json");manifest<<R"({"schema":"diffzilla.link-inputs","schema_version":1,"inputs":[{"id":"unit","map_object":"unit.obj","path":"unit.obj"},{"id":"peer","map_object":"peer.obj","path":"peer.obj"}]})";}
                    }
                    if(command=="linkedImageNext" || command=="linkedImagePrevious" || command=="linkedImageShowAccounted" || command=="linkedImageUnexplainedOnly" || command=="linkedImageSection") {
                        linked->open_inputs(path_text(linked_root/"linked.exe"),path_text(linked_root/"linked.map"),path_text(linked_root/"inputs.json"));
                        QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*linked),15000);
                        linked_tabs->setCurrentIndex(3);auto* view=linked->findChild<QWidget*>("linkedImagePage");auto* sections=view->findChild<QComboBox*>("linkedImageSection");
                        sections->setCurrentIndex(command=="linkedImageSection"?1:command=="linkedImageNext"?0:sections->count()-1);view->findChild<QTableView*>("linkedImageRows")->setCurrentIndex({});
                        view->findChild<QCheckBox*>("linkedImageUnexplainedOnly")->setChecked(false);view->findChild<QCheckBox*>("linkedImageShowAccounted")->setChecked(false);
                        if(command!="linkedImageShowAccounted")view->findChild<QCheckBox*>("linkedImageShowAccounted")->setChecked(true);
                    }
                    if(command=="linkedDiffInput" || command=="linkedDiffUnits") {
                        linked->open_inputs(path_text(linked_root/"linked.exe"),path_text(linked_root/"linked.map"),path_text(linked_root/"inputs.json"));
                        QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*linked),15000);
                    }
                    if (command == "linkedDiffInput") {
                        auto* input = linked->findChild<QComboBox*>("linkedDiffInput");
                        QVERIFY(input->findData("unit") >= 0 && input->findData("peer") >= 0);
                        input->setCurrentIndex(input->findData("unit"));
                        linked->findChild<QCheckBox*>("linkedDiffFollowMapper")->setChecked(true);
                        linked->follow_symbol("entry");
                        QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*linked), 15000);
                        QCOMPARE(testing::compare::WorkerProbe::audit_effects(*linked).value("linked/request symbol input"),
                                 QString("unit"));
                        auto* compare = linked->findChild<QPushButton*>("linkedDiffCompareSymbol");
                        const auto requested = std::make_shared<bool>(false);
                        audit.expect_effect("linked/combo/linkedDiffInput",
                            "Selected peer, cleared the previous result, and submitted peer when Compare symbol was clicked",
                            [linked, input, compare, requested] {
                                auto state = testing::compare::WorkerProbe::audit_effects(*linked);
                                if (!*requested) {
                                    if (input->currentData().toString() != "peer" ||
                                        state.value("linked/selected symbol compared") != "false" || !compare->isEnabled())
                                        return false;
                                    *requested = true;
                                    compare->click();
                                    state = testing::compare::WorkerProbe::audit_effects(*linked);
                                }
                                return state.value("linked/request symbol input") == "peer";
                            });
                    }
                    if(command=="linkedDiffFollowMapper" || command=="linkedDiffFollowMapperAction") {
                        auto* box=linked->findChild<QCheckBox*>("linkedDiffFollowMapper");box->setChecked(true);linked->follow_symbol("entry");auto phase=std::make_shared<int>(0);
                        const auto toggle=[box,action=f.window->findChild<QAction*>(command),native_action=linked_workspace.findChild<QAction*>(command)] {if(native_action)native_action->trigger();else if(action)action->trigger();else box->click();};
                        audit.expect_effect("linked/"+QString(command.endsWith("Action")?"action/":"button/")+command,"Mapper selection ignored when off; selects data when on",[&,phase,toggle]{
                            auto* target=linked->findChild<QLineEdit*>("linkedDiffTarget");
                            if(*phase==0){linked->follow_symbol("data");if(target->text()!="entry")return false;toggle();linked->follow_symbol("data");*phase=1;}
                            return target->text()=="data";
                        });
                    }
                    if (command == "imageDiffUseNetworkPath")
                        network_fixture->window->set_size(DiffWorkspace::Project);
                    if (command == "linkedDiffUseNetworkPath")
                        network_fixture->window->set_size(DiffWorkspace::LinkedExe);
                    if (command == "useDiffUnitTypePdb")
                    {
                        f.window->set_size(DiffWorkspace::Symbol);
                        testing::compare::WorkerProbe::empty_type_pdb_override(*f.window->findChild<SymbolPage *>());
                    }
                    if (command.endsWith("DraftInputs"))
                    {
                        linked->open_inputs(path_text(linked_root / "linked.exe"),
                                            path_text(linked_root / "linked.map"), {});
                        QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*linked), 15000);
                        auto* field=linked->findChild<QLineEdit*>("linkedDiffInputs");
                        audit.expect_effect("linked/"+live->kind+"/"+command,"Drafted one native input list beside the MAP",[field]{const auto path=native_path(field->text());return field->text().contains("linked.link-inputs")&&std::filesystem::is_regular_file(path);});
                    }
                    if (QString::fromLatin1(map->destination) == "linkedDiffClearHighlight")
                    {
                        linked_tabs->setCurrentIndex(2);
                        linked->follow_symbol("entry");
                        QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*linked), 15000);
                        auto *rows = linked->findChild<QTableView *>("linkedDiffRows");
                        QVERIFY(rows->model()->rowCount() > 0);
                        const auto index = rows->model()->index(0, 0);
                        rows->setCurrentIndex(index);
                        rows->scrollTo(index);
                        QApplication::processEvents();
                        auto *delegate = dynamic_cast<DiffDelegate *>(rows->itemDelegate());
                        QVERIFY(delegate);
                        const auto area = rows->visualRect(index);
                        bool clicked = false;
                        int x_highlight = 0;
                        for (int x = area.left(); x < area.right(); ++x)
                            if (const auto *token = delegate->token_at(index, QPointF(x, area.center().y()));
                                token && token->kind != diff::TokenKind::Text)
                            {
                                QTest::mouseClick(rows->viewport(), Qt::LeftButton, Qt::NoModifier,
                                                  QPoint(x, area.center().y()));
                                clicked = true;
                                x_highlight = x;
                                break;
                            }
                        QCOMPARE(clicked, true);
                        QTRY_VERIFY_WITH_TIMEOUT(
                            (
                                [&]
                                {
                                    if (diffzilla::testing::compare::WorkerProbe::highlighted(*delegate))
                                        return true;
                                    QTest::mouseClick(rows->viewport(), Qt::LeftButton, Qt::NoModifier,
                                                      QPoint(x_highlight, area.center().y()));
                                    return diffzilla::testing::compare::WorkerProbe::highlighted(*delegate);
                                })(),
                            15000);
                        WorkspaceActionAudit disconnected;
                        QAction inert_clear("Unwired clear", linked);
                        inert_clear.setObjectName("linkedDiffClearHighlight");
                        QSignalSpy fired(&inert_clear, &QAction::triggered);
                        disconnected.action(inert_clear, "linked");
                        QCOMPARE(fired.count(), 1);
                        QCOMPARE(disconnected.errors(),
                                 QStringList{"Highlight was not cleared: linked/action/linkedDiffClearHighlight"});
                        QCOMPARE(diffzilla::testing::compare::WorkerProbe::highlighted(*delegate), true);
                    }
                    if(auto* widget=qobject_cast<QWidget*>(live->control)) {
                        native_views.prepare(widget);
                        if(native_views.owns(widget))audit.set_scope(native_views.image_rows.isAncestorOf(widget)?static_cast<QWidget*>(&native_views.image_rows):native_views.todo_rows.isAncestorOf(widget)?static_cast<QWidget*>(&native_views.todo_rows):(native_views.project_view && native_views.project_view->isAncestorOf(widget))?static_cast<QWidget*>(native_views.project_view.get()):native_views.resources.isAncestorOf(widget)?static_cast<QWidget*>(&native_views.resources):static_cast<QWidget*>(&native_views.imports));
                    }
                    if(command=="linkedImageRows")audit.expect_effect("linked/rows/linkedImageRows","Opened exactly range:audit:0 from its retained bytes",[&]{return native_views.opened_scope=="range:audit:0";});
                    if(command=="linkedTodoOpenUnexplained")audit.expect_effect("linked/button/linkedTodoOpenUnexplained","Requested the unexplained byte view for its one retained unexplained byte",[&]{return native_views.opened_unexplained;});
                    if(command=="linkedTodo")audit.expect_effect("linked/rows/linkedTodo","Opened the Data differs item range:audit:0",[&]{return native_views.opened_todo=="range:audit:0";});
                    if(command=="linkedDiffRuleFindings") {
                        linked->findChild<QCheckBox*>("linkedRule_coff_timestamp")->setChecked(true);
                        QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*linked),15000);
                        linked_tabs->setCurrentIndex(6);
                        QTRY_VERIFY_WITH_TIMEOUT(linked->findChild<QTableWidget*>("linkedDiffRuleFindings")->isVisible(),15000);
                    }
                    if(command=="linkedDiffSaveDefaults") {
                        // Off while the comparison that an earlier control started runs.
                        auto* defaults=qobject_cast<QPushButton*>(live->control);
                        QVERIFY(defaults);
                        QTRY_VERIFY2_WITH_TIMEOUT(defaults->isEnabled(),qPrintable(defaults->toolTip()),15000);
                    }
                    audit.control(*live);
                    if(command=="linkedDiffInput") {
                        {std::ofstream manifest(linked_root/"inputs.json");manifest<<R"({"schema":"diffzilla.link-inputs","schema_version":1,"inputs":[{"id":"unit","map_object":"unit.obj","path":"unit.obj"}]})";}
                        std::filesystem::remove(linked_root/"peer.obj");linked->open_inputs(path_text(linked_root/"linked.exe"),path_text(linked_root/"linked.map"),path_text(linked_root/"inputs.json"));QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*linked),15000);
                    }
                    if(!audit_saved_linked.empty()){testing::PdbDiffFixture::write(linked_root/"linked.exe",audit_saved_linked);audit_saved_linked.clear();linked->open_inputs(path_text(linked_root/"linked.exe"),path_text(linked_root/"linked.map"),path_text(linked_root/"inputs.json"));QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*linked),15000);}
                    if((command=="refreshMatchScoresAction" || command=="refreshUnitsButton") && !audit_saved_object.empty()) {
                        testing::PdbDiffFixture::write(f.data.object_path,audit_saved_object);audit_saved_object.clear();f.refresh();f.ready();
                    }
                    if(command=="showRawNamesAction") {audit_alias({});QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy(),15000);}
                    if(command=="diffTargetSelector" || command=="diffComparisonUnit") {f.open("Entry");f.ready();}
                    if(command=="diffFollowBranch" || command=="diffBranchBack") {f.open("Entry");f.ready();}
                    if(command.startsWith("diffPackage")) {f.window->findChild<QComboBox*>("diffTargetSource")->setCurrentIndex(0);f.open("Entry");f.ready();}

                    for (auto *options : f.window->findChildren<QDialog *>())
                        if (dynamic_cast<OptionsWindow *>(options))
                            options->close();
                    for (auto *options : linked_workspace.findChildren<QDialog *>())
                        if (dynamic_cast<OptionsWindow *>(options))
                            options->close();
                    if (!audit.contains(surface, QLatin1String(map->destination)))
                        unverified << surface + ':' + QLatin1String(map->destination);
                }
                for (const auto& entry : baseline)
                    if (needs_effect(entry))
                        for (const auto& map : workspace_actions)
                            if (entry.surface == map.surface && entry.kind == map.kind && entry.name == map.name &&
                                !audit.has_effect(destination_surface(map.size), QLatin1String(map.destination)))
                                unverified << "Enabled baseline line has no triggered effect: " + entry.key();
                if (const auto output = qEnvironmentVariable("DIFFZILLA_WORKSPACE_ACTION_EVIDENCE"); !output.isEmpty())
                {
                    QFile receipt(output + "." + QTest::currentTestFunction() + ".effects");
                    QVERIFY(receipt.open(QIODevice::WriteOnly));
                    receipt.write(audit.receipts().toUtf8());
                    QFile coverage(output + "." + QTest::currentTestFunction() + ".coverage.tsv");
                    QVERIFY(coverage.open(QIODevice::WriteOnly));
                    coverage.write(covered.join('\n').toUtf8());
                }
                QCOMPARE(covered.size(), baseline.size());
                const auto errors = audit.errors() + unverified;
                QVERIFY2(errors.isEmpty(), qPrintable(errors.join('\n')));
            }

            const Inventory small{{"diff", "menu/File", "action", "diffSave", "Save", "Ctrl+S", true},
                                  {"diff", "menu/File", "action", "diffRefreshAction", "Refresh", "F5", true}};
            const WorkspaceAction kept[] = {
                {"diff", "action", "diffSave", "workspaceSave", "File", WorkspacePlace::Symbol, false}};
            const Inventory broken{{"symbol", "menu/File", "action", "workspaceSave", "Save", "Ctrl+S", true},
                                   {"symbol", "menu/File", "action", "workspaceRefresh", "Refresh", "Ctrl+S", true}};
            const auto controls = workspace_problems(small, kept, broken);
            QCOMPARE(controls.size(), 2);
            QVERIFY(controls[0].startsWith("unmapped:"));
            QVERIFY(controls[1].startsWith("duplicate shortcut:"));
            // Exercised by the operand navigation, shared-window close and About tests.
            QSet<QString> mapped{"diffShowOperandInMapper", "aboutDiffzilla"};
            for (const auto *name : workspace_mapper_actions)
                mapped.insert(QLatin1String(name));
            for (const auto &map : workspace_actions)
                mapped.insert(QLatin1String(map.destination));
            for (const auto *name : workspace_added_actions)
                mapped.insert(QLatin1String(name));
            for (auto *action : f.window->findChildren<QAction *>())
                if (!action->objectName().isEmpty())
                    QVERIFY2(mapped.contains(action->objectName()) ||
                                 mapped.contains(action->property("workspaceActionAlias").toString()) ||
                                 std::ranges::any_of(workspace_actions, [&](const auto &map)
                                                     { return action->objectName() == QLatin1String(map.name); }),
                             qPrintable(action->objectName()));
        }
        catch (const std::exception &error)
        {
            QFAIL(error.what());
        }
#endif
    }
  private slots:
    void workspace_added_actions_are_exercised()
    {
        testing::workspace::Fixture f;
        f.open();
        f.ready();
        WorkspaceActionAudit audit;
        f.window->setAttribute(Qt::WA_DeleteOnClose, false);
        audit.set_scope(f.window.get());
        audit.observe_mapping([&]{return testing::compare::WorkerProbe::audit_mapping(f.context->session());});
        audit.prepare_actions([&](QAction& action){
            if(action.objectName()=="workspaceFind"){f.window->activateWindow();f.window->setFocus();QApplication::processEvents();}
        });
        audit.observe_external(
            [&]
            {
                QString values;
                for (const auto rva : f.navigated)
                    values += QString::number(rva.value) + ',';
                return values;
            });
        static std::atomic<unsigned> compared_selected=0,compared_other=0;
        const auto clear_observer=qScopeGuard([]{detail::set_output_read_observer(nullptr);});
        QStringList added_receipts;
        for (const auto *name : workspace_added_actions)
        {
            const auto destination = QString::fromLatin1(name);
            f.window->show();
            if (destination.startsWith("workspaceObject") || destination == "workspaceSizeAction2")
                f.window->set_size(DiffWorkspace::Object);
            else
                f.window->set_size(DiffWorkspace::Project);
            if (destination == "workspaceObjectPair")
            {
                f.write("PickerEntry");
                f.refresh();
            }
            if (destination.startsWith("workspaceNoPair"))
            {
                f.write("UnpairedEntry");
                f.refresh();
                f.ready();
                f.window->findChild<QTabBar *>("workspaceProjectTabs")->setCurrentIndex(DiffWorkspace::NoPairTab);
                select(*f.window->findChild<QTableView *>("workspaceProjectTable2"));
            }
            auto *tree = f.window->findChild<QTreeView *>("workspaceTree");
            f.window->findChild<QAction *>("workspaceTreeAction")->setChecked(true);
            tree->setCurrentIndex(
                static_cast<ObjectTreeFilter *>(tree->model())->mapFromSource(f.tree().find("one/item.obj")));
            if (destination.startsWith("workspaceObject"))
            {
                auto *rows = f.window->findChild<QTreeView *>("workspaceObjectRows");
                const auto group = destination == "workspaceObjectPair" ? 2 : 0;
                rows->setCurrentIndex(rows->model()->index(0, 0, rows->model()->index(group, 0)));
            }
            if (destination == "workspaceObjectPreviousSymbol")
            {
                auto *rows = f.window->findChild<QTreeView *>("workspaceObjectRows");
                rows->setCurrentIndex(rows->model()->index(0, 0, rows->model()->index(1, 0)));
            }
            if (destination == "workspaceSizeAction0")
                f.window->set_size(DiffWorkspace::Object);
            if (destination == "workspaceShowMapperAction")
            {
                f.window->set_size(DiffWorkspace::Object);
                auto *rows = f.window->findChild<QTreeView *>("workspaceObjectRows");
                rows->setCurrentIndex(rows->model()->index(0, 0, rows->model()->index(1, 0)));
            }
            if (destination == "workspaceBuildEverything")
                if (auto *dock = f.window->findChild<QDockWidget *>("diffBuildDock"))
                    dock->hide();
            auto *action = f.window->findChild<QAction *>(destination);
            QVERIFY2(action, name);
            if(destination=="workspaceObjectShowMapper" || destination=="workspaceShowMapperAction" || destination=="workspaceTreeShowMapper")f.navigated.clear();
            if (destination == "workspaceCompareEverythingAction")
            {
                const auto previous = f.window->frame();
                audit.expect_effect("workspace-added/action/workspaceCompareEverythingAction", "Published a new project comparison",
                    [&, previous] { return f.window->frame() && f.window->frame() != previous; });
            }
            if(destination=="workspaceCompareObject") {
                std::filesystem::create_directories(f.objects/"two");f.write("Peer","_PeerData",f.objects/"two/peer.obj");f.refresh();f.ready();
                QCOMPARE(f.window->frame()->document["inputs"].toArray().size(),2);
                tree->setCurrentIndex(static_cast<ObjectTreeFilter*>(tree->model())->mapFromSource(f.tree().find("one/item.obj")));
                const auto before=f.window->frame();compared_selected=compared_other=0;
                detail::set_output_read_observer(+[](detail::OutputRead kind,const std::filesystem::path& path){if(kind==detail::OutputRead::Object){if(path.filename()=="item.obj")++compared_selected;else ++compared_other;}});
                audit.expect_effect("workspace-added/action/workspaceCompareObject","Compared one/item.obj once; two/peer.obj not read",[&,before]{const auto frame=f.window->frame();return frame&&frame!=before&&frame->document["inputs"].toArray().size()==2&&compared_selected.load()==1&&compared_other.load()==0;});
            }
            if (destination == "workspaceRefreshOpenObjectOnly")
            {
                QVERIFY(action->isCheckable());
                QVERIFY(action->shortcut().isEmpty());
                QCOMPARE(action->text(), QString("Automatically refresh only the open object"));
                const auto menus = f.window->menuBar()->actions();
                QVERIFY(std::ranges::any_of(menus, [action](const QAction *entry) {
                    const auto *menu = entry->menu();
                    return menu && menu->title() == "View" && menu->actions().contains(action);
                }));
            }
            audit.action(*action, "workspace-added");
            added_receipts << destination;
            f.window->show();
            f.ready();
            if(destination=="workspaceCompareObject"){detail::set_output_read_observer(nullptr);QCOMPARE(compared_selected.load(),1u);QCOMPARE(compared_other.load(),0u);}
        }
        QCOMPARE(added_receipts.size(), 43);

        QVERIFY2(audit.errors().isEmpty(), qPrintable(audit.errors().join('\n')));
        if (const auto output = qEnvironmentVariable("DIFFZILLA_WORKSPACE_ACTION_EVIDENCE"); !output.isEmpty())
        {
            QFile receipt(output + ".added-effects");
            QVERIFY(receipt.open(QIODevice::WriteOnly));
            receipt.write(audit.receipts().toUtf8());
        }
    }
    void workspace_page_shortcuts_and_triggers()
    {
        try
        {
            testing::workspace::Fixture f;
            f.open();
            f.ready();
            auto *find = f.window->findChild<QAction *>("workspaceFind");
            QVERIFY(find);
            QCOMPARE(find->shortcutContext(), Qt::WidgetWithChildrenShortcut);
            auto *show = f.window->findChild<QToolButton *>("workspaceShowMapper");
            QVERIFY(show);
            QCOMPARE(show->text(), QString("Mapper"));
            QVERIFY(show->toolTip().contains("Ctrl+M"));
            for (const auto *name : workspace_mapper_actions)
                QVERIFY(!f.window->findChild<QAction *>(name));
            auto *settings = f.window->findChild<QToolButton *>("workspaceSettings");
            QVERIFY(settings);
            auto *tree = f.window->findChild<QTreeView *>("workspaceTree");
            tree->setCurrentIndex(
                static_cast<ObjectTreeFilter *>(tree->model())->mapFromSource(f.tree().find("one/item.obj")));
            f.window->set_size(DiffWorkspace::Project);
            find->trigger();
            QCOMPARE(f.window->focusWidget(), f.window->findChild<QLineEdit *>("workspaceFilter"));
            for (const auto size :
                 {DiffWorkspace::Project, DiffWorkspace::Object, DiffWorkspace::Symbol, DiffWorkspace::LinkedExe})
            {
                f.window->set_size(size);
                QHash<QString, QString> keys;
                for (auto *action : f.window->actions())
                    for (const auto &shortcut : action->shortcuts())
                    {
                        const auto key = shortcut.toString();
                        QCOMPARE(action->shortcutContext(), Qt::WidgetWithChildrenShortcut);
                        QVERIFY2(!keys.contains(key) || keys.value(key) == action->objectName(),
                                 qPrintable(key + ": " + keys.value(key) + " / " + action->objectName()));
                        keys.insert(key, action->objectName());
                    }
            }
            f.window->set_size(DiffWorkspace::Project);
            settings->click();
            auto *options = f.window->findChild<QDialog *>("settingsWindow");
            QVERIFY(options && options->isVisible());
            options->close();
            auto *open = f.window->findChild<QAction *>("workspaceOpenObject");
            QVERIFY(open);
            open->trigger();
            QCOMPARE(f.window->size(), DiffWorkspace::Object);
            auto *done = f.window->findChild<QAction *>("workspaceMarkObjectDone");
            QVERIFY(done);
            done->trigger();
            QTRY_VERIFY_WITH_TIMEOUT(f.context->session().info().dirty && !f.context->session().busy(), 15000);
            f.context->session().undo();
            f.ready();
        }
        catch (const std::exception &e)
        {
            QFAIL(e.what());
        }
    }
    void page_action_lists_agree_with_live_widgets()
    {
        auto context = std::make_shared<ProjectContext>();
        const auto check = [&](testing::compare::CompareHost &host)
        {
            const auto *list = host.current_actions();
            QVERIFY(list);
            QVERIFY(list->installed());
            QList<QAction *> expected;
            for (const auto &menu : list->menu_entries())
            {
                expected.append(menu->widget()->menuAction());
                QCOMPARE(menu->entries(), menu->widget()->actions());
            }
            QCOMPARE(expected, host.menuBar()->actions());
            QCOMPARE(list->shortcuts(), host.actions());
            for (const auto &context : list->contexts())
            {
                if (context.provider)
                    QCOMPARE(context.entries, context.provider->actions());
                if (context.popup)
                    QCOMPARE(context.entries, context.popup->actions());
            }
        };
        testing::compare::PageFixtureHost diff(testing::compare::Kind::Object, context, {});
        check(diff);
        testing::compare::PageFixtureHost image(testing::compare::Kind::Project, context, {});
        check(image);
        testing::compare::PageFixtureHost linked(testing::compare::Kind::Linked, context, {});
        check(linked);
    }
    void every_current_entry_is_reachable()
    {
        WorkspaceActionAudit::trace("legacy inventory: mapper fixture");
        // What the windows say while a wait below runs out: printed when it fails, not compared.
        const auto window_texts = [] {
            QStringList texts;
            for (auto *top : QApplication::topLevelWidgets()) {
                if (!top->isVisible())
                    continue;
                if (auto *window = qobject_cast<QMainWindow *>(top); window && window->statusBar())
                    texts << window->statusBar()->currentMessage();
                for (auto *label : top->findChildren<QLabel *>())
                    if (label->isVisible() && !label->text().isEmpty())
                        texts << label->objectName() + ": " + label->text();
            }
            return texts.join(" | ").toUtf8();
        };
        // QTRY_VERIFY2 drops its message when the wait runs out, so a failure prints the texts here.
        QElapsedTimer started;
        started.start();
        // Written straight to stderr, so it survives a kill at the CTest timeout, which drops buffered test messages.
        QTimer texts_timer;
        QByteArray last_texts;
        QObject::connect(&texts_timer, &QTimer::timeout, [&] {
            const auto texts = window_texts();
            if (texts == last_texts)
                return;
            last_texts = texts;
            std::fprintf(stderr, "[%lld ms] %s\n", static_cast<long long>(started.elapsed()), texts.constData());
            std::fflush(stderr);
        });
        texts_timer.start(5000);
        const auto report_on_failure = qScopeGuard([&] {
            if (QTest::currentTestFailed())
                qWarning("After %lld ms the windows say: %s", static_cast<long long>(started.elapsed()), window_texts().constData());
        });
        try
        {
            // Existing functional fixtures reach conditional actions in their real states.
            // All observed names and flags come from live product objects in those processes.
            WorkspaceActionAudit::trace("legacy inventory: launch functional fixtures");
            QTemporaryDir observations;
            QVERIFY(observations.isValid());
            struct FixtureProcess
            {
                QString suite, file;
                std::unique_ptr<QProcess> process;
                std::shared_ptr<QByteArray> output;
                QString program;
                QStringList arguments;
                // QtTest writes and flushes this file line by line, so it keeps what ran before a crash.
                QString test_log;
                qint64 finished_ms = -1;
            };
            std::vector<FixtureProcess> fixtures;
            QMap<QString, QStringList> functions;
            QFile fixture_list(QFileInfo(DIFFZILLA_COMPARE_BASELINE).dir().filePath("compare-action-fixtures.txt"));
            QVERIFY(fixture_list.open(QIODevice::ReadOnly | QIODevice::Text));
            for (const auto &line : QString::fromUtf8(fixture_list.readAll()).split('\n'))
                if (!line.isEmpty() && !line.startsWith('#'))
                {
                    const auto fields = line.split('\t');
                    QCOMPARE(fields.size(), 2);
                    functions[fields[0]].push_back(fields[1]);
                }
            QVERIFY(!functions.empty());
            for (auto group = functions.cbegin(); group != functions.cend(); ++group)
            {
                const auto suite = group.key();
                const auto cases = group.value();
                constexpr qsizetype cases_per_process = 4;
                for (qsizetype first = 0; first < cases.size(); first += cases_per_process) {
                    auto process = std::make_unique<QProcess>();
                    auto env = QProcessEnvironment::systemEnvironment();
                    const auto stem = observations.filePath(suite + '-' + QString::number(first));
                    const auto file = stem + ".tsv";
                    env.insert("DIFFZILLA_ACTION_PROBE", file);
                    env.remove("DIFFZILLA_ACTION_SNAPSHOT");
                    process->setProcessEnvironment(env);
                    process->setProcessChannelMode(QProcess::MergedChannels);
                    const auto program = QDir(QCoreApplication::applicationDirPath()).filePath(
                        QString("diffzilla_%1_tests.exe").arg(suite));
                    auto output = std::make_shared<QByteArray>();
                    auto *source = process.get();
                    QObject::connect(source, &QProcess::readyRead, source,
                                     [source, output] { *output += source->readAll(); });
                    const auto test_log = stem + ".log";
                    auto arguments = cases.mid(first, cases_per_process);
                    arguments << "-o" << QDir::toNativeSeparators(test_log) + ",txt" << "-o" << "-,txt";
                    fixtures.push_back({suite + '-' + QString::number(first), file, std::move(process), std::move(output),
                                        program, arguments, test_log});
                }
            }
            Inventory inventory;
            Inventory workspace_object_states;
            QTemporaryDir directory;
            QVERIFY(directory.isValid());
            testing::DiffFixture fixture(native_path(directory.path()), true);
            auto config = inventory_build_settings();
            fixture.project.diff_configuration = std::move(config);
            fixture.root = native_path(directory.path()) / "inventory-project";
            save_project_new(fixture.project, fixture.root);
            {
                std::ofstream source(native_path(directory.path()) / "u.cpp");
                source << "int synthetic;\n";
            }
            MainWindow mapper;
            mapper.show();
            mapper.open_project(path_text(fixture.root), path_text(fixture.image_path));
            QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
            mapper.activate_symbol("entry", Rva{0x1000});
            mapper.findChild<QAction *>("showDiffAction")->trigger();
            active();
            auto *object = mapper.comparison_workspace();
            QVERIFY(object);
            object->symbol_page()->follow_symbol("entry", "unit");
            object->symbol_page()->open_base(path_text(fixture.object_path));
            auto *rows = object->findChild<QTableView *>("diffRows");
            QTRY_VERIFY2_WITH_TIMEOUT(static_cast<DiffModel *>(rows->model())->result, window_texts().constData(), 15000);
            auto *panel = object->findChild<BuildPanel *>();
            QVERIFY(panel);
            QTRY_VERIFY_WITH_TIMEOUT(panel->findChild<QPushButton *>("runDiffBuild")->isEnabled() &&
                                         !panel->findChild<QLabel *>("diffBuildLine")->isHidden(),
                                     15000);
            observe_pages(inventory, *object, "diff");
            auto units = std::make_shared<std::vector<diff::UnitOverview>>();
            diff::UnitOverview unit;
            unit.id = "unit";
            unit.name = "Unit";
            unit.state = "differs";
            units->push_back(unit);
            object->symbol_page()->set_unit_scores(units);
            observe_pages(inventory, *object, "diff");
            for (const char *name : {"diffSymbols", "diffRows"})
            {
                auto *view = object->findChild<QAbstractItemView *>(name);
                select(*view);
                observe_provider(inventory, *view, "diff");
            }
            object->findChild<QTabBar *>("diffSidebarTabs")->setCurrentIndex(1);
            auto *unit_list = object->findChild<QListWidget *>("diffUnits");
            select(*unit_list);
            observe_provider(inventory, *unit_list, "diff");
            auto *listing = mapper.findChild<QTableView *>("listingView");
            QTRY_VERIFY_WITH_TIMEOUT(listing->model()->rowCount() > 0, 15000);
            select(*listing);
            observe_provider(inventory, *listing, "mapper");
            QList<QAction *> mapper_actions;
            for (const char *name :
                 {"showDiffAction", "showImageDiffAction", "showLinkedDiffAction", "refreshMatchScoresAction",
                  "followMatchScoresAction", "renameSymbolAction"})
            {
                auto *action = mapper.findChild<QAction *>(name);
                QVERIFY2(action, name);
                mapper_actions += action;
            }
            observe_actions(inventory, mapper_actions, "mapper", "menu and toolbar");
            auto *import_names = mapper.findChild<QAction *>("mapperImportNamesList");
            auto *quit = mapper.findChild<QAction *>("mapperQuitAction");
            auto *file_menu = mapper.menuBar()->actions().front()->menu();
            QVERIFY(import_names && quit && file_menu && file_menu->actions().contains(import_names) &&
                    file_menu->actions().contains(quit));
            observe_actions(inventory, {import_names, quit}, "mapper", "menu/File");
            mapper.findChild<QAction *>("refreshMatchScoresAction")->trigger();
            QTRY_VERIFY2_WITH_TIMEOUT(mapper.findChild<QPushButton *>("exportUnitsReportButton")->isEnabled(),
                                      window_texts().constData(), 15000);
            auto *overview = mapper.findChild<QTableView *>("unitsOverview");
            QVERIFY(overview);
            for (auto *parent = overview->parentWidget(); parent; parent = parent->parentWidget())
                if (auto *dock = qobject_cast<QDockWidget *>(parent))
                {
                    if (!dock->toggleViewAction()->isChecked())
                        dock->toggleViewAction()->trigger();
                    break;
                }
            for (const char *name :
                 {"createModuleButton", "refreshUnitsButton", "exportUnitsReportButton"})
            {
                auto *button = mapper.findChild<QPushButton *>(name);
                QVERIFY2(button, name);
                inventory.push_back({"mapper", "control", "button", name, button->text(),
                                     button->shortcut().toString(QKeySequence::PortableText), button->isEnabled(),
                                     probe_visible(button)});
            }
            auto *units_view = mapper.findChild<QTableView *>("unitsOverview");
            QVERIFY(units_view);
            inventory.push_back({"mapper",
                                 "control",
                                 "rows",
                                 "unitsOverview",
                                 {},
                                 {},
                                 units_view->isEnabled(),
                                 probe_visible(units_view)});
            mapper.findChild<QAction *>("showImageDiffAction")->trigger();
            active();
            auto *project = mapper.comparison_workspace();
            QVERIFY(project);
            project->project_page()->open_input(path_text(fixture.object_path));
            project->findChild<QTabBar*>("workspaceProjectTabs")->setCurrentIndex(DiffWorkspace::AllSymbolsTab);
            auto *project_rows = project->findChild<QTableView *>("imageDiffSymbols");
            QTRY_VERIFY_WITH_TIMEOUT(project_rows->model()->rowCount() > 0, 15000);
            select(*project_rows);
            QTRY_VERIFY_WITH_TIMEOUT(project->findChild<QAction *>("imageDiffOpenInDiff")->isEnabled(), 15000);
            observe_pages(inventory, *project, "image");
            observe_provider(inventory, *project_rows, "image");
            auto *ranges = project->findChild<QTableView *>("imageDiffRanges");
            QVERIFY(ranges);
            auto *image_tabs = project->findChild<QTabWidget *>("imageDiffTabs");
            QVERIFY(image_tabs);
            image_tabs->setCurrentIndex(1);
            select(*ranges);
            observe_provider(inventory, *ranges, "image");
            image_tabs->setCurrentIndex(0);
            project->findChild<QAction *>("imageDiffOpenInDiff")->trigger();
            auto row_view = testing::compare::object(mapper);
            QVERIFY(row_view);
            QTRY_VERIFY_WITH_TIMEOUT(row_view.status()->text().contains("100"), 15000);
            observe(inventory, *row_view, "diff");
            // Reach both Apply names paths in a state where the selected operand differs.
            {
                const auto image = load_pe(fixture.image_path);
                auto body = image.read(Rva{0x1000}, 6);
                Section section{"text", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{body}};
                const auto artifact = emit_coff(ExportPlan(
                    {section},
                    {{"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"text", 0}, 6},
                     {"external",
                      "_ChangedData",
                      SymbolBinding::External,
                      SymbolKind::Data,
                      UndefinedSymbol{Rva{0x2000}},
                      {}}},
                    {{"field", "text", 1, RelocationKind::Dir32, "external", 0}}));
                std::ofstream file(fixture.object_path, std::ios::binary);
                file.write(reinterpret_cast<const char *>(artifact.bytes.data()),
                           static_cast<std::streamsize>(artifact.bytes.size()));
                file.close();
                object->set_size(DiffWorkspace::Project);
                object->findChild<QTabBar *>("workspaceProjectTabs")->setCurrentIndex(DiffWorkspace::AllSymbolsTab);
                object->project_page()->open_input(path_text(fixture.object_path), "unit");
                active();
                auto* show_symbol = object->findChild<QAction *>("imageDiffOpenInDiff");
                QTRY_VERIFY_WITH_TIMEOUT(show_symbol->isEnabled(), 15000);
                show_symbol->trigger();
                auto *apply = object->findChild<QAction *>("diffApplyNames");
                QTRY_VERIFY_WITH_TIMEOUT(apply->isEnabled(), 15000);
                WorkspaceActionAudit::trace("legacy inventory: changed-object Apply names enabled");
                select(*rows);
                observe_pages(inventory, *object, "diff");
                bool reviewed = false;
                QTimer::singleShot(0,
                                   [&]
                                   {
                                       auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
                                       if (!dialog)
                                           return;
                                       // The buttons for the selected rows need a selection.
                                       if (auto *listed = dialog->findChild<QTableWidget *>("applyNamesRows")) listed->selectRow(0);
                                       observe(inventory, *dialog, "apply-names-dialog");
                                       reviewed = true;
                                       dialog->reject();
                                   });
                apply->trigger();
                QVERIFY(reviewed);
                auto *fix = object->findChild<QPushButton *>("diffApplyNameFix");
                QTRY_VERIFY_WITH_TIMEOUT(fix->isVisible() && fix->isEnabled(), 15000);
                observe_provider(inventory, *rows, "diff");
                bool applied = false;
                QTimer::singleShot(0,
                                   [&]
                                   {
                                       auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
                                       if (!dialog)
                                           return;
                                       auto *button = dialog->findChild<QPushButton *>("applyNamesApply");
                                       if (button && button->isEnabled())
                                       {
                                           applied = true;
                                           button->click();
                                       }
                                       else
                                           dialog->reject();
                                   });
                fix->click();
                QVERIFY(applied);
                QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().can_undo, 15000);
                observe_pages(inventory, *object, "diff");
                mapper.session().undo();
                QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy(), 15000);
                observe_pages(inventory, *object, "diff");
                QTRY_VERIFY_WITH_TIMEOUT(testing::compare::WorkerProbe::idle(*object->symbol_page()), 15000);
                QTRY_VERIFY_WITH_TIMEOUT(object->findChild<QAction *>("diffRenameSymbol")->isEnabled(), 15000);
                bool renamed = false;
                QTimer::singleShot(0,
                                   [&]
                                   {
                                       auto *dialog = qobject_cast<QInputDialog *>(QApplication::activeModalWidget());
                                       if (dialog)
                                       {
                                           renamed = true;
                                           dialog->setTextValue("RenamedEntry");
                                           dialog->accept();
                                       }
                                   });
                object->findChild<QAction *>("diffRenameSymbol")->trigger();
                QVERIFY(renamed);
                QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy(), 15000);
                mapper.session().undo();
                QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy(), 15000);
            }
            mapper.compare_original_range(Rva{0x1000}, 6, "1010+6");
            QTRY_VERIFY_WITH_TIMEOUT(mapper.findChild<OriginalPairWindow *>(), 15000);
            auto *pair = mapper.findChild<OriginalPairWindow *>();
            QTRY_VERIFY2_WITH_TIMEOUT(pair->findChild<QLabel *>("originalPairScore")->text().contains("Match"),
                                      qPrintable(pair->findChild<QLabel *>("originalPairScore")->text()), 15000);
            observe(inventory, *pair, "original-pair");
            audit_shared_row_menu(inventory, *pair, "original-pair");
            {
                QTemporaryDir linked_directory;
                const auto root = native_path(linked_directory.path()) / "linked";
                testing::emit_link_symbol_fixture(root);
                MainWindow linked_mapper;
                linked_mapper.show();
                linked_mapper.open_project(path_text(root / "project"), path_text(root / "original.exe"));
                QTRY_VERIFY_WITH_TIMEOUT(linked_mapper.session().info().loaded && !linked_mapper.session().busy(),
                                         15000);
                linked_mapper.findChild<QAction *>("showLinkedDiffAction")->trigger();
                active();
                auto *linked = linked_mapper.comparison_workspace();
                QVERIFY(linked);
                linked->linked_page()->open_inputs(path_text(root / "linked.exe"), path_text(root / "linked.map"),
                                    path_text(root / "inputs.json"));
                QTRY_VERIFY_WITH_TIMEOUT(linked->findChild<QLabel *>("linkedDiffStatus")->text().startsWith("Ready:"),
                                         15000);
                linked->linked_page()->follow_symbol("entry");
                QTRY_VERIFY_WITH_TIMEOUT(linked->findChild<QTableView *>("linkedDiffRows")->model()->rowCount() > 0,
                                         15000);
                observe_pages(inventory, *linked, "linked");
                auto *tabs = linked->findChild<QTabWidget *>("linkedDiffTabs");
                tabs->setCurrentIndex(2);
                audit_shared_row_menu(inventory, *linked->linked_page(), "linked");
                const int tab = tabs->currentIndex();
                tabs->setCurrentIndex(3);
                auto *section = linked->findChild<QComboBox *>("linkedImageSection");
                const int previous = section->currentIndex(), raw = section->findText("Raw ranges");
                QVERIFY(raw >= 0);
                section->setCurrentIndex(raw);
                QVERIFY(linked->findChild<QTableWidget *>("linkedDiffRanges")->isVisible());
                observe(inventory, *linked, "linked");
                section->setCurrentIndex(previous);
                tabs->setCurrentIndex(tab);
                for (const char *name : {"linkedDiffUnits", "linkedSymbols", "linkedImageRows"})
                {
                    auto *view = linked->findChild<QAbstractItemView *>(name);
                    QVERIFY2(view, name);
                    if (QString::fromLatin1(name) == "linkedImageRows")
                    {
                        tabs->setCurrentIndex(3);
                        auto *whole = dynamic_cast<LinkedImageView *>(linked->findChild<QWidget *>("linkedImagePage"));
                        QVERIFY(whole);
                        QTRY_VERIFY_WITH_TIMEOUT(whole->show_place(0x1000, 0x1000), 15000);
                    }
                    select(*view);
                    observe_provider(inventory, *view, "linked");
                }
                observe_pages(inventory, *linked, "linked");
                auto preferences = linked_mapper.session().info().diff_configuration.preferences();
                preferences.name = !preferences.name;
                linked_mapper.session().update_diff_configuration(
                    with_diff_preferences(linked_mapper.session().info().diff_configuration, preferences),
                    linked_mapper.session().info().generation);
                QTRY_VERIFY_WITH_TIMEOUT(linked->findChild<QAction*>("workspaceUndo")->isEnabled(), 15000);
                observe(inventory, *linked, "linked");
                linked_mapper.session().undo();
                QTRY_VERIFY_WITH_TIMEOUT(linked->findChild<QAction*>("workspaceRedo")->isEnabled(), 15000);
                observe(inventory, *linked, "linked");

                auto& session = linked_mapper.session();
                auto network_config = with_diff_setting(session.info().diff_configuration, {"linked", "image_path"},
                    std::string("//synthetic.invalid/share/linked.exe"), DiffSettingsFile::ThisMachine);
                session.update_diff_configuration(network_config, session.info().generation);
                auto *settings = linked->findChild<QPushButton *>("linkedDiffBannerSettings");
                QVERIFY(settings);
                QTRY_VERIFY_WITH_TIMEOUT(settings->isVisible(), 15000);
                observe(inventory, *linked, "linked");
            }
            {
                testing::workspace::Fixture catalog(false, false, true);
                catalog.open();
                catalog.ready();
                catalog.window->set_size(DiffWorkspace::Object);
                active();
                auto* object_rows = catalog.window->findChild<QTreeView*>("workspaceObjectRows");
                object_rows->setCurrentIndex(object_rows->model()->index(0, 0, object_rows->model()->index(0, 0)));
                observe_provider(workspace_object_states, *object_rows, "object");
                auto* tree = catalog.window->findChild<QTreeView*>("workspaceTree");
                const auto index = static_cast<ObjectTreeFilter*>(tree->model())->mapFromSource(
                    catalog.tree().find("one/item.obj"));
                QVERIFY(index.isValid());
                tree->setCurrentIndex(index);
                observe_provider(workspace_object_states, *tree, "object");
                observe(workspace_object_states, *catalog.window, "object");
            }
            {
                QTemporaryDir data_directory;
                testing::PdbDiffFixture data(native_path(data_directory.path()));
                MainWindow data_mapper;
                data_mapper.show();
                data_mapper.open_project(path_text(data.root), path_text(data.image_path));
                QTRY_VERIFY_WITH_TIMEOUT(data_mapper.session().info().loaded && !data_mapper.session().busy(), 15000);
                data_mapper.findChild<QAction *>("showDiffAction")->trigger();
                auto data_diff = testing::compare::object(data_mapper);
                data_diff.follow_symbol("record", "unit");
                data_diff.open_object(path_text(data.comdat_path));
                active();
                QTRY_VERIFY_WITH_TIMEOUT(data_diff.status()->text().contains("strict"), 15000);
                observe_pages(inventory, *data_diff.operator->(), "diff");
                data_mapper.findChild<QAction *>("showImageDiffAction")->trigger();
                auto data_image = testing::compare::project(data_mapper);
                data_image.open_input(path_text(data.comdat_path), "unit");
                active();
                QTRY_VERIFY_WITH_TIMEOUT(data_image->findChild<QAction *>("imageDiffOpenInDiff")->isEnabled(), 15000);
                data_image->findChild<QAction *>("imageDiffOpenInDiff")->trigger();
                auto data_view = testing::compare::object(data_mapper);
                QVERIFY(data_view);
                auto *mode = data_view.findChild<QComboBox *>("diffDataMode");
                QTRY_VERIFY_WITH_TIMEOUT(mode->isEnabled(), 15000);
                for (const auto [index, name] : {std::pair{1, "diffWordSize"}, std::pair{2, "diffStringEncoding"}})
                {
                    mode->setCurrentIndex(index);
                    QTRY_VERIFY_WITH_TIMEOUT(data_view.findChild<QComboBox *>(name)->isVisible(), 15000);
                    observe_pages(inventory, *data_view, "diff");
                }
            }
            if (const auto snapshot = qEnvironmentVariable("DIFFZILLA_ACTION_SNAPSHOT"); !snapshot.isEmpty())
            {
                QFile out(snapshot + ".parent");
                QVERIFY(out.open(QIODevice::WriteOnly));
                out.write(serialize(inventory).toUtf8());
            }
            // The fixtures start after the steps above: on a machine with few processors, starting a dozen GUI
            // processes at once stalled those steps past their deadlines, even at a lower priority.
            // One fixture per processor at a time: a dozen at once on a 4-processor runner kept some of them
            // waiting past their own deadlines.
            const auto at_once = static_cast<std::size_t>(
                std::max(2, qEnvironmentVariableIntValue("DIFFZILLA_INVENTORY_FIXTURES_AT_ONCE") > 0
                                ? qEnvironmentVariableIntValue("DIFFZILLA_INVENTORY_FIXTURES_AT_ONCE")
                                : QThread::idealThreadCount()));
            std::fprintf(stderr, "[%lld ms] Own steps done, starting %zu fixture processes, %zu at a time\n",
                         static_cast<long long>(started.elapsed()), fixtures.size(), at_once);
            std::fflush(stderr);
            std::size_t next = 0;
            const auto start_next = [&] {
                if (next == fixtures.size())
                    return;
                auto &run = fixtures[next++];
                run.process->start(run.program, run.arguments);
            };
            // The handlers below use start_next, which ends with this scope; a process killed later must not call it.
            const auto disconnect = qScopeGuard([&] {
                for (auto &run : fixtures)
                    QObject::disconnect(run.process.get(), nullptr, run.process.get(), nullptr);
            });
            for (auto &run : fixtures) {
                QObject::connect(run.process.get(), &QProcess::finished, run.process.get(), [&started, &run, &start_next] {
                    run.finished_ms = started.elapsed();
                    std::fprintf(stderr, "[%lld ms] Fixture %s finished\n", static_cast<long long>(run.finished_ms),
                                 run.suite.toUtf8().constData());
                    std::fflush(stderr);
                    start_next();
                });
                // A process that cannot start never finishes, so the next one starts here instead.
                QObject::connect(run.process.get(), &QProcess::errorOccurred, run.process.get(), [&run, &start_next](QProcess::ProcessError error) {
                    if (error == QProcess::FailedToStart) { run.finished_ms = 0; start_next(); }
                });
            }
            for (std::size_t n = 0; n < at_once; ++n)
                start_next();
            QVERIFY(QTest::qWaitFor(
                [&]
                {
                    // A process not started yet is not running either.
                    return next == fixtures.size() && std::ranges::all_of(fixtures, [](const auto &run)
                                               { return run.process->state() == QProcess::NotRunning; });
                },
                115000));
            QSet<QString> enabled, visible;
            QStringList evidence;
            Inventory functional_states;
            for (auto &run : fixtures)
            {
                const auto output = *run.output + run.process->readAll();
                if (run.process->exitStatus() != QProcess::NormalExit || run.process->exitCode() != 0) {
                    if (const auto path = qEnvironmentVariable("DIFFZILLA_AUDIT_TRACE"); !path.isEmpty()) {
                        QFile child_log(path + '.' + run.suite + ".log");
                        if (child_log.open(QIODevice::WriteOnly))
                            child_log.write(output);
                    }
                    qWarning().noquote() << run.suite << QString::fromLocal8Bit(output);
                    // The file log keeps what QtTest wrote even when the process dies; an empty one means it
                    // ended before the first test function started.
                    QByteArray test_log = "(no file log: the process ended before QtTest opened it)";
                    if (QFile file(run.test_log); file.open(QIODevice::ReadOnly))
                        test_log = file.readAll();
                    // Also straight to stderr: the test log may keep only the first line of a long message.
                    std::fprintf(stderr,
                                 "Fixture %s ended with status %d and exit code %d (0x%08X) at %lld ms after %s\n"
                                 "--- process output ---\n%s\n--- QtTest file log ---\n%s\n--- end ---\n",
                                 run.suite.toUtf8().constData(), static_cast<int>(run.process->exitStatus()),
                                 run.process->exitCode(), static_cast<unsigned>(run.process->exitCode()),
                                 static_cast<long long>(run.finished_ms), run.arguments.join(' ').toUtf8().constData(),
                                 output.constData(), test_log.constData());
                    std::fflush(stderr);
                }
                QCOMPARE(run.process->exitStatus(),QProcess::NormalExit);
                QVERIFY2(run.process->exitCode()==0,output.constData());
                QFile facts(run.file);
                QVERIFY2(facts.open(QIODevice::ReadOnly), (run.suite.toUtf8() + " wrote no facts\n" + output).constData());
                for (const auto &line : QString::fromUtf8(facts.readAll()).split('\n'))
                {
                    const auto fields = line.split('\t');
                    if (fields.size() != 8)
                        continue;
                    const auto key = fields[0] + '\t' + fields[1] + '\t' + fields[2];
                    if (fields[3] == "1")
                        enabled.insert(key);
                    if (fields[4] == "1")
                        visible.insert(key);
                    functional_states.push_back({fields[0], {}, fields[2], fields[1], fields[6], fields[7],
                                                 fields[3] == "1", fields[4] == "1"});
                    evidence.push_back(run.suite + '\t' + line);
                }
            }
            for (auto &entry : inventory)
            {
                const auto key =
                    entry.surface + '\t' + entry.name + '\t' + (entry.kind == "action" ? "action" : "widget");
                entry.enabled |= enabled.contains(key);
                entry.visible |= visible.contains(key);
            }
            if (const auto proof = qEnvironmentVariable("DIFFZILLA_ACTION_EVIDENCE"); !proof.isEmpty())
            {
                QFile out(proof);
                QVERIFY(out.open(QIODevice::WriteOnly));
                out.write(evidence.join('\n').toUtf8());
            }
            if (const auto snapshot = qEnvironmentVariable("DIFFZILLA_ACTION_SNAPSHOT"); !snapshot.isEmpty())
            {
                QFile out(snapshot);
                QVERIFY(out.open(QIODevice::WriteOnly));
                out.write(serialize(inventory).toUtf8());
            }
            for (const auto &run : fixtures)
            {
                const auto output = *run.output;
                QVERIFY2(run.process->exitStatus() == QProcess::NormalExit && run.process->exitCode() == 0,
                         output.constData());
            }
            QSet<QString> guarded_build_controls;
            QFile conditions(QFileInfo(DIFFZILLA_COMPARE_BASELINE).dir().filePath("compare-action-conditions.txt"));
            QVERIFY(conditions.open(QIODevice::ReadOnly));
            for (const auto &line : QString::fromUtf8(conditions.readAll()).split('\n'))
                if (!line.isEmpty() && !line.startsWith('#'))
                {
                    const auto fields = line.split('\t');
                    QCOMPARE(fields.size(), 3);
                    QVERIFY(!fields[2].isEmpty());
                    const auto slot = fields[1].section('.', 1) + "()";
                    QVERIFY(metaObject()->indexOfSlot(slot.toUtf8().constData()) >= 0);
                    guarded_build_controls.insert(fields[0]);
                }
            const auto moved = [](const auto &entry)
            { return entry.surface == "diff" || entry.surface == "image" || entry.surface == "linked"; };
            QStringList unexercised;
            for (const auto &entry : inventory)
                if (!moved(entry) && !entry.enabled && (entry.kind == "action" || entry.kind == "menu" || entry.kind == "button" ||
                                       entry.kind == "combo" || entry.kind == "field"))
                    if (!guarded_build_controls.contains(entry.name))
                        unexercised += entry.key();
            QVERIFY2(unexercised.empty(), qPrintable("No enabled-state fixture: " + unexercised.join('\n')));
            QFile baseline(DIFFZILLA_COMPARE_BASELINE);
            QVERIFY(baseline.open(QIODevice::ReadOnly));
            auto expected = parse(QString::fromUtf8(baseline.readAll()));
            QFile additions(QFileInfo(DIFFZILLA_COMPARE_BASELINE).dir().filePath("settings-build-actions.txt"));
            QVERIFY(additions.open(QIODevice::ReadOnly));
            functional_states += inventory;
            functional_states += workspace_object_states;
            const auto moved_errors = moved_control_contracts(expected, functional_states);
            if (const auto output = qEnvironmentVariable("DIFFZILLA_WORKSPACE_ACTION_EVIDENCE"); !output.isEmpty()) {
                QFile contracts(output + ".moved-controls.tsv");
                QVERIFY(contracts.open(QIODevice::WriteOnly));
                contracts.write(moved_errors.join('\n').toUtf8());
            }
            QVERIFY2(moved_errors.isEmpty(), qPrintable(moved_errors.join('\n')));
            expected.removeIf(moved);
            for (const auto &entry : parse(QString::fromUtf8(additions.readAll())))
            {
                if (!moved(entry))
                {
                    expected += entry;
                    continue;
                }
                const auto actual = std::ranges::find_if(inventory, [&](const auto &candidate)
                    { return entry.surface == candidate.surface && entry.kind == candidate.kind &&
                             entry.name == candidate.name; });
                QVERIFY2(actual != inventory.end(), qPrintable(entry.key()));
                QCOMPARE(actual->text, entry.text);
                QCOMPARE(actual->shortcuts, entry.shortcuts);
                QVERIFY2(!entry.enabled || actual->enabled, qPrintable(entry.key()));
                QVERIFY2(!entry.visible || actual->visible, qPrintable(entry.key()));
            }
            inventory.removeIf(moved);
            const auto errors = problems(expected, inventory);
            QVERIFY2(errors.isEmpty(), qPrintable(errors.join('\n')));
        }
        catch (const std::exception &error)
        {
            QFAIL(error.what());
        }
    }
    void storage_is_private_to_each_process()
    {
        QStringList directories;
        for (int n = 0; n < 2; ++n) {
            QProcess process;
            process.start(QCoreApplication::applicationFilePath(), {"--inventory-storage-paths"});
            QVERIFY(process.waitForFinished());
            QCOMPARE(process.exitStatus(), QProcess::NormalExit);
            QCOMPARE(process.exitCode(), 0);
            const auto paths = QString::fromUtf8(process.readAllStandardOutput()).trimmed().split('\n');
            QCOMPARE(paths.size(), 3);
            const auto root = QDir::cleanPath(paths[0].trimmed());
            QVERIFY2(QDir::cleanPath(paths[1].trimmed()).startsWith(root + '/'), qPrintable(paths[1]));
            QVERIFY2(QDir::cleanPath(paths[2].trimmed()).startsWith(root + '/'), qPrintable(paths[2]));
            QVERIFY(!QFileInfo::exists(root));
            directories.append(root);
        }
        QVERIFY(directories[0] != directories[1]);
    }
    void conditional_build_controls_are_reachable()
    {
        try {
            check_conditional_build_controls();
        } catch (const std::exception& error) {
            qCritical().noquote() << typeid(error).name() << error.what();
            QFAIL(error.what());
        }
    }

  private:
    void check_conditional_build_controls()
    {
        Inventory inventory;
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(native_path(directory.path()), true);
        fixture.project.diff_configuration = inventory_build_settings();
        fixture.root = native_path(directory.path()) / "inventory-project";
        save_project_new(fixture.project, fixture.root);
        {
            std::ofstream source(native_path(directory.path()) / "u.cpp");
            source << "int synthetic;\n";
        }
        MainWindow mapper;
        mapper.show();
        mapper.open_project(path_text(fixture.root), path_text(fixture.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction *>("showDiffAction")->trigger();
        active();
        auto *object = mapper.comparison_workspace();
        QVERIFY(object);
        object->symbol_page()->follow_symbol("entry", "unit");
        object->symbol_page()->open_base(path_text(fixture.object_path));
        auto *rows = object->findChild<QTableView *>("diffRows");
        QTRY_VERIFY_WITH_TIMEOUT(static_cast<DiffModel *>(rows->model())->result, 15000);
        auto *panel = object->findChild<BuildPanel *>();
        QVERIFY(panel);
        testing::compare::WorkerProbe::coordination_root(*panel,directory.filePath("coordination"));
        qInfo().noquote() << "Build coordination:" << panel->coordination_directory();
        // Both commands come from diff.toml: approve them on this machine, as Approve all does.
        const auto& settings = mapper.session().info().diff_configuration;
        {
            SettingsApprovalStore store;
            auto approvals = build_approvals(store, mapper.session().info().root);
            approvals.approve("object_command", settings.object_command(), settings.run_in());
            approvals.approve("command", settings.command(), settings.run_in());
            store.sync();
        }
        QTRY_VERIFY_WITH_TIMEOUT(panel->findChild<QLabel *>("diffBuildLine")->text().contains("--inventory-no-op"), 15000);
        QObject blocked_reader;
        output_reads().register_reader(&blocked_reader, [] { return false; });
        panel->run();
        QTRY_VERIFY2_WITH_TIMEOUT(panel->findChild<QPushButton *>("cancelDiffBuild")->isEnabled(),
                                  qPrintable(panel->findChild<QLabel *>("diffBuildStatus")->text()), 15000);
        observe_pages(inventory, *object, "diff");
        auto *cancel = panel->findChild<QPushButton *>("cancelDiffBuild");
        EffectReceipt cancelled(cancel);
        cancel->click();
        QTRY_VERIFY_WITH_TIMEOUT(!panel->running() && panel->findChild<QPushButton *>("runDiffBuild")->isEnabled(),
                                 15000);
        cancelled.write("Stopped the running build, and Build can start again.");
        QVERIFY(panel->findChild<QCheckBox *>("buildOnSourceChange")->isEnabled());
        auto* watch=panel->findChild<QCheckBox*>("buildOnSourceChange");QVERIFY(!panel->watching_sources());watch->click();
        QTRY_VERIFY_WITH_TIMEOUT(panel->watching_sources(),15000);watch->click();QVERIFY(!panel->watching_sources());
        observe_pages(inventory, *object, "diff");
        // Forgetting approvals makes the next build ask; Cancel starts nothing.
        forget_build_approvals(mapper.session().info().root);
        bool asked = false;
        QTimer::singleShot(0, panel, [&] {
            if (auto* dialog = panel->findChild<QDialog*>("buildApprovalDialog")) {
                asked = dialog->windowTitle() == "Run this build command from the project?";
                dialog->reject();
            }
        });
        panel->run();
        QVERIFY(asked);
        QVERIFY(!panel->running());
        output_reads().remove_reader(&blocked_reader);
        active();
        QTRY_VERIFY_WITH_TIMEOUT(static_cast<DiffModel *>(rows->model())->result &&
                                     !object->findChild<QLabel *>("diffStatus")->property("outOfDate").toBool(),
                                 15000);
    }
  private slots:
    void negative_controls_detect_removal_rename_disable_and_shortcut_loss()
    {
        const Inventory baseline{{"diff", "menu", "action", "save", "Save", "Ctrl+S", true},
                                 {"diff", "menu", "action", "refresh", "Refresh", "F5", true}};
        auto altered = baseline;
        altered.removeLast();
        QCOMPARE(problems(baseline, altered).size(), 1);
        altered = baseline;
        altered[0].text = "Store";
        QCOMPARE(problems(baseline, altered), QStringList{"renamed: " + baseline[0].key()});
        altered = baseline;
        altered[0].enabled = false;
        QCOMPARE(problems(baseline, altered), QStringList{"disabled: " + baseline[0].key()});
        altered = baseline;
        altered[0].shortcuts.clear();
        QCOMPARE(problems(baseline, altered), QStringList{"shortcut: " + baseline[0].key()});
        MainWindow mapper;
        mapper.show();
        mapper.findChild<QAction *>("showDiffAction")->trigger();
        // The menu comes from the comparison page.
        auto *window = new testing::compare::PageFixtureHost(testing::compare::Kind::Object, std::make_shared<ProjectContext>(), [](Rva) {}, &mapper);
        window->show();
        auto *close = window->findChild<QAction *>("diffCloseAction");
        QVERIFY(close);
        auto *menu = window->findChild<QMenu *>("diffFileMenu");
        QVERIFY(menu);
        const auto collect = [&]
        {
            Inventory value;
            observe(value, *window, "diff");
            return value;
        };
        const auto real = collect();
        QVERIFY(close->isEnabled() && close->isVisible() && !close->shortcuts().empty());
        menu->removeAction(close);
        QVERIFY(!problems(real, collect()).empty());
        menu->addAction(close);
        const auto label = close->text();
        close->setText("Changed close label");
        QVERIFY(!problems(real, collect()).empty());
        close->setText(label);
        close->setEnabled(false);
        QVERIFY(!problems(real, collect()).empty());
        close->setEnabled(true);
        close->setVisible(false);
        QVERIFY(!problems(real, collect()).empty());
        close->setVisible(true);
        const auto keys = close->shortcuts();
        close->setShortcuts({});
        QVERIFY(!problems(real, collect()).empty());
        close->setShortcuts(keys);
        QVERIFY(problems(real, collect()).empty());
        Inventory menu_baseline;
        observe(menu_baseline, *window, "diff");
        menu->menuAction()->setEnabled(false);
        Inventory disabled_menu;
        observe(disabled_menu, *window, "diff");
        QVERIFY(!problems(menu_baseline, disabled_menu).empty());
        menu->menuAction()->setEnabled(true);
        menu->menuAction()->setVisible(false);
        Inventory hidden_menu;
        observe(hidden_menu, *window, "diff");
        QVERIFY(!problems(menu_baseline, hidden_menu).empty());
        menu->menuAction()->setVisible(true);
        QVERIFY_EXCEPTION_THROWN(testing::compare::object(mapper).open_root("unused"), std::logic_error);
    }
};
int main(int argc, char **argv)
{
    if (argc > 1 && std::string_view(argv[1]) == "--inventory-no-op")
        return 0;
    QCoreApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    QApplication app(argc, argv);
    QTemporaryDir preferences;
    QCoreApplication::setOrganizationName("diffzilla-tests");
    QCoreApplication::setApplicationName("action-inventory");
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, preferences.path());
    if (argc == 2 && std::string_view(argv[1]) == "--inventory-storage-paths") {
        BuildPanel panel({}, [] { return false; });
        QTextStream(stdout) << QDir::tempPath() << '\n' << QSettings().fileName()
                            << '\n' << panel.coordination_directory() << Qt::endl;
        return 0;
    }
    ActionInventoryTests tests;
    try {
        return QTest::qExec(&tests, argc, argv);
    } catch (const std::exception& error) {
        qCritical().noquote() << typeid(error).name() << error.what();
        return 1;
    } catch (...) {
        qCritical().noquote() << "Unknown exception (no std::exception type or what())";
        return 1;
    }
}
#include "gui_action_inventory_tests.moc"
