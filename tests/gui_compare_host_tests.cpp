#include "gui_compare_access.hpp"
#include "gui_workspace_fixture.hpp"
#include <QSplitter>
#include <QDockWidget>
#include <QTableView>
#include <QHeaderView>
#include <QStandardItemModel>
#include <QTimer>
#include <QMenuBar>
#include <QStatusBar>
#include <QStackedWidget>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSettings>
#include <QTemporaryDir>
#include <QLineEdit>
#include <QListWidget>
#include <QtTest>
using namespace diffzilla::gui;
using diffzilla::testing::compare::CompareHost;
using diffzilla::testing::compare::Kind;
using diffzilla::testing::compare::PageFixtureHost;
class CompareHostTests : public QObject {
    Q_OBJECT
    void check(CompareHost& host, QWidget& page, CompareActionList& list) {
        auto* stack=qobject_cast<QStackedWidget*>(host.centralWidget());QVERIFY(stack);
        QCOMPARE(stack->currentWidget(),&page);QCOMPARE(host.current_page(),&page);QVERIFY(list.installed());
        QList<QAction*> menus;for(const auto& menu:list.menu_entries()) {
            menus.append(menu->widget()->menuAction());QCOMPARE(menu->widget()->actions(),menu->entries());
            for(auto* action:menu->entries())QCOMPARE(action->shortcutContext(),Qt::WidgetWithChildrenShortcut);
        }
        QCOMPARE(host.menuBar()->actions(),menus);QCOMPARE(host.actions(),list.shortcuts());
        for(const auto& dock:list.docks()){QCOMPARE(dock.widget->parentWidget(),&host);QVERIFY(host.dockWidgetArea(dock.widget)!=Qt::NoDockWidgetArea);}
        for(const auto& item:list.status_items())QCOMPARE(item.widget->parentWidget(),host.statusBar());
    }
private slots:
    void isolated_host_is_test_support_only() {
        const auto path = QFINDTESTDATA("../src/gui/diff_chrome.hpp");
        QFile chrome(path);
        QVERIFY(chrome.open(QIODevice::ReadOnly));
        QVERIFY2(!chrome.readAll().contains("class CompareHost"), "The isolated test host is declared in product code");
    }
    void comparison_pages_share_the_same_test_host_data() {
        QTest::addColumn<int>("kind");
        QTest::newRow("symbol") << int(diffzilla::testing::compare::Kind::Object);
        QTest::newRow("project") << int(diffzilla::testing::compare::Kind::Project);
        QTest::newRow("linked-exe") << int(diffzilla::testing::compare::Kind::Linked);
    }
    void comparison_pages_share_the_same_test_host() {
        QFETCH(int, kind);
        PageFixtureHost page(static_cast<Kind>(kind), std::make_shared<ProjectContext>(), {});
        QCOMPARE(QString::fromLatin1(page.metaObject()->className()),
                 QString::fromLatin1(CompareHost::staticMetaObject.className()));
        QVERIFY(page.centralWidget());
        QVERIFY(qobject_cast<QStackedWidget*>(page.centralWidget())->currentWidget());
    }
    void column_menu_survives_provider_deletion() {
        QStandardItemModel model(1,2);auto* view=new QTableView;
        view->setObjectName("syntheticColumns");view->setModel(&model);
        configure_result_table(*view);add_column_menu(*view,0,1);view->show();
        auto* header=view->horizontalHeader();QPointer<QTableView> gone=view;
        bool opened=false;
        QTimer::singleShot(0,[&]{opened=qobject_cast<QMenu*>(QApplication::activePopupWidget())!=nullptr;delete view;});
        QVERIFY(QMetaObject::invokeMethod(header,"customContextMenuRequested",Qt::DirectConnection,Q_ARG(QPoint,QPoint(4,4))));
        QCOMPARE(opened,true);QCOMPARE(gone.isNull(),true);
    }

    void two_symbol_pages_keep_separate_dock_layouts() {
        CompareHost host;
        auto* first=new SymbolPage(std::make_shared<ProjectContext>(),{},host);
        auto* second=new SymbolPage(std::make_shared<ProjectContext>(),{},host);
        for(auto* action:second->action_list().shortcuts())QCOMPARE(action->parent(),&second->action_list());
        host.add_page(*first,first->action_list());host.add_page(*second,second->action_list());host.show();
        for(const auto& dock:first->action_list().docks()){host.addDockWidget(Qt::RightDockWidgetArea,dock.widget);dock.widget->show();}
        const auto check_focus=[&](QWidget& page) {
            const QStringList expected{"diffSidebarTabs","diffSymbolFilter","diffSymbols","diffPreviousSymbol","diffNextSymbol","diffTargetSource",
                "diffPreviousDifference","diffNextDifference","diffRefresh","diffBuild","diffOptionsButton","diffRows"};
            QStringList actual;
            for(auto* widget=host.nextInFocusChain();widget!=&host;widget=widget->nextInFocusChain())
                if(page.isAncestorOf(widget)&&expected.contains(widget->objectName()))actual.append(widget->objectName());
            QCOMPARE(actual,expected);
        };
        QApplication::processEvents();QCOMPARE(host.focusWidget(),first->findChild<QListWidget*>("diffSymbols"));
        check_focus(*first);host.set_current_page(second);check_focus(*second);
        QCOMPARE(host.focusWidget(),second->findChild<QListWidget*>("diffSymbols"));
        for(const auto& dock:second->action_list().docks()){host.addDockWidget(Qt::LeftDockWidgetArea,dock.widget);dock.widget->show();}
        QApplication::processEvents();host.set_current_page(first);check_focus(*first);
        QCOMPARE(host.focusWidget(),first->findChild<QListWidget*>("diffSymbols"));
        for(const auto& dock:first->action_list().docks())QCOMPARE(host.dockWidgetArea(dock.widget),Qt::RightDockWidgetArea);
        host.set_current_page(second);
        for(const auto& dock:second->action_list().docks())QCOMPARE(host.dockWidgetArea(dock.widget),Qt::LeftDockWidgetArea);
    }
    void popup_context_is_built_from_the_list_and_closes_with_its_page() {
        CompareHost host;QPointer<QWidget> page=new QWidget;
        auto* chrome=new CompareActionList(host,*page);host.add_page(*page,*chrome);host.show();
        QPointer<QAction> action=chrome->action(new QAction("Synthetic row action",page));action->setObjectName("syntheticRowAction");
        auto* separator=chrome->separator();bool seen=false;
        QTimer::singleShot(0,[&]{const auto& context=chrome->contexts().front();seen=context.popup&&context.entries==context.popup->actions();if(context.popup)context.popup->close();});
        chrome->popup("syntheticRows",{action,separator},QPoint(10,10));QVERIFY(seen);
        QCOMPARE(chrome->contexts().size(),1u);QCOMPARE(chrome->contexts().front().entries,QList<QAction*>({action,separator}));
        QPointer<QMenu> popup=chrome->contexts().front().popup;
        QTimer::singleShot(0,[&]{host.close_page(page);});
        chrome->popup("syntheticRows",{action,separator},QPoint(10,10));
        QVERIFY(!page);QVERIFY(!popup);QVERIFY(!action);QVERIFY(!host.current_page());
    }
    void shortcuts_follow_the_current_page_including_its_docks() {
        CompareHost host;
        auto* first=new QWidget;auto* second=new QWidget;
        auto* first_edit=new QLineEdit(first);auto* second_edit=new QLineEdit(second);
        auto* first_chrome=new CompareActionList(host,*first);auto* second_chrome=new CompareActionList(host,*second);
        unsigned a=0,b=0;
        auto* action_a=first_chrome->menu("First")->addAction("Refresh",QKeySequence(Qt::Key_F5),first,[&]{++a;});
        second_chrome->menu("Second")->addAction("Refresh",QKeySequence(Qt::Key_F5),second,[&]{++b;});
        auto* dock=new QDockWidget("First details",first);dock->setObjectName("firstDetails");
        auto* dock_edit=new QLineEdit(dock);dock->setWidget(dock_edit);dock->show();first_chrome->dock(Qt::RightDockWidgetArea,dock);
        host.add_page(*first,*first_chrome);host.add_page(*second,*second_chrome);host.show();QApplication::setActiveWindow(&host);
        first_edit->setFocus();QTest::keyClick(first_edit,Qt::Key_F5);QCOMPARE(a,1u);QCOMPARE(b,0u);
        dock_edit->setFocus();QTest::keyClick(dock_edit,Qt::Key_F5);QCOMPARE(a,2u);QCOMPARE(b,0u);
        host.menuBar()->setFocus();QTest::keyClick(host.menuBar(),Qt::Key_F5);QCOMPARE(a,3u);QCOMPARE(b,0u);
        host.set_current_page(second);second_edit->setFocus();QTest::keyClick(second_edit,Qt::Key_F5);QCOMPARE(a,3u);QCOMPARE(b,1u);
        QPointer<QAction> retired=action_a;host.close_page(first);QVERIFY(!retired);
        QTest::keyClick(second_edit,Qt::Key_F5);QCOMPARE(a,3u);QCOMPARE(b,2u);
    }
    void restores_geometry_and_dock_state_saved_by_head() {
        QTemporaryDir settings;
        QVERIFY(settings.isValid());
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings.path());
        apply_saved_theme();
        QFile file(QFINDTESTDATA("data/compare-host-layout.json"));
        QVERIFY(file.open(QIODevice::ReadOnly));
        const auto fixture = QJsonDocument::fromJson(file.readAll()).object();
        for (const auto& [size, name] : {std::pair{DiffWorkspace::Symbol, "diffWindow"},
                                        std::pair{DiffWorkspace::Project, "imageDiffWindow"},
                                        std::pair{DiffWorkspace::LinkedExe, "linkedDiffWindow"}}) {
            // Each pre-workspace layout is imported for a project with no saved workspace.
            QTemporaryDir directory;
            QVERIFY(directory.isValid());
            diffzilla::testing::DiffFixture project(native_path(directory.path()));
            auto context = std::make_shared<ProjectContext>();
            auto& session = context->session();
            session.open(diffzilla::testing::workspace::path(project.root), diffzilla::testing::workspace::path(project.image_path));
            QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
            const auto saved = fixture["saved"].toObject()[name].toObject();
            const auto expected = fixture["restored"].toObject()[name].toObject();
            for (const QString field : {"geometry", "state"})
                QSettings().setValue(QString::fromLatin1(name) + '/' + field,
                                     QByteArray::fromBase64(saved[field].toString().toLatin1()));
            DiffWorkspace workspace(context, {});
            if (size == DiffWorkspace::Symbol)
                workspace.open_mapper_selection("entry", "unit");
            else
                workspace.set_size(size);
            workspace.show();
            QApplication::processEvents();
            for (auto* dock : workspace.findChildren<QDockWidget*>(QString{}, Qt::FindDirectChildrenOnly)) {
                QCOMPARE(workspace.dockWidgetArea(dock), Qt::RightDockWidgetArea);
                QVERIFY(dock->isVisible());
            }
            QCOMPARE(workspace.width(), expected["width"].toInt());
            QCOMPARE(workspace.height(), expected["height"].toInt());
            QCOMPARE(workspace.saveGeometry().toBase64(), expected["geometry"].toString().toLatin1());
            QCOMPARE(workspace.saveState(3).toBase64(), expected["state"].toString().toLatin1());
        }
    }
    void restores_workspace_splitter_and_tabs() {
        QTemporaryDir settings;
        QVERIFY(settings.isValid());
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings.path());
        diffzilla::testing::workspace::Fixture fixture;
        fixture.open();
        fixture.ready();
        const auto check_docks = [](DiffWorkspace& workspace) {
            for (const auto* name : {"diffBuildDock", "diffDetailsDock"}) {
                auto* dock = workspace.findChild<QDockWidget*>(name);
                QVERIFY(dock);
                QCOMPARE(workspace.dockWidgetArea(dock), Qt::RightDockWidgetArea);
                QVERIFY(dock->isVisible());
            }
        };
        for (const auto* name : {"diffBuildDock", "diffDetailsDock"}) {
            auto* dock = fixture.window->findChild<QDockWidget*>(name);
            QVERIFY(dock);
            fixture.window->addDockWidget(Qt::RightDockWidgetArea, dock);
            dock->show();
        }
        check_docks(*fixture.window);
        auto* tabs = fixture.window->findChild<QTabBar*>("workspaceProjectTabs");
        auto* split = fixture.window->findChild<QSplitter*>("workspaceSplitter");
        QVERIFY(tabs && split);
        tabs->setCurrentIndex(DiffWorkspace::CoverageTab);
        fixture.window->findChild<QAction*>("workspaceTreeAction")->setChecked(true);
        fixture.window->resize(fixture.window->minimumSizeHint().expandedTo(QSize(1700, 850)));
        split->setSizes({310, 950});
        QApplication::processEvents();
        const auto geometry = fixture.window->saveGeometry();
        const auto docks = fixture.window->saveState(3);
        const auto splitter = split->saveState();
        const auto dimensions = fixture.window->QWidget::size();
        fixture.window->setAttribute(Qt::WA_DeleteOnClose, false);
        fixture.window->close();
        fixture.window.reset();
        DiffWorkspace restored(fixture.context, {});
        restored.open_mapper_selection("entry", "unit");
        restored.show();
        QApplication::processEvents();
        check_docks(restored);
        QCOMPARE(restored.width(), dimensions.width());
        QCOMPARE(restored.height(), dimensions.height());
        QCOMPARE(restored.saveGeometry(), geometry);
        QCOMPARE(restored.saveState(3), docks);
        QCOMPARE(restored.findChild<QTabBar*>("workspaceProjectTabs")->currentIndex(), DiffWorkspace::CoverageTab);
        QCOMPARE(restored.findChild<QSplitter*>("workspaceSplitter")->saveState(), splitter);
    }
    void deletes_thin_image_and_linked_hosts() {
        auto context=std::make_shared<ProjectContext>();
        QPointer<PageFixtureHost> image=new PageFixtureHost(Kind::Project, context,{});
        QPointer<PageFixtureHost> linked=new PageFixtureHost(Kind::Linked, context,{});
        QPointer<ProjectPage> image_page=image->findChild<ProjectPage*>();
        QPointer<LinkedExePage> linked_page=linked->findChild<LinkedExePage*>();
        QVERIFY(image_page);QVERIFY(linked_page);
        delete image.data();delete linked.data();
        QVERIFY(!image);QVERIFY(!linked);QVERIFY(!image_page);QVERIFY(!linked_page);
    }
    void switches_two_real_pages_and_closes_current_page() {
        CompareHost host;
        auto* first=new SymbolPage(std::make_shared<ProjectContext>(),{},host);
        host.add_page(*first,first->action_list());host.show();
        auto* second=new LinkedExePage(std::make_shared<ProjectContext>(),{},host);
        QPointer<QWidget> first_alive=first,second_alive=second;
        host.add_page(*second,second->action_list());
        QVERIFY(first_alive);QVERIFY(second_alive);check(host,*first,first->action_list());
        QVERIFY(!second->action_list().installed());
        host.set_current_page(second);check(host,*second,second->action_list());
        for(const auto& dock:first->action_list().docks())QVERIFY(dock.widget->parentWidget()!=&host);
        for(const auto& item:first->action_list().status_items())QVERIFY(item.widget->parentWidget()!=host.statusBar());
        host.set_current_page(first);check(host,*first,first->action_list());
        QList<QPointer<QWidget>> retired;
        for(auto* menu:first->action_list().menus())retired.append(menu);
        for(const auto& item:first->action_list().status_items())retired.append(item.widget);
        for(const auto& dock:first->action_list().docks())retired.append(dock.widget);
        host.close_page(first);QVERIFY(!first_alive);QVERIFY(second_alive);
        check(host,*second,second->action_list());for(const auto& widget:retired)QVERIFY(widget.isNull());
        host.close_page(second);QVERIFY(!second_alive);QVERIFY(!host.current_page());
        QCOMPARE(qobject_cast<QStackedWidget*>(host.centralWidget())->count(),0);
        QVERIFY(host.menuBar()->actions().isEmpty());QVERIFY(host.actions().isEmpty());
        QVERIFY(host.statusBar()->findChildren<QLabel*>().isEmpty());
        QVERIFY(host.findChildren<QDockWidget*>().isEmpty());
    }
};
QTEST_MAIN(CompareHostTests)
#include "gui_compare_host_tests.moc"
