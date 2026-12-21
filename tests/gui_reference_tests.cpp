#include "gui_saved_project.hpp"
#include "gui_reference_fixture.hpp"
#include "gui/window.hpp"
#include "gui/reference_browser.hpp"
#include "gui/candidate_browser.hpp"
#include "gui/contribution_inspector.hpp"
#include "create_module.hpp"
#include "diffzilla/changes.hpp"

#include <QCheckBox>
#include <QDialog>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QLabel>
#include <QMessageBox>
#include <QPointer>
#include <QTimer>

#include <QAction>
#include <QComboBox>
#include <QDockWidget>
#include <QLineEdit>
#include <QPushButton>
#include <QScrollBar>
#include <QSettings>
#include <QSignalSpy>
#include <QTableView>
#include <QTabWidget>
#include <QTest>

#include <functional>

namespace {
using namespace reference_test;

void wait_for(const std::function<bool()>& condition, const char* description)
{
    // Only a hang reaches this. A loaded machine can take many seconds to open a project.
    require(QTest::qWaitFor(condition, 60000), description);
}

// Fails with the state it found, so a failed open can be told apart from a slow one.
void wait_until_open(Session& session, const char* description)
{
    QString last_error;
    const auto connection = QObject::connect(&session, &Session::errorOccurred, &session, [&](const QString& text) { last_error = text; });
    const auto opened = QTest::qWaitFor([&] {
        return session.info().has_image && !session.busy() && !session.page().pending;
    }, 60000);
    QObject::disconnect(connection);
    require(opened, std::string(description) + " (has_image " + (session.info().has_image ? "yes" : "no") + ", busy "
        + (session.busy() ? "yes" : "no") + ", page pending " + (session.page().pending ? "yes" : "no")
        + ", last error: " + (last_error.isEmpty() ? "none" : last_error.toStdString()) + ")");
}

template<class T> T* child(MainWindow& window, const char* name = nullptr)
{
    auto* found = name ? window.findChild<T*>(QString::fromLatin1(name)) : window.findChild<T*>();
    require(found != nullptr, std::string("Missing reference widget: ") + (name ? name : "by type"));
    return found;
}

int id_row(QTableView& table, std::string_view id)
{
    for (int row = 0; row < table.model()->rowCount(); ++row)
        if (table.model()->index(row, 0).data(Qt::UserRole).toString() == text(id)) return row;
    return -1;
}

int id_row_for_gap(QTableView& table, std::uint32_t rva)
{
    for (int row = 0; row < table.model()->rowCount(); ++row)
        if (table.model()->index(row, 0).data(Qt::UserRole).toUInt() == rva) return row;
    return -1;
}

void click_row(QTableView& table, int row, bool activate = false)
{
    require(row >= 0 && row < table.model()->rowCount(), "Reference row is out of range");
    const auto index = table.model()->index(row, 0);
    table.scrollTo(index, QAbstractItemView::PositionAtCenter);
    wait_for([&] { return table.viewport()->rect().contains(table.visualRect(index).center()); }, "Reference row is outside the viewport");
    const auto point = table.visualRect(index).center();
    QTest::mouseClick(table.viewport(), Qt::LeftButton, Qt::NoModifier, point);
    if (activate) QTest::mouseDClick(table.viewport(), Qt::LeftButton, Qt::NoModifier, point);
}

class ReferenceWidgetTests final : public QObject {
    Q_OBJECT
    QTemporaryDir settings_;
    std::unique_ptr<Fixture> fixture_;

    std::unique_ptr<MainWindow> open_window()
    {
        QSettings().clear();
        auto window = std::make_unique<MainWindow>();
        static unsigned copy = 0;
        const auto path = fixture_->editable_copy("window-" + QString::number(++copy));
        window->resize(1450, 900); window->show(); window->open_project(path, fixture_->image_path);
        wait_until_open(window->session(), "Reference fixture did not open");
        return window;
    }

    void pin(MainWindow& window, ReferenceSubject subject, ReferenceMatch match)
    {
        auto* browser = child<ReferenceBrowser>(window);
        auto* dock = child<QDockWidget>(window, "referencesDock");
        dock->show(); dock->raise();
        browser->pin_query(std::move(subject), match);
        wait_for([&] { return !window.session().reference_page().pending
            && browser->model()->rowCount() == static_cast<int>(window.session().reference_page().total); }, "Pinned reference query did not load");
    }

private slots:
    void older_project_notice_names_conversion_and_refuses_writes()
    {
        MainWindow window; window.show(); window.open_project(fixture_->project_path, fixture_->image_path);
        wait_until_open(window.session(), "Legacy project did not open");
        auto* notice = child<QWidget>(window, "externalChangeNotice");
        auto* text = child<QLabel>(window, "externalChangeText");
        QVERIFY(notice->isVisible()); QVERIFY(text->text().contains("convert-relocations"));
        QSignalSpy errors(&window.session(), &Session::errorOccurred);
        const auto before = window.session().info();
        window.session().rename_module("main", "Refused edit");
        wait_for([&] { return !window.session().busy() && !errors.isEmpty(); }, "Legacy GUI edit did not refuse");
        QVERIFY(!before.conversion_problem.isEmpty());
        QVERIFY(errors.at(0).at(0).toString().contains(before.conversion_problem));
        window.session().save("Refused legacy save");
        wait_for([&] { return !window.session().busy() && errors.size() == 2; }, "Legacy GUI save did not refuse");
        QVERIFY(errors.at(1).at(0).toString().contains(before.conversion_problem));
        QCOMPARE(window.session().info().generation, before.generation); QVERIFY(!window.session().info().dirty);
    }
    void legacy_write_paths_finish_with_the_same_conversion_refusal()
    {
        Session session;
        session.open(fixture_->project_path, fixture_->image_path);
        wait_until_open(session, "Legacy write fixture did not open");
        const auto before = session.info();
        const auto saved = diffzilla::testing::read_saved_project(native_path(fixture_->project_path));
        QVERIFY(before.conversion_problem.contains("convert-relocations"));
        QSignalSpy errors(&session, &Session::errorOccurred);
        const std::vector<std::function<void()>> writes{
            [&] { session.apply_created_modules({}, {}, before.generation, session.revision_epoch(), {}); },
            [&] { SymbolEdit edit; edit.symbol_id = "s-entry"; edit.name = "Reviewed name"; session.update_symbol(edit); },
            [&] { session.decide_references({"r-unresolved"}, ReferenceState::Rejected); },
            [&] { session.update_diff_configuration(DiffConfiguration{}, before.generation); },
            [&] { session.undo(); }, [&] { session.redo(); }, [&] { session.save("Refused legacy save"); },
        };
        for (const auto& write : writes) {
            const auto count = errors.count();
            write();
            wait_for([&] { return !session.busy() && errors.count() == count + 1; }, "Legacy write stayed busy or failed to refuse");
            QCOMPARE(errors.back().front().toString(), before.conversion_problem);
            QVERIFY(!session.info().dirty);
            QCOMPARE(session.info().generation, before.generation);
        }
        QCOMPARE(diffzilla::testing::read_saved_project(native_path(fixture_->project_path)).project().files, saved.project().files);
    }
    void relocation_controls_and_hidden_dock_queries()
    {
        MainWindow window; window.show();
        window.open_project(fixture_->editable_copy("candidate-controls"), fixture_->image_path);
        wait_until_open(window.session(), "Editable project did not open");
        QCOMPARE(child<QPushButton>(window, "changeTargetButton")->text(), QString("Change relocation target\u2026"));
        unsigned restores = 0;
        for (const auto* button : child<QPushButton>(window, "acceptReferenceButton")->parentWidget()->findChildren<QPushButton*>())
            if (button->text() == "Restore relocation") ++restores;
        QCOMPARE(restores, 1u);
        auto* dock = child<QDockWidget>(window, "candidatesDock"); dock->show(); dock->raise();
        auto* browser = child<CandidateBrowser>(window); browser->show_module("main");
        wait_for([&] { return !window.session().candidate_page().pending && browser->model()->rowCount() > 0; }, "Relocation list did not load");
        int ordinal = -1;
        for (int row = 0; row < browser->model()->rowCount(); ++row)
            if (const auto* entry = browser->model()->entry(row); entry && entry->reference.id == "r-rejected") ordinal = row;
        QVERIFY(ordinal >= 0); browser->view()->setCurrentIndex(browser->model()->index(ordinal, 0));
        QTest::mouseClick(child<QPushButton>(window, "acceptCandidateButton"), Qt::LeftButton);
        wait_for([&] { return !window.session().busy() && child<QPushButton>(window, "rejectCandidateButton")->isEnabled(); }, "Restored selection cannot be struck out");
        QTest::mouseClick(child<QPushButton>(window, "rejectCandidateButton"), Qt::LeftButton);
        wait_for([&] { return !window.session().busy(); }, "Strike-out did not finish");
        dock->hide(); window.session().set_performance_tracing(true);
        QSignalSpy started(&window.session(), &Session::requestStarted);
        window.session().rename_module("main", "Renamed");
        wait_for([&] { return !window.session().busy(); }, "Rename did not finish"); QTest::qWait(150);
        for (const auto& row : started) QVERIFY(!row.at(1).toString().contains("query_candidates"));
        const auto old_request=window.session().candidate_page().request_id;
        window.session().rename_module("main", "Renamed again");
        wait_for([&] { return !window.session().busy(); }, "Second hidden rename did not finish");
        dock->show();dock->raise();
        QVERIFY(!child<QPushButton>(window,"acceptShownButton")->isEnabled());
        wait_for([&] { return window.session().candidate_page().request_id!=old_request
            && !window.session().candidate_page().pending; }, "Hidden pending candidate refresh was lost during a busy cycle");
        QCOMPARE(window.session().candidate_page().generation,window.session().info().generation);
        const auto filtered_request=window.session().candidate_page().request_id;
        const auto generation=window.session().info().generation;
        dock->hide();browser->show_module({});
        window.session().rename_module("main", "Renamed again");
        wait_for([&] { return !window.session().busy(); }, "Hidden no-op rename did not finish");
        QCOMPARE(window.session().info().generation,generation);
        dock->show();dock->raise();
        QVERIFY(!child<QPushButton>(window,"acceptShownButton")->isEnabled());
        wait_for([&] {return window.session().candidate_page().request_id!=filtered_request
            && !window.session().candidate_page().pending;},"A hidden pending filter was lost by a busy no-op edit");


    }
    void initTestCase()
    {
        QVERIFY(settings_.isValid()); qunsetenv("DIFFZILLA_IMAGE");
        QCoreApplication::setOrganizationName("diffzilla-tests");
        QCoreApplication::setApplicationName("gui-reference-widget-tests");
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings_.path());
        QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, settings_.path());
        fixture_ = std::make_unique<Fixture>();
    }

    void external_native_commit_preserves_controls_and_reload_is_explicit()
    {
        try {
            QSettings().clear();
            const auto path = fixture_->editable_copy("coexistence-project");
            MainWindow window; window.resize(1450, 900); window.show();
            auto& session = window.session();
            QSignalSpy errors(&session, &Session::errorOccurred), saved(&session, &Session::saved);
            QSignalSpy reloaded(&session, &Session::reloaded);
            window.open_project(path, fixture_->image_path);
            wait_until_open(session, "Coexistence fixture did not open");
            session.rename_module("main", "Local module name");
            wait_for([&] { return !session.busy() && session.info().dirty; }, "Local draft did not change");
            window.activate_symbol("s-array", Rva{0x2000});
            child<QTabWidget>(window, "inspectorTabs")->setCurrentIndex(0);
            wait_for([&] { return !session.page().pending && session.contribution_view().contribution
                && session.contribution_view().contribution->id == "c-array" && child<QLineEdit>(window, "contributionStartEdit")->isEnabled(); },
                "Contribution tab did not load before editing");
            child<QTabWidget>(window, "inspectorTabs")->setCurrentIndex(2);
            auto* name = child<QLineEdit>(window, "symbolNameEdit");
            auto* start = child<QLineEdit>(window, "contributionStartEdit");
            wait_for([&] { return name->isEnabled() && name->text() == "Array" && start->isEnabled()
                && !session.page().pending; }, "Editable inspectors did not load");
            auto* kind = child<QComboBox>(window, "symbolKindEdit");
            auto* alignment = child<QComboBox>(window, "contributionAlignmentEdit");
            auto* comdat = child<QCheckBox>(window, "contributionComdatEdit");
            auto* common = child<QCheckBox>(window, "contributionCommonEdit");
            auto* search = child<QLineEdit>(window, "symbolSearch");
            name->setText("Unapplied linkage name");
            kind->setCurrentIndex(kind->findData(static_cast<int>(SymbolKind::Function)));
            start->setText("unfinished VA"); alignment->setCurrentIndex(alignment->findData(16));
            QVERIFY(!common->isChecked()); comdat->setChecked(true); common->setChecked(true); search->setText("Array");
            const auto before = session.info();
            wait_for([&] { return !session.external_check_pending(); }, "Background root check did not finish");
            WorkerGate external_gate(session);
            wait_for([&] { return external_gate.entered(); }, "External writer gate did not open");
            const auto base = load_project_snapshot(native_path(path));
            auto outside = base.project(); outside.name = "External native project";
            for (auto& symbol : outside.symbols) if (symbol.id == "s-array") symbol.name = "OutsideArray";
            const auto external = commit_project_changes(base, prepare_project_changes(base, outside, "External native edit"));
            external_gate.release();
            // Exercise the real watcher/poll hints, not a synthetic notice injection.
            wait_for([&] { return session.info().stale; }, "External native commit was not detected");
            auto* notice = child<QWidget>(window, "externalChangeNotice");
            QVERIFY(notice->isVisible());
            QVERIFY(child<QLabel>(window, "externalChangeText")->text().contains("The project changed on disk"));
            QCOMPARE(session.info().generation, before.generation); QCOMPARE(session.info().digest, before.digest);
            QVERIFY(session.info().dirty && session.info().can_undo);
            QCOMPARE(session.info().undo_label, before.undo_label);
            auto retained = [&] {
                QCOMPARE(name->text(), QStringLiteral("Unapplied linkage name"));
                QCOMPARE(kind->currentData().toInt(), static_cast<int>(SymbolKind::Function));
                QCOMPARE(start->text(), QStringLiteral("unfinished VA"));
                QCOMPARE(alignment->currentData().toInt(), 16); QVERIFY(comdat->isChecked()); QVERIFY(common->isChecked());
                QCOMPARE(search->text(), QStringLiteral("Array"));
            };
            retained();
            const auto capture = qEnvironmentVariable("DIFFZILLA_GUI_COEXISTENCE_CAPTURE");
            if (!capture.isEmpty()) {
                child<QTabWidget>(window, "inspectorTabs")->setCurrentIndex(2);
                QCoreApplication::processEvents();
                QVERIFY(QDir().mkpath(QFileInfo(capture).absolutePath()));
                QVERIFY(window.grab().save(capture));
            }
            child<QAction>(window, "saveAction")->trigger();
            wait_for([&] { return !session.busy() && errors.count() == 1; }, "Stale save did not refuse");
            QCOMPARE(saved.count(), 0); retained();
            {
                WorkerGate gate(session);
                wait_for([&] { return gate.entered(); }, "Saved snapshot read gate did not open");
                QCOMPARE(load_project_snapshot(native_path(path)).project().digest, external.snapshot.project().digest);
            }
            auto answer_reload = [&](QMessageBox::StandardButton answer) {
                QTimer::singleShot(0, &window, [&window, answer] {
                    auto* confirmation = window.findChild<QMessageBox*>("reloadProjectConfirmation");
                    if (confirmation) confirmation->done(answer);
                });
                child<QAction>(window, "reloadProjectAction")->trigger();
            };
            answer_reload(QMessageBox::Cancel);
            QCOMPARE(reloaded.count(), 0); retained(); QVERIFY(session.info().dirty);
            const auto metadata = QString::fromStdString((native_path(path) / "project.toml").generic_string());
            QFile file(metadata); QVERIFY(file.open(QIODevice::ReadOnly)); const auto bytes = file.readAll(); file.close();
            QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate)); file.write("broken ["); file.close();
            answer_reload(QMessageBox::Discard);
            wait_for([&] { return !session.busy() && errors.count() == 2; }, "Invalid metadata reload did not fail");
            QCOMPARE(reloaded.count(), 0); retained();
            QCOMPARE(session.info().generation, before.generation); QVERIFY(session.info().dirty && session.info().can_undo);
            QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate)); file.write(bytes); file.close();
            answer_reload(QMessageBox::Discard);
            wait_for([&] { return !session.busy() && reloaded.count() == 1 && !session.page().pending; }, "Explicit reload did not finish");
            QCOMPARE(session.info().name, QStringLiteral("External native project"));
            QCOMPARE(session.info().digest, text(external.snapshot.project().digest));
            QVERIFY(!session.info().dirty && !session.info().can_undo && !session.info().can_redo && !session.info().stale);
            QVERIFY(!notice->isVisible());
            window.activate_symbol("s-array", Rva{0x2000});
            child<QTabWidget>(window, "inspectorTabs")->setCurrentIndex(0);
            wait_for([&] { return !session.page().pending && session.contribution_view().contribution
                && session.contribution_view().contribution->id == "c-array" && child<QLineEdit>(window, "contributionStartEdit")->isEnabled(); },
                "Contribution tab did not load before editing");
            child<QTabWidget>(window, "inspectorTabs")->setCurrentIndex(2);
            wait_for([&] { return name->isEnabled() && name->text() == "OutsideArray" && !session.page().pending; }, "Reloaded symbol was not shown");
            QCOMPARE(start->text(), QStringLiteral("0x00402000"));
            QVERIFY(!comdat->isChecked()); QCOMPARE(alignment->currentData().toInt(), 4);
            QCOMPARE(kind->currentData().toInt(), static_cast<int>(SymbolKind::Data));
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void external_detection_keeps_unapplied_definition_dialog()
    {
        try {
            QSettings().clear();
            const auto path = fixture_->editable_copy("coexistence-dialog-project");
            MainWindow window; window.show();
            auto& session = window.session();
            window.open_project(path, fixture_->image_path);
            wait_until_open(session, "Definition fixture did not open");
            window.navigate(Rva{0x2100});
            wait_for([&] { return session.page().requested == Rva{0x2100} && !session.page().pending
                && child<QAction>(window, "defineDataAction")->isEnabled(); }, "Definition gap did not load");
            child<QAction>(window, "defineDataAction")->trigger();
            QPointer<QDialog> dialog = child<QDialog>(window, "defineDialog");
            auto* name = child<QLineEdit>(window, "defineName");
            auto* end = child<QLineEdit>(window, "defineEnd");
            name->setText("Unapplied definition"); end->setText("unfinished end");
            const auto before = session.info();
            wait_for([&] { return !session.external_check_pending(); }, "Background root check did not finish");
            WorkerGate external_gate(session);
            wait_for([&] { return external_gate.entered(); }, "Dialog writer gate did not open");
            const auto base = load_project_snapshot(native_path(path));
            auto outside = base.project(); outside.name = "Outside dialog edit";
            (void)commit_project_changes(base, prepare_project_changes(base, outside, "Outside dialog"));
            external_gate.release();
            session.check_external_changes();
            wait_for([&] { return session.info().stale; }, "Dialog external edit was not detected");
            QVERIFY(dialog && dialog->isVisible());
            QCOMPARE(name->text(), QStringLiteral("Unapplied definition"));
            QCOMPARE(end->text(), QStringLiteral("unfinished end"));
            QCOMPARE(session.info().generation, before.generation); QVERIFY(!session.info().dirty);
            dialog->reject();
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void x_uses_focused_subject_and_keeps_query_filters_pinned()
    {
        try {
            auto window = open_window();
            auto* tabs = child<QTabWidget>(*window, "inspectorTabs");
            QCOMPARE(tabs->tabText(tabs->currentIndex()), QStringLiteral("Allocation"));
            auto* search = child<QLineEdit>(*window, "symbolSearch");
            auto* symbols = child<QTableView>(*window, "symbolResults");
            search->setText("s-next");
            wait_for([&] { return id_row(*symbols, "s-next") >= 0; }, "Symbol subject search did not load");
            click_row(*symbols, id_row(*symbols, "s-next")); symbols->setFocus();
            auto* action = child<QAction>(*window, "showReferencesAction");
            QSignalSpy invoked(action, &QAction::triggered);
            QTest::keyClick(symbols, Qt::Key_X);
            auto* browser = child<ReferenceBrowser>(*window);
            wait_for([&] { return browser->query() && browser->query()->subject.kind == ReferenceSubjectKind::Symbol
                && browser->query()->subject.id == "s-next" && !window->session().reference_page().pending
                && browser->model()->rowCount() == static_cast<int>(incoming_count - 1); }, "X did not pin the focused symbol");
            QVERIFY(child<QDockWidget>(*window, "referencesDock")->isVisible());
            QCOMPARE(browser->query()->match, ReferenceMatch::Bound);
            invoked.clear(); search->setFocus(); QTest::keyClick(search, Qt::Key_X);
            QCOMPARE(invoked.count(), 0);
            QCOMPARE(browser->query()->subject.id, std::string("s-next"));
            auto* filter = child<QLineEdit>(*window, "referenceSearch");
            filter->setText(text(pointer_id(pointer_count - 1)));
            wait_for([&] { return !window->session().reference_page().pending && browser->model()->rowCount() == 1
                && browser->model()->entry(0) && browser->model()->entry(0)->reference.id == pointer_id(pointer_count - 1); }, "Reference ID filter did not load");
            auto* state = child<QComboBox>(*window, "referenceState");
            const auto rejected = state->findData(static_cast<int>(ReferenceState::Rejected));
            QVERIFY(rejected >= 0); state->setCurrentIndex(rejected);
            wait_for([&] { return !window->session().reference_page().pending && browser->model()->rowCount() == 0; }, "Reference state filter did not apply");
            window->navigate(Rva{0x1006});
            wait_for([&] { return !window->session().page().pending && window->session().page().requested == Rva{0x1006}; }, "Browsing while pinned did not finish");
            QCOMPARE(browser->query()->subject.id, std::string("s-next"));
            QCOMPARE(browser->query()->search, text(pointer_id(pointer_count - 1)));
            QCOMPARE(browser->query()->state, std::optional<ReferenceState>{ReferenceState::Rejected});
            auto* listing = child<QTableView>(*window, "listingView"); listing->setFocus();
            QTest::keyClick(listing, Qt::Key_X);
            wait_for([&] { return browser->query() && browser->query()->subject.kind == ReferenceSubjectKind::Address
                && browser->query()->subject.address == Rva{0x1006} && !window->session().reference_page().pending; },
                "X did not use the exact focused listing cursor");
            QCOMPARE(browser->query()->match, ReferenceMatch::Resolved);
            window->navigate(Rva{0x1000});
            wait_for([&] { return !window->session().page().pending && window->session().page().requested == Rva{0x1000}; },
                "Named listing address did not load");
            listing->setFocus(); QTest::keyClick(listing, Qt::Key_X);
            wait_for([&] { return browser->query() && browser->query()->subject.kind == ReferenceSubjectKind::Address
                && browser->query()->subject.address == Rva{0x1000} && !window->session().reference_page().pending; },
                "X substituted the unique symbol for the selected listing address");
            QCOMPARE(browser->query()->match, ReferenceMatch::Resolved);
            QVERIFY(!window->session().info().dirty);
            QVERIFY(window->close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void virtual_reference_rows_page_past_2048_without_truncation()
    {
        try {
            auto window = open_window();
            pin(*window, {ReferenceSubjectKind::Contribution, "c-table", Rva{0x3000}}, ReferenceMatch::Owned);
            auto* browser = child<ReferenceBrowser>(*window);
            auto* model = browser->model(); auto* view = browser->view();
            QCOMPARE(model->rowCount(), static_cast<int>(pointer_count));
            const auto* first = model->entry(0); QVERIFY(first);
            QCOMPARE(first->reference.id, pointer_id(0));
            for (unsigned offset = 0; offset < pointer_count; offset += 256) {
                view->scrollTo(model->index(static_cast<int>(offset), 0), QAbstractItemView::PositionAtTop);
                wait_for([&] { return model->entry(static_cast<int>(offset)) != nullptr; }, "Scrolling did not fetch a virtual reference page");
                QCOMPARE(model->entry(static_cast<int>(offset))->reference.id, pointer_id(offset));
                QVERIFY(model->cached_rows() <= 2048);
                QCOMPARE(model->rowCount(), static_cast<int>(pointer_count));
            }
            const int last = static_cast<int>(pointer_count - 1);
            view->scrollTo(model->index(last, 0), QAbstractItemView::PositionAtBottom);
            wait_for([&] { return model->entry(last) != nullptr; }, "Last reference page is inaccessible");
            QCOMPARE(model->entry(last)->reference.id, pointer_id(pointer_count - 1));
            QVERIFY(model->cached_rows() <= 2048);
            view->scrollTo(model->index(0, 0), QAbstractItemView::PositionAtTop);
            wait_for([&] { return model->entry(0) != nullptr; }, "Evicted first reference page did not reload");
            QCOMPARE(model->entry(0)->reference.id, pointer_id(0));
            QVERIFY(window->close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void return_keeps_symbol_identity_and_reopen_clears_the_query()
    {
        try {
            auto window = open_window();
            pin(*window, {ReferenceSubjectKind::Symbol, "s-next-alias", Rva{0x2040}}, ReferenceMatch::Bound);
            auto* browser = child<ReferenceBrowser>(*window);
            wait_for([&] { return browser->model()->entry(0) != nullptr; }, "Alias reference did not load");
            QCOMPARE(browser->model()->rowCount(), 1);
            QCOMPARE(browser->model()->entry(0)->reference.id, std::string("r-alias"));
            click_row(*browser->view(), 0, true);
            wait_for([&] { return window->session().reference() && window->session().reference()->reference.id == "r-alias"
                && !window->session().page().pending && window->session().page().requested == Rva{0x1108}; }, "Alias source activation failed");
            std::optional<ReferenceSubject> returned;
            std::optional<Rva> returned_address;
            connect(browser, &ReferenceBrowser::subjectActivated, window.get(), [&](ReferenceSubject subject, Rva address) {
                returned = std::move(subject); returned_address = address;
            });
            auto* back_to_target = child<QPushButton>(*window, "referenceReturn");
            QVERIFY(back_to_target->isEnabled());
            QTest::mouseClick(back_to_target, Qt::LeftButton);
            wait_for([&] { return returned && !window->session().page().pending
                && window->session().page().requested == Rva{0x2040}; }, "Return did not navigate to the pinned alias");
            QCOMPARE(returned->kind, ReferenceSubjectKind::Symbol);
            QCOMPARE(returned->id, std::string("s-next-alias"));
            QCOMPARE(returned_address, std::optional<Rva>{Rva{0x2040}});
            child<QAction>(*window, "backAction")->trigger();
            wait_for([&] { return window->session().reference() && window->session().reference()->reference.id == "r-alias"
                && !window->session().page().pending && window->session().page().requested == Rva{0x1108}; }, "Back after Return lost the source identity");
            child<QAction>(*window, "forwardAction")->trigger();
            wait_for([&] { return !window->session().page().pending && window->session().page().requested == Rva{0x2040}; },
                "Forward after Return did not restore its target");
            QVERIFY(browser->query() && browser->query()->subject.id == "s-next-alias");
            const auto generation = window->session().info().generation;
            window->open_project(fixture_->project_path, fixture_->image_path);
            wait_for([&] { return window->session().info().generation > generation && !window->session().busy()
                && window->session().info().has_image; }, "Same-project reopen did not finish");
            QVERIFY(!browser->query());
            QCOMPARE(browser->model()->rowCount(), 0);
            QVERIFY(!back_to_target->isEnabled());
            QVERIFY(window->close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void explicit_reference_beyond_row_annotation_limit_can_be_followed()
    {
        try {
            Fixture crowded(true);
            QSettings().clear();
            MainWindow window; window.resize(1450, 900); window.show();
            window.open_project(crowded.project_path, crowded.image_path);
            wait_until_open(window.session(), "Crowded-reference fixture did not open");
            pin(window, {ReferenceSubjectKind::Contribution, "c-crowded", Rva{0x20e0}}, ReferenceMatch::Owned);
            auto* browser = child<ReferenceBrowser>(window);
            QCOMPARE(browser->model()->rowCount(), 24);
            wait_for([&] { return browser->model()->entry(23) != nullptr; }, "Reference beyond the annotation limit did not load");
            QCOMPARE(browser->model()->entry(23)->reference.id, std::string("crowded-23"));
            click_row(*browser->view(), 23, true);
            wait_for([&] { return window.session().reference() && window.session().reference()->reference.id == "crowded-23"
                && !window.session().page().pending && window.session().page().requested == Rva{0x20e0}; },
                "Explicit source activation was replaced by a bounded row annotation");
            auto* listing = child<QTableView>(window, "listingView");
            auto* model = dynamic_cast<ListingModel*>(listing->model()); QVERIFY(model);
            const auto* row = model->row(model->row_for_address(Rva{0x20e0}));
            QVERIFY(row && row->references.size() == 16);
            QVERIFY(std::ranges::find(row->references, "crowded-23") == row->references.end());
            QCOMPARE(window.session().reference()->reference.id, std::string("crowded-23"));
            listing->setFocus(); QTest::keyClick(listing, Qt::Key_Return);
            wait_for([&] { return !window.session().page().pending && window.session().page().requested == Rva{0x2080}; },
                "Following a selected reference incorrectly depended on the row annotation cap");
            child<QAction>(window, "backAction")->trigger();
            wait_for([&] { return window.session().reference() && window.session().reference()->reference.id == "crowded-23"
                && !window.session().page().pending && window.session().page().requested == Rva{0x20e0}; },
                "Back lost the explicit reference beyond the row annotation cap");
            child<QAction>(window, "forwardAction")->trigger();
            wait_for([&] { return !window.session().page().pending && window.session().page().requested == Rva{0x2080}; },
                "Forward did not restore the saved destination");
            std::optional<ReferenceSubject> returned;
            connect(browser, &ReferenceBrowser::subjectActivated, &window, [&](ReferenceSubject subject, Rva) { returned = std::move(subject); });
            auto* button = child<QPushButton>(window, "referenceReturn"); QVERIFY(button->isEnabled());
            QTest::mouseClick(button, Qt::LeftButton);
            wait_for([&] { return returned && !window.session().contribution_view().pending
                && window.session().contribution_view().contribution
                && window.session().contribution_view().contribution->id == "c-crowded"; }, "Return lost its explicit contribution subject");
            QCOMPARE(returned->kind, ReferenceSubjectKind::Contribution);
            QCOMPARE(returned->id, std::string("c-crowded"));
            QVERIFY(!window.session().info().dirty);
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void gaps_hide_alignment_fill_until_asked()
    {
        try {
            // 0x2054..0x2060 is 12 zero bytes up to an owned, aligned start. 0x2068..0x2080 is too long to be fill.
            Fixture fill;
            fill.project.contributions.push_back({"c-short", "main", "data", Rva{0x2050}, 4, SectionKind::Data, 4});
            fill.project.contributions.push_back({"c-aligned", "main", "data", Rva{0x2060}, 8, SectionKind::Data, 16});
            const auto path = fill.editable_copy("fill-project");
            QSettings().clear();
            MainWindow window; window.resize(1450, 900); window.show();
            window.open_project(path, fill.image_path);
            wait_until_open(window.session(), "Fill fixture did not open");
            auto* dock = child<QDockWidget>(window, "gapsDock");
            dock->show(); dock->raise();
            window.session().request_gaps();
            wait_for([&] { return !window.session().gaps().pending && !window.session().gaps().rows.empty(); }, "Gaps did not load");
            QCOMPARE(window.session().gaps().fill_total, std::size_t{1});
            auto* view = child<QTableView>(window, "gapsView");
            auto* show = child<QCheckBox>(window, "gapsShowFill");
            auto* count = child<QLabel>(window, "gapsHiddenFill");
            auto* next = child<QPushButton>(window, "nextGapButton");
            const auto listed = [&](std::uint32_t rva) { return id_row_for_gap(*view, rva) >= 0; };
            QVERIFY(!show->isChecked());
            QVERIFY(!listed(0x2054));
            QVERIFY(listed(0x2068));
            QVERIFY(count->isVisibleTo(&window));
            QCOMPARE(count->text(), QStringLiteral("1 alignment fill span hidden"));
            const auto next_from = [&](std::uint32_t rva, std::uint32_t expected) {
                window.navigate(Rva{rva});
                wait_for([&] { return !window.session().page().pending && window.session().page().requested == Rva{rva}; }, "Could not move the cursor");
                next->click();
                wait_for([&] { return !window.session().page().pending && window.session().page().requested == Rva{expected}; }, "Next gap went to the wrong place");
            };
            next_from(0x2050, 0x2068);
            show->setChecked(true);
            QVERIFY(listed(0x2054));
            QVERIFY(!count->isVisibleTo(&window));
            next_from(0x2050, 0x2054);
            QVERIFY(window.close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }

    void activation_history_keeps_exact_source_and_overlap_requires_choice()
    {
        try {
            auto window = open_window();
            window->navigate(Rva{0x1006});
            wait_for([&] { return window->session().reference() && window->session().reference()->reference.id == "r-second"; }, "Interior source was not selected");
            pin(*window, {ReferenceSubjectKind::Address, {}, Rva{0x2000}}, ReferenceMatch::Resolved);
            auto* browser = child<ReferenceBrowser>(*window);
            QCOMPARE(browser->model()->rowCount(), 1);
            wait_for([&] { return browser->model()->entry(0) != nullptr; }, "Incoming source row is not loaded");
            QCOMPARE(browser->model()->entry(0)->reference.id, std::string("r-first"));
            click_row(*browser->view(), 0, true);
            wait_for([&] { return window->session().reference() && window->session().reference()->reference.id == "r-first"
                && window->session().page().requested == Rva{0x1002} && !window->session().page().pending; }, "Reference activation lost its exact source field");
            QCOMPARE(child<QComboBox>(*window, "referenceSelector")->currentData().toString(), QStringLiteral("r-first"));
            child<QAction>(*window, "backAction")->trigger();
            wait_for([&] { return window->session().reference() && window->session().reference()->reference.id == "r-second"
                && window->session().page().requested == Rva{0x1006} && !window->session().page().pending; }, "Back did not restore the prior interior reference");
            child<QAction>(*window, "forwardAction")->trigger();
            wait_for([&] { return window->session().reference() && window->session().reference()->reference.id == "r-first"
                && window->session().page().requested == Rva{0x1002} && !window->session().page().pending; }, "Forward did not restore the activated source");
            window->navigate(Rva{0x2094});
            wait_for([&] { return !window->session().contribution_view().pending
                && window->session().contribution_view().owner_total == 2; }, "Overlap owners did not load");
            QVERIFY(!window->session().contribution_view().contribution);
            auto* choices = child<QComboBox>(*window, "contributionCandidates");
            const auto choice = choices->findData("c-overlap-b"); QVERIFY(choice >= 0);
            auto* tabs = child<QTabWidget>(*window, "inspectorTabs");
            const auto contribution_tab = [&] {
                for (int i = 0; i < tabs->count(); ++i) if (tabs->tabText(i) == "Allocation") return i;
                return -1;
            }();
            QVERIFY(contribution_tab >= 0); tabs->setCurrentIndex(contribution_tab);
            choices->setCurrentIndex(choice);
            wait_for([&] { return window->session().contribution_view().contribution
                && window->session().contribution_view().contribution->id == "c-overlap-b"; }, "Explicit overlap choice did not select its contribution");
            QVERIFY(!window->session().info().dirty);
            QVERIFY(window->close());
        } catch (const std::exception& error) { QFAIL(error.what()); }
    }
};
} // namespace
QTEST_MAIN(ReferenceWidgetTests)
#include "gui_reference_tests.moc"
