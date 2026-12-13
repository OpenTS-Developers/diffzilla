#include "diff_fixture.hpp"
#include "output_reads.hpp"
#include <atomic>
#include <QScopeGuard>
#include "diffzilla/changes.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/edit.hpp"
#include "gui/build_panel.hpp"
#include "gui/output_read_coordinator.hpp"
#include "gui/window.hpp"
#include "process_environment.hpp"
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QDockWidget>
#include <QFile>
#include <QFileInfo>
#include <QInputDialog>
#include <QLabel>
#include <QLibraryInfo>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSettings>
#include <QSignalSpy>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTest>
#include <QTimer>
#include <fstream>
#include <iostream>
#include <thread>
#include "gui_compare_access.hpp"
namespace compare = diffzilla::testing::compare;
#if defined(_WIN32) && defined(_DEBUG)
#include <crtdbg.h>

#endif
using namespace diffzilla;
using namespace diffzilla::gui;
namespace
{
namespace fs = std::filesystem;
std::atomic<bool> score_read_started{false}, release_score_read{false};
void hold_score_read(detail::OutputRead, const fs::path&)
{
    score_read_started = true;
    while (!release_score_read.load())
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
}
fs::path path(const QString& text)
{
#ifdef _WIN32
    return fs::path(text.toStdWString());
#else
    return fs::path(text.toStdString());
#endif
}
ProjectSnapshot read_saved_snapshot(const fs::path& root)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    for (;;) {
        try {
            return load_project_snapshot(root);
        } catch (const ProjectBusyError&) {
            if (std::chrono::steady_clock::now() >= deadline)
                throw;
            QTest::qWait(10);
        }
    }
}
QString text(const fs::path& value) { return QString::fromStdU16String(value.u16string()); }
void activation(Qt::ApplicationState state)
{
    QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                              Q_ARG(Qt::ApplicationState, state));
}
QString coordination_root;
bool approve(BuildPanel& panel, bool unit = false)
{
    testing::compare::WorkerProbe::coordination_root(panel, coordination_root);
    bool clicked = false;
    QTimer::singleShot(0, &panel, [&] {
        auto* dialog = panel.findChild<QDialog*>("buildReviewDialog");
        if (unit && dialog) {
            auto* validate = dialog->findChild<QPushButton*>("buildValidateUnitPaths");
            if (validate && validate->isEnabled())
                validate->click();
        }
        auto* button = dialog ? dialog->findChild<QPushButton*>("buildApproveRun") : nullptr;
        if (button && button->isEnabled()) {
            clicked = true;
            button->click();
        } else if (dialog)
            dialog->reject();
    });
    panel.configure();
    return clicked;
}
} // namespace
class GuiBuildIntegrationTests : public QObject
{
    Q_OBJECT
  private slots:
    void simple_command_keeps_typed_run_in_through_project_apply_and_save()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(path(directory.path()));
        std::filesystem::create_directory(fixture.root / "work");
        MainWindow mapper;
        mapper.open_project(text(fixture.root), text(fixture.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        const auto mapping = mapper.session().info().mapping_digest;
        mapper.findChild<QAction *>("showDiffAction")->trigger();
        auto window = testing::compare::object(mapper);
        QVERIFY(window);
        auto *panel = window->findChild<BuildPanel *>();
        QVERIFY(panel);
        QTRY_VERIFY_WITH_TIMEOUT(panel->findChild<QPushButton *>("editProjectBuild")->isEnabled(), 15000);
        testing::compare::WorkerProbe::coordination_root(*panel, directory.filePath("coordination"));
        auto *command = panel->findChild<QLineEdit *>("simpleBuildCommand");
        auto *run_in = panel->findChild<QLineEdit *>("simpleBuildRunIn");
        QVERIFY(command && run_in);
        const QString line = "echo built > built.txt";
        QTest::keyClicks(command, line);
        QTest::keyClicks(run_in, ".\\work");
        bool unexpected = false;
        QTimer::singleShot(0, panel, [&] {
            if (auto *dialog = panel->findChild<QDialog *>("simpleBuildReview"))
            {
                unexpected = true;
                dialog->reject();
            }
        });
        QSignalSpy finished(panel, &BuildPanel::finished);
        panel->run();
        QVERIFY(!unexpected);
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(finished[0][0].toBool());
        QVERIFY(QFileInfo::exists(text(fixture.root / "work/built.txt")));
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().dirty, 15000);
        QCOMPARE(run_in->text(), QString(".\\work"));
        QCOMPARE(mapper.session().info().diff_configuration.command(), line.toStdString());
        QCOMPARE(mapper.session().info().diff_configuration.run_in(), std::string("./work"));
        QVERIFY(!std::filesystem::exists(fixture.root / ".local/diff.toml"));
        mapper.session().save();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
        QCOMPARE(read_saved_snapshot(fixture.root).project().diff_configuration.command(), line.toStdString());
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy(), 15000);
        QVERIFY(mapper.session().info().diff_configuration.command().empty());
        QCOMPARE(mapper.session().info().mapping_digest, mapping);
    }
    void mapper_scores_wait_for_build_and_reserve_pending_capture()
    {
        QTemporaryDir directory; QVERIFY(directory.isValid());
        testing::DiffFixture fixture(path(directory.path()));
        fixture.project.modules.front().object_path = "rebuilt.obj";
        fixture.project.diff_configuration = parse_diff_configuration({{"diff.toml", "schema_version=1\nrebuilt_root='..'\n"}});
        const auto root = path(directory.path()) / "configured"; save_project_new(fixture.project, root);
        MainWindow mapper; mapper.open_project(text(root), text(fixture.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        QObject build;
        output_reads().set_build_active(&build, true);
        const auto release_build = qScopeGuard([&] { output_reads().set_build_active(&build, false); });
        score_read_started = false; release_score_read = true;
        detail::set_output_read_observer(hold_score_read);
        const auto observer = qScopeGuard([] { detail::set_output_read_observer(nullptr); });
        mapper.findChild<QAction*>("refreshMatchScoresAction")->trigger();
        QTest::qWait(150); QVERIFY(!score_read_started.load());
        output_reads().set_build_active(&build, false);
        QVERIFY(!output_reads().readers_idle()); // Includes the asynchronous mapping capture.
        QTRY_VERIFY_WITH_TIMEOUT(score_read_started.load(), 15000);
        QTRY_VERIFY_WITH_TIMEOUT(output_reads().readers_idle(), 15000);
        fs::last_write_time(fixture.object_path, fs::last_write_time(fixture.object_path) + std::chrono::seconds(2));
        activation(Qt::ApplicationInactive); score_read_started = false;
        mapper.findChild<QAction*>("refreshMatchScoresAction")->trigger();
        QTest::qWait(150); QVERIFY(!score_read_started.load());
        activation(Qt::ApplicationActive);
        QTRY_VERIFY_WITH_TIMEOUT(score_read_started.load(), 15000);
        QTRY_VERIFY_WITH_TIMEOUT(output_reads().readers_idle(), 15000);
        auto closing = std::make_unique<MainWindow>();
        closing->open_project(text(root), text(fixture.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(closing->session().info().loaded && !closing->session().busy() && output_reads().readers_idle(), 15000);
        closing->findChild<QAction*>("refreshMatchScoresAction")->trigger();
        QVERIFY(!output_reads().readers_idle());
        closing.reset();
        QTRY_VERIFY_WITH_TIMEOUT(output_reads().readers_idle(), 15000);
    }
    void build_waits_for_mapper_score_reader()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(path(directory.path()));
        ProjectEditor editor(read_saved_snapshot(fixture.root));
        editor.apply("Set objects folder", [](Project& project) {
            project.diff_configuration = parse_diff_configuration({{"diff.toml", "schema_version=1\nrebuilt_root='..'\n"}});
        });
        editor.mark_saved(commit_project_changes(editor.base(), editor.prepare_save("Reader fixture")).snapshot);
        MainWindow mapper;
        mapper.open_project(text(fixture.root), text(fixture.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        auto* panel = window->findChild<BuildPanel*>();
        QVERIFY(panel);
        build::CommandSpecification spec;
        spec.project_root = path(mapper.session().info().root);
        spec.process.executable = path(QCoreApplication::applicationFilePath());
        spec.process.working_directory = spec.project_root;
        spec.process.arguments = {"--build-reader-marker", path(directory.filePath("started"))};
        spec.process.output_policy = detail::ProcessOutputPolicy::RetainTail;
        try { panel->set_proposal(build::propose_command(spec)); }
        catch (const std::exception& error) { QFAIL(error.what()); }
        score_read_started = false;
        release_score_read = false;
        detail::set_output_read_observer(hold_score_read);
        const auto release = qScopeGuard([] {
            release_score_read = true;
            detail::set_output_read_observer(nullptr);
        });
        mapper.findChild<QAction*>("refreshMatchScoresAction")->trigger();
        QTRY_VERIFY_WITH_TIMEOUT(score_read_started.load(), 15000);
        QVERIFY(!output_reads().readers_idle());
        QVERIFY(approve(*panel));
        QTest::qWait(250);
        QVERIFY(!QFile::exists(directory.filePath("started")));
        QVERIFY2(panel->running(), qPrintable(panel->findChild<QLabel*>("diffBuildStatus")->text()));
        release_score_read = true;
        QTRY_VERIFY_WITH_TIMEOUT(QFile::exists(directory.filePath("started")), 15000);
        QTRY_VERIFY_WITH_TIMEOUT(!panel->running(), 15000);
    }
    void project_unit_selection_needs_no_image_or_symbol()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(path(directory.path()));
        QVERIFY(fs::remove(fixture.image_path)); // Generated fixture only; never executed.
        ProjectEditor editor(read_saved_snapshot(fixture.root));
        editor.apply("Add explicit build units", [](Project& project) {
            project.schema_version = 2;
            project.comparison_units = {{"primary-tu", "unit", "Primary TU", "unit.obj", {}, {}, {}},
                                        {"secondary-tu", "unit", "Secondary TU", "secondary.obj", {}, {}, {}}};
            project.diff_configuration = with_diff_build_command({}, "unit", {"tools/compiler", {"{unit}"}, "."});
        });
        editor.mark_saved(
            commit_project_changes(editor.base(), editor.prepare_save("Unit selection fixture")).snapshot);
        MainWindow mapper;
        mapper.open_project(text(fixture.root));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        QVERIFY(!mapper.session().info().has_image);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        auto* panel = window->findChild<BuildPanel*>();
        QVERIFY(panel);
        auto* target = window->findChild<QLineEdit*>("diffTargetSelector");
        QVERIFY(target);
        target->clear();
        QTest::keyClick(target, Qt::Key_Return);
        auto* review = panel->findChild<QPushButton*>("reviewProjectBuildUnit");
        auto* label = panel->findChild<QLabel*>("projectBuildUnit");
        QVERIFY(review && label);
        QVERIFY(!review->isEnabled());
        QVERIFY(panel->findChild<QPushButton*>("selectProjectBuildUnit")->isEnabled());
        bool chosen = false;
        QTimer::singleShot(0, panel, [&] {
            auto* dialog = panel->findChild<QInputDialog*>();
            if (dialog) {
                chosen = true;
                dialog->setTextValue("Secondary TU");
                dialog->accept();
            }
        });
        panel->select_project_unit();
        QVERIFY(chosen);
        QTRY_VERIFY_WITH_TIMEOUT(label->toolTip().contains("secondary-tu") && review->isEnabled(), 15000);
        QVERIFY(!panel->findChild<QPushButton*>("runDiffBuild")->isEnabled());
        QVERIFY(!mapper.session().info().dirty);
        window.follow_symbol("entry", "unit");
        QTRY_VERIFY_WITH_TIMEOUT(label->toolTip().contains("secondary-tu") && review->isEnabled(), 15000);
        mapper.session().rename_module("unit", "Changed module label");
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().dirty, 15000);
        QTRY_VERIFY_WITH_TIMEOUT(label->toolTip().contains("secondary-tu") && review->isEnabled(), 15000);
        QTimer::singleShot(0, panel, [&] {
            auto* dialog = panel->findChild<QInputDialog*>();
            if (dialog) {
                dialog->setTextValue("");
                dialog->accept();
            }
        });
        panel->select_project_unit();
        QTRY_VERIFY_WITH_TIMEOUT(!review->isEnabled() && label->text().contains("No object selected for object commands."), 15000);
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
    }
    void open_object_stays_the_build_object_through_mapping_edits()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(path(directory.path()));
        QVERIFY(fs::remove(fixture.image_path)); // Generated fixture only; never executed.
        ProjectEditor editor(read_saved_snapshot(fixture.root));
        editor.apply("Add explicit build units", [](Project& project) {
            project.schema_version = 2;
            project.comparison_units = {{"primary-tu", "unit", "Primary TU", "unit.obj", {}, {}, {}},
                                        {"secondary-tu", "unit", "Secondary TU", "secondary.obj", {}, {}, {}}};
        });
        editor.mark_saved(
            commit_project_changes(editor.base(), editor.prepare_save("Open object fixture")).snapshot);
        MainWindow mapper;
        mapper.open_project(text(fixture.root));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        auto* panel = window->findChild<BuildPanel*>();
        QVERIFY(panel);
        auto* label = panel->findChild<QLabel*>("projectBuildUnit");
        QVERIFY(label);
        const auto settle = [&] {
            QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy(), 15000);
            QTest::qWait(200);
        };
        // An object opened while the mapping is busy becomes the build object once it settles.
        mapper.session().rename_module("unit", "First label");
        QVERIFY(mapper.session().busy());
        window.symbol_page().set_workspace_object(text(fixture.root / "secondary.obj"), "secondary-tu", nullptr);
        settle();
        QVERIFY2(label->toolTip().contains("secondary-tu"), qPrintable(label->text()));
        // A later mapping edit does not lose it.
        mapper.session().rename_module("unit", "Second label");
        settle();
        QVERIFY2(label->toolTip().contains("secondary-tu"), qPrintable(label->text()));
        // Opening another object replaces it.
        window.symbol_page().set_workspace_object(text(fixture.root / "unit.obj"), "primary-tu", nullptr);
        QTRY_VERIFY_WITH_TIMEOUT(label->toolTip().contains("primary-tu"), 15000);
    }
    void closing_parent_during_unit_selection_is_safe()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(path(directory.path()));
        QVERIFY(fs::remove(fixture.image_path));
        QPointer<MainWindow> mapper = new MainWindow;
        mapper->open_project(text(fixture.root));
        QTRY_VERIFY_WITH_TIMEOUT(mapper->session().info().loaded && !mapper->session().busy(), 15000);
        mapper->findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(*mapper);
        QVERIFY(window);
        QPointer<BuildPanel> panel = window->findChild<BuildPanel*>();
        QVERIFY(panel);
        QTimer::singleShot(0, panel, [mapper] { delete mapper.data(); });
        panel->select_project_unit();
        QVERIFY(!mapper);
        QVERIFY(!panel);
    }
    void unit_metadata_reads_are_latest_only_and_id_pinned()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(path(directory.path()));
        QVERIFY(fs::remove(fixture.image_path));
        ProjectEditor editor(read_saved_snapshot(fixture.root));
        editor.apply("Add unit-name collision", [](Project& project) {
            project.schema_version = 2;
            project.comparison_units = {{"actual-id", "unit", "removed-id", "unit.obj", {}, {}, {}}};
        });
        editor.mark_saved(
            commit_project_changes(editor.base(), editor.prepare_save("Metadata query fixture")).snapshot);
        Session session;
        session.open(text(fixture.root));
        QTRY_VERIFY_WITH_TIMEOUT(session.info().loaded && !session.busy(), 15000);
        QVERIFY(!session.info().has_image);
        bool first = false, second = false;
        BuildUnitCapture selected;
        session.read_build_unit("missing", [&](BuildUnitCapture) { first = true; });
        session.read_build_unit("removed-id", [&](BuildUnitCapture result) {
            selected = std::move(result);
            second = true;
        });
        QTRY_VERIFY_WITH_TIMEOUT(second, 15000);
        QVERIFY(!first);
        QVERIFY(selected.unit);
        QCOMPARE(selected.unit->id, std::string("actual-id"));
        second = false;
        session.read_build_unit(
            "removed-id",
            [&](BuildUnitCapture result) {
                selected = std::move(result);
                second = true;
            },
            true);
        QTRY_VERIFY_WITH_TIMEOUT(second, 15000);
        QVERIFY(!selected.unit);
        QVERIFY(!selected.problem.isEmpty());
        second = false;
        session.read_build_unit(
            "actual-id",
            [&](BuildUnitCapture result) {
                selected = std::move(result);
                second = true;
            },
            true);
        session.rename_module("unit", "New label");
        QTRY_VERIFY_WITH_TIMEOUT(second && !session.busy(), 15000);
        QVERIFY(!selected.unit);
        QVERIFY(!selected.problem.isEmpty());
        QVERIFY(!session.reference());
    }
    void shared_commands_use_project_history_and_explicit_save()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(path(directory.path()));
        const auto before = read_saved_snapshot(fixture.root);
        MainWindow mapper;
        mapper.open_project(text(fixture.root), text(fixture.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        auto* panel = window->findChild<BuildPanel*>();
        QVERIFY(panel);
        window->findChild<QPushButton*>("diffBuild")->click();
        QVERIFY(!window->findChild<QDockWidget*>("diffBuildDock")->isHidden());
        QVERIFY(!QApplication::activeModalWidget());

        QTimer::singleShot(0, panel, [&] {
            auto* dialog = panel->findChild<QDialog*>("buildProjectEditor");
            if (!dialog)
                return;
            dialog->findChild<QCheckBox*>("sharedBuildEnabled_all")->setChecked(true);
            dialog->findChild<QLineEdit*>("sharedBuildProgram_all")->setText("../tools/build");
            dialog->findChild<QPlainTextEdit*>("sharedBuildArguments_all")->setPlainText("[\"Release build\",\"\"]");
            dialog->findChild<QPushButton*>("applySharedBuildSettings")->click();
        });
        panel->edit_project();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().dirty &&
                                     mapper.session().info().diff_configuration.build_commands().contains("all"),
                                 15000);
        QCOMPARE(read_saved_snapshot(fixture.root).project().digest, before.project().digest);
        QVERIFY(!panel->running());
        QVERIFY(!panel->findChild<QPushButton*>("runDiffBuild")->isEnabled());
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
        QVERIFY(mapper.session().info().diff_configuration.build_commands().empty());
        mapper.session().redo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().dirty, 15000);
        mapper.session().save("Save shared build proposal");
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && !mapper.session().info().dirty, 15000);
        const auto after = read_saved_snapshot(fixture.root);
        QCOMPARE(after.project().mapping_digest, before.project().mapping_digest);
        QVERIFY(after.project().digest != before.project().digest);
        QCOMPARE(after.project().diff_configuration.build_commands().at("all").arguments[0],
                 std::string("Release build"));
    }
    void partial_outputs_wait_for_build_exit_and_focus_data()
    {
        QTest::addColumn<bool>("unit_mode");
        QTest::newRow("project-command") << false;
        QTest::newRow("stored-unit-command") << true;
    }
    void partial_outputs_wait_for_build_exit_and_focus()
    {
        QFETCH(bool, unit_mode);
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        testing::DiffFixture fixture(path(directory.path()));
        if (unit_mode) {
            ProjectEditor editor(read_saved_snapshot(fixture.root));
            editor.apply("Configure unit object location", [](Project& project) {
                project.diff_configuration = parse_diff_configuration(
                    {{"diff.toml",
                      "schema_version=1\n[units.unit]\nsource_path='../unit.cpp'\nobject_path='../rebuilt.obj'\n"}});
            });
            editor.mark_saved(
                commit_project_changes(editor.base(), editor.prepare_save("Unit build fixture")).snapshot);
        }
        const auto before = read_saved_snapshot(fixture.root);
        QFile original(text(fixture.object_path));
        QVERIFY(original.open(QIODevice::ReadOnly));
        auto rebuilt = original.readAll();
        original.close();
        const auto object = diff::load_coff(fixture.object_path);
        QVERIFY(!object.sections().empty());
        const auto offset = object.sections().front().raw_offset;
        QVERIFY(offset + 5 < static_cast<std::uint32_t>(rebuilt.size()));
        QCOMPARE(static_cast<unsigned char>(rebuilt[static_cast<qsizetype>(offset)]), static_cast<unsigned char>(0xb8));
        rebuilt[static_cast<qsizetype>(offset + 1)] = 2;
        const auto replacement = directory.filePath("new.obj");
        QFile changed(replacement);
        QVERIFY(changed.open(QIODevice::WriteOnly));
        QCOMPARE(changed.write(rebuilt), rebuilt.size());
        changed.close();
        MainWindow mapper;
        mapper.open_project(text(fixture.root), text(fixture.image_path));
        QTRY_VERIFY_WITH_TIMEOUT(mapper.session().info().loaded && !mapper.session().busy(), 15000);
        mapper.findChild<QAction*>("showDiffAction")->trigger();
        auto window = compare::object(mapper);
        QVERIFY(window);
        activation(Qt::ApplicationActive);
        window.follow_symbol("entry", "unit");
        window.open_object(text(fixture.object_path));
        auto* status = window->findChild<QLabel*>("diffStatus");
        auto* panel = window->findChild<BuildPanel*>();
        QVERIFY(status && panel);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("100.00% strict"), 15000);
        QVERIFY(status->text().contains(QChar(0x2194)));
        build::CommandSpecification spec;
        spec.project_root = path(mapper.session().info().root);
        spec.process.executable = path(QCoreApplication::applicationFilePath());
        spec.process.working_directory = spec.project_root;
        spec.process.output_policy = detail::ProcessOutputPolicy::RetainTail;
        const auto marker = directory.filePath("compiler-writing.txt");
        const auto release = directory.filePath("release-build.txt");
        spec.process.arguments = {"--rebuild", fixture.object_path, path(replacement), path(marker), path(release)};
        if (unit_mode) {
            detail::ProcessEnvironment policy;
            policy.inherit = false;
            policy.variables.push_back(
                {path("PATH").native(), path(QLibraryInfo::path(QLibraryInfo::BinariesPath)).native()});
            for (const auto* name : {"SystemRoot", "TEMP", "TMP"}) {
                const auto value = qEnvironmentVariable(name);
                if (!value.isEmpty())
                    policy.variables.push_back({path(name).native(), path(value).native()});
            }
            detail::ProcessEnvironment frozen;
            QVERIFY(!detail::freeze_process_environment(policy, frozen));
            spec.process.environment = std::move(frozen);
            QTRY_VERIFY_WITH_TIMEOUT(
                panel->findChild<QLabel*>("projectBuildUnit")->toolTip().endsWith(": unit"), 15000);
            panel->findChild<QComboBox*>("buildCommandScope")->setCurrentIndex(1);
        }
        panel->set_proposal(build::propose_command(spec));
        QVERIFY(approve(*panel, unit_mode));
        QTRY_VERIFY_WITH_TIMEOUT(
            panel->findChild<QPlainTextEdit*>("diffBuildOutput")->toPlainText().contains("WRITING"), 15000);
        QVERIFY(panel->running());
        const auto generation = mapper.session().info().generation;
        SymbolEdit edit;
        edit.symbol_id = "entry";
        edit.name = "Entry";
        edit.contribution_id = "code";
        edit.rva = Rva{0x1000};
        edit.binding = SymbolBinding::External;
        edit.kind = SymbolKind::Function;
        edit.size = 5;
        mapper.session().update_symbol(edit);
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation > generation, 15000);
        QTRY_VERIFY_WITH_TIMEOUT(
            (compare::WorkerProbe::applied_generation(window.symbol_page()) == mapper.session().info().generation) &&
                !status->text().contains("100.00% strict"),
            15000);
        const auto shortened = mapper.session().info().generation;
        mapper.session().undo();
        QTRY_VERIFY_WITH_TIMEOUT(!mapper.session().busy() && mapper.session().info().generation > shortened &&
                                     !mapper.session().info().dirty,
                                 15000);
        QTRY_VERIFY_WITH_TIMEOUT(
            (compare::WorkerProbe::applied_generation(window.symbol_page()) == mapper.session().info().generation) &&
                status->text().contains("100.00% strict"),
            15000);
        const auto during = status->text();
        QVERIFY(during.contains("build in progress", Qt::CaseInsensitive));
        window->findChild<QPushButton*>("diffRefresh")->click();
        activation(Qt::ApplicationActive);
        QTest::qWait(120);
        QCOMPARE(status->text(), during);
        // Finishing out of focus must retain the stale snapshot until activation.
        activation(Qt::ApplicationInactive);
        QFile release_file(release);
        QVERIFY(release_file.open(QIODevice::WriteOnly));
        release_file.close();
        QTRY_VERIFY_WITH_TIMEOUT(!panel->running(), 15000);
        QVERIFY(status->text().contains("refreshes when you come back to diffzilla"));
        QTest::qWait(100);
        QVERIFY(status->text().contains("refreshes when you come back to diffzilla"));
        // A flag says the scores on screen are out of date, and the header chip reads "stale".
        QVERIFY(status->property("outOfDate").toBool() && !status->text().startsWith("Stale"));
        auto* out_of_date = window->findChild<QLabel*>("diffChipStale");
        QVERIFY(out_of_date && out_of_date->isVisibleTo(window));
        QCOMPARE(out_of_date->text(), QString("stale"));
        QVERIFY(out_of_date->toolTip().contains("refreshes when you come back to diffzilla"));
        activation(Qt::ApplicationActive);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("strict") && !status->property("outOfDate").toBool() &&
                                     !status->text().contains("100.00% strict"),
                                 15000);
        // What the build did to the score stays beside it.
        auto* change = window->findChild<QLabel*>("diffScoreChange");
        QVERIFY(change);
        QTRY_VERIFY2_WITH_TIMEOUT(change->isVisibleTo(window) && change->text() == "(was 100.00%)", qPrintable(change->text()), 15000);
        QCOMPARE(change->parentWidget(), window->findChild<QWidget*>("diffScore")->parentWidget());
        QVERIFY(!window->findChild<QLabel*>("diffStatusSummary")->text().contains("100.00%"));
        QCOMPARE(read_saved_snapshot(fixture.root).project().digest, before.project().digest);
        QVERIFY(!mapper.session().info().dirty);
        const auto capture = qEnvironmentVariable("DIFFZILLA_DIFF_BUILD_CAPTURE");
        if (!capture.isEmpty()) {
            window->findChild<QDockWidget*>("diffBuildDock")->show();
            QVERIFY(window->grab().save(capture));
        }
    }
};
int main(int argc, char** argv)
{
#if defined(_WIN32) && defined(_DEBUG)
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
#endif
    if (argc == 3 && std::string(argv[1]) == "--build-reader-marker") {
        std::ofstream marker(argv[2]);
        marker << "started";
        return marker ? 0 : 2;
    }
    if (argc == 6 && std::string(argv[1]) == "--rebuild") {
        std::ifstream source(argv[3], std::ios::binary);
        const std::string bytes((std::istreambuf_iterator<char>(source)), {});
        if (bytes.empty())
            return 2;
        {
            std::ofstream output(argv[2], std::ios::binary | std::ios::trunc);
            output << "partial";
        }
        {
            std::ofstream marker(argv[4]);
            marker << "writing";
        }
        std::cout << "WRITING" << std::flush;
        for (unsigned attempt = 0; attempt < 3000 && !fs::exists(argv[5]); ++attempt)
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        if (!fs::exists(argv[5]))
            return 4;
        std::ofstream output(argv[2], std::ios::binary | std::ios::trunc);
        output.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        return output ? 0 : 3;
    }
    QApplication app(argc, argv);
    QCoreApplication::setOrganizationName("diffzilla-tests");
    QCoreApplication::setApplicationName("gui-build-integration");
    QStandardPaths::setTestModeEnabled(true);
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QTemporaryDir settings;
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings.path());
    coordination_root = settings.path();
    GuiBuildIntegrationTests tests;
    return QTest::qExec(&tests, argc, argv);
}
#include "gui_build_integration_tests.moc"
