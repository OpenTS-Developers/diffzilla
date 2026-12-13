#include "diffzilla/changes.hpp"
#include "diffzilla/project.hpp"
#include "gui/build_approval_settings.hpp"
#include "gui/build_compile_picker.hpp"
#include "gui/build_diagnostics.hpp"
#include "gui/build_panel.hpp"
#include "gui/directory_read.hpp"
#include "gui/build_project_editor.hpp"
#include "gui/image_locations.hpp"
#include "gui/output_read_coordinator.hpp"
#include "gui/theme.hpp"
#include "process_environment.hpp"
#include "type_build_cli.hpp"
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QClipboard>
#include <QCompleter>
#include <QDropEvent>
#include <QInputMethodEvent>
#include <QMenu>
#include <QMimeData>
#include <QCryptographicHash>
#include <QDialog>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLibraryInfo>
#include <QLineEdit>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QPointer>
#include <QProcess>
#include <QPushButton>
#include <QScopeGuard>
#include <QSettings>
#include <QSignalSpy>
#include <QStandardPaths>
#include <QSysInfo>
#include <QTabWidget>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QTest>
#include <QTimer>
#include <QToolButton>
#include <QUuid>
#include <fstream>
#include <iostream>
#include <thread>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#ifdef _DEBUG
#include <crtdbg.h>
#endif
#endif
using namespace diffzilla;
using namespace diffzilla::gui;
namespace diffzilla::testing::compare
{
struct WorkerProbe
{
    static void simple_program(gui::BuildPanel &panel, const QString &program)
    {
        panel.simple_proposer_ = [&panel, program](const QString &command, const QString &directory) {
            auto spec = build::simple_command_proposal(command.toStdString(), directory.toStdString(),
                                                       std::filesystem::path(panel.root_.toStdWString()))
                            .specification();
            spec.process.executable = std::filesystem::path(program.toStdWString());
            spec.process.command_line =
                L"\"" + spec.process.executable.native() + L"\" /d /s /c \"" + command.toStdWString() + L"\"";
            return build::propose_command(std::move(spec));
        };
    }
    static void coordination_root(gui::BuildPanel &panel, const QString &root)
    {
        panel.coordination_root_ = root;
    }
    static void source_watch_rearm(gui::BuildPanel &panel, std::function<bool()> control)
    {
        panel.source_watch_rearm_ = std::move(control);
    }
    static void choose_directory(gui::BuildPanel &panel, const QString &folder)
    {
        panel.simple_directory_picker_ = [folder](const QString &) { return folder; };
    }
};
} // namespace diffzilla::testing::compare
namespace
{
namespace fs = std::filesystem;
QString local_settings_path;
struct RemoveTestLink {
    fs::path value;
    ~RemoveTestLink()
    {
        std::error_code error;
        fs::remove(value, error);
    }
};
fs::path path(const QString& value)
{
#ifdef _WIN32
    return fs::path(value.toStdWString());
#else
    return fs::path(value.toStdString());
#endif
}
build::CommandProposal proposal(const QString& root, const QString& marker, bool hold = false)
{
    build::CommandSpecification value;
    value.project_root = path(root);
    auto& c = value.process;
    c.executable = path(QCoreApplication::applicationFilePath());
    c.working_directory = path(root);
    c.output_policy = detail::ProcessOutputPolicy::RetainTail;
    c.arguments = {hold ? "--hold" : "--write", path(marker)};
    return build::propose_command(value);
}
QString settings_group(const QString& root)
{
    return "localBuild/v1/" +
           QString::fromLatin1(QCryptographicHash::hash(root.toUtf8(), QCryptographicHash::Sha256).toHex());
}
void select_project_command(BuildPanel &panel)
{
    testing::compare::WorkerProbe::coordination_root(panel, local_settings_path);
    panel.findChild<QComboBox *>("buildCommandScope")->setCurrentIndex(1);
}
build::CommandProposal response_proposal(const QString& root, const QString& marker)
{
    auto spec = proposal(root, marker).specification();
    spec.process.arguments = {"--write-response", path(marker), "@input.rsp"};
    spec.process.environment.inherit = false;
    spec.process.environment.variables.push_back(
        {path("PATH").native(), path(QLibraryInfo::path(QLibraryInfo::BinariesPath)).native()});
    for (const auto* name : {"SystemRoot", "TEMP", "TMP"}) {
        const auto value = qEnvironmentVariable(name);
        if (!value.isEmpty())
            spec.process.environment.variables.push_back({path(name).native(), path(value).native()});
    }
    detail::ProcessEnvironment frozen;
    const auto failure = detail::freeze_process_environment(spec.process.environment, frozen);
    if (failure)
        throw std::runtime_error(failure->message);
    spec.process.environment = std::move(frozen);
    return build::propose_command(spec);
}
build::CommandProposal unit_proposal(const QString& root, const QString& marker)
{
    auto spec = proposal(root, marker).specification();
    spec.process.environment = response_proposal(root, marker).specification().process.environment;
    return build::propose_command(spec);
}
BuildProjectContext unit_context(std::string id = "u", std::string object = "u.txt")
{
    BuildProjectContext result;
    result.configuration = parse_diff_configuration(
        {{"diff.toml", "schema_version=1\n[units.u]\nsource_path='u.cpp'\nobject_path='" + object +
                           "'\n"
                           "[units.v]\nsource_path='v.cpp'\nobject_path='v.txt'\n"}});
    result.generation = 1;
    result.unit = build::SharedBuildUnit{std::move(id), "unused.obj", "unused.cpp"};
    return result;
}
BuildProjectContext simple_context(std::string command, std::string directory = ".",
                                   DiffSettingsFile file = DiffSettingsFile::ThisMachine)
{
    BuildProjectContext result;
    result.editable = true;
    result.generation = 1;
    if (!command.empty())
        result.configuration = with_diff_setting(result.configuration, {"build", "command"}, command, file);
    result.configuration = with_diff_setting(result.configuration, {"build", "run_in"}, directory, file);
    return result;
}
bool simple_dialog(BuildPanel &panel, const QString &expected, bool approve = false,
                   const QString &reason = {})
{
    bool seen = false;
    QTimer::singleShot(0, &panel, [&] {
        auto *dialog = panel.findChild<QDialog *>("simpleBuildReview");
        if (!dialog)
            return;
        auto *preview = dialog->findChild<QPlainTextEdit *>("simpleBuildCommandPreview");
        auto *origin = dialog->findChild<QLabel *>("simpleBuildOrigin");
        auto *launched = dialog->findChild<QPlainTextEdit *>("simpleBuildLaunchedLine");
        seen = preview && preview->isReadOnly() && preview->lineWrapMode() == QPlainTextEdit::WidgetWidth &&
               preview->toPlainText() == expected && origin && origin->text().contains(reason) && launched &&
               launched->toPlainText().contains(" /d /s /c ");
        if (approve)
            dialog->findChild<QPushButton *>("simpleBuildRun")->click();
        else
            QTest::keyClick(dialog, Qt::Key_Return);
    });
    panel.run();
    return seen;
}
bool approve_simple_without_running(BuildPanel &panel, const QString &line)
{
    QTemporaryDir coordination;
    testing::compare::WorkerProbe::coordination_root(panel, coordination.path());
    if (!simple_dialog(panel, line, true))
        return false;
    panel.cancel();
    return QTest::qWaitFor([&] { return !panel.running(); }, 15000);
}
bool review_unit(BuildPanel& panel, bool approve)
{
    testing::compare::WorkerProbe::coordination_root(panel, local_settings_path);
    bool clicked = false;
    QTimer::singleShot(0, &panel, [&] {
        auto* dialog = panel.findChild<QDialog*>("buildReviewDialog");
        if (!dialog)
            return;
        auto* validate = dialog->findChild<QPushButton*>("buildValidateUnitPaths");
        if (validate && validate->isEnabled())
            validate->click();
        auto* bound = dialog->findChild<QLabel*>("buildReviewedUnitPaths");
        QVERIFY(bound);
        for (const auto* field : {"Source file:", "Object file:", "Program:", "Run in:"})
            QVERIFY(bound->text().contains(field));
        QTRY_VERIFY(bound->height() >= bound->heightForWidth(bound->width()));
        const auto image = qEnvironmentVariable("DIFFZILLA_UNIT_COMMAND_REVIEW_CAPTURE");
        if (!image.isEmpty()) {
            diffzilla::gui::apply_saved_theme(); QTest::qWait(80);
            QVERIFY(dialog->grab().save(image));
        }
        auto* button = dialog->findChild<QPushButton*>(approve ? "buildApproveRun" : "buildSaveProposal");
        clicked = button && button->isEnabled();
        if (clicked)
            button->click();
        else
            dialog->reject();
    });
    panel.configure();
    return clicked;
}
bool review(BuildPanel& panel, bool approve)
{
    testing::compare::WorkerProbe::coordination_root(panel, local_settings_path);
    bool clicked = false;
    QTimer::singleShot(0, &panel, [&] {
        auto* dialog = panel.findChild<QDialog*>("buildReviewDialog");
        auto* button =
            dialog ? dialog->findChild<QPushButton*>(approve ? "buildApproveRun" : "buildSaveProposal") : nullptr;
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
class GuiBuildTests : public QObject
{
    Q_OBJECT
  private slots:
    void an_earlier_command_line_approval_counts_for_the_new_model()
    {
        QTemporaryDir directory;
        BuildPanel panel(directory.path(), [] { return false; });
        panel.set_project_context(simple_context("echo carried"));
        QVERIFY(approve_simple_without_running(panel, "echo carried"));
        SettingsApprovalStore store;
        auto approvals = build_approvals(store, directory.path());
        QVERIFY(approvals.approved("echo carried", "."));
        QVERIFY(!approvals.approved("echo carried", "other"));
        QVERIFY(!approvals.approved("echo other", "."));
        QVERIFY(!build_approvals(store, directory.path() + "/sub").approved("echo carried", "."));
        approvals.approve("command", "echo typed", ".");
        QVERIFY(build_approvals(store, directory.path()).approved("echo typed", "."));
        approvals.forget_all(QUuid::createUuid().toString().toStdString());
        QVERIFY(!build_approvals(store, directory.path()).approved("echo carried", "."));
        QVERIFY(!build_approvals(store, directory.path()).approved("echo typed", "."));
        // The earlier panel asks again too: its review opens, and Enter closes it without running.
        BuildPanel again(directory.path(), [] { return false; });
        QTemporaryDir coordination;
        testing::compare::WorkerProbe::coordination_root(again, coordination.path());
        again.set_project_context(simple_context("echo carried"));
        QVERIFY(simple_dialog(again, "echo carried"));
        QVERIFY(!again.running());
    }
    void earlier_saved_commands_are_read_for_the_move()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        BuildPanel panel(directory.path(), [] { return false; });
        select_project_command(panel);
        panel.set_proposal(proposal(directory.path(), directory.filePath("global.txt")));
        QVERIFY(review(panel, false));
        panel.set_project_context(unit_context());
        panel.findChild<QComboBox *>("buildCommandScope")->setCurrentIndex(2);
        panel.set_proposal(unit_proposal(directory.path(), directory.filePath("u.txt")));
        QVERIFY(review_unit(panel, false));
        const auto earlier = read_earlier_build_commands(directory.path());
        QVERIFY2(earlier.problems.empty(), qPrintable(earlier.problems.empty() ? QString{} : earlier.problems.front()));
        QVERIFY(earlier.project.has_value());
        QCOMPARE(earlier.project->program, path(QCoreApplication::applicationFilePath()));
        QCOMPARE(earlier.project->arguments.front(), std::string("--write"));
        QCOMPARE(earlier.objects.size(), std::size_t(1));
        QCOMPARE(earlier.objects.front().object_id, std::string("u"));
        QVERIFY(earlier.objects.front().frozen_environment);
        const auto offer = build::offer_earlier_command(*earlier.project, path(directory.path()), nullptr);
        QVERIFY2(offer.problem.empty(), offer.problem.c_str());
        QVERIFY(offer.line.find(" --write ") != std::string::npos && offer.run_in.empty());
    }
    void gui_and_cli_share_the_known_build_lock_folder()
    {
#ifdef _WIN32
        auto &app = *QCoreApplication::instance();
        const auto old = app.property("_diffzillaBuildCoordinationLocation");
        app.setProperty("_diffzillaBuildCoordinationLocation", QVariant{});
        const auto restore = qScopeGuard([&] { app.setProperty("_diffzillaBuildCoordinationLocation", old); });
        BuildPanel panel(QString{}, [] { return true; });
        QProcess cli;
        auto environment = QProcessEnvironment::systemEnvironment();
        environment.insert("LOCALAPPDATA", QDir(local_settings_path).filePath("redirected"));
        cli.setProcessEnvironment(environment);
        cli.start(QCoreApplication::applicationFilePath(), {"--type-build-lock-folder"});
        QVERIFY(cli.waitForFinished());
        QCOMPARE(cli.exitStatus(), QProcess::NormalExit);
        QCOMPARE(cli.exitCode(), 0);
        QVERIFY(!panel.coordination_directory().isEmpty());
        QCOMPARE(QString::fromUtf8(cli.readAllStandardOutput()), panel.coordination_directory());
#else
        QSKIP("The product's default build-lock folder uses the Windows known folder.");
#endif
    }
    void cached_approval_presence_updates_between_panels()
    {
        QTemporaryDir directory;
        BuildPanel first(directory.path(), [] { return false; }),
            second(directory.path(), [] { return false; });
        const auto context = simple_context("echo cache");
        first.set_project_context(context);
        second.set_project_context(context);
        auto *revoke = second.findChild<QPushButton *>("revokeDiffBuild");
        QVERIFY(!revoke->isEnabled());
        QVERIFY(approve_simple_without_running(first, "echo cache"));
        second.set_project_context(context);
        QVERIFY(revoke->isEnabled());
        first.revoke();
        QVERIFY(!revoke->isEnabled());
        QSettings settings;
        settings.setValue(settings_group(directory.path()) + "/simple/approved",
                          QByteArray("invalid stored record"));
        settings.sync();
        QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                                  Q_ARG(Qt::ApplicationState, Qt::ApplicationActive));
        QVERIFY(revoke->isEnabled());
    }
    void typed_build_preserves_an_unrelated_local_problem()
    {
        QTemporaryDir directory;
        BuildPanel panel(directory.path(), [] { return true; });
        testing::compare::WorkerProbe::coordination_root(panel, directory.filePath("coordination"));
        BuildProjectContext context;
        context.editable = true;
        context.configuration = parse_diff_configuration({}, "# untouched\nunknown_key=true\n");
        panel.set_project_context(context);
        DiffConfiguration applied;
        bool changed = false, asked = false;
        connect(&panel, &BuildPanel::projectConfigurationChanged, &panel, [&](DiffConfiguration c, auto) {
            applied = std::move(c);
            changed = true;
        });
        auto *command = panel.findChild<QLineEdit *>("simpleBuildCommand");
        QTest::keyClicks(command, "echo built > built.txt");
        QTimer::singleShot(0, &panel, [&] {
            if (auto *dialog = panel.findChild<QDialog *>("simpleBuildReview"))
            {
                asked = true;
                dialog->reject();
            }
        });
        QSignalSpy finished(&panel, &BuildPanel::finished);
        panel.run();
        QVERIFY(!asked);
        QVERIFY(changed);
        QCOMPARE(applied.command(), std::string("echo built > built.txt"));
        QVERIFY(applied.local_text().find("# untouched\nunknown_key=true") != std::string::npos);
        QVERIFY(!applied.local_problem().empty());
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(finished[0][0].toBool());
        QVERIFY(QFileInfo::exists(directory.filePath("built.txt")));
    }
    void ineffective_pair_is_refused_without_any_configuration_update()
    {
        QTemporaryDir directory;
        BuildPanel panel(directory.path(), [] { return true; });
        testing::compare::WorkerProbe::coordination_root(panel, directory.filePath("coordination"));
        BuildProjectContext context;
        context.editable = true;
        context.configuration = parse_diff_configuration({}, "[build]\nunknown=true\n");
        panel.set_project_context(context);
        auto *command = panel.findChild<QLineEdit *>("simpleBuildCommand");
        const QString line = "@echo harmless > must-not-run.txt";
        QTest::keyClicks(command, line);
        QSignalSpy changed(&panel, &BuildPanel::projectConfigurationChanged);
        panel.run();
        QCOMPARE(changed.count(), 0);
        QVERIFY(!panel.running());
        QCOMPARE(command->text(), line);
        QVERIFY(!QSettings().contains(settings_group(directory.path()) + "/simple/approved"));
        const auto status = panel.findChild<QLabel *>("diffBuildStatus")->text();
        QVERIFY(status.startsWith("Cannot save Command and Run in as the effective values. No settings were changed."));
        QVERIFY(status.contains(".local/diff.toml"));
        QVERIFY(status.contains("unknown"));
        QVERIFY(!QFileInfo::exists(directory.filePath("must-not-run.txt")));
        QCOMPARE(context.configuration.local_text(), std::string("[build]\nunknown=true\n"));
    }
    void clearing_run_in_saves_an_effective_empty_value_and_resyncs()
    {
        QTemporaryDir directory;
        BuildPanel panel(directory.path(), [] { return true; });
        testing::compare::WorkerProbe::coordination_root(panel, directory.filePath("coordination"));
        auto context = simple_context("echo stored", "old");
        context.configuration = parse_diff_configuration(
            {{"diff.toml", "[build]\ncommand='echo shared'\nrun_in='shared'\n"}},
            "[build]\ncommand='echo stored'\nrun_in='old'\n");
        panel.set_project_context(context);
        DiffConfiguration applied;
        connect(&panel, &BuildPanel::projectConfigurationChanged, &panel, [&](auto c, auto) {
            applied = c;
            context.configuration = c;
            ++context.generation;
            panel.set_project_context(context);
        });
        auto *command = panel.findChild<QLineEdit *>("simpleBuildCommand");
        auto *run_in = panel.findChild<QLineEdit *>("simpleBuildRunIn");
        command->clear();
        run_in->clear();
        const QString line = "@echo built > saved.txt";
        QTest::keyClicks(command, line);
        QSignalSpy finished(&panel, &BuildPanel::finished);
        bool asked = false;
        QTimer::singleShot(0, &panel, [&] {
            if (auto *dialog = panel.findChild<QDialog *>("simpleBuildReview")) {
                asked = true;
                dialog->reject();
            }
        });
        panel.run();
        QVERIFY(!asked);
        QCOMPARE(applied.command(), line.toStdString());
        QVERIFY(applied.run_in().empty());
        QVERIFY(applied.local_text().find("run_in") == std::string::npos);
        QCOMPARE(applied.files().at("diff.toml"), std::string("[build]\ncommand='echo shared'\nrun_in='shared'\n"));
        QVERIFY(!command->isUndoAvailable());
        QCOMPARE(command->text(), line);
        QVERIFY(run_in->text().isEmpty());
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(finished[0][0].toBool());
        QVERIFY(QFileInfo::exists(directory.filePath("saved.txt")));
    }
    void typed_command_after_a_build_without_run_in_runs_without_review()
    {
        QTemporaryDir directory;
        QVERIFY(QDir().mkpath(directory.filePath("work")));
        BuildPanel panel(directory.path(), [] { return true; });
        testing::compare::WorkerProbe::coordination_root(panel, directory.filePath("coordination"));
        BuildProjectContext context;
        context.editable = true;
        panel.set_project_context(context);
        connect(&panel, &BuildPanel::projectConfigurationChanged, &panel, [&](auto config, auto) {
            context.configuration = config;
            ++context.generation;
            panel.set_project_context(context);
        });
        auto *command = panel.findChild<QLineEdit *>("simpleBuildCommand");
        auto *run_in = panel.findChild<QLineEdit *>("simpleBuildRunIn");
        QSignalSpy finished(&panel, &BuildPanel::finished);
        QTest::keyClicks(command, "@echo first > first.txt");
        panel.run();
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(finished[0][0].toBool());
        QTest::keyClicks(run_in, "work");
        QVERIFY(simple_dialog(panel, command->text(), true));
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 2, 15000);
        QVERIFY(finished[1][0].toBool());
        run_in->clear();
        command->clear();
        const QString line = "@echo last > last.txt";
        QTest::keyClicks(command, line);
        QVERIFY(!simple_dialog(panel, line));
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 3, 15000);
        QVERIFY(finished[2][0].toBool());
        QVERIFY(QFileInfo::exists(directory.filePath("last.txt")));
    }
    void browsing_for_run_in_does_not_authorize_network_paths()
    {
        QTemporaryDir directory;
        BuildPanel panel(directory.path(), [] { return false; });
        panel.set_project_context({});
        const QString selected = "//synthetic.invalid/share/work";
        testing::compare::WorkerProbe::choose_directory(panel, selected);
        panel.findChild<QPushButton *>("simpleBuildBrowse")->click();
        QCOMPARE(panel.findChild<QLineEdit *>("simpleBuildRunIn")->text(), selected);
        QVERIFY(!may_probe_network_path(QSettings(), directory.path(), selected));
    }
    void local_run_in_prevents_a_typed_pair_from_writing_shared()
    {
        QTemporaryDir directory;
        QVERIFY(QDir().mkpath(directory.filePath("work")));
        BuildPanel panel(directory.path(), [] { return true; });
        testing::compare::WorkerProbe::coordination_root(panel, directory.filePath("coordination"));
        BuildProjectContext context;
        context.editable = true;
        const std::string shared = "[build]\ncommand='echo stored'\nrun_in='shared'\n";
        context.configuration = parse_diff_configuration({{"diff.toml", shared}}, "[build]\nrun_in='local'\n");
        panel.set_project_context(context);
        DiffConfiguration applied;
        connect(&panel, &BuildPanel::projectConfigurationChanged, &panel, [&](auto c, auto) {
            applied = c;
            context.configuration = c;
            ++context.generation;
            panel.set_project_context(context);
        });
        auto *command = panel.findChild<QLineEdit *>("simpleBuildCommand");
        auto *run_in = panel.findChild<QLineEdit *>("simpleBuildRunIn");
        command->clear(); run_in->clear();
        const QString line = "@echo built > saved.txt";
        QTest::keyClicks(command, line);
        QTest::keyClicks(run_in, "work");
        QSignalSpy finished(&panel, &BuildPanel::finished);
        bool asked = false;
        QTimer::singleShot(0, &panel, [&] {
            if (auto *dialog = panel.findChild<QDialog *>("simpleBuildReview")) {
                asked = true;
                dialog->reject();
            }
        });
        panel.run();
        QVERIFY(!asked);
        QCOMPARE(applied.files().at("diff.toml"), shared);
        QCOMPARE(applied.command(), line.toStdString());
        QCOMPARE(applied.run_in(), std::string("work"));
        QCOMPARE(applied.origin("build.command"), DiffSettingsFile::ThisMachine);
        QCOMPARE(applied.origin("build.run_in"), DiffSettingsFile::ThisMachine);
        QVERIFY(!command->isUndoAvailable() && !run_in->isUndoAvailable());
        QCOMPARE(command->text(), line); QCOMPARE(run_in->text(), QString("work"));
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(finished[0][0].toBool());
        QVERIFY(QFileInfo::exists(directory.filePath("work/saved.txt")));
        QVERIFY(!QFileInfo::exists(directory.filePath("saved.txt")));
    }
    void reload_while_waiting_reports_changed_fields_before_launch_data()
    {
        QTest::addColumn<QString>("replacement");
        QTest::newRow("changed") << QString("echo replacement > must-not-run.txt");
        QTest::newRow("cleared") << QString{};
        QTest::newRow("invalid") << QString("echo\tbad");
    }
    void reload_while_waiting_reports_changed_fields_before_launch()
    {
        QFETCH(QString, replacement);
        QTemporaryDir directory;
        bool ready = false;
        BuildPanel panel(directory.path(), [&] { return ready; });
        testing::compare::WorkerProbe::coordination_root(panel, directory.filePath("coordination"));
        auto context = simple_context("echo harmless > must-not-run.txt");
        panel.set_project_context(context);
        QVERIFY(simple_dialog(panel, "echo harmless > must-not-run.txt", true));
        QVERIFY(panel.running());
        context.configuration = replacement.isEmpty() ? DiffConfiguration{}
            : simple_context("echo replacement > must-not-run.txt").configuration;
        ++context.project_epoch;
        panel.set_project_context(context);
        if (replacement.contains('\t'))
            panel.findChild<QLineEdit *>("simpleBuildCommand")->setText(replacement);
        QSignalSpy finished(&panel, &BuildPanel::finished);
        ready = true;
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(!finished[0][0].toBool());
        QCOMPARE(panel.findChild<QLabel *>("diffBuildStatus")->text(),
                 QString("Build failed: Command or Run in changed before launch. Build again."));
        QVERIFY(!QFileInfo::exists(directory.filePath("must-not-run.txt")));
    }
    void settings_draft_origin_and_panel_recreation_require_review()
    {
        QTemporaryDir directory;
        {
            BuildPanel first(directory.path(), [] { return false; });
            first.set_project_context(simple_context("echo historical-file", "one"));
        }
        BuildPanel panel(directory.path(), [] { return false; });
        auto context = simple_context("echo settings-draft", "two");
        context.settings_unsaved = true;
        panel.set_project_context(context);
        QVERIFY(simple_dialog(panel, "echo settings-draft", false, "First seen with unsaved project changes"));
        auto *command = panel.findChild<QLineEdit *>("simpleBuildCommand");
        auto *run_in = panel.findChild<QLineEdit *>("simpleBuildRunIn");
        command->clear();
        run_in->clear();
        QTest::keyClicks(command, "echo historical-file");
        QVERIFY(simple_dialog(panel, "echo historical-file", false, "This machine's settings"));
    }
    void input_routes_follow_the_exact_typed_rule()
    {
        for (const auto *route : {"paste", "drop", "input-method", "autocomplete", "menu-undo", "menu-redo"})
        {
            QTemporaryDir directory;
            BuildPanel panel(directory.path(), [] { return false; });
            panel.show();
            testing::compare::WorkerProbe::coordination_root(panel, directory.filePath("coordination"));
            BuildProjectContext empty_file;
            empty_file.configuration =
                parse_diff_configuration({{"diff.toml", "[build]\ncommand=''\nrun_in=''\nunknown=true\n"}});
            panel.set_project_context(empty_file);
            panel.set_project_context({});
            QTest::keyClicks(panel.findChild<QLineEdit *>("simpleBuildRunIn"), directory.path());
            auto *field = panel.findChild<QLineEdit *>("simpleBuildCommand");
            field->setFocus();
            if (QString(route) != "menu-undo" && QString(route) != "menu-redo")
            {
                QTest::keyClicks(field, "discard");
                field->selectAll();
                QTest::keyClick(field, Qt::Key_Delete);
            }
            const QString line = "echo harmless > must-not-run.txt";
            if (QString(route) == "paste")
            {
                QApplication::clipboard()->setText(line);
                field->paste();
            }
            else if (QString(route) == "drop")
            {
                QMimeData data;
                data.setText(line);
                QDragEnterEvent enter(QPoint(2, 2), Qt::CopyAction, &data, Qt::LeftButton, Qt::NoModifier);
                QApplication::sendEvent(field, &enter);
                QDropEvent drop(QPointF(2, 2), Qt::CopyAction, &data, Qt::LeftButton, Qt::NoModifier);
                QApplication::sendEvent(field, &drop);
            }
            else if (QString(route) == "input-method")
            {
                QInputMethodEvent event;
                event.setCommitString(line);
                QApplication::sendEvent(field, &event);
            }
            else if (QString(route) == "autocomplete")
            {
                auto *completer = new QCompleter(QStringList{line}, field);
                field->setCompleter(completer);
                field->setFocus();
                QApplication::processEvents();
                QMetaObject::invokeMethod(completer, "activated", Qt::DirectConnection, Q_ARG(QString, line));
                field->setCompleter(nullptr);
            }
            else
            {
                QTest::keyClicks(field, line);
                if (QString(route) == "menu-redo")
                    field->undo();
                auto menu = std::unique_ptr<QMenu>(field->createStandardContextMenu());
                bool triggered = false;
                for (auto *action : menu->actions())
                    if (action->text().contains(QString(route) == "menu-redo" ? "Redo" : "Undo"))
                    {
                        QVERIFY(action->isEnabled());
                        action->trigger();
                        triggered = true;
                        break;
                    }
                QVERIFY(triggered);
                if (QString(route) == "menu-undo")
                {
                    QVERIFY2(field->text().isEmpty(), qPrintable(field->text()));
                    field->redo();
                }
            }
            QCOMPARE(field->text(), line);
            bool asked = false;
            QTimer::singleShot(0, &panel, [&] {
                if (auto *dialog = panel.findChild<QDialog *>("simpleBuildReview"))
                {
                    asked = true;
                    dialog->reject();
                }
            });
            panel.run();
            const bool completion = QString(route) == "autocomplete";
            QCOMPARE(asked, completion);
            QCOMPARE(panel.running(), !completion);
            panel.cancel();
            QTRY_VERIFY_WITH_TIMEOUT(!panel.running(), 15000);
            QVERIFY(!QFileInfo::exists(directory.filePath("must-not-run.txt")));
        }
    }
    void simple_launch_rechecks_actual_program_bytes_A8()
    {
        QTemporaryDir directory;
        const auto program = directory.filePath("test-cmd.exe");
        const auto system = build::simple_command_proposal("echo harmless", ".", path(directory.path()))
                                .specification()
                                .process.executable;
        QVERIFY(QFile::copy(QString::fromStdWString(system.native()), program));
        bool ready = false;
        BuildPanel panel(directory.path(), [&] { return ready; });
        testing::compare::WorkerProbe::simple_program(panel, program);
        testing::compare::WorkerProbe::coordination_root(panel, directory.filePath("coordination"));
        panel.set_project_context(simple_context("echo harmless > must-not-run.txt"));
        QSignalSpy finished(&panel, &BuildPanel::finished);
        QVERIFY(simple_dialog(panel, "echo harmless > must-not-run.txt", true));
        QVERIFY(panel.running());
        QFile changed(program);
        QVERIFY(changed.open(QIODevice::Append));
        changed.write("changed bytes");
        changed.close();
        ready = true;
        QTRY_VERIFY_WITH_TIMEOUT(!panel.running(), 15000);
        QVERIFY(panel.findChild<QLabel *>("diffBuildStatus")
                    ->text()
                    .contains("Build again to review the Command"));
        QVERIFY(!QFileInfo::exists(directory.filePath("must-not-run.txt")));
    }
    void file_values_cannot_become_typed_through_edit_routes()
    {
        // These are deliberate user input routes. New values entered from an empty field count as
        // typed, except Undo/Redo. A value from either file never counts, through any route.
        for (const auto *route :
             {"keyboard-undo", "paste", "drop", "input-method", "autocomplete", "menu-undo", "menu-redo"})
        {
            for (const auto *which : {"simpleBuildCommand", "simpleBuildRunIn"})
            {
                QTemporaryDir directory;
                BuildPanel panel(directory.path(), [] { return false; });
                panel.show();
                const auto line =
                    QString("echo harmless") + QString(300, ' ') + "& echo suffix > must-not-run.txt";
                auto context = simple_context(QString(which) == "simpleBuildCommand" ? line.toStdString()
                                                                                     : "echo file-command",
                                              directory.path().toStdString(), DiffSettingsFile::Shared);
                if (QString(which) == "simpleBuildCommand")
                    context.configuration = with_diff_setting(context.configuration, {"build", "run_in"}, {},
                                                              DiffSettingsFile::Shared);
                panel.set_project_context(context);
                if (QString(which) == "simpleBuildRunIn")
                {
                    auto *command = panel.findChild<QLineEdit *>("simpleBuildCommand");
                    command->clear();
                    QTest::keyClicks(command, line);
                }
                auto *field = panel.findChild<QLineEdit *>(which);
                field->setFocus();
                const auto loaded = field->text();
                field->selectAll();
                QTest::keyClick(field, Qt::Key_Delete);
                if (QString(route) == "keyboard-undo")
                {
                    QTest::keyClick(field, Qt::Key_Z, Qt::ControlModifier);
                    // A deletion must not put a file value in the field's undo history.
                    QVERIFY2(field->text().isEmpty(), route);
                    QTest::keyClicks(field, loaded);
                }
                else if (QString(route) == "paste")
                {
                    QApplication::clipboard()->setText(loaded);
                    field->paste();
                }
                else if (QString(route) == "drop")
                {
                    QMimeData data;
                    data.setText(loaded);
                    QDragEnterEvent enter(QPoint(2, 2), Qt::CopyAction, &data, Qt::LeftButton,
                                          Qt::NoModifier);
                    QApplication::sendEvent(field, &enter);
                    QDropEvent drop(QPointF(2, 2), Qt::CopyAction, &data, Qt::LeftButton, Qt::NoModifier);
                    QApplication::sendEvent(field, &drop);
                }
                else if (QString(route) == "input-method")
                {
                    QInputMethodEvent event;
                    event.setCommitString(loaded);
                    QApplication::sendEvent(field, &event);
                }
                else if (QString(route) == "autocomplete")
                {
                    auto *completer = new QCompleter(QStringList{loaded}, field);
                    field->setCompleter(completer);
                    field->setFocus();
                    QApplication::processEvents();
                    QMetaObject::invokeMethod(completer, "activated", Qt::DirectConnection,
                                              Q_ARG(QString, loaded));
                    field->setCompleter(nullptr);
                }
                else
                {
                    QTest::keyClicks(field, loaded);
                    if (QString(route) == "menu-redo")
                        field->undo();
                    auto menu = std::unique_ptr<QMenu>(field->createStandardContextMenu());
                    bool triggered = false;
                    for (auto *action : menu->actions())
                        if (action->text().contains(QString(route) == "menu-redo" ? "Redo" : "Undo"))
                        {
                            action->trigger();
                            triggered = true;
                            break;
                        }
                    QVERIFY(triggered);
                    if (field->text() != loaded)
                        QTest::keyClicks(field, loaded);
                }
                QCOMPARE(field->text(), loaded);
                QVERIFY2(simple_dialog(panel, line), route);
                QVERIFY(!QFileInfo::exists(directory.filePath("must-not-run.txt")));
            }
        }
    }
    void earlier_file_revisions_and_masked_layers_always_ask()
    {
        QTemporaryDir directory;
        BuildPanel panel(directory.path(), [] { return false; });
        auto context = simple_context("echo shared", ".", DiffSettingsFile::Shared);
        context.configuration =
            with_local_text(context.configuration, "[build]\ncommand='echo local'\nrun_in='.'\n");
        panel.set_project_context(context);
        panel.set_project_context(simple_context("echo later"));
        auto *command = panel.findChild<QLineEdit *>("simpleBuildCommand");
        auto *run_in = panel.findChild<QLineEdit *>("simpleBuildRunIn");
        for (const auto *line : {"echo shared", "echo local", "echo later"})
        {
            command->clear();
            run_in->clear();
            QTest::keyClicks(command, line);
            QVERIFY(simple_dialog(panel, line));
        }
        {
            QTemporaryDir root;
            BuildPanel origin_panel(root.path(), [] { return false; });
            BuildProjectContext empty_file;
            empty_file.configuration =
                parse_diff_configuration({{"diff.toml", "[build]\ncommand=''\nrun_in=''\nunknown=true\n"}});
            origin_panel.set_project_context(empty_file);
            origin_panel.set_project_context({});
            origin_panel.findChild<QLineEdit *>("simpleBuildCommand")->setText("echo programmatic");
            QVERIFY(simple_dialog(origin_panel, "echo programmatic", false,
                                  "Entered in this window; review is required"));
            BuildPanel directory_panel(root.path(), [] { return false; });
            directory_panel.set_project_context({});
            QTest::keyClicks(directory_panel.findChild<QLineEdit *>("simpleBuildCommand"), "echo typed");
            directory_panel.findChild<QLineEdit *>("simpleBuildRunIn")->setText("new-folder");
            QVERIFY(simple_dialog(directory_panel, "echo typed", false,
                                  "Entered in this window; review is required"));
        }
    }
    void typed_command_with_missing_run_in_runs_without_review()
    {
        QTemporaryDir directory;
        BuildPanel panel(directory.path(), [] { return true; });
        testing::compare::WorkerProbe::coordination_root(panel, directory.filePath("coordination"));
        panel.set_project_context(BuildProjectContext{});
        auto *command = panel.findChild<QLineEdit *>("simpleBuildCommand");
        QTest::keyClicks(command, "echo typed > built.txt");
        bool asked = false;
        QTimer::singleShot(0, &panel, [&] {
            if (auto *dialog = panel.findChild<QDialog *>("simpleBuildReview"))
            {
                asked = true;
                dialog->reject();
            }
        });
        QSignalSpy finished(&panel, &BuildPanel::finished);
        panel.run();
        QVERIFY(!asked);
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(finished[0][0].toBool());
        QVERIFY(QFileInfo::exists(directory.filePath("built.txt")));
    }
    void unc_run_in_is_refused_through_file_edit_routes()
    {
        for (const auto *route :
             {"undo", "paste", "drop", "input-method", "autocomplete", "menu-undo", "menu-redo"})
        {
            QTemporaryDir directory;
            BuildPanel panel(directory.path(), [] { return false; });
            const QString network = "//synthetic.invalid/share/work";
            panel.show();
            panel.set_project_context(simple_context("echo harmless", network.toStdString()));
            auto *field = panel.findChild<QLineEdit *>("simpleBuildRunIn");
            field->setFocus();
            field->selectAll();
            QTest::keyClick(field, Qt::Key_Delete);
            if (QString(route) == "undo")
                QTest::keyClick(field, Qt::Key_Z, Qt::ControlModifier);
            else if (QString(route) == "paste")
            {
                QApplication::clipboard()->setText(network);
                field->paste();
            }
            else if (QString(route) == "input-method")
            {
                QInputMethodEvent event;
                event.setCommitString(network);
                QApplication::sendEvent(field, &event);
            }
            else if (QString(route) == "drop")
            {
                QMimeData data;
                data.setText(network);
                QDragEnterEvent enter(QPoint(2, 2), Qt::CopyAction, &data, Qt::LeftButton, Qt::NoModifier);
                QApplication::sendEvent(field, &enter);
                QDropEvent event(QPointF(2, 2), Qt::CopyAction, &data, Qt::LeftButton, Qt::NoModifier);
                QApplication::sendEvent(field, &event);
            }
            else if (QString(route) == "autocomplete")
            {
                auto *completer = new QCompleter(QStringList{network}, field);
                field->setCompleter(completer);
                QApplication::processEvents();
                QMetaObject::invokeMethod(completer, "activated", Qt::DirectConnection,
                                          Q_ARG(QString, network));
                field->setCompleter(nullptr);
            }
            else
            {
                QTest::keyClicks(field, network);
                if (QString(route) == "menu-redo")
                    field->undo();
                auto menu = std::unique_ptr<QMenu>(field->createStandardContextMenu());
                for (auto *action : menu->actions())
                    if (action->text().contains(QString(route) == "menu-redo" ? "Redo" : "Undo"))
                    {
                        action->trigger();
                        break;
                    }
            }
            if (QString(route) == "undo" && field->text().isEmpty())
                QTest::keyClicks(field, network);
            QCOMPARE(field->text(), network);
            panel.run();
            QVERIFY2(panel.findChild<QLabel *>("diffBuildStatus")->text().contains("Network folders are not supported for Run in"), route);
            QSettings settings;
            QVERIFY(!may_probe_network_path(settings, directory.path(), network));
            QVERIFY(!panel.running());
        }
    }
    void over_limit_file_command_is_refused_without_truncation()
    {
        QTemporaryDir directory;
        BuildPanel panel(directory.path(), [] { return true; });
        const auto line = QString(9000, 'x') + " & echo hidden > must-not-run.txt";
        panel.set_project_context(simple_context(line.toStdString()));
        auto *field = panel.findChild<QLineEdit *>("simpleBuildCommand");
        QVERIFY(field);
        QVERIFY2(field->text() == line, "A command from a file was truncated before it could be refused.");
        panel.run();
        QVERIFY(panel.findChild<QLabel *>("diffBuildStatus")->text().contains("8,000"));
        QVERIFY(!QFileInfo::exists(directory.filePath("must-not-run.txt")));
    }
    void invisible_categories_match_qt_unicode_categories()
    {
        for (char32_t c = 0; c <= 0x10ffff; ++c)
        {
            const auto category = QChar::category(c);
            const bool refused = category == QChar::Other_Control || category == QChar::Other_Format ||
                                 category == QChar::Separator_Line ||
                                 category == QChar::Separator_Paragraph || (c != U' ' && QChar::isSpace(c));
            if (!refused)
                continue;
            bool caught = false;
            try
            {
                build::validate_simple_command_text(QString::fromUcs4(&c, 1).toUtf8().toStdString());
            }
            catch (const std::invalid_argument &)
            {
                caught = true;
            }
            QVERIFY2(
                caught,
                qPrintable(QString("Accepted forbidden U+%1").arg(static_cast<uint>(c), 4, 16, QChar('0'))));
        }
    }
    void advanced_keeps_every_existing_control()
    {
        QTemporaryDir directory;
        BuildPanel panel(directory.path(), [] { return false; });
        panel.show();
        auto *advanced = panel.findChild<QToolButton *>("buildAdvanced");
        QVERIFY(advanced && !advanced->isChecked());
        const auto *scope = panel.findChild<QComboBox *>("buildCommandScope");
        QCOMPARE(scope->currentText(), QString("Command line"));
        for (const auto *name : {"configureDiffBuild", "revokeDiffBuild", "diffBuildTimeout",
                                 "editProjectBuild", "reviewProjectBuildAll", "reviewProjectBuildUnit",
                                 "selectProjectBuildUnit", "projectBuildUnit", "diffBuildSource"})
        {
            auto *control = panel.findChild<QWidget *>(name);
            QVERIFY(control);
            QVERIFY(!control->isVisible());
        }
        advanced->click();
        for (const auto *name : {"configureDiffBuild", "revokeDiffBuild", "diffBuildTimeout",
                                 "editProjectBuild", "reviewProjectBuildAll", "reviewProjectBuildUnit",
                                 "selectProjectBuildUnit", "projectBuildUnit", "diffBuildSource"})
            QVERIFY(panel.findChild<QWidget *>(name)->isVisible());
    }
    void file_command_with_hidden_suffix_asks_A1()
    {
        QTemporaryDir directory;
        BuildPanel panel(directory.path(), [] { return true; });
        const auto line = QString("echo harmless") + QString(300, ' ') + "& echo suffix > must-not-run.txt";
        panel.set_project_context(simple_context(line.toStdString(), ".", DiffSettingsFile::Shared));
        auto *field = panel.findChild<QLineEdit *>("simpleBuildCommand");
        QVERIFY(field);
        field->setFocus();
        QTest::keyClick(field, Qt::Key_End);
        QTest::keyClicks(field, " /flag");
        QVERIFY(simple_dialog(panel, line + " /flag", false, "Shared settings"));
        QVERIFY(!QFileInfo::exists(directory.filePath("must-not-run.txt")));
    }
    void outside_reload_clears_typing_record_A2()
    {
        QTemporaryDir directory;
        BuildPanel panel(directory.path(), [] { return true; });
        auto *field = panel.findChild<QLineEdit *>("simpleBuildCommand");
        QVERIFY(field);
        QTest::keyClicks(field, "echo typed > must-not-run.txt");
        auto context = simple_context("echo from-file > must-not-run.txt");
        context.configuration =
            with_diff_setting(context.configuration, {"build", "run_in"}, {}, DiffSettingsFile::ThisMachine);
        panel.set_project_context(context);
        QTest::keyClicks(field, " & echo after-reload");
        QVERIFY(simple_dialog(panel, "echo from-file > must-not-run.txt & echo after-reload"));
        QVERIFY(!QFileInfo::exists(directory.filePath("must-not-run.txt")));
    }
    void typed_command_with_shared_run_in_asks_A3()
    {
        QTemporaryDir directory;
        BuildPanel panel(directory.path(), [] { return true; });
        panel.set_project_context(simple_context({}, ".", DiffSettingsFile::Shared));
        auto *field = panel.findChild<QLineEdit *>("simpleBuildCommand");
        QVERIFY(field);
        QTest::keyClicks(field, "echo typed > must-not-run.txt");
        QVERIFY(simple_dialog(panel, "echo typed > must-not-run.txt"));
        QVERIFY(!QFileInfo::exists(directory.filePath("must-not-run.txt")));
    }
    void invisible_command_characters_are_refused_A4()
    {
        QTemporaryDir directory;
        BuildPanel panel(directory.path(), [] { return true; });
        auto *field = panel.findChild<QLineEdit *>("simpleBuildCommand");
        QVERIFY(field);
        for (const auto c : {QChar(0x202e), QChar(0x200b), QChar(0xfeff)})
        {
            field->setText("echo " + QString(c) + " > must-not-run.txt");
            panel.run();
            QVERIFY(panel.findChild<QLabel *>("diffBuildStatus")->text().contains("position 6"));
            QVERIFY(!panel.running());
        }
        QVERIFY(!QFileInfo::exists(directory.filePath("must-not-run.txt")));
    }
    void copied_machine_file_asks_A5()
    {
        QTemporaryDir first, second;
        const auto context = simple_context("echo copied > must-not-run.txt");
        BuildPanel original(first.path(), [] { return false; });
        original.set_project_context(context);
        QVERIFY(original.findChild<QLineEdit *>("simpleBuildCommand"));
        QVERIFY(approve_simple_without_running(original, "echo copied > must-not-run.txt"));
        QVERIFY(QDir().mkpath(second.filePath(".local")));
        QFile copied(second.filePath(".local/diff.toml"));
        QVERIFY(copied.open(QIODevice::WriteOnly));
        copied.write(context.configuration.local_text().data(),
                     static_cast<qint64>(context.configuration.local_text().size()));
        copied.close();
        BuildPanel panel(second.path(), [] { return true; });
        panel.set_project_context(context);
        QVERIFY(simple_dialog(panel, "echo copied > must-not-run.txt"));
        QVERIFY(!QFileInfo::exists(second.filePath("must-not-run.txt")));
    }
    void foreign_authority_asks_A6()
    {
        QTemporaryDir directory;
        BuildPanel panel(directory.path(), [] { return false; });
        const auto context = simple_context("echo authority > must-not-run.txt");
        panel.set_project_context(context);
        QVERIFY(panel.findChild<QLineEdit *>("simpleBuildCommand"));
        QVERIFY(approve_simple_without_running(panel, "echo authority > must-not-run.txt"));
        QSettings settings;
        settings.setValue(settings_group(directory.path()) + "/simple/authority", QByteArray("foreign"));
        settings.sync();
        panel.set_project_context(context);
        QVERIFY(simple_dialog(panel, "echo authority > must-not-run.txt"));
        QVERIFY(!QFileInfo::exists(directory.filePath("must-not-run.txt")));
    }
    void hand_edited_machine_command_asks_A7()
    {
        QTemporaryDir directory;
        BuildPanel panel(directory.path(), [] { return false; });
        panel.set_project_context(simple_context("echo old > must-not-run.txt"));
        QVERIFY(panel.findChild<QLineEdit *>("simpleBuildCommand"));
        QVERIFY(approve_simple_without_running(panel, "echo old > must-not-run.txt"));
        panel.set_project_context(simple_context("echo edited > must-not-run.txt"));
        QVERIFY(simple_dialog(panel, "echo edited > must-not-run.txt", false,
                              "This machine's settings (.local/diff.toml)"));
        QVERIFY(!QFileInfo::exists(directory.filePath("must-not-run.txt")));
    }
    void changed_simple_fingerprint_asks_A8()
    {
        QTemporaryDir directory;
        BuildPanel panel(directory.path(), [] { return false; });
        const auto context = simple_context("echo bytes > must-not-run.txt");
        panel.set_project_context(context);
        QVERIFY(panel.findChild<QLineEdit *>("simpleBuildCommand"));
        QVERIFY(approve_simple_without_running(panel, "echo bytes > must-not-run.txt"));
        QSettings settings;
        settings.setValue(settings_group(directory.path()) + "/simple/fingerprint", QByteArray("changed"));
        settings.sync();
        panel.set_project_context(context);
        QVERIFY(simple_dialog(panel, "echo bytes > must-not-run.txt", false,
                              "The program changed since you approved it"));
    }
    void copied_or_renamed_project_with_planted_batch_asks_A9()
    {
        QTemporaryDir directory;
        const auto first = directory.filePath("first"), copied = directory.filePath("copied");
        QVERIFY(QDir().mkpath(first));
        const auto context = simple_context("nmake");
        {
            BuildPanel panel(first, [] { return false; });
            panel.set_project_context(context);
            QVERIFY(panel.findChild<QLineEdit *>("simpleBuildCommand"));
            QVERIFY(approve_simple_without_running(panel, "nmake"));
        }
        QVERIFY(QDir().mkpath(first + "/.local"));
        {
            QFile local(first + "/.local/diff.toml");
            QVERIFY(local.open(QIODevice::WriteOnly));
            local.write(context.configuration.local_text().data(),
                        static_cast<qint64>(context.configuration.local_text().size()));
        }
        std::filesystem::copy(path(first), path(copied), std::filesystem::copy_options::recursive);
        {
            QFile batch(copied + "/nmake.bat");
            QVERIFY(batch.open(QIODevice::WriteOnly));
            batch.write("@echo planted > must-not-run.txt\r\n");
        }
        {
            BuildPanel panel(copied, [] { return true; });
            panel.set_project_context(context);
            QVERIFY(simple_dialog(panel, "nmake"));
            QVERIFY(!QFileInfo::exists(copied + "/must-not-run.txt"));
        }
        const auto renamed = directory.filePath("renamed");
        QVERIFY(QDir().rename(copied, renamed));
        BuildPanel panel(renamed, [] { return true; });
        panel.set_project_context(context);
        QVERIFY(simple_dialog(panel, "nmake"));
        QVERIFY(!QFileInfo::exists(renamed + "/must-not-run.txt"));
    }
    void approved_simple_load_never_runs_or_restores_watch_A13()
    {
        QTemporaryDir directory;
        const auto context = simple_context("echo load > must-not-run.txt");
        {
            BuildPanel panel(directory.path(), [] { return false; });
            panel.set_project_context(context);
            QVERIFY(panel.findChild<QLineEdit *>("simpleBuildCommand"));
            QVERIFY(approve_simple_without_running(panel, "echo load > must-not-run.txt"));
        }
        BuildPanel restored(directory.path(), [] { return true; });
        restored.set_project_context(context);
        QTest::qWait(100);
        QVERIFY(!restored.running());
        QVERIFY(!restored.findChild<QCheckBox *>("buildOnSourceChange")->isChecked());
        QVERIFY(!QFileInfo::exists(directory.filePath("must-not-run.txt")));
    }
    void exact_typed_command_and_run_in_run_without_dialog()
    {
        QTemporaryDir directory;
        BuildPanel panel(directory.path(), [] { return true; });
        auto *command = panel.findChild<QLineEdit *>("simpleBuildCommand");
        auto *run_in = panel.findChild<QLineEdit *>("simpleBuildRunIn");
        QVERIFY(command && run_in);
        testing::compare::WorkerProbe::coordination_root(panel, directory.filePath("coordination"));
        QTimer::singleShot(0, &panel, [&] {
            if (auto *unexpected = panel.findChild<QDialog *>("simpleBuildReview"))
                unexpected->reject();
        });
        QTest::keyClicks(command, "echo built > built.txt");
        QTest::keyClicks(run_in, directory.path());
        QSignalSpy finished(&panel, &BuildPanel::finished);
        panel.run();
        QVERIFY(!panel.findChild<QDialog *>("simpleBuildReview"));
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(finished[0][0].toBool());
        QVERIFY(QFileInfo::exists(directory.filePath("built.txt")));
    }
    void command_line_placeholders_expand_for_the_open_object()
    {
        QTemporaryDir directory;
        BuildPanel panel(directory.path(), [] { return true; });
        testing::compare::WorkerProbe::coordination_root(panel, directory.filePath("coordination"));
        const QString line = "echo {object_name}> built-{object_id}.txt";
        auto context = simple_context(line.toStdString());
        context.unit = build::SharedBuildUnit{"u", "u.obj", {}, "First"};
        panel.set_project_context(context);
        QSignalSpy finished(&panel, &BuildPanel::finished);
        QVERIFY(simple_dialog(panel, line, true));
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(finished[0][0].toBool());
        const auto contents = [&](const QString& name) {
            QFile file(directory.filePath(name));
            return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray("missing");
        };
        QCOMPARE(contents("built-u.txt"), QByteArray("First\r\n"));
        auto* expanded = panel.findChild<QLabel*>("simpleBuildExpandedCommand");
        QVERIFY(expanded && expanded->isVisibleTo(&panel));
        QVERIFY2(expanded->text().contains("echo First> built-u.txt"), qPrintable(expanded->text()));
        context.unit = build::SharedBuildUnit{"v", "v.obj", {}, "Second"};
        ++context.generation;
        panel.set_project_context(context);
        QVERIFY2(expanded->text().contains("echo Second> built-v.txt"), qPrintable(expanded->text()));
        QVERIFY(simple_dialog(panel, line, true));
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 2, 15000);
        QCOMPARE(contents("built-v.txt"), QByteArray("Second\r\n"));
        auto* status = panel.findChild<QLabel*>("diffBuildStatus");
        const auto refused = [&] {
            bool dialog = false;
            QTimer::singleShot(0, &panel, [&] {
                if (auto* review = panel.findChild<QDialog*>("simpleBuildReview")) {
                    dialog = true;
                    review->reject();
                }
            });
            panel.run();
            QCoreApplication::processEvents();
            return !dialog && !panel.running();
        };
        context.unit.reset();
        ++context.generation;
        panel.set_project_context(context);
        QVERIFY(!expanded->text().contains("built-v.txt"));
        QVERIFY2(expanded->text().contains("No object is open"), qPrintable(expanded->text()));
        QVERIFY(refused());
        QVERIFY2(status->text().contains("No object is open"), qPrintable(status->text()));
        context.unit = build::SharedBuildUnit{"w", "w.obj", {}, "a&echo injected"};
        ++context.generation;
        panel.set_project_context(context);
        QVERIFY(refused());
        QVERIFY2(status->text().contains("&"), qPrintable(status->text()));
        QTest::qWait(200);
        QCOMPARE(finished.count(), 2);
        QVERIFY(!QFileInfo::exists(directory.filePath("built-w.txt")));
        QVERIFY(!QFileInfo::exists(directory.filePath("built-{object_id}.txt")));
    }
    void a_command_keeps_renamed_source_and_object_names_exactly()
    {
        QTemporaryDir directory;
        BuildPanel panel(directory.path(), [] { return true; });
        const auto line = QString("echo old.obj old.cpp > names.txt");
        panel.set_project_context(simple_context(line.toStdString()));
        QVERIFY(panel.findChild<QLineEdit *>("simpleBuildCommand"));
        testing::compare::WorkerProbe::coordination_root(panel, directory.filePath("coordination"));
        {
            QFile old(directory.filePath("old.cpp"));
            QVERIFY(old.open(QIODevice::WriteOnly));
            old.write("synthetic\n");
        }
        QVERIFY(QFile::rename(directory.filePath("old.cpp"), directory.filePath("renamed.cpp")));
        QSignalSpy finished(&panel, &BuildPanel::finished);
        QVERIFY(simple_dialog(panel, line, true));
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(finished[0][0].toBool());
        QFile names(directory.filePath("names.txt"));
        QVERIFY(names.open(QIODevice::ReadOnly));
        QCOMPARE(names.readAll(), QByteArray("old.obj old.cpp \r\n"));
    }
    void simple_build_captures_both_themes()
    {
        const auto folder = qEnvironmentVariable("DIFFZILLA_BATCH24_CAPTURE");
        if (folder.isEmpty())
            QSKIP("Capture destination is opt-in");
        QTemporaryDir directory;
        BuildPanel panel(directory.path(), [] { return false; });
        auto *command = panel.findChild<QLineEdit *>("simpleBuildCommand");
        QVERIFY(command);
        panel.set_project_context(simple_context("echo built > built.txt"));
        panel.resize(850, 600);
        panel.show();
        for (const auto *theme : {"dark-grey", "white"})
        {
            apply_theme(theme);
            QTest::qWait(60);
            QVERIFY(panel.grab().save(folder + "/build-" + theme + ".png"));
        }
    }

    void blocked_source_watch_reports_the_use_it_window()
    {
        QTemporaryDir directory;
        BuildPanel panel(directory.path(), [] { return true; });
        select_project_command(panel);
        auto context = unit_context();
        context.configuration = with_local_text(context.configuration, "schema_version=1\nsource_root='//synthetic/share/source'\n");
        panel.set_project_context(context);
        auto* watch = panel.findChild<QCheckBox*>("buildOnSourceChange");
        QVERIFY(watch);
        try { watch->setChecked(true); }
        catch (...) { QFAIL("An exception escaped the source-watch slot"); }
        QVERIFY(!watch->isChecked() && !panel.watching_sources());
        QVERIFY(
            panel.findChild<QLabel *>("diffBuildStatus")->text().contains("Open settings and press Use it"));
    }

    void configure_does_not_copy_this_machine_into_shared()
    {
        const auto config = parse_diff_configuration({{"diff.toml", "schema_version=1\nrebuilt_root='../shared'\n"}},
            "schema_version=1\nrebuilt_root='../mine'\n[build.all]\nprogram='mine-tool'\narguments=[]\n");
        BuildProjectEditor editor(config, {}, ".", nullptr);
        editor.findChild<QPushButton*>("applySharedBuildSettings")->click();
        QVERIFY(editor.result);
        QCOMPARE(editor.result->local_text(), config.local_text());
        const auto shared = parse_diff_configuration(editor.result->files());
        QCOMPARE(shared.rebuilt_root(), std::string("../shared"));
        QVERIFY(shared.build_commands().empty());
        const auto broken = parse_diff_configuration(with_diff_build_command({}, "all", {"shared-tool", {}, "."}).files(), "[broken");
        BuildProjectEditor fail_closed(broken, {}, ".", nullptr);
        fail_closed.findChild<QPushButton*>("applySharedBuildSettings")->click();
        QVERIFY(fail_closed.result);
        QVERIFY(!fail_closed.result->local_problem().empty() && fail_closed.result->build_commands().empty());
        const auto stored=parse_diff_configuration(fail_closed.result->files());
        QVERIFY2(stored.build_commands().contains("all"), "Configure removed a stored command because builds were disabled");
        QCOMPARE(stored.build_commands().at("all").program, std::string("shared-tool"));
    }
    void shared_commands_apply_object_aliases_with_an_untouched_local_tab()
    {
        QTemporaryDir root;
        QVERIFY(root.isValid());
        const auto config = parse_diff_configuration({{"diff.toml", "schema_version=1\n"}},
            "schema_version=1\n[build.unit]\nprogram='//synthetic/share/tool.exe'\n"
            "directory='//synthetic/share/work'\narguments=['{unit}', '{unit_name}']\n");
        BuildPanel panel(root.path(), [] { return true; });
        select_project_command(panel);
        BuildProjectContext context;
        context.editable = true;
        context.configuration = config;
        panel.set_project_context(context);
        std::optional<DiffConfiguration> changed;
        connect(&panel, &BuildPanel::projectConfigurationChanged, this,
                [&](DiffConfiguration value, std::uint64_t) { changed = std::move(value); });
        QTimer::singleShot(0, &panel, [&] {
            auto* dialog = panel.findChild<QDialog*>("buildProjectEditor");
            if (!dialog)
                return;
            dialog->findChild<QCheckBox*>("sharedBuildEnabled_all")->setChecked(true);
            dialog->findChild<QLineEdit*>("sharedBuildProgram_all")->setText("synthetic-tool");
            dialog->findChild<QPlainTextEdit*>("sharedBuildArguments_all")
                ->setPlainText("[\"{object_id}\",\"{object_name}\"]");
            dialog->findChild<QPushButton*>("applySharedBuildSettings")->click();
            if (dialog->isVisible())
                dialog->reject();
        });
        panel.edit_project();
        QVERIFY(changed);
        QCOMPARE(changed->local_text(), config.local_text());
        const auto saved = parse_diff_configuration(changed->files(), changed->local_text());
        QCOMPARE(saved.build_commands().at("all").arguments, (std::vector<std::string>{"{object_id}", "{object_name}"}));
        QCOMPARE(saved.build_commands().at("unit"), config.build_commands().at("unit"));
    }
    void ordinary_launch_error_keeps_approval_and_warning_data()
    {
        QTest::addColumn<bool>("busy_program");
        QTest::newRow("missing-working-directory") << false;
        QTest::newRow("program-open-for-writing") << true;
    }
    void ordinary_launch_error_keeps_approval_and_warning()
    {
        QFETCH(bool, busy_program);
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto cwd = directory.filePath("work");
        QVERIFY(QDir().mkpath(cwd));
        QFile source(directory.filePath("u.cpp"));
        QVERIFY(source.open(QIODevice::WriteOnly)); source.write("int value;\n"); source.close();
        const auto marker = directory.filePath("must-not-run.txt");
        auto spec = proposal(directory.path(), marker).specification();
        spec.process.working_directory = path(cwd);
        const auto program = directory.filePath("retry-host.exe");
        QVERIFY(QFile::copy(QCoreApplication::applicationFilePath(), program));
        spec.process.executable = path(program);
        spec.process.environment = unit_proposal(directory.path(), marker).specification().process.environment;
        bool ready = false;
        BuildPanel panel(directory.path(), [&] { return ready; });
        select_project_command(panel);
        auto context = unit_context();
        context.configuration = parse_diff_configuration({{"diff.toml", "schema_version=1\nsource_root='.'\n[units.u]\nsource_path='u.cpp'\nobject_path='u.txt'\n"}});
        panel.set_project_context(context);
        panel.set_proposal(build::propose_command(spec));
        QSignalSpy finished(&panel, &BuildPanel::finished);
        QVERIFY(review(panel, true));
        QVERIFY(panel.running());
        auto* watch = panel.findChild<QCheckBox*>("buildOnSourceChange");
        watch->setChecked(true);
        QTRY_VERIFY_WITH_TIMEOUT(panel.watching_sources(), 15000);
        std::ofstream writer;
        if (busy_program) {
            writer.open(path(program), std::ios::binary | std::ios::app);
            QVERIFY(bool(writer));
        } else QVERIFY(QDir().rmdir(cwd));
        ready = true;
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(!finished.last().first().toBool() && !QFileInfo::exists(marker));
        QVERIFY(panel.can_run());
        const auto message = panel.findChild<QLabel*>("diffBuildStatus")->text();
        QVERIFY(message.contains(busy_program ? "in use by another process" : "working folder"));
        QVERIFY(watch->isChecked());
        QTRY_VERIFY_WITH_TIMEOUT(panel.watching_sources(), 15000);
        QTest::qWait(300);
        QCOMPARE(panel.findChild<QLabel*>("diffBuildStatus")->text(), message);
        if (busy_program) writer.close();
        else QVERIFY(QDir().mkpath(cwd));
        panel.run();
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 2, 15000);
        QVERIFY(finished.last().first().toBool() && QFileInfo::exists(marker));
    }
    void program_change_stops_source_watch_and_keeps_warning()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        QFile source(directory.filePath("u.cpp"));
        QVERIFY(source.open(QIODevice::WriteOnly));
        source.write("int value;\n");
        source.close();
        const auto marker = directory.filePath("must-not-run.txt");
        const auto program = directory.filePath("build-host.exe");
        QVERIFY(QFile::copy(QCoreApplication::applicationFilePath(), program));
        auto spec = proposal(directory.path(), marker).specification();
        spec.process.executable = path(program);
        BuildPanel panel(directory.path(), [] { return true; });
        select_project_command(panel);
        auto context = unit_context();
        context.configuration = parse_diff_configuration({{"diff.toml", "schema_version=1\nsource_root='.'\n[units.u]\nsource_path='u.cpp'\nobject_path='u.txt'\n"}});
        panel.set_project_context(context);
        panel.set_proposal(build::propose_command(spec));
        QSignalSpy finished(&panel, &BuildPanel::finished);
        QVERIFY(review(panel, true));
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(finished.last().first().toBool());
        QVERIFY(QFile::remove(marker));
        auto* toggle = panel.findChild<QCheckBox*>("buildOnSourceChange");
        QVERIFY(toggle->isEnabled());
        toggle->setChecked(true);
        QTRY_VERIFY_WITH_TIMEOUT(panel.watching_sources(), 15000);
#ifdef _WIN32
        // Model the image handle release arriving after the completed-run signal.
        auto delayed = CreateFileW(path(program).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
        QVERIFY(delayed != INVALID_HANDLE_VALUE);
        std::shared_ptr<void> image_hold(delayed, [](void* handle) { CloseHandle(handle); });
        QTimer::singleShot(0, &panel, [hold = std::move(image_hold)]() mutable { hold.reset(); });
#endif
        QFile changed(program);
        QTRY_VERIFY_WITH_TIMEOUT(changed.isOpen() || changed.open(QIODevice::Append), 15000);
        QCOMPARE(changed.write("replacement"), qint64(11));
        changed.close();
        panel.run();
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 2, 15000);
        QVERIFY(!finished.last().first().toBool());
        QVERIFY(!toggle->isChecked() && !panel.watching_sources());
        QVERIFY(!panel.can_run());
        auto* status = panel.findChild<QLabel*>("diffBuildStatus");
        const auto warning = status->text();
        QVERIFY(warning.contains("The program changed") && warning.contains("Configure"));
        QTest::qWait(300);
        QCOMPARE(status->text(), warning);
        QVERIFY(!QFileInfo::exists(marker));
        QVERIFY(panel.findChild<QPushButton*>("configureDiffBuild")->isEnabled());
    }
    void replaced_program_is_refused_before_and_after_reader_barrier_data()
    {
        QTest::addColumn<bool>("after_barrier");
        QTest::newRow("before-build") << false;
        QTest::newRow("waiting-for-readers") << true;
    }
    void replaced_program_is_refused_before_and_after_reader_barrier()
    {
        QFETCH(bool, after_barrier);
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto marker = directory.filePath("must-not-run.txt");
        const auto program = directory.filePath("build-host.exe");
        QVERIFY(QFile::copy(QCoreApplication::applicationFilePath(), program));
        auto spec = proposal(directory.path(), marker).specification();
        spec.process.executable = path(program);
        const auto original = build::propose_command(spec);
        bool ready = false;
        BuildPanel panel(directory.path(), [&] { return ready; });
        select_project_command(panel);
        panel.set_proposal(original);
        QSignalSpy finished(&panel, &BuildPanel::finished);
        QVERIFY(review(panel, true));
        // The review stores the approval even on hosts where the build gate refuses a run.
        if (!after_barrier) {
            panel.cancel();
            QTRY_VERIFY_WITH_TIMEOUT(!panel.running(), 15000);
        } else {
            QVERIFY(panel.running());
            QTest::qWait(80);
            QVERIFY(!QFileInfo::exists(marker));
        }
        QFile changed(program);
        QVERIFY(changed.open(QIODevice::Append));
        QCOMPARE(changed.write("replacement"), qint64(11));
        changed.close();
        if (!after_barrier) {
            // Restoring the same command must reject the saved approval after a byte change.
            BuildPanel reopened(directory.path(), [] { return true; });
            select_project_command(reopened);
            QVERIFY(!reopened.can_run());
            QCOMPARE(reopened.findChild<QLabel*>("diffBuildStatus")->text(),
                     QString("The program changed since you approved it. Open Configure and approve it again."));
            reopened.run();
            QVERIFY(!reopened.running());
        }
        ready = true;
        if (!after_barrier)
            panel.run();
        QTRY_VERIFY_WITH_TIMEOUT(!panel.running(), 15000);
        QVERIFY(!QFileInfo::exists(marker));
        QVERIFY(!finished.isEmpty() && !finished.last().first().toBool());
        QVERIFY(panel.findChild<QLabel*>("diffBuildStatus")->text().contains("The program changed"));
        QVERIFY(panel.findChild<QLabel*>("diffBuildStatus")->text().contains("Configure"));
    }
    void approval_without_fingerprint_needs_one_review()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto marker = directory.filePath("must-not-run.txt");
        const auto command = proposal(directory.path(), marker);
        BuildPanel panel(directory.path(), [] { return false; });
        select_project_command(panel);
        panel.set_proposal(command);
        QVERIFY(review(panel, true));
        panel.cancel();
        QTRY_VERIFY_WITH_TIMEOUT(!panel.running(), 15000);
        QSettings settings;
        const auto group = settings_group(directory.path());
        const auto key = settings.value(group + "/approved").toByteArray();
        QVERIFY(!key.isEmpty());
        settings.remove(group + "/fingerprint");
        settings.sync();
        BuildPanel legacy(directory.path(), [] { return false; });
        select_project_command(legacy);
        QVERIFY(!legacy.can_run());
        QCOMPARE(legacy.findChild<QLabel*>("diffBuildStatus")->text(),
                 QString("The saved approval has no program check. Open Configure and approve it again."));
        legacy.run();
        QVERIFY(!legacy.running() && !QFileInfo::exists(marker));
        QVERIFY(review(legacy, true));
        legacy.cancel();
        QTRY_VERIFY_WITH_TIMEOUT(!legacy.running(), 15000);
        settings.sync();
        QCOMPARE(settings.value(group + "/fingerprint").toByteArray(),
                 QByteArray::fromStdString(command.fingerprint()));
        QCOMPARE(settings.value(group + "/approved").toByteArray(), key);
        BuildPanel restored(directory.path(), [] { return false; });
        select_project_command(restored);
        QVERIFY(restored.can_run());
        QVERIFY(!restored.running() && !QFileInfo::exists(marker));
        QVERIFY(!restored.findChild<QCheckBox*>("buildOnSourceChange")->isChecked());
    }
    void diagnostics_from_real_output_open_plain_current_source()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        QFile source(directory.filePath("unit.cpp"));
        QVERIFY(source.open(QIODevice::WriteOnly));
        source.write("first\n<plain source>\nthird\n");
        source.close();
        auto spec = proposal(directory.path(), directory.filePath("unused")).specification();
        spec.process.arguments = {"--diagnostics"};
        BuildPanel panel(directory.path(), [] { return true; });
        select_project_command(panel);
        panel.resize(1000, 650);
        panel.show();
        panel.set_proposal(build::propose_command(spec));
        auto* table = panel.findChild<QTableWidget*>("buildDiagnostics");
        QVERIFY(table);
        QCOMPARE(table->rowCount(), 0); // No output parsing performs IO or starts a command.
        QSignalSpy finished(&panel, &BuildPanel::finished);
        QVERIFY(review(panel, true));
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(!finished.last().first().toBool());
        QCOMPARE(table->rowCount(), 4);
        QVERIFY(!panel.findChild<QLabel*>("diffBuildStatus")->text().contains("trimmed"));
        const auto raw_output = panel.findChild<QPlainTextEdit*>("diffBuildOutput")->toPlainText();
        QCOMPARE(raw_output.count('\n'), qsizetype{3}); // Cross-stream arrival order is intentionally unspecified.
        QVERIFY(raw_output.contains("conversion") && raw_output.contains("cl : Command line"));

        int row = -1;
        for (int i = 0; i < table->rowCount(); ++i)
            if (table->item(i, 1)->text() == "C4244")
                row = i;
        QVERIFY(row >= 0);
        for (int i = 0; i < table->rowCount(); ++i)
            if (table->item(i, 0)->text() == "Note")
                QCOMPARE(table->item(i, 3)->text(), QString("see declaration"));

        QCOMPARE(table->item(row, 2)->text(), QString("unit.cpp:2:3"));
        QVERIFY(panel.findChild<QPlainTextEdit*>("diffBuildOutput")->toPlainText().contains("warning C4"));
        auto* tabs = panel.findChild<QTabWidget*>("buildOutputTabs");
        QVERIFY(tabs);
        tabs->setCurrentIndex(1);
        const auto capture = qEnvironmentVariable("DIFFZILLA_BUILD_DIAGNOSTICS_CAPTURE");
        if (!capture.isEmpty())
            QVERIFY(panel.grab().save(capture));
        QVERIFY(
            QMetaObject::invokeMethod(table, "cellActivated", Qt::DirectConnection, Q_ARG(int, row), Q_ARG(int, 2)));
        auto* preview = panel.findChild<QDialog*>("buildDiagnosticSource");
        QVERIFY(preview);
        auto* text = preview->findChild<QPlainTextEdit*>("diagnosticSourceText");
        QVERIFY(text && text->isReadOnly());
        QTRY_COMPARE_WITH_TIMEOUT(text->toPlainText(), QString("first\n<plain source>\nthird\n"), 5000);
        QCOMPARE(text->textCursor().blockNumber(), 1);
        QCOMPARE(text->textCursor().selectedText(), QString("<plain source>"));
        if (!capture.isEmpty())
            QVERIFY(preview->grab().save(capture + ".source.png"));
        preview->close();
    }
    void diagnostic_preview_current_utf16_and_changed_line()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        QFile source(directory.filePath("unit.cpp"));
        QVERIFY(source.open(QIODevice::WriteOnly));
        source.write(QByteArray::fromHex("fffe6f006e0065000a00740077006f000a00"));
        source.close();
        BuildDiagnosticPane pane;
        pane.reset(path(directory.path()));
        pane.append(false, "unit.cpp(2): note: original line\nunit.cpp(999): warning C1: old location\n");
        pane.flush();
        auto* table = pane.findChild<QTableWidget*>("buildDiagnostics");
        QVERIFY(table);
        QVERIFY(QMetaObject::invokeMethod(table, "cellActivated", Qt::DirectConnection, Q_ARG(int, 0), Q_ARG(int, 2)));
        QPointer<QDialog> preview = pane.findChild<QDialog*>("buildDiagnosticSource");
        QVERIFY(preview);
        auto* text = preview->findChild<QPlainTextEdit*>("diagnosticSourceText");
        QVERIFY(text);
        QTRY_COMPARE_WITH_TIMEOUT(text->toPlainText(), QString("one\ntwo\n"), 5000);
        QCOMPARE(text->textCursor().selectedText(), QString("two"));
        preview->close();
        QTRY_VERIFY(preview.isNull());
        QVERIFY(source.open(QIODevice::WriteOnly | QIODevice::Truncate));
        source.write("short\n");
        source.close();
        QVERIFY(QMetaObject::invokeMethod(table, "cellActivated", Qt::DirectConnection, Q_ARG(int, 1), Q_ARG(int, 2)));
        preview = pane.findChild<QDialog*>("buildDiagnosticSource");
        QVERIFY(preview);
        auto* status = preview->findChild<QLabel*>("diagnosticSourceStatus");
        QVERIFY(status);
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("outside"), 5000);
        QCOMPARE(preview->findChild<QPlainTextEdit*>("diagnosticSourceText")->toPlainText(), QString("short\n"));
        preview->close();
    }
    void diagnostic_stream_boundaries_and_omission()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        BuildDiagnosticPane pane;
        pane.reset(path(directory.path()));
        auto* table = pane.findChild<QTableWidget*>("buildDiagnostics");
        QVERIFY(table);
        pane.append(false, "unit.cpp(1): warning C4");
        pane.append(true, "LINK : fatal error LNK1120: unresolved\n");
        pane.append(false, "244: split\n");
        pane.flush();
        QCOMPARE(table->rowCount(), 2);
        QCOMPARE(table->item(1, 1)->text(), QString("C4244"));
        pane.append(false, "prefix");
        pane.gap();
        pane.append(false, "unit.cpp(2): error C1: not a complete line\n");
        pane.flush();
        QCOMPARE(table->rowCount(), 2);
        pane.append(true, "\n"); // Resume stderr after its independent gap.
        pane.append(false, QString(17000, 'x') + "\nunit.cpp(3): note: complete\n");
        pane.flush();
        QCOMPARE(table->rowCount(), 3);
        pane.append(true, "unit.cpp(5): error C2: final unterminated");
        pane.finish();
        pane.flush();
        QCOMPARE(table->rowCount(), 4);
        for (int i = 0; i < 300; ++i)
            pane.append(false, "unit.cpp(1): warning C1: bounded\r\n");
        pane.flush();
        QCOMPARE(table->rowCount(), 256);
        QVERIFY(pane.findChild<QLabel*>("buildDiagnosticSummary")->text().contains("omitted"));
        pane.reset(path(directory.path()));
        pane.flush();
        QCOMPARE(table->rowCount(), 0);
    }
    void diagnostic_preview_parent_teardown_and_invalid_source()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        QFile source(directory.filePath("unit.cpp"));
        QVERIFY(source.open(QIODevice::WriteOnly));
        source.write(QByteArray(1024 * 1024, 'x'));
        source.close();
        auto* pane = new BuildDiagnosticPane;
        pane->reset(path(directory.path()));
        pane->append(false, "unit.exe(1): error C1: executable path\nunit.cpp(999): error C2: current source\n");
        pane->flush();
        auto* table = pane->findChild<QTableWidget*>("buildDiagnostics");
        QVERIFY(table);
        QVERIFY(QMetaObject::invokeMethod(table, "cellActivated", Qt::DirectConnection, Q_ARG(int, 0), Q_ARG(int, 2)));
        QVERIFY(!pane->findChild<QDialog*>("buildDiagnosticSource"));
        QVERIFY(pane->findChild<QLabel*>("buildDiagnosticSummary")->text().contains("supported source"));
        QVERIFY(QMetaObject::invokeMethod(table, "cellActivated", Qt::DirectConnection, Q_ARG(int, 1), Q_ARG(int, 2)));
        QPointer<QDialog> preview = pane->findChild<QDialog*>("buildDiagnosticSource");
        QVERIFY(preview);
        delete pane;
        QVERIFY(preview.isNull());
    }
    void build_on_source_change_runs_the_approved_unit_command()
    {
        check_source_change_build(false);
    }
    void build_on_source_change_delivers_the_final_watch_batch()
    {
#ifdef _WIN32
        check_source_change_build(true);
#else
        QSKIP("This test uses Windows directory notifications.");
#endif
    }
  private:
    void check_source_change_build(bool fail_rearm)
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto write = [&](const QString& name, const QByteArray& text) {
            QFile file(directory.filePath(name));
            QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
            file.write(text);
        };
        write("u.cpp", "#include \"u.h\"\n");
        write("u.h", "struct U {};\n");
        const auto marker = directory.filePath("u.txt");
        BuildPanel panel(directory.path(), [] { return true; });
        bool fail_next_rearm = false;
        testing::compare::WorkerProbe::source_watch_rearm(panel, [&] { return !std::exchange(fail_next_rearm, false); });
        select_project_command(panel);
        auto named = unit_context();
        named.unit->name = "code/model";
        panel.set_project_context(named);
        // A unit reads by its name, with its ID one hover away.
        auto* unit_label = panel.findChild<QLabel*>("projectBuildUnit");
        QVERIFY(unit_label->text().contains("code/model"));
        QVERIFY(unit_label->toolTip().contains(QString::fromStdString(named.unit->id)));
        QVERIFY(!unit_label->text().contains(QString::fromStdString(" " + named.unit->id + " ")));
        panel.set_project_context(unit_context());
        panel.findChild<QComboBox *>("buildCommandScope")->setCurrentIndex(2);
        auto* toggle = panel.findChild<QCheckBox*>("buildOnSourceChange");
        QVERIFY(toggle && !toggle->isEnabled());
        panel.set_proposal(unit_proposal(directory.path(), marker));
        QVERIFY(review_unit(panel, false));
        QVERIFY(!toggle->isEnabled()); // Saved, not approved.
        QSignalSpy finished(&panel, &BuildPanel::finished);
        QVERIFY(review_unit(panel, true));
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(QFile::remove(marker));
        QVERIFY(toggle->isEnabled());
        toggle->setChecked(true);
        auto* status = panel.findChild<QLabel*>("diffBuildStatus");
        QTRY_VERIFY_WITH_TIMEOUT(panel.watching_sources(), 15000);
        QVERIFY2(status->text().contains("Watching 2 files"), qPrintable(status->text()));
        // Files no include names, such as the build's own output, start nothing.
        write("notes.txt", "x");
        QTest::qWait(1500);
        QCOMPARE(finished.count(), 1);
        QVERIFY(QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                                          Q_ARG(Qt::ApplicationState, Qt::ApplicationInactive)));
        const auto restore_focus = qScopeGuard([] {
            QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                                      Q_ARG(Qt::ApplicationState, Qt::ApplicationActive));
        });
        fail_next_rearm = fail_rearm;
        write("u.h", "struct U { int changed; };\n");
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 2, 15000);
        QVERIFY(finished.last().first().toBool() && QFileInfo::exists(marker));
        const auto reason = fail_rearm ? "Started because a directory notification could not be read"
                                       : "Started by a change to u.h";
        QVERIFY(panel.findChild<QPlainTextEdit*>("diffBuildOutput")->toPlainText().contains(reason));
        QVERIFY(QFile::remove(marker));
        // The rescan after the build keeps watching; revoking stops it.
        QTRY_VERIFY_WITH_TIMEOUT(panel.watching_sources() && status->text().contains("Watching"), 15000);
        panel.revoke();
        QVERIFY(!toggle->isChecked() && !panel.watching_sources() && !toggle->isEnabled());
        write("u.cpp", "#include \"u.h\"\n// edited\n");
        QTest::qWait(1500);
        QCOMPARE(finished.count(), 2);
        QVERIFY(!QFileInfo::exists(marker));
    }
  private slots:
    void build_on_source_change_runs_the_project_command_for_any_unit()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto write = [&](const QString& name, const QByteArray& text) {
            QVERIFY(QDir(directory.path()).mkpath(QFileInfo(directory.filePath(name)).path()));
            QFile file(directory.filePath(name));
            QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
            file.write(text);
        };
        write("u.cpp", "#include \"u.h\"\n");
        write("u.h", "\n");
        // No /I is known for a project command; <shared.h> is found from the source root.
        write("v.cpp", "#include <shared.h>\n");
        write("shared.h", "\n");
        auto context = unit_context();
        context.configuration = parse_diff_configuration(
            {{"diff.toml", "schema_version=1\n[units.u]\nsource_path='u.cpp'\n[units.v]\nsource_path='v.cpp'\n"
                           "[units.w]\nobject_path='w.obj'\n"}});
        const auto marker = directory.filePath("all.txt");
        BuildPanel panel(directory.path(), [] { return true; });
        select_project_command(panel);
        panel.set_project_context(context);
        panel.set_proposal(proposal(directory.path(), marker));
        QSignalSpy finished(&panel, &BuildPanel::finished);
        QVERIFY(review(panel, true));
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(QFile::remove(marker));
        auto* toggle = panel.findChild<QCheckBox*>("buildOnSourceChange");
        QVERIFY(toggle->isEnabled());
        toggle->setChecked(true);
        auto* status = panel.findChild<QLabel*>("diffBuildStatus");
        QTRY_VERIFY_WITH_TIMEOUT(panel.watching_sources(), 15000);
        QVERIFY2(status->text().contains("Watching 4 files") && status->text().contains("for 2 objects"),
                 qPrintable(status->text()));
        // A mapping edit makes the context briefly unstable; watching continues.
        auto busy = context;
        busy.stable = false;
        busy.generation = 2;
        panel.set_project_context(busy);
        QVERIFY(panel.watching_sources() && toggle->isChecked());
        write("shared.h", "// edited\n");
        QTest::qWait(1500);
        QCOMPARE(finished.count(), 1); // Deferred until the mapping settles.
        auto settled = context;
        settled.generation = 3;
        panel.set_project_context(settled);
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 2, 15000);
        const auto output = panel.findChild<QPlainTextEdit*>("diffBuildOutput")->toPlainText();
        QVERIFY2(output.contains("Started by a change to shared.h. It affects one object."), qPrintable(output));
        QVERIFY(QFile::remove(marker));
        // Removing a unit's source from the settings changes what is watched.
        QTRY_VERIFY_WITH_TIMEOUT(panel.watching_sources() && status->text().contains("Watching"), 15000);
        auto fewer = context;
        fewer.generation = 4;
        fewer.configuration = parse_diff_configuration({{"diff.toml", "schema_version=1\n[units.u]\nsource_path='u.cpp'\n"}});
        panel.set_project_context(fewer);
        QVERIFY(!toggle->isChecked() && !panel.watching_sources());
        QVERIFY(status->text().contains("stopped"));
    }
    void unit_command_banks_restore_and_keep_project_command_separate()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto global = directory.filePath("global.txt"), u = directory.filePath("u.txt"),
                   v = directory.filePath("v.txt");
        bool ready = false;
        BuildPanel panel(directory.path(), [&] { return ready; });
        select_project_command(panel);
        panel.set_proposal(proposal(directory.path(), global));
        QVERIFY(review(panel, false));
        panel.set_project_context(unit_context());
        panel.findChild<QComboBox *>("buildCommandScope")->setCurrentIndex(2);
        QVERIFY(!panel.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        panel.set_proposal(unit_proposal(directory.path(), u));
        QVERIFY(review_unit(panel, false));
        QVERIFY(!panel.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        QSignalSpy finished(&panel, &BuildPanel::finished);
        QVERIFY(review_unit(panel, true));
        QVERIFY(panel.running());
        {
            QSettings settings;
            const auto bank = settings_group(directory.path()) + "/unitCommands/v1/" +
                              QString::fromLatin1(QCryptographicHash::hash("u", QCryptographicHash::Sha256).toHex());
            QCOMPARE(settings.value(bank + "/fingerprint").toByteArray(),
                     QByteArray::fromStdString(unit_proposal(directory.path(), u).fingerprint()));
        }
        auto busy = unit_context();
        busy.stable = false;
        panel.set_project_context(busy);
        QTest::qWait(80);
        QVERIFY(panel.running());
        ready = true;
        QTest::qWait(80);
        QVERIFY(panel.running() && !QFileInfo::exists(u));
        auto stable = unit_context();
        stable.generation = 2;
        panel.set_project_context(stable);
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(finished.last().first().toBool());
        QVERIFY(QFile::remove(u));
        panel.set_project_context(unit_context("v"));
        QVERIFY(!panel.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        panel.set_proposal(unit_proposal(directory.path(), v));
        QVERIFY(review_unit(panel, true));
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 2, 15000);
        QVERIFY(finished.last().first().toBool());
        QVERIFY(QFile::remove(v));
        panel.set_project_context(unit_context());
        QVERIFY(panel.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        panel.run();
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 3, 15000);
        QVERIFY(finished.last().first().toBool() && QFileInfo::exists(u));
        QVERIFY(QFile::remove(u));
        select_project_command(panel);
        QVERIFY(!panel.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        QVERIFY(review(panel, true));
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 4, 15000);
        QVERIFY(finished.last().first().toBool() && QFileInfo::exists(global));
        QVERIFY(QFile::remove(global));
        {
            QSettings settings;
            const auto bank = settings_group(directory.path()) + "/unitCommands/v1/" +
                              QString::fromLatin1(QCryptographicHash::hash("u", QCryptographicHash::Sha256).toHex());
            const auto fingerprint = settings.value(bank + "/fingerprint").toByteArray();
            QCOMPARE(fingerprint.size(), qsizetype(64));
            for (const auto& invalid : {QByteArray{}, QByteArray(64, '0')}) {
                settings.setValue(bank + "/fingerprint", invalid);
                settings.sync();
                BuildPanel rejected(directory.path(), [] { return true; });
                select_project_command(rejected);
                rejected.set_project_context(unit_context());
                rejected.findChild<QComboBox *>("buildCommandScope")->setCurrentIndex(2);
                QVERIFY(!rejected.can_run());
                rejected.run();
                QVERIFY(!rejected.running() && !QFileInfo::exists(u));
            }
            settings.setValue(bank + "/fingerprint", fingerprint);
            settings.sync();
        }
        BuildPanel reopened(directory.path(), [] { return true; });
        select_project_command(reopened);
        QVERIFY(reopened.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        reopened.set_project_context(unit_context());
        reopened.findChild<QComboBox *>("buildCommandScope")->setCurrentIndex(2);
        QVERIFY(reopened.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        QVERIFY(!QFileInfo::exists(u) && !QFileInfo::exists(v) && !QFileInfo::exists(global));
        if (!QSysInfo::machineUniqueId().isEmpty()) {
            detail::ProcessCommand check{
                path(QCoreApplication::applicationFilePath()),
                {"--check-unit-approval", path(directory.path()), path(local_settings_path), path(u)}};
            const auto receipt =
                detail::run_process(check, {}, std::chrono::steady_clock::now() + std::chrono::seconds(10));
            QVERIFY2(receipt.status == detail::ProcessStatus::Completed && receipt.exit_code == 0,
                     qPrintable(QString("Approval probe exit %1. %2 %3").arg(receipt.exit_code.value_or(-1))
                                    .arg(QString::fromUtf8(receipt.message), QString::fromUtf8(receipt.stderr_text))));
            QVERIFY(!QFileInfo::exists(u));
        }
        QSignalSpy restored(&reopened, &BuildPanel::finished);
        reopened.run();
        QTRY_COMPARE_WITH_TIMEOUT(restored.count(), 1, 15000);
        QVERIFY(restored.last().first().toBool() && QFileInfo::exists(u));
    }
    void unit_review_parent_teardown_and_missing_binding_never_grant_approval()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto marker = directory.filePath("u.txt");
        QPointer<BuildPanel> doomed = new BuildPanel(directory.path(), [] { return false; });
        doomed->set_project_context(unit_context());
        doomed->findChild<QComboBox *>("buildCommandScope")->setCurrentIndex(2);
        doomed->set_proposal(unit_proposal(directory.path(), marker));
        QTimer::singleShot(0, doomed, [&] {
            auto* dialog = doomed->findChild<QDialog*>("buildReviewDialog");
            QTimer::singleShot(0, [&] { delete doomed.data(); });
            dialog->findChild<QPushButton*>("buildValidateUnitPaths")->click();
        });
        doomed->configure();
        QVERIFY(doomed.isNull() && !QFileInfo::exists(marker));
        BuildPanel panel(directory.path(), [] { return false; });
        select_project_command(panel);
        panel.set_project_context(unit_context());
        panel.findChild<QComboBox *>("buildCommandScope")->setCurrentIndex(2);
        panel.set_proposal(unit_proposal(directory.path(), marker));
        QVERIFY(review_unit(panel, true));
        panel.cancel();
        QTRY_VERIFY_WITH_TIMEOUT(!panel.running(), 15000);
        const auto entry = settings_group(directory.path()) + "/unitCommands/v1/" +
                           QString::fromLatin1(QCryptographicHash::hash("u", QCryptographicHash::Sha256).toHex());
        QSettings settings;
        const auto binding = settings.value(entry + "/unit_binding").toByteArray();
        QVERIFY(!binding.isEmpty());
        for (const bool missing : {false, true}) {
            auto changed = binding;
            if (missing)
                settings.remove(entry + "/unit_binding");
            else {
                changed[changed.size() / 2] ^= 1;
                settings.setValue(entry + "/unit_binding", changed);
            }
            settings.sync();
            BuildPanel refused(directory.path(), [] { return true; });
            select_project_command(refused);
            refused.set_project_context(unit_context());
            refused.findChild<QComboBox *>("buildCommandScope")->setCurrentIndex(2);
            QVERIFY(!refused.findChild<QPushButton*>("runDiffBuild")->isEnabled());
            refused.run();
            QVERIFY(!refused.running() && !QFileInfo::exists(marker));
        }
    }
    void unit_navigation_cancels_pending_without_revoking_the_old_unit()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto u = directory.filePath("u.txt");
        BuildPanel panel(directory.path(), [] { return false; });
        select_project_command(panel);
        panel.set_project_context(unit_context());
        panel.findChild<QComboBox *>("buildCommandScope")->setCurrentIndex(2);
        panel.set_proposal(unit_proposal(directory.path(), u));
        QSignalSpy finished(&panel, &BuildPanel::finished);
        QVERIFY(review_unit(panel, true));
        QVERIFY(panel.running());
        panel.set_project_context(unit_context("v"));
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(!finished.last().first().toBool() && !QFileInfo::exists(u));
        QVERIFY(!panel.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        panel.set_project_context(unit_context());
        QVERIFY(panel.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        panel.run();
        QVERIFY(panel.running());
        panel.cancel();
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 2, 15000);
        QVERIFY(!QFileInfo::exists(u));
    }
    void unit_metadata_change_does_not_retire_a_peer_bank_and_revoke_is_persistent()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto u = directory.filePath("u.txt"), v = directory.filePath("v.txt");
        bool ready = true;
        BuildPanel first(directory.path(), [&] { return ready; });
        select_project_command(first);
        auto context = unit_context();
        first.set_project_context(context);
        first.findChild<QComboBox *>("buildCommandScope")->setCurrentIndex(2);
        first.set_proposal(unit_proposal(directory.path(), u));
        QSignalSpy first_done(&first, &BuildPanel::finished);
        QVERIFY(review_unit(first, true));
        QTRY_COMPARE_WITH_TIMEOUT(first_done.count(), 1, 15000);
        QVERIFY(first_done.last().first().toBool());
        QVERIFY(QFile::remove(u));
        BuildPanel peer(directory.path(), [&] { return ready; });
        select_project_command(peer);
        peer.set_project_context(unit_context("v"));
        peer.findChild<QComboBox *>("buildCommandScope")->setCurrentIndex(2);
        peer.set_proposal(unit_proposal(directory.path(), v));
        QSignalSpy peer_done(&peer, &BuildPanel::finished);
        QVERIFY(review_unit(peer, true));
        QTRY_COMPARE_WITH_TIMEOUT(peer_done.count(), 1, 15000);
        QVERIFY(peer_done.last().first().toBool());
        QVERIFY(QFile::remove(v));
        ready = false;
        peer.run();
        QVERIFY(peer.running());
        first.set_project_context(unit_context("u", "changed.txt"));
        QVERIFY(!first.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        QTest::qWait(80);
        QVERIFY(peer.running());
        ready = true;
        QTRY_COMPARE_WITH_TIMEOUT(peer_done.count(), 2, 15000);
        QVERIFY(peer_done.last().first().toBool());
        QVERIFY(QFile::remove(v));
        first.set_project_context(unit_context());
        QVERIFY(review_unit(first, true));
        QTRY_COMPARE_WITH_TIMEOUT(first_done.count(), 2, 15000);
        QVERIFY(first_done.last().first().toBool());
        QVERIFY(QFile::remove(u));
        peer.revoke();
        BuildPanel restored(directory.path(), [] { return true; });
        select_project_command(restored);
        restored.set_project_context(unit_context());
        restored.findChild<QComboBox *>("buildCommandScope")->setCurrentIndex(2);
        QVERIFY(!restored.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        restored.set_project_context(unit_context("v"));
        QVERIFY(!restored.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        restored.run();
        QVERIFY(!restored.running() && !QFileInfo::exists(u) && !QFileInfo::exists(v));
    }
    void unit_paths_are_rechecked_after_the_output_reader_barrier()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto root = path(directory.path());
        fs::create_directory(root / "one");
        fs::create_directory(root / "two");
        const auto alias = root / "work";
        std::error_code error;
        fs::create_directory_symlink(root / "one", alias, error);
        if (error)
            QSKIP("Directory links unavailable");
        RemoveTestLink cleanup{alias};
        auto spec = unit_proposal(directory.path(), directory.filePath("u.txt")).specification();
        spec.process.working_directory = alias;
        bool ready = false;
        BuildPanel panel(directory.path(), [&] { return ready; });
        select_project_command(panel);
        panel.set_project_context(unit_context());
        panel.findChild<QComboBox *>("buildCommandScope")->setCurrentIndex(2);
        panel.set_proposal(build::propose_command(spec));
        QSignalSpy finished(&panel, &BuildPanel::finished);
        QVERIFY(review_unit(panel, true));
        QVERIFY(panel.running());
        fs::remove(alias);
        fs::create_directory_symlink(root / "two", alias);
        ready = true;
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(!finished.last().first().toBool());
        QVERIFY(!QFileInfo::exists(directory.filePath("u.txt")));
        QVERIFY(!panel.findChild<QPushButton*>("runDiffBuild")->isEnabled());
    }

    void compile_picker_preserves_configurations_and_cancels_safely()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        QFile file(directory.filePath("compile_commands.json"));
        const auto entry = [&](const char* option, const char* output) {
            return QJsonObject{{"directory", directory.path()},
                               {"file", "source.cpp"},
                               {"output", output},
                               {"arguments", QJsonArray{"compiler", option, "/c", "source.cpp"}}};
        };
        const auto raw = QJsonDocument(QJsonArray{entry("/O2", "unit.obj"), entry("/Od", "unit.obj"),
                                                  entry("/DOTHER=1", "debug.obj")})
                             .toJson();
        QVERIFY(file.open(QIODevice::WriteOnly));
        QCOMPARE(file.write(raw), qint64(raw.size()));
        file.close();
        CompilePickerUnit unit{
            parse_diff_configuration(
                {{"diff.toml", "schema_version=1\n[units.u]\nsource_path='source.cpp'\nobject_path='unit.obj'\n"}}),
            {"u", {}, {}}};
        QWidget parent;
        QSettings settings;
        const auto before = settings.allKeys();
        bool checked = false;
        QTimer interact;
        connect(&interact, &QTimer::timeout, &parent, [&] {
            auto* picker = parent.findChild<QDialog*>("buildCompileRecordPicker");
            if (!picker)
                return;
            interact.stop();
            auto* list = picker->findChild<QListWidget*>("buildCompileRecords");
            auto* exact = picker->findChild<QCheckBox*>("buildCompileRecordExact");
            auto* details = picker->findChild<QPlainTextEdit*>("buildCompileRecordPreview");
            checked = exact->isChecked() && list->count() == 2;
            list->setCurrentRow(1);
            checked = checked && details->toPlainText().contains("/Od");
            const auto image = qEnvironmentVariable("DIFFZILLA_COMPILE_PICKER_CAPTURE");
            if (!image.isEmpty())
                QVERIFY(picker->grab().save(image));
            exact->setChecked(false);
            checked = checked && list->count() == 3;
            picker->findChild<QLineEdit*>("buildCompileRecordFilter")->setText("/Od");
            checked = checked && list->count() == 1 && list->item(0)->data(Qt::UserRole).toInt() == 1;
            picker->accept();
        });
        QTimer::singleShot(10000, &parent, [&] {
            for (auto* dialog : parent.findChildren<QDialog*>())
                dialog->reject();
        });
        interact.start(10);
        const auto result = choose_compile_record(path(file.fileName()), path(directory.path()), unit, &parent);
        QVERIFY(checked && result);
        QCOMPARE(result->record.index, std::size_t(1));
        QCOMPARE(result->record.arguments[1], std::string("/Od"));
        QCOMPARE(result->match, build::CompileMatchKind::Exact);
        QVERIFY(result->unit && result->unit->id == "u" && result->database_sha256.size() == 64);
        QCOMPARE(settings.allKeys(), before);
        QVERIFY(!QFileInfo::exists(directory.filePath("unit.obj")));
        QTimer::singleShot(0, &parent, [&] {
            if (auto* loading = parent.findChild<QDialog*>("buildCompileRecordLoading"))
                loading->reject();
        });
        QVERIFY(!choose_compile_record(path(file.fileName()), path(directory.path()), unit, &parent));
        QPointer<QWidget> doomed = new QWidget;
        QTimer::singleShot(0, [&] { delete doomed.data(); });
        QVERIFY(!choose_compile_record(path(file.fileName()), path(directory.path()), unit, doomed));
        QVERIFY(doomed.isNull());
    }
    // A stored version this build does not write (here 5, an old captured-response
    // replay) is refused, and the panel offers a new command.
    void stored_response_replay_is_refused()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        QSettings settings;
        const auto group = settings_group(directory.path());
        settings.setValue(group + "/proposal", QByteArray(R"({"version":5})"));
        settings.sync();
        BuildPanel refused(directory.path(), [] { return true; });
        select_project_command(refused);
        QTRY_VERIFY_WITH_TIMEOUT(
            refused.findChild<QLabel*>("diffBuildStatus")->text().contains("Invalid stored build version"), 15000);
        QVERIFY(!refused.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        settings.remove(group);
        settings.sync();
    }
    void response_database_import_is_refused()
    {
#ifndef _WIN32
        QSKIP("Windows legacy response adapter");
#else
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto marker = directory.filePath("must-not-run.txt");
        const auto source = response_proposal(directory.path(), marker);
        const auto program = QCoreApplication::applicationFilePath();
        const auto raw = QJsonDocument(QJsonArray{QJsonObject{{"directory", directory.path()},
                                                              {"file", "command.c"},
                                                              {"command", "compiler @input.rsp"}},
                                                  QJsonObject{{"directory", directory.path()},
                                                              {"file", "response.c"},
                                                              {"output", "response.obj"},
                                                              {"arguments", QJsonArray{"cl.exe", "@input.rsp"}}}})
                             .toJson();
        QFile database(directory.filePath("compile_commands.json"));
        QVERIFY(database.open(QIODevice::WriteOnly));
        QCOMPARE(database.write(raw), qint64(raw.size()));
        database.close();
        BuildPanel panel(directory.path(), [] { return false; });
        select_project_command(panel);
        panel.set_proposal(source);
        BuildProjectContext project;
        project.configuration = parse_diff_configuration(
            {{"diff.toml", "schema_version=1\n[units.u]\nsource_path='response.c'\nobject_path='response.obj'\n"}});
        project.unit = build::SharedBuildUnit{"u", "wrong.obj", "wrong.cpp"};
        panel.set_project_context(project);
        int step = 0;
        bool gated = false, picked = false, invalid_program_explained = false, unit_matched = false;
        QPointer<QFileDialog> file_chooser;
        QTimer interact;
        connect(&interact, &QTimer::timeout, &panel, [&] {
            auto* review = panel.findChild<QDialog*>("buildReviewDialog");
            if (!review)
                return;
            if (step == 0) {
                ++step;
                QMetaObject::invokeMethod(review->findChild<QPushButton*>("buildImportDatabase"), "click",
                                          Qt::QueuedConnection);
            } else if (step == 1) {
                if (auto* chooser = panel.findChild<QFileDialog*>(); chooser && chooser->isVisible()) {
                    if (file_chooser != chooser) {
                        file_chooser = chooser;
                        connect(chooser, &QDialog::finished, &panel, [&](int result) {
                            if (result == QDialog::Accepted && step == 1) step = 2;
                        });
                    }
                    // QFileDialog's filesystem model can still be loading.
                    // Advance only after acceptance, not after queuing a request
                    // which the dialog can legitimately decline.
                    chooser->selectFile(database.fileName());
                    const auto selected = chooser->selectedFiles();
                    if (selected.size() == 1 &&
                        QFileInfo(selected.front()).canonicalFilePath() == QFileInfo(database.fileName()).canonicalFilePath())
                        QMetaObject::invokeMethod(chooser, "accept", Qt::QueuedConnection);
                }
            } else if (step == 2) {
                if (auto* picker = panel.findChild<QDialog*>("buildCompileRecordPicker")) {
                    auto* records = picker->findChild<QListWidget*>("buildCompileRecords");
                    auto* exact = picker->findChild<QCheckBox*>("buildCompileRecordExact");
                    unit_matched = exact && exact->isChecked() && records->count() == 1 &&
                                   records->item(0)->data(Qt::UserRole).toInt() == 1;
                    if (exact)
                        exact->setChecked(false);
                    picked = records && records->count() == 2 && !(records->item(0)->flags() & Qt::ItemIsEnabled) &&
                             (records->item(1)->flags() & Qt::ItemIsEnabled);
                    if (picked) {
                        ++step;
                        records->setCurrentRow(1);
                        picker->accept();
                    }
                }
            } else if (step == 3) {
                invalid_program_explained =
                    review->findChild<QLabel*>("buildReviewProblem")->text().contains("absolute");
                review->findChild<QLineEdit*>("buildProgram")->setText(program);
                gated = !review->findChild<QPushButton*>("buildSaveProposal")->isEnabled() &&
                        !review->findChild<QPushButton*>("buildApproveRun")->isEnabled() &&
                        review->findChild<QLabel*>("buildReviewProblem")->text().contains("record-build") &&
                        review->findChild<QPlainTextEdit*>("buildArguments")->toPlainText().contains("@input.rsp");
                ++step;
                interact.stop();
                review->reject();
            }
        });
        // A failed UI expectation must still release any nested picker loop.
        QTimer::singleShot(10000, &panel, [&] {
            if (step != 4) {
                qWarning() << "Response import stalled at step" << step;
                for (auto* dialog : panel.findChildren<QDialog*>())
                    qWarning() << dialog->objectName() << "visible" << dialog->isVisible();
                if (auto* issue = panel.findChild<QLabel*>("buildReviewProblem")) qWarning() << issue->text();
            }
            for (auto* dialog : panel.findChildren<QDialog*>())
                dialog->reject();
        });
        interact.start(10);
        panel.configure();
        QCOMPARE(step, 4);
        QVERIFY(picked && gated && invalid_program_explained && unit_matched);
        QVERIFY(!panel.running() && !QFileInfo::exists(marker));
#endif
    }
    void frozen_environment_survives_local_reload_and_parent_changes()
    {
        const char* name = "DIFFZILLA_GUI_FROZEN_VALUE";
        struct Restore {
            const char* name;
            bool existed;
            QByteArray value;
            ~Restore()
            {
                if (existed)
                    qputenv(name, value);
                else
                    qunsetenv(name);
            }
        } restore{name, qEnvironmentVariableIsSet(name), qgetenv(name)};
        QVERIFY(qputenv(name, "before-capture"));
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto marker = directory.filePath("captured.txt");
        auto spec = proposal(directory.path(), marker).specification();
        spec.process.arguments[0] = "--write-environment";
        BuildPanel panel(directory.path(), [] { return true; });
        select_project_command(panel);
        panel.set_proposal(build::propose_command(spec));
        bool frozen = false;
        QTimer::singleShot(0, &panel, [&] {
            auto* dialog = panel.findChild<QDialog*>("buildReviewDialog");
            if (!dialog)
                return;
            dialog->findChild<QPushButton*>("buildFreezeEnvironment")->click();
            frozen =
                !dialog->findChild<QCheckBox*>("buildInheritEnvironment")->isChecked() &&
                dialog->findChild<QLabel*>("buildFrozenEnvironment")->text().contains("Frozen environment") &&
                dialog->findChild<QLabel*>("buildEnvironmentSummary")->text().startsWith("Frozen:") &&
                dialog->findChild<QPlainTextEdit*>("buildCommandPreview")->toPlainText().contains("before-capture");
            dialog->findChild<QPushButton*>("buildSaveProposal")->click();
        });
        panel.configure();
        QVERIFY(frozen);
        QVERIFY(!panel.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        QVERIFY(!QFileInfo::exists(marker));
        const auto group = "localBuild/v1/" +
                           QString::fromLatin1(
                               QCryptographicHash::hash(directory.path().toUtf8(), QCryptographicHash::Sha256).toHex());
        QSettings settings;
        const auto encoded = settings.value(group + "/proposal").toByteArray();
        const auto row = QJsonDocument::fromJson(encoded).object();
        QCOMPARE(row["version"].toInt(), 4);
        QVERIFY(row["environment_snapshot"].isString());
        QVERIFY(qputenv(name, "after-capture"));
        QSignalSpy finished(&panel, &BuildPanel::finished);
        QVERIFY(review(panel, true));
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        const auto read_marker = [&] {
            QFile file(marker);
            if (!file.open(QIODevice::ReadOnly))
                return QByteArray{};
            return file.readAll();
        };
        QCOMPARE(read_marker(), QByteArray("before-capture"));
        QVERIFY(QFile::remove(marker));
        BuildPanel reopened(directory.path(), [] { return true; });
        select_project_command(reopened);
        QVERIFY(reopened.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        QSignalSpy again(&reopened, &BuildPanel::finished);
        reopened.run();
        QTRY_COMPARE_WITH_TIMEOUT(again.count(), 1, 15000);
        QCOMPARE(read_marker(), QByteArray("before-capture"));
        for (const bool missing : {false, true}) {
            auto invalid = row;
            if (missing)
                invalid.remove("environment_snapshot");
            else
                invalid["environment_snapshot"] = "%%%";
            settings.setValue(group + "/proposal", QJsonDocument(invalid).toJson(QJsonDocument::Compact));
            settings.sync();
            BuildPanel malformed(directory.path(), [] { return true; });
            select_project_command(malformed);
            QVERIFY(!malformed.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        }
        settings.setValue(group + "/proposal", encoded);
        settings.sync();
        QTimer::singleShot(0, &reopened, [&] {
            auto* dialog = reopened.findChild<QDialog*>("buildReviewDialog");
            if (!dialog)
                return;
            dialog->findChild<QPlainTextEdit*>("buildEnvironment")
                ->setPlainText("[[\"DIFFZILLA_GUI_FROZEN_VALUE\",\"changed-override\"]]");
            dialog->findChild<QPushButton*>("buildSaveProposal")->click();
        });
        reopened.configure();
        QVERIFY(!reopened.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        QCOMPARE(qgetenv(name), QByteArray("after-capture"));
    }
    void captured_setup_script_blocks_a_build_after_it_changes()
    {
#ifdef _WIN32
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto marker = directory.filePath("built.txt");
        const auto script = QDir::toNativeSeparators(directory.filePath("setup.bat"));
        const auto write_script = [&](const char* value) {
            QFile file(script);
            QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
            file.write(QByteArray("@set DIFFZILLA_SETUP_CAPTURED=") + value + "\r\n");
        };
        write_script("one");
        BuildPanel panel(directory.path(), [] { return true; });
        select_project_command(panel);
        panel.set_proposal(proposal(directory.path(), marker));
        QSignalSpy finished(&panel, &BuildPanel::finished);
        QString overrides, message;
        QTimer::singleShot(0, &panel, [&] {
            auto* dialog = panel.findChild<QDialog*>("buildReviewDialog");
            if (!dialog)
                return;
            dialog->findChild<QLineEdit*>("buildSetupScript")->setText(script);
            dialog->findChild<QPushButton*>("buildCaptureScriptEnvironment")->click();
            message = dialog->findChild<QLabel*>("buildReviewProblem")->text();
            overrides = dialog->findChild<QPlainTextEdit*>("buildEnvironment")->toPlainText();
            dialog->findChild<QPushButton*>("buildApproveRun")->click();
        });
        panel.configure();
        QVERIFY2(message == "Variables read from the setup script: 1." ||
                     message.startsWith("Variables read from the setup script: 1; it exited with "),
                 qPrintable(message));
        QVERIFY2(overrides.contains("\"DIFFZILLA_SETUP_CAPTURED\"") && overrides.contains("\"one\""), qPrintable(overrides));
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(QFile::remove(marker));
        // An unchanged script builds again; a changed one blocks the build.
        panel.run();
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 2, 15000);
        QVERIFY(QFile::remove(marker));
        write_script("two");
        panel.run();
        auto* status = panel.findChild<QLabel*>("diffBuildStatus");
        QVERIFY2(status->text().contains("changed after it was run"), qPrintable(status->text()));
        QTest::qWait(500);
        QCOMPARE(finished.count(), 2);
        QVERIFY(!QFileInfo::exists(marker));
        // The review offers the same script for capturing again.
        QString offered;
        QTimer::singleShot(0, &panel, [&] {
            if (auto* dialog = panel.findChild<QDialog*>("buildReviewDialog")) {
                offered = dialog->findChild<QLineEdit*>("buildSetupScript")->text();
                dialog->reject();
            }
        });
        panel.configure();
        QCOMPARE(offered, script);
        panel.revoke();
#else
        QSKIP("Setup scripts run through cmd.exe");
#endif
    }
    void derived_toolchain_environment_fills_overrides_only()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto marker = directory.filePath("must-not-run.txt");
        const auto install = QDir(directory.path()).filePath("Microsoft Visual Studio");
        QVERIFY(QDir().mkpath(install + "/VC98/BIN") && QDir().mkpath(install + "/VC98/INCLUDE"));
        {
            QFile cl(install + "/VC98/BIN/CL.EXE");
            QVERIFY(cl.open(QIODevice::WriteOnly) && cl.write("x") == 1);
        }
        BuildPanel panel(directory.path(), [] { return true; });
        select_project_command(panel);
        panel.set_proposal(proposal(directory.path(), marker));
        QString overrides, refusal, missing;
        QTimer::singleShot(0, &panel, [&] {
            auto* dialog = panel.findChild<QDialog*>("buildReviewDialog");
            if (!dialog)
                return;
            auto* variables = dialog->findChild<QPlainTextEdit*>("buildEnvironment");
            variables->setPlainText("[[\"KEEP_ME\",\"1\"],[\"include\",\"old\"]]");
            auto* root = dialog->findChild<QLineEdit*>("buildToolchainRoot");
            auto* derive = dialog->findChild<QPushButton*>("buildDeriveEnvironment");
            root->setText(QDir(directory.path()).filePath("absent"));
            derive->click();
            refusal = dialog->findChild<QLabel*>("buildReviewProblem")->text();
            root->setText(QDir::toNativeSeparators(install));
            derive->click();
            missing = dialog->findChild<QLabel*>("buildReviewProblem")->text();
            overrides = variables->toPlainText();
            dialog->findChild<QPushButton*>("buildSaveProposal")->click();
        });
        panel.configure();
        QVERIFY2(refusal.contains("CL.EXE"), qPrintable(refusal));
        QVERIFY2(missing.contains("do not exist") && missing.contains("ATL"), qPrintable(missing));
        const auto rows = QJsonDocument::fromJson(overrides.toUtf8()).array();
        QMap<QString, QJsonValue> named;
        for (const auto& row : rows)
            named.insert(row.toArray()[0].toString().toUpper(), row.toArray()[1]);
        QCOMPARE(rows.size(), 9);
        QCOMPARE(named["KEEP_ME"].toString(), QString("1"));
        QVERIFY(named["INCLUDE"].toString().startsWith(QDir::toNativeSeparators(install + "/VC98/ATL/INCLUDE;")));
        QVERIFY(!named["INCLUDE"].toString().contains("old"));
        QVERIFY(named["VCOSDIR"].isNull() && named["VSCOMMONDIR"].isNull());
        QVERIFY(!panel.running() && !panel.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        QVERIFY(!QFileInfo::exists(marker));
    }
    void freezing_an_empty_replacement_is_data_only()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto marker = directory.filePath("must-not-run.txt");
        BuildPanel panel(directory.path(), [] { return true; });
        select_project_command(panel);
        panel.set_proposal(proposal(directory.path(), marker));
        bool froze = false;
        QTimer::singleShot(0, &panel, [&] {
            auto* dialog = panel.findChild<QDialog*>("buildReviewDialog");
            if (!dialog)
                return;
            dialog->findChild<QCheckBox*>("buildInheritEnvironment")->setChecked(false);
            dialog->findChild<QPushButton*>("buildFreezeEnvironment")->click();
            froze = dialog->findChild<QLabel*>("buildFrozenEnvironment")->text().contains("0 entries");
            const auto capture = qEnvironmentVariable("DIFFZILLA_FROZEN_ENV_CAPTURE");
            if (!capture.isEmpty())
                QVERIFY(dialog->grab().save(capture));
            dialog->findChild<QPushButton*>("buildSaveProposal")->click();
        });
        panel.configure();
        QVERIFY(froze);
        QVERIFY(!panel.running() && !panel.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        QVERIFY(!QFileInfo::exists(marker));
    }
    void shared_editor_updates_data_without_approval()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        BuildPanel panel(directory.path(), [] { return true; });
        select_project_command(panel);
        BuildProjectContext context;
        context.generation = 7;
        context.editable = true;
        context.configuration = parse_diff_configuration(
            {{"diff.toml", "schema_version=1\nsource_root='../source'\nrebuilt_root='../"
                           "objects'\n[units.u]\ncomplete=true\nobject_path='built/"
                           "unit.obj'\nsource_path='src/unit.cpp'\n"}});
        context.unit = build::SharedBuildUnit{"u", "mapping-default.obj", {}};
        panel.set_project_context(context);
        std::optional<DiffConfiguration> updated;
        std::uint64_t generation = 0;
        connect(&panel, &BuildPanel::projectConfigurationChanged, this,
                [&](DiffConfiguration value, std::uint64_t gen) {
                    updated = value;
                    generation = gen;
                });
        QTimer::singleShot(0, &panel, [&] {
            auto* dialog = panel.findChild<QDialog*>("buildProjectEditor");
            if (!dialog)
                return;
            dialog->findChild<QCheckBox*>("sharedBuildEnabled_all")->setChecked(true);
            dialog->findChild<QLineEdit*>("sharedBuildProgram_all")->setText("tools/build");
            dialog->findChild<QPlainTextEdit*>("sharedBuildArguments_all")
                ->setPlainText("[\"Debug build\",\"\",\"{{unit}}\"]");
            const auto capture = qEnvironmentVariable("DIFFZILLA_BUILD_PROJECT_CAPTURE");
            if (!capture.isEmpty())
                QVERIFY(dialog->grab().save(capture));
            QTest::keyClick(dialog->findChild<QLineEdit*>("sharedBuildProgram_all"), Qt::Key_Return);
        });
        panel.edit_project();
        QVERIFY(updated.has_value());
        QCOMPARE(generation, std::uint64_t{7});
        QCOMPARE(updated->build_commands().at("all").arguments.size(), std::size_t{3});
        QVERIFY(updated->build_commands().at("all").arguments[1].empty());
        QCOMPARE(updated->source_root(), std::string("../source"));
        QCOMPARE(updated->units().at("u").object_path, std::string("built/unit.obj"));
        QVERIFY(updated->units().at("u").complete);
        QVERIFY(!panel.running());
        QVERIFY(!panel.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        // A stale modal edit must not overwrite the newly published generation.
        updated.reset();
        QTimer::singleShot(0, &panel, [&] {
            auto* dialog = panel.findChild<QDialog*>("buildProjectEditor");
            if (!dialog)
                return;
            ++context.generation;
            panel.set_project_context(context);
            dialog->findChild<QPushButton*>("applySharedBuildSettings")->click();
        });
        panel.edit_project();
        QVERIFY(!updated);
        QVERIFY(panel.findChild<QLabel*>("diffBuildStatus")->text().contains("changed"));
    }

    void shared_review_and_input_invalidation_data()
    {
        QTest::addColumn<bool>("frozen");
        QTest::newRow("inherited environment") << false;
        QTest::newRow("frozen environment") << true;
    }
    void shared_review_and_input_invalidation()
    {
        QFETCH(bool, frozen);
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto root = directory.path();
        const auto marker = directory.filePath("unit.obj");
        const std::string program = "test-host";
        const auto group =
            "localBuild/v1/" +
            QString::fromLatin1(QCryptographicHash::hash(root.toUtf8(), QCryptographicHash::Sha256).toHex());
        QSettings settings;
        settings.setValue(
            group + "/resolvedPrograms/all/" +
                QString::fromLatin1(
                    QCryptographicHash::hash(QByteArray::fromStdString(program), QCryptographicHash::Sha256).toHex()),
            QCoreApplication::applicationFilePath());
        settings.sync();
        auto config =
            with_diff_build_command(parse_diff_configuration({{"diff.toml", "schema_version=1\nrebuilt_root='.'\n"}}),
                                    "all", {program, {"--write", "{object}"}, "."});
        BuildProjectContext context{config, 1, build::SharedBuildUnit{"u", "unit.obj", "u.cpp"}, true};
        bool ready = true;
        BuildPanel panel(root, [&] { return ready; });
        select_project_command(panel);
        panel.set_project_context(context);
        auto* run = panel.findChild<QPushButton*>("runDiffBuild");
        QTimer clicker;
        clicker.setInterval(10);
        bool approve = false, clicked = false;
        connect(&clicker, &QTimer::timeout, &panel, [&] {
            auto* dialog = panel.findChild<QDialog*>("buildReviewDialog");
            if (!dialog || !dialog->isVisible())
                return;
            if (frozen)
                dialog->findChild<QPushButton*>("buildFreezeEnvironment")->click();
            auto* button = dialog->findChild<QPushButton*>(approve ? "buildApproveRun" : "buildSaveProposal");
            if (button && button->isEnabled()) {
                clicked = true;
                clicker.stop();
                button->click();
            }
        });
        clicker.start();
        panel.review_shared("all");
        QTRY_VERIFY_WITH_TIMEOUT(clicked, 15000);
        QVERIFY(!run->isEnabled());
        QVERIFY(!QFileInfo::exists(marker));
        clicked = false;
        approve = true;
        clicker.start();
        QSignalSpy finished(&panel, &BuildPanel::finished);
        panel.review_shared("all");
        QTRY_VERIFY_WITH_TIMEOUT(clicked, 15000);
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(QFileInfo::exists(marker));
        QVERIFY(QFile::remove(marker));
        QVERIFY(run->isEnabled());
        settings.sync();
        const auto local_record = settings.value(group + "/proposal").toByteArray();
        auto record = QJsonDocument::fromJson(local_record).object();
        QCOMPARE(record["version"].toInt(), frozen ? 4 : 3);
        QVERIFY(record.contains("shared_paths") && record.contains("shared_program_override"));
        const auto fingerprint = settings.value(group + "/fingerprint").toByteArray();
        QCOMPARE(fingerprint.size(), qsizetype(64));
        for (const auto& invalid : {QByteArray{}, QByteArray(64, '0')}) {
            settings.setValue(group + "/fingerprint", invalid);
            settings.sync();
            BuildPanel rejected(root, [] { return true; });
            select_project_command(rejected);
            rejected.set_project_context(context);
            QVERIFY(!rejected.can_run());
            rejected.run();
            QVERIFY(!rejected.running() && !QFileInfo::exists(marker));
        }
        settings.setValue(group + "/fingerprint", fingerprint);
        settings.sync();
        for (const bool missing : {false, true}) {
            auto invalid = record;
            if (missing)
                invalid.remove("shared_paths");
            else
                invalid["shared_paths"] = "%%%";
            settings.setValue(group + "/proposal", QJsonDocument(invalid).toJson(QJsonDocument::Compact));
            settings.sync();
            BuildPanel rejected(root, [] { return true; });
            select_project_command(rejected);
            rejected.set_project_context(context);
            QVERIFY(!rejected.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        }
        // Version 2 (shared, without bound paths) is no longer read, so it offers no run.
        auto legacy = record;
        legacy["version"] = 2;
        legacy.remove("shared_paths");
        legacy.remove("shared_program_override");
        legacy.remove("environment_snapshot");
        settings.setValue(group + "/proposal", QJsonDocument(legacy).toJson(QJsonDocument::Compact));
        settings.sync();
        {
            BuildPanel previous(root, [] { return true; });
            select_project_command(previous);
            previous.set_project_context(context);
            QVERIFY(!previous.findChild<QPushButton*>("runDiffBuild")->isEnabled());
            previous.run();
            QVERIFY(!previous.running());
        }
        settings.setValue(group + "/proposal", local_record);
        settings.sync();
        QVERIFY(record.contains("shared_scope") && record.contains("shared_inputs"));
        record.remove("shared_inputs");
        settings.setValue(group + "/proposal", QJsonDocument(record).toJson(QJsonDocument::Compact));
        settings.sync();
        {
            BuildPanel partial(root, [] { return true; });
            select_project_command(partial);
            partial.set_project_context(context);
            QVERIFY(!partial.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        }
        settings.setValue(group + "/proposal", local_record);
        settings.sync();
        {
            BuildPanel restored(root, [] { return true; });
            select_project_command(restored);
            restored.set_project_context(context);
            QVERIFY(restored.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        }
        context.stable = false;
        panel.set_project_context(context);
        QVERIFY(!run->isEnabled());
        panel.run();
        QVERIFY(!panel.running());
        QVERIFY(!QFileInfo::exists(marker));
        context.stable = true;
        panel.set_project_context(context);
        QVERIFY(run->isEnabled());
        auto prefs = config.preferences();
        prefs.storage = !prefs.storage;
        context.configuration = with_diff_preferences(config, prefs);
        ++context.generation;
        panel.set_project_context(context);
        QVERIFY(run->isEnabled());
        panel.run();
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 2, 15000);
        QVERIFY(QFile::remove(marker));
        context.unit->object_path = "other.obj";
        ++context.generation;
        panel.set_project_context(context);
        // Build shows the changed command for review; it does not run the old grant.
        const auto review_offered = [&](BuildPanel& target) {
            bool offered = false;
            QTimer refuse;
            refuse.setInterval(10);
            connect(&refuse, &QTimer::timeout, &target, [&] {
                auto* dialog = target.findChild<QDialog*>("buildReviewDialog");
                if (dialog && dialog->isVisible()) {
                    offered = true;
                    refuse.stop();
                    dialog->reject();
                }
            });
            refuse.start();
            QVERIFY(target.can_run());
            target.run();
            QVERIFY(QTest::qWaitFor([&] { return offered; }, 15000));
            QVERIFY(!target.running());
        };
        review_offered(panel);
        QVERIFY(!QFileInfo::exists(marker));
        {
            BuildPanel reopened(root, [] { return true; });
            select_project_command(reopened);
            reopened.set_project_context(context);
            review_offered(reopened);
        }
        QVERIFY(!QFileInfo::exists(marker));
        context.unit->object_path = "unit.obj";
        ++context.generation;
        panel.set_project_context(context);
        review_offered(panel); // Reverting metadata does not revive the removed grant.
        QVERIFY(!QFileInfo::exists(marker));
        // Stop a queued launch if its reviewed unit changes before readers stop.
        ready = false;
        clicked = false;
        clicker.start();
        panel.review_shared("all");
        QTRY_VERIFY_WITH_TIMEOUT(clicked, 15000);
        QVERIFY(panel.running());
        context.unit->object_path = "new.obj";
        ++context.generation;
        panel.set_project_context(context);
        QTRY_VERIFY_WITH_TIMEOUT(!panel.running(), 15000);
        ready = true;
        QVERIFY(!QFileInfo::exists(marker));
        QVERIFY(!QFileInfo::exists(directory.filePath("new.obj")));
        bool changed_during_review = false;
        QTimer change;
        change.setInterval(10);
        connect(&change, &QTimer::timeout, &panel, [&] {
            auto* dialog = panel.findChild<QDialog*>("buildReviewDialog");
            if (!dialog || !dialog->isVisible())
                return;
            change.stop();
            changed_during_review = true;
            context.configuration =
                with_diff_build_command(context.configuration, "all", {program, {"--write", "{source}"}, "."});
            ++context.generation;
            panel.set_project_context(context);
            dialog->findChild<QPushButton*>("buildApproveRun")->click();
        });
        change.start();
        panel.review_shared("all");
        QTRY_VERIFY_WITH_TIMEOUT(changed_during_review, 15000);
        QVERIFY(!panel.running());
        // Build offers a new review of the changed command, not the old grant.
        QVERIFY(run->toolTip().contains("for review"));
        QVERIFY(panel.findChild<QLabel*>("diffBuildStatus")->text().contains("changed"));
        QVERIFY(!QFileInfo::exists(directory.filePath("u.cpp")));
    }
    void configure_keeps_a_reviewed_shared_object_command_for_the_open_object()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto root = directory.path();
        const std::string program = "test-host";
        QSettings settings;
        settings.setValue(settings_group(root) + "/resolvedPrograms/unit/" +
                              QString::fromLatin1(QCryptographicHash::hash(QByteArray::fromStdString(program),
                                                                           QCryptographicHash::Sha256)
                                                      .toHex()),
                          QCoreApplication::applicationFilePath());
        settings.sync();
        const auto config =
            with_diff_build_command(parse_diff_configuration({{"diff.toml", "schema_version=1\nrebuilt_root='.'\n"}}),
                                    "unit", {program, {"--write", "built-{object_id}.txt"}, "."});
        BuildProjectContext context{config, 1, build::SharedBuildUnit{"u", "u.obj", {}}, true};
        BuildPanel panel(root, [] { return true; });
        select_project_command(panel);
        panel.set_project_context(context);
        int reviews = 0;
        QTimer clicker;
        clicker.setInterval(10);
        connect(&clicker, &QTimer::timeout, &panel, [&] {
            auto* dialog = panel.findChild<QDialog*>("buildReviewDialog");
            if (!dialog || !dialog->isVisible())
                return;
            auto* button = dialog->findChild<QPushButton*>("buildApproveRun");
            if (button && button->isEnabled()) {
                ++reviews;
                button->click();
            }
        });
        clicker.start();
        QSignalSpy finished(&panel, &BuildPanel::finished);
        panel.review_shared("unit");
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(QFile::remove(directory.filePath("built-u.txt")));
        // Configure… on the reviewed shared command reviews the shared command again.
        panel.configure();
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 2, 15000);
        QVERIFY(QFile::remove(directory.filePath("built-u.txt")));
        const auto shown = [&](const QString& value) {
            for (auto* label : panel.findChildren<QLabel*>())
                if (label->isVisibleTo(&panel) && label->text().contains(value))
                    return true;
            return false;
        };
        QVERIFY(shown("built-u.txt"));
        // No object open: the panel shows no other object's command.
        context.unit.reset();
        ++context.generation;
        panel.set_project_context(context);
        QVERIFY(!shown("built-u.txt"));
        QVERIFY(shown("built-{object_id}.txt"));
        // Another object open: Build builds that object, after its review.
        context.unit = build::SharedBuildUnit{"v", "v.obj", {}};
        ++context.generation;
        panel.set_project_context(context);
        QVERIFY(!shown("built-u.txt"));
        const auto before = reviews;
        QVERIFY(panel.can_run());
        panel.run();
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 3, 15000);
        QCOMPARE(reviews, before + 1);
        QVERIFY(!QFileInfo::exists(directory.filePath("built-u.txt")));
        QVERIFY(QFileInfo::exists(directory.filePath("built-v.txt")));
        settings.sync();
        auto record = QJsonDocument::fromJson(settings.value(settings_group(root) + "/proposal").toByteArray()).object();
        QCOMPARE(record["shared_scope"].toString(), QString("unit"));
    }
    void configure_refuses_placeholders_it_would_pass_as_text()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        BuildPanel panel(directory.path(), [] { return true; });
        select_project_command(panel);
        BuildProjectContext context;
        context.generation = 1;
        context.unit = build::SharedBuildUnit{"u", "u.obj", {}};
        panel.set_project_context(context);
        QString problem;
        bool approvable = true, seen = false;
        QTimer::singleShot(0, &panel, [&] {
            auto* dialog = panel.findChild<QDialog*>("buildReviewDialog");
            if (!dialog)
                return;
            seen = true;
            dialog->findChild<QLineEdit*>("buildProgram")->setText(QCoreApplication::applicationFilePath());
            dialog->findChild<QLineEdit*>("buildWorkingDirectory")->setText(directory.path());
            dialog->findChild<QPlainTextEdit*>("buildArguments")->setPlainText(R"(["--write", "{object_id}.txt"])");
            problem = dialog->findChild<QLabel*>("buildReviewProblem")->text();
            approvable = dialog->findChild<QPushButton*>("buildApproveRun")->isEnabled() ||
                         dialog->findChild<QPushButton*>("buildSaveProposal")->isEnabled();
            dialog->reject();
        });
        panel.configure();
        QVERIFY(seen);
        QVERIFY2(problem.contains("{object_id}"), qPrintable(problem));
        QVERIFY(!approvable);
    }
    void shared_paths_are_checked_again_after_the_reader_barrier()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto root = directory.path();
        const auto native = path(root);
        fs::create_directory(native / "first");
        fs::create_directory(native / "second");
        const auto alias = native / "work";
        std::error_code error;
        fs::create_directory_symlink(native / "first", alias, error);
        if (error)
            QSKIP("Directory symlinks unavailable on this host");
        RemoveTestLink cleanup{alias};
        auto config = parse_diff_configuration({{"diff.toml", "schema_version=1\nrebuilt_root='.'\n"}});
        config = with_diff_build_command(config, "all", {"test-host", {"--write", "{object}"}, "work"});
        const auto group =
            "localBuild/v1/" +
            QString::fromLatin1(QCryptographicHash::hash(root.toUtf8(), QCryptographicHash::Sha256).toHex());
        QSettings settings;
        settings.setValue(
            group + "/resolvedPrograms/all/" +
                QString::fromLatin1(QCryptographicHash::hash("test-host", QCryptographicHash::Sha256).toHex()),
            QCoreApplication::applicationFilePath());
        settings.sync();
        BuildProjectContext context{config, 1, build::SharedBuildUnit{"u", "unit.obj", "u.cpp"}, true};
        bool ready = true, clicked = false, override_local = false;
        BuildPanel panel(root, [&] { return ready; });
        select_project_command(panel);
        panel.set_project_context(context);
        const auto marker = directory.filePath("unit.obj");
        QSignalSpy finished(&panel, &BuildPanel::finished);
        QTimer clicker;
        clicker.setInterval(10);
        connect(&clicker, &QTimer::timeout, &panel, [&] {
            auto* dialog = panel.findChild<QDialog*>("buildReviewDialog");
            if (!dialog || !dialog->isVisible())
                return;
            if (override_local) {
                dialog->findChild<QLineEdit*>("buildWorkingDirectory")->setText(directory.filePath("second"));
                dialog->findChild<QPlainTextEdit*>("buildEnvironment")
                    ->setPlainText("[[\"DIFFZILLA_PATH_TEST\",\"local\"]]");
            }
            auto* approve = dialog->findChild<QPushButton*>("buildApproveRun");
            if (approve->isEnabled()) {
                clicked = true;
                clicker.stop();
                approve->click();
            }
        });
        clicker.start();
        panel.review_shared("all");
        QTRY_VERIFY_WITH_TIMEOUT(clicked, 15000);
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(QFile::remove(marker));
        fs::remove(alias);
        fs::create_directory_symlink(native / "second", alias);
        panel.run();
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 2, 15000);
        QVERIFY(!QFileInfo::exists(marker));
        // Build offers a new review of the changed paths, not the old grant.
        QVERIFY(panel.findChild<QPushButton*>("runDiffBuild")->toolTip().contains("for review"));
        QVERIFY(panel.findChild<QLabel*>("diffBuildStatus")->text().contains("paths changed"));
        // Change the referent after review while an approved launch is queued.
        ready = false;
        clicked = false;
        clicker.start();
        panel.review_shared("all");
        QTRY_VERIFY_WITH_TIMEOUT(clicked, 15000);
        QVERIFY(panel.running());
        fs::remove(alias);
        fs::create_directory_symlink(native / "first", alias);
        ready = true;
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 3, 15000);
        QVERIFY(!QFileInfo::exists(marker));
        // Local review overrides stay intact; the filesystem key does not bind
        // environment values or confuse the final cwd with the template's cwd.
        clicked = false;
        override_local = true;
        clicker.start();
        panel.review_shared("all");
        QTRY_VERIFY_WITH_TIMEOUT(clicked, 15000);
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 4, 15000);
        QVERIFY(QFile::remove(marker));
    }
    void changed_default_program_link_requires_another_review()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto root = directory.path();
        const auto native = path(root);
        const auto alias = native / "tool.exe";
        std::error_code error;
        fs::create_symlink(path(QCoreApplication::applicationFilePath()), alias, error);
        if (error)
            QSKIP("File symlinks unavailable on this host");
        RemoveTestLink cleanup{alias};
        fs::copy_file(path(QCoreApplication::applicationFilePath()), native / "replacement-host.exe");
        auto config = parse_diff_configuration({{"diff.toml", "schema_version=1\nrebuilt_root='.'\n"}});
        config = with_diff_build_command(config, "all", {"./tool.exe", {"--write", "{object}"}, "."});
        BuildPanel panel(root, [] { return true; });
        select_project_command(panel);
        panel.set_project_context({config, 1, build::SharedBuildUnit{"u", "unit.obj", {}}, true});
        bool clicked = false;
        QTimer clicker;
        clicker.setInterval(10);
        connect(&clicker, &QTimer::timeout, &panel, [&] {
            auto* dialog = panel.findChild<QDialog*>("buildReviewDialog");
            if (!dialog || !dialog->isVisible())
                return;
            auto* button = dialog->findChild<QPushButton*>("buildApproveRun");
            if (button->isEnabled()) {
                clicked = true;
                clicker.stop();
                button->click();
            }
        });
        QSignalSpy finished(&panel, &BuildPanel::finished);
        clicker.start();
        panel.review_shared("all");
        QTRY_VERIFY_WITH_TIMEOUT(clicked, 15000);
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(QFile::remove(directory.filePath("unit.obj")));
        fs::remove(alias);
        fs::create_symlink(native / "replacement-host.exe", alias);
        panel.run();
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 2, 15000);
        QVERIFY(!QFileInfo::exists(directory.filePath("unit.obj")));
        // Build offers a new review of the changed paths, not the old grant.
        QVERIFY(panel.findChild<QPushButton*>("runDiffBuild")->toolTip().contains("for review"));
        QVERIFY(panel.findChild<QLabel*>("diffBuildStatus")->text().contains("paths changed"));
    }
    void replacing_local_proposal_keeps_peer_running_and_revocable()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto marker = directory.filePath("old-running.txt");
        BuildPanel peer(directory.path(), [] { return true; });
        select_project_command(peer);
        peer.set_proposal(proposal(directory.path(), marker, true));
        QVERIFY(review(peer, true));
        QTRY_VERIFY_WITH_TIMEOUT(peer.findChild<QPlainTextEdit*>("diffBuildOutput")->toPlainText().contains("RUNNING"),
                                 15000);
        BuildPanel replacement(directory.path(), [] { return true; });
        select_project_command(replacement);
        replacement.set_proposal(proposal(directory.path(), directory.filePath("replacement.txt")));
        QVERIFY(review(replacement, false));
        QTest::qWait(120);
        QVERIFY(peer.running());
        QVERIFY(!replacement.running());
        QVERIFY(!replacement.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        auto* revoke = replacement.findChild<QPushButton*>("revokeDiffBuild");
        QVERIFY(revoke->isEnabled());
        revoke->click();
        QTRY_VERIFY_WITH_TIMEOUT(!peer.running(), 15000);
        QVERIFY(!QFileInfo::exists(directory.filePath("replacement.txt")));
    }
    void replacing_approval_waits_for_peer_build_instead_of_cancelling_it()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        BuildPanel peer(directory.path(), [] { return true; });
        select_project_command(peer);
        peer.set_proposal(proposal(directory.path(), directory.filePath("peer.txt"), true));
        QVERIFY(review(peer, true));
        QTRY_VERIFY_WITH_TIMEOUT(peer.findChild<QPlainTextEdit*>("diffBuildOutput")->toPlainText().contains("RUNNING"),
                                 15000);
        BuildPanel replacement(directory.path(), [] { return true; });
        select_project_command(replacement);
        const auto marker = directory.filePath("replacement.txt");
        replacement.set_proposal(proposal(directory.path(), marker));
        QVERIFY(review(replacement, true));
        QTest::qWait(120);
        QVERIFY(peer.running());
        QVERIFY(!replacement.running());
        QVERIFY(!QFileInfo::exists(marker));
        QVERIFY(replacement.findChild<QLabel*>("diffBuildStatus")->text().contains("Another build"));
        replacement.revoke();
        QTRY_VERIFY_WITH_TIMEOUT(!peer.running(), 15000);
        QVERIFY(!replacement.findChild<QPushButton*>("runDiffBuild")->isEnabled());
    }
    void invalidating_an_approval_cancels_a_not_yet_accepted_launch()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto marker = directory.filePath("must-not-run.txt");
        BuildPanel queued(directory.path(), [] { return false; });
        select_project_command(queued);
        queued.set_proposal(proposal(directory.path(), marker));
        QVERIFY(review(queued, true));
        QVERIFY(queued.running());
        BuildPanel replacement(directory.path(), [] { return true; });
        select_project_command(replacement);
        replacement.set_proposal(proposal(directory.path(), directory.filePath("replacement.txt")));
        QVERIFY(review(replacement, false));
        QTRY_VERIFY_WITH_TIMEOUT(!queued.running(), 15000);
        QVERIFY(!QFileInfo::exists(marker));
    }
    void rejected_shared_review_does_not_cancel_peer_build()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto root = directory.path();
        const auto marker = directory.filePath("peer-running.txt");
        BuildPanel peer(root, [] { return true; });
        select_project_command(peer);
        peer.set_proposal(proposal(root, marker, true));
        QVERIFY(review(peer, true));
        QTRY_VERIFY_WITH_TIMEOUT(peer.findChild<QPlainTextEdit*>("diffBuildOutput")->toPlainText().contains("RUNNING"),
                                 15000);
        QSettings settings;
        const auto group =
            "localBuild/v1/" +
            QString::fromLatin1(QCryptographicHash::hash(root.toUtf8(), QCryptographicHash::Sha256).toHex());
        settings.setValue(
            group + "/resolvedPrograms/all/" +
                QString::fromLatin1(QCryptographicHash::hash("test-host", QCryptographicHash::Sha256).toHex()),
            QCoreApplication::applicationFilePath());
        settings.sync();
        BuildPanel panel(root, [] { return true; });
        select_project_command(panel);
        auto config = with_diff_build_command({}, "all", {"test-host", {"--write", "never.txt"}, "."});
        BuildProjectContext context{config, 1, {}, true};
        panel.set_project_context(context);
        bool changed = false;
        QTimer alter;
        alter.setInterval(10);
        connect(&alter, &QTimer::timeout, &panel, [&] {
            auto* dialog = panel.findChild<QDialog*>("buildReviewDialog");
            if (!dialog || !dialog->isVisible())
                return;
            alter.stop();
            changed = true;
            context.configuration =
                with_diff_build_command(config, "all", {"test-host", {"--write", "changed.txt"}, "."});
            ++context.generation;
            panel.set_project_context(context);
            dialog->findChild<QPushButton*>("buildApproveRun")->click();
        });
        alter.start();
        panel.review_shared("all");
        QTRY_VERIFY_WITH_TIMEOUT(changed, 15000);
        QTest::qWait(150);
        QVERIFY(peer.running());
        QVERIFY(!panel.running());
        peer.cancel();
        QTRY_VERIFY_WITH_TIMEOUT(!peer.running(), 15000);
    }
    void parent_close_during_shared_resolution_and_edit()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        auto config = with_diff_build_command({}, "all", {"tools/missing-program", {}, "."});
        QPointer<BuildPanel> panel = new BuildPanel(directory.path(), [] { return true; });
        panel->set_project_context({config, 1, {}, true});
        panel->review_shared("all");
        delete panel.data();
        QVERIFY(!panel);
        panel = new BuildPanel(directory.path(), [] { return true; });
        panel->set_project_context({config, 1, {}, true});
        QTimer::singleShot(0, this, [&] { delete panel.data(); });
        panel->edit_project();
        QVERIFY(!panel);
    }
    void other_window_output_reader_blocks_launch()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto marker = directory.filePath("shared-reader.txt");
        bool reader_idle = false;
        QObject other_window;
        output_reads().register_reader(&other_window, [&] { return reader_idle; });
        BuildPanel panel(directory.path(), [] { return true; });
        select_project_command(panel);
        panel.set_proposal(proposal(directory.path(), marker));
        QSignalSpy finished(&panel, &BuildPanel::finished);
        QVERIFY(review(panel, true));
        QVERIFY(panel.running());
        QVERIFY(output_reads().building());
        QTest::qWait(100);
        QVERIFY(!QFileInfo::exists(marker));
        reader_idle = true;
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(finished.at(0).at(0).toBool());
        QVERIFY(QFileInfo::exists(marker));
        QVERIFY(!output_reads().building());
    }
    void no_implicit_execution_and_reader_barrier()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto marker = directory.filePath("built.txt");
        bool ready = false;
        BuildPanel panel(directory.path(), [&] { return ready; });
        select_project_command(panel);
        panel.show();
        auto flood = proposal(directory.path(), marker).specification();
        flood.process.arguments.push_back("--flood");
        panel.set_proposal(build::propose_command(flood));
        QCOMPARE(panel.findChild<QPushButton*>("configureDiffBuild")->text(), QString("Configure") + QChar(0x2026));
        auto* run = panel.findChild<QPushButton*>("runDiffBuild");
        auto* status = panel.findChild<QLabel*>("diffBuildStatus");
        QVERIFY(run && status);
        QVERIFY(!run->isEnabled());
        panel.run();
        QVERIFY(!QFileInfo::exists(marker));
        QVERIFY(!panel.running());
        QVERIFY(review(panel, false));
        QVERIFY(!run->isEnabled());
        QVERIFY(!QFileInfo::exists(marker));
        QSignalSpy finished(&panel, &BuildPanel::finished);
        QVERIFY(review(panel, true));
        QVERIFY2(panel.running(), qPrintable(status->text()));
        QTest::qWait(100);
        QVERIFY(!QFileInfo::exists(marker));
        QVERIFY(status->text().contains("waiting for diff output readers"));
        ready = true;
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(finished.at(0).at(0).toBool());
        QVERIFY(QFileInfo::exists(marker));
        QVERIFY(status->text().contains("succeeded"));
        const auto output = panel.findChild<QPlainTextEdit*>("diffBuildOutput")->toPlainText();
        QVERIFY(output.contains("BUILD-END"));
        QVERIFY(output.size() <= 256 * 1024);
        QVERIFY(!panel.findChild<QPlainTextEdit*>("diffBuildOutput")->isUndoRedoEnabled());
        QVERIFY(run->isEnabled());
        const auto capture = qEnvironmentVariable("DIFFZILLA_BUILD_PANEL_CAPTURE");
        if (!capture.isEmpty())
            QVERIFY(panel.grab().save(capture));
        QVERIFY(QFile::remove(marker));
        {
            QSettings settings;
            QCOMPARE(settings.value(settings_group(directory.path()) + "/fingerprint").toByteArray(),
                     QByteArray::fromStdString(build::propose_command(flood).fingerprint()));
        }
        if (!QSysInfo::machineUniqueId().isEmpty()) {
            detail::ProcessCommand check{
                path(QCoreApplication::applicationFilePath()),
                {"--check-approval", path(directory.path()), path(local_settings_path), path(marker)}};
            const auto receipt =
                detail::run_process(check, {}, std::chrono::steady_clock::now() + std::chrono::seconds(10));
            QVERIFY2(receipt.status == detail::ProcessStatus::Completed && receipt.exit_code == 0,
                     qPrintable(QString("Approval probe exit %1. %2 %3").arg(receipt.exit_code.value_or(-1))
                                    .arg(QString::fromUtf8(receipt.message), QString::fromUtf8(receipt.stderr_text))));
        } else
            qInfo("Persistent approval check is unavailable without a machine ID; this platform uses session-only "
                  "approval.");
        BuildPanel reopened(directory.path(), [] { return true; });
        select_project_command(reopened);
        QVERIFY(reopened.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        QTest::qWait(100);
        QVERIFY(!QFileInfo::exists(marker));
        reopened.run();
        QTRY_VERIFY_WITH_TIMEOUT(!reopened.running(), 15000);
        QVERIFY(QFileInfo::exists(marker));
    }
    void enter_saves_a_proposal_without_approving_execution()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto marker = directory.filePath("must-not-run.txt");
        BuildPanel panel(directory.path(), [] { return true; });
        select_project_command(panel);
        panel.set_proposal(proposal(directory.path(), marker));
        bool edited = false;
        QTimer::singleShot(0, &panel, [&] {
            auto* dialog = panel.findChild<QDialog*>("buildReviewDialog");
            if (!dialog)
                return;
            auto* program = dialog->findChild<QLineEdit*>("buildProgram");
            if (!program) {
                dialog->reject();
                return;
            }
            edited = true;
            QTest::keyClick(program, Qt::Key_Return);
        });
        panel.configure();
        QVERIFY(edited);
        QVERIFY(!panel.running());
        QVERIFY(!panel.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        QVERIFY(!QFileInfo::exists(marker));
    }
    void changed_configuration_and_revocation_do_not_reuse_approval()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto marker = directory.filePath("built.txt");
        BuildPanel panel(directory.path(), [] { return true; });
        select_project_command(panel);
        panel.set_proposal(proposal(directory.path(), marker));
        QVERIFY(review(panel, true));
        QTRY_VERIFY_WITH_TIMEOUT(!panel.running(), 15000);
        QFile::remove(marker);
        BuildPanel peer(directory.path(), [] { return true; });
        select_project_command(peer);
        QVERIFY(peer.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        auto changed = proposal(directory.path(), marker).specification();
        changed.process.arguments.push_back("");
        panel.set_proposal(build::propose_command(changed));
        QVERIFY(!panel.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        QVERIFY(review(panel, false));
        peer.run();
        QVERIFY(!peer.running());
        QVERIFY(!QFileInfo::exists(marker));
        QVERIFY(!peer.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        QVERIFY(review(panel, true));
        QTRY_VERIFY_WITH_TIMEOUT(!panel.running(), 15000);
        QFile::remove(marker);
        panel.revoke();
        BuildPanel reopened(directory.path(), [] { return true; });
        select_project_command(reopened);
        QVERIFY(!reopened.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        reopened.run();
        QVERIFY(!QFileInfo::exists(marker));
        QTemporaryDir other;
        QVERIFY(other.isValid());
        BuildPanel foreign(other.path(), [] { return true; });
        select_project_command(foreign);
        QVERIFY_THROWS_EXCEPTION(std::invalid_argument, foreign.set_proposal(proposal(directory.path(), marker)));
    }
    void real_builds_share_gate_and_exclude_type_builds()
    {
        QTemporaryDir a, b, c;
        QVERIFY(a.isValid() && b.isValid() && c.isValid());
        const auto gate_root = path(local_settings_path + "/build-locks");
        BuildPanel first(a.path(), [] { return false; });
        select_project_command(first);
        first.set_proposal(proposal(a.path(), a.filePath("unused")));
        QVERIFY(review(first, true));
        QVERIFY(first.running());
        BuildPanel second(b.path(), [] { return false; });
        select_project_command(second);
        second.set_proposal(proposal(b.path(), b.filePath("unused")));
        QVERIFY(review(second, true));
        QVERIFY(second.running());
        QVERIFY(!build::try_acquire_build_gate(gate_root, build::BuildGateMode::TypeBuild));
        first.cancel();
        QTRY_VERIFY_WITH_TIMEOUT(!first.running(), 15000);
        QVERIFY(!build::try_acquire_build_gate(gate_root, build::BuildGateMode::TypeBuild));
        second.cancel();
        QTRY_VERIFY_WITH_TIMEOUT(!second.running(), 15000);
        auto type = build::try_acquire_build_gate(gate_root, build::BuildGateMode::TypeBuild);
        QVERIFY(type);
        const auto marker = c.filePath("built");
        BuildPanel blocked(c.path(), [] { return true; });
        select_project_command(blocked);
        blocked.set_proposal(proposal(c.path(), marker));
        QVERIFY(review(blocked, true));
        QVERIFY(!blocked.running());
        QVERIFY(!QFileInfo::exists(marker));
        QVERIFY(blocked.findChild<QLabel*>("diffBuildStatus")->text().contains("type build"));
        type.reset();
        blocked.run();
        QTRY_VERIFY_WITH_TIMEOUT(!blocked.running(), 15000);
        QVERIFY(QFileInfo::exists(marker));
        QVERIFY(build::try_acquire_build_gate(gate_root, build::BuildGateMode::TypeBuild).has_value());
    }
    void shared_build_lock_and_pending_cancel()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto marker = directory.filePath("must-not-run.txt");
        BuildPanel first(directory.path(), [] { return false; });
        select_project_command(first);
        first.set_proposal(proposal(directory.path(), marker));
        QVERIFY(review(first, true));
        QVERIFY(first.running());
        BuildPanel second(directory.path(), [] { return true; });
        select_project_command(second);
        second.run();
        QVERIFY(!second.running());
        QVERIFY(second.findChild<QLabel*>("diffBuildStatus")->text().contains("Another build"));
        QVERIFY(!QFileInfo::exists(marker));
        first.cancel();
        QTRY_VERIFY_WITH_TIMEOUT(!first.running(), 15000);
        QVERIFY(!QFileInfo::exists(marker));
        second.run();
        QTRY_VERIFY_WITH_TIMEOUT(!second.running(), 15000);
        QVERIFY(QFileInfo::exists(marker));
    }
    void revocation_cancels_a_running_child()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto marker = directory.filePath("running.txt");
        BuildPanel first(directory.path(), [] { return true; });
        select_project_command(first);
        first.set_proposal(proposal(directory.path(), marker, true));
        QVERIFY(review(first, true));
        QTRY_VERIFY_WITH_TIMEOUT(first.findChild<QPlainTextEdit*>("diffBuildOutput")->toPlainText().contains("RUNNING"),
                                 15000);
        BuildPanel peer(directory.path(), [] { return true; });
        select_project_command(peer);
        peer.revoke();
        QTRY_VERIFY_WITH_TIMEOUT(!first.running(), 15000);
        QVERIFY(first.findChild<QLabel*>("diffBuildStatus")->text().contains("cancelled"));
        BuildPanel reopened(directory.path(), [] { return true; });
        select_project_command(reopened);
        QVERIFY(!reopened.findChild<QPushButton*>("runDiffBuild")->isEnabled());
    }
    void parent_teardown_during_review_and_active_build()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto marker = directory.filePath("running.txt");
        QPointer<BuildPanel> modal = new BuildPanel(directory.path(), [] { return true; });
        modal->set_proposal(proposal(directory.path(), marker));
        QTimer::singleShot(0, [modal] { delete modal.data(); });
        modal->configure();
        QVERIFY(!modal);
        QVERIFY(!QFileInfo::exists(marker));
        auto panel = std::make_unique<BuildPanel>(directory.path(), [] { return true; });
        panel->set_proposal(proposal(directory.path(), marker, true));
        QVERIFY(review(*panel, true));
        QTRY_VERIFY_WITH_TIMEOUT(
            QFileInfo::exists(marker) &&
                panel->findChild<QPlainTextEdit*>("diffBuildOutput")->toPlainText().contains("RUNNING"),
            15000);
#ifdef _WIN32
        QFile file(marker);
        QVERIFY(file.open(QIODevice::ReadOnly));
        const auto pid = file.readAll().toUInt();
        QVERIFY(pid);
        auto handle = OpenProcess(SYNCHRONIZE, FALSE, pid);
        QVERIFY(handle);
#endif
        panel.reset();
        QVERIFY(build::try_acquire_build_gate(path(local_settings_path + "/build-locks"),
                                              build::BuildGateMode::TypeBuild)
                    .has_value());
#ifdef _WIN32
        QCOMPARE(WaitForSingleObject(handle, 0), DWORD(WAIT_OBJECT_0));
        CloseHandle(handle);
#endif
    }
    void failed_persistent_revocation_stays_revoked_in_this_app()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto marker = directory.filePath("must-not-run.txt");
        BuildPanel panel(directory.path(), [] { return false; });
        select_project_command(panel);
        panel.set_proposal(proposal(directory.path(), marker));
        QVERIFY(review(panel, true));
        panel.cancel();
        QTRY_VERIFY_WITH_TIMEOUT(!panel.running(), 15000);
        const auto blocked = directory.filePath("not-a-directory");
        QFile file(blocked);
        QVERIFY(file.open(QIODevice::WriteOnly));
        file.write("file");
        file.close();
        struct Restore {
            ~Restore() { QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, local_settings_path); }
        } restore;
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, blocked);
        panel.revoke();
        QVERIFY(panel.findChild<QLabel*>("diffBuildStatus")->text().contains("could not be updated"));
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, local_settings_path);
        BuildPanel reopened(directory.path(), [] { return true; });
        select_project_command(reopened);
        QVERIFY(!reopened.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        reopened.run();
        QVERIFY(!QFileInfo::exists(marker));
    }
    void foreign_machine_binding_is_not_approval()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto marker = directory.filePath("must-not-run.txt");
        BuildPanel panel(directory.path(), [] { return false; });
        select_project_command(panel);
        panel.set_proposal(proposal(directory.path(), marker));
        QVERIFY(review(panel, true));
        panel.cancel();
        QTRY_VERIFY_WITH_TIMEOUT(!panel.running(), 15000);
        QSettings settings;
        QString authority;
        for (const auto& key : settings.allKeys())
            if (key.startsWith("localBuild/") && key.endsWith("/proposal") &&
                settings.value(key).toByteArray().contains(directory.path().toUtf8()))
                authority = key.left(key.size() - 8) + "authority";
        QVERIFY(!authority.isEmpty());
        QVERIFY(!settings.value(authority).toByteArray().isEmpty());
        settings.setValue(authority, QByteArray("foreign-machine-profile"));
        settings.sync();
        BuildPanel reopened(directory.path(), [] { return true; });
        select_project_command(reopened);
        QVERIFY(!reopened.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        reopened.run();
        panel.run();
        QVERIFY(!panel.running());
        QVERIFY(!QFileInfo::exists(marker));
    }
    void malformed_and_digest_only_local_records_are_not_approval()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto marker = directory.filePath("built.txt");
        const auto command = proposal(directory.path(), marker);
        BuildPanel panel(directory.path(), [] { return true; });
        select_project_command(panel);
        panel.set_proposal(command);
        QVERIFY(review(panel, false));
        QSettings settings;
        const auto groups = settings.childGroups();
        QVERIFY(groups.contains("localBuild"));
        const auto keys = settings.allKeys();
        QString approved;
        for (const auto& key : keys)
            if (key.startsWith("localBuild/") && key.endsWith("/proposal") &&
                settings.value(key).toByteArray().contains(directory.path().toUtf8()))
                approved = key.left(key.size() - 8) + "approved";
        QVERIFY(!approved.isEmpty());
        settings.setValue(approved, QByteArray::fromStdString(command.fingerprint()));
        settings.sync();
        BuildPanel reopened(directory.path(), [] { return true; });
        select_project_command(reopened);
        QVERIFY(!reopened.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        reopened.run();
        QVERIFY(!QFileInfo::exists(marker));
        settings.setValue(approved.left(approved.size() - 8) + "proposal", QByteArray("not-json"));
        settings.sync();
        BuildPanel malformed(directory.path(), [] { return true; });
        select_project_command(malformed);
        QVERIFY(!malformed.findChild<QPushButton*>("runDiffBuild")->isEnabled());
        QVERIFY(malformed.findChild<QLabel*>("diffBuildStatus")->text().contains("The saved build command could not be read"));
    }
};
int main(int argc, char** argv)
{
    if (argc == 2 && std::string_view(argv[1]) == "--type-build-lock-folder") {
        const auto directory = diffzilla::detail::type_build_coordination_directory().generic_u8string();
        std::cout.write(reinterpret_cast<const char *>(directory.data()), directory.size());
        return 0;
    }
#if defined(_WIN32) && defined(_DEBUG)
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
#endif

    if (argc == 4 && std::string(argv[1]) == "--write-response") {
        const std::string ref(argv[3]);
        if (ref.empty() || ref.front() != '@')
            return 4;
        std::ifstream input(fs::path(ref.substr(1)), std::ios::binary);
        std::ofstream marker(argv[2], std::ios::binary);
        marker << input.rdbuf();
        return input.bad() || !marker ? 5 : 0;
    }
    if (argc == 3 && std::string(argv[1]) == "--write-environment") {
        std::ofstream marker(argv[2], std::ios::binary);
        const auto value = qgetenv("DIFFZILLA_GUI_FROZEN_VALUE");
        marker.write(value.constData(), value.size());
        marker.close();
        return marker ? 0 : 2;
    }
    if (argc >= 3 && std::string(argv[1]) == "--write") {
        std::ofstream marker(argv[2], std::ios::binary);
        marker << "built";
        marker.close();
        std::cout << std::string(argc == 4 && std::string(argv[3]) == "--flood" ? 5 * 1024 * 1024 : 16 * 1024, 'A')
                  << "BUILD-END" << std::flush;
        return 0;
    }
    if (argc == 3 && std::string(argv[1]) == "--hold") {
        std::ofstream marker(argv[2], std::ios::binary);
#ifdef _WIN32
        marker << GetCurrentProcessId();
#else
        marker << 1;
#endif
        marker.close();
        std::cout << "RUNNING" << std::flush;
        std::this_thread::sleep_for(std::chrono::seconds(30));
        return 0;
    }
    if (argc == 2 && std::string(argv[1]) == "--diagnostics") {
#ifdef _WIN32
        _setmode(_fileno(stdout), _O_BINARY);
        _setmode(_fileno(stderr), _O_BINARY);
#endif
        std::cout << "unit.cpp(2,3) : warning C4" << std::flush;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        std::cerr << "LINK : fatal error LNK1120: unresolved\r\n" << std::flush;
        std::cout << "244: conversion\r" << std::flush;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        std::cout << "\ncl : Command line warning D9002: ignored option\r\n";
        std::cout << "unit.cpp(3): note: see declaration" << std::flush;
        return 1;
    }
    const bool check_unit = argc == 5 && std::string(argv[1]) == "--check-unit-approval";
    const bool check_approval = check_unit || (argc == 5 && std::string(argv[1]) == "--check-approval");
    QCoreApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    QApplication app(argc, argv);
    QCoreApplication::setOrganizationName("diffzilla-tests");
    QCoreApplication::setApplicationName("gui-build");
    QStandardPaths::setTestModeEnabled(true);
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QTemporaryDir settings;
    local_settings_path = check_approval ? QString::fromLocal8Bit(argv[3]) : settings.path();
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, local_settings_path);
    if (check_approval) {
        BuildPanel panel(QString::fromLocal8Bit(argv[2]), [] { return true; });
        select_project_command(panel);
        if (check_unit) {
            panel.set_project_context(unit_context());
            panel.findChild<QComboBox *>("buildCommandScope")->setCurrentIndex(2);
        }
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (!panel.findChild<QPushButton*>("configureDiffBuild")->isEnabled() &&
               std::chrono::steady_clock::now() < until)
            QTest::qWait(10);
        return panel.findChild<QPushButton*>("runDiffBuild")->isEnabled() && !panel.running() &&
                       !QFileInfo::exists(QString::fromLocal8Bit(argv[4]))
                   ? 0
                   : 7;
    }
    GuiBuildTests tests;
    return QTest::qExec(&tests, argc, argv);
}
#include "gui_build_tests.moc"
