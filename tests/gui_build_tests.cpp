#include "diffzilla/project.hpp"
#include "gui/build_approval_settings.hpp"
#include "gui/build_compile_picker.hpp"
#include "gui/build_diagnostics.hpp"
#include "gui/build_panel.hpp"
#include "gui/build_setup_window.hpp"
#include "gui/final_outputs.hpp"
#include "gui/theme.hpp"
#include "old_build_tables.hpp"
#include "process_environment.hpp"
#include "type_build_cli.hpp"
#include "unit_command_binding.hpp"
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QContextMenuEvent>
#include <QCryptographicHash>
#include <QDialog>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QFocusEvent>
#include <QGroupBox>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLibraryInfo>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QPlainTextEdit>
#include <QPointer>
#include <QProcess>
#include <QPushButton>
#include <QRadioButton>
#include <QScopeGuard>
#include <QSettings>
#include <QSignalSpy>
#include <QSpinBox>
#include <QStandardPaths>
#include <QTabWidget>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QTest>
#include <QTimer>
#include <QToolButton>
#include <QUrl>
#include <QUuid>
#include <atomic>
#include <deque>
#include <fstream>
#include <iostream>
#include <map>
#include <thread>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#include <winioctl.h>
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
    static void coordination_root(gui::BuildPanel& panel, const QString& root) { panel.coordination_root_ = root; }
    static void source_watch_rearm(gui::BuildPanel& panel, std::function<bool()> control)
    {
        panel.source_watch_rearm_ = std::move(control);
    }
    // As if the clock had been set back since the last build.
    static void set_clock_back(gui::BuildPanel& panel, std::chrono::minutes by)
    {
        panel.build_started_ += by;
        panel.build_ended_ += by;
    }
    static void lose_notification(gui::BuildPanel& panel) { panel.source_changed({}, true); }
    static void ask(gui::BuildPanel& panel, std::function<bool(const BuildApprovalRequest&)> answer)
    {
        panel.ask_ = std::move(answer);
    }
    static void choose_directory(gui::BuildPanel& panel, const QString& folder)
    {
        panel.directory_picker_ = [folder](const QString&) { return folder; };
    }
};
} // namespace diffzilla::testing::compare
namespace
{
namespace fs = std::filesystem;
using Probe = testing::compare::WorkerProbe;
QString local_settings_path;
fs::path path(const QString& value)
{
#ifdef _WIN32
    return fs::path(value.toStdWString());
#else
    return fs::path(value.toStdString());
#endif
}
QString native(const QString& value) { return QDir::toNativeSeparators(value); }
std::string bytes(const QString& value) { return value.toUtf8().toStdString(); }
// A line that runs this test program in one of its helper modes.
std::string app_line(const QString& arguments)
{
    return bytes("\"" + native(QCoreApplication::applicationFilePath()) + "\" " + arguments);
}
DiffConfiguration settings(const std::string& shared, const std::string& local = {})
{
    return parse_diff_configuration({{"diff.toml", "schema_version=1\n" + shared}}, local);
}
std::string toml(const std::string& value) { return testing::old_build_toml_string(value); }
build::SharedBuildUnit object_u() { return {"u", "u.obj", "u.cpp", "Unit U"}; }
bool approved(const QString& root, const std::string& text, const std::string& run_in = {})
{
    SettingsApprovalStore store;
    return build_approvals(store, root).approved(text, run_in);
}
void approve(const QString& root, const std::string& slot, const std::string& text, const std::string& run_in = {})
{
    SettingsApprovalStore store;
    auto approvals = build_approvals(store, root);
    approvals.approve(slot, text, run_in);
    store.sync();
}
QString read_file(const QString& name)
{
    QFile file(name);
    if (!file.open(QIODevice::ReadOnly))
        return {};
    return QString::fromUtf8(file.readAll());
}
// A Build panel with a project the test plays the session for: applied settings come back as the next
// generation, as Session does it, and each approval question is recorded and answered from a list.
struct Workspace {
    QTemporaryDir directory;
    QString root;
    std::unique_ptr<BuildPanel> panel;
    BuildProjectContext context;
    std::vector<BuildApprovalRequest> asked;
    std::deque<bool> answers;
    std::vector<BuildSetupObject> objects;
    explicit Workspace(DiffConfiguration configuration, std::optional<build::SharedBuildUnit> unit = object_u(),
                     std::function<bool()> ready = [] { return true; }, QString at = {})
    {
        root = at.isEmpty() ? directory.path() : at;
        panel = std::make_unique<BuildPanel>(root, std::move(ready));
        Probe::coordination_root(*panel, local_settings_path);
        Probe::ask(*panel, [this](const BuildApprovalRequest& request) {
            asked.push_back(request);
            if (answers.empty())
                return false;
            const auto answer = answers.front();
            answers.pop_front();
            return answer;
        });
        panel->set_object_list([this] { return objects; });
        context.configuration = std::move(configuration);
        context.generation = 1;
        context.unit = std::move(unit);
        context.editable = true;
        panel->set_project_context(context);
        QObject::connect(panel.get(), &BuildPanel::projectConfigurationChanged, panel.get(),
                         [this](DiffConfiguration next, std::uint64_t generation) {
                             if (generation != context.generation)
                                 return;
                             context.configuration = std::move(next);
                             ++context.generation;
                             QTimer::singleShot(0, panel.get(), [this] { panel->set_project_context(context); });
                         });
    }
    QString file(const QString& name) const { return QDir(root).filePath(name); }
    void set(DiffConfiguration configuration)
    {
        context.configuration = std::move(configuration);
        ++context.generation;
        panel->set_project_context(context);
    }
    template <class T> T* find(const char* name) const { return panel->findChild<T*>(name); }
    QString status() const { return panel->status_text(); }
    // Builds and waits for the end. False when nothing started.
    bool run_build(diffzilla::build::BuildAction action = diffzilla::build::BuildAction::OpenObject, bool* success = nullptr)
    {
        QSignalSpy finished(panel.get(), &BuildPanel::finished);
        panel->build(action);
        if (!QTest::qWaitFor([&] { return !finished.isEmpty(); }, 20000))
            return false;
        if (success)
            *success = finished.first().first().toBool();
        return true;
    }
    // Asks to build and checks that nothing started.
    bool nothing_runs(diffzilla::build::BuildAction action = diffzilla::build::BuildAction::OpenObject)
    {
        QSignalSpy finished(panel.get(), &BuildPanel::finished);
        panel->build(action);
        QTest::qWait(50);
        return finished.isEmpty() && !panel->running();
    }
};
BuildSetupInputs window_inputs(const QString& root, DiffConfiguration configuration,
                               std::optional<build::SharedBuildUnit> open = object_u())
{
    BuildSetupInputs inputs;
    inputs.root = root;
    inputs.configuration = std::move(configuration);
    inputs.generation = 7;
    inputs.open_object = std::move(open);
    inputs.objects = [] {
        return std::vector<BuildSetupObject>{{object_u(), "u.obj"}, {{"v", "v.obj", "v.cpp", "Unit V"}, "v.obj"}};
    };
    return inputs;
}
// No disk or PATH: the preview reads only what the test says exists.
build::BuildFileSystem quiet_files(const QString& root)
{
    build::BuildFileSystem files;
    const auto folder = path(root);
    files.is_file = [](const fs::path&) { return false; };
    files.is_directory = [folder](const fs::path& value) {
        std::error_code error;
        return fs::equivalent(value, folder, error) || fs::is_directory(value, error);
    };
    files.variable = [](std::string_view) -> std::optional<std::string> { return std::nullopt; };
    files.remote_drive = [](const fs::path&) { return false; };
    return files;
}
struct Saved {
    std::optional<DiffConfiguration> configuration;
    std::uint64_t generation = 0;
    bool build = false;
};
std::shared_ptr<Saved> watch_saves(BuildSetupWindow& window)
{
    auto saved = std::make_shared<Saved>();
    QObject::connect(&window, &BuildSetupWindow::saved, &window,
                     [saved](DiffConfiguration configuration, std::uint64_t generation, bool build) {
                         saved->configuration = std::move(configuration);
                         saved->generation = generation;
                         saved->build = build;
                     });
    return saved;
}
template <class T> T* child(QWidget& parent, const QString& name)
{
    auto* found = parent.findChild<T*>(name);
    if (!found)
        throw std::runtime_error("Missing control " + name.toStdString());
    return found;
}
// The earlier panel's records, as it wrote them in gui.ini.
void write_earlier_record(const QString& at, const QString& root, const build::CommandProposal& proposal)
{
    const auto& command = proposal.specification().process;
    QJsonObject row;
    const bool frozen = command.environment.snapshot != nullptr;
    row["version"] = frozen ? 4 : 1;
    row["root"] = root;
    row["program"] = QString::fromStdWString(command.executable.native());
    row["cwd"] = QString::fromStdWString(command.working_directory->native());
    QJsonArray arguments;
    for (const auto& argument : command.arguments)
        arguments.append(QString::fromStdWString(argument.native()));
    row["arguments"] = arguments;
    row["inherit"] = command.environment.inherit;
    QJsonArray variables;
    for (const auto& variable : command.environment.variables)
        variables.append(QJsonArray{QString::fromStdWString(variable.name),
                                    variable.value ? QJsonValue(QString::fromStdWString(*variable.value)) : QJsonValue()});
    row["variables"] = variables;
    row["stdout_limit"] = static_cast<double>(command.stdout_limit);
    row["stderr_limit"] = static_cast<double>(command.stderr_limit);
    row["tail"] = command.output_policy == detail::ProcessOutputPolicy::RetainTail;
    if (frozen) {
        const auto& encoded = command.environment.snapshot->encoded();
        row["environment_snapshot"] =
            QString::fromLatin1(QByteArray(encoded.data(), static_cast<qsizetype>(encoded.size())).toBase64());
    }
    QSettings settings;
    settings.setValue(at + "/proposal", QJsonDocument(row).toJson(QJsonDocument::Compact));
    settings.sync();
}
build::CommandProposal earlier_proposal(const QString& root, std::vector<fs::path> arguments, bool frozen)
{
    build::CommandSpecification specification;
    specification.project_root = path(root);
    specification.process.executable = path(QCoreApplication::applicationFilePath());
    specification.process.working_directory = path(root);
    specification.process.arguments = std::move(arguments);
    if (frozen) {
        detail::ProcessEnvironment policy;
        policy.inherit = false;
        policy.variables.push_back({path("PATH").native(), path(QLibraryInfo::path(QLibraryInfo::BinariesPath)).native()});
        for (const auto* name : {"SystemRoot", "TEMP", "TMP"})
            if (const auto value = qEnvironmentVariable(name); !value.isEmpty())
                policy.variables.push_back({path(name).native(), path(value).native()});
        detail::ProcessEnvironment captured;
        if (const auto failure = detail::freeze_process_environment(policy, captured))
            throw std::runtime_error(failure->message);
        specification.process.environment = std::move(captured);
    }
    return build::propose_command(std::move(specification));
}
// The earlier panel's Command line approval for the text and Run in.
void write_earlier_line_approval(const QString& root, const std::string& text, const std::string& run_in)
{
    QSettings settings;
    const auto group = earlier_build_group(root);
    const auto key = build::simple_command_proposal(text, run_in, path(root)).configuration_key();
    settings.setValue(group + "/simple/approved", QByteArray::fromStdString(key));
    settings.setValue(group + "/simple/revoked", QByteArray("false"));
    settings.setValue(group + "/simple/authority", build_approval_authority());
    settings.sync();
}
} // namespace
// A project whose build copies u.cpp and then the headers to built.txt after `before`, and waits `after` seconds.
struct CopyBuild {
    QTemporaryDir directory;
    std::unique_ptr<Workspace> project;
    std::unique_ptr<QSignalSpy> finished;
    // Connections of a test end with it.
    QObject receiver;
    CopyBuild(int before, int after, const std::string& headers = {}, const std::map<QString, QByteArray>& files = {})
    {
        write("u.cpp", "#include \"gen.h\"\n");
        write("gen.h", "int one;\n");
        for (const auto& [name, text] : files)
            write(name, text);
        const auto wait = [](int seconds) { return seconds ? "ping -n " + std::to_string(seconds + 1) + " 127.0.0.1 >nul& " : std::string{}; };
        const std::string line = wait(before) + "copy /y /b u.cpp" + headers + " built.txt >nul 2>nul& " + wait(after) + "exit 0";
        project = std::make_unique<Workspace>(settings("[build]\nobject_command=" + toml(line) + "\n[units.u]\nsource_path='u.cpp'\n"),
                                              object_u(), [] { return true; }, directory.path());
        approve(project->root, "object_command", line);
        set_waits(*project->panel, 1000, 1000);
        project->find<QCheckBox>("buildOnSourceChange")->setChecked(true);
        finished = std::make_unique<QSignalSpy>(project->panel.get(), &BuildPanel::finished);
    }
    // How long an automatic build waits after files changed during several builds in a row.
    static void set_waits(BuildPanel& panel, int first, int longest)
    {
        panel.setProperty("sourceBuildFirstWait", first);
        panel.setProperty("sourceBuildLongestWait", longest);
    }
    void write(const QString& name, const QByteArray& text)
    {
        QFile file(directory.filePath(name));
        QDir().mkpath(QFileInfo(file).path());
        if (!QTest::qWaitFor([&] { return file.open(QIODevice::WriteOnly | QIODevice::Truncate); }, 5000))
            qFatal("The source could not be written");
        file.write(text);
    }
    void edit(int n) { write("u.cpp", "#include \"gen.h\"\nint edit_" + QByteArray::number(n) + ";\n"); }
    QString built() const { return read_file(directory.filePath("built.txt")); }
    bool built(const QString& text, int builds) const
    {
        return finished->count() >= builds && !project->panel->running() && built().contains(text);
    }
    bool watching() const { return project->panel->watching_sources(); }
};
class GuiBuildTests : public QObject
{
    Q_OBJECT
  private slots:
    // --- The panel with no command ---
    void the_setup_strip_saves_approves_and_builds_the_open_object()
    {
        // DIFFZILLA_BUILD_SETUP_PROJECT runs this check in a named folder, such as a scratch project.
        const auto at = qEnvironmentVariable("DIFFZILLA_BUILD_SETUP_PROJECT");
        Workspace project(settings(""), object_u(), [] { return true; }, at);
        project.panel->show();
        auto* strip = project.find<QWidget>("diffBuildSetupStrip");
        auto* line = project.find<QLabel>("diffBuildLine");
        QVERIFY(strip->isVisible() && !line->isVisible());
        QCOMPARE(project.find<QPushButton>("runDiffBuild")->text(), QString("Build u.obj"));
        auto* command = project.find<QLineEdit>("diffBuildSetupCommand");
        QTest::keyClicks(command, "echo {object_id}> out.txt");
        QCOMPARE(project.find<QLabel>("diffBuildSetupPreview")->text(), QString("Runs for u.obj: echo u> out.txt"));
        QVERIFY(project.find<QRadioButton>("diffBuildSetupThisMachine")->isChecked());
        QFile::remove(project.file("out.txt"));
        QVERIFY(project.run_build());
        QVERIFY2(project.asked.empty(), "A typed command asked for approval");
        QCOMPARE(read_file(project.file("out.txt")).trimmed(), QString("u"));
        const auto& saved = project.context.configuration;
        QCOMPARE(saved.object_command(), std::string("echo {object_id}> out.txt"));
        QCOMPARE(saved.origin("build.object_command"), DiffSettingsFile::ThisMachine);
        QVERIFY(saved.files().at("diff.toml").find("object_command") == std::string::npos);
        QVERIFY(approved(project.root, saved.object_command()));
        QTRY_VERIFY(!strip->isVisible() && line->isVisible());
        QVERIFY2(line->text().startsWith("echo u> out.txt\nin "), qPrintable(line->text()));
        QVERIFY(project.find<QPlainTextEdit>("diffBuildOutput")->toPlainText().startsWith("> echo u> out.txt"));
        // The second build does not ask either.
        QFile::remove(project.file("out.txt"));
        bool success = false;
        QVERIFY(project.run_build(build::BuildAction::OpenObject, &success));
        QVERIFY(success && project.asked.empty());
        QCOMPARE(read_file(project.file("out.txt")).trimmed(), QString("u"));
        // The approval is in gui.ini, under this project's group, with the text it covers.
        QSettings ini;
        SettingsApprovalStore store;
        const auto group = QString::fromStdString(build_approvals(store, project.root).group());
        ini.beginGroup(group + "/approved");
        const auto keys = ini.childKeys();
        QCOMPARE(keys.size(), 1);
        const auto record = ini.value(keys.front()).toByteArray();
        QVERIFY2(record.contains("echo {object_id}> out.txt"), record.constData());
        ini.endGroup();
        if (!at.isEmpty())
            qInfo().noquote() << "gui.ini:" << ini.fileName() << "\nkey:" << group + "/approved/" + keys.front()
                              << "\nrecord:" << record << "\nout.txt:" << read_file(project.file("out.txt"));
    }
    void the_setup_strip_refuses_a_bad_command_in_place()
    {
        Workspace project(settings(""));
        project.panel->show();
        auto* command = project.find<QLineEdit>("diffBuildSetupCommand");
        auto* problem = project.find<QLabel>("diffBuildSetupProblem");
        QSignalSpy changed(project.panel.get(), &BuildPanel::projectConfigurationChanged);
        for (const auto& [text, reason] : {std::pair{"echo {nope}", "unknown placeholder {nope}"},
                                           std::pair{"echo {object_id", "without a closing }"},
                                           std::pair{"echo }", "without an opening {"}}) {
            command->setText(text);
            QVERIFY(command->property("invalidInput").toBool());
            QVERIFY2(problem->isVisible() && problem->text().contains(reason), qPrintable(problem->text()));
            project.panel->run();
            QVERIFY(changed.isEmpty() && !project.panel->running());
            QVERIFY2(project.status().contains(reason), qPrintable(project.status()));
        }
        command->setText("echo fine");
        QVERIFY(!command->property("invalidInput").toBool() && !problem->isVisible());
        auto* run_in = project.find<QLineEdit>("diffBuildSetupRunIn");
        run_in->setText("?:/missing<path>");
        QVERIFY(run_in->property("invalidInput").toBool());
        QVERIFY(problem->text().contains("cannot contain"));
        Probe::choose_directory(*project.panel, project.file("work"));
        QVERIFY(QDir(project.root).mkpath("work"));
        project.find<QPushButton>("diffBuildSetupRunInChoose")->click();
        QCOMPARE(run_in->text(), QString("work"));
        QVERIFY(!run_in->property("invalidInput").toBool());
    }
    void build_with_no_command_and_an_earlier_one_opens_the_setup_window()
    {
        Workspace plain(settings(""));
        QSignalSpy shown(plain.panel.get(), &BuildPanel::showRequested);
        plain.panel->run();
        QCOMPARE(shown.count(), 1);
        QVERIFY(!plain.panel->setup_window());
        QVERIFY(plain.status().startsWith("No build command yet."));
        Workspace old(testing::with_old_build_table(settings(""), "unit", {"tool", {"/c", "{source}"}, "."}));
        old.panel->run();
        QPointer<BuildSetupWindow> window = old.panel->setup_window();
        QVERIFY(window && window->isVisible());
        QVERIFY(window->findChild<QGroupBox*>("buildSetupEarlier"));
        window->close();
    }

    // --- Approval ---
    void a_command_from_a_file_asks_once_and_cancel_runs_nothing()
    {
        Workspace project(settings("[build]\nobject_command='echo {object_id}> out.txt'\n"));
        QFile::remove(project.file("out.txt"));
        QVERIFY(project.nothing_runs());
        QCOMPARE(project.asked.size(), std::size_t(1));
        const auto& request = project.asked.front();
        QCOMPARE(request.slot, build::BuildCommandSlot::OneObject);
        QCOMPARE(request.source, build::BuildCommandSource::Shared);
        QCOMPARE(request.text, QString("echo {object_id}> out.txt"));
        QCOMPARE(request.line, QString("echo u> out.txt"));
        QCOMPARE(request.object_label, QString("u.obj"));
        QVERIFY(request.run_in.isEmpty() && !request.earlier);
        QCOMPARE(QDir(request.resolved_run_in), QDir(project.root));
        QVERIFY(!QFileInfo::exists(project.file("out.txt")));
        QVERIFY(project.status().startsWith("Nothing ran."));
        QVERIFY(!approved(project.root, "echo {object_id}> out.txt"));
        project.answers = {true};
        bool success = false;
        QVERIFY(project.run_build(build::BuildAction::OpenObject, &success));
        QVERIFY(success && project.asked.size() == 2);
        QCOMPARE(read_file(project.file("out.txt")).trimmed(), QString("u"));
        // Another object uses the same approval.
        project.context.unit = build::SharedBuildUnit{"w", "w.obj", {}, {}};
        project.panel->set_project_context(project.context);
        QVERIFY(project.run_build());
        QCOMPARE(project.asked.size(), std::size_t(2));
        QCOMPARE(read_file(project.file("out.txt")).trimmed(), QString("w"));
    }
    void changed_text_asks_again_and_shows_the_earlier_text()
    {
        Workspace project(settings("[build]\nobject_command='echo one'\n"));
        approve(project.root, "object_command", "echo one");
        QVERIFY(project.run_build());
        QVERIFY(project.asked.empty());
        project.set(settings("[build]\nobject_command='echo two'\n"));
        QVERIFY(project.nothing_runs());
        QCOMPARE(project.asked.size(), std::size_t(1));
        QCOMPARE(project.asked.front().text, QString("echo two"));
        QCOMPARE(project.asked.front().earlier, std::optional<QString>("echo one"));
        // A different Run in is a different approval too.
        project.set(settings("[build]\nobject_command='echo one'\nrun_in='sub'\n"));
        QVERIFY(QDir(project.root).mkpath("sub"));
        QVERIFY(project.nothing_runs());
        QCOMPARE(project.asked.size(), std::size_t(2));
        QCOMPARE(project.asked.back().run_in, QString("sub"));
    }
    void each_command_asks_at_its_own_first_use()
    {
        Workspace project(settings("[build]\nobject_command='echo one'\ncommand='echo all'\n[units.u]\nbuild_command='echo only'\n"));
        project.answers = {true, true, true};
        QVERIFY(project.run_build());
        QCOMPARE(project.asked.size(), std::size_t(1));
        QCOMPARE(project.asked.back().slot, build::BuildCommandSlot::ObjectOnly);
        QVERIFY(project.run_build(build::BuildAction::Everything));
        QCOMPARE(project.asked.size(), std::size_t(2));
        QCOMPARE(project.asked.back().slot, build::BuildCommandSlot::Everything);
        QVERIFY(project.asked.back().object_label.isEmpty());
        // Another object uses Build one object, which nothing approved yet.
        project.context.unit = build::SharedBuildUnit{"v", "v.obj", {}, {}};
        project.panel->set_project_context(project.context);
        QVERIFY(project.run_build());
        QCOMPARE(project.asked.size(), std::size_t(3));
        QCOMPARE(project.asked.back().slot, build::BuildCommandSlot::OneObject);
        QVERIFY(project.run_build() && project.run_build(build::BuildAction::Everything));
        QCOMPARE(project.asked.size(), std::size_t(3));
    }
    void the_approval_popup_has_run_and_cancel_and_enter_cancels()
    {
        QWidget parent;
        BuildApprovalRequest request;
        request.slot = build::BuildCommandSlot::OneObject;
        request.text = "nmake {object_rel}";
        request.line = "nmake code\\u.obj";
        request.object_label = "u.obj";
        request.resolved_run_in = "C:\\project";
        const auto answer = [&](const std::function<void(QDialog&)>& act) {
            bool seen = false;
            QTimer::singleShot(0, &parent, [&] {
                auto* dialog = parent.findChild<QDialog*>("buildApprovalDialog");
                if (!dialog)
                    return;
                seen = true;
                act(*dialog);
            });
            const auto result = ask_build_approval(&parent, request);
            return seen ? std::optional(result) : std::nullopt;
        };
        QCOMPARE(answer([](QDialog& dialog) {
                     QCOMPARE(dialog.windowTitle(), QString("Run this build command from the project?"));
                     QVERIFY(child<QLabel>(dialog, "buildApprovalSource")->text().contains("shared project settings (diff.toml)"));
                     QCOMPARE(child<QLabel>(dialog, "buildApprovalCommand")->text(), QString("nmake {object_rel}"));
                     QCOMPARE(child<QLabel>(dialog, "buildApprovalLine")->text(), QString("nmake code\\u.obj"));
                     QVERIFY(child<QLabel>(dialog, "buildApprovalRunIn")->text().contains("C:\\project"));
                     QVERIFY(!dialog.findChild<QLabel*>("buildApprovalEarlier"));
                     auto* cancel = child<QPushButton>(dialog, "buildApprovalCancel");
                     QVERIFY(cancel->isDefault() && !child<QPushButton>(dialog, "buildApprovalRun")->isDefault());
                     QCOMPARE(dialog.findChildren<QPushButton*>().size(), qsizetype(2));
                     QTest::keyClick(&dialog, Qt::Key_Return);
                 }),
                 std::optional(false));
        QCOMPARE(answer([](QDialog& dialog) {
                     auto* run = child<QPushButton>(dialog, "buildApprovalRun");
                     run->setFocus();
                     QTest::keyClick(run, Qt::Key_Enter);
                 }),
                 std::optional(false));
        QCOMPARE(answer([](QDialog& dialog) { child<QPushButton>(dialog, "buildApprovalRun")->click(); }), std::optional(true));
        request.earlier = "nmake {object}";
        request.source = build::BuildCommandSource::ThisMachine;
        QCOMPARE(answer([](QDialog& dialog) {
                     QCOMPARE(dialog.windowTitle(), QString("Run the changed build command?"));
                     QVERIFY(child<QLabel>(dialog, "buildApprovalSource")->text().contains("(.local/diff.toml) changed"));
                     QCOMPARE(child<QLabel>(dialog, "buildApprovalEarlier")->text(), QString("nmake {object}"));
                     child<QPushButton>(dialog, "buildApprovalCancel")->click();
                 }),
                 std::optional(false));
    }
    void an_earlier_command_line_approval_counts_for_the_new_model()
    {
        QTemporaryDir directory;
        write_earlier_line_approval(directory.path(), "echo carried", ".");
        SettingsApprovalStore store;
        auto approvals = build_approvals(store, directory.path());
        QVERIFY(approvals.approved("echo carried", "."));
        QVERIFY(!approvals.approved("echo carried", "other"));
        QVERIFY(!approvals.approved("echo other", "."));
        QVERIFY(!build_approvals(store, directory.path() + "/sub").approved("echo carried", "."));
        // The panel builds it without asking.
        Workspace project(settings("[build]\nobject_command='echo carried'\nrun_in='.'\n"), object_u(), [] { return true; },
                        directory.path());
        QVERIFY(project.run_build());
        QVERIFY(project.asked.empty());
        forget_build_approvals(directory.path());
        QVERIFY(!build_approvals(store, directory.path()).approved("echo carried", "."));
        QVERIFY(project.nothing_runs());
        QCOMPARE(project.asked.size(), std::size_t(1));
    }
    void approve_all_lists_each_file_command_and_approves_them_together()
    {
        QTemporaryDir directory;
        const auto configuration =
            settings("[build]\nobject_command='nmake {object_rel}'\ncommand='nmake all'\n[units.u]\nbuild_command='nmake special'\n");
        approve(directory.path(), "command", "nmake all");
        BuildSetupWindow window(window_inputs(directory.path(), configuration));
        auto* approve_all = child<QPushButton>(window, "buildSetupApproveAll");
        QVERIFY(approve_all->isEnabled());
        QStringList listed;
        bool seen = false;
        QTimer::singleShot(0, &window, [&] {
            auto* dialog = window.findChild<QDialog*>("buildApproveAllDialog");
            if (!dialog)
                return;
            seen = true;
            for (auto* label : dialog->findChildren<QLabel*>("buildApproveAllCommand"))
                listed << label->text();
            QVERIFY(child<QPushButton>(*dialog, "buildApproveAllCancel")->isDefault());
            child<QPushButton>(*dialog, "buildApproveAllConfirm")->click();
        });
        approve_all->click();
        QVERIFY(seen);
        listed.sort();
        QCOMPARE(listed, (QStringList{"nmake special", "nmake {object_rel}"}));
        QVERIFY(approved(directory.path(), "nmake {object_rel}") && approved(directory.path(), "nmake special"));
        QVERIFY(!approve_all->isEnabled());
        QCOMPARE(child<QLabel>(window, "buildSetupApprovalMessage")->text(), QString("Approved 2 commands on this machine."));
    }
    void forget_approvals_asks_again_and_stops_running_builds()
    {
        Workspace project(settings("[build]\nobject_command=" + toml(app_line("--hold " + native(QDir::temp().filePath("unused-hold")))) +
                                 "\n"));
        project.answers = {true};
        QSignalSpy finished(project.panel.get(), &BuildPanel::finished);
        project.panel->run();
        QTRY_VERIFY_WITH_TIMEOUT(project.find<QPlainTextEdit>("diffBuildOutput")->toPlainText().contains("RUNNING"), 15000);
        BuildSetupWindow window(window_inputs(project.root, project.context.configuration));
        child<QPushButton>(window, "buildSetupForget")->click();
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(!finished.first().first().toBool());
        QVERIFY2(project.status().contains("cancelled"), qPrintable(project.status()));
        QVERIFY(child<QLabel>(window, "buildSetupApprovalMessage")->text().startsWith("Approvals forgotten"));
        QVERIFY(!approved(project.root, project.context.configuration.object_command()));
        QVERIFY(project.nothing_runs());
        QCOMPARE(project.asked.size(), std::size_t(2));
    }

    // --- The setup window ---
    void the_setup_window_refuses_each_bad_field_in_place()
    {
        QTemporaryDir directory;
        BuildSetupWindow window(window_inputs(directory.path(), settings("")));
        window.set_file_system(quiet_files(directory.path()));
        auto* one = child<QLineEdit>(window, "buildSetupObjectCommand");
        auto* problem = child<QLabel>(window, "buildSetupObjectProblem");
        auto* save = child<QPushButton>(window, "buildSetupSave");
        QVERIFY(save->isEnabled() && save->toolTip().isEmpty());
        for (const auto& [text, reason] : {std::pair{"echo {", "without a closing }"},
                                           std::pair{"echo }", "without an opening {"},
                                           std::pair{"echo {nope}", "unknown placeholder {nope}"},
                                           std::pair{"echo\tbad", "position"}}) {
            one->setText(text);
            QVERIFY(one->property("invalidInput").toBool());
            QVERIFY2(problem->text().contains(reason), qPrintable(problem->text()));
            QVERIFY(!save->isEnabled() && save->toolTip().startsWith("Fix the field marked in red first:"));
            QVERIFY(!child<QPushButton>(window, "buildSetupSaveAndBuild")->isEnabled());
        }
        one->setText("echo {object_id}");
        QVERIFY(!one->property("invalidInput").toBool() && save->isEnabled());
        QCOMPARE(child<QLabel>(window, "buildSetupObjectPreview")->text(), QString("Runs: echo u"));
        QCOMPARE(child<QLabel>(window, "buildSetupObjectProgram")->text(), QString("echo is a cmd.exe command."));
        auto* run_in = child<QLineEdit>(window, "buildSetupRunIn");
        run_in->setText("?:/missing<path>");
        QVERIFY(run_in->property("invalidInput").toBool() && !save->isEnabled());
        QVERIFY(child<QLabel>(window, "buildSetupRunInResolved")->text().contains("cannot contain"));
        run_in->setText("not-here");
        QVERIFY(child<QLabel>(window, "buildSetupRunInResolved")->text().startsWith("Folder not found"));
        QVERIFY(!save->isEnabled());
        run_in->clear();
        QVERIFY(save->isEnabled());
        QVERIFY(child<QLabel>(window, "buildSetupRunInResolved")->text().startsWith("From the project folder:"));
        // An environment that derives the toolchain needs its install root.
        child<QRadioButton>(window, "buildSetupDerive")->click();
        auto* install_root = child<QLineEdit>(window, "buildSetupToolchainRoot");
        QVERIFY(install_root->property("invalidInput").toBool() && !save->isEnabled());
        // The example follows the compiler.
        QVERIFY(install_root->placeholderText().contains("Visual Studio"));
        auto* toolchain = child<QComboBox>(window, "buildSetupToolchain");
        toolchain->setCurrentIndex(toolchain->findData("watcom10.6"));
        QVERIFY(install_root->placeholderText().contains("WATCOM"));
        install_root->setText("C:/Old tools/WATCOM");
        QVERIFY(install_root->property("invalidInput").toBool() && !save->isEnabled());
        toolchain->setCurrentIndex(toolchain->findData("msvc6"));
        QVERIFY(save->isEnabled());
        child<QRadioButton>(window, "buildSetupInherit")->click();
        QVERIFY(save->isEnabled());
    }
    void the_setup_window_previews_and_inserts_placeholders()
    {
        QTemporaryDir directory;
        auto inputs = window_inputs(directory.path(), settings("rebuilt_root='objects'\n"));
        BuildSetupWindow window(std::move(inputs));
        window.set_file_system(quiet_files(directory.path()));
        auto* one = child<QLineEdit>(window, "buildSetupObjectCommand");
        one->setText("nmake ");
        child<QPushButton>(window, "buildSetupPlaceholder_object_rel")->click();
        QCOMPARE(one->text(), QString("nmake {object_rel}"));
        QCOMPARE(child<QLabel>(window, "buildSetupObjectPreview")->text(), QString("Runs: nmake u.obj"));
        QVERIFY(child<QLabel>(window, "buildSetupObjectProgram")->text().contains("was not found"));
        // Preview for another object.
        auto* preview_for = child<QComboBox>(window, "buildSetupPreviewFor");
        QCOMPARE(preview_for->itemText(0), QString("u.obj (open)"));
        preview_for->setCurrentIndex(preview_for->findText("v.obj"));
        QCOMPARE(child<QLabel>(window, "buildSetupObjectPreview")->text(), QString("Runs: nmake v.obj"));
        // Build everything has no object when Build one object is set.
        auto* all = child<QLineEdit>(window, "buildSetupEverythingCommand");
        all->setText("nmake {object_rel}");
        QVERIFY(child<QLabel>(window, "buildSetupEverythingProblem")->text().contains("no object"));
        all->clear();
        QFocusEvent focus(QEvent::FocusIn, Qt::MouseFocusReason);
        QApplication::sendEvent(all, &focus);
        child<QPushButton>(window, "buildSetupPlaceholder_object_id")->click();
        QCOMPARE(all->text(), QString("{object_id}"));
        QCOMPARE(one->text(), QString("nmake {object_rel}"));
    }
    void the_setup_window_saves_in_either_file_and_approves_what_was_typed()
    {
        QTemporaryDir directory;
        const auto before = settings("source_folder='src'\n");
        {
            BuildSetupWindow window(window_inputs(directory.path(), before));
            const auto saved = watch_saves(window);
            QVERIFY(child<QRadioButton>(window, "buildSetupSaveThisMachine")->isChecked());
            QVERIFY(!child<QLabel>(window, "buildSetupSaveNote")->isVisibleTo(&window));
            child<QLineEdit>(window, "buildSetupObjectCommand")->setText("nmake {object_rel}");
            child<QPushButton>(window, "buildSetupSave")->click();
            QVERIFY(saved->configuration && !saved->build);
            QCOMPARE(saved->generation, std::uint64_t(7));
            QCOMPARE(saved->configuration->origin("build.object_command"), DiffSettingsFile::ThisMachine);
            QCOMPARE(saved->configuration->files(), before.files());
            QVERIFY(approved(directory.path(), "nmake {object_rel}"));
            QVERIFY(!saved->configuration->build_timeout_minutes());
        }
        {
            BuildSetupWindow window(window_inputs(directory.path(), before));
            const auto saved = watch_saves(window);
            child<QRadioButton>(window, "buildSetupSaveShared")->click();
            auto* note = child<QLabel>(window, "buildSetupSaveNote");
            QVERIFY(note->isVisibleTo(&window) && !note->text().contains("Other people may not have this path."));
            child<QLineEdit>(window, "buildSetupRunIn")->setText(QDir::fromNativeSeparators(directory.path()));
            QVERIFY(note->text().contains("Other people may not have this path."));
            child<QLineEdit>(window, "buildSetupRunIn")->clear();
            child<QLineEdit>(window, "buildSetupEverythingCommand")->setText("nmake all");
            child<QPushButton>(window, "buildSetupSaveAndBuild")->click();
            QVERIFY(saved->configuration && saved->build);
            QCOMPARE(saved->configuration->origin("build.command"), DiffSettingsFile::Shared);
            QVERIFY(saved->configuration->files().at("diff.toml").find("nmake all") != std::string::npos);
            QVERIFY(approved(directory.path(), "nmake all"));
        }
        // A command the window found in a file is not approved by saving something else.
        {
            const auto shared = settings("[build]\nobject_command='nmake shared'\n");
            BuildSetupWindow window(window_inputs(directory.path(), shared));
            const auto saved = watch_saves(window);
            QVERIFY(child<QRadioButton>(window, "buildSetupSaveShared")->isChecked());
            child<QSpinBox>(window, "buildSetupTimeout")->setValue(45);
            child<QPushButton>(window, "buildSetupSave")->click();
            QVERIFY(saved->configuration);
            QCOMPARE(saved->configuration->build_timeout_minutes(), std::optional(45));
            QCOMPARE(build::build_timeout(*saved->configuration), std::chrono::minutes(45));
            QVERIFY(!approved(directory.path(), "nmake shared"));
        }
    }
    void the_timeout_is_saved_and_used()
    {
        Workspace project(settings("[build]\nobject_command='echo timed'\ntimeout_minutes=3\n"));
        approve(project.root, "object_command", "echo timed");
        auto* window = (project.panel->open_setup(), project.panel->setup_window());
        QVERIFY(window);
        QCOMPARE(child<QSpinBox>(*window, "buildSetupTimeout")->value(), 3);
        child<QSpinBox>(*window, "buildSetupTimeout")->setValue(12);
        child<QPushButton>(*window, "buildSetupSave")->click();
        QTRY_COMPARE(project.context.configuration.build_timeout_minutes(), std::optional(12));
        QVERIFY(project.run_build());
        QVERIFY(project.asked.empty());
    }
    void save_and_build_builds_once_the_project_has_the_settings()
    {
        Workspace project(settings(""));
        project.panel->open_setup();
        auto* window = project.panel->setup_window();
        QVERIFY(window);
        QVERIFY(child<QPushButton>(*window, "buildSetupSaveAndBuild")->isVisible());
        child<QLineEdit>(*window, "buildSetupObjectCommand")->setText("echo {object_name}> named.txt");
        QSignalSpy finished(project.panel.get(), &BuildPanel::finished);
        child<QPushButton>(*window, "buildSetupSaveAndBuild")->click();
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(finished.first().first().toBool() && project.asked.empty());
        QCOMPARE(read_file(project.file("named.txt")).trimmed(), QString("\"Unit U\""));
    }

    // --- Migration ---
    void old_tables_are_offered_as_lines_and_nothing_changes_before_save()
    {
        QTemporaryDir directory;
        auto configuration = testing::with_old_build_table(settings(""), "unit", {"tool", {"/c", "{source}"}, "."});
        configuration = testing::with_old_build_table(configuration, "all", {"make", {"all"}, "."});
        BuildSetupWindow window(window_inputs(directory.path(), configuration));
        window.set_file_system(quiet_files(directory.path()));
        const auto saved = watch_saves(window);
        auto* box = window.findChild<QGroupBox*>("buildSetupEarlier");
        QVERIFY(box);
        QCOMPARE(box->title(), QString("Found a command saved by an earlier version"));
        QCOMPARE(child<QLabel>(window, "buildSetupEarlierLine_0")->text(), QString("tool /c {source}"));
        QCOMPARE(child<QLabel>(window, "buildSetupEarlierLine_1")->text(), QString("make all"));
        QVERIFY(child<QLineEdit>(window, "buildSetupObjectCommand")->text().isEmpty());
        child<QPushButton>(window, "buildSetupEarlierUse_0_0")->click();
        child<QPushButton>(window, "buildSetupEarlierUse_1_0")->click();
        QCOMPARE(child<QLineEdit>(window, "buildSetupObjectCommand")->text(), QString("tool /c {source}"));
        QCOMPARE(child<QLineEdit>(window, "buildSetupEverythingCommand")->text(), QString("make all"));
        QVERIFY(child<QRadioButton>(window, "buildSetupSaveShared")->isChecked());
        QVERIFY(!saved->configuration);
        child<QPushButton>(window, "buildSetupSave")->click();
        QVERIFY(saved->configuration);
        QVERIFY(saved->configuration->build_commands().empty());
        QCOMPARE(saved->configuration->object_command(), std::string("tool /c {source}"));
        QCOMPARE(saved->configuration->command(), std::string("make all"));
        // Offered text asks once at its first build.
        QVERIFY(!approved(directory.path(), "tool /c {source}") && !approved(directory.path(), "make all"));
    }
    void earlier_saved_commands_are_offered_once_with_what_is_dropped()
    {
        QTemporaryDir directory;
        const auto root = directory.path();
        const auto group = earlier_build_group(root);
        const auto project_command = earlier_proposal(root, {"--write", "built.txt"}, false);
        write_earlier_record(group, root, project_command);
        // The object command with a frozen environment and a setup script, as the earlier panel saved them.
        const auto configuration = settings("rebuilt_root='.'\n[units.u]\nobject_path='u.obj'\nsource_path='u.cpp'\n");
        const auto object_command = earlier_proposal(root, {"--write", "u.txt", "u"}, true);
        const auto at = group + "/unitCommands/v1/slot";
        write_earlier_record(at, root, object_command);
        const auto binding = build::bind_unit_command(configuration, path(root), object_u(), object_command);
        {
            QSettings ini;
            ini.setValue(at + "/unit_binding", QByteArray::fromStdString(binding.encoded()));
            ini.setValue(at + "/setup_script",
                         QJsonDocument(QJsonObject{{"fingerprint", QString::fromStdString(object_command.fingerprint())},
                                                   {"script", "C:/tools/vcvars32.bat"}})
                             .toJson(QJsonDocument::Compact));
            ini.sync();
        }
        const auto earlier = read_earlier_build_commands(root);
        QVERIFY2(earlier.problems.empty(), qPrintable(earlier.problems.empty() ? QString{} : earlier.problems.front()));
        QVERIFY(earlier.project && earlier.objects.size() == 1);
        QCOMPARE(earlier.objects.front().object_id, std::string("u"));
        QVERIFY(earlier.objects.front().frozen_environment);
        const auto app = native(QCoreApplication::applicationFilePath());
        {
            BuildSetupWindow window(window_inputs(root, configuration));
            window.set_file_system(quiet_files(root));
            const auto saved = watch_saves(window);
            QVERIFY(window.findChild<QGroupBox*>("buildSetupEarlier"));
            QCOMPARE(child<QLabel>(window, "buildSetupEarlierLine_0")->text(), app + " --write built.txt");
            QCOMPARE(child<QLabel>(window, "buildSetupEarlierLine_1")->text(), app + " --write u.txt {object_id}");
            QStringList texts;
            for (auto* label : window.findChild<QGroupBox*>("buildSetupEarlier")->findChildren<QLabel*>())
                texts << label->text();
            const auto all = texts.join('\n');
            QVERIFY2(all.contains("Not carried over: The frozen environment.") &&
                         all.contains("call \"C:/tools/vcvars32.bat\" &&"),
                     qPrintable(all));
            child<QPushButton>(window, "buildSetupEarlierUse_1_0")->click();
            QVERIFY(!saved->configuration);
            child<QPushButton>(window, "buildSetupSave")->click();
            QVERIFY(saved->configuration);
            QCOMPARE(saved->configuration->units().at("u").build_command, app.toStdString() + " --write u.txt {object_id}");
            QVERIFY(saved->configuration->object_command().empty());
        }
        // Offered once: the next window shows no earlier commands, and the old groups stay in gui.ini.
        BuildSetupWindow again(window_inputs(root, configuration));
        QVERIFY(!again.findChild<QGroupBox*>("buildSetupEarlier"));
        QVERIFY(QSettings().contains(group + "/proposal"));
    }

    // --- After the build ---
    void an_unchanged_object_is_named_after_a_successful_build()
    {
        Workspace project(settings("[build]\nobject_command='echo done'\n[units.u]\nobject_path='u.obj'\n"));
        approve(project.root, "object_command", "echo done");
        {
            QFile object(project.file("u.obj"));
            QVERIFY(object.open(QIODevice::WriteOnly));
            object.write("old");
        }
        bool success = false;
        QVERIFY(project.run_build(build::BuildAction::OpenObject, &success));
        QVERIFY(success);
        QVERIFY2(project.status().startsWith("Build succeeded, but u.obj in ") &&
                     project.status().endsWith(" did not change. Check the Objects folder in Settings."),
                 qPrintable(project.status()));
        project.set(settings("[build]\nobject_command='echo new> u.obj'\n[units.u]\nobject_path='u.obj'\n"));
        approve(project.root, "object_command", "echo new> u.obj");
        QVERIFY(project.run_build(build::BuildAction::OpenObject, &success));
        QVERIFY(success);
        QCOMPARE(project.status(), QString("Build succeeded."));
    }
    // Only the object that a successful build of the open object changed is read without the stable-file check.
    void a_successful_object_build_marks_the_object_final()
    {
        const auto configuration = [](const char* object_command) {
            return settings(QString("[build]\nobject_command='%1'\ncommand='echo all> u.obj'\n[units.u]\nobject_path='u.obj'\n")
                                .arg(object_command).toStdString());
        };
        Workspace project(configuration("echo new> u.obj"));
        approve(project.root, "object_command", "echo new> u.obj");
        approve(project.root, "command", "echo all> u.obj");
        const auto object = std::filesystem::path(project.file("u.obj").toStdWString());
        const auto final_now = [&] {
            return is_final_output(object, std::filesystem::last_write_time(object), std::filesystem::file_size(object));
        };
        // Readers start again when the build ends, so the mark must be there by then.
        bool final_at_end = false;
        const auto ended = QObject::connect(project.panel.get(), &BuildPanel::activeChanged, [&](bool active) {
            if (!active)
                final_at_end = final_now();
        });
        bool success = false;
        QVERIFY(project.run_build(build::BuildAction::OpenObject, &success));
        QObject::disconnect(ended);
        QVERIFY(success);
        QVERIFY(final_at_end);
        QVERIFY(final_now());
        // Another program writes it after the build.
        std::ofstream(object, std::ios::binary | std::ios::app) << "outside";
        QVERIFY(!final_now());
        // A whole build marks nothing.
        QVERIFY(project.run_build(build::BuildAction::Everything, &success));
        QVERIFY(success);
        QVERIFY(!final_now());
        // A failed build of the object marks nothing, though it wrote the object.
        project.set(configuration("echo broken> u.obj & exit 1"));
        approve(project.root, "object_command", "echo broken> u.obj & exit 1");
        const auto before = std::filesystem::file_size(object);
        QVERIFY(project.run_build(build::BuildAction::OpenObject, &success));
        QVERIFY(!success);
        QVERIFY(std::filesystem::file_size(object) != before);
        QVERIFY(!final_now());
    }

    // --- Shortcuts and the panel ---
    void f7_builds_the_open_object_and_ctrl_f7_builds_everything()
    {
        Workspace project(settings("[build]\nobject_command='echo one> one.txt'\n"));
        approve(project.root, "object_command", "echo one> one.txt");
        auto* menu = project.find<QToolButton>("diffBuildMenu")->menu();
        QVERIFY(menu);
        auto* object = menu->findChild<QAction*>("diffBuildObjectAction");
        auto* everything = menu->findChild<QAction*>("diffBuildEverythingAction");
        QCOMPARE(object->shortcut(), QKeySequence(Qt::Key_F7));
        QCOMPARE(everything->shortcut(), QKeySequence(Qt::CTRL | Qt::Key_F7));
        QCOMPARE(object->text(), QString("Build u.obj"));
        QVERIFY(menu->findChild<QAction*>("diffBuildSetUpAction"));
        QSignalSpy finished(project.panel.get(), &BuildPanel::finished);
        object->trigger();
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(QFileInfo::exists(project.file("one.txt")));
        // Build everything is not set: Ctrl+F7 opens the window at that field.
        everything->trigger();
        QVERIFY(!project.panel->running());
        auto* window = project.panel->setup_window();
        QVERIFY(window);
        QVERIFY(window->focusWidget() && window->focusWidget()->objectName() == "buildSetupEverythingCommand");
        window->close();
        // With no object open, Build runs Build everything.
        project.context.unit.reset();
        project.set(settings("[build]\nobject_command='echo one'\ncommand='echo all> all.txt'\n"));
        approve(project.root, "command", "echo all> all.txt");
        QCOMPARE(project.find<QPushButton>("runDiffBuild")->text(), QString("Build everything"));
        QVERIFY(!object->isEnabled());
        QVERIFY(project.run_build());
        QVERIFY(QFileInfo::exists(project.file("all.txt")));
    }
    void the_line_shows_what_runs_for_the_open_object()
    {
        Workspace project(settings("rebuilt_root='objects'\n[build]\nrun_in='objects'\nobject_command='cl /c {source} /Fo{object_rel}'\n"
                                 "[units.u]\nsource_path='src/u.cpp'\n"));
        project.panel->show();
        auto* line = project.find<QLabel>("diffBuildLine");
        QVERIFY(line->isVisible());
        QVERIFY2(line->text().startsWith("cl /c " + native(project.file("src/u.cpp")) + " /Fou.obj\nin "), qPrintable(line->text()));
        QVERIFY(line->text().endsWith(native(project.file("objects"))));
        QVERIFY(line->toolTip().contains("Shared settings (diff.toml)"));
        // A value cmd.exe would read as syntax is refused, with the reason in the line.
        project.context.unit = build::SharedBuildUnit{"u&x", "u.obj", "src/u.cpp", {}};
        project.panel->set_project_context(project.context);
        project.set(settings("[build]\nobject_command='echo {object_id}'\n"));
        QVERIFY2(line->text().contains("'&'"), qPrintable(line->text()));
        QVERIFY(project.nothing_runs());
    }

    void the_line_copies_its_command_and_folder_from_a_menu()
    {
        {
            // With no command yet the line is hidden and has nothing to copy.
            Workspace empty(settings(""), object_u(), [] { return true; });
            empty.panel->show();
            auto* hidden = empty.find<QLabel>("diffBuildLine");
            QVERIFY(!hidden->isVisible());
            QVERIFY(!hidden->findChild<QAction*>("diffBuildCopyCommand")->isEnabled());
            QVERIFY(!hidden->findChild<QAction*>("diffBuildCopyFolder")->isEnabled());
        }
        Workspace project(settings("rebuilt_root='objects'\n[build]\nrun_in='objects'\nobject_command='cl /c {source} /Fo{object_rel}'\n"
                                 "[units.u]\nsource_path='src/u.cpp'\n"));
        project.panel->show();
        auto* line = project.find<QLabel>("diffBuildLine");
        QVERIFY(line->isVisible());
        QCOMPARE(line->contextMenuPolicy(), Qt::ActionsContextMenu);
        QVERIFY(line->focusPolicy() & Qt::TabFocus);
        auto* copy_command = line->findChild<QAction*>("diffBuildCopyCommand");
        auto* copy_folder = line->findChild<QAction*>("diffBuildCopyFolder");
        QVERIFY(copy_command && copy_folder);
        QCOMPARE(line->actions(), (QList<QAction*>{copy_command, copy_folder}));
        QCOMPARE(copy_command->text(), QString("Copy command"));
        QCOMPARE(copy_folder->text(), QString("Copy folder"));
        QVERIFY(copy_command->isEnabled() && copy_folder->isEnabled());
        const auto command = "cl /c " + native(project.file("src/u.cpp")) + " /Fou.obj";
        const auto folder = native(project.file("objects"));
        QCOMPARE(line->text(), command + "\nin " + folder);
        // The panel can be too narrow to show the whole line; the copy still has all of it.
        project.panel->setFixedWidth(160);
        QApplication::processEvents();
        QApplication::clipboard()->clear();
        copy_command->trigger();
        QCOMPARE(QApplication::clipboard()->text(), command);
        copy_folder->trigger();
        QCOMPARE(QApplication::clipboard()->text(), folder);
        // The context-menu key opens the menu with both actions.
        QStringList shown;
        QTimer::singleShot(100, line, [&] {
            if (auto* popup = qobject_cast<QMenu*>(QApplication::activePopupWidget())) {
                for (auto* action : popup->actions())
                    shown << action->text() + (action->isEnabled() ? "" : " (disabled)");
                popup->close();
            }
        });
        QContextMenuEvent keyboard(QContextMenuEvent::Keyboard, QPoint(4, 4), line->mapToGlobal(QPoint(4, 4)));
        QApplication::sendEvent(line, &keyboard);
        QCOMPARE(shown, (QStringList{"Copy command", "Copy folder"}));
        // A value cmd.exe would read as syntax shows a problem instead of a command: nothing to copy.
        project.context.unit = build::SharedBuildUnit{"u&x", "u.obj", "src/u.cpp", {}};
        project.panel->set_project_context(project.context);
        project.set(settings("[build]\nobject_command='echo {object_id}'\n"));
        QVERIFY2(line->text().contains("'&'"), qPrintable(line->text()));
        QVERIFY(!copy_command->isEnabled() && !copy_folder->isEnabled());
    }

    // --- Build when a source file changes ---
    void build_on_source_change_runs_the_approved_object_command()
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
        const auto write = [&](const QString& name, const QByteArray& text) {
            QFile file(directory.filePath(name));
            QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
            file.write(text);
        };
        write("u.cpp", "#include \"u.h\"\n");
        write("u.h", "struct U {};\n");
        const auto marker = directory.filePath("u.txt");
        const auto command = app_line("--write " + native(marker));
        Workspace project(settings("[build]\nobject_command=" + toml(command) + "\n[units.u]\nsource_path='u.cpp'\n"), object_u(),
                        [] { return true; }, directory.path());
        bool fail_next_rearm = false;
        Probe::source_watch_rearm(*project.panel, [&] { return !std::exchange(fail_next_rearm, false); });
        auto* toggle = project.find<QCheckBox>("buildOnSourceChange");
        QVERIFY(toggle->isEnabled());
        // Turning it on asks about a command from a file; Cancel leaves it off.
        toggle->setChecked(true);
        QCOMPARE(project.asked.size(), std::size_t(1));
        QVERIFY(!toggle->isChecked() && !project.panel->watching_sources());
        project.answers = {true};
        toggle->setChecked(true);
        QCOMPARE(project.asked.size(), std::size_t(2));
        QSignalSpy finished(project.panel.get(), &BuildPanel::finished);
        auto* status = project.find<QLabel>("diffBuildStatus");
        QTRY_VERIFY_WITH_TIMEOUT(project.panel->watching_sources(), 15000);
        QVERIFY2(status->text().contains("Watching 2 files"), qPrintable(status->text()));
        // Files no include names start nothing.
        write("notes.txt", "x");
        QTest::qWait(1500);
        QCOMPARE(finished.count(), 0);
        QVERIFY(QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                                          Q_ARG(Qt::ApplicationState, Qt::ApplicationInactive)));
        const auto restore_focus = qScopeGuard([] {
            QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                                      Q_ARG(Qt::ApplicationState, Qt::ApplicationActive));
        });
        fail_next_rearm = fail_rearm;
        write("u.h", "struct U { int changed; };\n");
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(finished.last().first().toBool() && QFileInfo::exists(marker));
        QCOMPARE(project.asked.size(), std::size_t(2));
        const auto reason = fail_rearm ? "Started because a folder notification could not be read"
                                       : "Started by a change to u.h";
        QVERIFY(project.find<QPlainTextEdit>("diffBuildOutput")->toPlainText().contains(reason));
        QVERIFY(QFile::remove(marker));
        QTRY_VERIFY_WITH_TIMEOUT(project.panel->watching_sources() && status->text().contains("Watching"), 15000);
        // Forgetting approvals stops the watch; an unapproved command never runs on its own.
        forget_build_approvals(project.root);
        QVERIFY(!toggle->isChecked() && !project.panel->watching_sources());
        write("u.cpp", "#include \"u.h\"\n// edited\n");
        QTest::qWait(1500);
        QCOMPARE(finished.count(), 1);
        QVERIFY(!QFileInfo::exists(marker));
    }
  private slots:
    void a_build_that_writes_a_watched_file_does_not_repeat_without_end_data()
    {
        QTest::addColumn<QString>("command");
        QTest::addColumn<int>("builds");
        // Whether each build starts one more. After several of them, the next one waits.
        QTest::addColumn<bool>("repeats");
        QTest::newRow("same content") << "echo int one;> gen.h" << 1 << false;
        QTest::newRow("touched source") << "copy /b u.cpp+,, >nul" << 1 << false;
        QTest::newRow("deleted and written again") << "del gen.h & echo int one;> gen.h" << 1 << false;
        QTest::newRow("same content, failing build") << "echo int one;> gen.h& exit 3" << 1 << false;
        // The scan after the first build finds a header that no build before it read.
        QTest::newRow("new header in a new folder") << "(if not exist sub md sub)& echo int new;> sub\\new.h" << 2 << false;
        QTest::newRow("changing content") << "echo //%TIME%>> gen.h" << 4 << true;
        QTest::newRow("changing content, failing build") << "echo //%TIME%>> gen.h& exit 3" << 4 << true;
        QTest::newRow("two files that take turns")
            << "if exist turn (del turn& echo //%TIME%>> a.h) else (echo.> turn& echo //%TIME%>> b.h)" << 4 << true;
        QTest::newRow("changing source") << "echo //%TIME%>> u.cpp" << 4 << true;
    }
    void a_build_that_writes_a_watched_file_does_not_repeat_without_end()
    {
        QFETCH(QString, command);
        QFETCH(int, builds);
        QFETCH(bool, repeats);
        QTemporaryDir directory;
        const auto write = [&](const QString& name, const QByteArray& text) {
            QFile file(directory.filePath(name));
            QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
            file.write(text);
        };
        write("u.cpp", "#include \"gen.h\"\n");
        write("gen.h", "int one;\r\n");
        write("a.h", "\n");
        write("b.h", "\n");
        const auto line = bytes(command);
        Workspace project(settings("[build]\nobject_command=" + toml(line) + "\n[units.u]\nsource_path='u.cpp'\n"),
                          object_u(), [] { return true; }, directory.path());
        approve(project.root, "object_command", line);
        CopyBuild::set_waits(*project.panel, 6000, 6000);
        project.find<QCheckBox>("buildOnSourceChange")->setChecked(true);
        QTRY_VERIFY_WITH_TIMEOUT(project.panel->watching_sources(), 15000);
        QSignalSpy finished(project.panel.get(), &BuildPanel::finished);
        write("u.cpp", "#include \"gen.h\"\n#include \"a.h\"\n#include \"b.h\"\n#include \"sub/new.h\"\nint edited;\n");
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), builds, 60000);
        if (repeats)
            QTRY_VERIFY2_WITH_TIMEOUT(project.status().contains(" changed. Files changed during several builds in a row"),
                                      qPrintable(project.status()), 5000);
        else
            QTest::qWait(3000);
        QCOMPARE(finished.count(), builds);
        QVERIFY(project.panel->watching_sources());
        if (repeats) {
            // The wait ends, and the builds go on.
            QTRY_COMPARE_WITH_TIMEOUT(finished.count(), builds + 1, 30000);
            QVERIFY(project.panel->watching_sources());
            return;
        }
        // An edit still starts a build.
        write("u.cpp", "#include \"gen.h\"\nint edited_again;\n");
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), builds + 1, 15000);
    }
    void an_edit_during_an_automatic_build_starts_one_more_build()
    {
        QTemporaryDir directory;
        const auto write = [&](const QString& name, const QByteArray& text) {
            QFile file(directory.filePath(name));
            QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
            file.write(text);
        };
        write("u.cpp", "#include \"gen.h\"\n");
        write("gen.h", "int one;\r\n");
        const std::string line = "echo int one;> gen.h& ping -n 3 127.0.0.1 >nul";
        Workspace project(settings("[build]\nobject_command=" + toml(line) + "\n[units.u]\nsource_path='u.cpp'\n"),
                          object_u(), [] { return true; }, directory.path());
        approve(project.root, "object_command", line);
        project.find<QCheckBox>("buildOnSourceChange")->setChecked(true);
        QTRY_VERIFY_WITH_TIMEOUT(project.panel->watching_sources(), 15000);
        QSignalSpy finished(project.panel.get(), &BuildPanel::finished);
        write("u.cpp", "#include \"gen.h\"\nint edited;\n");
        QTRY_VERIFY_WITH_TIMEOUT(project.panel->running(), 15000);
        QTest::qWait(500);
        QVERIFY(project.panel->running());
        write("u.cpp", "#include \"gen.h\"\nint edited_during_the_build;\n");
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 2, 25000);
        QVERIFY(project.find<QPlainTextEdit>("diffBuildOutput")->toPlainText().contains("Started by a change to u.cpp."));
        QTest::qWait(3000);
        QCOMPARE(finished.count(), 2);
        QVERIFY(project.panel->watching_sources() && !project.panel->running());
    }
    void edits_during_several_builds_in_a_row_are_all_built_data()
    {
        QTest::addColumn<QString>("file");
        QTest::newRow("source") << "u.cpp";
        QTest::newRow("header") << "gen.h";
    }
    void edits_during_several_builds_in_a_row_are_all_built()
    {
        QFETCH(QString, file);
        CopyBuild f(0, 1, "+gen.h");
        QTRY_VERIFY_WITH_TIMEOUT(f.watching(), 15000);
        const auto edit = [&](int n) { f.write(file, "int edit_" + QByteArray::number(n) + ";\n"); };
        f.write("u.cpp", "#include \"gen.h\"\nint started;\n");
        QTRY_VERIFY_WITH_TIMEOUT(f.project->panel->running() && f.built().contains("started;"), 15000);
        edit(1);
        for (int n = 2; n <= 6; ++n) {
            QTRY_VERIFY_WITH_TIMEOUT(f.project->panel->running() && f.built().contains(QString("edit_%1;").arg(n - 1)), 15000);
            f.write(file, "#include \"gen.h\"\nint edit_" + QByteArray::number(n) + ";\n");
        }
        QTRY_VERIFY2_WITH_TIMEOUT(f.built("edit_6;", 7), qPrintable(f.built()), 15000);
        QTest::qWait(2000);
        QCOMPARE(f.finished->count(), 7);
        QVERIFY(f.watching());
    }
    void a_build_that_waits_says_why_and_starts_on_request()
    {
        CopyBuild f(0, 1, "+gen.h");
        CopyBuild::set_waits(*f.project->panel, 600000, 600000);
        QTRY_VERIFY_WITH_TIMEOUT(f.watching(), 15000);
        const auto header = [&](int n) { f.write("gen.h", "int header_" + QByteArray::number(n) + ";\n"); };
        header(1);
        for (int n = 1; n <= 4; ++n) {
            QTRY_VERIFY_WITH_TIMEOUT(f.project->panel->running() && f.built().contains(QString("header_%1;").arg(n)), 15000);
            header(n + 1);
        }
        const auto waits = [&] {
            const auto status = f.project->status();
            return status.startsWith("gen.h changed. Files changed during several builds in a row, so the next build starts at ") &&
                   status.endsWith(". Press Build to start it now.");
        };
        QTRY_VERIFY2_WITH_TIMEOUT(waits(), qPrintable(f.project->status()), 15000);
        QCOMPARE(f.finished->count(), 4);
        // A save while the build waits does not start it.
        header(6);
        QTest::qWait(2000);
        QCOMPARE(f.finished->count(), 4);
        QVERIFY2(waits(), qPrintable(f.project->status()));
        f.project->panel->build(build::BuildAction::OpenObject);
        QTRY_VERIFY2_WITH_TIMEOUT(f.built("header_6;", 5), qPrintable(f.built()), 15000);
        QTest::qWait(2500);
        QCOMPARE(f.finished->count(), 5);
        // The builds in a row have ended, so the next change is built at once, and so is one during that build.
        header(7);
        QTRY_VERIFY_WITH_TIMEOUT(f.project->panel->running() && f.built().contains("header_7;"), 15000);
        header(8);
        QTRY_VERIFY2_WITH_TIMEOUT(f.built("header_8;", 7), qPrintable(f.project->status()), 15000);
    }
    void a_clock_set_back_does_not_delay_a_build()
    {
        CopyBuild f(0, 1, "+gen.h");
        CopyBuild::set_waits(*f.project->panel, 4000, 4000);
        QTRY_VERIFY_WITH_TIMEOUT(f.watching(), 15000);
        const auto header = [&](int n) { f.write("gen.h", "int header_" + QByteArray::number(n) + ";\n"); };
        header(1);
        QTRY_VERIFY2_WITH_TIMEOUT(f.built("header_1;", 1), qPrintable(f.project->status()), 15000);
        QTest::qWait(3000);
        Probe::set_clock_back(*f.project->panel, std::chrono::minutes(10));
        // An ordinary edit does not wait.
        header(2);
        QTRY_VERIFY_WITH_TIMEOUT(f.project->panel->running() && f.built().contains("header_2;"), 15000);
        const auto waits = [&] { return f.project->status().contains("Files changed during several builds in a row"); };
        header(3);
        for (int n = 3; n <= 5; ++n) {
            QTRY_VERIFY_WITH_TIMEOUT(f.project->panel->running() && f.built().contains(QString("header_%1;").arg(n)), 15000);
            header(n + 1);
        }
        // A wait still ends when it should.
        QTRY_VERIFY2_WITH_TIMEOUT(waits(), qPrintable(f.project->status()), 15000);
        QCOMPARE(f.finished->count(), 5);
        Probe::set_clock_back(*f.project->panel, std::chrono::minutes(10));
        QTRY_VERIFY2_WITH_TIMEOUT(f.built("header_6;", 6), qPrintable(f.project->status()), 15000);
    }
    void changes_reported_just_after_a_build_count_as_made_during_it_data()
    {
        QTest::addColumn<bool>("lost");
        QTest::newRow("written on a share with another clock") << false;
        QTest::newRow("a notification that could not be read") << true;
    }
    void changes_reported_just_after_a_build_count_as_made_during_it()
    {
        QFETCH(bool, lost);
        CopyBuild f(0, 0);
        CopyBuild::set_waits(*f.project->panel, 600000, 600000);
        QTRY_VERIFY_WITH_TIMEOUT(f.watching(), 15000);
        int written = 0;
        connect(f.project->panel.get(), &BuildPanel::finished, &f.receiver, [&] {
            QTimer::singleShot(100, &f.receiver, [&] {
                if (lost)
                    return Probe::lose_notification(*f.project->panel);
                f.write("gen.h", "int written_" + QByteArray::number(++written) + ";\n");
                fs::last_write_time(path(f.directory.filePath("gen.h")), fs::file_time_type::clock::now() + std::chrono::hours(1));
            });
        });
        f.edit(1);
        QTRY_VERIFY2_WITH_TIMEOUT(f.project->status().contains(" changed. Files changed during several builds in a row") ||
                                      f.finished->count() > 4,
                                  qPrintable(f.project->status()), 60000);
        QCOMPARE(f.finished->count(), 4);
        QTest::qWait(2000);
        QCOMPARE(f.finished->count(), 4);
    }
    void turning_the_watch_off_and_on_does_not_wait_for_a_read_that_hangs()
    {
#ifndef _WIN32
        QSKIP("Needs a Windows oplock");
#else
        CopyBuild f(0, 0);
        QTRY_VERIFY_WITH_TIMEOUT(f.watching(), 15000);
        // Opening a file with an oplock waits until its owner closes it, as a file on a dead share does.
        const auto file = CreateFileW(path(f.directory.filePath("gen.h")).c_str(), GENERIC_READ,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                      FILE_FLAG_OVERLAPPED, nullptr);
        QVERIFY(file != INVALID_HANDLE_VALUE);
        OVERLAPPED request{};
        request.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        const auto close_event = qScopeGuard([&] { CloseHandle(request.hEvent); });
        const bool locked = !DeviceIoControl(file, FSCTL_REQUEST_BATCH_OPLOCK, nullptr, 0, nullptr, 0, nullptr, &request) &&
                            GetLastError() == ERROR_IO_PENDING;
        // On its own thread, so that a window that waits for the read fails the test and does not hang it.
        std::atomic<bool> release = false;
        std::jthread owner([&] {
            for (int n = 0; n < 600 && !release; ++n)
                Sleep(10);
            CloseHandle(file);
        });
        const auto done = qScopeGuard([&] { release = true; });
        QVERIFY(locked);
        auto* toggle = f.project->find<QCheckBox>("buildOnSourceChange");
        toggle->setChecked(false);
        toggle->setChecked(true);
        QVERIFY2(WaitForSingleObject(request.hEvent, 5000) == WAIT_OBJECT_0, "The scan did not open the file");
        QElapsedTimer time;
        time.start();
        toggle->setChecked(false);
        toggle->setChecked(true);
        const auto elapsed = time.elapsed();
        QVERIFY2(elapsed < 2000, qPrintable(QString("%1 ms").arg(elapsed)));
        QVERIFY(!f.watching());
        release = true;
        QTRY_VERIFY_WITH_TIMEOUT(f.watching(), 15000);
        f.edit(1);
        QTRY_VERIFY2_WITH_TIMEOUT(f.built("edit_1;", 1), qPrintable(f.project->status()), 15000);
#endif
    }
    void an_edit_to_a_new_header_during_a_build_is_built_data()
    {
        QTest::addColumn<QString>("header");
        QTest::addColumn<bool>("exists");
        QTest::addColumn<int>("others");
        QTest::newRow("folder that was not watched") << "sub/new.h" << true << 0;
        QTest::newRow("folder created during the build") << "sub/new.h" << false << 0;
        QTest::newRow("slow include scan") << "new.h" << true << 6000;
    }
    void an_edit_to_a_new_header_during_a_build_is_built()
    {
        QFETCH(QString, header);
        QFETCH(bool, exists);
        QFETCH(int, others);
        std::map<QString, QByteArray> files;
        QByteArray includes;
        for (int n = 0; n < others; ++n) {
            const auto name = QByteArray("many/") + QByteArray::number(n) + ".h";
            files.emplace(name, "int x;\n");
            includes += "#include \"" + name + "\"\n";
        }
        files.emplace("u.cpp", includes);
        if (exists)
            files.emplace(header, "int first;\n");
        CopyBuild f(0, 2, "+" + bytes(QDir::toNativeSeparators(header)), files);
        QTRY_VERIFY_WITH_TIMEOUT(f.watching(), 60000);
        f.write("u.cpp", includes + "#include \"" + header.toUtf8() + "\"\nint started;\n");
        QTRY_VERIFY_WITH_TIMEOUT(f.project->panel->running() && f.built().contains("started;"), 15000);
        f.write(header, "int second;\n");
        QTRY_VERIFY2_WITH_TIMEOUT(f.built("second;", 2), qPrintable(f.built().right(200)), 30000);
        QTest::qWait(2000);
        QCOMPARE(f.finished->count(), 2);
    }
    void a_change_is_built_after_another_build_releases_the_lock()
    {
        CopyBuild f(0, 0);
        QTRY_VERIFY_WITH_TIMEOUT(f.watching(), 15000);
        f.project->panel->setProperty("sourceBuildRetryWait", 1000);
        const auto locks = path(f.project->panel->coordination_directory());
        fs::create_directories(locks);
        auto other = build::try_acquire_build_gate(locks, build::BuildGateMode::TypeBuild);
        QVERIFY(other.has_value());
        f.edit(1);
        QTRY_VERIFY2_WITH_TIMEOUT(f.project->status() == "An isolated type build is running; wait for it to finish. The change to u.cpp is built after that.",
                                  qPrintable(f.project->status()), 5000);
        QVERIFY(f.watching());
        QCOMPARE(f.finished->count(), 0);
        other.reset();
        QTRY_VERIFY2_WITH_TIMEOUT(f.built("edit_1;", 1), qPrintable(f.project->status()), 15000);
    }
    void a_change_undone_while_another_build_has_the_lock_clears_the_status()
    {
        CopyBuild f(0, 0);
        QTRY_VERIFY_WITH_TIMEOUT(f.watching(), 15000);
        f.project->panel->setProperty("sourceBuildRetryWait", 1000);
        const auto original = read_file(f.directory.filePath("u.cpp")).toUtf8();
        const auto locks = path(f.project->panel->coordination_directory());
        fs::create_directories(locks);
        const auto other = build::try_acquire_build_gate(locks, build::BuildGateMode::TypeBuild);
        QVERIFY(other.has_value());
        f.edit(1);
        QTRY_VERIFY2_WITH_TIMEOUT(f.project->status().endsWith(" The change to u.cpp is built after that."), qPrintable(f.project->status()), 15000);
        f.write("u.cpp", original);
        QTRY_COMPARE_WITH_TIMEOUT(f.project->status(), QString("No watched file differs from the last build."), 15000);
        QTest::qWait(1500);
        QCOMPARE(f.project->status(), QString("No watched file differs from the last build."));
        QCOMPARE(f.finished->count(), 0);
    }
    void a_source_changed_back_during_a_build_is_built_again()
    {
        CopyBuild f(1, 2);
        QTRY_VERIFY_WITH_TIMEOUT(f.watching(), 15000);
        f.edit(1);
        QTRY_VERIFY_WITH_TIMEOUT(f.project->panel->running(), 15000);
        f.edit(2);
        QTRY_VERIFY_WITH_TIMEOUT(f.built().contains("edit_2;"), 15000);
        f.edit(1);
        QTRY_COMPARE_WITH_TIMEOUT(f.finished->count(), 1, 15000);
        QTRY_COMPARE_WITH_TIMEOUT(f.finished->count(), 2, 15000);
        QVERIFY2(f.built().contains("edit_1;"), qPrintable(f.built()));
        QTest::qWait(2000);
        QCOMPARE(f.finished->count(), 2);
    }
    void an_edit_just_after_a_build_is_built()
    {
        CopyBuild f(0, 0);
        QTRY_VERIFY_WITH_TIMEOUT(f.watching(), 15000);
        // The includes are scanned again after a build, and a new watcher replaces the old one.
        constexpr std::array delays{0, 1, 2, 4, 6, 8, 10, 12, 20, 40};
        int next = 0;
        const auto connection = connect(f.project->panel.get(), &BuildPanel::finished, this, [&] {
            if (next < int(delays.size()))
                QTimer::singleShot(delays[static_cast<std::size_t>(next)], Qt::PreciseTimer, f.project->panel.get(), [&] { f.edit(++next); });
        });
        const auto stop = qScopeGuard([&] { disconnect(connection); });
        f.edit(0);
        for (int n = 1; n <= int(delays.size()) + 1; ++n)
            QTRY_VERIFY2_WITH_TIMEOUT(f.finished->count() >= n, qPrintable(QString("Edit %1 was not built").arg(n - 1)), 15000);
        QVERIFY2(f.built().contains(QString("edit_%1;").arg(delays.size())), qPrintable(f.built()));
    }
    void a_changed_command_stops_the_watch_without_asking()
    {
        QTemporaryDir directory;
        QFile source(directory.filePath("u.cpp"));
        QVERIFY(source.open(QIODevice::WriteOnly));
        source.write("int u;\n");
        source.close();
        Workspace project(settings("[build]\nobject_command='echo one'\n[units.u]\nsource_path='u.cpp'\n"), object_u(),
                        [] { return true; }, directory.path());
        approve(project.root, "object_command", "echo one");
        auto* toggle = project.find<QCheckBox>("buildOnSourceChange");
        toggle->setChecked(true);
        QTRY_VERIFY_WITH_TIMEOUT(project.panel->watching_sources(), 15000);
        QVERIFY(project.asked.empty());
        project.set(settings("[build]\nobject_command='echo two'\n[units.u]\nsource_path='u.cpp'\n"));
        QVERIFY(!toggle->isChecked() && !project.panel->watching_sources());
        QVERIFY(project.status().contains("stopped"));
        QVERIFY(project.asked.empty());
    }
    void build_on_source_change_runs_build_everything_for_any_object()
    {
        QTemporaryDir directory;
        const auto write = [&](const QString& name, const QByteArray& text) {
            QFile file(directory.filePath(name));
            QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
            file.write(text);
        };
        write("u.cpp", "#include \"u.h\"\n");
        write("u.h", "\n");
        write("v.cpp", "#include <shared.h>\n");
        write("shared.h", "\n");
        const auto marker = directory.filePath("all.txt");
        const auto command = app_line("--write " + native(marker));
        const auto units = std::string("[units.u]\nsource_path='u.cpp'\n[units.v]\nsource_path='v.cpp'\n[units.w]\nobject_path='w.obj'\n");
        Workspace project(settings("[build]\ncommand=" + toml(command) + "\n" + units), std::nullopt, [] { return true; },
                        directory.path());
        approve(project.root, "command", command);
        auto* toggle = project.find<QCheckBox>("buildOnSourceChange");
        QVERIFY(toggle->isEnabled());
        toggle->setChecked(true);
        auto* status = project.find<QLabel>("diffBuildStatus");
        QTRY_VERIFY_WITH_TIMEOUT(project.panel->watching_sources(), 15000);
        QVERIFY2(status->text().contains("Watching 4 files") && status->text().contains("for 2 objects"),
                 qPrintable(status->text()));
        QSignalSpy finished(project.panel.get(), &BuildPanel::finished);
        // A mapping edit makes the context briefly unstable; watching continues.
        project.context.stable = false;
        project.set(project.context.configuration);
        QVERIFY(project.panel->watching_sources() && toggle->isChecked());
        write("shared.h", "// edited\n");
        QTest::qWait(1500);
        QCOMPARE(finished.count(), 0);
        project.context.stable = true;
        project.set(project.context.configuration);
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        const auto output = project.find<QPlainTextEdit>("diffBuildOutput")->toPlainText();
        QVERIFY2(output.contains("Started by a change to shared.h. It affects one object."), qPrintable(output));
        QTRY_VERIFY_WITH_TIMEOUT(project.panel->watching_sources() && status->text().contains("Watching"), 15000);
        project.set(settings("[build]\ncommand=" + toml(command) + "\n[units.u]\nsource_path='u.cpp'\n"));
        QVERIFY(!toggle->isChecked() && !project.panel->watching_sources());
        QVERIFY(status->text().contains("stopped"));
    }

    // --- Locks and the type build gate ---
    void gui_and_cli_share_the_known_build_lock_folder()
    {
#ifdef _WIN32
        auto& app = *QCoreApplication::instance();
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
    void real_builds_share_gate_and_exclude_type_builds()
    {
        const auto gate_root = path(local_settings_path + "/build-locks");
        const auto approved_project = [](bool ready) {
            auto project = std::make_unique<Workspace>(settings("[build]\nobject_command='echo built> built.txt'\n"), object_u(),
                                                     [ready] { return ready; });
            approve(project->root, "object_command", "echo built> built.txt");
            return project;
        };
        auto first = approved_project(false), second = approved_project(false);
        first->panel->run();
        second->panel->run();
        QVERIFY(first->panel->running() && second->panel->running());
        QVERIFY(!build::try_acquire_build_gate(gate_root, build::BuildGateMode::TypeBuild));
        first->panel->cancel();
        QTRY_VERIFY_WITH_TIMEOUT(!first->panel->running(), 15000);
        QVERIFY(!build::try_acquire_build_gate(gate_root, build::BuildGateMode::TypeBuild));
        second->panel->cancel();
        QTRY_VERIFY_WITH_TIMEOUT(!second->panel->running(), 15000);
        auto type = build::try_acquire_build_gate(gate_root, build::BuildGateMode::TypeBuild);
        QVERIFY(type);
        auto blocked = approved_project(true);
        blocked->panel->run();
        QVERIFY(!blocked->panel->running());
        QVERIFY(!QFileInfo::exists(blocked->file("built.txt")));
        QVERIFY(blocked->status().contains("type build"));
        type.reset();
        QVERIFY(blocked->run_build());
        QVERIFY(QFileInfo::exists(blocked->file("built.txt")));
        QVERIFY(build::try_acquire_build_gate(gate_root, build::BuildGateMode::TypeBuild).has_value());
    }
    void shared_build_lock_and_pending_cancel()
    {
        Workspace first(settings("[build]\nobject_command='echo built> built.txt'\n"), object_u(), [] { return false; });
        approve(first.root, "object_command", "echo built> built.txt");
        first.panel->run();
        QVERIFY(first.panel->running());
        Workspace second(first.context.configuration, object_u(), [] { return true; }, first.root);
        second.panel->run();
        QVERIFY(!second.panel->running());
        QVERIFY(second.status().contains("Another build"));
        QVERIFY(!QFileInfo::exists(first.file("built.txt")));
        first.panel->cancel();
        QTRY_VERIFY_WITH_TIMEOUT(!first.panel->running(), 15000);
        QVERIFY(!QFileInfo::exists(first.file("built.txt")));
        QVERIFY(second.run_build());
        QVERIFY(QFileInfo::exists(first.file("built.txt")));
    }
    void forgetting_while_waiting_for_readers_starts_nothing()
    {
        Workspace project(settings("[build]\nobject_command='echo built> built.txt'\n"), object_u(), [] { return false; });
        approve(project.root, "object_command", "echo built> built.txt");
        QSignalSpy finished(project.panel.get(), &BuildPanel::finished);
        project.panel->run();
        QVERIFY(project.panel->running());
        forget_build_approvals(project.root);
        QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, 15000);
        QVERIFY(!QFileInfo::exists(project.file("built.txt")));
    }

    // --- Text checks ---
    void invisible_categories_match_qt_unicode_categories()
    {
        for (char32_t c = 0; c <= 0x10ffff; ++c) {
            const auto category = QChar::category(c);
            const bool refused = category == QChar::Other_Control || category == QChar::Other_Format ||
                                 category == QChar::Separator_Line || category == QChar::Separator_Paragraph ||
                                 (c != U' ' && QChar::isSpace(c));
            if (!refused)
                continue;
            bool caught = false;
            try {
                build::validate_simple_command_text(QString::fromUcs4(&c, 1).toUtf8().toStdString());
            } catch (const std::invalid_argument&) {
                caught = true;
            }
            QVERIFY2(caught, qPrintable(QString("Accepted forbidden U+%1").arg(static_cast<uint>(c), 4, 16, QChar('0'))));
        }
    }

    // --- Diagnostics ---
    void diagnostics_from_real_output_open_plain_current_source()
    {
        QTemporaryDir directory;
        QFile source(directory.filePath("unit.cpp"));
        QVERIFY(source.open(QIODevice::WriteOnly));
        source.write("first\n<plain source>\nthird\n");
        source.close();
        const auto command = app_line("--diagnostics");
        Workspace project(settings("[build]\nobject_command=" + toml(command) + "\n"), object_u(), [] { return true; },
                        directory.path());
        approve(project.root, "object_command", command);
        auto& panel = *project.panel;
        panel.resize(1000, 650);
        panel.show();
        auto* table = panel.findChild<QTableWidget*>("buildDiagnostics");
        QVERIFY(table);
        QCOMPARE(table->rowCount(), 0);
        bool success = true;
        QVERIFY(project.run_build(build::BuildAction::OpenObject, &success));
        QVERIFY(!success);
        QCOMPARE(table->rowCount(), 4);
        const auto raw_output = panel.findChild<QPlainTextEdit*>("diffBuildOutput")->toPlainText();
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
        auto* tabs = panel.findChild<QTabWidget*>("buildOutputTabs");
        tabs->setCurrentIndex(1);
        const auto capture = qEnvironmentVariable("DIFFZILLA_BUILD_DIAGNOSTICS_CAPTURE");
        if (!capture.isEmpty())
            QVERIFY(panel.grab().save(capture));
        QVERIFY(QMetaObject::invokeMethod(table, "cellActivated", Qt::DirectConnection, Q_ARG(int, row), Q_ARG(int, 2)));
        auto* preview = panel.findChild<QDialog*>("buildDiagnosticSource");
        QVERIFY(preview);
        auto* text = preview->findChild<QPlainTextEdit*>("diagnosticSourceText");
        QVERIFY(text && text->isReadOnly());
        QTRY_COMPARE_WITH_TIMEOUT(text->toPlainText(), QString("first\n<plain source>\nthird\n"), 5000);
        QCOMPARE(text->textCursor().blockNumber(), 1);
        QCOMPARE(text->textCursor().selectedText(), QString("<plain source>"));
        preview->close();
    }
    void a_failed_build_shows_its_first_error_and_opens_its_file()
    {
        QTemporaryDir directory;
        QFile source(directory.filePath("unit.cpp"));
        QVERIFY(source.open(QIODevice::WriteOnly));
        source.write("first\nsecond\n");
        source.close();
        const auto command = app_line("--first-error");
        Workspace project(settings("[build]\nobject_command=" + toml(command) + "\n"), object_u(), [] { return true; },
                          directory.path());
        approve(project.root, "object_command", command);
        bool success = true;
        QVERIFY(project.run_build(build::BuildAction::OpenObject, &success));
        QVERIFY(!success);
        // The first error, not the warning before it, the echoed command line, or the second error.
        const auto error = project.panel->first_error();
        QVERIFY(error);
        QCOMPARE(error->text, QString("unit.cpp(2,5): error C2065: 'count': undeclared identifier"));
        QCOMPARE(error->location, QString("unit.cpp:2"));
        QCOMPARE(error->line, 2u);
        QVERIFY(error->file);
        QCOMPARE(QFileInfo(QString::fromStdWString(error->file->wstring())), QFileInfo(directory.filePath("unit.cpp")));
        QVERIFY(project.panel->output_text().contains("error C2143"));
        std::vector<QUrl> opened;
        const auto previous = set_source_opener([&](const QUrl& url) { opened.push_back(url); return true; });
        const auto restore = qScopeGuard([&] { set_source_opener(previous); });
        QCOMPARE(open_source_file(*error->file), QString());
        QCOMPARE(opened.size(), std::size_t{1});
        QCOMPARE(QFileInfo(opened.front().toLocalFile()), QFileInfo(directory.filePath("unit.cpp")));
        // A file that is not source, or is gone, is not handed to the system.
        QVERIFY(open_source_file(path(directory.filePath("tool.exe"))).contains("not a source file"));
        QVERIFY(open_source_file(path(directory.filePath("gone.cpp"))).contains("not there"));
        QCOMPARE(opened.size(), std::size_t{1});
        // With no MSVC error, the first line with the word "error" that is not a count.
        const auto words = app_line("--error-word");
        project.set(settings("[build]\nobject_command=" + toml(words) + "\n"));
        approve(project.root, "object_command", words);
        QVERIFY(project.run_build(build::BuildAction::OpenObject, &success));
        QVERIFY(!success);
        const auto fallback = project.panel->first_error();
        QVERIFY(fallback && !fallback->file && fallback->location.isEmpty());
        QCOMPARE(fallback->text, QString("make: *** [all] Error 2"));
        // A cancelled build has no first error, even with an error line in its output: its status says what happened.
        const auto held = app_line("--error-then-hold");
        project.set(settings("[build]\nobject_command=" + toml(held) + "\n"));
        approve(project.root, "object_command", held);
        project.panel->run();
        QTRY_VERIFY_WITH_TIMEOUT(project.panel->output_text().contains("error C2065"), 15000);
        project.panel->cancel();
        QTRY_VERIFY_WITH_TIMEOUT(!project.panel->running(), 15000);
        QVERIFY(!project.panel->first_error());
        QCOMPARE(project.panel->status_text(), QString("Build cancelled."));
        // A linker error has no source file to open.
        BuildDiagnosticPane pane;
        pane.reset(path(directory.path()));
        pane.append(true, "LINK : fatal error LNK1120: 1 unresolved externals\n");
        pane.finish();
        QVERIFY(pane.first_error() && !pane.first_error()->file);
        QCOMPARE(pane.first_error()->text, QString("LINK : fatal error LNK1120: 1 unresolved externals"));
        // In the linker's own order the unresolved symbol comes first, from a library member, then the count.
        pane.reset(path(directory.path()));
        pane.append(false, "1>game.lib(audio.obj) : error LNK2019: unresolved external symbol _Play referenced in "
                           "function _Start\n1>game.exe : fatal error LNK1120: 1 unresolved externals\n");
        pane.finish();
        QVERIFY(pane.first_error() && !pane.first_error()->file);
        QCOMPARE(pane.first_error()->text, QString("game.lib(audio.obj) : error LNK2019: unresolved external symbol "
                                                   "_Play referenced in function _Start"));
        // The banner shows a compiler line without MSBuild's node number too.
        pane.reset(path(directory.path()));
        pane.append(false, "12>unit.cpp(2): error C2065: 'count': undeclared identifier\n");
        pane.finish();
        QVERIFY(pane.first_error() && pane.first_error()->file);
        QCOMPARE(pane.first_error()->text, QString("unit.cpp(2): error C2065: 'count': undeclared identifier"));
        QCOMPARE(pane.first_error()->location, QString("unit.cpp:2"));
    }
    // The stand-in is this program under the compiler's name, so the command finds it only through the derived PATH.
    void a_watcom_build_gets_its_environment_and_shows_its_errors()
    {
        QTemporaryDir directory;
        const QDir folder(directory.path());
        QVERIFY(folder.mkpath("WATCOM/binnt") && folder.mkpath("WATCOM/h/nt"));
        QVERIFY(QFile::copy(QCoreApplication::applicationFilePath(), folder.filePath("WATCOM/binnt/wpp386.exe")));
        const auto write = [&](const QString& name, const QByteArray& text) {
            QFile file(folder.filePath(name));
            QVERIFY(file.open(QIODevice::WriteOnly) && file.write(text) == text.size());
        };
        write("u.cpp", "int first;\nint second = bad;\n");
        write("u.obj", "old");
        const std::string command = "wpp386 -zq u.cpp -fo=u.obj";
        Workspace project(settings("[build]\nobject_command='" + command + "'\n[units.u]\nobject_path='u.obj'\n",
                                   "[build.environment]\ntoolchain='watcom10.6'\nroot='WATCOM'\n"),
                          object_u(), [] { return true; }, directory.path());
        approve(project.root, "object_command", command);
        bool success = true;
        QVERIFY(project.run_build(build::BuildAction::OpenObject, &success));
        QVERIFY2(!success, qPrintable(project.panel->output_text()));
        const auto error = project.panel->first_error();
        QVERIFY2(error, qPrintable(project.panel->output_text()));
        QCOMPARE(error->text, QString("u.cpp(2): Error! E029: (col 14) symbol 'bad' has not been declared"));
        QCOMPARE(error->location, QString("u.cpp:2"));
        QVERIFY(error->file);
        QCOMPARE(QFileInfo(QString::fromStdWString(error->file->wstring())), QFileInfo(folder.filePath("u.cpp")));
        auto* table = project.find<QTableWidget>("buildDiagnostics");
        QCOMPARE(table->rowCount(), 2);
        QCOMPARE(table->item(0, 0)->text(), QString("Warning"));
        QCOMPARE(table->item(1, 1)->text(), QString("E029"));
        QCOMPARE(table->item(1, 2)->text(), QString("u.cpp:2:14"));
        write("u.cpp", "int first;\n");
        QVERIFY(project.run_build(build::BuildAction::OpenObject, &success));
        QVERIFY2(success, qPrintable(project.panel->output_text()));
        QCOMPARE(project.status(), QString("Build succeeded."));
        QCOMPARE(read_file(folder.filePath("u.obj")), QString("new"));
    }
    void a_failed_build_is_for_one_unit_only_when_a_command_for_one_object_ran()
    {
        // Build one object with {object_id} and no Objects folder: there is no {object}, but it built the open unit.
        const auto one = app_line("--fail {object_id}");
        Workspace project(settings("[build]\nobject_command=" + toml(one) + "\n"));
        approve(project.root, "object_command", one);
        QCOMPARE(project.panel->open_unit(), std::optional<std::string>("u"));
        bool success = true;
        QVERIFY(project.run_build(build::BuildAction::OpenObject, &success));
        QVERIFY(!success);
        QVERIFY(project.panel->output_text().contains("failed for u"));
        QCOMPARE(project.panel->built_unit(), std::optional<std::string>("u"));
        // With only Build everything, F7 runs it, and its failure is project-wide.
        const auto all = app_line("--fail all");
        project.set(settings("[build]\ncommand=" + toml(all) + "\n"));
        approve(project.root, "command", all);
        success = true;
        QVERIFY(project.run_build(build::BuildAction::OpenObject, &success));
        QVERIFY(!success);
        QVERIFY(project.panel->output_text().contains("failed for all"));
        QVERIFY(!project.panel->built_unit());
        // Ctrl+F7 runs Build everything even when there is a command for one object.
        project.set(settings("[build]\nobject_command=" + toml(one) + "\ncommand=" + toml(all) + "\n"));
        QVERIFY(project.run_build(build::BuildAction::OpenObject, &success));
        QCOMPARE(project.panel->built_unit(), std::optional<std::string>("u"));
        QVERIFY(project.run_build(build::BuildAction::Everything, &success));
        QVERIFY(!success);
        QVERIFY(!project.panel->built_unit());
    }
    void diagnostic_preview_current_utf16_and_changed_line()
    {
        QTemporaryDir directory;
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
        pane.append(true, "\n");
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
        QVERIFY(pane->findChild<QLabel*>("buildDiagnosticSummary")->text().contains("not a source file"));
        QVERIFY(QMetaObject::invokeMethod(table, "cellActivated", Qt::DirectConnection, Q_ARG(int, 1), Q_ARG(int, 2)));
        QPointer<QDialog> preview = pane->findChild<QDialog*>("buildDiagnosticSource");
        QVERIFY(preview);
        delete pane;
        QVERIFY(preview.isNull());
    }

    // --- Type builds still pick a compile record ---
    void compile_picker_preserves_configurations_and_cancels_safely()
    {
        QTemporaryDir directory;
        QFile file(directory.filePath("compile_commands.json"));
        const auto entry = [&](const char* option, const char* output) {
            return QJsonObject{{"directory", directory.path()},
                               {"file", "source.cpp"},
                               {"output", output},
                               {"arguments", QJsonArray{"compiler", option, "/c", "source.cpp"}}};
        };
        const auto raw =
            QJsonDocument(QJsonArray{entry("/O2", "unit.obj"), entry("/Od", "unit.obj"), entry("/DOTHER=1", "debug.obj")}).toJson();
        QVERIFY(file.open(QIODevice::WriteOnly));
        QCOMPARE(file.write(raw), qint64(raw.size()));
        file.close();
        CompilePickerUnit unit{settings("[units.u]\nsource_path='source.cpp'\nobject_path='unit.obj'\n"), {"u", {}, {}}};
        QWidget parent;
        QSettings ini;
        const auto before = ini.allKeys();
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
        QCOMPARE(ini.allKeys(), before);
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

    // --- Captures ---
    // DIFFZILLA_BUILD_SETUP_CAPTURE is a folder for the panel, the setup window and the popup in both themes.
    void build_setup_captures_both_themes()
    {
        const auto folder = qEnvironmentVariable("DIFFZILLA_BUILD_SETUP_CAPTURE");
        if (folder.isEmpty())
            QSKIP("Capture destination is opt-in");
        Workspace empty(settings(""));
        empty.panel->resize(900, 420);
        empty.panel->show();
        QTest::keyClicks(empty.find<QLineEdit>("diffBuildSetupCommand"), "nmake /f build.mak {object_rel}");
        const auto line = std::string("nmake /f build.mak {object_rel}");
        Workspace set(settings("rebuilt_root='objects'\n[build]\nobject_command=" + toml(line) + "\ncommand='nmake /f build.mak all'\n"));
        set.panel->resize(900, 420);
        set.panel->show();
        set.find<QPlainTextEdit>("diffBuildOutput")->setPlainText("> nmake /f build.mak u.obj\nMicrosoft (R) Program Maintenance Utility\n");
        auto configuration = testing::with_old_build_table(
            settings("rebuilt_root='objects'\nsource_root='src'\n[build]\nobject_command=" + toml(line) + "\n[units.u]\nbuild_command='nmake special.mak'\n"),
            "all", {"make", {"all"}, "."});
        // A build that is still running, and one that failed with issues.
        const auto hold = app_line("--hold running");
        Workspace running(settings("[build]\nobject_command=" + toml(hold) + "\n"));
        approve(running.root, "object_command", hold);
        running.panel->resize(900, 420);
        running.panel->show();
        running.panel->build(build::BuildAction::OpenObject);
        QTRY_VERIFY_WITH_TIMEOUT(running.find<QPlainTextEdit>("diffBuildOutput")->toPlainText().contains("RUNNING"), 15000);
        const auto failing = app_line("--diagnostics");
        Workspace failed(settings("[build]\nobject_command=" + toml(failing) + "\n"));
        approve(failed.root, "object_command", failing);
        failed.panel->resize(900, 420);
        failed.panel->show();
        bool success = true;
        QVERIFY(failed.run_build(build::BuildAction::OpenObject, &success));
        QVERIFY(!success);
        // The window opens at its own default size.
        BuildSetupWindow window(window_inputs(set.root, configuration));
        window.set_file_system(quiet_files(set.root));
        window.show();
        for (const auto* theme : {"dark-grey", "white"}) {
            apply_theme(theme);
            QTest::qWait(80);
            QVERIFY(empty.panel->grab().save(folder + "/build-panel-setup-" + theme + ".png"));
            QVERIFY(set.panel->grab().save(folder + "/build-panel-" + theme + ".png"));
            QVERIFY(running.panel->grab().save(folder + "/build-panel-running-" + theme + ".png"));
            QVERIFY(failed.panel->grab().save(folder + "/build-panel-failed-" + theme + ".png"));
            child<QLineEdit>(window, "buildSetupEverythingCommand")->setText("nmake {nope}");
            QTest::qWait(20);
            QVERIFY(window.grab().save(folder + "/build-setup-window-" + theme + ".png"));
            // The offscreen screen is short: show the whole window too, with both sections open.
            const auto size = window.size();
            for (const auto* toggle : {"buildSetupObjectOnlyToggle", "buildSetupEnvironmentToggle"})
                if (auto* open = window.findChild<QAbstractButton*>(toggle); open && open->isCheckable() && !open->isChecked())
                    open->click();
            window.resize(size.width(), 1200);
            QTest::qWait(20);
            QVERIFY(window.grab().save(folder + "/build-setup-window-full-" + theme + ".png"));
            for (const auto* toggle : {"buildSetupObjectOnlyToggle", "buildSetupEnvironmentToggle"})
                if (auto* open = window.findChild<QAbstractButton*>(toggle); open && open->isCheckable() && open->isChecked())
                    open->click();
            window.resize(size);
            child<QLineEdit>(window, "buildSetupEverythingCommand")->clear();
            BuildApprovalRequest request;
            request.text = QString::fromStdString(line);
            request.line = "nmake /f build.mak u.obj";
            request.object_label = "u.obj";
            request.resolved_run_in = native(set.root);
            for (const auto changed : {false, true}) {
                if (changed)
                    request.earlier = "nmake /f old.mak {object_rel}";
                QWidget parent;
                QTimer::singleShot(50, &parent, [&] {
                    if (auto* dialog = parent.findChild<QDialog*>("buildApprovalDialog")) {
                        QVERIFY(dialog->grab().save(folder + "/build-approval-" + (changed ? "changed-" : "") + theme + ".png"));
                        dialog->reject();
                    }
                });
                ask_build_approval(&parent, request);
            }
        }
        running.panel->cancel();
        QTRY_VERIFY_WITH_TIMEOUT(!running.panel->running(), 15000);
    }
};
int main(int argc, char** argv)
{
    if (argc == 2 && std::string_view(argv[1]) == "--type-build-lock-folder") {
        const auto directory = diffzilla::detail::type_build_coordination_directory().generic_u8string();
        std::cout.write(reinterpret_cast<const char*>(directory.data()), directory.size());
        return 0;
    }
    // The stand-in for a Watcom compiler: it reports a source with "bad" in it, and otherwise writes the object.
    if (std::filesystem::path(argv[0]).stem() == "wpp386") {
        const auto value = [](const char* name) { return std::filesystem::path(qEnvironmentVariable(name).toStdWString()); };
        const auto root = value("WATCOM");
        if (argc != 4 || !std::filesystem::exists(root / "binnt" / "wpp386.exe") || value("EDPATH") != root / "eddat"
            || !value("INCLUDE").wstring().starts_with((root / "h").wstring() + L";" + (root / "h" / "nt").wstring() + L";")) {
            std::cout << "The environment is wrong\n";
            return 3;
        }
        const std::string source = argv[2];
        std::ifstream file(source, std::ios::binary);
        const std::string text{std::istreambuf_iterator<char>(file), {}};
        if (text.find("bad") != text.npos) {
            std::cout << source << "(1): Warning! W014: (col 5) no reference to symbol 'first' \n"
                      << source << "(2): Error! E029: (col 14) symbol 'bad' has not been declared \n";
            return 1;
        }
        std::ofstream(std::string(argv[3]).substr(4), std::ios::binary) << "new";
        return 0;
    }
#if defined(_WIN32) && defined(_DEBUG)
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
#endif
    if (argc >= 3 && std::string(argv[1]) == "--write") {
        std::ofstream marker(argv[2], std::ios::binary);
        marker << "built";
        marker.close();
        std::cout << std::string(16 * 1024, 'A') << "BUILD-END" << std::flush;
        return 0;
    }
    if (argc == 3 && std::string(argv[1]) == "--hold") {
        std::cout << "RUNNING" << std::flush;
        std::this_thread::sleep_for(std::chrono::seconds(30));
        return 0;
    }
    if (argc == 2 && std::string(argv[1]) == "--first-error") {
        std::cout << "cl /c /errorReport:queue unit.cpp\nunit.cpp\nunit.cpp(3): warning C4244: conversion\n"
                  << "unit.cpp(2,5): error C2065: 'count': undeclared identifier\n"
                  << "unit.cpp(3): error C2143: syntax error\n" << std::flush;
        return 2;
    }
    if (argc == 2 && std::string(argv[1]) == "--error-then-hold") {
        std::cout << "unit.cpp(2): error C2065: 'count': undeclared identifier\n" << std::flush;
        std::this_thread::sleep_for(std::chrono::seconds(30));
        return 2;
    }
    if (argc == 3 && std::string(argv[1]) == "--fail") {
        std::cout << "build failed for " << argv[2] << "\n" << std::flush;
        return 2;
    }
    if (argc == 2 && std::string(argv[1]) == "--error-word") {
        std::cout << "    0 Error(s)\nmake: *** [all] Error 2\nlater error\n" << std::flush;
        return 2;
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
    QCoreApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    QApplication app(argc, argv);
    QCoreApplication::setOrganizationName("diffzilla-tests");
    QCoreApplication::setApplicationName("gui-build");
    QStandardPaths::setTestModeEnabled(true);
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QTemporaryDir ini;
    local_settings_path = ini.path();
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, local_settings_path);
    GuiBuildTests tests;
    return QTest::qExec(&tests, argc, argv);
}
#include "gui_build_tests.moc"
