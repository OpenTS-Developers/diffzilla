// Times the comparison workspace on a real project: opening it, the first project comparison, and the refresh
// after a mapping edit. Run it on a copy of the project, since comparing writes caches under .local.
//   diffzilla_gui_project_timing PROJECT ORIGINAL_EXE OBJECTS_FOLDER [MODULE_ID]
#include "gui/theme.hpp"
#include "gui/window.hpp"
#include "json.hpp"
#include <QAction>
#include <QApplication>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QLabel>
#include <QRegularExpression>
#include <QSettings>
#include <QTableView>
#include <QTemporaryDir>
#include <QTimer>
#include <algorithm>
#include <iostream>
#include "gui_compare_access.hpp"
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <psapi.h>
#endif
namespace compare = diffzilla::testing::compare;

namespace
{
using namespace diffzilla;
using namespace diffzilla::gui;
using Json = nlohmann::json;

void require(bool value, const char* why)
{
    if (!value)
        throw std::runtime_error(why);
}
bool wait_until(const std::function<bool()>& ready, int milliseconds)
{
    QEventLoop loop;
    QTimer poll;
    QObject::connect(&poll, &QTimer::timeout, &loop, [&] {
        if (ready())
            loop.quit();
    });
    poll.start(5);
    QTimer::singleShot(milliseconds, &loop, &QEventLoop::quit);
    if (!ready())
        loop.exec();
    return ready();
}
// Private bytes of this process, in MiB.
qint64 private_mb()
{
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS_EX counters{};
    if (K32GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&counters), sizeof(counters)))
        return static_cast<qint64>(counters.PrivateUsage / (1024 * 1024));
#endif
    return -1;
}
// One wait for "Ready:", with when the last object finished and how long the window stopped answering.
Json timed(QLabel& status, const std::function<void()>& start, const QString& before)
{
    static const QRegularExpression all_inputs("Comparing: (\\d+) / \\1 inputs");
    QElapsedTimer run, gap;
    qint64 longest = 0, blocked = 0, inputs_done = -1, inputs_done_mb = -1, peak_mb = 0, peak_at = 0;
    const auto start_mb = private_mb();
    unsigned tick = 0;
    QTimer ticks;
    QObject::connect(&ticks, &QTimer::timeout, &ticks, [&] {
        const auto waited = gap.restart();
        longest = std::max(longest, waited);
        if (waited > 100)
            blocked += waited;
        if (inputs_done < 0 && all_inputs.match(status.text()).hasMatch()) {
            inputs_done = run.elapsed();
            inputs_done_mb = private_mb();
        }
        if (++tick % 20 == 0)
            if (const auto now = private_mb(); now > peak_mb) {
                peak_mb = now;
                peak_at = run.elapsed();
            }
    });
    run.start();
    gap.start();
    ticks.start(5);
    start();
    const bool done = wait_until([&] { return status.text().startsWith("Ready:") && status.text() != before; }, 3600000);
    ticks.stop();
    return {{"finished", done},
            {"elapsed_ms", run.elapsed()},
            {"all_inputs_compared_ms", inputs_done},
            {"private_mb", {{"start", start_mb}, {"all_inputs_compared", inputs_done_mb}, {"end", private_mb()},
                            {"peak", peak_mb}, {"peak_at_ms", peak_at}}},
            {"window_blocked_ms", blocked},
            {"longest_stall_ms", longest},
            {"status", status.text().toStdString()}};
}
Json run(const QStringList& args)
{
    Json out;
    QElapsedTimer opening;
    opening.start();
    MainWindow mapper;
    auto& session = mapper.session();
    mapper.open_project(args[1], args[2]);
    require(wait_until([&] { return session.info().loaded && !session.busy(); }, 600000), "The mapping did not open");
    out["open_project_ms"] = opening.elapsed();
    out["open_project_private_mb"] = private_mb();
    mapper.findChild<QAction*>("showImageDiffAction")->trigger();
    QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                              Q_ARG(Qt::ApplicationState, Qt::ApplicationActive));
    auto window = compare::project(mapper);
    require(window != nullptr, "Missing comparison workspace");
    window->show();
    auto* status = window.status();
    require(status, "Missing status label");
    out["first_comparison"] = timed(*status, [&] { window.open_root(args[3]); }, {});
    if (auto* rows = window.project_rows(); rows && rows->model())
        out["rows"] = rows->model()->rowCount();
    if (args.size() > 4) {
        const auto before = status->text();
        out["after_mapping_edit"] =
            timed(*status, [&] { session.rename_module(args[4].toStdString(), "Timing label"); }, before);
    }
    return out;
}
} // namespace
int main(int argc, char** argv)
{
    if (!qEnvironmentVariableIsSet("QT_QPA_PLATFORM"))
        qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    try {
        require(argc >= 4, "Usage: diffzilla_gui_project_timing PROJECT ORIGINAL_EXE OBJECTS_FOLDER [MODULE_ID]");
        QTemporaryDir settings;
        require(settings.isValid(), "Cannot isolate preferences");
        QCoreApplication::setOrganizationName("diffzilla-tests");
        QCoreApplication::setApplicationName("project-timing");
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings.path());
        QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, settings.path());
        apply_saved_theme();
        std::cout << run(app.arguments()).dump(2) << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
