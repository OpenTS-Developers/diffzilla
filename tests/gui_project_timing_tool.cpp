// Times the comparison workspace on a real project: opening it, the first project comparison, a refresh with
// nothing changed, the refresh after a mapping edit, and reopening the project. Each run reports the time per part, the cache
// counters and how many rows have current scores. Run it on a copy of the project, since comparing writes caches under .local.
//   diffzilla_gui_project_timing PROJECT ORIGINAL_EXE OBJECTS_FOLDER [MODULE_ID]
#include "gui/theme.hpp"
#include "gui/window.hpp"
#include "json.hpp"
#include "diff_image_comparison_cache.hpp"
#include "diff_image_normalization_cache.hpp"
#include "gui/project_page.hpp"
#include "gui/project_scores.hpp"
#include <QJsonArray>
#include <QJsonObject>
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
#include <cmath>
#include <filesystem>
#include <map>
#include <mutex>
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
using Parts = std::map<std::string, ProjectRunTimes::Part, std::less<>>;
Parts parts_now(ProjectRunTimes& times)
{
    const std::lock_guard lock(times.mutex);
    return times.parts;
}
// How often "scores_out_of_date" is set anywhere in the report.
qint64 out_of_date(const QJsonValue& value)
{
    qint64 count = 0;
    if (value.isArray())
        for (const auto& item : value.toArray())
            count += out_of_date(item);
    else if (value.isObject()) {
        const auto object = value.toObject();
        for (auto at = object.begin(); at != object.end(); ++at)
            count += at.key() == "scores_out_of_date" ? (at.value().toBool() ? 1 : 0) : out_of_date(at.value());
    }
    return count;
}
// One wait for "Ready:", with when the last object finished and how long the window stopped answering.
Json timed(std::string_view name, ProjectPage& page, ProjectRunTimes& times, QLabel& status, const std::function<void()>& start)
{
    using Probe = diffzilla::testing::compare::WorkerProbe;
    const auto parts_before = parts_now(times);
    const auto normal_before = Probe::normalization_cache(page)->stats();
    const auto compared_before = Probe::comparison_cache(page)->stats();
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
    const std::weak_ptr<const ImageDiffFrame> previous_frame = page.published_frame();
    std::cerr << name << " started\n";
    start();
    const bool done = wait_until([&] {
        const auto frame = page.published_frame();
        return frame && status.text().startsWith("Ready:") &&
            (previous_frame.owner_before(frame) || frame.owner_before(previous_frame));
    }, 600000);
    ticks.stop();
    const auto elapsed = run.elapsed();
    std::cerr << name << (done ? " reached " : " stopped at ") << status.text().toStdString() << " in " << elapsed << " ms\n";
    const auto ready_mb = private_mb();
    qint64 store_peak = ready_mb;
    const auto store_finished = wait_until([&] {
        store_peak = std::max(store_peak, private_mb());
        return Probe::store_idle(page);
    }, 600000);
    require(store_finished, "The image result store writer did not finish");
    const auto store_wait = run.elapsed() - elapsed;
    Json parts = Json::object();
    double worker_ms = 0, window_ms = 0;
    for (const auto& [name, part] : parts_now(times)) {
        const auto old = parts_before.find(name);
        const auto count = part.count - (old == parts_before.end() ? 0 : old->second.count);
        const auto ms = std::chrono::duration<double, std::milli>(
                            part.time - (old == parts_before.end() ? std::chrono::nanoseconds{} : old->second.time)).count();
        if (!count)
            continue;
        parts[name] = {{"count", count}, {"ms", std::llround(ms)}};
        if (name != "store report" && name != "read report history")
            (name == "show frame" ? window_ms : worker_ms) += ms;
    }
    const auto normal = Probe::normalization_cache(page)->stats();
    const auto compared = Probe::comparison_cache(page)->stats();
    Json frame_facts;
    if (const auto frame = page.published_frame()) {
        const auto summary = frame->document["summary"].toObject();
        frame_facts = {{"objects", summary["inputs"].toInteger()}, {"paired", summary["paired"].toInteger()},
                       {"exact", summary["matched"].toInteger()}, {"differing", summary["differing"].toInteger()},
                       {"unfinished", summary["incomplete"].toInteger()},
                       {"scores_out_of_date", out_of_date(frame->document)},
                       {"comparisons_reused", frame->comparisons_reused}, {"comparisons_computed", frame->comparisons_computed},
                       {"normalizations_reused", frame->normalizations_reused},
                       {"normalizations_computed", frame->normalizations_computed},
                       {"objects_from_store", frame->from_disk ? summary["inputs"].toInteger() : 0}};
    }
    if (store_wait)
        std::cerr << name << " background wait " << store_wait << " ms\n";
    return {{"finished", done},
            {"parts", parts},
            {"worker_ms", std::llround(worker_ms)},
            {"between_steps_ms", elapsed - std::llround(worker_ms) - std::llround(window_ms)},
            {"normalization_cache", {{"entries", normal.entries}, {"mb", normal.bytes / (1024 * 1024)},
                                     {"hits", normal.hits - normal_before.hits}, {"misses", normal.misses - normal_before.misses},
                                     {"invalidated", normal.invalidated - normal_before.invalidated},
                                     {"evicted", normal.evicted - normal_before.evicted},
                                     {"not_retained", normal.not_retained - normal_before.not_retained},
                                     {"stale", normal.stale - normal_before.stale}}},
            {"comparison_cache", {{"entries", compared.entries}, {"mb", compared.bytes / (1024 * 1024)},
                                  {"hits", compared.hits - compared_before.hits},
                                  {"computed", compared.computed - compared_before.computed},
                                  {"evicted", compared.evicted - compared_before.evicted},
                                  {"not_retained", compared.not_retained - compared_before.not_retained}}},
            {"frame", frame_facts},
            {"elapsed_ms", elapsed},
            {"store_wait_ms", store_wait},
            {"all_inputs_compared_ms", inputs_done},
            {"private_mb", {{"start", start_mb}, {"all_inputs_compared", inputs_done_mb}, {"end", ready_mb},
                            {"peak", std::max(peak_mb, ready_mb)}, {"peak_at_ms", ready_mb > peak_mb ? elapsed : peak_at},
                            {"store_peak", store_peak}}},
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
    auto& page = window.project_page();
    const auto times = diffzilla::testing::compare::WorkerProbe::time_runs(page);
    out["first_comparison"] = timed("first_comparison", page, *times, *status, [&] { window.open_root(args[3]); });
    if (auto* rows = window.project_rows(); rows && rows->model())
        out["rows"] = rows->model()->rowCount();
    const auto store = native_path(args[1]) / ".local/diffzilla/diff/cache/image";
    if (std::filesystem::is_directory(store)) {
        std::uintmax_t bytes = 0;
        std::size_t files = 0;
        for (const auto& entry : std::filesystem::recursive_directory_iterator(store))
            if (entry.is_regular_file()) { bytes += entry.file_size(); ++files; }
        out["store_after_first_comparison"] = {{"files", files}, {"bytes", bytes}};
    }
    {
        MainWindow reopened_mapper;
        auto& reopened_session = reopened_mapper.session();
        reopened_mapper.open_project(args[1], args[2]);
        require(wait_until([&] { return reopened_session.info().loaded && !reopened_session.busy(); }, 600000),
                "The mapping did not reopen");
        reopened_mapper.findChild<QAction*>("showImageDiffAction")->trigger();
        QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                                  Q_ARG(Qt::ApplicationState, Qt::ApplicationActive));
        auto reopened = compare::project(reopened_mapper);
        require(reopened && reopened.status(), "Missing reopened comparison workspace or status");
        reopened->show();
        auto& reopened_page = reopened.project_page();
        const auto reopened_times = compare::WorkerProbe::time_runs(reopened_page);
        out["reopened"] = timed("reopened", reopened_page, *reopened_times, *reopened.status(), [&] { reopened.open_root(args[3]); });
    }
    QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                              Q_ARG(Qt::ApplicationState, Qt::ApplicationActive));
    out["nothing_changed"] = timed("nothing_changed", page, *times, *status, [&] { page.refresh_everything(); });
    if (args.size() > 4) {
        out["after_mapping_edit"] = timed("after_mapping_edit", page, *times, *status,
                                          [&] { session.rename_module(args[4].toStdString(), "Timing label"); });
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
