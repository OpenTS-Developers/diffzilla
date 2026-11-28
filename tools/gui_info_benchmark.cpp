#include "gui/session.hpp"
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QSettings>
#include <QTemporaryDir>
#include <QTimer>
#include <algorithm>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <tuple>
#ifdef _WIN32
#include <Windows.h>
#include <Psapi.h>
#endif
using namespace diffzilla;
using namespace diffzilla::gui;
namespace {
template<class Predicate> void wait_for(Predicate predicate) {
    if (predicate()) return;
    QEventLoop loop; QTimer poll, deadline; bool expired = false;
    QObject::connect(&poll, &QTimer::timeout, &loop, [&] { if (predicate()) loop.quit(); });
    QObject::connect(&deadline, &QTimer::timeout, &loop, [&] { expired = true; loop.quit(); });
    poll.start(1); deadline.setSingleShot(true); deadline.start(60000); loop.exec();
    if (expired || !predicate()) throw std::runtime_error("info benchmark observation timed out");
}
}
int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    QCoreApplication::setOrganizationName("diffzilla-performance");
    QCoreApplication::setApplicationName("gui-info-benchmark");
    QTemporaryDir settings;
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings.path());
    QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, settings.path());
    try {
        const auto args = app.arguments();
        if (args.size() != 4) throw std::runtime_error("use --generate project population, or --run project samples");
        bool valid = false; const auto count = args[3].toUInt(&valid);
        if (!valid || !count) throw std::runtime_error("positive count required");
        if (args[1] == "--generate") {
            if (count > 4096) throw std::runtime_error("fixture module limit is 4096");
            Project project; project.id = "info-project"; project.name = "Information benchmark";
            project.image = {"image", "metadata-only", std::string(64, 'a'), 0x400000, 0x3000};
            project.sections = {{"section", ".all", Rva{0x1000}, 0x3000}};
            for (unsigned i = 0; i < count; ++i) {
                const auto id = "module-" + std::to_string(i);
                project.modules.push_back({id, "Module " + std::to_string(count - i), id + ".obj", "modules/" + id + ".toml"});
            }
            std::filesystem::create_directories(native_path(args[2]).parent_path());
            save_project_new(project, native_path(args[2])); return 0;
        }
        if (args[1] != "--run" || count > 1000) throw std::runtime_error("invalid mode or sample count");
        Session session; session.set_performance_tracing(true);
        std::vector<RequestTiming> timings; QString error;
        QObject::connect(&session, &Session::requestMeasured, &app, [&](const RequestTiming& value) { timings.push_back(value); });
        QObject::connect(&session, &Session::errorOccurred, &app, [&](const QString& value) { error = value; });
        session.open(args[2]);
        wait_for([&] { return session.info().loaded && !session.busy(); });
        wait_for([&] { return std::any_of(timings.begin(), timings.end(), [](const auto& row) {
            return row.operation.contains("Session::check_external_changes") && row.outcome == "delivered";
        }); });
        if (!error.isEmpty() || session.info().stale || !session.info().external_problem.isEmpty()
            || session.info().external_digest != session.info().digest) throw std::runtime_error("initial reconciliation did not settle");
        unsigned stopped = 0;
        for (auto* timer : session.findChildren<QTimer*>())
            if (timer->thread() == QThread::currentThread() && timer->isActive()) { timer->stop(); ++stopped; }
        const auto population = session.info().modules.size();
        if (session.info().module_summaries.size() != population || session.info().sections.size() != 1)
            throw std::runtime_error("fixture information is incomplete");
        if (!std::ranges::is_sorted(session.info().modules, [](const auto& a, const auto& b) {
            return std::tie(a.name, a.id) < std::tie(b.name, b.id);
        })) throw std::runtime_error("module order changed");
        std::cout << "{\"operation\":\"scope\",\"population\":" << population << ",\"timers_stopped\":" << stopped << "}\n";
        for (unsigned i = 0; i < count; ++i) {
            const auto begin = timings.size(); session.enqueue([] {});
            wait_for([&] { return std::any_of(timings.begin() + begin, timings.end(), [](const auto& row) {
                return row.operation.contains("Session::enqueue") && row.outcome == "delivered";
            }); });
            const auto found = std::find_if(timings.begin() + begin, timings.end(), [](const auto& row) {
                return row.operation.contains("Session::enqueue") && row.outcome == "delivered";
            });
            if (!error.isEmpty() || session.info().modules.size() != population || session.info().dirty)
                throw std::runtime_error("read changed information");
            std::cout << "{\"operation\":\"info_read\",\"population\":" << population << ",\"iteration\":" << i
                << ",\"info_ms\":" << found->info_ms << ",\"delivery_ms\":" << found->delivery_ms << ",\"queue_ms\":" << found->queue_ms;
#ifdef DIFFZILLA_INFO_CACHE_STATS
            std::cout << ",\"snapshots_prepared\":" << found->info_snapshots_prepared
                << ",\"catalog_records\":" << found->info_catalog_records
                << ",\"history_labels\":" << found->info_history_labels;
#endif
            std::cout << "}\n";
        }
#ifdef _WIN32
        PROCESS_MEMORY_COUNTERS_EX memory{}; memory.cb = sizeof(memory);
        if (GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&memory), sizeof(memory)))
            std::cout << "{\"operation\":\"process_resources\",\"working_set\":" << memory.WorkingSetSize
                << ",\"peak_working_set\":" << memory.PeakWorkingSetSize << ",\"private_bytes\":" << memory.PrivateUsage << "}\n";
#endif
        return 0;
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
