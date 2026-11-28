#include "gui/metadata_probe.hpp"
#include "gui/window.hpp"
#include "json.hpp"

#include <QApplication>
#include <QCommandLineParser>
#include <QEventLoop>
#include <QLineEdit>
#include <QLabel>
#include <QPushButton>
#include <QScrollArea>
#include <QSettings>
#include <QTableView>
#include <QTabWidget>
#include <QTextBrowser>
#include <QTemporaryDir>
#include <QTimer>
#include <algorithm>
#include <chrono>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>
#include <optional>
#include <memory>
#include <utility>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#endif

namespace {
using namespace diffzilla::gui;
using Json = nlohmann::json;
using Clock = std::chrono::steady_clock;
double milliseconds(Clock::time_point start) { return std::chrono::duration<double, std::milli>(Clock::now() - start).count(); }
std::int64_t ticks() { return std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count(); }
Json process_resources()
{
#ifdef _WIN32
    Json result = Json::object();
    PROCESS_MEMORY_COUNTERS_EX memory{};
    if (GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&memory), sizeof(memory))) {
        result["private_bytes"] = memory.PrivateUsage; result["working_set_bytes"] = memory.WorkingSetSize;
        result["process_peak_working_set_bytes"] = memory.PeakWorkingSetSize;
    }
    DWORD handles = 0;
    if (GetProcessHandleCount(GetCurrentProcess(), &handles)) result["handle_count"] = handles;
    const auto snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snapshot != INVALID_HANDLE_VALUE) {
        THREADENTRY32 entry{}; entry.dwSize = sizeof(entry); std::uint64_t threads = 0;
        if (Thread32First(snapshot, &entry)) do {
            if (entry.th32OwnerProcessID == GetCurrentProcessId()) ++threads;
        } while (Thread32Next(snapshot, &entry));
        CloseHandle(snapshot); result["thread_count"] = threads;
    }
    return result;
#else
    return nullptr;
#endif
}
Json timing(const RequestTiming& t)
{
    Json result{{"sequence", t.sequence}, {"operation", utf8(t.operation)}, {"outcome", utf8(t.outcome)},
        {"native_outcome", utf8(t.native_outcome)}, {"native_started_ns", t.native_started_ns}, {"native_finished_ns", t.native_finished_ns},
        {"revision_preparations", t.revision_preparations}, {"revision_preparation_ms", t.revision_preparation_ms},
        {"preparation_listing_ms", t.preparation_listing_ms}, {"preparation_indexes_ms", t.preparation_indexes_ms},
        {"preparation_catalog_ms", t.preparation_catalog_ms}, {"preparation_listing_wait_ms", t.preparation_listing_wait_ms},
        {"flat_materializations", t.flat_materializations},
        {"catalog_refreshes", t.catalog_refreshes}, {"catalog_refreshed_records", t.catalog_refreshed_records},
        {"queue_ms", t.queue_ms}, {"operation_ms", t.operation_ms}, {"info_ms", t.info_ms},
        {"delivery_queue_ms", t.delivery_queue_ms}, {"delivery_ms", t.delivery_ms}};
    const auto& m = t.metadata_delivery;
    if (m.gui_turns) result["metadata_delivery"] = {{"gui_turns", m.gui_turns}, {"publish_ms", m.publish_ms},
        {"max_turn_ms", m.max_turn_ms}, {"span_ms", m.span_ms}};
    if (t.metadata_watch) {
        const auto& w = *t.metadata_watch;
        result["metadata_watch"] = {{"backend", utf8(w.backend)}, {"input_paths", w.input_paths}, {"active_roots", w.active_roots}, {"native_error", w.native_error}, {"current_paths", w.current_paths}, {"target_paths", w.target_paths},
            {"added_paths", w.added_paths}, {"removed_paths", w.removed_paths},
            {"completed_adds", w.completed_adds}, {"completed_removes", w.completed_removes},
            {"groups", w.groups}, {"max_group_operations", w.max_group_operations},
            {"plan_ms", w.plan_ms}, {"remove_ms", w.remove_ms}, {"add_ms", w.add_ms},
            {"max_group_ms", w.max_group_ms}, {"span_ms", w.span_ms}};
    }
    result["metadata_hint_paths_visited"] = t.metadata_hint_paths_visited;
    const auto& r = t.snapshot_refresh;
    if (r.metadata_ms > 0) result["snapshot_refresh"] = {
        {"preflight_paths_visited", r.preflight_paths_visited}, {"metadata_paths_visited", r.metadata_paths_visited},
        {"files_read", r.files_read}, {"bytes_read", r.bytes_read},
        {"text_validation_input_bytes", r.text_validation_input_bytes}, {"reused_text_bytes", r.reused_text_bytes},
        {"metadata_ms", r.metadata_ms}, {"read_ms", r.read_ms}, {"text_validation_ms", r.text_validation_ms},
        {"compare_ms", r.compare_ms}, {"parse_ms", r.parse_ms}, {"model_reused", r.model_reused}};
    return result;
}

void wait_until(const std::function<bool()>& ready)
{
    QEventLoop loop;
    QTimer poll, timeout;
    poll.setInterval(1); timeout.setSingleShot(true); timeout.setInterval(120000);
    bool expired = false;
    QObject::connect(&poll, &QTimer::timeout, &loop, [&] { if (ready()) loop.quit(); });
    QObject::connect(&timeout, &QTimer::timeout, &loop, [&] { expired = true; loop.quit(); });
    poll.start(); timeout.start();
    if (!ready()) loop.exec();
    if (expired) throw std::runtime_error("GUI benchmark timed out waiting for a result");
}

// The posted callback runs after the QWidget paint handler. This measures Qt
// paint completion on the selected platform, not physical screen presentation.
class PaintProbe final : public QObject {
public:
    std::function<void()> completed;
    bool eventFilter(QObject*, QEvent* event) override
    {
        if (event->type() == QEvent::Paint && completed) {
            QTimer::singleShot(0, this, std::move(completed));
            completed = {};
        }
        return false;
    }
};

// All callbacks use the last-declared context, which disconnects before the
// captured state, timers, paint probe and borrowed window are destroyed.
class RegistrationProbe final {
public:
    RegistrationProbe(MainWindow& window, QString action, double fraction)
        : window_(window), session_(window.session()), action_(std::move(action)), fraction_(fraction)
    {
        listing_ = window.findChild<QTableView*>("listingView");
        if (!listing_) throw std::runtime_error("Missing registration listing widget");
        listing_->viewport()->installEventFilter(&paint_); timer_.setInterval(1);
        QObject::connect(&timer_, &QTimer::timeout, &context_, [this] { tick(); });
        QObject::connect(&session_, &Session::requestMeasured, &context_, [this](const RequestTiming& t) {
            if (sequence_ && t.sequence == sequence_) { root_ = t; delivered_ = ticks(); }
        });
        QObject::connect(&session_, &Session::busyChanged, &context_, [this](bool busy) {
            if (!busy && requested_ && action_ == "cancel" && !idle_) idle_ = ticks();
        });
        QObject::connect(&session_, &Session::pageChanged, &context_, [this] {
            if (!requested_ || action_ != "navigate" || session_.page().pending
                || session_.page().requested.value != 0x2000 || session_.page().rows.empty()) return;
            model_ = ticks();
            paint_.completed = [this] { painted_ = ticks(); tick(); timer_.stop(); };
            listing_->viewport()->update();
        });
        QObject::connect(&session_, &Session::metadataWatchProgress, &context_, [this](qulonglong id, qulonglong done, qulonglong total) {
            if (sequence_ || !total || static_cast<double>(done) / static_cast<double>(total) < fraction_) return;
            sequence_ = id; done_ = done; total_ = total;
            progress_received_ = ticks();
            if (armed_) trigger();
        });
    }
    void finish()
    {
        armed_ = true; armed_at_ = ticks();
        if (sequence_ && !requested_) trigger();
        wait_until([&] {
            return !problem_.isEmpty() || !session_.info().external_problem.isEmpty()
                || (root_ && (action_ == "navigate" ? painted_ != 0 : idle_ != 0 && !session_.busy()));
        });
        if (timer_.isActive()) tick();
        timer_.stop(); paint_.completed = {};
        if (!problem_.isEmpty()) throw std::runtime_error(utf8(problem_));
        if (!session_.info().external_problem.isEmpty()) throw std::runtime_error(utf8(session_.info().external_problem));
        if (session_.info().dirty || session_.info().generation != generation_ || session_.info().can_undo != can_undo_)
            throw std::runtime_error("Registration probe changed draft/history state");
        const auto& root = *root_;
        const bool overlap = root.native_started_ns <= requested_ && requested_ < root.native_finished_ns;
        if (action_ == "navigate") {
            std::cout << Json{{"operation", "gui_navigation_during_registration"}, {"status", "measured"},
                {"samples_ms", {(painted_ - requested_) / 1.0e6}}, {"input_to_model_ms", (model_ - requested_) / 1.0e6},
                {"model_to_paint_ms", (painted_ - model_) / 1.0e6}, {"heartbeat_intervals_ms", heartbeat_}}.dump() << '\n';
        }
        std::cout << Json{{"context", "metadata_registration"}, {"action", utf8(action_)}, {"fraction", fraction_},
            {"requested_ns", requested_}, {"probe_armed_ns", armed_at_}, {"progress_received_ns", progress_received_}, {"reported_completed_at_trigger", done_}, {"reported_total_at_trigger", total_},
            {"overlapped_native", overlap}, {"request", timing(root)}, {"call_ms", call_ms_},
            {"session_busy_at_trigger", busy_}, {"listing_enabled_at_trigger", enabled_},
            {"native_end_after_action_ms", overlap ? Json((root.native_finished_ns - requested_) / 1.0e6) : Json(nullptr)},
            {"delivery_after_action_ms", overlap ? Json((delivered_ - requested_) / 1.0e6) : Json(nullptr)},
            {"cancel_to_mutation_idle_ms", idle_ ? Json((idle_ - requested_) / 1.0e6) : Json(nullptr)},
            {"resources_after", process_resources()},
            {"phase_scope", "Eligible progress is retained until startup/search sampling finishes; actual native overlap determines phase validity"}}
            .dump() << '\n' << std::flush;
    }
private:
    void trigger()
    {
        generation_ = session_.info().generation; can_undo_ = session_.info().can_undo;
        busy_ = session_.busy(); enabled_ = listing_->isEnabled();
        if (session_.info().dirty || busy_) { problem_ = "Registration probe requires a clean idle editor"; return; }
        QString name;
        if (action_ == "cancel") {
            for (const auto& m : session_.info().modules) if (m.id == "module-0") name = m.name;
            if (name.isEmpty()) { problem_ = "Registration probe requires generated module-0"; return; }
        }
        requested_ = ticks(); last_tick_ = requested_; timer_.start();
        const auto began = Clock::now();
        if (action_ == "navigate") window_.navigate(diffzilla::Rva{0x2000});
        else session_.rename_module("module-0", name);
        call_ms_ = milliseconds(began);
    }
    void tick()
    {
        if (!last_tick_) return;
        const auto now = ticks(); heartbeat_.push_back((now - last_tick_) / 1.0e6); last_tick_ = now;
    }
    MainWindow& window_; Session& session_;
    QString action_, problem_; double fraction_ = 0, call_ms_ = 0;
    QTableView* listing_ = nullptr;
    std::uint64_t sequence_ = 0, done_ = 0, total_ = 0, generation_ = 0;
    std::int64_t requested_ = 0, delivered_ = 0, model_ = 0, painted_ = 0, idle_ = 0, last_tick_ = 0, armed_at_ = 0, progress_received_ = 0;
    bool busy_ = false, enabled_ = false, can_undo_ = false, armed_ = false;
    std::optional<RequestTiming> root_;
    std::vector<double> heartbeat_;
    PaintProbe paint_; QTimer timer_; QObject context_;
};

int run(QApplication& app, std::optional<Clock::time_point>& finished_work)
{
    QCommandLineParser parser;
    parser.addHelpOption();
    parser.addOption({"project", "Existing generated project directory", "path"});
    parser.addOption({"image", "Inert image data path", "path"});
    parser.addOption({"iterations", "Search cycles", "count", "9"});
    parser.addOption({"reads", "Also measure navigation and dense symbol/reference inspection"});
    parser.addOption({"edits", "Also measure module rename/undo/redo and restore the saved draft"});
    parser.addOption({"reference-edits", "Also measure adopted rebind/decision edits and their undo without saving"});
    parser.addOption({"structure-edits", "Also measure contribution split and symbol creation/deletion edits and their undo without saving"});
    parser.addOption({"preview", "Also measure a visible generated-reference rebind preview without adoption"});
    parser.addOption({"pages", "Also measure real symbol catalog page buttons with a retained filter"});
    parser.addOption({"long-tasks", "Measure navigation during a mapping check and native discovery cancellation"});
    parser.addOption({"metadata-tasks", "Measure root-check/navigation overlap and cancellation through a no-op mutation"});
    parser.addOption({"metadata-registration", "Act during initial watch registration: navigate or cancel", "action"});
    parser.addOption({"registration-fraction", "Fraction of attempted watch operations before the action", "fraction", "0.75"});
    parser.process(app);
    bool valid = false;
    const auto iterations = parser.value("iterations").toUInt(&valid);
    if (!valid || iterations == 0 || iterations > 1000 || parser.value("project").isEmpty() || parser.value("image").isEmpty())
        throw std::runtime_error("Supply --project, --image and 1..1000 --iterations");
    const auto registration_action = parser.value("metadata-registration");
    bool fraction_valid = false;
    const auto registration_fraction = parser.value("registration-fraction").toDouble(&fraction_valid);
    if ((!registration_action.isEmpty() && registration_action != "navigate" && registration_action != "cancel")
        || !fraction_valid || !(registration_fraction > 0 && registration_fraction <= 1))
        throw std::runtime_error("Registration action must be navigate/cancel and fraction in (0,1]");
    QTemporaryDir settings;
    if (!settings.isValid()) throw std::runtime_error("Cannot isolate GUI benchmark settings");
    QCoreApplication::setOrganizationName("diffzilla-benchmarks");
    QCoreApplication::setApplicationName("gui-latency");
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings.path());
    QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, settings.path());
    qunsetenv("DIFFZILLA_IMAGE");
    MainWindow window;
    auto& session = window.session();
    std::vector<RequestTiming> traces; traces.reserve(4096);
    QStringList errors;
    QObject observation_context;
    QObject::connect(&session, &Session::requestMeasured, &observation_context, [&](const RequestTiming& value) { traces.push_back(value); });
    QObject::connect(&session, &Session::errorOccurred, &observation_context, [&](const QString& value) { errors.push_back(value); });
    session.set_performance_tracing(true);
    window.show();
    auto* search = window.findChild<QLineEdit*>("symbolSearch");
    auto* results = window.findChild<QTableView*>("symbolResults");
    if (!search || !results) throw std::runtime_error("Missing catalog widgets");
    std::unique_ptr<RegistrationProbe> registration;
    if (!registration_action.isEmpty()) registration = std::make_unique<RegistrationProbe>(window, registration_action, registration_fraction);
    const auto opened = Clock::now();
    auto startup_tick = opened;
    std::vector<double> startup_heartbeat;
    QTimer startup_timer; startup_timer.setInterval(1);
    QObject::connect(&startup_timer, &QTimer::timeout, &observation_context, [&] {
        startup_heartbeat.push_back(milliseconds(startup_tick)); startup_tick = Clock::now();
    });
    startup_timer.start();
    window.open_project(parser.value("project"), parser.value("image"));
    wait_until([&] { return !errors.empty() || (session.info().loaded && !session.busy() && !session.symbol_catalog_page().pending
        && session.symbol_catalog_page().request_id != 0 && !session.page().rows.empty()); });
    if (!errors.empty()) throw std::runtime_error(utf8(errors.join("; ")));
    startup_timer.stop();
    startup_heartbeat.push_back(milliseconds(startup_tick));
    Json startup_requests = Json::array();
    for (const auto& request : traces) startup_requests.push_back(timing(request));
    const Json startup = Json{{"operation", "gui_open_to_models"}, {"status", "measured"}, {"samples_ms", {milliseconds(opened)}},
        {"requests", startup_requests}, {"heartbeat_intervals_ms", startup_heartbeat},
        {"note", "Includes startup worker requests; paint measured separately for searches"}};
    std::cout << Json{{"context", "resources_after_open"}, {"resources", process_resources()}}.dump() << '\n' << std::flush;
    const Json context = Json{{"platform", utf8(QApplication::platformName())}, {"paint_scope", "Qt viewport paint handler completed plus queued callback; excludes compositor/display"},
        {"trace_scope", "Opt-in dispatch tracing; synchronous signal/model delivery included; no callback file I/O"},
        {"heartbeat_scope", "1ms timer intervals include OS scheduling/timer granularity; not pure CPU stalls"}};
    const auto measure_search = [&](const char* needle, std::string operation, unsigned iteration) {
        QObject lifetime; PaintProbe probe; results->viewport()->installEventFilter(&probe);
        const auto previous = session.symbol_catalog_page().request_id;
        const auto trace_begin = traces.size();
        const auto input_requested_ns = ticks();
        const auto started = Clock::now();
        auto last_tick = started;
        std::vector<double> heartbeat; heartbeat.reserve(4096);
        QTimer timer; timer.setInterval(1);
        const auto tick = [&] { heartbeat.push_back(milliseconds(last_tick)); last_tick = Clock::now(); };
        QObject::connect(&timer, &QTimer::timeout, &lifetime, tick);
        timer.start();
        bool painted = false;
        double delivered_ms = 0, painted_ms = 0;
        const auto delivery = QObject::connect(&session, &Session::symbolCatalogChanged, &lifetime, [&] {
            const auto& page = session.symbol_catalog_page();
            if (page.pending || page.request_id == 0 || page.request_id == previous) return;
            delivered_ms = milliseconds(started);
            probe.completed = [&] { painted_ms = milliseconds(started); tick(); painted = true; };
            results->viewport()->update();
        });
        search->setText(QString::fromUtf8(needle));
        wait_until([&] { return painted || !errors.empty(); });
        timer.stop(); probe.completed = {}; QObject::disconnect(delivery);
        if (!errors.empty()) throw std::runtime_error(utf8(errors.join("; ")));
        const auto& page = session.symbol_catalog_page();
        if (page.rows.size() > 256 || (std::string_view(needle).find("missing") != std::string_view::npos && page.total != 0))
            throw std::runtime_error("Unexpected GUI catalog result");
        Json requests = Json::array();
        for (auto at = trace_begin; at < traces.size(); ++at) {
            const auto& t = traces[at];
            requests.push_back(timing(t));
        }
        return Json{{"operation", std::move(operation)}, {"status", "measured"},
            {"iteration", iteration}, {"input_requested_ns", input_requested_ns}, {"samples_ms", {painted_ms}}, {"input_to_model_ms", delivered_ms},
            {"model_to_paint_ms", painted_ms - delivered_ms}, {"heartbeat_intervals_ms", heartbeat},
            {"total_matches", page.total}, {"requests", requests}};
    };
    // Measure the real first query before output or priming can hide queued work.
    const auto first_search = measure_search("benchmark-prime-missing", "gui_first_search_after_open", 0);
    std::cout << startup.dump() << '\n' << context.dump() << '\n' << first_search.dump() << '\n' << std::flush;
    for (unsigned i = 0; i < iterations; ++i) for (const auto* needle : {"", "Generated", "missing"})
        std::cout << measure_search(needle, std::string("gui_search_") + (*needle ? needle : "all"), i).dump() << '\n' << std::flush;
    if (registration) registration->finish();
    if (parser.isSet("reads") || parser.isSet("edits") || parser.isSet("reference-edits") || parser.isSet("structure-edits") || parser.isSet("preview") || parser.isSet("pages") || parser.isSet("long-tasks") || parser.isSet("metadata-tasks")) {
        auto* listing = window.findChild<QTableView*>("listingView");
        auto* symbol = window.findChild<QTextBrowser*>("symbolSummary");
        auto* reference = window.findChild<QTextBrowser*>("referenceSummary");
        auto* tabs = window.findChild<QTabWidget*>("inspectorTabs");
        if (!listing || !symbol || !reference || !tabs) throw std::runtime_error("Missing read-workflow widgets");
        using StartSchedule = std::function<void(QObject&, std::function<void()>)>;
        const auto measure_read = [&](const char* name, unsigned iteration, QWidget* surface, auto signal,
                                      const auto& trigger, const auto& ready, const StartSchedule& schedule = {}) {
            QObject lifetime;
            PaintProbe paint;
            surface->installEventFilter(&paint);
            const auto trace_begin = traces.size();
            auto started = Clock::now(); auto last_tick = started;
            std::vector<double> heartbeat; heartbeat.reserve(4096);
            QTimer timer; timer.setInterval(1);
            const auto tick = [&] { heartbeat.push_back(milliseconds(last_tick)); last_tick = Clock::now(); };
            QObject::connect(&timer, &QTimer::timeout, &lifetime, tick);
            bool painted = false, begun = false, model_ready = false;
            double delivered_ms = 0, painted_ms = 0;
            QObject::connect(&session, signal, &lifetime, [&] {
                if (!begun || model_ready || !ready()) return;
                model_ready = true;
                delivered_ms = milliseconds(started);
                paint.completed = [&] {
                    if (painted) return;
                    painted_ms = milliseconds(started); tick(); painted = true;
                };
                surface->update();
            });
            const std::function<void()> begin = [&] {
                if (begun) return;
                begun = true; started = Clock::now(); last_tick = started;
                timer.start(); trigger();
            };
            if (schedule) schedule(lifetime, begin); else begin();
            wait_until([&] { return painted || !errors.empty(); });
            timer.stop(); paint.completed = {}; surface->removeEventFilter(&paint);
            if (!errors.empty()) throw std::runtime_error(utf8(errors.join("; ")));
            if (!model_ready || delivered_ms < 0 || painted_ms < delivered_ms)
                throw std::runtime_error("GUI timing completion is not monotonic");
            Json requests = Json::array();
            for (auto at = trace_begin; at < traces.size(); ++at) {
                const auto& t = traces[at];
                requests.push_back(timing(t));
            }
            std::cout << Json{{"operation", name}, {"status", "measured"}, {"iteration", iteration},
                {"samples_ms", {painted_ms}}, {"input_to_model_ms", delivered_ms}, {"model_to_paint_ms", painted_ms - delivered_ms},
                {"heartbeat_intervals_ms", heartbeat}, {"requests", requests}}.dump() << '\n' << std::flush;
        };
        if (parser.isSet("metadata-tasks")) {
            const auto healthy = [&] {
                if (!errors.empty()) throw std::runtime_error(utf8(errors.join("; ")));
                if (!session.info().external_problem.isEmpty()) throw std::runtime_error(utf8(session.info().external_problem));
            };
            wait_until([&] { return !errors.empty() || (!session.busy() && !session.external_check_pending()); });
            healthy();
            Json initial = Json::array();
            for (const auto& t : traces) if (t.operation.contains("Session::check_external_changes(")) initial.push_back(timing(t));
            std::cout << Json{{"context", "metadata_initial_reconciliation"}, {"requests", initial},
                {"resources_after", process_resources()}, {"generation", session.info().generation}}.dump() << '\n' << std::flush;
            QString original_name;
            for (const auto& m : session.info().modules) if (m.id == "module-0") original_name = m.name;
            if (original_name.isEmpty() || session.info().dirty) throw std::runtime_error("Metadata workflow requires a clean generated module-0");
            const auto generation = session.info().generation;
            const auto can_undo = session.info().can_undo;
            const auto completed = [&](std::uint64_t sequence) { return std::ranges::find(traces, sequence, &RequestTiming::sequence) != traces.end(); };
            const auto receipt = [&](std::uint64_t sequence) {
                const auto found = std::ranges::find(traces, sequence, &RequestTiming::sequence);
                if (found == traces.end()) throw std::runtime_error("Missing metadata trace");
                return *found;
            };
            for (unsigned i = 0; i < iterations; ++i) {
                window.navigate(diffzilla::Rva{0x1000});
                wait_until([&] { return !errors.empty() || (!session.busy() && !session.external_check_pending()
                    && !session.page().pending && session.page().requested.value == 0x1000 && !session.page().rows.empty()); });
                healthy();
                std::uint64_t sequence = 0; std::int64_t requested = 0;
                bool busy = false, enabled = false;
                measure_read("gui_navigation_during_metadata", i, listing->viewport(), &Session::pageChanged,
                    [&] { requested = ticks(); busy = session.busy(); enabled = listing->isEnabled(); window.navigate(diffzilla::Rva{0x2000}); },
                    [&] { return !session.page().pending && session.page().requested.value == 0x2000 && !session.page().rows.empty(); },
                    [&](QObject& lifetime, std::function<void()> begin) {
                        QObject::connect(&session, &Session::requestStarted, &lifetime,
                            [&, begin = std::move(begin)](qulonglong id, const QString& operation) {
                                if (sequence || !operation.contains("Session::check_external_changes(")) return;
                                sequence = id; begin();
                            });
                        session.check_external_changes();
                    });
                wait_until([&] { return completed(sequence) && !session.external_check_pending(); }); healthy();
                const auto root = receipt(sequence);
                std::cout << Json{{"context", "navigation_during_metadata"}, {"iteration", i}, {"request", timing(root)},
                    {"navigation_requested_ns", requested}, {"overlapped_native", root.native_started_ns <= requested && requested < root.native_finished_ns},
                    {"session_busy_at_navigation", busy}, {"listing_enabled_at_navigation", enabled},
                    {"resources_after", process_resources()}}.dump() << '\n' << std::flush;
                QObject lifetime; sequence = 0; std::int64_t cancelled = 0, delivered = 0; double call_ms = 0;
                QObject::connect(&session, &Session::requestMeasured, &lifetime, [&](const RequestTiming& t) {
                    if (t.sequence == sequence) delivered = ticks();
                });
                QObject::connect(&session, &Session::requestStarted, &lifetime, [&](qulonglong id, const QString& operation) {
                    if (sequence || !operation.contains("Session::check_external_changes(")) return;
                    sequence = id; cancelled = ticks(); const auto began = Clock::now();
                    session.rename_module("module-0", original_name); call_ms = milliseconds(began);
                });
                const auto handoff = Clock::now(); session.check_external_changes();
                wait_until([&] { return sequence && completed(sequence) && delivered && !session.busy(); }); healthy();
                const auto task = receipt(sequence);
                const bool overlap = task.native_started_ns <= cancelled && cancelled < task.native_finished_ns;
                std::cout << Json{{"context", "metadata_cancellation"}, {"iteration", i}, {"request", timing(task)},
                    {"cancel_requested_ns", cancelled}, {"cancel_call_ms", call_ms}, {"overlapped_native", overlap},
                    {"native_end_after_cancel_ms", overlap ? Json((task.native_finished_ns - cancelled) / 1.0e6) : Json(nullptr)},
                    {"delivery_after_cancel_ms", overlap ? Json((delivered - cancelled) / 1.0e6) : Json(nullptr)},
                    {"request_to_mutation_idle_ms", milliseconds(handoff)},
                    {"ack_scope", "Cancellation through normal no-op rename admission; native end is distinct from mutation idle"}}.dump() << '\n' << std::flush;
                if (session.info().dirty || session.info().generation != generation || session.info().can_undo != can_undo)
                    throw std::runtime_error("Metadata cancellation changed draft/history state");
            }
        }
        if (parser.isSet("long-tasks")) {
            const auto prepare = [&] {
                window.navigate(diffzilla::Rva{0x1000});
                wait_until([&] { return !errors.empty() || (!session.busy() && !session.page().pending
                    && session.page().requested.value == 0x1000 && !session.page().rows.empty()); });
                if (!errors.empty()) throw std::runtime_error(utf8(errors.join("; ")));
            };
            const auto navigation_ready = [&] {
                return !session.page().pending && session.page().requested.value == 0x2000 && !session.page().rows.empty();
            };
            const auto completed = [&](std::uint64_t sequence) {
                return std::ranges::find(traces, sequence, &RequestTiming::sequence) != traces.end();
            };
            const auto receipt = [&](std::uint64_t sequence) {
                const auto found = std::ranges::find(traces, sequence, &RequestTiming::sequence);
                if (found == traces.end()) throw std::runtime_error("Missing long-task trace receipt");
                return *found;
            };
            for (unsigned i = 0; i < iterations; ++i) {
                prepare();
                const auto generation = session.info().generation;
                {
                    std::uint64_t sequence = 0;
                    std::int64_t requested = 0;
                    bool busy = false, enabled = false;
                    measure_read("gui_navigation_during_check", i, listing->viewport(), &Session::pageChanged,
                        [&] { busy = session.busy(); enabled = listing->isEnabled(); requested = ticks(); window.navigate(diffzilla::Rva{0x2000}); }, navigation_ready,
                        [&](QObject& context, std::function<void()> begin) {
                            QObject::connect(&session, &Session::requestStarted, &context,
                                [&, begin = std::move(begin)](qulonglong id, const QString& operation) {
                                    if (sequence || !operation.contains("Session::check(")) return;
                                    sequence = id; begin();
                                });
                            session.check();
                        });
                    wait_until([&] { return completed(sequence); });
                    const auto check = receipt(sequence);
                    std::cout << Json{{"context", "navigation_during_check"}, {"iteration", i}, {"request", timing(check)},
                        {"navigation_requested_ns", requested}, {"overlapped_native", check.native_started_ns <= requested && requested < check.native_finished_ns},
                        {"session_busy_at_navigation", busy}, {"listing_enabled_at_navigation", enabled}}.dump() << '\n' << std::flush;
                }
                for (const bool mapping_check : {true, false}) {
                    prepare();
                    QObject lifetime;
                    std::uint64_t sequence = 0;
                    std::int64_t delivery = 0;
                    QObject::connect(&session, &Session::requestMeasured, &lifetime, [&](const RequestTiming& value) {
                        if (value.sequence == sequence) delivery = ticks();
                    });
                    std::int64_t cancelled = 0;
                    double call_ms = 0;
                    measure_read(mapping_check ? "gui_navigation_after_check_cancel" : "gui_navigation_after_discovery_cancel", i, listing->viewport(), &Session::pageChanged, [&] {
                        cancelled = ticks(); const auto called = Clock::now(); if (mapping_check) session.cancel_check(); else session.cancel_discovery(); call_ms = milliseconds(called);
                        window.navigate(diffzilla::Rva{0x2000});
                    }, navigation_ready, [&](QObject& context, std::function<void()> begin) {
                        QObject::connect(&session, &Session::requestStarted, &context,
                            [&, begin = std::move(begin)](qulonglong id, const QString& operation) {
                                if (sequence || !operation.contains(mapping_check ? "Session::check(" : "Session::discover_function")) return;
                                sequence = id; begin();
                            });
                        if (mapping_check) session.check(); else session.discover_function(diffzilla::Rva{0x1000});
                    });
                    wait_until([&] { return completed(sequence) && delivery != 0; });
                    const auto task = receipt(sequence);
                    const bool overlap = task.native_started_ns <= cancelled && cancelled < task.native_finished_ns;
                    if (mapping_check) {
                        if (session.check_status().pending || !session.check_status().cancel_requested)
                            throw std::runtime_error("Cancelled mapping check retained incorrect activity state");
                    } else if (session.discovery_result().request_id || session.discovery_result().pending)
                        throw std::runtime_error("Cancelled discovery published a late result");
                    std::cout << Json{{"context", mapping_check ? "check_cancellation" : "discovery_cancellation"}, {"iteration", i}, {"request", timing(task)},
                        {"cancel_requested_ns", cancelled}, {"cancel_call_ms", call_ms}, {"overlapped_native", overlap},
                        {"native_end_after_cancel_ms", overlap ? Json((task.native_finished_ns - cancelled) / 1.0e6) : Json(nullptr)},
                        {"delivery_after_cancel_ms", overlap ? Json((delivery - cancelled) / 1.0e6) : Json(nullptr)},
                        {"ack_scope", "Native operation end/delivery; cancel-call return alone is not acknowledgment"}}.dump() << '\n' << std::flush;
                }
                if (session.info().dirty || session.info().generation != generation)
                    throw std::runtime_error("Readonly long-task characterization mutated its revision");
            }
        }
        if (parser.isSet("pages")) {
            auto* next = window.findChild<QPushButton*>("symbolNextPage");
            auto* previous = window.findChild<QPushButton*>("symbolPreviousPage");
            if (!next || !previous) throw std::runtime_error("Missing symbol catalog page buttons");
            search->setText({});
            wait_until([&] { return !errors.empty() || (!session.symbol_catalog_page().pending
                && session.symbol_catalog_page().total == session.info().symbol_count); });
            if (!errors.empty()) throw std::runtime_error(utf8(errors.join("; ")));
            if (session.symbol_catalog_page().total <= 256) throw std::runtime_error("Paging requires more than one generated page");
            bool forward = true;
            for (unsigned i = 0; i < iterations; ++i) {
                const auto& page = session.symbol_catalog_page();
                if (forward && page.offset + page.rows.size() >= page.total) forward = false;
                if (!forward && !page.offset) forward = true;
                const auto offset = forward ? page.offset + 256 : page.offset - 256;
                auto* button = forward ? next : previous;
                if (!button->isEnabled()) throw std::runtime_error("Expected catalog page button is disabled");
                measure_read("gui_catalog_page", i, results->viewport(), &Session::symbolCatalogChanged,
                    [&] { button->click(); }, [&] {
                        const auto& result = session.symbol_catalog_page();
                        return !result.pending && result.offset == offset && result.total == session.info().symbol_count
                            && result.generation == session.info().generation && !result.rows.empty() && result.rows.size() <= 256;
                    });
            }
        }
        if (parser.isSet("reads")) for (unsigned i = 0; i < iterations; ++i) {
            for (const auto address : {diffzilla::Rva{0x1000}, diffzilla::Rva{0x2000}})
                measure_read(address.value == 0x1000 ? "gui_navigation_code" : "gui_navigation_data", i,
                    listing->viewport(), &Session::pageChanged, [&] { window.navigate(address); }, [&] {
                        return !session.page().pending && session.page().requested == address && !session.page().rows.empty();
                    });
            tabs->setCurrentIndex(2);
            measure_read("gui_symbol_inspection_dense", i, symbol->viewport(), &Session::symbolChanged,
                [&] { session.inspect_symbol(diffzilla::Rva{0x2000}, "symbol-0"); }, [&] {
                    const auto& view = session.symbol_view();
                    return !view.pending && view.symbol && view.symbol->id == "symbol-0";
                });
            if (session.symbol_view().bound_references != session.info().reference_count)
                throw std::runtime_error("Dense inspection lost generated incoming references");
            measure_read("gui_reference_inspection", i, reference->viewport(), &Session::referenceChanged,
                [&] { window.activate_reference("reference-0", diffzilla::Rva{0x2000}); }, [&] {
                    return session.reference() && session.reference()->reference.id == "reference-0";
                });
        }
        if (parser.isSet("preview")) {
            auto* open = window.findChild<QPushButton*>("changeTargetButton");
            auto* cancel = window.findChild<QPushButton*>("cancelTargetButton");
            auto* label = window.findChild<QLabel*>("bindingPreview");
            auto* scroll = window.findChild<QScrollArea*>("referenceScroll");
            if (!open || !cancel || !label || !scroll) throw std::runtime_error("Missing rebind-preview widgets");
            for (unsigned i = 0; i < iterations; ++i) {
                window.activate_reference("reference-0", diffzilla::Rva{0x2000});
                wait_until([&] { return !errors.empty() || (session.reference() && session.reference()->reference.id == "reference-0"); });
                if (!errors.empty()) throw std::runtime_error(utf8(errors.join("; ")));
                open->click();
                wait_until([&] { return !errors.empty() || !session.targets().empty(); });
                if (!errors.empty()) throw std::runtime_error(utf8(errors.join("; ")));
                QCoreApplication::processEvents(); scroll->ensureWidgetVisible(label);
                measure_read("gui_rebind_preview", i, label, &Session::previewChanged,
                    [&] { session.preview_rebind("reference-0", "symbol-1"); }, [&] {
                        return session.preview().target_id == "symbol-1" && session.preview().rebound.has_value();
                    });
                if (session.preview().rebound->addend != -4 || session.preview().intended != diffzilla::Rva{0x2000})
                    throw std::runtime_error("Rebind preview changed the generated intended destination");
                cancel->click();
            }
            if (session.info().dirty) throw std::runtime_error("Preview unexpectedly changed the draft");
        }
        if (parser.isSet("edits")) {
            QString original_name;
            for (const auto& module : session.info().modules) if (module.id == "module-0") original_name = module.name;
            if (original_name.isEmpty()) throw std::runtime_error("Edit workflow requires generated module-0");
            search->setText({}); window.navigate(diffzilla::Rva{0x1000});
            const auto refreshed = [&] {
                const auto generation = session.info().generation;
                return !session.busy() && !session.symbol_catalog_page().pending
                    && session.symbol_catalog_page().generation == generation && session.symbol_catalog_page().request_id != 0
                    && session.symbol_catalog_page().total == session.info().symbol_count
                    && !session.page().pending && session.page().requested.value == 0x1000 && !session.page().rows.empty()
                    && !session.contribution_view().pending && session.contribution_view().generation == generation
                    && !session.symbol_view().pending && session.symbol_view().generation == generation;
            };
            wait_until([&] { return refreshed() || !errors.empty(); });
            if (!errors.empty()) throw std::runtime_error(utf8(errors.join("; ")));
            const auto change = [&](const char* name, unsigned iteration, const QString& expected, bool dirty, const auto& trigger) {
                const auto generation = session.info().generation;
                // Every worker delivery is traced after synchronous widget updates;
                // the first delivery satisfying all revision predicates arms one paint.
                measure_read(name, iteration, results->viewport(), &Session::requestMeasured, trigger,
                    [&] { return session.info().generation > generation && refreshed(); });
                if (session.info().dirty != dirty) throw std::runtime_error("Edit workflow saved-position state differs");
                const auto matches = std::ranges::any_of(session.symbol_catalog_page().rows, [&](const auto& row) {
                    return row.module_id == "module-0" && row.owner == expected;
                });
                if (!matches) throw std::runtime_error("Module rename did not reach the refreshed catalog");
            };
            for (unsigned i = 0; i < iterations; ++i) {
                const auto name = QStringLiteral("Benchmark module %1").arg(i);
                change("gui_module_rename_refreshed", i, name, true, [&] { session.rename_module("module-0", name); });
                change("gui_undo_refreshed", i, original_name, false, [&] { session.undo(); });
                change("gui_redo_refreshed", i, name, true, [&] { session.redo(); });
                change("gui_restore_base_refreshed", i, original_name, false, [&] { session.undo(); });
            }
        }
        if (parser.isSet("reference-edits")) {
            search->setText({}); window.navigate(diffzilla::Rva{0x1000});
            const auto refreshed = [&] {
                const auto generation = session.info().generation;
                return !session.busy() && !session.symbol_catalog_page().pending
                    && session.symbol_catalog_page().generation == generation && session.symbol_catalog_page().request_id != 0
                    && !session.page().pending && session.page().requested.value == 0x1000 && !session.page().rows.empty()
                    && !session.contribution_view().pending && session.contribution_view().generation == generation
                    && !session.symbol_view().pending && session.symbol_view().generation == generation;
            };
            wait_until([&] { return refreshed() || !errors.empty(); });
            if (!errors.empty()) throw std::runtime_error(utf8(errors.join("; ")));
            const auto change = [&](const char* name, unsigned iteration, bool dirty, const auto& trigger) {
                const auto generation = session.info().generation;
                measure_read(name, iteration, results->viewport(), &Session::requestMeasured, trigger,
                    [&] { return session.info().generation > generation && refreshed(); });
                if (!errors.empty()) throw std::runtime_error(utf8(errors.join("; ")));
                if (session.info().dirty != dirty) throw std::runtime_error("Reference edit saved-position state differs");
            };
            for (unsigned i = 0; i < iterations; ++i) {
                change("gui_rebind_refreshed", i, true, [&] { session.rebind("reference-0", "symbol-1"); });
                change("gui_rebind_undo_refreshed", i, false, [&] { session.undo(); });
                change("gui_reject_refreshed", i, true, [&] { session.decide_references({"reference-0"}, diffzilla::ReferenceState::Rejected); });
                change("gui_reject_undo_refreshed", i, false, [&] { session.undo(); });
            }
        }
        if (parser.isSet("structure-edits")) {
            search->setText({}); window.navigate(diffzilla::Rva{0x1000});
            const auto refreshed = [&] {
                const auto generation = session.info().generation;
                return !session.busy() && !session.symbol_catalog_page().pending
                    && session.symbol_catalog_page().generation == generation && session.symbol_catalog_page().request_id != 0
                    && !session.page().pending && session.page().requested.value == 0x1000 && !session.page().rows.empty()
                    && !session.contribution_view().pending && session.contribution_view().generation == generation
                    && !session.symbol_view().pending && session.symbol_view().generation == generation;
            };
            wait_until([&] { return refreshed() || !errors.empty(); });
            if (!errors.empty()) throw std::runtime_error(utf8(errors.join("; ")));
            const auto change = [&](const char* name, unsigned iteration, bool dirty, const auto& trigger) {
                const auto generation = session.info().generation;
                measure_read(name, iteration, results->viewport(), &Session::requestMeasured, trigger,
                    [&] { return session.info().generation > generation && refreshed(); });
                if (!errors.empty()) throw std::runtime_error(utf8(errors.join("; ")));
                if (session.info().dirty != dirty) throw std::runtime_error("Structure edit saved-position state differs");
            };
            const auto contributions = session.info().contribution_count;
            for (unsigned i = 0; i < iterations; ++i) {
                change("gui_split_refreshed", i, true, [&] { session.split_contribution("data-0", diffzilla::Rva{0x2020}); });
                if (session.info().contribution_count != contributions + 1) throw std::runtime_error("Split did not add an allocation");
                // Merging data-0 with its split tail erases the trailing allocation.
                change("gui_merge_refreshed", i, true, [&] { session.merge_contribution("data-0"); });
                if (session.info().contribution_count != contributions) throw std::runtime_error("Merge did not remove the tail");
                change("gui_merge_undo_refreshed", i, true, [&] { session.undo(); });
                change("gui_split_undo_refreshed", i, false, [&] { session.undo(); });
                // A merge erasing a row that is not last: the split tail is
                // followed by a deliberately overlapping allocation.
                change("gui_split_again_refreshed", i, true, [&] { session.split_contribution("data-0", diffzilla::Rva{0x2020}); });
                change("gui_create_contribution_refreshed", i, true, [&] {
                    session.create_contribution("module-0", "data", diffzilla::Rva{0x2000}, 0x2004, diffzilla::SectionKind::Data, true); });
                change("gui_merge_mid_refreshed", i, true, [&] { session.merge_contribution("data-0"); });
                change("gui_merge_mid_undo_refreshed", i, true, [&] { session.undo(); });
                change("gui_create_contribution_undo_refreshed", i, true, [&] { session.undo(); });
                change("gui_split_again_undo_refreshed", i, false, [&] { session.undo(); });
                SymbolEdit edit; edit.name = QStringLiteral("BenchmarkSymbol_%1").arg(i); edit.contribution_id = "data-0";
                edit.rva = diffzilla::Rva{0x2010}; edit.binding = diffzilla::SymbolBinding::External; edit.kind = diffzilla::SymbolKind::Data;
                change("gui_create_symbol_refreshed", i, true, [&] { session.create_symbol(edit); });
                change("gui_create_symbol_undo_refreshed", i, false, [&] { session.undo(); });
                // symbol-1 is unbound and early in the table: later positions all shift.
                change("gui_delete_symbol_refreshed", i, true, [&] { session.delete_symbol("symbol-1"); });
                change("gui_delete_symbol_undo_refreshed", i, false, [&] { session.undo(); });
                // An allocation edit at its address: data-0 becomes read-only data.
                ContributionEdit allocation;
                allocation.contribution_id = "data-0"; allocation.module_id = "module-0"; allocation.section_id = "data";
                allocation.kind = diffzilla::SectionKind::ReadOnlyData; allocation.alignment = 4;
                allocation.start = diffzilla::Rva{0x2000}; allocation.end = 0x2040;
                change("gui_edit_contribution_refreshed", i, true, [&] { session.update_contribution(allocation); });
                change("gui_edit_contribution_undo_refreshed", i, false, [&] { session.undo(); });
                std::cout << Json{{"context", "resources_after_structure_iteration"}, {"iteration", i},
                    {"resources", process_resources()}}.dump() << '\n' << std::flush;
            }
        }
    }
    std::cout << Json{{"context", "resources_at_end"}, {"resources", process_resources()}}.dump() << '\n' << std::flush;
    if (registration || parser.isSet("metadata-tasks")) {
        std::cout << Json{{"context", "resources_before_shutdown"}, {"resources", process_resources()}}.dump() << '\n' << std::flush;
        finished_work = Clock::now();
    }
    return 0;
}
}
int main(int argc, char** argv)
{
    if (!qEnvironmentVariableIsSet("QT_QPA_PLATFORM")) qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    try {
        std::optional<Clock::time_point> finished_work;
        const auto result = run(app, finished_work);
        if (finished_work) std::cout << Json{{"context", "gui_post_work_shutdown"}, {"samples_ms", {milliseconds(*finished_work)}},
            {"scope", "Run-local/window/Session worker destruction; excludes final QApplication teardown and process exit"}}.dump() << '\n' << std::flush;
        return result;
    }
    catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
