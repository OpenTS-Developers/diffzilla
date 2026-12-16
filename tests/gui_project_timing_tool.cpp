// Times the comparison workspace on a real project: opening it, the first project comparison, a refresh with
// nothing changed, the refresh after a mapping edit, and reopening the project. Each run reports the time per part, the cache
// counters and how many rows have current scores. Run it on a copy of the project, since comparing writes caches under .local.
//   diffzilla_gui_project_timing PROJECT ORIGINAL_EXE OBJECTS_FOLDER [MODULE_ID [--verify-labels OUTPUT_FOLDER]]
// Verification saves the renamed mapping in the project copy.
// Survey scenarios use the configured rebuilt folder. Only rebuild scenarios replace a file, and only in
// D:\tmp\ts-gui-timing\survey-objects or the folder that DIFFZILLA_SURVEY_DISPOSABLE_OBJECTS names.
#include "gui/theme.hpp"
#include "gui/window.hpp"
#include "json.hpp"
#include "diff_image_comparison_cache.hpp"
#include "diff_image_dependencies_builder.hpp"
#include "diff_image_normalization_cache.hpp"
#include "diff_image_object_result.hpp"
#include "diff_image_store.hpp"
#include "diff_replica_routes.hpp"
#include "gui/final_outputs.hpp"
#include "gui/function_diff_view.hpp"
#include "gui/output_read_coordinator.hpp"
#include "gui/pair_candidate_list.hpp"
#include "gui/project_page.hpp"
#include "gui/project_scores.hpp"
#include "gui/symbol_page.hpp"
#include "output_reads.hpp"
#include <QJsonArray>
#include <QJsonObject>
#include <QAction>
#include <QApplication>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QDir>
#include <QCheckBox>
#include <QCryptographicHash>
#include <QDialog>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QLabel>
#include <QListWidget>
#include <QPushButton>
#include <QScrollBar>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSettings>
#include <QSet>
#include <set>
#include <QTableView>
#include <QTableWidget>
#include <QTreeView>
#include <QTemporaryDir>
#include <QTimer>
#include <algorithm>
#include <cmath>
#include <filesystem>
#include <map>
#include <mutex>
#include <thread>
#include <iostream>
#include "gui_compare_access.hpp"
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#endif
namespace compare = diffzilla::testing::compare;

namespace
{
using namespace diffzilla;
using namespace diffzilla::gui;
using Json = nlohmann::json;
using Probe = compare::WorkerProbe;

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
qint64 private_bytes()
{
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS_EX counters{};
    if (K32GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&counters), sizeof(counters)))
        return static_cast<qint64>(counters.PrivateUsage);
#endif
    return -1;
}
// Working set of this process, in bytes.
qint64 working_set_bytes()
{
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS counters{};
    if (K32GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof(counters)))
        return static_cast<qint64>(counters.WorkingSetSize);
#endif
    return -1;
}
qint64 private_mb()
{
    const auto bytes = private_bytes();
    return bytes < 0 ? bytes : bytes / (1024 * 1024);
}

bool survey_quiet_phases()
{
    return qEnvironmentVariableIntValue("DIFFZILLA_SURVEY_QUIET_PHASES") == 1;
}

bool other_build_or_test()
{
#ifdef _WIN32
    const auto processes = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (processes == INVALID_HANDLE_VALUE)
        return true;
    PROCESSENTRY32W process{};
    process.dwSize = sizeof(process);
    bool busy = false;
    for (auto found = Process32FirstW(processes, &process); found && !busy; found = Process32NextW(processes, &process))
        for (const auto* name : {L"cl.exe", L"link.exe", L"nmake.exe", L"ctest.exe", L"cmake.exe"})
            if (_wcsicmp(process.szExeFile, name) == 0) {
                busy = true;
                break;
            }
    CloseHandle(processes);
    return busy;
#else
    return false;
#endif
}

void wait_for_survey_quiet(std::string_view phase)
{
    if (!survey_quiet_phases())
        return;
    std::cerr << phase << " waiting for a quiet host\n";
    auto next = std::chrono::steady_clock::time_point{};
    int quiet = 0;
    require(wait_until([&] {
        const auto now = std::chrono::steady_clock::now();
        if (now >= next) {
            quiet = other_build_or_test() ? 0 : quiet + 1;
            next = now + std::chrono::seconds(1);
        }
        return quiet == 3;
    }, 900000), "The host did not become idle");
}

// Sample independently of the GUI event loop, including during a long frame publication.
struct PrivatePeak {
    const bool watch_host = survey_quiet_phases();
    std::atomic<qint64> peak{private_bytes()};
    std::atomic<qint64> peak_working_set{working_set_bytes()};
    std::atomic<bool> overlapped{false};
    std::jthread sampler{[this](std::stop_token stop) {
        unsigned tick = 0;
        while (!stop.stop_requested()) {
            peak.store(std::max(peak.load(), private_bytes()));
            peak_working_set.store(std::max(peak_working_set.load(), working_set_bytes()));
            if (watch_host && !overlapped.load() && tick++ % 5 == 0 && other_build_or_test())
                overlapped.store(true);
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }
    }};
};

using Parts = std::map<std::string, ProjectRunTimes::Part, std::less<>>;
Parts parts_now(ProjectRunTimes& times)
{
    const std::lock_guard lock(times.mutex);
    return times.parts;
}
Json part_delta(const Parts& before, const Parts& after)
{
    Json parts = Json::object();
    for (const auto& [name, part] : after) {
        const auto old = before.find(name);
        const auto count = part.count - (old == before.end() ? 0 : old->second.count);
        if (!count)
            continue;
        const auto elapsed = part.time - (old == before.end() ? std::chrono::nanoseconds{} : old->second.time);
        parts[name] = {{"count", count},
                       {"ms", std::llround(std::chrono::duration<double, std::milli>(elapsed).count())}};
    }
    return parts;
}
Json replica_preparation_since(diff::ReplicaPreparationStats before)
{
    const auto after = diff::replica_preparation_stats();
    return {{"count", after.preparations - before.preparations},
            {"ms", (after.nanoseconds - before.nanoseconds) / 1000000.0},
            {"input_digest_ms", (after.input_digest_ns - before.input_digest_ns) / 1000000.0},
            {"retained_bytes", after.retained_bytes},
            {"groups_prepared", after.groups_prepared - before.groups_prepared},
            {"groups_reused", after.groups_reused - before.groups_reused},
            {"data_ms", (after.data_ns - before.data_ns) / 1000000.0},
            {"lifecycle_ms", (after.lifecycle_ns - before.lifecycle_ns) / 1000000.0},
            {"policy_ms", (after.policy_ns - before.policy_ns) / 1000000.0}};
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
Json census_frame(const ImageDiffFrame& frame)
{
    std::size_t cbor = 0;
    if (frame.object_results)
        for (const auto& [id, entry] : frame.object_results->entries)
            cbor += entry.result->rows.capacity();
    const auto create_module = frame.inputs.create_module_capture();
    return {{"raw_qt_rows", frame.document["symbols"].toArray().size()},
            {"workspace_rows", frame.symbols.size()},
            {"separately_stored_workspace_rows", frame.symbols.extra_count()},
            {"native_report_capacity", frame.native_report ? frame.native_report->json.capacity() : 0},
            {"object_results_bytes", frame.retained_object_result_bytes},
            {"cbor_rows_capacity", cbor},
            {"coff_bytes", frame.inputs.retained_bytes()},
            {"input_metadata_bytes", frame.inputs.metadata_bytes()},
            {"create_module_bytes", create_module ? create_module->retained_bytes : 0},
            {"mapping_record_digests_reused", create_module ? create_module->record_digests_reused : 0},
            {"details_bytes", frame.details.retained_bytes()},
            {"mapping_generation", frame.capture.generation},
            {"mapping_has_unsaved_changes", frame.unsaved_mapping},
            {"saved_revision_retained", frame.capture.draft_base.has_value()},
            {"parsed_report_reused", frame.report_document_reused},
            {"metadata_basis", bool(frame.metadata_basis)},
            {"store_label_basis", bool(frame.store_label_basis)},
            {"store_label_pending_bytes", frame.store_label_basis ? frame.store_label_basis->pending_bytes() : 0}};
}

Json timed(std::string_view name, ProjectPage& page, ProjectRunTimes& times, QLabel& status,
           const std::function<void()>& start, const QString* session_error = nullptr,
           const std::function<bool()>& scores_ready = {}, const std::function<bool()>& ready_override = {})
{
    PrivatePeak private_peak;
    const auto replicas_before = diff::replica_preparation_stats();
    const auto parts_before = parts_now(times);
    const auto normal_before = Probe::normalization_cache(page)->stats();
    const auto compared_before = Probe::comparison_cache(page)->stats();
    static const QRegularExpression all_inputs("Comparing: (\\d+) / \\1 inputs");
    QElapsedTimer run, gap;
    Json census = Json::array();
    const auto normalization = Probe::normalization_cache(page);
    const auto comparison = Probe::comparison_cache(page);
    const auto capture = [&](std::string_view phase, const ImageDiffFrame* frame, const ImageDiffFrame* previous,
                             std::size_t native_rows, std::size_t report_capacity) {
        Json point{{"phase", phase}, {"ms", run.elapsed()}, {"private_bytes", private_bytes()},
                   {"native_dom_rows", native_rows}, {"report_json_capacity", report_capacity},
                   {"normalization_bytes", normalization->stats().bytes}, {"comparison_bytes", comparison->stats().bytes}};
        if (frame) point["frame"] = census_frame(*frame);
        if (previous) point["previous_frame"] = census_frame(*previous);
        census.push_back(std::move(point));
    };
    struct ClearCensus {
        ProjectRunTimes& times;
        ~ClearCensus()
        {
            std::lock_guard lock(times.memory_mutex);
            times.memory = {};
        }
    } clear_census{times};
    qint64 longest = 0, blocked = 0, inputs_done = -1, inputs_done_mb = -1, peak_mb = 0, peak_at = 0;
    qint64 next_progress = 30000;
    const auto start_mb = private_mb();
    unsigned tick = 0;
    qint64 scores_ms = -1;
    const auto observe_scores = [&] {
        if (scores_ready && scores_ms < 0 && scores_ready())
            scores_ms = run.elapsed();
    };
    QTimer ticks;
    QObject::connect(&ticks, &QTimer::timeout, &ticks, [&] {
        const auto waited = gap.restart();
        longest = std::max(longest, waited);
        if (waited > 100)
            blocked += waited;
        observe_scores();
        if (inputs_done < 0 && all_inputs.match(status.text()).hasMatch()) {
            inputs_done = run.elapsed();
            inputs_done_mb = private_mb();
        }
        if (session_error && run.elapsed() >= next_progress) {
            std::cerr << name << " waiting at " << status.text().toStdString() << '\n';
            next_progress += 30000;
        }
        if (++tick % 20 == 0)
            if (const auto now = private_mb(); now > peak_mb) {
                peak_mb = now;
                peak_at = run.elapsed();
            }
    });
    run.start();
    {
        std::lock_guard lock(times.memory_mutex);
        times.memory = capture;
    }
    times.sample("before run", page.published_frame().get());
    gap.start();
    ticks.start(5);
    const std::weak_ptr<const ImageDiffFrame> previous_frame = page.published_frame();
    std::cerr << name << " started\n";
    start();
    const auto ready = [&] {
        observe_scores();
        if (ready_override)
            return ready_override();
        const auto frame = page.published_frame();
        return frame && status.text().startsWith("Ready:") &&
            (previous_frame.owner_before(frame) || frame.owner_before(previous_frame));
    };
    const bool done = wait_until([&] { return ready() || (session_error && !session_error->isEmpty()); },
                                 ready_override ? 120000 : 600000) && ready();
    ticks.stop();
    const auto elapsed = run.elapsed();
    std::cerr << name << (done ? " reached " : " stopped at ") << status.text().toStdString() << " in " << elapsed << " ms\n";
    const auto ready_mb = private_mb();
    qint64 store_peak = ready_mb;
    bool store_sampled = false;
    const auto store_finished = wait_until([&] {
        observe_scores();
        store_peak = std::max(store_peak, private_mb());
        const auto idle = Probe::store_idle(page);
        if (!idle && !store_sampled) {
            store_sampled = true;
            times.sample("store pending", page.published_frame().get());
        }
        return idle;
    }, 600000);
    require(store_finished, "The image result store writer did not finish");
    const auto store_wait = run.elapsed() - elapsed;
    const auto store_done_mb = private_mb();
    if (done && scores_ready && scores_ms < 0)
        wait_until([&] { observe_scores(); return scores_ms >= 0; }, 5000);
    times.sample("settled", page.published_frame().get());
    private_peak.sampler.request_stop();
    private_peak.sampler.join();
    const auto sampled_peak = private_peak.peak.load();
    auto parts = part_delta(parts_before, parts_now(times));
    double worker_ms = 0, window_ms = 0;
    for (const auto& [part_name, part] : parts.items()) {
        const auto ms = part["ms"].get<double>();
        if ((!part_name.starts_with("store ") || part_name == "store object result") && part_name != "read report history" && !part_name.starts_with("detail ") &&
            (part_name == "finish report" || !part_name.starts_with("finish ")) && !part_name.starts_with("frame "))
            (part_name == "show frame" ? window_ms : worker_ms) += ms;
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
                       {"objects_from_store", frame->from_disk ? summary["inputs"].toInteger() : 0},
                       {"objects_reused", frame->objects_reused}, {"objects_recomputed", frame->objects_computed},
                       {"objects_loaded", frame->objects_loaded},
                       {"retained_object_result_bytes", frame->retained_object_result_bytes},
                       {"objects_retained", frame->object_results ? frame->object_results->entries.size() : 0}};
        if (qEnvironmentVariableIsSet("DIFFZILLA_TIMING_VERIFY_FRAME")) {
            const auto json_hash = [](const QJsonObject& object) {
                const auto bytes = QJsonDocument(object).toJson(QJsonDocument::Compact);
                return QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex().toStdString();
            };
            QCryptographicHash captures(QCryptographicHash::Sha256);
            const auto count = frame->document["symbols"].toArray().size();
            for (qsizetype n = 0; n < count; ++n)
                if (const auto detail = frame->details.find(static_cast<std::size_t>(n))) {
                    const auto key = diff::image_comparison_key(std::to_string(n), {}, detail->target(),
                                                               detail->base(), detail->options());
                    captures.addData(QByteArrayView(key.data(), static_cast<qsizetype>(key.size())));
                }
            // Writes the report to compare two runs line by line.
            if (const auto dump = qEnvironmentVariable("DIFFZILLA_TIMING_DUMP_DIR"); !dump.isEmpty()) {
                QFile text_file(QDir(dump).filePath(QString::fromUtf8(name.data(), static_cast<qsizetype>(name.size())) + ".txt"));
                if (frame->report_text && text_file.open(QIODevice::WriteOnly))
                    text_file.write(frame->report_text->data(), static_cast<qint64>(frame->report_text->size()));
                QFile json_file(QDir(dump).filePath(QString::fromUtf8(name.data(), static_cast<qsizetype>(name.size())) + ".json"));
                if (json_file.open(QIODevice::WriteOnly))
                    json_file.write(QJsonDocument(frame->document).toJson(QJsonDocument::Indented));
            }
            frame_facts["verification"] = {{"native_json", frame->report_json_sha256},
                {"report", json_hash(frame->document)}, {"text", frame->report_text ? sha256(*frame->report_text) : ""},
                {"details", captures.result().toHex().toStdString()}, {"detail_count", frame->details.size()},
                {"projection", json_hash({{"symbols", frame->symbols.to_array()}, {"overview", frame->overview.to_array()},
                                          {"effective_overview", frame->effective_overview.to_array()}})}};
        }
    }
    if (store_wait)
        std::cerr << name << " background wait " << store_wait << " ms\n";
    return {{"finished", done},
            {"memory_account", std::move(census)},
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
            {"replica_preparation", replica_preparation_since(replicas_before)},
            {"elapsed_ms", elapsed},
            {"open_object_scores_ms", scores_ms},
            {"sampled_peak_private_bytes", sampled_peak},
            {"sampled_peak_working_set_bytes", private_peak.peak_working_set.load()},
            {"overlapping_build_or_test", private_peak.overlapped.load()},
            {"store_wait_ms", store_wait},
            {"all_inputs_compared_ms", inputs_done},
            {"private_mb", {{"start", start_mb}, {"all_inputs_compared", inputs_done_mb}, {"end", ready_mb},
                            {"peak", std::max(peak_mb, ready_mb)}, {"peak_at_ms", ready_mb > peak_mb ? elapsed : peak_at},
                            {"store_peak", store_peak}, {"after_store", store_done_mb}}},
            {"window_blocked_ms", blocked},
            {"longest_stall_ms", longest},
            {"status", status.text().toStdString()}};
}
void open_mapping(MainWindow& mapper, const QStringList& args)
{
    mapper.open_project(args[1], args[2]);
    require(wait_until([&] { return mapper.session().info().loaded && !mapper.session().busy(); }, 600000),
            "The mapping did not open");
}

compare::Access open_workspace(MainWindow& mapper)
{
    mapper.findChild<QAction*>("showImageDiffAction")->trigger();
    QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                              Q_ARG(Qt::ApplicationState, Qt::ApplicationActive));
    auto window = compare::project(mapper);
    require(window && window.status(), "Missing comparison workspace or status");
    window->show();
    return window;
}

Json frame_storage(const ImageDiffFrame& frame)
{
    const auto& report = frame.native_report;
    const auto create = frame.inputs.create_module_capture();
    std::size_t row_indices = 0, search_chars = 0, result_rows = 0, result_proofs = 0;
    for (const auto& indices : frame.object_rows)
        row_indices += indices.capacity() * sizeof(qsizetype);
    for (const auto& search : frame.object_search)
        search_chars += search.capacity();
    if (frame.object_results)
        for (const auto& [id, entry] : frame.object_results->entries) {
            result_rows += entry.result->rows.capacity();
            result_proofs += diff::ImageDependencyBuilder::object_proof_bytes(entry.proof);
        }
    return {{"frame_struct_bytes", sizeof(frame)},
            {"report_json_compact_proxy_bytes", QJsonDocument(frame.document).toJson(QJsonDocument::Compact).size()},
            {"separately_stored_workspace_rows", frame.symbols.extra_count()},
            {"published_rows", frame.symbols.size()},
            {"published_index_payload_bytes", row_indices + search_chars * sizeof(QChar)},
            {"native_report_json_capacity", report ? report->json.capacity() : 0},
            {"file_backed_report_bytes", report && report->spooled_json ? report->spooled_json->size() : 0},
            {"native_report_text_capacity", report ? report->text.capacity() : 0},
            {"frame_report_text_capacity", frame.report_text ? frame.report_text->capacity() : 0},
            {"object_results_charged_bytes", frame.retained_object_result_bytes},
            {"object_result_cbor_capacity", result_rows},
            {"object_result_proof_charged_bytes", result_proofs},
            {"input_snapshot_charged_bytes", frame.inputs.retained_bytes()},
            {"input_metadata_charged_bytes", frame.inputs.metadata_bytes()},
            {"input_create_module_charged_bytes", create ? create->retained_bytes : 0},
            {"inputs_resident", frame.inputs.resident_count()},
            {"details_charged_bytes", frame.details.retained_bytes()}};
}

Json survey_memory(MainWindow& mapper, DiffWorkspace& window)
{
    auto& page = *window.project_page();
    const auto scores = mapper.project_context()->project_scores();
    const auto frame = page.published_frame();
    const auto overlays = scores->focused_frames();
    const auto& peers = Probe::focused_inventory(*scores);
    std::vector<ProjectReadView> revisions{frame->capture.revision};
    for (const auto& overlay : overlays)
        revisions.push_back(overlay->capture.revision);
    const auto before = private_bytes();
    Json memory{{"private_bytes", before}, {"project_frame", frame_storage(*frame)},
                {"normalization_charged_bytes", Probe::normalization_cache(page)->stats().bytes},
                {"comparison_charged_bytes", Probe::comparison_cache(page)->stats().bytes},
                {"image_file_payload_bytes", frame->capture.image ? frame->capture.image->bytes().size() : 0},
                {"mapping_backing_charged_bytes", detail::project_backing_charge(revisions).bytes},
                {"focused_peer_inventory", {{"inputs", peers.input_count()}, {"resident", peers.resident_count()},
                                            {"coff_charged_bytes", peers.retained_bytes()},
                                            {"metadata_charged_bytes", peers.metadata_bytes()}}},
                {"models", Json::object()}, {"focused_frames", Json::array()}};
    for (const auto& overlay : overlays)
        memory["focused_frames"].push_back(frame_storage(*overlay));
    for (const auto* view : window.findChildren<QAbstractItemView*>()) {
        if (!view->model() || view->objectName().isEmpty())
            continue;
        memory["models"][view->objectName().toStdString()] = {
            {"root_rows", view->model()->rowCount()}, {"columns", view->model()->columnCount()}};
    }
    return memory;
}

std::atomic<unsigned> survey_reads[4];
struct ReadCount {
    ReadCount()
    {
        for (auto& count : survey_reads) count = 0;
        detail::set_output_read_observer([](detail::OutputRead kind, const auto&) {
            ++survey_reads[static_cast<std::size_t>(kind)];
        });
    }
    ~ReadCount() { detail::set_output_read_observer(nullptr); }
    Json counts() const
    {
        return {{"objects", survey_reads[0].load()}, {"libraries", survey_reads[1].load()},
                {"pdbs", survey_reads[2].load()}, {"store_evidence", survey_reads[3].load()}};
    }
};

QModelIndex survey_object_index(DiffWorkspace& window, const QString& path, const QString& member)
{
    auto* tree = window.findChild<QTreeView*>("workspaceTree");
    auto* filter = static_cast<ObjectTreeFilter*>(tree->model());
    auto* source = static_cast<ObjectTreeModel*>(filter->sourceModel());
    const auto index = filter->mapFromSource(source->find(path, member));
    require(index.isValid(), "The comparison tree does not contain the survey object");
    return index;
}

QModelIndex survey_symbol_index(QTreeView& view, const QJsonObject& facts)
{
    auto& model = *view.model();
    for (int group = 0; group < model.rowCount(); ++group) {
        const auto parent = model.index(group, 0);
        for (int row = 0; row < model.rowCount(parent); ++row) {
            const auto index = model.index(row, 0, parent);
            const auto candidate = index.data(Qt::UserRole).toJsonObject();
            if (candidate["base_symbol_index"] == facts["base_symbol_index"] && candidate["name"] == facts["name"])
                return index.siblingAtColumn(1);
        }
    }
    return {};
}

void activate_survey_row(QTreeView& view, const QModelIndex& index)
{
    require(index.isValid(), "Cannot activate the survey row");
    view.setCurrentIndex(index);
    emit view.activated(index);
}

QJsonObject survey_input(const ImageDiffFrame& frame, const QString& path, const QString& member)
{
    for (const auto& value : frame.document["inputs"].toArray()) {
        const auto input = value.toObject();
        if (input["path"] == path && input["member_identity"].toString() == member)
            return input;
    }
    return {};
}

QJsonObject survey_row(const ImageDiffFrame& frame, const QString& path, const QString& name, bool unpaired = false)
{
    for (const auto& value : frame.symbols) {
        const auto row = value.toObject();
        if (row["input"] == path && (name.isEmpty() || row["name"] == name) &&
            (unpaired ? row["state"] == "unpaired" : row["strict_percent"].isDouble()))
            return row;
    }
    return {};
}

// Select a scored row with a candidate. The Symbol page rechecks its own
// operand-level evidence and the Apply dialog before any edit is recorded.
QJsonObject select_name_row(DiffWorkspace& window, const ImageDiffFrame& frame, const QString& requested,
                            const QString& requested_function)
{
    auto& symbol = *window.symbol_page();
    auto& table = *window.findChild<QTreeView*>("workspaceObjectRows");
    auto& tree = *window.findChild<QTreeView*>("workspaceTree");
    auto* apply = symbol.findChild<QAction*>("diffApplyNames");
    int tried = 0;
    for (const auto& value : frame.symbols) {
        const auto facts = value.toObject();
        if (!facts["strict_percent"].isDouble() || (!requested.isEmpty() && facts["input"] != requested) ||
            (!requested_function.isEmpty() && facts["name"] != requested_function))
            continue;
        const auto path = facts["input"].toString();
        const auto member = facts["member_identity"].toString();
        const auto& entries = frame.object_results->entries;
        const auto entry = entries.find({path.toStdString(), member.toStdString()});
        if (entry == entries.end())
            continue;
        const auto key = path.toStdString() + '\0' + member.toStdString() + '\0' +
                         std::to_string(facts["base_symbol_index"].toInteger());
        if (requested_function.isEmpty() && !entry->second.result->names.row_keys.contains(key))
            continue;
        if (++tried > 100)
            break;
        activate_survey_row(tree, survey_object_index(window, path, member));
        activate_survey_row(table, survey_symbol_index(table, facts));
        require(wait_until([&] {
            const auto shown = symbol.property("projectRowFacts").toJsonObject();
            return Probe::idle(symbol) && shown["name"] == facts["name"] && shown["input"] == facts["input"] &&
                   shown["base_symbol_index"] == facts["base_symbol_index"];
        }, 90000), "The Symbol page did not present the selected name review");
        const auto names = Probe::names(symbol);
        if (apply->isEnabled() && names && std::ranges::any_of(names->rows, [](const auto& row) {
                return row.selectable && row.action != diff::NameProposal::Action::Conflict;
            }))
            return facts;
        if (!requested_function.isEmpty()) {
            const auto* status = symbol.findChild<QLabel*>("diffStatus");
            const auto* warning = symbol.findChild<QLabel*>("diffNamesWarning");
            std::cerr << "Selected name review: " << status->text().toStdString() << '\n';
            if (warning && !warning->text().isEmpty())
                std::cerr << warning->text().toStdString() << '\n';
            if (names)
                for (const auto& proposal : names->rows)
                    std::cerr << "Name proposal " << proposal.proposed << ": " << proposal.conflict << '\n';
        }
    }
    throw std::runtime_error("No reviewed name candidate was found in the survey inputs");
}

void apply_one_name(SymbolPage& symbol, Json& selected, const std::function<void()>& accepted)
{
    const auto plan = Probe::names(symbol);
    const auto candidate = std::ranges::find_if(plan->rows, [](const auto& row) {
        return row.selectable && row.action != diff::NameProposal::Action::Conflict;
    });
    const auto index = std::distance(plan->rows.begin(), candidate);
    selected = {{"rva", candidate->rva}, {"old_name", candidate->current_name}, {"new_name", candidate->proposed},
                {"action", candidate->action == diff::NameProposal::Action::Rename ? "rename" : "name"}};
    bool applied = false;
    QObject dialog_scope;
    QTimer::singleShot(0, &dialog_scope, [&] {
        auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
        if (!dialog)
            return;
        auto* table = dialog->findChild<QTableWidget*>("applyNamesRows");
        auto* button = dialog->findChild<QPushButton*>("applyNamesApply");
        if (table && button && table->rowCount() == static_cast<int>(plan->rows.size())) {
            for (int row = 0; row < table->rowCount(); ++row)
                if (auto* item = table->item(row, 0); item && (item->flags() & Qt::ItemIsUserCheckable))
                    item->setCheckState(row == index ? Qt::Checked : Qt::Unchecked);
            if (button->isEnabled()) {
                applied = true;
                accepted();
                button->click();
                return;
            }
        }
        dialog->reject();
    });
    symbol.findChild<QAction*>("diffApplyNames")->trigger();
    require(applied, "The Symbol page did not accept one reviewed name");
}

struct SurveyResize {
    StableId id;
    SymbolEdit edit;
    std::uint64_t begin, end;
};

SurveyResize survey_resize(const ImageDiffFrame* frame, const ProjectReadView& revision, const QString& id)
{
    require(!id.isEmpty(), "Pass the symbol ID for the survey resize");
    for (const auto& symbol : revision.symbols()) {
        if (symbol.id != id.toStdString() || !symbol.rva || !symbol.size || *symbol.size < 2)
            continue;
        if (frame)
            require(std::ranges::any_of(frame->symbols, [&](const auto& value) {
                const auto row = value.toObject();
                return row["symbol_id"] == id && row["strict_percent"].isDouble();
            }), "The resized symbol has no score");
        const auto begin = std::uint64_t(revision.image().image_base) + symbol.rva->value;
        return {symbol.id, {symbol.id, text(symbol.name), text(symbol.display_name), symbol.contribution_id, symbol.rva,
                 symbol.binding, symbol.kind, *symbol.size - 1, symbol.type_id, symbol.absolute_value},
                begin, begin + *symbol.size};
    }
    throw std::runtime_error("The requested resize symbol was not found");
}

Json object_result_audit(const diff::ImageObjectResults& old_results, const ImageDiffFrame& after,
                         const SurveyResize& resize)
{
    const auto& new_results = *after.object_results;
    const auto changes = diff::image_revision_changes(old_results.source, new_results.source, 4096, nullptr,
                                                       diff::ImageRevisionCheck::ObjectResults);
    std::map<std::string, int> counts;
    Json objects = Json::array();
    for (const auto& [id, entry] : new_results.entries) {
        const auto previous = old_results.entries.find(id);
        const auto reason = [&](std::string_view key) { ++counts[std::string(key)]; };
        if (previous == old_results.entries.end()) {
            reason("previous result missing");
            continue;
        }
        const auto& old = previous->second;
        if (old.result == entry.result)
            continue;
        Json failures = Json::array();
        const auto failure = [&](std::string_view key) {
            reason(key);
            failures.push_back(key);
        };
        if (old.result->key != entry.result->key)
            failure("result key");
        if (old.result->replica_digest != entry.result->replica_digest)
            failure(old.result->replica_reads == entry.result->replica_reads ? "replica digest"
                                                                           : "replica digest (new read set)");
        if (!old.proof.advance(changes)) {
            const auto proof = Json::parse(old.proof.serialize());
            const auto contains = [&](const char* field, const auto& value) {
                return std::ranges::find(proof.at(field), Json(value)) != proof.at(field).end();
            };
            const auto overlap = [&](const char* field) {
                return std::ranges::find_if(proof.at(field), [&](const auto& range) {
                    return range[0].template get<std::uint64_t>() < resize.end &&
                           resize.begin < range[1].template get<std::uint64_t>();
                });
            };
            std::string name_hex;
            constexpr std::string_view hex = "0123456789abcdef";
            for (const unsigned char character : resize.edit.name.toStdString()) {
                name_hex += hex[character >> 4];
                name_hex += hex[character & 15];
            }
            const auto range = overlap("ranges");
            const auto point = std::ranges::find_if(proof["observations"], [&](const auto& value) {
                const auto address = value.template get<std::uint64_t>();
                return resize.begin <= address && address < resize.end;
            });
            if (!proof["known"].get<bool>() || changes.full())
                failure("unknown proof or full revision change");
            else if (proof["named_index"].get<bool>())
                failure("named_index");
            else if (contains("symbols", resize.id))
                failure("symbol ID");
            else if (contains("owners", resize.edit.contribution_id))
                failure("owner ID");
            else if (contains("names_hex", name_hex))
                failure("name lookup");
            else if (range != proof["ranges"].end())
                failure("range overlap");
            else if (point != proof["observations"].end())
                failure("address observation");
            else
                failure("other proof dependency");
            if (range != proof["ranges"].end())
                failures.push_back(Json{{"read_range", *range}});
            if (point != proof["observations"].end())
                failures.push_back(Json{{"observed_address", *point}});
        }
        const auto old_rows = Json::from_cbor(old.result->rows, true, true, Json::cbor_tag_handler_t::store);
        const auto new_rows = Json::from_cbor(entry.result->rows, true, true, Json::cbor_tag_handler_t::store);
        std::map<std::size_t, const Json*> old_by_index;
        for (const auto& row : old_rows)
            old_by_index.emplace(row.at("base_symbol_index").get<std::size_t>(), &row);
        Json changed_rows = Json::array();
        for (const auto& row : new_rows) {
            const auto index = row.at("base_symbol_index").get<std::size_t>();
            const auto previous_row = old_by_index.find(index);
            if (previous_row == old_by_index.end()) {
                changed_rows.push_back({{"name", row["name"]}, {"added", true}});
                continue;
            }
            const auto& old_row = *previous_row->second;
            old_by_index.erase(previous_row);
            if (old_row == row)
                continue;
            Json fields = Json::array();
            for (const auto& [key, value] : old_row.items())
                if (!row.contains(key) || row[key] != value)
                    fields.push_back(key);
            for (const auto& [key, value] : row.items())
                if (!old_row.contains(key))
                    fields.push_back(key);
            changed_rows.push_back({{"name", row["name"]}, {"fields", std::move(fields)}});
        }
        for (const auto& [index, row] : old_by_index)
            changed_rows.push_back({{"name", (*row)["name"]}, {"removed", true}});
        objects.push_back({{"path", id.first}, {"member", id.second}, {"definitions", new_rows.size()},
                           {"failures", std::move(failures)}, {"changed_local_rows", std::move(changed_rows)}});
    }
    return {{"revision_reason", changes.reason()}, {"first_failed_proof_entry_or_key_counts", counts},
            {"objects", std::move(objects)}};
}

Json store_size(const QString& root)
{
    std::uintmax_t bytes = 0;
    std::size_t files = 0;
    const auto store = native_path(root) / ".local/diffzilla/diff/cache/image";
    if (std::filesystem::is_directory(store))
        for (const auto& entry : std::filesystem::recursive_directory_iterator(store))
            if (entry.is_regular_file()) {
                bytes += entry.file_size();
                ++files;
            }
    return {{"files", files}, {"disk_bytes", bytes}};
}

// The single-function loop on one open function: a rebuild, stepping to the next and previous function, renaming
// the function in the mapping and back, and a rebuild that renames it in the object and back. The fixtures folder
// (DIFFZILLA_SURVEY_FIXTURES) has OBJECT-A.obj, OBJECT-B.obj (one code byte changed in the function) and
// OBJECT-renamed.obj (the function's name changed). Every 5 ms the GUI thread records what the Symbol page shows.
struct LoopWatch {
    SymbolPage& page;
    FunctionDiffView& view;
    QLabel& status;
    QLabel* project_status = nullptr;
    QTimer tick;
    QElapsedTimer clock, gap;
    qint64 longest_gap = 0, blank_ms = 0, last_blank = -1, installs = 0, last_install_ms = -1;
    const void* last_result = nullptr;
    std::vector<Json> states;
    QString expected, previous;
    bool other_banner = false, other_diff = false;
    std::string last_state;
    qint64 cpu_start = 0;
    static qint64 cpu_ms()
    {
        // User and kernel time of the whole process, every thread.
        FILETIME created, exited, kernel, user;
        if (!GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user))
            return 0;
        const auto value = [](const FILETIME& time) {
            return (static_cast<qint64>(time.dwHighDateTime) << 32 | time.dwLowDateTime) / 10000;
        };
        return value(kernel) + value(user);
    }
    LoopWatch(SymbolPage& symbol, FunctionDiffView& diff, QLabel& line) : page(symbol), view(diff), status(line)
    {
        tick.setTimerType(Qt::PreciseTimer);
        QObject::connect(&tick, &QTimer::timeout, [this] { sample(); });
        tick.start(5);
    }
    QString shown() const
    {
        const auto frame = Probe::symbol_frame(view);
        return frame.original && frame.result ? QString::fromStdString(frame.original->name) : QString{};
    }
    void begin(QString wanted, QString before)
    {
        expected = std::move(wanted);
        previous = std::move(before);
        longest_gap = blank_ms = installs = 0;
        last_blank = last_install_ms = -1;
        last_result = Probe::symbol_frame(view).result.get();
        states.clear();
        last_state.clear();
        other_banner = other_diff = false;
        cpu_start = cpu_ms();
        clock.start();
        gap.start();
    }
    void sample()
    {
        if (!clock.isValid())
            return;
        longest_gap = std::max(longest_gap, gap.restart());
        const auto now = clock.elapsed();
        const auto name = shown();
        // Each new comparison put on the page.
        if (const auto result = Probe::symbol_frame(view).result.get(); result && result != last_result) {
            last_result = result;
            ++installs;
            last_install_ms = now;
        }
        // Empty on screen: the Symbol page shows with no diff. The pair list in its place is not blank.
        const bool blank = page.isVisible() && (name.isEmpty() || Probe::view_model(view)->rowCount() == 0);
        if (blank && last_blank >= 0)
            blank_ms += now - last_blank;
        last_blank = blank ? now : -1;
        if (!previous.isEmpty() && previous != expected && !name.isEmpty() && name == previous)
            other_diff = true;
        // The banner of a step also gives the function shown until the new one is ready; only a banner with the
        // other function and not the expected one counts.
        if (!previous.isEmpty() && previous != expected && status.text().contains(previous) &&
            !status.text().contains(expected))
            other_banner = true;
        auto state = (blank ? std::string("blank") : name.toStdString()) + " | " + status.text().left(160).toStdString();
        if (project_status)
            state += " | project: " + project_status->text().left(160).toStdString();
        if (state != last_state) {
            last_state = state;
            if (states.size() < 40)
                states.push_back({{"ms", now}, {"state", state}});
        }
    }
    Json finish(qint64 first, qint64 final_ms)
    {
        sample();
        return {{"first_ms", first}, {"final_ms", final_ms}, {"cpu_ms", cpu_ms() - cpu_start},
                {"longest_gui_pause_ms", longest_gap}, {"diffs_installed", installs},
                {"blank_ms", blank_ms}, {"other_function_banner", other_banner}, {"other_function_diff", other_diff},
                {"states", states}};
    }
};

Json single_loop(const QStringList& args, MainWindow& mapper, DiffWorkspace& window, ProjectPage& page,
                 const ImageDiffFrame& before, bool focus, ProjectRunTimes& times)
{
    auto& session = mapper.session();
    auto& symbol = *window.symbol_page();
    auto* view = symbol.findChild<FunctionDiffView*>();
    auto* status = symbol.findChild<QLabel*>("diffStatus");
    auto* list = symbol.findChild<QListWidget*>("diffSymbols");
    auto* tree = window.findChild<QTreeView*>("workspaceTree");
    auto* functions = window.findChild<QTreeView*>("workspaceObjectRows");
    auto* next = symbol.findChild<QAction*>("diffNextSymbolAction");
    auto* previous = symbol.findChild<QAction*>("diffPreviousSymbolAction");
    require(view && status && list && tree && functions && next && previous, "Missing loop controls");
    const auto object = args[6];
    const auto fixtures = QDir(qEnvironmentVariable("DIFFZILLA_SURVEY_FIXTURES"));
    const auto stem = QFileInfo(object).completeBaseName();
    const auto read_file = [](const QString& path) {
        QFile file(path);
        require(file.open(QIODevice::ReadOnly), "Cannot read a loop fixture");
        return file.readAll();
    };
    const QByteArray variants[2] = {read_file(fixtures.filePath(stem + "-A.obj")), read_file(fixtures.filePath(stem + "-B.obj"))};
    const auto renamed_object = read_file(fixtures.filePath(stem + "-renamed.obj"));
    const auto target = QDir(args[3]).filePath(object);
    const auto write = [&](const QByteArray& bytes) {
        QSaveFile file(target);
        require(file.open(QIODevice::WriteOnly) && file.write(bytes) == bytes.size() && file.commit(), "Cannot write the object");
    };
    const auto wanted = qEnvironmentVariable("DIFFZILLA_SURVEY_SYMBOL");
    QJsonObject row;
    for (const auto& value : before.symbols)
        if (const auto facts = value.toObject(); facts["input"] == object && facts["name"] == wanted)
            row = facts;
    require(!row.isEmpty(), "The loop object has no row with the DIFFZILLA_SURVEY_SYMBOL name");
    const auto member = row["member_identity"].toString();
    const auto settled = [&] { return !session.busy() && Probe::idle(page) && Probe::idle(symbol); };
    const auto open_function = [&] {
        activate_survey_row(*tree, survey_object_index(window, object, member));
        // After the object is rewritten, its page lists the function again once its comparison lands.
        require(wait_until([&] { return settled() && survey_symbol_index(*functions, row).isValid(); }, 60000),
                "The loop object did not open");
        activate_survey_row(*functions, survey_symbol_index(*functions, row));
        require(wait_until([&] { return settled() && symbol.property("projectRowFacts").toJsonObject()["name"] == row["name"]; },
                           60000), "The loop function did not open");
    };
    write(variants[1]);
    require(wait_until(settled, 60000), "The first variant did not settle");
    open_function();
    // The neighbours in the object's row order, for the step events.
    QString next_name, previous_name;
    {
        const auto frame = page.published_frame();
        const auto& rows = frame->object_rows.value({object, member});
        for (std::size_t n = 0; n < rows.size(); ++n)
            if (frame->symbols[rows[n]].toObject()["name"] == wanted) {
                if (n + 1 < rows.size()) next_name = frame->symbols[rows[n + 1]].toObject()["name"].toString();
                if (n > 0) previous_name = frame->symbols[rows[n - 1]].toObject()["name"].toString();
            }
    }
    LoopWatch watch(symbol, *view, *status);
    watch.project_status = window.findChild<QLabel*>("imageDiffStatus");
    auto* table = Probe::view_rows(*view);
    const auto scroll_state = [&] {
        return Json{{"list", list->verticalScrollBar()->value()}, {"list_max", list->verticalScrollBar()->maximum()},
                    {"list_current", list->currentRow()},
                    {"asm", table->verticalScrollBar()->value()}, {"asm_max", table->verticalScrollBar()->maximum()},
                    {"asm_current", table->currentIndex().row()},
                    {"object_rows", functions->verticalScrollBar()->value()}};
    };
    const auto place = [&] {
        list->verticalScrollBar()->setValue(list->verticalScrollBar()->maximum() / 2);
        table->verticalScrollBar()->setValue(table->verticalScrollBar()->maximum() / 2);
        functions->verticalScrollBar()->setValue(functions->verticalScrollBar()->maximum() / 2);
    };
    const auto yours = [&]() -> QByteArray {
        const auto frame = Probe::symbol_frame(*view);
        return frame.yours ? QByteArray(reinterpret_cast<const char*>(frame.yours->bytes.data()),
                                        static_cast<qsizetype>(frame.yours->bytes.size())) : QByteArray{};
    };
    const auto current_final = [&](const QString& name) {
        return settled() && watch.shown() == name && !status->property("outOfDate").toBool() &&
               symbol.property("projectRowFacts").toJsonObject()["name"] == name;
    };
    // An event: act, then time the first diff of the expected function and the final one.
    const auto event = [&](const char* kind, const QString& name, const QString& before_name,
                           const std::function<void()>& act, const std::function<bool()>& first,
                           const std::function<bool()>& final_state, int limit = 60000) {
        require(wait_until(settled, 60000), "The loop did not settle before an event");
        place();
        QApplication::processEvents();
        const auto scroll_before = scroll_state();
        watch.begin(name, before_name);
        act();
        qint64 first_ms = -1;
        const bool done = wait_until([&] {
            if (first_ms < 0 && first())
                first_ms = watch.clock.elapsed();
            return first_ms >= 0 && final_state();
        }, limit);
        const auto final_ms = done ? watch.clock.elapsed() : -1;
        auto out = watch.finish(first_ms, final_ms);
        out["event"] = kind;
        out["scroll_before"] = scroll_before;
        out["scroll_after"] = scroll_state();
        out["status_after"] = status->text().toStdString();
        out["shown_after"] = watch.shown().toStdString();
        watch.clock.invalidate();
        return out;
    };
    const auto mapping_symbol = [&](const QString& id) {
        std::optional<ProjectSymbol> found;
        session.read_image_context([&](ImageContextCapture capture) {
            for (const auto& entry : capture.revision.symbols())
                if (text(entry.id) == id) found = entry;
        }, DiffTargetSource::Applied);
        require(wait_until([&] { return found.has_value(); }, 60000), "The mapping symbol was not found");
        return *found;
    };
    const auto rename = [&](const QString& id, const QString& name) {
        const auto entry = mapping_symbol(id);
        SymbolEdit edit;
        edit.symbol_id = entry.id; edit.name = name; edit.display_name = text(entry.display_name);
        edit.contribution_id = entry.contribution_id; edit.rva = entry.rva; edit.binding = entry.binding; edit.kind = entry.kind;
        edit.size = entry.size; edit.type_id = entry.type_id;
        session.update_symbol(edit);
    };
    const auto quiet = [&](int ms) {
        // Settled, and nothing on the page changed for this long.
        QElapsedTimer still;
        still.start();
        auto last = watch.last_state;
        return wait_until([&] {
            if (watch.last_state != last) { last = watch.last_state; still.restart(); }
            return settled() && still.elapsed() >= ms;
        }, 60000);
    };
    // The function's name in OBJECT-renamed.obj. The mapping rename uses it too, so the pair breaks the same way.
    const auto renamed = qEnvironmentVariable("DIFFZILLA_SURVEY_RENAMED");
    require(!renamed.isEmpty() && renamed != wanted, "Set DIFFZILLA_SURVEY_RENAMED to the function's name in the renamed object");
    Json events = Json::array();
    const int repeat = std::max(1, qEnvironmentVariableIntValue("DIFFZILLA_SURVEY_REPEAT"));
    // With DIFFZILLA_SURVEY_INACTIVE=1, another application has focus during the rebuild, as when the build runs
    // from the editor; diffzilla becomes active again after it.
    const bool inactive = qEnvironmentVariableIntValue("DIFFZILLA_SURVEY_INACTIVE") == 1;
    const int burst = std::max(1, qEnvironmentVariableIntValue("DIFFZILLA_SURVEY_BURST"));
    const int burst_ms = qEnvironmentVariableIsSet("DIFFZILLA_SURVEY_BURST_MS")
                             ? qEnvironmentVariableIntValue("DIFFZILLA_SURVEY_BURST_MS") : 300;
    // DIFFZILLA_SURVEY_OWN_BUILD=1: the rebuild is written as a build run by diffzilla would write it.
    // DIFFZILLA_SURVEY_HALF_MS=N: the rebuild is first written half, then whole N ms later.
    const bool own_build = qEnvironmentVariableIntValue("DIFFZILLA_SURVEY_OWN_BUILD") == 1;
    const int half_ms = qEnvironmentVariableIntValue("DIFFZILLA_SURVEY_HALF_MS");
    QObject build_owner;
    const auto set_active = [](bool active) {
        QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                                  Q_ARG(Qt::ApplicationState, active ? Qt::ApplicationActive : Qt::ApplicationInactive));
    };
    for (int round = 0; round < repeat; ++round) {
        const auto& bytes = variants[round % 2];
        const auto old_bytes = yours();
        if (inactive) {
            require(wait_until(settled, 60000), "The loop did not settle before the inactive rebuild");
            set_active(false);
        }
        // With DIFFZILLA_SURVEY_BURST=N the object is written N times, DIFFZILLA_SURVEY_BURST_MS apart (300 by
        // default), the two variants in turn, ending with this round's. Only the last write needs comparing.
        const auto parts_before = parts_now(times);
        qint64 last_write_ms = 0;
        events.push_back(event(inactive ? "rebuild_inactive" : "rebuild", wanted, {}, [&] {
                if (own_build) {
                    // As BuildPanel does for F7: the build starts once readers stop, writes the object, and on exit
                    // marks it final and ends. Times count from the exit.
                    output_reads().set_build_active(&build_owner, true);
                    require(wait_until([] { return output_reads().readers_idle(); }, 60000), "Readers did not stop");
                    write(bytes);
                    // BuildPanel sees the exit on its next 40 ms poll; the folder watcher reports the write meanwhile.
                    QElapsedTimer exit;
                    exit.start();
                    while (exit.elapsed() < 40)
                        QApplication::processEvents(QEventLoop::AllEvents, 5);
                    const auto path = std::filesystem::path(target.toStdWString());
                    mark_outputs_final(std::span(&path, 1));
                    watch.clock.restart();
                    watch.last_install_ms = -1;
                    output_reads().set_build_active(&build_owner, false);
                    return;
                }
                if (half_ms > 0) {
                    // A writer that closes the object half written and finishes it later.
                    write(bytes.left(bytes.size() / 2));
                    QElapsedTimer pause;
                    pause.start();
                    while (pause.elapsed() < half_ms)
                        QApplication::processEvents(QEventLoop::AllEvents, 5);
                    write(bytes);
                    last_write_ms = watch.clock.elapsed();
                    return;
                }
                for (int n = burst - 1; n >= 0; --n) {
                    write(variants[(round + n) % 2]);
                    last_write_ms = watch.clock.elapsed();
                    if (n) {
                        QElapsedTimer pause;
                        pause.start();
                        while (pause.elapsed() < burst_ms)
                            QApplication::processEvents(QEventLoop::AllEvents, 5);
                    }
                }
            },
            // A comparison put on the page after the last write; an earlier write of the burst can show the same bytes.
            [&] { return watch.shown() == wanted && !yours().isEmpty() && yours() != old_bytes &&
                         watch.last_install_ms >= last_write_ms; },
            [&] { return current_final(wanted) && yours() != old_bytes && watch.last_install_ms >= last_write_ms; },
            inactive ? 15000 + burst * burst_ms : 60000));
        // The parts of the object's comparisons that ran for the rebuild, and how often each ran.
        events.back()["run_parts"] = part_delta(parts_before, parts_now(times));
        if (burst > 1) {
            events.back()["burst"] = burst;
            events.back()["burst_ms"] = burst_ms;
            events.back()["last_write_ms"] = last_write_ms;
        }
        if (inactive) {
            // Not compared while inactive: the time from returning to diffzilla until it is.
            QElapsedTimer back;
            back.start();
            set_active(true);
            if (events.back()["final_ms"].get<qint64>() < 0) {
                require(wait_until([&] { return current_final(wanted) && yours() != old_bytes; }, 60000),
                        "The rebuild was not compared after returning");
                events.back()["after_return_ms"] = back.elapsed();
            }
        }
        if (!next_name.isEmpty())
            events.push_back(event("step_next", next_name, wanted, [&] { next->trigger(); },
                [&] { return watch.shown() == next_name; }, [&] { return current_final(next_name); }));
        events.push_back(event("step_previous", wanted, next_name, [&] { previous->trigger(); },
            [&] { return watch.shown() == wanted; }, [&] { return current_final(wanted); }));
        if (watch.shown() != wanted) open_function();
        const auto id = row["symbol_id"].toString();
        const auto away = renamed;
        {
            require(wait_until(settled, 60000), "The loop did not settle before the rename");
            watch.begin(away, wanted);
            rename(id, away);
            const bool ok = quiet(3000);
            auto out = watch.finish(-1, ok ? watch.clock.elapsed() - 3000 : -1);
            out["event"] = "rename_away";
            out["status_after"] = status->text().toStdString();
            out["shown_after"] = watch.shown().toStdString();
            watch.clock.invalidate();
            events.push_back(std::move(out));
        }
        events.push_back(event("rename_back", wanted, away, [&] { rename(id, wanted); },
            [&] { const auto frame = Probe::symbol_frame(*view);
                  return watch.shown() == wanted && frame.yours && QString::fromStdString(frame.yours->name) == wanted; },
            [&] { return current_final(wanted); }));
        if (watch.shown() != wanted) { open_function(); events.push_back({{"event", "reopened_after_rename"}}); }
        {
            place();
            const auto scroll_before = scroll_state();
            watch.begin(renamed, wanted);
            write(renamed_object);
            // The function lost its pair: the pair list shows in place of the diff, and is scored in the background.
            auto* pairs = window.pair_list();
            auto* candidates = pairs->findChild<QListWidget*>("pairCandidateList");
            qint64 list_ms = -1, scored_ms = -1;
            wait_until([&] {
                if (list_ms < 0 && pairs->isVisible()) list_ms = watch.clock.elapsed();
                if (list_ms >= 0 && scored_ms < 0 && !pairs->scoring() && candidates->count()) scored_ms = watch.clock.elapsed();
                return scored_ms >= 0;
            }, 60000);
            auto out = watch.finish(list_ms, scored_ms);
            out["event"] = "renamed_in_object";
            out["pair_list_ms"] = list_ms;
            out["pair_list_scored_ms"] = scored_ms;
            out["candidates"] = candidates->count();
            out["first_candidate"] = candidates->count() ? candidates->item(0)->text().toStdString() : std::string{};
            out["scroll_before"] = scroll_before;
            out["status_after"] = status->text().toStdString();
            watch.clock.invalidate();
            events.push_back(std::move(out));
            // Two clicks on the renamed function's row pair it; time the diff of the new pair.
            QListWidgetItem* item = nullptr;
            for (int n = 0; n < candidates->count() && !item; ++n)
                if (candidates->item(n)->toolTip() == renamed) item = candidates->item(n);
            if (item && scored_ms >= 0) {
                watch.begin(wanted, {});
                candidates->setCurrentItem(item);
                emit candidates->itemClicked(item);
                emit candidates->itemClicked(item);
                const auto paired = [&] {
                    const auto frame = Probe::symbol_frame(*view);
                    return !pairs->isVisible() && watch.shown() == wanted && frame.yours &&
                           QString::fromStdString(frame.yours->name) == renamed && Probe::view_model(*view)->rowCount() > 0;
                };
                qint64 diff_ms = -1;
                // The open row is now the renamed definition; the object's comparison of the new pair ends it.
                const bool done = wait_until([&] {
                    if (diff_ms < 0 && paired()) diff_ms = watch.clock.elapsed();
                    return diff_ms >= 0 && settled() && paired() && !status->property("outOfDate").toBool() &&
                           !status->property("provisional").toBool();
                }, 60000);
                auto pair = watch.finish(diff_ms, done ? watch.clock.elapsed() : -1);
                pair["event"] = "pair_two_clicks";
                pair["undo_label"] = session.info().undo_label.toStdString();
                pair["pair_list_status"] = pairs->findChild<QLabel*>("pairCandidateStatus")->text().toStdString();
                pair["status_after"] = status->text().toStdString();
                watch.clock.invalidate();
                events.push_back(std::move(pair));
                require(wait_until(settled, 60000), "The pair did not settle");
                session.undo();
                require(wait_until(settled, 60000), "The undo did not settle");
                // The renamed function is open now; the original object brings back the loop function's row.
                write(bytes);
                require(wait_until([&] {
                    const auto frame = page.published_frame();
                    if (!settled() || !frame) return false;
                    for (const auto index : frame->object_rows.value({object, member}))
                        if (frame->symbols[index].toObject()["name"] == wanted) return true;
                    return false;
                }, 60000), "The original object did not come back");
                open_function();
                events.push_back({{"event", "reopened_after_pair"}});
                continue;
            }
        }
        events.push_back(event("restore_object", wanted, {}, [&] { write(bytes); },
            [&] { const auto frame = Probe::symbol_frame(*view);
                  return watch.shown() == wanted && frame.yours && QString::fromStdString(frame.yours->name) == wanted; },
            [&] { return current_final(wanted); }));
        if (watch.shown() != wanted || !symbol.isVisible()) {
            open_function();
            events.push_back({{"event", "reopened_after_restore"}});
        }
    }
    return {{"scenario", args[5].toStdString()}, {"focus", focus}, {"function", wanted.toStdString()},
            {"next", next_name.toStdString()}, {"previous", previous_name.toStdString()}, {"events", events}};
}

Json survey(const QStringList& args)
{
    const auto scenario = args[5];
    const auto requested = args.value(6);
    const auto requested_name = args.value(7);
    const bool resize = scenario == "resize" || scenario == "resize-cold";
    const bool focus = scenario.endsWith("-open");
    const bool name = scenario.startsWith("name-");
    const bool loop = scenario == "loop" || scenario == "loop-open";
    const bool rebuild = scenario.startsWith("touch-") || scenario.startsWith("bytes-") || loop;
    // A rebuild with the Symbol page open on DIFFZILLA_SURVEY_SYMBOL instead of the Object page.
    const bool symbol_open = rebuild && qEnvironmentVariableIsSet("DIFFZILLA_SURVEY_SYMBOL");
    // In the default mode, let the folder watcher start the refresh, as in the app, instead of Compare everything.
    const bool watch = loop || qEnvironmentVariableIntValue("DIFFZILLA_SURVEY_WATCH") == 1;
    const bool navigate = scenario.startsWith("navigate-");
    const bool profile_edges = scenario == "replica-edges";
    const bool profile_replicas = scenario == "replica-prepare" || profile_edges;
    require(resize || name || rebuild || navigate || profile_replicas, "Unknown survey scenario");
    require(!rebuild || (!requested.isEmpty() && QFileInfo(requested).fileName() == requested &&
                        (QDir(args[3]).canonicalPath() == "D:/tmp/ts-gui-timing/survey-objects" ||
                         (qEnvironmentVariableIsSet("DIFFZILLA_SURVEY_DISPOSABLE_OBJECTS") &&
                          QDir(args[3]).canonicalPath() ==
                              QDir(qEnvironmentVariable("DIFFZILLA_SURVEY_DISPOSABLE_OBJECTS")).canonicalPath()))),
            "Rebuild trials must use a file in the disposable survey object folder");

    QString session_error;
    MainWindow mapper;
    open_mapping(mapper, args);
    auto& session = mapper.session();
    QObject::connect(&session, &Session::errorOccurred, &mapper, [&](const QString& error) {
        session_error = error;
        std::cerr << error.toStdString() << '\n';
    });
    QSettings().setValue("diff/refreshOpenObjectOnly", focus);
    if (watch)
        QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                                  Q_ARG(Qt::ApplicationState, Qt::ApplicationActive));
    Json out{{"scenario", scenario.toStdString()}, {"mapping_open_private_bytes", private_bytes()}};
    if (profile_replicas) {
        std::optional<ImageContextCapture> capture;
        session.read_image_context([&](ImageContextCapture value) { capture = std::move(value); }, DiffTargetSource::Applied);
        require(wait_until([&] { return capture.has_value(); }, 60000) && capture->image && capture->problem.isEmpty(),
                "No image or mapping for the replica preparation profile");
        if (profile_edges) {
            const ReplicatedDefinitionsReuse reuse;
            const auto records = replicated_definitions(capture->revision);
            auto groups = Json::array();
            for (const auto& group : records.groups) {
                if (std::ranges::find(records.reviews, group.id, &ReplicatedPolicyRecord::group) == records.reviews.end())
                    continue;
                QElapsedTimer timer;
                timer.start();
                const auto data = diff::review_replicated_data(capture->revision, capture->image, group.id);
                const auto life = diff::review_replicated_lifecycle(capture->revision, capture->image, data);
                const auto& scan = life.summary();
                std::set<StableId> functions;
                for (const auto& edge : scan.edges)
                    if (!edge.source_function.empty()) functions.insert(edge.source_function);
                groups.push_back({{"group", group.id}, {"linkage", group.linkage_name}, {"milliseconds", timer.elapsed()},
                    {"functions", functions}, {"scanned", scan.functions_scanned},
                    {"unscanned", scan.unscanned_functions}, {"unscanned_executable_bytes", scan.unscanned_executable_bytes},
                    {"instructions", scan.instructions}, {"indirect_transfers", scan.indirect_transfers}});
            }
            out["groups"] = std::move(groups);
            return out;
        }
        wait_for_survey_quiet("replica preparation");
        PrivatePeak peak;
        QElapsedTimer timer;
        timer.start();
        const auto before = diff::replica_preparation_stats();
        const auto routes = diff::project_replica_routes(capture->revision, *capture->image, nullptr);
        require(routes != nullptr, "The project has no replica policies");
        out["replica_prepare_ms"] = timer.elapsed();
        out["replica_preparation"] = replica_preparation_since(before);
        peak.sampler.request_stop();
        peak.sampler.join();
        out["sampled_peak_private_bytes"] = peak.peak.load();
        out["overlapping_build_or_test"] = peak.overlapped.load();
        out["groups"] = routes->summary.groups.size();
        out["stale_groups"] = routes->summary.stale.size();
        return out;
    }
    if (scenario == "resize-cold") {
        std::optional<SurveyResize> patch;
        session.read_image_context([&](ImageContextCapture capture) {
            patch = survey_resize(nullptr, capture.revision, requested);
        }, DiffTargetSource::Applied);
        require(wait_until([&] { return patch.has_value(); }, 60000), "No cold resize capture");
        const auto generation = session.info().generation;
        session.update_symbol(patch->edit);
        require(wait_until([&] { return !session.busy() && session.info().generation != generation; }, 60000),
                "The cold resize was not applied");
        Probe::disable_image_store(*mapper.project_context());
    }
    wait_for_survey_quiet("first comparison");
    auto access = open_workspace(mapper);
    auto& window = *compare::workspace(mapper);
    auto& page = *window.project_page();
    auto& symbol = *window.symbol_page();
    const auto scores = mapper.project_context()->project_scores();
    auto* status = access.status();
    auto* tree = window.findChild<QTreeView*>("workspaceTree");
    auto* functions = window.findChild<QTreeView*>("workspaceObjectRows");
    auto* score_label = window.findChild<QLabel*>("workspaceObjectScore");
    auto* auto_refresh = page.findChild<QCheckBox*>("imageDiffAutomatic");
    auto* discover_pdbs = page.findChild<QCheckBox*>("imageDiffDiscoverTypes");
    auto* affected = window.findChild<QAction*>("workspaceRefreshOpenObjectOnly");
    auto* compare_all = window.findChild<QPushButton*>("workspaceCompareEverything");
    require(status && tree && functions && score_label && auto_refresh && discover_pdbs && affected && compare_all,
            "Missing survey controls");
    auto_refresh->setChecked(true);
    if (qEnvironmentVariableIntValue("DIFFZILLA_SURVEY_NO_PDB_DISCOVERY") == 1)
        discover_pdbs->setChecked(false);
    out["discover_type_pdbs"] = discover_pdbs->isChecked();
    const auto times = Probe::time_runs(page);
    const auto configured = resolve_settings_path(native_path(session.info().root),
                                                   session.info().diff_configuration.rebuilt_root());
    const auto survey_root = QDir(args[3]).canonicalPath();
    require(!survey_root.isEmpty() && QDir(QString::fromStdU16String(configured.u16string())).canonicalPath() == survey_root,
            "Set the survey project's rebuilt folder to the copied object folder");
    out["first_comparison"] = timed("first_comparison", page, *times, *status, [&] { compare_all->click(); });
    require(out["first_comparison"]["finished"] == true && page.published_frame() && Probe::current(page),
            "The first comparison did not settle");
    out["first_store"] = store_size(args[1]);
    out["first_memory"] = survey_memory(mapper, window);
    out["original_exe_file_bytes"] = QFileInfo(args[2]).size();
    auto before = page.published_frame();

    if (resize) {
        if (scenario == "resize") {
            const auto patch = survey_resize(before.get(), before->capture.revision, requested);
            const auto previous_results = before->object_results;
            before.reset();
            out["edited_symbol"] = {{"id", patch.id}, {"name", patch.edit.name.toStdString()},
                                    {"old_size", patch.end - patch.begin}, {"new_size", patch.end - patch.begin - 1},
                                    {"address_range", {patch.begin, patch.end}}};
            wait_for_survey_quiet("resize");
            out["after_edit"] = timed("resize", page, *times, *status, [&] { session.update_symbol(patch.edit); },
                                      &session_error);
            require(out["after_edit"]["finished"] == true, "The symbol resize did not finish");
            out["after_memory"] = survey_memory(mapper, window);
            out["after_store"] = store_size(args[1]);
            out["reuse_audit"] = object_result_audit(*previous_results, *page.published_frame(), patch);
        }
        const auto report = QJsonDocument(page.published_frame()->document).toJson(QJsonDocument::Compact);
        out["report_sha256"] = QCryptographicHash::hash(report, QCryptographicHash::Sha256).toHex().toStdString();
        return out;
    }

    affected->setChecked(focus);
    if (loop) {
        auto result = single_loop(args, mapper, window, page, *before, focus, *times);
        result["first_comparison"] = out["first_comparison"];
        return result;
    }
    const auto idle = [&] {
        return !session.busy() && Probe::idle(page) && Probe::idle(symbol) && Probe::selection_jobs_idle(*scores);
    };
    if (name || rebuild)
        wait_for_survey_quiet("opening the edit target");
    QJsonObject row;
    if (name) {
        row = select_name_row(window, *before, requested, requested_name);
    } else {
        // In a byte-changing rebuild, the last argument is the replacement file.
        row = survey_row(*before, requested, scenario.startsWith("bytes-") ? QString{} : requested_name);
        require(!row.isEmpty(), "The requested object has no matching scored symbol");
    }
    const auto path = row["input"].toString();
    const auto member = row["member_identity"].toString();
    const auto index = survey_object_index(window, path, member);
    out["selection"] = {{"path", path.toStdString()}, {"member", member.toStdString()},
                        {"name", row["name"].toString().toStdString()}};
    if (navigate) {
        wait_for_survey_quiet("navigation");
        PrivatePeak peak;
        ReadCount reads;
        const auto parts = parts_now(*times);
        const auto selection_jobs = Probe::selection_jobs(*scores);
        const auto comparisons = Probe::selection_comparisons(*scores);
        const auto detached = Probe::detached_recomparisons(*scores);
        const auto replicas_before = diff::replica_preparation_stats();
        QElapsedTimer timer;
        timer.start();
        activate_survey_row(*tree, index);
        out["object_score_label_ms"] = timer.elapsed();
        require(wait_until(idle, 60000), "Opening the object did not settle");
        out["object_open_ms"] = timer.elapsed();
        out["object_score_label"] = score_label->text().toStdString();
        out["object_open_reads"] = reads.counts();
        out["object_open_replica_preparation"] = replica_preparation_since(replicas_before);
        const auto replicas_after_open = diff::replica_preparation_stats();
        const auto click = [&](const QJsonObject& facts) {
            const auto symbol_index = survey_symbol_index(*functions, facts);
            timer.restart();
            activate_survey_row(*functions, symbol_index);
            require(wait_until([&] {
                return idle() && symbol.property("projectRowFacts").toJsonObject()["name"] == facts["name"];
            }, 60000), "The selected function did not settle");
            return timer.elapsed();
        };
        out["function_click_ms"] = click(row);
        out["function_click_replica_preparation"] = replica_preparation_since(replicas_after_open);
        const auto no_pair = survey_row(*before, path, {}, true);
        if (!no_pair.isEmpty() && survey_symbol_index(*functions, no_pair).isValid())
            out["no_pair_click_ms"] = click(no_pair);
        out["parts"] = part_delta(parts, parts_now(*times));
        out["navigation_reads_including_open"] = reads.counts();
        out["selection_jobs"] = Probe::selection_jobs(*scores) - selection_jobs;
        out["selection_comparisons"] = Probe::selection_comparisons(*scores) - comparisons;
        out["detached_recomparisons"] = Probe::detached_recomparisons(*scores) - detached;
        out["same_project_frame"] = page.published_frame() == before;
        peak.sampler.request_stop();
        peak.sampler.join();
        out["sampled_peak_private_bytes"] = peak.peak.load();
        out["overlapping_build_or_test"] = peak.overlapped.load();
        out["after_memory"] = survey_memory(mapper, window);
        return out;
    }
    const auto target_replicas = diff::replica_preparation_stats();
    QElapsedTimer target_open;
    target_open.start();
    if (rebuild)
        activate_survey_row(*tree, index);
    require(wait_until(idle, 60000), "Opening the edit target did not settle");
    if (rebuild) {
        out["edit_target_open_ms"] = target_open.elapsed();
        out["edit_target_open_replica_preparation"] = replica_preparation_since(target_replicas);
    }
    QJsonObject symbol_row;
    if (symbol_open) {
        const auto wanted = qEnvironmentVariable("DIFFZILLA_SURVEY_SYMBOL");
        for (const auto& value : before->symbols) {
            const auto facts = value.toObject();
            if (facts["input"].toString() == path && facts["member_identity"].toString() == member && facts["name"] == wanted)
                symbol_row = facts;
        }
        require(!symbol_row.isEmpty(), "The object has no row with the DIFFZILLA_SURVEY_SYMBOL name");
        QElapsedTimer opened;
        opened.start();
        activate_survey_row(*functions, survey_symbol_index(*functions, symbol_row));
        require(wait_until([&] {
            return idle() && symbol.property("projectRowFacts").toJsonObject()["name"] == symbol_row["name"];
        }, 60000), "The selected function did not settle");
        out["symbol_open_ms"] = opened.elapsed();
        out["symbol"] = symbol_row["name"].toString().toStdString();
    }
    // The newest frame for the open object: a focused frame, or the project frame.
    const auto scope_frame = [&]() -> std::shared_ptr<const ImageDiffFrame> {
        if (focus)
            return scores->focused_frame(path, member);
        if (auto focused = scores->focused_frame(path, member))
            return focused;
        return page.published_frame();
    };
    out["before_edit_memory"] = survey_memory(mapper, window);
    wait_for_survey_quiet(scenario.toStdString());

    const auto generation = session.info().generation;
    out["project_before"] = Json::parse(QJsonDocument(before->document["summary"].toObject()).toJson(QJsonDocument::Compact).toStdString());
    const std::weak_ptr<const ImageDiffFrame> previous = before;
    const std::weak_ptr<const ImageDiffFrame> previous_scope = scope_frame();
    before.reset();
    out["score_before"] = score_label->text().toStdString();
    Json focused_seen;
    QElapsedTimer action;
    const auto current_scores = [&] {
        const auto frame = scope_frame();
        if (frame && frame->options.focus_object && focused_seen.is_null() && action.isValid()) {
            const auto input = survey_input(*frame, path, member);
            const auto stamp = std::ranges::find(frame->inventory, utf8(path), &diff::ImageObjectStamp::path);
            focused_seen = {{"ms", action.elapsed()}, {"previous", frame == previous_scope.lock()},
                            {"input_found", !input.isEmpty()}, {"out_of_date", input["scores_out_of_date"].toBool()},
                            {"stamp_current", stamp != frame->inventory.end() && stamp->valid &&
                                 diff::image_object_stamp(configured / native_path(path), stamp->path, stamp->member) == *stamp}};
        }
        if (!frame || frame == previous.lock() || frame == previous_scope.lock() ||
            (name && (session.info().generation == generation || frame->capture.generation != session.info().generation)))
            return false;
        if (!focus && !frame->options.focus_object && !Probe::current(page))
            return false;
        if (rebuild) {
            const auto stamp = std::ranges::find(frame->inventory, utf8(path), &diff::ImageObjectStamp::path);
            if (stamp == frame->inventory.end() || !stamp->valid ||
                diff::image_object_stamp(configured / native_path(path), stamp->path, stamp->member) != *stamp)
                return false;
        }
        const auto input = survey_input(*frame, path, member);
        if (input.isEmpty() || input["scores_out_of_date"].toBool())
            return false;
        if (!symbol_open)
            return true;
        // The Symbol page shows this frame's row for the function.
        const auto shown = symbol.property("projectRowFacts").toJsonObject();
        const auto index = same_symbol_row(*frame, symbol_row, path, member);
        return index >= 0 && Probe::idle(symbol) && shown == frame->symbols[index].toObject();
    };
    const auto focus_ready = [&] { return current_scores() && Probe::idle(page); };
    qint64 accepted_ms = 0;
    Json selected_name, file_edit;
    ReadCount reads;
    out["after_edit"] = timed(scenario.toStdString(), page, *times, *status, [&] {
        action.start();
        if (name) {
            apply_one_name(symbol, selected_name, [&] { accepted_ms = action.elapsed(); });
        } else {
            const auto filename = QDir(args[3]).filePath(path);
            const bool verify = qEnvironmentVariableIsSet("DIFFZILLA_TIMING_VERIFY_FRAME");
            const auto stamp = verify ? std::filesystem::last_write_time(native_path(filename))
                                      : std::filesystem::file_time_type{};
            QFile old_file(filename);
            require(old_file.open(QIODevice::ReadOnly), "Cannot read the copied object");
            const auto original = old_file.readAll();
            old_file.close();
            auto bytes = original;
            if (scenario.startsWith("bytes-")) {
                QFile changed(args.value(7));
                require(changed.open(QIODevice::ReadOnly), "Cannot read the altered COFF fixture");
                bytes = changed.readAll();
                require(bytes.size() == original.size() && bytes != original, "Invalid altered COFF fixture");
            }
            QSaveFile rewritten(filename);
            require(rewritten.open(QIODevice::WriteOnly) && rewritten.write(bytes) == bytes.size() && rewritten.commit(),
                    "Could not replace the copied object");
            if (verify)
                std::filesystem::last_write_time(native_path(filename), stamp + std::chrono::seconds(2));
            accepted_ms = action.elapsed();
            file_edit = {{"size", bytes.size()}, {"bytes_changed", bytes != original},
                         {"sha256_before", QCryptographicHash::hash(original, QCryptographicHash::Sha256).toHex().toStdString()},
                         {"sha256_after", QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex().toStdString()}};
            if (!focus && !watch)
                compare_all->click();
        }
    }, &session_error, current_scores, focus ? std::function<bool()>(focus_ready) : std::function<bool()>{});
    require(out["after_edit"]["finished"] == true && current_scores(), "The edit did not publish current object scores");
    require(wait_until(idle, 60000), "The edit did not settle");
    out["focused_seen"] = focused_seen;
    out["output_reads"] = reads.counts();
    out["action_accepted_ms"] = accepted_ms;
    if (name)
        out["applied_name"] = std::move(selected_name);
    else
        out["rebuilt_file"] = std::move(file_edit);
    const auto current = scope_frame();
    out["score_after"] = score_label->text().toStdString();
    out["object_input_after"] = Json::parse(QJsonDocument(survey_input(*current, path, member)).toJson(QJsonDocument::Compact).toStdString());
    out["scope_counters"] = {{"objects_recomputed", current->objects_computed}, {"objects_reused", current->objects_reused},
                             {"comparisons_computed", current->comparisons_computed}, {"comparisons_reused", current->comparisons_reused},
                             {"scope_inputs", current->document["summary"].toObject()["inputs"].toInteger()}};
    out["project_after"] = Json::parse(QJsonDocument(page.published_frame()->document["summary"].toObject()).toJson(QJsonDocument::Compact).toStdString());
    out["project_scores_out_of_date"] = page.project_scores_out_of_date();
    out["same_project_frame"] = page.published_frame() == previous.lock();
    out["previous_project_frame_alive"] = !previous.expired();
    out["after_memory"] = survey_memory(mapper, window);
#ifdef _WIN32
    // What the heap still has committed after the refresh, apart from live objects.
    HeapCompact(GetProcessHeap(), 0);
    out["after_heap_compact_private_bytes"] = private_bytes();
#endif
    out["after_store"] = store_size(args[1]);
    return out;
}

struct VerificationFrame {
    QJsonObject report, projection;
    std::shared_ptr<const std::string> report_text;
};

VerificationFrame save_frame(const ProjectPage& page, const QDir& output, const QString& name)
{
    const auto frame = page.published_frame();
    require(frame && Probe::current(page) && frame->report_text, "Missing current report JSON or text");
    require(frame->document["project"].toObject()["mapping_digest"] ==
            QString::fromStdString(frame->capture.revision.mapping_digest()),
            "The report's mapping digest does not match the captured revision");
    VerificationFrame snapshot{frame->document,
        {{"symbols", frame->symbols.to_array()}, {"overview", frame->overview.to_array()}, {"effective_overview", frame->effective_overview.to_array()},
         {"workspace", frame->document["workspace"]}}, frame->report_text};
    const auto write = [&](const QString& suffix, const QByteArray& data) {
        QSaveFile file(output.filePath(name + suffix));
        if (!file.open(QIODevice::WriteOnly) || file.write(data) != data.size() || !file.commit())
            throw std::runtime_error("Cannot save " + file.fileName().toStdString());
    };
    write(".json", QJsonDocument(snapshot.report).toJson(QJsonDocument::Compact));
    write(".txt", QByteArray::fromRawData(snapshot.report_text->data(), qsizetype(snapshot.report_text->size())));
    write("-projection.json", QJsonDocument(snapshot.projection).toJson(QJsonDocument::Compact));
    return snapshot;
}

// Qt compares objects by key and arrays in order. Locate the first unequal field for diagnostics.
QString difference(const QJsonValue& actual, const QJsonValue& expected, const QString& path = {})
{
    if (actual == expected)
        return {};
    if (actual.isObject() && expected.isObject()) {
        const auto left = actual.toObject(), right = expected.toObject();
        for (auto it = left.begin(); it != left.end(); ++it) {
            const auto field = difference(it.value(), right.value(it.key()), path + '/' + it.key());
            if (!field.isEmpty())
                return field;
        }
        for (auto it = right.begin(); it != right.end(); ++it)
            if (!left.contains(it.key()))
                return path + '/' + it.key();
    }
    if (actual.isArray() && expected.isArray()) {
        const auto left = actual.toArray(), right = expected.toArray();
        for (qsizetype i = 0; i < std::min(left.size(), right.size()); ++i) {
            const auto field = difference(left.at(i), right.at(i), path + '/' + QString::number(i));
            if (!field.isEmpty())
                return field;
        }
        return path + '/' + QString::number(std::min(left.size(), right.size()));
    }
    return path.isEmpty() ? QStringLiteral("/") : path;
}

Json compare_frames(const VerificationFrame& actual, const VerificationFrame& cold, bool draft_to_saved = false)
{
    auto actual_report = actual.report;
    auto cold_report = cold.report;
    if (draft_to_saved) {
        // The applied draft reports its base file digest. Save changes that digest.
        // save_frame checks each report's digest against its own mapping capture.
        for (auto* report : {&actual_report, &cold_report}) {
            auto project = report->value("project").toObject();
            project.remove("mapping_digest");
            report->insert("project", project);
        }
    }
    const auto report_field = difference(actual_report, cold_report);
    const auto [first, other] = std::mismatch(actual.report_text->begin(), actual.report_text->end(),
                                              cold.report_text->begin(), cold.report_text->end());
    const bool text_equal = first == actual.report_text->end() && other == cold.report_text->end();
    Json result = {{"report_json", report_field.isEmpty()}, {"report_text", text_equal}};
    if (!report_field.isEmpty())
        result["first_report_difference"] = report_field.toStdString();
    if (!text_equal)
        result["first_text_difference_line"] = 1 + std::count(actual.report_text->begin(), first, '\n');
    bool equal = report_field.isEmpty() && text_equal;
    for (auto it = actual.projection.begin(); it != actual.projection.end(); ++it) {
        const auto field = difference(it.value(), cold.projection.value(it.key()));
        const auto key = it.key().toStdString();
        result[key] = field.isEmpty();
        if (!field.isEmpty())
            result["first_" + key + "_difference"] = field.toStdString();
        equal &= field.isEmpty();
    }
    result["equal"] = equal;
    return result;
}

VerificationFrame compare_saved_mapping(const QStringList& args, const QDir& output, Json& result, bool cold)
{
    MainWindow mapper;
    open_mapping(mapper, args);
    if (cold)
        Probe::disable_image_store(*mapper.project_context());
    auto window = open_workspace(mapper);
    auto& page = window.project_page();
    const auto times = Probe::time_runs(page);
    const auto name = cold ? "cold_renamed" : "reopened_renamed";
    result[name] = timed(name, page, *times, *window.status(), [&] { window.open_root(args[3]); });
    const auto frame = page.published_frame();
    require(result[name]["finished"] == true && frame, "The renamed comparison did not finish");
    return save_frame(page, output, QString::fromLatin1(name));
}

Json run(const QStringList& args, const QString& edit, const QString& symbol_id, const QDir* verify_output,
         VerificationFrame* relabelled)
{
    Json out;
    QElapsedTimer opening;
    opening.start();
    QString session_error;
    MainWindow mapper;
    auto& session = mapper.session();
    QObject::connect(&session, &Session::errorOccurred, &mapper, [&](const QString& error) {
        session_error = error;
        std::cerr << error.toStdString() << '\n';
    });
    open_mapping(mapper, args);
    out["open_project_ms"] = opening.elapsed();
    out["open_project_private_mb"] = private_mb();
    auto window = open_workspace(mapper);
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
        open_mapping(reopened_mapper, args);
        auto reopened = open_workspace(reopened_mapper);
        auto& reopened_page = reopened.project_page();
        const auto reopened_times = compare::WorkerProbe::time_runs(reopened_page);
        out["reopened"] = timed("reopened", reopened_page, *reopened_times, *reopened.status(), [&] { reopened.open_root(args[3]); });
    }
    QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection,
                              Q_ARG(Qt::ApplicationState, Qt::ApplicationActive));
    out["nothing_changed"] = timed("nothing_changed", page, *times, *status, [&] { page.refresh_everything(); });
    if (args.size() > 4 && args[4] != "--edit") {
        const auto module = args[4].toStdString();
        auto label = QStringLiteral("Timing label");
        if (verify_output) {
            const auto frame = page.published_frame();
            require(frame && Probe::current(page), "Missing initial comparison");
            label += ' ' + args[4];
            for (const auto& entry : frame->capture.revision.modules())
                if (entry.id == module && entry.name == label.toStdString())
                    label += QStringLiteral(" (repeat)");
        }
        std::optional<SymbolEdit> scoring_edit;
        if (edit == "symbol-size") {
            const auto frame = page.published_frame();
            require(frame && Probe::current(page), "Missing initial comparison");
            const auto& revision = frame->capture.revision;
            std::set<std::string_view> owners;
            for (const auto& owner : revision.contributions())
                if (owner.module_id == module) owners.insert(owner.id);
            QSet<QString> paired;
            for (const auto& value : frame->symbols) {
                const auto row = value.toObject();
                if (row["strict_percent"].isDouble()) paired.insert(row["symbol_id"].toString());
            }
            const auto requested = symbol_id.toStdString();
            for (const auto& symbol : revision.symbols()) {
                if ((!requested.empty() && symbol.id != requested) || !owners.contains(symbol.contribution_id) ||
                    !symbol.rva || !symbol.size || *symbol.size < 2 || !paired.contains(text(symbol.id)))
                    continue;
                scoring_edit = SymbolEdit{symbol.id, text(symbol.name), text(symbol.display_name),
                    symbol.contribution_id, symbol.rva, symbol.binding, symbol.kind, *symbol.size - 1,
                    symbol.type_id, symbol.absolute_value};
                out["edited_symbol"] = {{"id", symbol.id}, {"name", symbol.name},
                                        {"old_size", *symbol.size}, {"new_size", *symbol.size - 1}};
                break;
            }
            require(scoring_edit.has_value(), "No paired symbol with a size greater than one in the chosen module");
        }
        out["edit"] = edit.toStdString();
        session_error.clear();
        out["after_mapping_edit"] = timed("after_mapping_edit", page, *times, *status,
                                          [&] {
                                              if (scoring_edit) session.update_symbol(*scoring_edit);
                                              else session.rename_module(module, label);
                                          }, &session_error);
        require(out["after_mapping_edit"]["finished"] == true, "The mapping edit comparison did not finish");
        if (verify_output) {
            require(out["after_mapping_edit"]["finished"] == true, "The rename comparison did not finish");
            *relabelled = save_frame(page, *verify_output, "after_mapping_edit");
            out["verification_module"] = module;
            out["verification_label"] = label.toStdString();
            require(session.info().dirty, "The rename did not change the mapping");
            session.save();
            require(wait_until([&] { return !session.busy(); }, 600000) && !session.info().dirty,
                    "The renamed mapping did not save");
        }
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
        const auto args = app.arguments();
        const bool survey_run = args.size() >= 6 && args.size() <= 8 && args[4] == "--survey";
        const bool verify = args.size() == 7 && args[5] == "--verify-labels";
        const bool scoring = (args.size() == 7 || args.size() == 9) && args[5] == "--edit" && args[6] == "symbol-size" &&
            (args.size() == 7 || args[7] == "--symbol");
        require(args.size() == 4 || args.size() == 5 || verify || scoring || survey_run,
                "Usage: diffzilla_gui_project_timing PROJECT ORIGINAL_EXE OBJECTS_FOLDER "
                "[MODULE_ID [--verify-labels OUTPUT_FOLDER | --edit symbol-size [--symbol SYMBOL_ID]] | "
                "--survey SCENARIO [OBJECT_OR_SYMBOL_ID [NAME_OR_REPLACEMENT_OBJECT]]]");
        QTemporaryDir settings;
        require(settings.isValid(), "Cannot isolate preferences");
        QCoreApplication::setOrganizationName("diffzilla-tests");
        QCoreApplication::setApplicationName("project-timing");
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings.path());
        QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, settings.path());
        apply_saved_theme();
        if (survey_run) {
            Json result;
            if (args[5] == "saved-compare") {
                MainWindow mapper;
                open_mapping(mapper, args);
                auto window = open_workspace(mapper);
                auto& page = window.project_page();
                const auto times = Probe::time_runs(page);
                result["saved_comparison"] = timed("saved_comparison", page, *times, *window.status(),
                                                   [&] { window.open_root(args[3]); });
                require(result["saved_comparison"]["finished"] == true, "The saved comparison did not finish");
                if (args.size() > 6) save_frame(page, QDir(args[6]), "saved_comparison");
            } else {
                result = survey(args);
            }
            result["replica_preparation_total"] = replica_preparation_since({});
            std::cout << result.dump(2) << '\n';
            return 0;
        }
        const QDir output(verify ? args[6] : QString{});
        require(!verify || QDir().mkpath(output.absolutePath()), "Cannot create verification output folder");
        VerificationFrame relabelled;
        auto result = run(args, scoring ? args[6] : QStringLiteral("module-rename"),
                          args.size() == 9 ? args[8] : QString{}, verify ? &output : nullptr, &relabelled);
        bool passed = true;
        if (verify) {
            const auto cold = compare_saved_mapping(args, output, result, true);
            auto& verification = result["verification"];
            verification["after_mapping_edit"] = compare_frames(relabelled, cold, true);
            verification["after_mapping_edit"]["ignored_report_fields"] = {
                {"/project/mapping_digest", "The draft reports its base file digest. The cold run reports the saved files' digest."}};
            relabelled = {};
            const auto reopened = compare_saved_mapping(args, output, result, false);
            verification["reopened_renamed"] = compare_frames(reopened, cold);
            verification["reopened_renamed"]["ignored_report_fields"] = Json::array();
            verification["used_label_path"] = result["after_mapping_edit"]["parts"].contains("relabel frame")
                && result["after_mapping_edit"]["frame"]["objects_from_store"] == 0
                && result["after_mapping_edit"]["frame"]["comparisons_computed"] == 0
                && result["after_mapping_edit"]["frame"]["normalizations_computed"] == 0;
            verification["cold_compared"] = result["cold_renamed"]["frame"]["comparisons_computed"] > 0
                && result["cold_renamed"]["frame"]["objects_from_store"] == 0;
            verification["reused_saved_report"] = result["reopened_renamed"]["frame"]["objects_from_store"] > 0;
            passed = verification["after_mapping_edit"]["equal"] == true
                && verification["reopened_renamed"]["equal"] == true
                && verification["used_label_path"] == true && verification["cold_compared"] == true
                && verification["reused_saved_report"] == true;
        }
        result["replica_preparation_total"] = replica_preparation_since({});
        std::cout << result.dump(2) << '\n';
        return passed ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
