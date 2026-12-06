// Times the comparison workspace on a real project: opening it, the first project comparison, a refresh with
// nothing changed, the refresh after a mapping edit, and reopening the project. Each run reports the time per part, the cache
// counters and how many rows have current scores. Run it on a copy of the project, since comparing writes caches under .local.
//   diffzilla_gui_project_timing PROJECT ORIGINAL_EXE OBJECTS_FOLDER [MODULE_ID [--verify-labels OUTPUT_FOLDER]]
// Verification saves the renamed mapping in the project copy.
#include "gui/theme.hpp"
#include "gui/window.hpp"
#include "json.hpp"
#include "diff_image_comparison_cache.hpp"
#include "diff_image_normalization_cache.hpp"
#include "diff_image_object_result.hpp"
#include "gui/project_page.hpp"
#include "gui/project_scores.hpp"
#include <QJsonArray>
#include <QJsonObject>
#include <QAction>
#include <QApplication>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QDir>
#include <QJsonDocument>
#include <QLabel>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSettings>
#include <QSet>
#include <set>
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
Json timed(std::string_view name, ProjectPage& page, ProjectRunTimes& times, QLabel& status,
           const std::function<void()>& start, const QString* session_error = nullptr)
{
    const auto parts_before = parts_now(times);
    const auto normal_before = Probe::normalization_cache(page)->stats();
    const auto compared_before = Probe::comparison_cache(page)->stats();
    static const QRegularExpression all_inputs("Comparing: (\\d+) / \\1 inputs");
    QElapsedTimer run, gap;
    qint64 longest = 0, blocked = 0, inputs_done = -1, inputs_done_mb = -1, peak_mb = 0, peak_at = 0;
    qint64 next_progress = 30000;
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
    gap.start();
    ticks.start(5);
    const std::weak_ptr<const ImageDiffFrame> previous_frame = page.published_frame();
    std::cerr << name << " started\n";
    start();
    const auto ready = [&] {
        const auto frame = page.published_frame();
        return frame && status.text().startsWith("Ready:") &&
            (previous_frame.owner_before(frame) || frame.owner_before(previous_frame));
    };
    const bool done = wait_until([&] { return ready() || (session_error && !session_error->isEmpty()); }, 600000) && ready();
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
                       {"objects_from_store", frame->from_disk ? summary["inputs"].toInteger() : 0},
                       {"objects_reused", frame->objects_reused}, {"objects_recomputed", frame->objects_computed},
                       {"retained_object_result_bytes", frame->retained_object_result_bytes},
                       {"objects_retained", frame->object_results ? frame->object_results->entries.size() : 0}};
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
        {{"symbols", frame->symbols}, {"overview", frame->overview}, {"effective_overview", frame->effective_overview},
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
        const bool verify = args.size() == 7 && args[5] == "--verify-labels";
        const bool scoring = (args.size() == 7 || args.size() == 9) && args[5] == "--edit" && args[6] == "symbol-size" &&
            (args.size() == 7 || args[7] == "--symbol");
        require(args.size() == 4 || args.size() == 5 || verify || scoring,
                "Usage: diffzilla_gui_project_timing PROJECT ORIGINAL_EXE OBJECTS_FOLDER "
                "[MODULE_ID [--verify-labels OUTPUT_FOLDER | --edit symbol-size [--symbol SYMBOL_ID]]]");
        QTemporaryDir settings;
        require(settings.isValid(), "Cannot isolate preferences");
        QCoreApplication::setOrganizationName("diffzilla-tests");
        QCoreApplication::setApplicationName("project-timing");
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings.path());
        QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, settings.path());
        apply_saved_theme();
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
        std::cout << result.dump(2) << '\n';
        return passed ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
