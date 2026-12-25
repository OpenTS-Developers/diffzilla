#include "project_data_problem.hpp"
#include "settings_window.hpp"
#include "image_locations.hpp"
#include <QSettings>
#include "linked_exe_page.hpp"
#include "input_stamp.hpp"
#include "theme.hpp"
#include "diff_chrome.hpp"
#include "linked_symbol_model.hpp"
#include "linked_section_layout.hpp"
#include "linked_import_view.hpp"
#include "linked_resource_view.hpp"
#include "linked_todo_view.hpp"
#include "linked_image_view.hpp"
#include "diff_linked_todo.hpp"
#include "diff_linked_workbench.hpp"
#include "input_path_metadata.hpp"
#include "diff_link_file_symbol_masks.hpp"
#include "diff_link_inputs_draft.hpp"
#include "diff_link_symbol_cli.hpp"
#include "diff_report_project.hpp"
#include "diff_rows.hpp"
#include "diff_unit_type_snapshot.hpp"
#include "project_read_access.hpp"
#include "function_diff_view.hpp"
#include "output_read_coordinator.hpp"
#include "input_settling.hpp"
#include "project_scores.hpp"
#include "source_change_watcher.hpp"
#include "symbol_names.hpp"
#include <fstream>
#include <algorithm>
#include <map>
#include <set>
#include <mutex>
#include <chrono>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QAction>
#include <QDir>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QCloseEvent>
#include <QComboBox>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGridLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSplitter>
#include <QProgressBar>
#include <QStatusBar>
#include <QTabWidget>
#include <QTableWidget>
#include <QTime>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>
namespace diffzilla::gui
{
enum class LinkedUnitState { Pending, Comparing, Compared };
struct LinkedUnitRow {
    QString origin;
    std::string id;
    QString name, object_file, input, note, presentation_problem;
    LinkedUnitState state = LinkedUnitState::Pending;
    std::optional<diff::MaskedReportTotals> totals;
    bool matched = false;
};
struct LinkedWindowFrame {
    // What the inputs looked like before they were read.
    std::optional<QByteArray> stamp;
    ImageContextCapture capture;
    std::optional<diff::LinkedWorkbenchSource> source;
    std::optional<diff::UnitTypeSnapshot> type_snapshot;
    std::optional<DiffLinkedSettings> default_paths;
    QString defaults_problem;
    std::shared_ptr<const char> identity = std::make_shared<const char>(0);
    std::shared_ptr<const diff::LinkedImageReport> raw;
    std::optional<diff::ProjectReport> mapped;
    std::shared_ptr<const diff::LinkedTodoReport> todo;
    std::shared_ptr<const LinkedImagePages> pages;
    QString raw_problem, mapped_problem, browser_problem, todo_problem;
    std::shared_ptr<const LinkedSymbolSnapshot> browser;
    std::vector<std::shared_ptr<const LinkedUnitRow>> units;
    std::size_t units_bytes = 0, units_compared = 0;
    // The objects whose rows changed since the page last showed this run's progress.
    std::vector<std::size_t> changed_units;
    QString units_problem;
    bool mapped_stopped = false;
    std::size_t previous_bytes = 0;
    bool complete = false;
    std::uint64_t artifacts = 0;
    bool reused = false;
    // The objects list was a draft that pinned an earlier MAP; the pin was removed before reading it.
    bool unpinned = false;
    // What was read, as a digest (linked_inputs_key), and the options the results were computed with.
    std::string inputs_key;
    DiffPreferences prefs;
    DiffMaskRules rules;
    std::optional<bool> enabled;
    // When these results were computed (HH:mm), and whether this frame shows them again after a read
    // found nothing different.
    QString compared_at;
    bool unchanged = false;
};
struct LinkedWindowSymbol {
    std::shared_ptr<const LinkedWindowFrame> owner;
    diff::LinkedSymbolComparison comparison;
    std::optional<diff::DataView> view;
};
// One mapped comparison's object progress, from its worker to the page. The worker never waits for the page:
// it leaves its newest state here, and the page shows it at most once per LinkedExePage::unit_progress_interval_.
struct LinkedUnitProgress {
    // The frame the comparison started from. The page shows it with the parts below in place.
    std::shared_ptr<const LinkedWindowFrame> basis;
    std::mutex mutex;
    std::vector<std::shared_ptr<const LinkedUnitRow>> units;
    std::size_t units_bytes = 0, units_compared = 0;
    std::shared_ptr<const LinkedSymbolSnapshot> browser;
    QString browser_problem;
    // Each symbol list the worker made since the page last took them, in order, so the page can change its
    // table one object at a time.
    std::vector<std::shared_ptr<const LinkedSymbolSnapshot>> steps;
    std::vector<std::size_t> changed;
    // The page has a take queued or timed.
    bool posted = false;
    // The page refused a delivery, as when the mapping changed: the worker stops at its next object.
    bool refused = false;
    // Page thread only: when the page last showed a delivery.
    std::chrono::steady_clock::time_point shown;
};
namespace
{
// Memory the page may use for one comparison: its reads, the comparison's own tables, and the previous read
// while a new one is made. The read of the exe, MAP and objects alone has its own limit. These guard against
// runaway inputs. Sized from the largest project measured: Red Alert 2's read needs 447 MiB (December 2026).
constexpr std::size_t linked_memory_limit = 2048ull * 1024 * 1024;
constexpr std::size_t linked_read_limit = 1024ull * 1024 * 1024;
std::size_t unit_bytes(const LinkedUnitRow& row)
{
    return 2048 + 4ull * (row.id.size() + row.name.size() + row.object_file.size() + row.input.size() + row.note.size() +
                          row.presentation_problem.size());
}
// Everything the page read for one comparison, as a digest: the paths and the stamp of the exe, MAP, objects
// list and resources list; the original's and the linked exe's SHA-256; the MAP's and the lists' SHA-256 and
// how each read ended; every object's ID, MAP origin, lines, unit, path, archive origin, SHA-256 and the
// size and write time of its file; every resource file's SHA-256; and each unit's PDB file with its SHA-256
// or why it was not read. Two reads with equal keys gave the comparison the same bytes.
std::string linked_inputs_key(const LinkedWindowFrame& frame, const NativeTaskControl* control)
{
    std::string key;
    const auto add = [&](std::string_view part) {
        key += std::to_string(part.size());
        key += ':';
        key += part;
    };
    const auto add_path = [&](const std::filesystem::path& file) {
        const auto bytes = file.u8string();
        add({reinterpret_cast<const char*>(bytes.data()), bytes.size()});
    };
    const auto add_capture = [&](const diff::LinkedArtifactCapture& capture) {
        add(diff::linked_artifact_state_name(capture.state));
        add(capture.limited ? "limited" : "");
        add(capture.problem);
    };
    const auto& source = *frame.source;
    const auto& paths = source.paths();
    for (const auto* file : {&paths.image, &paths.map, &paths.inputs, &paths.resource_inputs, &paths.variant})
        add_path(*file);
    add(frame.stamp ? std::string_view(frame.stamp->constData(), static_cast<std::size_t>(frame.stamp->size()))
                    : std::string_view("no stamp"));
    add(source.original().sha256());
    add(source.image().sha256());
    add_capture(source.map_capture());
    add(source.map() ? source.map()->map.sha256() : std::string{});
    add_capture(source.inputs_capture());
    add(source.manifest_sha256());
    add(source.project_source() ? "units bound" : "no units");
    std::map<std::filesystem::path, std::string> stamps;
    if (const auto* objects = source.objects()) {
        add(std::to_string(objects->objects.size()));
        for (const auto& placed : objects->objects) {
            detail::task_checkpoint(control);
            const auto& input = placed.input;
            add(input.id);
            add(input.map_object);
            add(std::to_string(input.map_lines.size()));
            for (const auto line : input.map_lines)
                add(std::to_string(line));
            add(input.comparison_unit);
            add_path(input.path);
            add(input.object.sha256());
            if (input.archive)
                for (const auto& part : {input.archive->sha256, input.archive->member_identity, input.archive->member_name,
                                         std::to_string(input.archive->header_offset),
                                         std::to_string(input.archive->data_offset)})
                    add(part);
            else
                add("not archived");
            auto& stamp = stamps[input.path];
            if (stamp.empty()) {
                std::error_code error;
                const auto size = std::filesystem::file_size(input.path, error);
                const auto time = error ? std::filesystem::file_time_type{} : std::filesystem::last_write_time(input.path, error);
                stamp = error ? std::string("unreadable") :
                    std::to_string(size) + '@' + std::to_string(time.time_since_epoch().count());
            }
            add(stamp);
        }
    } else
        add("no objects");
    const auto& resources = source.resource_inputs();
    add(resources.selected ? "resources selected" : "no resources");
    if (resources.capture) {
        add(resources.capture->manifest_sha256);
        for (const auto& input : resources.capture->inputs)
            add(input.id), add(input.file.sha256());
    }
    add(resources.capture_problem);
    add(resources.comparison_problem);
    add(frame.type_snapshot ? frame.type_snapshot->content_digest() : std::string("no types"));
    return sha256(key);
}
void capture_units(LinkedWindowFrame& frame, const NativeTaskControl* control)
{
    constexpr std::size_t limit = 64 * 1024 * 1024;
    std::map<StableId, QString, std::less<>> origins;
    for (const auto& module : frame.capture.revision.modules())
        if (module.origin != ModuleOrigin::Object) {
            const auto word = text(module_origin_name(module.origin)).replace(u'-', u' ');
            origins.emplace(module.id, word.left(1).toUpper() + word.mid(1));
        }
    for (const auto& unit : diff::project_comparison_units(frame.capture.revision, control)) {
        detail::task_checkpoint(control);
        auto row = std::make_shared<LinkedUnitRow>();
        row->id = unit.id;
        row->name = text(unit.name);
        row->object_file = QFileInfo(text(unit.object_path)).fileName();
        if (const auto origin = origins.find(unit.module_id); origin != origins.end())
            row->origin = origin->second;
        if (const auto* source = frame.source->project_source())
            if (const auto input = source->input(unit.id)) {
                const auto& object = source->evidence().objects[*input].input;
                row->input = text(object.id);
                if (object.archive)
                    row->object_file = text(object.archive->member_name);
                else if (!object.map_object.empty())
                    row->object_file = QFileInfo(text(object.map_object)).fileName();
            }
        const auto bytes = unit_bytes(*row);
        if (bytes > limit - frame.units_bytes)
            throw ExportLimitError(too_large("Linked unit table retention limit exceeded"));
        frame.units_bytes += bytes;
        frame.units.push_back(std::move(row));
    }
}
// Applies one object's progress to the worker's own frame. The symbol list the worker made, if any, is added to
// `steps`. If it throws, the frame is left as it was.
void advance_unit(LinkedWindowFrame& frame, diff::ProjectUnitUpdate packet,
                  std::vector<std::shared_ptr<const LinkedSymbolSnapshot>>& steps, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto* prior = &frame;
    if (packet.unit_count != prior->units.size() || packet.unit_index >= prior->units.size() ||
        packet.unit_index != prior->units_compared || packet.unit_id != prior->units[packet.unit_index]->id ||
        (packet.stage != diff::ProjectUnitStage::Started && packet.stage != diff::ProjectUnitStage::Compared))
        throw ValidationError(internal_error("Linked unit delivery changed its current-run scope or order"));
    const bool compared = packet.stage == diff::ProjectUnitStage::Compared;
    const auto& previous = prior->units[packet.unit_index];
    if (packet.completed_units != packet.unit_index + (compared ? 1 : 0) ||
        (compared ? previous->state != LinkedUnitState::Comparing || !packet.totals
                  : previous->state != LinkedUnitState::Pending || packet.totals.has_value() || !packet.json.empty()))
        throw ValidationError(internal_error("Linked unit delivery has an invalid phase transition"));
    struct Next {
        std::size_t units_compared;
        std::shared_ptr<const LinkedSymbolSnapshot> browser;
        QString browser_problem;
    } values{prior->units_compared, prior->browser, prior->browser_problem};
    auto* next = &values;
    auto row = std::make_shared<LinkedUnitRow>(*previous);
    row->state = compared ? LinkedUnitState::Compared : LinkedUnitState::Comparing;
    if (compared) {
        if (text(packet.input_id) != previous->input)
            throw ValidationError(internal_error("The linked object report used different inputs. Compare again."));
        row->totals = *packet.totals;
        row->matched = packet.comparison_complete;
        next->units_compared = packet.completed_units;
        if (packet.json.empty()) {
            if (packet.problem.empty())
                throw ValidationError(internal_error("The linked object report did not include its rows"));
            row->presentation_problem = text(packet.problem).left(1024);
            next->browser_problem = row->presentation_problem;
        } else {
            try {
                // Read once, for the object's notes and its rows.
                const auto parsed = QJsonDocument::fromJson(QByteArray::fromStdString(packet.json));
                {
                    const auto document = parsed.object();
                    const auto units = document["units"].toArray();
                    if (units.size() != 1 || !units[0].isObject())
                        throw ValidationError(internal_error("Linked unit delivery has no unit summary"));
                    QStringList notes;
                    for (const auto& note : units[0].toObject()["diagnostics"].toArray())
                        if (notes.size() < 8)
                            notes.push_back(note.toString().left(256));
                    row->note = notes.join("; ").left(1024);
                }
                const auto& source = *prior->source;
                const auto leaf =
                    capture_linked_symbol_rows(parsed, packet.json.size(),
                                               {prior->capture.revision.id(), prior->capture.revision.digest(),
                                                source.original().sha256(), source.image().sha256()},
                                               control, LinkedSymbolProjection::UnitProgress);
                if (next->browser)
                    next->browser = replace_linked_unit_rows(next->browser, leaf, control);
            } catch (const TaskCancelled&) {
                throw;
            } catch (const ValidationError& error) {
                row->presentation_problem = text(error.what()).left(1024);
                next->browser_problem = row->presentation_problem;
            }
        }
    }
    const auto without = frame.units_bytes - unit_bytes(*previous), bytes = unit_bytes(*row);
    if (bytes > 64 * 1024 * 1024 - without)
        throw ExportLimitError(too_large("Linked unit table retention limit exceeded"));
    detail::task_checkpoint(control);
    if (next->browser != frame.browser)
        steps.push_back(next->browser);
    frame.units_compared = next->units_compared;
    frame.browser = std::move(next->browser);
    frame.browser_problem = std::move(next->browser_problem);
    frame.units_bytes = without + bytes;
    frame.units[packet.unit_index] = std::move(row);
    frame.changed_units.push_back(packet.unit_index);
}
// What stands between the two files, as far as this frame knows yet.
void fill_todo(LinkedWindowFrame& frame, const NativeTaskControl* control)
{
    if (!frame.raw)
        return;
    try {
        auto keeper = std::make_shared<const diff::LinkedWorkbenchSource>(*frame.source);
        diff::LinkedTodoInput input;
        input.target = &keeper->original();
        input.base = &keeper->image();
        input.raw = frame.raw.get();
        input.objects = keeper->objects();
        input.map = keeper->map();
        input.imports = &keeper->imports();
        input.resources = &keeper->resources();
        if (frame.mapped) {
            auto symbols = diff::linked_todo_symbols(*frame.mapped, control);
            input.rows = std::move(symbols.rows);
            input.code_percent = symbols.code_percent;
            input.exact_percent = symbols.exact_percent;
            input.functions = symbols.functions;
            input.functions_at_100 = symbols.functions_at_100;
        } else
            input.provisional = keeper->project_source() != nullptr;
        auto report = std::make_shared<const diff::LinkedTodoReport>(diff::linked_todo(std::move(input), control));
        frame.pages = build_linked_image_pages(report, keeper->original(), keeper->image(), keeper, control);
        frame.todo = std::move(report);
        frame.todo_problem.clear();
    } catch (const TaskCancelled&) {
        throw;
    } catch (const std::exception& error) {
        frame.todo_problem = text(error.what());
    }
}
QString list_file_name(const std::filesystem::path& file) { return QString::fromStdWString(file.filename().wstring()); }
// A list that pins the map_sha256 of another MAP. The page's own drafts no longer pin it.
bool stale_map_pin(const diff::LinkedArtifactCapture& capture)
{
    return capture.state == diff::LinkedArtifactState::Refused &&
           capture.problem.find("manifest MAP hash mismatch") != std::string::npos;
}
// The stage a worker reports, as the run line says it. Empty: the line keeps what it says.
QString run_stage(std::string_view phase, std::size_t completed, std::optional<std::size_t> total)
{
    if (phase.starts_with("link-map"))
        return "Reading the linker map…";
    if (phase == "link-input-captured")
        return total ? QString("Reading objects: %1 of %2").arg(completed).arg(*total) : QString("Reading objects…");
    if (phase.starts_with("linked-object"))
        return "Checking the objects against the linked exe…";
    if (phase == "linked-file-bytes")
        return "Comparing the whole file…";
    return {};
}
QString optional_problems(const diff::LinkedWorkbenchSource& source)
{
    QStringList problems;
    for (const auto& [name, state] : {std::pair{"MAP", &source.map_capture()}, {"Inputs", &source.inputs_capture()}})
        if (state == &source.inputs_capture() && stale_map_pin(*state))
            problems.push_back(QString("The objects list %1 was made for an earlier build of %2. Prepare it again, or choose another list under Inputs…")
                                   .arg(list_file_name(source.paths().inputs), list_file_name(source.paths().map)));
        else if (state->state == diff::LinkedArtifactState::Refused || state->state == diff::LinkedArtifactState::Blocked)
            problems.push_back(QString::fromLatin1(name) + " " + text(diff::linked_artifact_state_name(state->state)) +
                               (state->limited ? " (limit): " : ": ") + text(state->problem));
    const auto& resources = source.resource_inputs();
    if (resources.selected && !resources.capture)
        problems.push_back("RES inputs " + text(resources.capture_problem));
    else if (resources.capture && (!resources.comparison || !resources.comparison->inventory_complete))
        problems.push_back("RES input comparison " + text(resources.comparison_problem.empty() && resources.comparison
                                                              ? resources.comparison->problem
                                                              : resources.comparison_problem));
    return problems.join('\n');
}
QString number(std::optional<std::uint64_t> v) { return v ? "0x" + QString::number(*v, 16) : QString("absent"); }
constexpr auto defaults_tip = "Applies these criteria and PE rules to Shared and these output paths to This machine. You can undo this edit. File > Save writes the settings. Ignore masks applies to this window.";
QString pe_rule_tip(DiffMaskRule rule)
{
    const auto what = [rule] {
        switch (rule) {
        case DiffMaskRule::CoffTimestamp: return "The build time in the COFF header.";
        case DiffMaskRule::Checksum: return "The checksum in the optional header.";
        case DiffMaskRule::ResourceTimestamps: return "The time stamps in the resource directories.";
        case DiffMaskRule::DebugTimestamps: return "The time stamps in the debug directory.";
        case DiffMaskRule::DebugData: return "The data the debug directory points to.";
        case DiffMaskRule::CoffSymbols: return "The COFF symbol and string tables.";
        case DiffMaskRule::RichHeader: return "The linker's Rich header.";
        case DiffMaskRule::HeaderSlack: return "The bytes between the headers and the first section's raw data.";
        case DiffMaskRule::SectionPadding: return "Raw section bytes past each section's virtual size.";
        case DiffMaskRule::Overlay: return "File bytes past the mapped end of the image.";
        case DiffMaskRule::Certificates: return "The certificate table.";
        case DiffMaskRule::Count: break;
        }
        return "";
    }();
    return QString("%1 Affects only the whole-file result with masks.").arg(what);
}
QString percent(std::optional<double> v) { return v ? text(diff::format_percent(*v)) + "%" : QString("unavailable"); }
QString path_text(const std::filesystem::path& p) { return QString::fromStdU16String(p.u16string()); }
void fit_columns(QTableWidget& table)
{
    table.horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    table.horizontalHeader()->setStretchLastSection(true);
}
QTableWidget* table(QWidget* parent, const QStringList& headings, const char* name)
{
    auto* t = new QTableWidget(0, static_cast<int>(headings.size()), parent);
    t->setObjectName(name);
    t->setHorizontalHeaderLabels(headings);
    t->setEditTriggers(QAbstractItemView::NoEditTriggers);
    configure_result_table(*t);
    t->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    return t;
}
void append(QTableWidget* t, const QStringList& values, int state_column = -1)
{
    const int row = t->rowCount();
    t->insertRow(row);
    for (int n = 0; n < values.size(); ++n) {
        auto* item = n == state_column ? new ToneItem(values[n], state_tone(values[n])) : new QTableWidgetItem(values[n]);
        // Rows hold one line; the rest of a long value or diagnostic is on hover.
        item->setToolTip(values[n]);
        t->setItem(row, n, item);
    }
}
QString rule_label(QString name)
{
    name.replace('_', ' ');
    name[0] = name[0].toUpper();
    return name.replace("Coff", "COFF");
}
} // namespace
LinkedExePage::LinkedExePage(std::shared_ptr<ProjectContext> context, std::function<void(Rva)> navigate,
                                   QMainWindow& host)
    : QWidget(&host), host_(host), context_(std::move(context)), session_(context_->session()),
      navigate_(std::move(navigate)),
      runner_(std::make_unique<LatestTaskRunner>("linked-overview", QThread::LowPriority)),
      symbol_runner_(std::make_unique<LatestTaskRunner>("linked-symbol")), root_(session_.info().root)
{
    chrome_=std::make_unique<CompareActionList>(host_,*this);auto& chrome=*chrome_;
    chrome.activated=[this] { actions(); };
    auto* central = this;
    auto* layout = new QVBoxLayout(central);
    layout->setContentsMargins(ui::flush_margins);
    layout->setSpacing(ui::no_spacing);
    // Inputs and rare settings open on request; the window itself is for reading results.
    inputs_ = new OptionsWindow("Linked inputs", "linkedInputsWindow", this);
    options_ = new OptionsWindow("Linked exe options", "linkedOptions", this);
    // Each Settings button says beside it what Settings changes, so it does not stand alone under its heading.
    const auto settings_row = [](OptionsWindow& window, const char* name, const QString& reason) {
        auto* row = new QHBoxLayout;
        auto* button = new QPushButton("Settings\u2026", &window);
        button->setObjectName(name);
        row->addWidget(button);
        auto* why = new QLabel(reason, &window);
        why->setObjectName(QString(name) + "Reason");
        why->setWordWrap(true);
        ui::set_text_tone(*why, ui::TextTone::Secondary);
        row->addWidget(why, 1);
        window.section("Settings")->addLayout(row);
        return button;
    };
    auto* settings_button = settings_row(*options_, "linkedDiffOpenSettings",
        "Sets the comparison defaults and paths for the whole project.");
    connect(settings_button, &QPushButton::clicked, this, [this] { open_settings(session_, &host_); });
    auto* inputs_settings = settings_row(*inputs_, "linkedDiffInputsSettings",
        "Sets the linked exe, its map and the lists for the whole project. The paths below change only this comparison.");
    connect(inputs_settings, &QPushButton::clicked, this, [this] { open_settings(session_, &host_); });
    auto* form = new QFormLayout;
    inputs_->section("Build outputs")->addLayout(form);
    const char* names[] = {"linkedDiffExe", "linkedDiffMap", "linkedDiffInputs", "linkedDiffResourceInputs"};
    const char* labels[] = {"Linked exe", "Linker map (optional)", "Objects list (JSON)",
                            "Resources list (JSON, optional)"};
    const char* help[] = {nullptr, nullptr,
        "Optional for comparing the executables. For object scores, this list connects entries in the linker map to your .obj files and library members. "
        "Choose the linker map here, then press Refresh on the Linked exe page. If the map identifies objects, use Prepare objects list on the To do, Objects, or Code / data tab.",
        "Lists the .res files passed to the linker so you can compare their records with the linked resources. Leave it blank unless you want to trace the resources back to those files."};
    for (std::size_t n = 0; n < paths_.size(); ++n) {
        auto* row = new QHBoxLayout;
        paths_[n] = new QLineEdit(inputs_);
        paths_[n]->setMaxLength(65536);
        paths_[n]->setMinimumWidth(ui::path_field_width);
        paths_[n]->setObjectName(names[n]);
        row->addWidget(paths_[n], 1);
        auto* choose = new QPushButton("Choose…", inputs_);
        choose->setObjectName("linkedDiffChoose" + QString::number(n));
        row->addWidget(choose);
        form->addRow(labels[n], row);
        paths_[n]->setAccessibleName(labels[n]);
        if (help[n]) {
            auto* explanation = new QLabel(help[n], inputs_);
            explanation->setObjectName(QString::fromLatin1(names[n]) + "Help");
            explanation->setWordWrap(true);
            ui::set_text_tone(*explanation, ui::TextTone::Secondary);
            form->addRow(explanation);
            paths_[n]->setAccessibleDescription(help[n]);
        }
        connect(choose, &QPushButton::clicked, this, [this, n] {
            QPointer<LinkedExePage> self(this);
            QPointer<QFileDialog> dialog = new QFileDialog(this, "Choose build output", paths_[n]->text());
            chooser_ = dialog;
            dialog->setFileMode(QFileDialog::ExistingFile);
            const auto outcome = dialog->exec();
            if (!self)
                return;
            const auto selected = dialog && outcome == QDialog::Accepted ? dialog->selectedFiles() : QStringList{};
            delete dialog.data();
            self->chooser_.clear();
            if (!self->closing_ && !selected.isEmpty()) {
                try {
                    QSettings settings;
                    remember_network_path(settings, self->session_.info().root, selected.front());
                    self->paths_[n]->setText(QDir::toNativeSeparators(selected.front()));
                    self->refresh(true);
                } catch (const std::exception& error) {
                    self->problem_ = QString::fromUtf8(error.what()); self->actions();
                }
            }
        });
        connect(paths_[n], &QLineEdit::textChanged, this, [this] {
            paths_override_ = true;
            invalidate("Output selection changed; refresh required.", true);
        });
        connect(paths_[n], &QLineEdit::textEdited, this, [this, n] { paths_[n]->setProperty("pathChosenHere", paths_[n]->text()); });
        connect(paths_[n], &QLineEdit::returnPressed, this, [this] { refresh(true); });
    }
    auto* compare_section = options_->section("Compare");
    const auto criteria = add_criteria(*compare_section, options_,
                                       {"linkedCriterion_name", "linkedCriterion_mapped_address",
                                        "linkedCriterion_data_value", "linkedCriterion_addend",
                                        "linkedCriterion_storage", "linkedCriterion_type",
                                        "linkedCriterion_relax_externals"});
    criteria_ = {criteria.name,    criteria.mapped_address, criteria.data_value,     criteria.addend,
                 criteria.storage, criteria.type,           criteria.relax_externals};
    for (auto* box : criteria_)
        connect(box, &QCheckBox::toggled, this, [this] {
            override_ = true;
            invalidate("Criteria changed.");
            schedule();
        });
    auto* padding_row = new QHBoxLayout;
    compare_section->addLayout(padding_row);
    padding_ = add_padding_choice(*padding_row, options_);
    padding_row->addStretch();
    ignore_masks_ = new QCheckBox("Ignore masks", options_);
    ignore_masks_->setObjectName("linkedDiffIgnoreMasks");
    ignore_masks_->setToolTip("Compares without the saved masks in this window. The project does not change.");
    compare_section->addWidget(ignore_masks_);
    auto* symbols_section = options_->section("Symbols");
    follow_ = new QCheckBox("Follow mapper", options_);
    follow_->setObjectName("linkedDiffFollowMapper");
    follow_->setChecked(true);
    follow_->setToolTip("Selecting a symbol in the mapper selects it here, without activating this window.");
    symbols_section->addWidget(follow_);
    show_padding_ = new QCheckBox("Show padding", options_);
    show_padding_->setObjectName("linkedDiffShowPadding");
    show_padding_->setToolTip("Shows physical padding rows. The padding choice above controls scoring.");
    symbols_section->addWidget(show_padding_);
    browser_scopes_ = new QCheckBox("Include related output files", options_);
    browser_scopes_->setObjectName("linkedSymbolsScopes");
    browser_scopes_->setToolTip("Adds owned ranges and padding findings to the symbol list. They are not separate symbols.");
    symbols_section->addWidget(browser_scopes_);
    auto* project_section = options_->section("Project");
    defaults_ = new QPushButton("Set as project default", options_);
    defaults_->setObjectName("linkedDiffSaveDefaults");
    defaults_->setToolTip(defaults_tip);
    project_section->addWidget(defaults_, 0, Qt::AlignLeft);

    auto* header = new HeaderBar(central);
    auto* controls = new QHBoxLayout(header);
    controls->setContentsMargins(ui::header_margins);
    layout->addWidget(header);
    source_ = new QComboBox(header);
    source_->setObjectName("linkedDiffSource");
    source_->addItems({"Applied mapping", "Saved mapping"});
    source_->setToolTip("Which mapping the comparison reads: the applied draft, which includes edits not saved yet, or the last save.");
    // The same label as the Symbol page's control.
    auto* source_label = new QLabel("Compare against", header);
    source_label->setObjectName("linkedDiffSourceLabel");
    ui::set_text_tone(*source_label, ui::TextTone::Secondary);
    source_label->setBuddy(source_);
    controls->addWidget(source_label);
    controls->addWidget(source_);
    verdict_ = new ElidedLabel(header);
    verdict_->setObjectName("linkedDiffVerdict");
    verdict_->setTextFormat(Qt::PlainText);
    controls->addWidget(verdict_, 1);
    masked_chip_ = new StatusChip({}, "linkedDiffChipMasked", header, ChipLevel::Info);
    mapped_chip_ = new StatusChip("may change", "linkedDiffChipMapped", header);
    mapped_chip_->setToolTip("Some scores could change after confirming symbol sizes, finishing the comparison, or resolving a section difference or an unpaired symbol. "
                             "Weak declarations and missing objects can also affect the scores. See the state, size and notes on the Objects tab.");
    proposals_chip_ = new StatusChip("rule proposals need confirmation", "linkedDiffChipProposals", header);
    proposals_chip_->setToolTip("Large PE rule masks wait for your confirmation. Open the Headers tab to review them.");
    optional_chip_ = new StatusChip("optional inputs unavailable", "linkedDiffChipOptional", header, ChipLevel::Caution);
    unsaved_chip_ = new StatusChip("unsaved", "linkedDiffChipUnsaved", header, ChipLevel::Info);
    stale_chip_ = new StatusChip("stale", "linkedDiffChipStale", header);
    changed_chip_ = new StatusChip("inputs changed", "linkedDiffChipChanged", header, ChipLevel::Caution);
    changed_chip_->setToolTip("The linked exe, its map or an input list changed on disk. Nothing has been read: press F5 to compare it.");
    for (auto* chip : {unsaved_chip_, masked_chip_, optional_chip_, proposals_chip_, changed_chip_, stale_chip_, mapped_chip_})
        controls->addWidget(chip);
    cancel_ = new QPushButton("Cancel", header);
    cancel_->setObjectName("linkedDiffCancel");
    auto* run = new QPushButton("Refresh", header);
    run->setObjectName("linkedDiffRefresh");
    run->setToolTip("Reads the build outputs again and compares every symbol. What earlier runs read from the original "
                    "is used again while the mapping is unchanged (F5).");
    auto* full = new QPushButton("Full comparison", header);
    full->setObjectName("linkedDiffFullCompare");
    full->setToolTip("Reads the build outputs again, compares every symbol and reads the original again for each one, "
                     "as the command line does (Shift+F5).");
    inputs_button_ = new QPushButton("Inputs…", header);
    inputs_button_->setObjectName("linkedDiffInputsButton");
    inputs_button_->setToolTip("Chooses the linked exe and optional linker map, Objects list and Resources list.");
    connect(inputs_button_, &QPushButton::clicked, inputs_, &OptionsWindow::present);
    auto* options_button = new QPushButton("Options…", header);
    options_button->setObjectName("linkedDiffOptionsButton");
    options_button->setToolTip("Comparison criteria, padding, symbol display and project defaults (Ctrl+,).");
    connect(options_button, &QPushButton::clicked, options_, &OptionsWindow::present);
    for (auto* button : {cancel_, run, full, inputs_button_, options_button})
        controls->addWidget(button);
    connect(full, &QPushButton::clicked, this, &LinkedExePage::refresh_in_full);
    banner_ = new SetupBanner("linkedDiffBanner", central);
    banner_inputs_ = new QPushButton("Inputs…", banner_);
    banner_inputs_->setObjectName("linkedDiffBannerInputs");
    connect(banner_inputs_, &QPushButton::clicked, inputs_, &OptionsWindow::present);
    banner_->add_button(banner_inputs_);
    auto* settings_fix = new QPushButton("Open settings", banner_); settings_fix->setObjectName("linkedDiffBannerSettings"); banner_->add_button(settings_fix);
    banner_settings_ = settings_fix;
    settings_fix->hide();
    connect(settings_fix, &QPushButton::clicked, this, [this] { open_settings(session_, &host_); });
    network_use_ = new QPushButton("Use it", banner_);
    network_use_->setObjectName("linkedDiffUseNetworkPath");
    banner_->add_button(network_use_);
    connect(network_use_, &QPushButton::clicked, this, [this] {
        try {
            use_network_path(session_.info().diff_configuration, session_.info().root);
            refresh(true);
        } catch (const std::exception& error) { problem_ = QString::fromUtf8(error.what()); actions(); }
    });
    layout->addWidget(banner_);
    auto* window_split = new QSplitter(Qt::Vertical, this);
    // Otherwise Details can open smaller than its text and cut it.
    window_split->setChildrenCollapsible(false);
    layout->addWidget(window_split, 1);
    tabs_ = new QTabWidget(this);
    tabs_->setDocumentMode(true);
    tabs_->setObjectName("linkedDiffTabs");
    window_split->addWidget(tabs_);
    details_pane_ = new QWidget(this);
    details_pane_->setObjectName("linkedDiffDetailsPane");
    // A splitter does not ask wrapped text how tall it needs to be.
    details_pane_->setMinimumHeight(ui::text_panel_height);
    auto* details_layout = new QVBoxLayout(details_pane_);
    details_layout->setContentsMargins(ui::panel_margins);
    window_split->addWidget(details_pane_);
    window_split->setStretchFactor(0, 3);
    window_split->setStretchFactor(1, 1);
    summary_ = new QLabel(details_pane_);
    summary_->setObjectName("linkedDiffSummary");
    summary_->setTextFormat(Qt::PlainText);
    summary_->setWordWrap(true);
    details_layout->addWidget(summary_);
    report_ = new QPlainTextEdit(details_pane_);
    report_->setObjectName("linkedDiffMappedReport");
    report_->setReadOnly(true);
    report_->setFont(ui::code_font());
    details_layout->addWidget(report_, 1);
    status_ = new StatusLine("Open a mapping and attach its verified original executable.", this);
    status_->setObjectName("linkedDiffStatus");
    status_->setTextFormat(Qt::PlainText);
    status_->setContentsMargins(ui::status_item_margins);
    chrome.status(status_, 1);
    // What a run is doing now, in the status line's place, so every tab shows it.
    run_panel_ = new QWidget(this);
    run_panel_->setObjectName("linkedDiffRunPanel");
    auto* run_line = new QHBoxLayout(run_panel_);
    run_line->setContentsMargins(ui::status_item_margins);
    run_label_ = new ElidedLabel("Reading build outputs…", run_panel_);
    run_label_->setObjectName("linkedDiffRunLabel");
    run_label_->setTextFormat(Qt::PlainText);
    run_line->addWidget(run_label_, 1);
    run_bar_ = new QProgressBar(run_panel_);
    run_bar_->setObjectName("linkedDiffRunBar");
    run_bar_->setRange(0, 0);
    run_bar_->setMaximumWidth(ui::short_field_width);
    run_bar_->setTextVisible(false);
    run_bar_->setFixedHeight(ui::spacing_row);
    run_line->addWidget(run_bar_, 1);
    run_panel_->hide();
    chrome.status(run_panel_, 1);
    // Which parts of the file the masked result leaves out. What they found shows on Headers.
    auto* rules = new QGridLayout;
    options_->section("PE rule masks")->addLayout(rules);
    for (std::size_t n = 0; n < rule_boxes_.size(); ++n) {
        auto name = text(diff_mask_rule_name(static_cast<DiffMaskRule>(n)));
        rule_boxes_[n] = new QCheckBox(rule_label(name), this);
        rule_boxes_[n]->setObjectName("linkedRule_" + name);
        rule_boxes_[n]->setToolTip(pe_rule_tip(static_cast<DiffMaskRule>(n)));
        rules->addWidget(rule_boxes_[n], static_cast<int>(n / 4), static_cast<int>(n % 4));
        connect(rule_boxes_[n], &QCheckBox::toggled, this, [this, n] {
            confirmed_[n] = false;
            override_ = true;
            invalidate("PE rule changed.");
            schedule();
        });
    }
    rules->setColumnStretch(4, 1);
    headers_page_ = new QWidget(this);
    auto* headers_layout = new QVBoxLayout(headers_page_);
    headers_layout->setContentsMargins(ui::flush_margins);
    headers_layout->setSpacing(ui::no_spacing);
    rules_banner_ = new SetupBanner("linkedDiffRulesBanner", headers_page_);
    rules_banner_->hide();
    confirm_ = new QPushButton("Confirm displayed large-rule proposals…", rules_banner_);
    confirm_->setObjectName("linkedDiffConfirmRules");
    rules_banner_->add_button(confirm_);
    headers_layout->addWidget(rules_banner_);
    auto* headers_split = new QSplitter(Qt::Vertical, headers_page_);
    headers_split->setChildrenCollapsible(false);
    headers_layout->addWidget(headers_split, 1);
    headers_ =
        table(headers_split, {"Header or record field", "Original", "Linked exe", "Original / linked file offset"},
              "linkedDiffHeaders");
    fit_columns(*headers_);
    set_empty_text(*headers_, "No header or record field differs");
    headers_split->addWidget(headers_);
    findings_ = table(headers_split, {"Rule / mask", "Side", "State", "Detected / applied bytes", "Details"},
                      "linkedDiffRuleFindings");
    set_empty_text(*findings_, "No rule findings.");
    fit_columns(*findings_);
    headers_split->addWidget(findings_);
    headers_split->setStretchFactor(0, 3);
    headers_split->setStretchFactor(1, 1);
    connect(headers_, &QTableWidget::cellActivated, this, [this](int row) {
        const auto* item = headers_->item(row, 0);
        if (item && item->data(Qt::UserRole).toBool()) {
            follows_open_ = !follows_open_;
            update_headers_group();
        }
    });
    auto* ranges_page = new QWidget(this);
    auto* ranges_layout = new QVBoxLayout(ranges_page);
    ranges_layout->setContentsMargins(ui::flush_margins);
    ranges_layout->setSpacing(ui::no_spacing);
    measures_ = table(ranges_page, {"Result", "Verdict", "Equal / total bytes", "Percent / scope"}, "linkedDiffMeasures");
    fit_columns(*measures_);
    measures_->setFixedHeight(ui::listing_min_rows * ui::result_row_height + ui::control_row_height);
    ranges_layout->addWidget(measures_);
    auto* ranges_note = new QLabel("Whole-file percentages compare bytes at the same offset. When a function changes size, the bytes after it "
                                   "move and the percentage can drop. Objects compares each symbol at its own location. The totals include ranges "
                                   "beyond those shown.", ranges_page);
    ranges_note->setObjectName("linkedDiffRangesNote");
    ranges_note->setWordWrap(true);
    ranges_note->setContentsMargins(ui::cell_margins);
    ranges_layout->addWidget(ranges_note);
    ranges_ = table(ranges_page, {"Domain", "Offset", "Size", "Difference"}, "linkedDiffRanges");
    fit_columns(*ranges_);
    ranges_layout->addWidget(ranges_, 1);
    auto* unit_page = new QWidget(this);
    auto* unit_layout = new QVBoxLayout(unit_page);
    unit_layout->setContentsMargins(ui::flush_margins);
    unit_layout->setSpacing(ui::no_spacing);
    units_setup_ = new SetupBanner("linkedDiffUnitsSetup", unit_page);
    units_draft_ = new QPushButton("Prepare objects list", units_setup_);
    units_draft_->setObjectName("linkedDiffDraftInputs");
    units_draft_->setToolTip("Reads only the MAP and writes its list of objects beside it for you to review. It does not open the objects or run a command.");
    connect(units_draft_, &QPushButton::clicked, this, &LinkedExePage::draft_inputs);
    auto* units_setup_inputs = new QPushButton("Inputs…", units_setup_);
    units_setup_inputs->setObjectName("linkedDiffUnitsSetupInputs");
    connect(units_setup_inputs, &QPushButton::clicked, inputs_, &OptionsWindow::present);
    units_setup_->add_button(units_draft_);
    units_setup_->add_button(units_setup_inputs);
    units_setup_->hide();
    unit_layout->addWidget(units_setup_);
    units_status_ = new QLabel(unit_page);
    units_status_->setObjectName("linkedDiffUnitStatus");
    units_status_->setTextFormat(Qt::PlainText);
    units_status_->setWordWrap(true);
    units_status_->setContentsMargins(ui::cell_margins);
    units_status_->hide();
    unit_layout->addWidget(units_status_);
    units_ = table(unit_page,
                   {"Object", "Input", "State", "Match, code and data", "Match, excusing mapping", "Match with masks", "Scored bytes",
                    "Symbols exact", "Size confirmed", "Notes"},
                   "linkedDiffUnits");
    units_->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    units_->setColumnWidth(0, 300);
    units_->setColumnWidth(2, 170);
    for (int column : {3, 6, 8})
        units_->setColumnWidth(column, 100);
    units_->setColumnWidth(3, units_->fontMetrics().horizontalAdvance("Match, code and data") + 2 * ui::spacing_group);
    for (int column : {4, 5})
        units_->setColumnWidth(column, 130);
    units_->setColumnWidth(7, 100);
    // The match, functions and state say most of it. The rest stays a right-click on the header away.
    for (const int column : {1, 4, 5, 6, 8})
        units_->setColumnHidden(column, true);
    const std::pair<int, const char*> unit_tips[] = {
        {2, "Whether this object's comparison has finished, and how it came out."},
        {3, "Share of scored code and data bytes that match for this object. The project header's Code fuzzy score measures functions only."},
        {4, "Also counts as matching any difference that a relocation in the mapping could explain. Check that relocation before editing the mapping."},
        {5, "The match with masks applied. It adds no exact-match credit."},
        {6, "The bytes this object's score counts."},
        {7, "Exact functions and data symbols out of all symbols in this object."},
        {8, "Yes when the size of every symbol is known. Otherwise its score may change."},
        {9, "Problems reading or presenting this object. Empty when there is nothing to report."}};
    for (const auto& [column, tip] : unit_tips)
        units_->horizontalHeaderItem(column)->setToolTip(tip);
    for (const int column : {3, 4, 5, 6})
        units_->horizontalHeaderItem(column)->setTextAlignment(number_alignment);
    add_column_menu(*units_, 1, 9);
    unit_layout->addWidget(units_, 1);
    connect(units_, &QTableWidget::cellClicked, this, [this](int row) {
        const auto* item = units_->item(row, 0);
        const auto folder = item ? item->data(Qt::UserRole + 1).toString() : QString{};
        if (folder.isEmpty())
            return;
        if (!collapsed_unit_folders_.remove(folder))
            collapsed_unit_folders_.insert(folder);
        apply_unit_folders();
    });
    symbol_page_ = new QWidget(this);
    auto* symbol_page = symbol_page_;
    connect(units_, &QTableWidget::itemDoubleClicked, this, [this](QTableWidgetItem* item) {
        if (current() && !units_->item(item->row(), 0)->data(Qt::UserRole).toString().isEmpty()) {
            browse_unit();
            tabs_->setCurrentWidget(symbol_page_);
        }
    });
    auto* symbol_layout = new QVBoxLayout(symbol_page);
    symbol_layout->setContentsMargins(ui::flush_margins);
    symbol_layout->setSpacing(ui::no_spacing);
    symbols_setup_ = new SetupBanner("linkedSymbolsSetup", symbol_page);
    symbols_draft_ = new QPushButton("Prepare objects list", symbols_setup_);
    symbols_draft_->setObjectName("linkedSymbolsDraftInputs");
    symbols_draft_->setToolTip(units_draft_->toolTip());
    connect(symbols_draft_, &QPushButton::clicked, this, &LinkedExePage::draft_inputs);
    auto* symbols_inputs = new QPushButton("Inputs…", symbols_setup_);
    symbols_inputs->setObjectName("linkedSymbolsInputs");
    connect(symbols_inputs, &QPushButton::clicked, inputs_, &OptionsWindow::present);
    symbols_setup_->add_button(symbols_draft_);
    symbols_setup_->add_button(symbols_inputs);
    symbols_setup_->hide();
    symbol_layout->addWidget(symbols_setup_);
    auto* symbols_split = new QSplitter(Qt::Horizontal, symbol_page);
    symbols_split->setChildrenCollapsible(false);
    symbol_layout->addWidget(symbols_split);
    auto* browser_panel = new QWidget(symbols_split);
    browser_panel->setMinimumWidth(ui::sidebar_min_width);
    auto* comparison_panel = new QWidget(symbols_split);
    symbol_layout = new QVBoxLayout(comparison_panel);
    symbol_layout->setContentsMargins(ui::top_gap_margins);
    symbol_layout->setSpacing(ui::no_spacing);
    symbols_split->setSizes({340, 1060});
    // Choosing from the list is the normal route; exact IDs and inputs open from View.
    manual_row_ = new QWidget(comparison_panel);
    auto* selected = new QHBoxLayout(manual_row_);
    selected->setContentsMargins(ui::cell_bottom_margins);
    symbol_layout->addWidget(manual_row_);
    manual_row_->hide();
    target_ = new QLineEdit(this);
    target_->setObjectName("linkedDiffTarget");
    target_->setPlaceholderText("Original symbol ID or raw linkage name");
    unit_ = new QLineEdit(this);
    unit_->setObjectName("linkedDiffUnit");
    unit_->setPlaceholderText("Object ID (optional)");
    input_ = new QComboBox(this);
    input_->setObjectName("linkedDiffInput");
    input_->setToolTip("This input list contains no objects. Use Inputs to choose an input list.");
    base_ = new QLineEdit(this);
    base_->setObjectName("linkedDiffBase");
    base_->setPlaceholderText("Raw name in your object (optional)");
    for (auto* field : {target_, unit_, base_}) {
        field->setMaxLength(field == unit_ ? 4096 : 1024 * 1024);
        selected->addWidget(field, 1);
    }
    selected->insertWidget(2, input_, 1);
    auto* compare = new QPushButton("Compare symbol", this);
    compare->setObjectName("linkedDiffCompareSymbol");
    selected->addWidget(compare);
    auto* navigation = new QHBoxLayout;
    navigation->setContentsMargins(ui::header_margins);
    navigation->setSpacing(ui::spacing_row);
    symbol_layout->addLayout(navigation);
    // The names alone; hovering shows the whole report.
    symbol_status_ = new StatusLine(this);
    symbol_status_->setObjectName("linkedDiffSymbolStatus");
    symbol_status_->setTextFormat(Qt::PlainText);
    symbol_status_->setFont(ui::title_font(symbol_status_->font()));
    navigation->addWidget(symbol_status_, 1);
    symbol_chip_ = new StatusChip({}, "linkedDiffSymbolChip", this);
    navigation->addWidget(symbol_chip_);
    symbol_score_ = new ScoreLabel("linkedDiffSymbolScore", this);
    navigation->addWidget(symbol_score_);
    navigation->addSpacing(ui::spacing_group);
    data_mode_ = new QComboBox(this);
    data_mode_->setObjectName("linkedDiffDataMode");
    data_mode_->addItems({"Hex", "Words", "Strings", "Typed"});
    data_mode_->setEnabled(false);
    data_mode_->hide();
    navigation->addWidget(data_mode_);
    const auto steps = add_step_buttons(*navigation, this, [this](bool forward) { difference(forward); }, "linkedDiffPreviousDifference", "linkedDiffNextDifference");
    step_buttons_ = {steps.previous, steps.next};
    show_ = new QPushButton("Show in mapper", this);
    show_->setToolTip("Shows this symbol's original address in the mapper (Ctrl+M).");
    show_->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_M));
    show_->setObjectName("linkedDiffShowOriginal");
    navigation->addWidget(show_);
    auto* split = new QSplitter(Qt::Vertical, this);
    symbol_layout->addWidget(split, 1);
    FunctionDiffHost symbol_host;
    symbol_host.is_current = [this] { return current() && symbol_frame_ != nullptr; };
    symbol_host.navigate_original = [this](Rva at) { if (navigate_) navigate_(at); };
    symbol_host.row_changed = [this] { explain(); actions(); };
    symbol_view_ = new FunctionDiffView(std::move(symbol_host), split, FunctionDiffMode::LinkedExe);
    symbol_view_->setObjectName("linkedSymbolView");
    symbol_view_->set_side_titles("Original", "Linked exe");
    row_position_ = symbol_view_->make_row_position(*this, "linkedDiffRowPosition");
    chrome.status(row_position_, 0, true);
    split->addWidget(symbol_view_);
    explain_ = new QPlainTextEdit(this);
    explain_->setObjectName("linkedDiffExplain");
    explain_->setReadOnly(true);
    split->addWidget(explain_);
    split->setStretchFactor(0, 3);
    split->setStretchFactor(1, 1);
    artifacts_ = table(inputs_, {"File", "State", "SHA-256 when known", "Path"},
                       "linkedDiffArtifacts");
    artifacts_->setColumnHidden(2, true);
    artifacts_->setTextElideMode(Qt::ElideMiddle);
    artifacts_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
    add_column_menu(*artifacts_, 1, 3);
    set_empty_text(*artifacts_, "Nothing read yet. After Refresh, this lists the linked exe, its map and the lists that were read, with the state of each.");
    inputs_->section("What was read")->addWidget(artifacts_);
    section_layout_ = new LinkedSectionLayoutView(this);
    imports_ = new LinkedImportView(navigate_, this);
    resources_ = new LinkedResourceView(navigate_, this);
    todo_ = new LinkedTodoView(this);
    todo_draft_ = new QPushButton("Prepare objects list", todo_->setup());
    todo_draft_->setObjectName("linkedTodoDraftInputs");
    todo_draft_->setToolTip(units_draft_->toolTip());
    connect(todo_draft_, &QPushButton::clicked, this, &LinkedExePage::draft_inputs);
    auto* todo_inputs = new QPushButton("Inputs…", todo_->setup());
    todo_inputs->setObjectName("linkedTodoInputs");
    connect(todo_inputs, &QPushButton::clicked, inputs_, &OptionsWindow::present);
    todo_->setup()->add_button(todo_draft_);
    todo_->setup()->add_button(todo_inputs);
    todo_->on_open = [this](const diff::LinkedTodoItem& item) { open_todo(item); };
    todo_->on_unexplained = [this] {
        image_->show_unexplained();
        tabs_->setCurrentWidget(image_);
    };
    image_ = new LinkedImageView(this);
    image_->add_raw_page(ranges_page);
    image_->on_open_row = [this](const std::string& id) { open_row(id); };
    image_->on_navigate = [this](std::uint32_t rva) {
        if (navigate_)
            navigate_(Rva{rva});
    };
    connect(ranges_, &QTableWidget::cellActivated, this, [this](int row) {
        const auto* item = ranges_->item(row, 1);
        if (!item)
            return;
        bool parsed = false;
        const auto offset = item->text().toULongLong(&parsed, 16);
        if (parsed && ranges_->item(row, 0)->text() != "Same RVA")
            image_->show_file_offset(offset);
    });
    tabs_->addTab(todo_, "To do");
    tabs_->addTab(unit_page, "Objects");
    tabs_->addTab(symbol_page, "Code / data");
    tabs_->addTab(image_, "Whole image");
    tabs_->addTab(imports_, "Imports");
    tabs_->addTab(resources_, "Resources");
    tabs_->addTab(headers_page_, "Headers");
    tabs_->addTab(section_layout_, "Sections");
    connect(tabs_, &QTabWidget::currentChanged, this, &LinkedExePage::update_details);
    debounce_ = new QTimer(this);
    debounce_->setSingleShot(true);
    debounce_->setInterval(100);
    connect(debounce_, &QTimer::timeout, this, [this] { refresh(false); });
    connect(run, &QPushButton::clicked, this, [this] { refresh_by_hand(); });
    connect(cancel_, &QPushButton::clicked, this, [this] {
        invalidate("Cancelled.");
        pending_ = false;
    });
    connect(compare, &QPushButton::clicked, this, &LinkedExePage::compare_symbol);
    connect(show_, &QPushButton::clicked, this, &LinkedExePage::show_original);
    connect(confirm_, &QPushButton::clicked, this, &LinkedExePage::confirm_rules);
    connect(defaults_, &QPushButton::clicked, this, &LinkedExePage::save_defaults);
    // Until one is chosen, data with relocated fields opens as Words. The window's own updates block this signal.
    connect(data_mode_, &QComboBox::currentIndexChanged, this, [this] { data_mode_chosen_ = true; });
    connect(data_mode_, &QComboBox::currentIndexChanged, this, &LinkedExePage::compare_symbol);
    connect(show_padding_, &QCheckBox::toggled, this, &LinkedExePage::compare_symbol);
    for (auto* field : {target_, unit_, base_}) {
        connect(field, &QLineEdit::textChanged, this, [this, field] {
            if (field == target_)
                selector_is_id_ = false;
            detail_browser_scope_.reset();
            symbol_pending_ = false;
            clear_symbol_details();
            symbol_status_->setText("Selection changed; compare symbol to refresh.");
            actions();
        });
        connect(field, &QLineEdit::returnPressed, this, &LinkedExePage::compare_symbol);
    }
    connect(input_, &QComboBox::currentIndexChanged, this, [this] {
        detail_browser_scope_.reset();
        symbol_pending_ = false;
        clear_symbol_details();
        symbol_status_->setText("Selection changed; compare symbol to refresh.");
        actions();
    });
    connect(source_, &QComboBox::currentIndexChanged, this, [this] {
        override_ = false;
        invalidate("Mapping source changed.");
        schedule();
    });
    connect(ignore_masks_, &QCheckBox::toggled, this, [this] {
        invalidate("Mask override changed.");
        schedule();
    });
    connect(padding_, &QComboBox::currentIndexChanged, this, [this] {
        override_ = true;
        invalidate("Padding policy changed.");
        schedule();
    });
    output_reads().register_reader(this, [this] { return !runner_->active() && !symbol_runner_->active(); });
    connect(&output_reads(), &OutputReadCoordinator::buildActivityChanged, this, [this](bool active) {
        invalidate(active ? output_reads().wait_text() : "Build finished; refresh pending.", true);
        pending_ = true;
        if (!active)
            schedule();
    });
    connect(qApp, &QGuiApplication::applicationStateChanged, this, [this](Qt::ApplicationState state) {set_application_active(state==Qt::ApplicationActive); });
    connect(&session_, &Session::busyChanged, this, [this](bool busy) {
        if (property("workspacePage").toBool() && !property("workspaceLinkedStarted").toBool())
            return;
        if (busy)
            invalidate("Mapping operation in progress.");
        else
            schedule();
    });
    connect(&session_, &Session::infoChanged, this, [this] {
        if (root_ != session_.info().root ||
            (property("workspacePage").toBool() && !property("workspaceLinkedStarted").toBool())) {
            return;
        }
        if (observed_generation_ != session_.info().generation || observed_epoch_ != session_.revision_epoch()) {
            observed_generation_ = session_.info().generation;
            observed_epoch_ = session_.revision_epoch();
            invalidate("The mapping changed. Comparing with the previous build outputs.");
            schedule();
        }
        actions();
    });
    connect(&session_, &Session::saved, this, [this] {
        if (property("workspacePage").toBool() && !property("workspaceLinkedStarted").toBool())
            return;
        invalidate("Saved snapshot changed.");
        schedule();
    });
    auto* file_menu = chrome.menu("File"); file_menu->setObjectName("linkedDiffFileMenu");
    file_menu->addAction("Settings\u2026", this, [this] { open_settings(session_, &host_); })->setObjectName("linkedDiffSettingsAction");
    file_menu->addAction("Inputs…", inputs_, &OptionsWindow::present)->setObjectName("linkedDiffInputsAction");
    file_menu->addAction("Refresh", QKeySequence(Qt::Key_F5), this, [this] { refresh_by_hand(); })->setObjectName("linkedDiffRefreshAction");
    auto* full_action = file_menu->addAction("Full comparison", QKeySequence(Qt::SHIFT | Qt::Key_F5), this,
                                             &LinkedExePage::refresh_in_full);
    full_action->setObjectName("linkedDiffFullCompareAction");
    full_action->setToolTip("Compares every symbol and reads the original again for each one.");
    file_menu->addAction(mirror_button(*cancel_, this));
    file_menu->addSeparator();
    file_menu->addAction("Save", QKeySequence::Save, this, [this] {
        if (!session_.busy())
            session_.save();
    })->setObjectName("linkedDiffSaveAction");
    file_menu->addSeparator();
    file_menu->addAction("Close", QKeySequence::Close, &host_, &QWidget::close)->setObjectName("linkedDiffCloseAction");
    auto* edit_menu = chrome.menu("Edit"); edit_menu->setObjectName("linkedDiffEditMenu");
    edit_menu->addAction("Undo", QKeySequence::Undo, this, [this] {
        if (!session_.busy())
            session_.undo();
    })->setObjectName("linkedDiffUndoAction");
    edit_menu->addAction("Redo", QKeySequence::Redo, this, [this] {
        if (!session_.busy())
            session_.redo();
    })->setObjectName("linkedDiffRedoAction");
    edit_menu->addSeparator();
    edit_menu->addAction("Copy", QKeySequence::Copy, this, [this] {
        if (todo_->copy_if_focused() || image_->copy_if_focused())
            return;
        if (resources_ && resources_->copy_if_focused())
            return;
        if (imports_ && imports_->copy_if_focused())
            return;
        if (section_layout_ && section_layout_->copy_if_focused())
            return;
        auto* focus = QApplication::focusWidget();
        if (browser_ && (focus == browser_ || browser_->isAncestorOf(focus))) {
            const auto selected = browser_->currentIndex();
            if (selected.isValid()) {
                QStringList fields;
                for (int visual = 0; visual < browser_proxy_->columnCount(); ++visual) {
                    const auto column = browser_->horizontalHeader()->logicalIndex(visual);
                    fields.push_back(
                        browser_proxy_->index(selected.row(), column).data(LinkedSymbolModel::Copy).toString());
                }
                QApplication::clipboard()->setText(fields.join('\t'));
            }
            return;
        }
        symbol_view_->copy_row();
    })->setObjectName("linkedDiffCopyAction");
    auto* copy_ids = edit_menu->addAction("Copy ID", this, &LinkedExePage::copy_identities);
    copy_ids->setObjectName("linkedCopyIdentities");
    copy_ids->setToolTip("Copies the input hashes and the IDs of the current object and symbol.");
    auto* view_menu = chrome.menu("View"); view_menu->setObjectName("linkedDiffViewMenu");
    details_action_ = view_menu->addAction("Details");
    details_action_->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_D));
    details_action_->setObjectName("linkedDiffDetailsAction");
    details_action_->setCheckable(true);
    details_action_->setToolTip("Input hashes, the mapped report, and the explanation of the current symbol and row.");
    connect(details_action_, &QAction::toggled, this, &LinkedExePage::update_details);
    auto* manual_action = view_menu->addAction("Manual symbol selection");
    manual_action->setObjectName("linkedDiffManualAction");
    manual_action->setCheckable(true);
    connect(manual_action, &QAction::toggled, manual_row_, &QWidget::setVisible);
    view_menu->addSeparator();
    view_menu->addAction("Previous difference", QKeySequence(Qt::CTRL | Qt::Key_Up), this, [this] { difference(false); })->setObjectName("linkedDiffPreviousDifferenceAction");
    view_menu->addAction("Next difference", QKeySequence(Qt::CTRL | Qt::Key_Down), this, [this] { difference(true); })->setObjectName("linkedDiffNextDifferenceAction");
    view_menu->addAction("Find symbol", QKeySequence(Qt::CTRL | Qt::Key_F), this, [this, symbol_page] {
        tabs_->setCurrentWidget(symbol_page);
        browser_query_->setFocus();
        browser_query_->selectAll();
    })->setObjectName("linkedDiffFindSymbolAction");
    view_menu->addSeparator();
    view_menu->addAction(mirror_checkbox(*follow_, this));
    view_menu->addAction(mirror_checkbox(*show_padding_, this));
    view_menu->append([&](QMenu& menu) { symbol_view_->add_bytes_action(menu)->setObjectName("linkedDiffShowBytes"); });
    view_menu->addSeparator();
    view_menu->append([](QMenu& menu) { add_theme_menu(menu); });
    auto* compare_menu = chrome.menu("Compare"); compare_menu->setObjectName("linkedDiffCompareMenu");
    auto* options_action = compare_menu->addAction("Options…", options_, &OptionsWindow::present);
    options_action->setObjectName("linkedDiffOptionsAction");
    options_action->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_Comma));
    compare_menu->addSeparator();
    compare_menu->addAction(mirror_button(*defaults_, this));
    compare_menu->addAction(mirror_button(*confirm_, this));
    auto* clear_highlight = new QAction(this);
    clear_highlight->setObjectName("linkedDiffClearHighlight");
    clear_highlight->setShortcut(QKeySequence(Qt::Key_Escape));
    chrome.shortcut(clear_highlight);
    connect(clear_highlight, &QAction::triggered, this, [this] { symbol_view_->clear_highlight(); });
    units_->setContextMenuPolicy(Qt::ActionsContextMenu);
    chrome.context(*units_,{copy_ids});
    set_preferences(session_.info().diff_configuration.preferences());
    const auto saved_rules = session_.info().diff_configuration.mask_rules();
    for (std::size_t n = 0; n < rule_boxes_.size(); ++n) {
        QSignalBlocker block(rule_boxes_[n]);
        rule_boxes_[n]->setChecked(saved_rules.enabled[n]);
    }
    confirmed_ = saved_rules.confirmed_large;
    build_browser(browser_panel);
    browser_->setContextMenuPolicy(Qt::ActionsContextMenu);
    browser_compare_action_ = mirror_button(*browser_compare_, this);
    chrome.context(*browser_,{browser_compare_action_, mirror_button(*browser_show_, this, "Show in mapper"),copy_ids});

    update_details();
    actions();
}
LinkedExePage::~LinkedExePage()
{
    closing_ = true;
    disconnect(&session_, nullptr, this, nullptr);
    disconnect(qApp, nullptr, this, nullptr);
    disconnect(&output_reads(), nullptr, this, nullptr);
    for (auto* menu : chrome_->menus()) disconnect(menu, nullptr, this, nullptr);
    delete confirmation_.data();
    delete chooser_.data();
    runner_.reset();
    symbol_runner_.reset();
    symbol_view_->shutdown();
    output_reads().remove_reader(this);
}
void LinkedExePage::set_application_active(bool active)
{
        suspended_ = !active;
        if (!suspended_) {
            focus_returned();
            return;
        }
        // Another application has focus: what is running finishes, and nothing new starts.
        // A confirmation stops, because what it showed can change out of sight.
        ++stamp_request_;
        debounce_->stop();
        if (confirmation_)
            confirmation_->reject();
        actions();
}

void LinkedExePage::shown()
{
    if (pending_)
        schedule();
    else if (symbol_pending_ && current())
        compare_symbol();
}
std::shared_ptr<const diff::LinkedTodoReport> LinkedExePage::to_do_report() const
{return frame_&&frame_->complete?frame_->todo:nullptr;}
void LinkedExePage::closing()
{
    closing_ = true;
    if (chooser_)
        chooser_->reject();
    invalidate("Closing.", true);
    original_cache_.reset();
}
bool LinkedExePage::may_continue() const
{
    return !closing_ && isVisible() && !output_reads().building() && !session_.busy() && session_.info().loaded &&
           session_.info().has_image;
}
bool LinkedExePage::may_read() const { return may_continue() && !suspended_; }
bool LinkedExePage::run_current() const
{
    return may_continue() && frame_ && displayed_ == request_ && frame_->artifacts == artifact_epoch_ &&
           frame_->capture.epoch == session_.revision_epoch() &&
           frame_->capture.generation == session_.info().generation &&
           frame_->capture.source == static_cast<DiffTargetSource>(source_->currentIndex());
}
bool LinkedExePage::current() const { return run_current() && !suspended_; }
void LinkedExePage::focus_returned()
{
    // Refreshing on focus means checking first: rereading outputs nothing changed would throw work away.
    const auto request = ++stamp_request_;
    const auto frame = frame_;
    auto fresh = std::make_shared<std::optional<QByteArray>>();
    QPointer<LinkedExePage> self(this);
    stamp_runner_->submit(
        [frame, fresh](std::stop_token stop) {
            NativeTaskControl task{stop};
            if (frame && frame->source) {
                const auto& paths = frame->source->paths();
                const std::array files{paths.image, paths.map, paths.inputs, paths.resource_inputs};
                *fresh = input_stamp(files, {}, &task);
            }
        },
        [self, request, frame, fresh](std::exception_ptr, auto) {
            if (!self || request != self->stamp_request_ || self->suspended_)
                return;
            if (frame && frame->source && (!*fresh || *fresh != frame->stamp)) {
                self->invalidate("Focus returned; an input changed.", true);
                self->schedule();
            } else if (self->pending_)
                self->schedule();
            else if (self->symbol_pending_ && self->current())
                self->compare_symbol();
            else
                self->actions();
        });
    actions();
}
void LinkedExePage::invalidate(const QString& reason, bool artifacts)
{
    ++request_;
    if (artifacts) {
        ++artifact_epoch_;
        confirmed_.fill(false);
    }
    runner_->cancel();
    symbol_pending_ = detail_browser_scope_.has_value() || !target_->text().isEmpty();
    clear_symbol_details();
    symbol_status_->setText("Select a symbol to compare its linked code or data.");
    capturing_ = false;
    if (browser_preview_timer_)
        browser_preview_timer_->stop();
    if (confirmation_)
        confirmation_->reject();
    debounce_->stop();
    status_->setText("Scores out of date. " + reason);
    actions();
}
void LinkedExePage::schedule()
{
    pending_ = true;
    if (may_read())
        debounce_->start();
}
void LinkedExePage::open_inputs(const QString& image, const QString& map, const QString& inputs,
                                   const QString& resource_inputs)
{
    const std::array<QString, 4> p{image, map, inputs, resource_inputs};
    for (std::size_t n = 0; n < p.size(); ++n)
        paths_[n]->setText(QDir::toNativeSeparators(p[n]));
    paths_override_ = true;
    refresh(true);
}
void LinkedExePage::follow_symbol(const StableId& id)
{
    if (!follow_->isChecked() || id.empty())
        return;
    detail_browser_scope_.reset();
    {
        QSignalBlocker a(target_), b(unit_), c(base_);
        target_->setText(text(id));
        unit_->clear();
        base_->clear();
    }
    selector_is_id_ = true;
    compare_symbol();
}
DiffPreferences LinkedExePage::preferences() const
{
    return {criteria_[0]->isChecked(), criteria_[1]->isChecked(),    criteria_[2]->isChecked(),
            criteria_[3]->isChecked(), criteria_[4]->isChecked(),    criteria_[5]->isChecked(),
            criteria_[6]->isChecked(), utf8(padding_->currentData().toString())};
}
void LinkedExePage::set_preferences(const DiffPreferences& p)
{
    std::array<bool, 7> values{p.name, p.mapped_address, p.data_value, p.addend, p.storage, p.type, p.relax_externals};
    for (std::size_t n = 0; n < values.size(); ++n) {
        QSignalBlocker block(criteria_[n]);
        criteria_[n]->setChecked(values[n]);
    }
    QSignalBlocker block(padding_);
    padding_->setCurrentIndex(padding_->findData(text(p.padding)));
}
DiffMaskRules LinkedExePage::rules() const
{
    DiffMaskRules r;
    for (std::size_t n = 0; n < rule_boxes_.size(); ++n)
        r.enabled[n] = rule_boxes_[n]->isChecked();
    r.confirmed_large = confirmed_;
    return r;
}

void LinkedExePage::report_problem(const QString& problem)
{
    invalidate(problem);
    problem_ = problem;
    // The banner says it, and with nothing compared yet nothing is stale.
    if (!frame_)
        status_->clear();
    actions();
}
void LinkedExePage::watch_inputs()
{
    inputs_changed_ = false;
    if (!frame_ || !frame_->source)
        return;
    const auto& paths = frame_->source->paths();
    std::vector<std::filesystem::path> files;
    for (const auto& file : {paths.image, paths.map, paths.inputs, paths.resource_inputs})
        if (!file.empty())
            files.push_back(file.lexically_normal());
    if (files == watched_files_)
        return;
    watched_files_ = files;
    std::vector<std::filesystem::path> directories;
    for (const auto& file : files)
        if (std::ranges::find(directories, file.parent_path()) == directories.end())
            directories.push_back(file.parent_path());
    // Changes are only reported. Reading them is what F5 is for.
    input_watch_ = std::make_unique<SourceChangeWatcher>(directories, [this](std::vector<std::filesystem::path> changed, bool rescan) {
        const auto watched = [this](const std::filesystem::path& file) { return std::ranges::find(watched_files_, file) != watched_files_.end(); };
        if (!output_reads().building() && !inputs_changed_ && (rescan || std::ranges::any_of(changed, watched))) {
            inputs_changed_ = true;
            actions();
        }
    }, this);
    connect(input_watch_.get(), &SourceChangeWatcher::problemChanged, this, [this] { update_chrome(); });
}
void LinkedExePage::refresh_by_hand()
{
    if (!output_reads().read_despite_outside_compile())
        refresh(true);
}
void LinkedExePage::refresh_in_full()
{
    // A run already under way goes on with the cache it was given; the next run starts from an empty one.
    original_cache_.reset();
    // Until a comparison finishes, no refresh shows the last results again in place of comparing.
    full_pending_ = true;
    refresh_by_hand();
}
std::shared_ptr<const LinkedWindowFrame> LinkedExePage::unchanged_frame(const std::shared_ptr<const LinkedWindowFrame>& next) const
{
    // The results on show are those a new comparison would give when they are complete, came from a
    // comparison that ended without a problem, and every input to it is the same: the same immutable
    // mapping revision object (as LinkedOriginalCache requires), equal settings, the same comparison
    // options, and a read whose key (linked_inputs_key) is equal. File stamps alone are never enough.
    const auto& last = frame_;
    if (full_pending_ || !last || !next || !last->complete || !last->source || !next->source ||
        !last->capture.image || !next->capture.image || last->compared_at.isEmpty() || next->inputs_key.empty() ||
        last->inputs_key != next->inputs_key || last->mapped_stopped || !last->raw || !last->raw_problem.isEmpty() ||
        last->mapped_problem != next->mapped_problem || !last->browser_problem.isEmpty() ||
        !last->todo_problem.isEmpty() || !last->units_problem.isEmpty() || !last->defaults_problem.isEmpty() ||
        !next->defaults_problem.isEmpty() || !next->units_problem.isEmpty() || !next->browser_problem.isEmpty() ||
        (last->source->project_source() != nullptr) != last->mapped.has_value() ||
        last->capture.source != next->capture.source ||
        last->capture.image->sha256() != next->capture.image->sha256() ||
        !detail::ProjectReadAccess::same_source(last->capture.revision, next->capture.revision) ||
        !(last->capture.revision.diff_configuration() == next->capture.revision.diff_configuration()) ||
        last->prefs != next->prefs || last->rules != next->rules || last->enabled != next->enabled)
        return nullptr;
    auto same = std::make_shared<LinkedWindowFrame>(*last);
    same->capture = next->capture;
    same->stamp = next->stamp;
    same->artifacts = next->artifacts;
    same->reused = next->reused;
    same->unchanged = true;
    return same;
}
void LinkedExePage::refresh(bool artifacts)
{
    for (const auto* field : paths_) {
        if (field->text().isEmpty() || field->property("pathChosenHere").toString() != field->text()) continue;
        try { QSettings settings; remember_network_path(settings, session_.info().root, field->text()); }
        catch (const std::exception& error) { problem_ = QString::fromUtf8(error.what()); actions(); return; }
    }
    if (!blocked_network_paths(session_.info().diff_configuration, session_.info().root).isEmpty()) {
        problem_ = "Network path from the settings file.";
        pending_ = false;
        actions();
        return;
    }
    output_reads().check_outside_compile();
    problem_.clear();
    invalidate("Preparing linked comparison.", artifacts);
    pending_ = true;
    if (!may_read())
        return;
    pending_ = false;
    capturing_ = true;
    show_run("Reading the project…");
    const auto request = request_, artifact_epoch = artifact_epoch_;
    const auto prior = frame_;
    const std::array<QString, 4> chosen{paths_[0]->text(), paths_[1]->text(), paths_[2]->text(), paths_[3]->text()};
    const bool path_override = paths_override_;
    QPointer<LinkedExePage> self(this);
    session_.read_image_context(
        [self, request, artifact_epoch, prior, chosen, path_override](ImageContextCapture capture) {
            if (!self || request != self->request_)
                return;
            self->capturing_ = false;
            // Nothing new starts while another application has focus. This waits for it to come back.
            if (!self->may_read()) {
                self->pending_ = true;
                self->actions();
                return;
            }
            try {
                if (!capture.problem.isEmpty())
                    throw ValidationError(utf8(capture.problem));
                if (!blocked_network_paths(capture.revision.diff_configuration(), QString::fromStdU16String(capture.revision.root().u16string())).isEmpty())
                    throw ValidationError("Network path from the settings file.");
                if (!self->override_) {
                    self->set_preferences(capture.revision.diff_configuration().preferences());
                    const auto& saved = capture.revision.diff_configuration().mask_rules();
                    for (std::size_t n = 0; n < diff_mask_rule_count; ++n) {
                        QSignalBlocker block(self->rule_boxes_[n]);
                        self->rule_boxes_[n]->setChecked(saved.enabled[n]);
                    }
                    self->confirmed_ = saved.confirmed_large;
                }
                auto paths = diff::configured_linked_paths(capture.revision);
                std::array<std::filesystem::path*, 4> fields{&paths.image, &paths.map, &paths.inputs,
                                                             &paths.resource_inputs};
                for (std::size_t n = 0; n < chosen.size(); ++n) {
                    if (path_override)
                        *fields[n] = chosen[n].isEmpty() ? std::filesystem::path{}
                                                         : detail::absolute_input_selection(native_path(chosen[n]));
                    else {
                        QSignalBlocker block(self->paths_[n]);
                        self->paths_[n]->setText(QDir::toNativeSeparators(path_text(*fields[n])));
                    }
                }
                auto next = std::make_shared<LinkedWindowFrame>();
                next->capture = std::move(capture);
                next->artifacts = artifact_epoch;
                if (prior && prior->source && prior->artifacts == artifact_epoch && prior->source->paths() == paths &&
                    prior->source->original().sha256() == next->capture.image->sha256() &&
                    prior->capture.revision.diff_configuration().rebuilt_root() ==
                        next->capture.revision.diff_configuration().rebuilt_root()) {
                    next->source = *prior->source;
                    next->stamp = prior->stamp;
                    next->reused = true;
                }
                const auto prefs = self->preferences();
                const auto rules = self->rules();
                const auto enabled = self->ignore_masks_->isChecked() ? std::optional(false) : std::nullopt;
                next->prefs = prefs;
                next->rules = rules;
                next->enabled = enabled;
                self->status_->setText(next->reused ? "Comparing linked inputs already read…"
                                                    : "Reading build outputs…");
                self->show_run(self->status_->text());
                self->runner_->submit(
                    [self, next, prior, paths, scores = self->context_->project_scores(),
                     progress = self->run_progress(request)](std::stop_token stop) {
                        NativeTaskControl task{stop, progress};
                        constexpr std::size_t total = linked_memory_limit;
                        const auto old = prior && prior->source && !next->reused ? prior->source->retained_bytes() : 0;
                        if (!next->source) {
                            // A list the page drafted before drafts stopped pinning the MAP still
                            // applies after a relink. Before the stamp, so this write is not a change.
                            next->unpinned = diff::unpin_drafted_link_inputs(paths.inputs, paths.map, &task);
                            // Before the read, so a change during it still counts as a change.
                            const std::array files{paths.image, paths.map, paths.inputs, paths.resource_inputs};
                            next->stamp = wait_for_settled_inputs(files, {}, &task, [self] {
                                QMetaObject::invokeMethod(self.data(), [self] {
                                    if (self) {
                                        self->status_->setText("Waiting for the linked exe to finish being written…");
                                        self->show_run(self->status_->text());
                                    }
                                });
                            }, &scores->input_focus());
                            diff::LinkedWorkbenchLimits limits;
                            limits.retained_bytes =
                                std::min(linked_read_limit, total - std::min(old, total));
                            next->source =
                                diff::capture_linked_workbench(*next->capture.image, paths, limits, &task, true,
                                                               diff::LinkedOptionalPolicy::PreserveRaw);
                        }
                        const auto& owner = *next->source;
                        if (!owner.project_source())
                            next->mapped_problem = optional_problems(owner);
                        if (next->reused) {
                            next->default_paths = prior->default_paths;
                            next->defaults_problem = prior->defaults_problem;
                        } else {
                            try {
                                next->default_paths =
                                    diff::linked_path_defaults(next->capture.revision, owner.paths(), &task);
                            } catch (const TaskCancelled&) {
                                throw;
                            } catch (const ExportLimitError&) {
                                throw;
                            } catch (const ValidationError& e) {
                                next->defaults_problem = text(e.what());
                            }
                        }
                        diff::UnitTypeServers::Files type_files;
                        if (owner.project_source()) {
                            std::set<StableId> explicit_modules;
                            for (const auto& unit : next->capture.revision.comparison_units()) {
                                detail::task_checkpoint(&task);
                                explicit_modules.insert(unit.module_id);
                                if (const auto file = diff::configured_type_pdb_path(next->capture.revision, unit.id))
                                    type_files.emplace(unit.id, *file);
                            }
                            for (const auto& module : next->capture.revision.modules()) {
                                detail::task_checkpoint(&task);
                                if (!explicit_modules.contains(module.id))
                                    if (const auto file =
                                            diff::configured_type_pdb_path(next->capture.revision, module.id))
                                        type_files.emplace(module.id, *file);
                            }
                        }
                        const auto type_selections = diff::capture_unit_type_servers(type_files, &task);
                        if (next->reused && prior->type_snapshot) {
                            if (prior->type_snapshot->selections().digest() != type_selections.digest())
                                throw ValidationError("PDB selections changed; refresh outputs (F5)");
                            next->type_snapshot = *prior->type_snapshot;
                        } else
                            next->type_snapshot =
                                diff::capture_unit_type_snapshot(type_selections, 128 * 1024 * 1024, &task);
                        try {
                            next->browser = capture_linked_symbol_inventory(next->capture.revision, owner, {}, &task);
                        } catch (const TaskCancelled&) {
                            throw;
                        } catch (const ValidationError& e) {
                            next->browser_problem = text(e.what());
                        }
                        try {
                            capture_units(*next, &task);
                        } catch (const TaskCancelled&) {
                            throw;
                        } catch (const ValidationError& error) {
                            next->units.clear();
                            next->units_bytes = 0;
                            next->units_problem = text(error.what());
                        }
                        next->previous_bytes = old;
                        if (!next->reused && prior && prior->type_snapshot)
                            next->previous_bytes += prior->type_snapshot->retained_bytes();
                        next->inputs_key = linked_inputs_key(*next, &task);
                    },
                    [self, next, request, prefs, rules, enabled](std::exception_ptr error, auto) {
                        if (self)
                            self->actions();
                        if (!self || request != self->request_ || !self->may_continue())
                            return;
                        if (error) {
                            try {
                                std::rethrow_exception(error);
                            } catch (const InputWaitInterrupted&) {
                                self->pending_ = true;
                            } catch (const std::exception& e) {
                                self->report_problem(text(e.what()));
                            }
                            return;
                        }
                        if (auto same = self->unchanged_frame(next)) {
                            self->adopt(std::move(same), request);
                            return;
                        }
                        self->adopt(next, request);
                        if (self && self->run_current())
                            self->compare_raw(next, request, prefs, rules, enabled);
                    });
            } catch (const std::exception& e) {
                if (self)
                    self->report_problem(text(e.what()));
            }
            if (self)
                self->actions();
        },
        static_cast<DiffTargetSource>(source_->currentIndex()));
    actions();
}

void LinkedExePage::compare_raw(std::shared_ptr<const LinkedWindowFrame> basis, std::uint64_t request,
                                   DiffPreferences prefs, DiffMaskRules rules, std::optional<bool> enabled)
{
    auto next = std::make_shared<LinkedWindowFrame>(*basis);
    QPointer<LinkedExePage> self(this);
    show_run("Comparing the whole file…");
    runner_->submit(
        [this, next, request, rules, enabled, progress = run_progress(request)](std::stop_token stop) {
            NativeTaskControl task{stop, progress};
            detail::task_checkpoint(&task);
            emit overviewStarted(request, false);
            detail::task_checkpoint(&task);
            const auto& owner = *next->source;
            const auto configuration = next->capture.revision.diff_configuration();
            diff::LinkedOptions options;
            // To do needs every header and record row, whatever the tables below show of them.
            options.row_limit = 8192;
            options.mask_policy = configuration.mask_policy();
            options.rules = rules;
            options.masks_enabled = enabled;
            options.masks.assign(configuration.masks().begin(), configuration.masks().end());
            constexpr std::size_t total = linked_memory_limit;
            std::size_t held = next->previous_bytes + owner.comparison_overhead() +
                               next->type_snapshot->retained_bytes() +
                               (next->browser ? next->browser->retained_bytes() : 0) + next->units_bytes;
            std::optional<diff::LinkedFileSymbolMasks> masks;
            if (enabled.value_or(options.mask_policy.enabled) && std::ranges::any_of(options.masks, [](const auto& m) {
                    return m.location == DiffMaskLocation::Symbol;
                })) {
                diff::LinkedFileSymbolMaskOptions resolve;
                resolve.configuration = configuration;
                resolve.type_servers = next->type_snapshot->selections();
                resolve.type_snapshot = next->type_snapshot;
                if (owner.project_source())
                    resolve.source = *owner.project_source();
                masks = diff::capture_linked_file_symbol_masks(next->capture.revision, owner.original(), owner.image(),
                                                               resolve, &task);
                options.symbol_masks = masks->locations(next->capture.revision);
                held += masks->retained_bytes() - options.symbol_masks->retained_bytes();
            }
            if (held >= total)
                throw ExportLimitError("The linked exe is too large to compare in memory. Close other projects, then press Refresh.");
            options.limits.retained_bytes = total - held;
            next->raw = std::make_shared<diff::LinkedImageReport>(
                diff::compare_linked_images(owner.original(), owner.image(), options, &task));
            fill_todo(*next, &task);
        },
        [self, next, request, prefs, enabled](std::exception_ptr error, auto) {
            if (self)
                self->actions();
            if (!self || request != self->request_ || !self->may_continue())
                return;
            if (error) {
                try {
                    std::rethrow_exception(error);
                } catch (const std::exception& e) {
                    next->raw_problem = text(e.what());
                }
            }
            next->complete = !next->source->project_source();
            if (next->complete && !error) {
                next->compared_at = QTime::currentTime().toString("HH:mm");
                self->full_pending_ = false;
            }
            self->adopt(next, request);
            if (self && self->run_current() && !next->complete)
                self->compare_mapped(next, request, prefs, enabled);
        });
    actions();
}
void LinkedExePage::compare_mapped(std::shared_ptr<const LinkedWindowFrame> basis, std::uint64_t request,
                                      DiffPreferences prefs, std::optional<bool> enabled)
{
    auto next = std::make_shared<LinkedWindowFrame>(*basis);
    QPointer<LinkedExePage> self(this);
    if (!original_cache_)
        original_cache_ = std::make_shared<diff::LinkedOriginalCache>();
    auto cache = original_cache_;
    if (basis->units.empty())
        show_run("Comparing the mapped symbols…");
    else
        show_run(QString("Comparing objects: 0 of %1").arg(basis->units.size()), std::pair<std::uint64_t, std::uint64_t>{0, basis->units.size()});
    runner_->submit(
        [this, self, basis, next, request, prefs, enabled, cache](std::stop_token stop) {
            NativeTaskControl task{stop};
            detail::task_checkpoint(&task);
            emit overviewStarted(request, true);
            detail::task_checkpoint(&task);
            const auto& owner = *next->source;
            diff::ProjectReportOptions mapped;
            mapped.linked_source = *owner.project_source();
            mapped.original_cache = cache;
            mapped.type_servers = next->type_snapshot->selections();
            mapped.type_snapshot = next->type_snapshot;
            mapped.preferences = prefs;
            mapped.masks = enabled;
            mapped.row_limit = 0;
            // The page reads the symbol rows and the To do list from the report's tree; nothing needs its text.
            mapped.keep_document = true;
            // The worker's own frame. The page sees it through `delivery`, at its own pace.
            auto progress = std::make_unique<LinkedWindowFrame>(*basis);
            auto delivery = std::make_shared<LinkedUnitProgress>();
            delivery->basis = basis;
            const auto refused = [&delivery] {
                std::lock_guard lock(delivery->mutex);
                return delivery->refused;
            };
            if (!basis->units.empty())
                mapped.unit_update = [this, self, request, &progress, &task, delivery, refused](diff::ProjectUnitUpdate packet) {
                    if (refused())
                        throw TaskCancelled{};
                    const auto id = text(packet.unit_id);
                    const bool compared = packet.stage == diff::ProjectUnitStage::Compared;
                    std::vector<std::shared_ptr<const LinkedSymbolSnapshot>> steps;
                    advance_unit(*progress, std::move(packet), steps, &task);
                    bool post = false;
                    {
                        std::lock_guard lock(delivery->mutex);
                        delivery->units = progress->units;
                        delivery->units_bytes = progress->units_bytes;
                        delivery->units_compared = progress->units_compared;
                        delivery->browser = progress->browser;
                        delivery->browser_problem = progress->browser_problem;
                        delivery->steps.insert(delivery->steps.end(), steps.begin(), steps.end());
                        delivery->changed.insert(delivery->changed.end(), progress->changed_units.begin(),
                                                 progress->changed_units.end());
                        post = !std::exchange(delivery->posted, true);
                    }
                    progress->changed_units.clear();
                    if (post && !QMetaObject::invokeMethod(
                                    this,
                                    [self, delivery, request] {
                                        if (self)
                                            self->show_unit_progress(delivery, request);
                                    },
                                    Qt::QueuedConnection))
                        throw TaskCancelled{};
                    emit unitUpdateQueued(request, id, compared);
                    detail::task_checkpoint(&task);
                    if (compared)
                        emit unitCompared(request, id);
                };
            auto result = diff::project_report(next->capture.revision, owner.original(), mapped, &task);
            if (refused())
                throw TaskCancelled{};
            if (!basis->units.empty() && progress->units_compared != basis->units.size())
                throw ValidationError(internal_error("Linked unit delivery lost a completed unit"));
            *next = std::move(*progress);
            next->mapped = std::move(result);
            next->changed_units.clear();
            try {
                next->browser =
                    capture_linked_symbol_rows(*next->mapped,
                                               {next->capture.revision.id(), next->capture.revision.digest(),
                                                owner.original().sha256(), owner.image().sha256()},
                                               &task);
                next->browser_problem.clear();
            } catch (const TaskCancelled&) {
                throw;
            } catch (const std::exception& error) {
                next->browser_problem = text(error.what());
            }
            fill_todo(*next, &task);
            // The tree is several times the size of its text, and the page has read all it needs from it.
            next->mapped->document.reset();
        },
        [self, next, request](std::exception_ptr error, auto) {
            if (self)
                self->actions();
            if (!self || request != self->request_ || !self->may_continue())
                return;
            if (error) {
                try {
                    std::rethrow_exception(error);
                } catch (const std::exception& e) {
                    if (self->frame_ && self->frame_->identity == next->identity)
                        *next = *self->frame_;
                    next->mapped_problem = text(e.what());
                    next->mapped_stopped = true;
                }
            } else {
                next->compared_at = QTime::currentTime().toString("HH:mm");
                self->full_pending_ = false;
                if (next->mapped && !next->mapped->original_reused)
                    self->last_full_ = next->compared_at;
            }
            next->complete = true;
            self->adopt(next, request);
        });
    actions();
}
void LinkedExePage::show_unit_progress(const std::shared_ptr<LinkedUnitProgress>& delivery, std::uint64_t request)
{
    const auto refuse = [&] {
        std::lock_guard lock(delivery->mutex);
        delivery->refused = true;
        delivery->posted = false;
    };
    if (request != request_ || !run_current() || frame_->identity != delivery->basis->identity || frame_->complete)
        return refuse();
    const auto now = std::chrono::steady_clock::now();
    if (now - delivery->shown < unit_progress_interval_) {
        const auto wait = std::chrono::ceil<std::chrono::milliseconds>(unit_progress_interval_ - (now - delivery->shown));
        QPointer<LinkedExePage> self(this);
        QTimer::singleShot(wait, this, [self, delivery, request] {
            if (self)
                self->show_unit_progress(delivery, request);
        });
        return;
    }
    auto next = std::make_shared<LinkedWindowFrame>(*delivery->basis);
    std::vector<std::shared_ptr<const LinkedSymbolSnapshot>> steps;
    {
        std::lock_guard lock(delivery->mutex);
        next->units = delivery->units;
        next->units_bytes = delivery->units_bytes;
        next->units_compared = delivery->units_compared;
        next->browser = delivery->browser;
        next->browser_problem = delivery->browser_problem;
        next->changed_units = std::exchange(delivery->changed, {});
        steps = std::exchange(delivery->steps, {});
        delivery->posted = false;
    }
    std::ranges::sort(next->changed_units);
    next->changed_units.erase(std::ranges::unique(next->changed_units).begin(), next->changed_units.end());
    bool accepted = false;
    try {
        adopt(next, request, steps);
        accepted = run_current() && frame_->identity == next->identity;
    } catch (const std::exception&) {
        invalidate("Object display failed; refresh required.");
    }
    delivery->shown = std::chrono::steady_clock::now();
    if (!accepted)
        refuse();
}
void LinkedExePage::adopt(std::shared_ptr<const LinkedWindowFrame> next, std::uint64_t request,
                          std::span<const std::shared_ptr<const LinkedSymbolSnapshot>> steps)
{
    std::optional<std::pair<QString, QString>> selected_scope;
    const auto before = browser_proxy_->mapToSource(browser_->currentIndex());
    if (const auto* selected = before.isValid() ? browser_model_->row(before.row()) : nullptr)
        selected_scope = std::pair{selected->unit, selected->id};
    else
        selected_scope = detail_browser_scope_;
    bool browser_replay = false;
    const bool imports_changed = !frame_ || !frame_->source || &frame_->source->imports() != &next->source->imports();
    const bool resources_changed =
        !frame_ || !frame_->source || &frame_->source->resources() != &next->source->resources();
    const bool inputs_changed = !frame_ || frame_->identity != next->identity;
    const bool raw_changed = inputs_changed || frame_->raw != next->raw;
    const bool completed_changed = !frame_ || frame_->complete != next->complete;
    const bool layout_changed = inputs_changed || raw_changed || frame_->raw_problem != next->raw_problem;
    const bool todo_changed = !frame_ || frame_->todo != next->todo;
    frame_ = std::move(next);
    if (frame_->unpinned && inputs_changed) {
        // The page wrote the list itself. A watcher from before would report that as a change.
        watched_files_.clear();
        draft_note_ = QString("%1 no longer pins one build of the linker map, so it applies after a relink.")
                          .arg(list_file_name(frame_->source->paths().inputs));
        draft_details_.clear();
    }
    watch_inputs();
    displayed_ = request;
    const auto& f = *frame_;
    if (browser_model_->snapshot() != f.browser) {
        const bool preview_pending = browser_preview_timer_->isActive();
        browser_preview_timer_->stop();
        QSignalBlocker selection_block(browser_->selectionModel());
        const auto previous = browser_model_->snapshot();
        const bool choices_changed = !previous || !f.browser || previous->units() != f.browser->units();
        // One object at a time, as the worker made them, so the table changes in place.
        for (const auto& step : steps)
            if (step && step != f.browser)
                browser_model_->install(step);
        browser_model_->install(f.browser);
        if (choices_changed) {
            QSignalBlocker block(browser_units_);
            browser_units_->clear();
            browser_units_->addItem("All objects", QString{});
            if (f.browser)
                for (const auto& unit : f.browser->units())
                    browser_units_->addItem(unit.left(256), unit);
            if (!browser_unit_choice_.isEmpty() && browser_units_->findData(browser_unit_choice_) < 0)
                browser_units_->addItem("Unavailable: " + browser_unit_choice_.left(256), browser_unit_choice_);
            browser_units_->setCurrentIndex(browser_units_->findData(browser_unit_choice_));
        }
        if (choices_changed)
            filter_browser();
        if (selected_scope) {
            QModelIndex restored;
            if (f.browser)
                if (const auto found = f.browser->find(selected_scope->first, selected_scope->second))
                    restored = browser_proxy_->mapFromSource(browser_model_->index(static_cast<int>(*found), 0));
            if (restored.isValid())
                browser_->setCurrentIndex(restored);
            else
                browser_->selectionModel()->clear();
        }
        const auto selected_index = browser_proxy_->mapToSource(browser_->currentIndex());
        const auto* selected = selected_index.isValid() ? browser_model_->row(selected_index.row()) : nullptr;
        browser_details_->setPlainText(selected ? selected->details : QString{});
        if (detail_browser_scope_) {
            const auto* detail = detail_browser_row();
            if (!detail) {
                // The report may move the selected row out of the filter. Do not replay its old manual fields.
                detail_browser_scope_->first.clear();
                detail_browser_scope_->second.clear();
                symbol_pending_ = false;
                clear_symbol_details();
                symbol_status_->setText("No selected-symbol comparison is available for this row.");
            } else if (!inputs_changed) {
                if (preview_pending && detail->comparable && browser_input(*detail))
                    browser_preview_timer_->start();
                else
                    browser_replay = !same_browser_comparison(*detail);
            }
        }
    }
    update_units(inputs_changed || completed_changed, f.changed_units);
    if (imports_changed)
        imports_->install(f.source->imports(), f.source->original().sha256(), f.source->image().sha256());
    if (resources_changed)
        resources_->install(std::make_shared<diff::LinkedWorkbenchSource>(*f.source));
    if (layout_changed)
        section_layout_->install(f.source->original(), f.source->image(), f.raw.get(), f.raw_problem);
    measures_->setRowCount(0);
    const auto add = [&](const char* name, const diff::LinkedMeasure& m) {
        append(measures_, {name, m.identical ? (*m.identical ? "identical" : "different") : "unavailable",
                           QString("%1 / %2").arg(m.equal_bytes).arg(m.total_bytes), percent(m.percent)}, 1);
    };
    if (f.raw) {
        add("Raw file", f.raw->raw_file);
        add("Raw same-RVA image", f.raw->raw_image);
        add("Masked file", f.raw->masked_file);
    } else
        for (const char* name : {"Raw file", "Raw same-RVA image", "Masked file"})
            append(measures_, {name, f.raw_problem.isEmpty() ? "pending" : "unavailable",
                               f.raw_problem.isEmpty() ? "Waiting for file comparison" : f.raw_problem, "unavailable"}, 1);
    if (f.mapped) {
        const auto& totals = f.mapped->effective_totals ? *f.mapped->effective_totals : f.mapped->totals;
        append(measures_,
               {"Symbolic mapped definitions", f.mapped->threshold_ready ? "ready" : "may change",
                "separate symbol score",
                percent(totals.strict_percent) + " strict / " + percent(totals.code_only_percent) + " code-only"}, 1);
        report_->setPlainText(pane_text(text(f.mapped->text), 1024 * 1024));
    } else if (!f.complete && f.source->project_source()) {
        append(measures_, {"Symbolic mapped definitions", "pending", "Waiting for mapped aggregation", "unavailable"}, 1);
        report_->setPlainText("Mapped scores are pending. You can compare selected symbols using the linked bytes already read.");
    } else {
        append(measures_, {"Symbolic mapped definitions", "unavailable",
                           f.mapped_problem.isEmpty() ? "Requires a MAP and an input list that assigns the objects" : f.mapped_problem,
                           "mapped scope only"});
        report_->setPlainText(
            f.mapped_problem.isEmpty()
                ? "Choose the linker map and Objects list in Inputs. The whole-file comparison can run without them."
                : f.mapped_problem);
    }
    if (inputs_changed) {
        artifacts_->setRowCount(0);
        const auto& source = *f.source;
        append(artifacts_, {"Linked exe", "read", text(source.image().sha256()),
                            QDir::toNativeSeparators(path_text(source.paths().image))});
        const auto add_artifact = [&](const char* name, const diff::LinkedArtifactCapture& capture,
                                      const std::filesystem::path& file, const QString& hash, const std::string& note) {
            append(artifacts_,
                   {name, (capture.state == diff::LinkedArtifactState::Captured
                               ? QString("read") : text(diff::linked_artifact_state_name(capture.state))) +
                               (capture.limited ? " (limit)" : ""),
                    hash, QDir::toNativeSeparators(path_text(file)) + (note.empty() ? QString{} : "\n" + text(note))});
        };
        add_artifact("Linker map", source.map_capture(), source.paths().map,
                     source.map() ? text(source.map()->map.sha256()) : "unknown",
                     source.map() ? diff::link_map_readable_names_text(source.map()->map) : source.map_capture().problem);
        add_artifact("Objects list (JSON)", source.inputs_capture(), source.paths().inputs,
                     source.manifest_sha256().empty() ? "unknown" : text(source.manifest_sha256()),
                     source.inputs_capture().problem);
        const auto& resources = source.resource_inputs();
        append(artifacts_,
               {"Resources list (JSON)",
                resources.capture    ? "read"
                : resources.selected ? "refused"
                                     : "not selected",
                resources.capture ? text(resources.capture->manifest_sha256) : "unknown",
                QDir::toNativeSeparators(path_text(source.paths().resource_inputs)) +
                    (resources.capture_problem.empty() ? QString{} : "\n" + text(resources.capture_problem))});
    }
    if (raw_changed || todo_changed)
        fill_headers();
    if (todo_changed)
        image_->install(f.pages);
    if (raw_changed) {
        ranges_->setRowCount(0);
        findings_->setRowCount(0);
        if (f.raw) {
            const std::pair<const char*, const diff::LinkedMeasure*> measures[] = {
                {"Raw file", &f.raw->raw_file}, {"Same RVA", &f.raw->raw_image}, {"Masked file", &f.raw->masked_file}};
            for (const auto& [name, m] : measures)
                for (std::size_t n = 0; n != std::min<std::size_t>(m->ranges.size(), 1024); ++n) {
                    const auto& r = m->ranges[n];
                    append(ranges_,
                           {name, number(r.offset), QString::number(r.size), text(diff::linked_change_name(r.change))});
                }
            const std::pair<const char*, const diff::LinkedMaskCoverage*> sides[] = {{"Original", &f.raw->target_masks},
                                                                                     {"Linked", &f.raw->base_masks}};
            for (const auto& [side, m] : sides) {
                for (const auto& r : m->rules) {
                    append(findings_,
                           {text(diff_mask_rule_name(r.rule)), side, text(diff::pe_rule_state_name(r.state)),
                            QString("%1 / %2").arg(r.detected_bytes).arg(r.applied_bytes), text(r.diagnostic)});
                    // A rule that is off and found nothing has nothing to report.
                    findings_->setRowHidden(findings_->rowCount() - 1, r.state == diff::PeRuleState::Disabled &&
                                                                           !r.detected_bytes && !r.applied_bytes);
                }
                const auto count = std::min(std::size_t{256}, m->findings.size());
                for (std::size_t n = 0; n < count; ++n) {
                    const auto& finding = m->findings[n];
                    append(findings_,
                           {"Listed: " + text(finding.id), side, text(diff::mask_resolution_state_name(finding.state)),
                            QString("%1 applied").arg(finding.applied_bytes),
                            "Only applied ranges enter masked-file comparison."});
                }
                if (m->findings.size() > count)
                    append(findings_,
                           {"Further listed findings", side, "not shown", QString::number(m->findings.size() - count),
                            "Only the first rows are listed. The totals count every row."});
            }
            bool any_finding = false;
            for (int row = 0; row != findings_->rowCount(); ++row)
                any_finding = any_finding || !findings_->isRowHidden(row);
            findings_->setVisible(any_finding);
        }
    }
    if (inputs_changed) {
        const auto selected = input_->currentData().toString();
        QSignalBlocker block(input_);
        input_->clear();
        if (const auto* objects = f.source->objects())
            for (const auto& o : objects->objects)
                input_->addItem(text(o.input.id).left(256), text(o.input.id));
        input_->setToolTip(input_->count() ? QString("Choose an object from the input list.") :
            QString("This input list contains no objects. Use Inputs to choose an input list."));
        int index = input_->findData(selected);
        if (index >= 0)
            input_->setCurrentIndex(index);
    }
    status_->setText(QString("%1 %2 mapping; generation %3; inputs %4.")
                         .arg(f.mapped_stopped                    ? "Unfinished:"
                              : f.complete                        ? "Ready:"
                              : f.raw || !f.raw_problem.isEmpty() ? "Overview pending:"
                                                                  : "Inputs ready:")
                         .arg(f.capture.source == DiffTargetSource::Saved ? "saved" : "applied")
                         .arg(f.capture.generation)
                         .arg(f.reused ? "reused" : "read"));
    if (f.unchanged)
        status_->setText(status_->text() + " Nothing changed since the last comparison at " + f.compared_at + ".");
    if (f.complete && f.mapped && !f.mapped_stopped) {
        const auto& scores = *f.mapped;
        const auto all = scores.original_reused + scores.original_read;
        if (!f.unchanged && !scores.original_reused)
            status_->setText(status_->text() + " Full comparison: the original was read again for every symbol.");
        else if (!f.unchanged)
            status_->setText(status_->text() + QString(" Every symbol compared now; for %1 of %2 the original was "
                                                       "read by an earlier run with this mapping.")
                                                   .arg(scores.original_reused)
                                                   .arg(all));
        if (!last_full_.isEmpty())
            status_->setText(status_->text() + " Last full comparison at " + last_full_ + ".");
    }
    if (!f.raw_problem.isEmpty())
        status_->setText(status_->text() + " Whole-file results unavailable: " + f.raw_problem);
    if (!optional_problems(*f.source).isEmpty())
        status_->setText(status_->text() + " Optional inputs unavailable; see Inputs… for details.");
    summary_->setText(
        QString("Original %1 | linked %2 | MAP %3 | Objects list %4. Masked-file exclusions %5. "
                "Only the first ranges are listed. The totals count every range.")
            .arg(text(f.source->original().sha256()), text(f.source->image().sha256()),
                 f.source->map() ? text(f.source->map()->map.sha256())
                                 : text(diff::linked_artifact_state_name(f.source->map_capture().state)),
                 f.source->manifest_sha256().empty()
                     ? text(diff::linked_artifact_state_name(f.source->inputs_capture().state))
                     : text(f.source->manifest_sha256()),
                 f.raw ? QString("%1 / %2 B").arg(f.raw->target_masks.masked_bytes).arg(f.raw->base_masks.masked_bytes)
                       : "unavailable"));
    if (!f.complete && f.source->project_source() && !f.units.empty()) {
        const auto done = f.units_compared, all = f.units.size();
        const std::pair<std::uint64_t, std::uint64_t> counts{done, all};
        if (done < all && f.units[done]->state == LinkedUnitState::Comparing)
            show_run(QString("Comparing object %1 of %2: %3").arg(done + 1).arg(all).arg(f.units[done]->name), counts);
        else if (done < all && done)
            show_run(QString("Comparing objects: %1 of %2 done").arg(done).arg(all), counts);
        else if (done == all)
            show_run("Finishing the report…");
    }
    if (inputs_changed || symbol_pending_ || browser_replay)
        compare_symbol();
    actions();
    emit comparisonPresented();
}
void LinkedExePage::show_run(const QString& line, std::optional<std::pair<std::uint64_t, std::uint64_t>> counts)
{
    run_label_->setText(line);
    run_label_->setToolTip(line);
    if (counts && counts->second) {
        constexpr std::uint64_t steps = 1000;
        run_bar_->setRange(0, static_cast<int>(steps));
        run_bar_->setValue(static_cast<int>(std::min(counts->first, counts->second) * steps / counts->second));
    } else
        run_bar_->setRange(0, 0);
}
std::function<void(const NativeTaskProgress&)> LinkedExePage::run_progress(std::uint64_t request)
{
    struct Throttle {
        std::mutex mutex;
        std::string phase;
        std::chrono::steady_clock::time_point last;
    };
    auto state = std::make_shared<Throttle>();
    QPointer<LinkedExePage> self(this);
    return [self, request, state](const NativeTaskProgress& progress) {
        const auto line = run_stage(progress.phase, progress.completed, progress.total);
        if (line.isEmpty())
            return;
        const auto now = std::chrono::steady_clock::now();
        {
            std::lock_guard lock(state->mutex);
            const bool last = progress.total && progress.completed >= *progress.total;
            if (state->phase == progress.phase && now - state->last < std::chrono::milliseconds(100) && !last)
                return;
            state->phase.assign(progress.phase);
            state->last = now;
        }
        if (!self)
            return;
        std::optional<std::pair<std::uint64_t, std::uint64_t>> counts;
        if (progress.total)
            counts = std::pair<std::uint64_t, std::uint64_t>{progress.completed, *progress.total};
        QMetaObject::invokeMethod(
            self.data(),
            [self, request, line, counts] {
                if (self && request == self->request_)
                    self->show_run(line, counts);
            },
            Qt::QueuedConnection);
    };
}
bool LinkedExePage::needs_list() const
{
    if (!frame_ || !frame_->source || frame_->units.empty())
        return false;
    // Cleared under Inputs…: the offer shows before the next refresh reads it.
    if (paths_[2]->text().isEmpty())
        return true;
    const auto state = frame_->source->inputs_capture().state;
    return !frame_->source->project_source() &&
           (frame_->source->paths().inputs.empty() || state == diff::LinkedArtifactState::Refused ||
            state == diff::LinkedArtifactState::Blocked);
}

void LinkedExePage::clear_symbol_details()
{
    ++symbol_request_;
    if (browser_preview_timer_) browser_preview_timer_->stop();
    symbol_runner_->cancel();
    symbol_frame_.reset();
    row_position_->hide();
    requested_symbol_input_.clear();
    requested_symbol_unit_.clear();
    requested_symbol_base_.clear();
    requested_symbol_selector_.clear();
    requested_symbol_basis_.reset();
    symbol_view_->clear();
    symbol_view_->clear_highlight();
    symbol_score_->set_score(std::nullopt, {});
    explain_->clear();
    data_mode_->setEnabled(false);
}
void LinkedExePage::compare_symbol()
{
    browser_preview_timer_->stop();
    symbol_pending_ = false;
    if (!current()) {
        symbol_pending_ = detail_browser_scope_.has_value() || !target_->text().isEmpty();
        actions();
        return;
    }
    if (detail_browser_scope_) {
        const auto* selected = detail_browser_row();
        const auto index = selected && selected->comparable ? browser_input(*selected) : std::nullopt;
        if (!index) {
            clear_symbol_details();
            symbol_status_->setText(selected && selected->function_part()
                ? selected->part_label() + ". Compare the owning function to see its bytes."
                : "No selected-symbol comparison is available for this row.");
            actions();
            return;
        }
        QSignalBlocker a(target_), b(unit_), c(input_), d(base_);
        target_->setText(selected->selector);
        unit_->setText(selected->unit);
        input_->setCurrentIndex(*index);
        base_->setText(selected->paired_by_links ? selected->base_name : QString{});
        selector_is_id_ = true;
    }
    const auto selected_input = input_->currentData().toString();
    if (target_->text().isEmpty() || !frame_->source->objects() || selected_input.isEmpty()) {
        clear_symbol_details();
        symbol_status_->setText("Select a symbol to compare its linked code or data.");
        actions();
        return;
    }
    // Compatible details can remain visible during a presentation-only reread.
    // They are cleared before installing an unavailable result, or when a scope changes.
    const bool same = requested_symbol_basis_ == frame_->identity && requested_symbol_input_ == selected_input &&
                      requested_symbol_selector_ == target_->text() && requested_symbol_unit_ == unit_->text() &&
                      requested_symbol_base_ == base_->text();
    if (!same) clear_symbol_details();
    const auto request = ++symbol_request_;
    auto next = std::make_shared<LinkedWindowSymbol>();
    next->owner = frame_;
    requested_symbol_basis_ = frame_->identity;
    requested_symbol_input_ = selected_input;
    requested_symbol_unit_ = unit_->text();
    requested_symbol_base_ = base_->text();
    requested_symbol_selector_ = target_->text();
    const auto target = utf8(requested_symbol_selector_), unit = utf8(requested_symbol_unit_), input = utf8(requested_symbol_input_);
    const auto base = requested_symbol_base_.isEmpty() ? std::optional<std::string>{} : std::optional(utf8(requested_symbol_base_));
    const auto prefs = preferences();
    const auto enabled = ignore_masks_->isChecked() ? std::optional(false) : std::nullopt;
    const bool exact_id = selector_is_id_;
    diff::DataViewOptions view;
    view.mode = data_mode_chosen_ ? static_cast<diff::DataViewMode>(data_mode_->currentIndex()) : diff::DataViewMode::Hex;
    view.prefer_fields = !data_mode_chosen_;
    view.realign = QSettings().value("diff/realignData", true).toBool();
    view.row_limit = 100000;
    view.show_padding = show_padding_->isChecked();
    QPointer<LinkedExePage> self(this);
    symbol_status_->setText("Comparing linked symbol bytes…");
    symbol_runner_->submit(
        [next, target, unit, input, base, prefs, enabled, exact_id, view](std::stop_token stop) {
            NativeTaskControl task{stop};
            const auto& owner = *next->owner->source;
            std::optional<diff::Object> prototype;
            if (next->owner->type_snapshot) {
                const auto& objects = owner.objects()->objects;
                const auto found = std::ranges::find_if(objects, [&](const auto& o) { return o.input.id == input; });
                if (found != objects.end()) {
                    diff::UnitTypeServerCapture type_capture;
                    prototype = next->owner->type_snapshot->apply(found->input.object, found->input.comparison_unit,
                                                                  owner.retained_bytes(), type_capture, &task);
                }
            }
            next->comparison = diff::compare_selected_linked_symbol(
                next->owner->capture.revision, owner.original(), owner.image(), *owner.objects(), input, target, unit,
                base ? std::optional<std::string_view>(*base) : std::nullopt,
                next->owner->capture.revision.diff_configuration(), enabled, 8192, {}, &owner, &task, prefs, exact_id,
                prototype ? &*prototype : nullptr);
            if (next->comparison.available && next->comparison.result.data_statistics &&
                !next->comparison.result.data_statistics->bss_geometry)
                next->view = diff::render_data_view(next->comparison.target, next->comparison.base.input,
                                                    next->comparison.result, view, &task);
        },
        [self, next, request, show_padding = view.show_padding](std::exception_ptr error, auto) {
            if (self)
                self->actions();
            if (!self || request != self->symbol_request_ || !self->frame_ ||
                self->frame_->identity != next->owner->identity)
                return;
            if (!self->current()) {
                self->symbol_pending_ = !self->closing_;
                return;
            }
            if (error) {
                self->clear_symbol_details();
                try {
                    std::rethrow_exception(error);
                } catch (const std::exception& e) {
                    self->symbol_status_->setText("Unavailable: " + text(e.what()));
                }
                self->actions();
                return;
            }
            auto& c = next->comparison;
            if (c.function_part()) {
                self->clear_symbol_details();
                self->symbol_status_->setText("Part of " + printable_symbol_name(text(c.function_storage_owner_name)).left(256) +
                                              ". Compare the owning function to see its bytes.");
                self->actions();
                return;
            }
            if (!c.available) {
                self->clear_symbol_details();
                self->symbol_status_->setText("Unavailable: Linked symbol bytes could not be compared.");
                QStringList diagnostics;
                for (const auto& reason : c.result.diagnostics) diagnostics.push_back(text(reason));
                self->explain_->setPlainText(diagnostics.join('\n'));
                self->actions();
                return;
            }
            self->symbol_frame_ = next;
            self->row_position_->setVisible(self->tabs_->currentWidget() == self->symbol_page_);
            if (!diff::selection_id(c.target).empty()) {
                self->selector_is_id_ = true;
                QSignalBlocker block(self->target_);
                self->target_->setText(text(diff::selection_id(c.target)));
                self->requested_symbol_selector_ = self->target_->text();
            }
            FunctionDiffFrame shown;
            shown.original = std::shared_ptr<const diff::SymbolInput>(next, &c.target);
            shown.yours = std::shared_ptr<const diff::SymbolInput>(next, &c.base.input);
            shown.result = std::shared_ptr<const diff::Result>(next,
                show_padding ? &c.result : &diff::scored_result(c.result));
            shown.revision = next->owner->capture.revision;
            shown.image = std::shared_ptr<const PeImage>(next->owner, &next->owner->source->original());
            self->symbol_view_->install(std::move(shown), show_padding);
            if (next->view)
                self->symbol_view_->project_rows(std::shared_ptr<const diff::DataView>(next, &*next->view));
            self->symbol_view_->clear_highlight();
            self->symbol_status_->setText(
                QString(
                    "%1 ↔ %2 · %3 strict; %4 code-only; %5; verified fields %6; RVA delta %7. Selected-symbol scope.")
                    .arg(text(c.target.name).left(256), text(c.base.input.name).left(256),
                         percent(diff::strict_score(c.result)), percent(diff::code_only_score(c.result)),
                         c.ready ? "ready" : "unfinished")
                    .arg(c.base.verified_fields)
                    .arg(c.base.rva ? QString::number(std::int64_t(*c.base.rva) - c.target_rva) : "unavailable"));
            self->symbol_score_->set_score(diff::strict_score(c.result), percent(diff::strict_score(c.result)));
            const auto& scored = diff::scored_result(c.result);
            auto message =
                self->symbol_status_->text() + QString(" Mapping causes: %1.").arg(scored.established_causes);
            if (scored.masked)
                message += QString(" Unmasked scores above; effective %1 strict / %2 code-only; excluded %3 / %4 B.")
                               .arg(percent(diff::strict_score(c.result, true)), percent(diff::code_only_score(c.result, true)))
                               .arg(scored.masked->target_masked_bytes)
                               .arg(scored.masked->base_masked_bytes);
            if (!scored.extent_confirmed)
                message += " Size unconfirmed.";
            if (!scored.placement_matches)
                message += " Section differs.";
            self->symbol_status_->setText(message);
            self->data_mode_->setEnabled(scored.data_statistics && !scored.data_statistics->bss_geometry);
            if (next->view) {
                const QSignalBlocker quiet(self->data_mode_);
                self->data_mode_->setCurrentIndex(static_cast<int>(next->view->mode));
            }
            self->symbol_view_->select_row(0);
            self->explain();
            self->actions();
        });
    actions();
}
void LinkedExePage::fill_headers()
{
    headers_->setRowCount(0);
    headers_->clearSpans();
    const auto& f = *frame_;
    if (!f.raw)
        return;
    using Class = diff::LinkedByteClass;
    // Causes first, what's masked, then what only follows from the layout. The same rule as To do.
    std::map<std::string, Class> counted;
    bool relocation_cause = false, overlay_cause = false;
    if (f.todo) {
        for (const auto& field : f.todo->header_fields)
            counted[field.field] = field.kind;
        for (const auto& item : f.todo->items) {
            relocation_cause = relocation_cause || item.kind == diff::LinkedTodoKind::RelocationTable;
            overlay_cause = overlay_cause || item.kind == diff::LinkedTodoKind::Overlay;
        }
    }
    const auto class_of = [&](const diff::LinkedHeaderDifference& field) {
        if (const auto at = counted.find(field.field); at != counted.end())
            return at->second;
        if (!f.todo)
            return Class::Cause;
        if (field.record == diff::LinkedHeaderRecord::Relocation)
            return relocation_cause ? Class::Cause : Class::FollowsLayout;
        if (field.record == diff::LinkedHeaderRecord::Overlay)
            return overlay_cause ? Class::Cause : Class::FollowsLayout;
        return Class::Cause;
    };
    // Scalar header fields, then the decoded Rich, stub, debug, relocation and overlay records.
    std::array<std::vector<const diff::LinkedHeaderDifference*>, 3> groups;
    for (const auto* rows : {&f.raw->headers, &f.raw->records})
        for (const auto& h : *rows) {
            const auto kind = class_of(h);
            groups[kind == Class::Masked ? 1 : kind == Class::Cause ? 0 : 2].push_back(&h);
        }
    const auto heading = [&](const QString& title, bool toggles) {
        append(headers_, {title, {}, {}, {}});
        const auto row = headers_->rowCount() - 1;
        headers_->setSpan(row, 0, 1, headers_->columnCount());
        auto font = headers_->font();
        font.setBold(true);
        headers_->item(row, 0)->setFont(font);
        headers_->item(row, 0)->setData(Qt::UserRole, toggles);
    };
    const std::array titles{QStringLiteral("Causes"), QStringLiteral("Masked by you"), QStringLiteral("Changes explained by section layout")};
    for (std::size_t group = 0; group != groups.size(); ++group) {
        if (groups[group].empty())
            continue;
        // A list with nothing to sort needs no headings.
        if (f.todo)
            heading(QString("%1 · %2").arg(titles[group]).arg(groups[group].size()), group == 2);
        for (const auto* h : groups[group]) {
            append(headers_, {text(h->field), number(h->target), number(h->base),
                              number(h->target_offset) + " / " + number(h->base_offset)});
            headers_->item(headers_->rowCount() - 1, 0)->setData(Qt::UserRole + 1, group == 2 && f.todo);
        }
    }
    update_headers_group();
}
void LinkedExePage::update_headers_group()
{
    for (int row = 0; row != headers_->rowCount(); ++row) {
        const auto* item = headers_->item(row, 0);
        if (item->data(Qt::UserRole + 1).toBool())
            headers_->setRowHidden(row, !follows_open_);
        else if (item->data(Qt::UserRole).toBool()) {
            auto title = item->text();
            title.remove(0, title.startsWith(u'▸') || title.startsWith(u'▾') ? 2 : 0);
            headers_->item(row, 0)->setText((follows_open_ ? QStringLiteral("▾ ") : QStringLiteral("▸ ")) + title);
        }
    }
}
void LinkedExePage::open_todo(const diff::LinkedTodoItem& item)
{
    using Kind = diff::LinkedTodoKind;
    switch (item.kind) {
    case Kind::Imports:
        tabs_->setCurrentWidget(imports_);
        return;
    case Kind::Resources:
        tabs_->setCurrentWidget(resources_);
        return;
    case Kind::LinkSetting:
    case Kind::EntryPoint:
        tabs_->setCurrentWidget(headers_page_);
        return;
    case Kind::SectionLayout:
        tabs_->setCurrentWidget(section_layout_);
        return;
    case Kind::RelocationTable:
        image_->show_page(item.section.empty() ? QStringLiteral(".reloc") : text(item.section));
        tabs_->setCurrentWidget(image_);
        return;
    case Kind::Overlay:
        image_->show_page("Overlay");
        tabs_->setCurrentWidget(image_);
        return;
    default:
        break;
    }
    if (!item.row_id.empty() && open_row(item.row_id))
        return;
    if (image_->show_place(item.target_rva, item.base_rva))
        tabs_->setCurrentWidget(image_);
}
bool LinkedExePage::open_row(const std::string& id)
{
    if (!current() || !frame_->browser)
        return false;
    const auto rows = frame_->browser->rows();
    const auto wanted = text(id);
    std::optional<int> found;
    for (std::size_t n = 0; n != rows.size() && !found; ++n)
        if (rows[n].id == wanted && !rows[n].logical)
            found = static_cast<int>(n);
    return found && select_browser_index(*found);
}
bool LinkedExePage::select_browser_index(int source_row)
{
    auto index = browser_proxy_->mapFromSource(browser_model_->index(source_row, 0));
    // The filters may be hiding it. Asking for it says more than they do.
    if (!index.isValid()) {
        browser_query_->clear();
        for (auto* filter : {browser_units_, browser_state_, browser_kind_})
            filter->setCurrentIndex(0);
        filter_browser();
        index = browser_proxy_->mapFromSource(browser_model_->index(source_row, 0));
    }
    if (!index.isValid())
        return false;
    tabs_->setCurrentWidget(symbol_page_);
    browser_->setCurrentIndex(index);
    browser_->scrollTo(index);
    return true;
}
void LinkedExePage::show_original()
{
    if (!current() || !symbol_frame_ || !navigate_)
        return;
    const int row = symbol_view_->selection().row();
    if (row < 0 || row >= symbol_view_->row_count())
        return;
    const auto& line = symbol_view_->projected_rows()[static_cast<std::size_t>(row)].target;
    if (!line)
        return;
    const auto address = symbol_frame_->comparison.target.address + line->offset,
               base = std::uint64_t(frame_->source->original().image_base());
    if (address >= base && address - base < frame_->source->original().image_size())
        navigate_(Rva{static_cast<std::uint32_t>(address - base)});
}
void LinkedExePage::explain()
{
    if (!symbol_frame_) {
        explain_->clear();
        return;
    }
    const auto& c = symbol_frame_->comparison;
    QStringList lines;
    for (const auto& s : c.result.diagnostics)
        lines.push_back(text(s));
    for (const auto& s : c.result.annotations)
        lines.push_back(text(diff::annotation_text(s)));
    if (c.result.data_statistics) {
        auto totals = text(diff::format_data_statistics(*c.result.data_statistics));
        lines.push_back(totals.replace("your object", "the linked exe"));
    }
    const int row = symbol_view_->selection().row();
    if (row >= 0 && row < symbol_view_->row_count())
        add_new_lines(lines, symbol_view_->row_lines(row));
    lines.push_back(diff_row_legend);
    lines.push_back("Shows the linked bytes already read. PE rule masks apply only to whole-file reporting.");
    explain_->setPlainText(pane_text(lines.join('\n'), 256 * 1024));
}
void LinkedExePage::difference(bool forward)
{
    if (tabs_->currentWidget() == image_ && image_->difference_if_focused(forward))
        return;
    if (resources_ && resources_->difference_if_focused(forward))
        return;
    symbol_view_->next_difference(forward);
}
void LinkedExePage::confirm_rules()
{
    if (!current() || !frame_->raw || confirmation_)
        return;
    const auto request = request_;
    std::array<bool, diff_mask_rule_count> proposed{};
    QStringList details;
    const std::pair<const char*, const diff::LinkedMaskCoverage*> sides[] = {{"Original", &frame_->raw->target_masks},
                                                                             {"Linked", &frame_->raw->base_masks}};
    for (const auto& [side, masks] : sides)
        for (const auto& r : masks->rules)
            if (r.state == diff::PeRuleState::ConfirmationRequired) {
                proposed[static_cast<std::size_t>(r.rule)] = true;
                details.push_back(QString::fromLatin1(side) + " " + text(diff_mask_rule_name(r.rule)) + ": " +
                                  QString::number(r.detected_bytes) + " bytes");
            }
    if (details.isEmpty())
        return;
    QPointer<LinkedExePage> self(this);
    QPointer<QMessageBox> dialog =
        new QMessageBox(QMessageBox::Question, "Confirm reporting exclusions",
                        details.join('\n') + "\nApply these proposed exclusions to the inputs shown here?",
                        QMessageBox::Yes | QMessageBox::No, this);
    confirmation_ = dialog;
    dialog->setDefaultButton(QMessageBox::No);
    actions();
    dialog->exec();
    if (!self)
        return;
    const bool accepted = dialog && dialog->standardButton(dialog->clickedButton()) == QMessageBox::Yes;
    delete dialog.data();
    self->confirmation_.clear();
    self->actions();
    if (!accepted || request != self->request_ || !self->current())
        return;
    for (std::size_t n = 0; n < proposed.size(); ++n)
        if (proposed[n])
            self->confirmed_[n] = true;
    self->override_ = true;
    self->invalidate("Large PE rules confirmed for current inputs.");
    self->schedule();
}
void LinkedExePage::save_defaults()
{
    if (!current() || frame_->capture.source != DiffTargetSource::Applied || !frame_->default_paths)
        return;
    try {
        auto settings = session_.info().diff_configuration;
        const auto selected = preferences();
        const auto& before = settings.preferences();
        if (selected.name != before.name || selected.mapped_address != before.mapped_address || selected.data_value != before.data_value ||
            selected.addend != before.addend || selected.storage != before.storage || selected.type != before.type ||
            selected.relax_externals != before.relax_externals || selected.padding != before.padding)
            settings = with_diff_preferences(settings, selected);
        settings = with_diff_mask_rules(settings, rules());
        settings = with_diff_linked_paths(settings, *frame_->default_paths, DiffSettingsFile::ThisMachine);
        session_.update_diff_configuration(std::move(settings), frame_->capture.generation);
    } catch (const std::exception& e) {
        status_->setText(text(e.what()));
    }
}

void LinkedExePage::build_browser(QWidget* panel)
{
    auto* layout = new QVBoxLayout(panel);
    layout->setContentsMargins(ui::sidebar_margins);
    layout->setSpacing(ui::spacing_compact);
    browser_query_ = new QLineEdit(panel);
    browser_query_->setObjectName("linkedSymbolsSearch");
    browser_query_->setPlaceholderText("Filter symbols (Ctrl+F)");
    browser_query_->setMaxLength(4096);
    layout->addWidget(browser_query_);
    auto* filters = new QHBoxLayout;
    layout->addLayout(filters);
    browser_units_ = new QComboBox(panel);
    browser_units_->setObjectName("linkedSymbolsUnit");
    browser_units_->addItem("All objects", QString{});
    browser_state_ = new QComboBox(panel);
    browser_state_->setObjectName("linkedSymbolsState");
    for (const auto& item : {std::pair{"All states", ""},
                             {"Differences / unknown", "differences"},
                             {"May change (comparison unfinished or size unconfirmed)", "unknown"},
                             {"Exact", "exact"},
                             {"Pending comparison", "pending"},
                             {"Not in the linked exe", "target-only"},
                             {"Linked only", "base-only"},
                             {"Discarded COMDAT copies", "discarded-duplicate"},
                             {"Not in the original", "not-in-original"},
                             {"Layout differences", "layout-differences"},
                             {"Paired-start order changes", "layout-order"}})
        browser_state_->addItem(item.first, item.second);
    browser_kind_ = new QComboBox(panel);
    browser_kind_->setObjectName("linkedSymbolsKind");
    for (const auto& item : {std::pair{"All kinds", ""}, {"Code", "code"}, {"Data", "data"}, {"Padding", "padding"}})
        browser_kind_->addItem(item.first, item.second);
    filters->addWidget(browser_units_, 1);
    filters->addWidget(browser_state_, 1);
    filters->addWidget(browser_kind_, 1);
    for (auto* filter : {browser_units_, browser_state_, browser_kind_}) {
        filter->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
        filter->setMinimumContentsLength(5);
    }
    browser_state_->setToolTip("Unknown includes symbols still waiting for comparison. Differences counts only symbols already compared.");
    browser_ = new QTableView(panel);
    browser_->setObjectName("linkedSymbols");
    browser_model_ = new LinkedSymbolModel(browser_);
    browser_proxy_ = new LinkedSymbolFilter(browser_);
    browser_proxy_->setSourceModel(browser_model_);
    browser_->setModel(browser_proxy_);
    configure_result_table(*browser_);
    browser_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    browser_->setSortingEnabled(true);
    // In the order the executable has them, as the Diff window's lists read. A header click sorts by anything else.
    browser_->sortByColumn(LinkedSymbolModel::OriginalRva, Qt::AscendingOrder);
    auto* name_delegate = new SymbolListDelegate(browser_);
    name_delegate->set_show_scores(true);
    browser_->setItemDelegateForColumn(LinkedSymbolModel::Name, name_delegate);
    browser_->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    browser_->horizontalHeader()->setStretchLastSection(false);
    browser_->horizontalHeader()->setSectionResizeMode(LinkedSymbolModel::Name, QHeaderView::Stretch);
    browser_->setTextElideMode(Qt::ElideMiddle);
    browser_->setColumnWidth(LinkedSymbolModel::State, browser_->fontMetrics().horizontalAdvance("size unconfirmed") + 2 * ui::spacing_group);
    browser_->horizontalHeader()->setSectionsMovable(true);
    browser_->horizontalHeader()->moveSection(browser_->horizontalHeader()->visualIndex(LinkedSymbolModel::State), 1);
    browser_->verticalHeader()->setDefaultSectionSize(ui::symbol_row_height);
    browser_->setColumnWidth(LinkedSymbolModel::Strict, browser_->fontMetrics().horizontalAdvance("100.00%") + 2 * ui::spacing_group);
    browser_->setColumnWidth(LinkedSymbolModel::Code, 75);
    // The name column draws the score and state word; the rest is a right-click on the header away.
    for (int column = LinkedSymbolModel::Strict; column < LinkedSymbolModel::Columns; ++column)
        browser_->setColumnHidden(column, true);
    browser_->setColumnHidden(LinkedSymbolModel::State, true);
    add_column_menu(*browser_, LinkedSymbolModel::Name + 1, LinkedSymbolModel::Columns - 1);
    layout->addWidget(browser_, 1);
    // Reading order: the sidebar, then the header of the rows it selects.
    const QList<QWidget*> sidebar_order{tabs_->tabBar(), browser_query_, browser_units_, browser_state_, browser_kind_, browser_};
    for (qsizetype n = 1; n < sidebar_order.size(); ++n)
        setTabOrder(sidebar_order[n - 1], sidebar_order[n]);
    browser_counts_ = new ElidedLabel(panel);
    browser_counts_->setObjectName("linkedSymbolsCount");
    browser_counts_->setTextFormat(Qt::PlainText);
    layout->addWidget(browser_counts_);
    // Selecting a row previews it, and activating it compares; both stay in the row's menu.
    browser_compare_ = new QPushButton("Compare selection", panel);
    browser_compare_->setObjectName("linkedSymbolsCompare");
    browser_show_ = new QPushButton("Show original", panel);
    browser_show_->setObjectName("linkedSymbolsShowOriginal");
    browser_compare_->hide();
    browser_show_->hide();
    browser_details_ = new QPlainTextEdit(panel);
    browser_details_->setObjectName("linkedSymbolsDetails");
    browser_details_->setReadOnly(true);
    browser_details_->setMaximumHeight(ui::text_panel_height);
    layout->addWidget(browser_details_);
    browser_filter_timer_ = new QTimer(this);
    browser_filter_timer_->setSingleShot(true);
    browser_filter_timer_->setInterval(150);
    browser_preview_timer_ = new QTimer(this);
    browser_preview_timer_->setSingleShot(true);
    browser_preview_timer_->setInterval(100);
    connect(browser_query_, &QLineEdit::textChanged, this, [this] {
        browser_preview_timer_->stop();
        browser_filter_timer_->start();
        actions();
    });
    connect(browser_query_, &QLineEdit::returnPressed, this, [this] {
        filter_browser();
        browser_->setFocus();
        if (browser_proxy_->rowCount() == 1)
            browser_->setCurrentIndex(browser_proxy_->index(0, 0));
    });
    connect(browser_filter_timer_, &QTimer::timeout, this, &LinkedExePage::filter_browser);
    for (auto* filter : {browser_state_, browser_kind_})
        connect(filter, &QComboBox::currentIndexChanged, this, &LinkedExePage::filter_browser);
    connect(browser_units_, &QComboBox::currentIndexChanged, this, [this] {
        browser_unit_choice_ = browser_units_->currentData().toString();
        filter_browser();
    });
    connect(browser_scopes_, &QCheckBox::toggled, this, &LinkedExePage::filter_browser);
    connect(browser_->selectionModel(), &QItemSelectionModel::currentChanged, this, &LinkedExePage::select_browser);
    connect(browser_proxy_, &QAbstractItemModel::modelReset, this, &LinkedExePage::update_browser);
    connect(browser_proxy_, &QAbstractItemModel::rowsInserted, this, &LinkedExePage::update_browser);
    connect(browser_proxy_, &QAbstractItemModel::rowsRemoved, this, &LinkedExePage::update_browser);
    connect(browser_preview_timer_, &QTimer::timeout, this, &LinkedExePage::compare_symbol);
    connect(browser_, &QTableView::activated, this, &LinkedExePage::compare_browser);
    connect(browser_compare_, &QPushButton::clicked, this, &LinkedExePage::compare_browser);
    connect(browser_show_, &QPushButton::clicked, this, &LinkedExePage::navigate_browser);
    update_browser();
}
void LinkedExePage::filter_browser()
{
    browser_filter_timer_->stop();
    browser_proxy_->set_filters(browser_query_->text(), browser_unit_choice_, browser_state_->currentData().toString(),
                                browser_kind_->currentData().toString(), browser_scopes_->isChecked());
    actions();
}
const LinkedSymbolRow* LinkedExePage::browser_row() const
{
    if (!current() || browser_filter_timer_->isActive() || !frame_->browser ||
        browser_model_->snapshot() != frame_->browser)
        return nullptr;
    const auto index = browser_proxy_->mapToSource(browser_->currentIndex());
    return index.isValid() ? browser_model_->row(index.row()) : nullptr;
}
const LinkedSymbolRow* LinkedExePage::detail_browser_row() const
{
    if (!detail_browser_scope_ || !frame_ || !frame_->browser || browser_model_->snapshot() != frame_->browser)
        return nullptr;
    const auto index = browser_proxy_->mapToSource(browser_->currentIndex());
    const auto* row = index.isValid() ? browser_model_->row(index.row()) : nullptr;
    return row && row->unit == detail_browser_scope_->first && row->id == detail_browser_scope_->second ? row : nullptr;
}
bool LinkedExePage::same_browser_comparison(const LinkedSymbolRow& row) const
{
    const auto input = row.comparable ? browser_input(row) : std::nullopt;
    return input && requested_symbol_basis_ == frame_->identity && row.unit == requested_symbol_unit_ &&
           row.selector == requested_symbol_selector_ && input_->itemData(*input).toString() == requested_symbol_input_ &&
           (row.paired_by_links ? row.base_name : QString{}) == requested_symbol_base_;
}
const LinkedSymbolRow* LinkedExePage::browser_comparison_row(const LinkedSymbolRow& row) const
{
    if (!row.function_part()) return &row;
    const auto& snapshot = browser_model_->snapshot();
    const auto owner = snapshot->find(row.unit, "definition:" + row.function_storage_owner);
    return owner ? browser_model_->row(static_cast<int>(*owner)) : nullptr;
}
std::optional<int> LinkedExePage::browser_input(const LinkedSymbolRow& row) const
{
    if (!frame_ || !frame_->source->project_source())
        return {};
    const auto& source = *frame_->source->project_source();
    const auto input = source.input(utf8(row.unit));
    if (!input || *input >= source.evidence().objects.size())
        return {};
    const auto id = text(source.evidence().objects[*input].input.id);
    if (!row.input.isEmpty() && row.input != id)
        return {};
    const auto index = input_->findData(id);
    return index < 0 ? std::nullopt : std::optional(index);
}
void LinkedExePage::select_browser()
{
    browser_preview_timer_->stop();
    const auto index = browser_proxy_->mapToSource(browser_->currentIndex());
    const auto* row = index.isValid() ? browser_model_->row(index.row()) : nullptr;
    browser_details_->setPlainText(row ? row->details : QString{});
    if (!row && !detail_browser_scope_) {
        actions();
        return;
    }
    detail_browser_scope_ = row ? std::pair{row->unit, row->id} : std::pair<QString, QString>{};
    if (!row || !row->comparable || !browser_input(*row)) {
        compare_symbol();
        return;
    }
    if (!same_browser_comparison(*row)) {
        clear_symbol_details();
        symbol_status_->setText("Select a symbol to compare its linked code or data.");
        browser_preview_timer_->start();
    }
    actions();
}
void LinkedExePage::compare_browser()
{
    browser_preview_timer_->stop();
    const auto* row = browser_row();
    if (row && row->function_part()) {
        const auto owner = browser_model_->snapshot()->find(row->unit, "definition:" + row->function_storage_owner);
        if (!owner || !select_browser_index(static_cast<int>(*owner))) return;
        row = browser_row();
    }
    if (!row || !row->comparable || !browser_input(*row)) return;
    detail_browser_scope_ = std::pair{row->unit, row->id};
    compare_symbol();
}
void LinkedExePage::navigate_browser()
{
    const auto* row = browser_row();
    if (row && row->original_rva && *row->original_rva < frame_->source->original().image_size() && navigate_)
        navigate_(Rva{*row->original_rva});
}
void LinkedExePage::update_browser()
{
    const auto& snapshot = browser_model_->snapshot();
    const auto suffix = !current()                          ? QString("Scores out of date. ")
                        : browser_filter_timer_->isActive() ? QString("Filtering. ")
                                                            : QString{};
    if (snapshot)
        browser_counts_->setText(
            suffix +
            (snapshot->provisional()
                 ? QString("%1 / %2 rows; %3 / %4 objects observed. Totals may change until the comparison finishes.")
                       .arg(browser_proxy_->rowCount())
                       .arg(snapshot->rows().size())
                       .arg(snapshot->updated_units())
                       .arg(snapshot->units().size())
             : snapshot->inventory() ? QString("%1 of %2 symbols are waiting for scores. Totals appear after comparison.")
                                           .arg(browser_proxy_->rowCount())
                                           .arg(snapshot->rows().size())
                                     : QString("Showing %1 of %2 rows. %3 symbols listed separately.")
                                           .arg(browser_proxy_->rowCount())
                                           .arg(snapshot->rows().size())
                                           .arg(snapshot->logical_count())) +
            (frame_ && !frame_->browser_problem.isEmpty() ? " Some object rows unavailable: " + frame_->browser_problem
                                                          : QString{}));
    else
        browser_counts_->setText(
            frame_ && !frame_->browser_problem.isEmpty() ? "Browser unavailable: " + frame_->browser_problem
            : frame_ && frame_->complete && !frame_->mapped
                ? frame_->mapped_problem.isEmpty()
                      ? "No mapped collection. Provide a MAP and an input list with an entry for each object."
                      : "No mapped collection: " + frame_->mapped_problem
                : "Waiting for mapped symbols. You can view other results or select a symbol yourself.");
}

void LinkedExePage::draft_inputs()
{
    if (!frame_ || !frame_->source || !current() || draft_runner_->active())
        return;
    const auto map = frame_->source->paths().map;
    if (map.empty())
        return;
    const auto revision = frame_->capture.revision;
    const auto file = std::make_shared<std::filesystem::path>();
    auto draft = std::make_shared<diff::LinkInputsDraft>();
    draft_problem_.clear();
    units_draft_->setEnabled(false);
    QPointer<LinkedExePage> self(this);
    draft_runner_->submit(
        [revision, map, file, draft](std::stop_token stop) {
            NativeTaskControl task{stop};
            const auto options = diff::default_link_inputs_options(revision, map);
            *draft = diff::draft_link_inputs(revision, diff::load_link_map(map, {}, &task), options, &task);
            // An empty list would only replace "needs inputs" with zero scores.
            if (draft->bound + draft->unbound == 0)
                throw ValidationError("none of the " + std::to_string(draft->origins) + " inputs listed in the MAP was found under "
                    + path_text(options.rebuilt_root).toUtf8().toStdString() + (draft->notes.empty() ? std::string{} : " (" + draft->notes.front() + ")"));
            // Never replace an earlier list, which someone may have reviewed.
            *file = map.parent_path() / (map.stem().native() + L".link-inputs.json");
            for (int n = 2; std::filesystem::exists(*file); ++n) {
                detail::task_checkpoint(&task);
                *file = map.parent_path() / (map.stem().native() + L".link-inputs-" + std::to_wstring(n) + L".json");
            }
            std::ofstream output(*file, std::ios::binary);
            output.exceptions(std::ios::badbit | std::ios::failbit);
            output << draft->json;
        },
        [self, draft, file](std::exception_ptr failure, auto) {
            if (!self)
                return;
            self->units_draft_->setEnabled(true);
            try {
                if (failure)
                    std::rethrow_exception(failure);
            } catch (const std::exception& error) {
                self->draft_problem_ = QString::fromUtf8(error.what());
                self->draft_note_.clear();
                self->actions();
                return;
            }
            // Import DLLs are compared under Imports, so they are not left out.
            const auto left_out = draft->origins - draft->bound - draft->unbound - draft->imports;
            self->draft_note_ = QString("Wrote %3 with %1 of the %2 objects in the linker map: %4 tied to objects%5. Review it under Inputs.")
                                    .arg(draft->bound + draft->unbound).arg(draft->origins)
                                    .arg(QString::fromStdWString(file->filename().wstring())).arg(draft->bound)
                                    .arg(left_out ? QString(", %1 left out (see the tooltip)").arg(left_out) : QString{});
            // A library the search did not find costs more than the tooltip says, so the page text says it.
            if (const auto missing = diff::missing_libraries_text(*draft); !missing.empty())
                self->draft_note_ += " " + QString::fromStdString(missing)
                    + (draft->missing_libraries.size() == 1 ? " Add its folder" : " Add their folders")
                    + QString::fromUtf8(" to Library paths in Settings (Inputs… > Settings…), then prepare the list again.");
            if (!draft->map_warning.empty())
                self->draft_note_ += " " + QString::fromStdString(draft->map_warning);
            QStringList details;
            for (const auto& note : draft->notes)
                details.push_back(text(note));
            constexpr qsizetype shown = 40;
            const auto more = details.size() - shown;
            if (more > 0) {
                details = details.first(shown);
                details.push_back(QString("…and %1 more").arg(more));
            }
            self->draft_details_ = details.join('\n');
            self->paths_[2]->setText(QDir::toNativeSeparators(QString::fromStdWString(file->wstring())));
            self->refresh(true);
        });
}
namespace
{
struct UnitFolder {
    QString name, path;
    std::map<QString, UnitFolder> folders;
    std::vector<std::size_t> units;
    std::optional<std::uint32_t> first;
    std::size_t count = 0;
};
void add_unit(UnitFolder& folder, const QStringList& parts, qsizetype depth, std::size_t unit, std::optional<std::uint32_t> first)
{
    ++folder.count;
    if (first && (!folder.first || *first < *folder.first))
        folder.first = first;
    if (depth + 1 >= parts.size()) {
        folder.units.push_back(unit);
        return;
    }
    auto& child = folder.folders[parts[depth]];
    if (child.name.isEmpty()) {
        child.name = parts[depth];
        child.path = folder.path.isEmpty() ? parts[depth] : folder.path + '/' + parts[depth];
    }
    add_unit(child, parts, depth + 1, unit, first);
}
} // namespace
// The Diff window's list: folders and units take turns in the order the executable has them.
void LinkedExePage::layout_units()
{
    const auto& frame = *frame_;
    const auto* before = units_->currentRow() >= 0 ? units_->item(units_->currentRow(), 0) : nullptr;
    const auto selected = before ? before->data(Qt::UserRole).toString() : QString{};
    std::map<QString, std::uint32_t> first;
    if (frame.browser)
        for (const auto& row : frame.browser->rows())
            if (row.original_rva) {
                const auto [at, fresh] = first.try_emplace(row.unit, *row.original_rva);
                if (!fresh)
                    at->second = std::min(at->second, *row.original_rva);
            }
    UnitFolder root;
    for (std::size_t n = 0; n != frame.units.size(); ++n) {
        const auto at = first.find(text(frame.units[n]->id));
        add_unit(root, frame.units[n]->name.split(u'/'), 0, n, at == first.end() ? std::nullopt : std::optional(at->second));
    }
    const QSignalBlocker block(units_);
    units_->clearContents();
    units_->setRowCount(0);
    unit_rows_.assign(frame.units.size(), -1);
    const auto plain = [](const QString& name) { return name.mid(name.lastIndexOf(u'/') + 1); };
    const auto list = [&](const auto& self, const UnitFolder& folder, int depth) -> void {
        struct Entry {
            const UnitFolder* folder;
            std::size_t unit;
            QString name;
            std::optional<std::uint32_t> first;
        };
        std::vector<Entry> entries;
        for (const auto& [name, child] : folder.folders)
            entries.push_back({&child, 0, name, child.first});
        for (const auto unit : folder.units) {
            const auto at = first.find(text(frame.units[unit]->id));
            entries.push_back({nullptr, unit, plain(frame.units[unit]->name), at == first.end() ? std::nullopt : std::optional(at->second)});
        }
        std::ranges::stable_sort(entries, [](const Entry& left, const Entry& right) {
            const auto a = left.first.value_or(UINT32_MAX), b = right.first.value_or(UINT32_MAX);
            if (a != b)
                return a < b;
            return QString::compare(left.name, right.name, Qt::CaseInsensitive) < 0;
        });
        const auto indent = QString(depth * 3, u' ');
        for (const auto& entry : entries) {
            const auto row = units_->rowCount();
            units_->insertRow(row);
            for (int column = 0; column != units_->columnCount(); ++column) {
                auto* item = new ToneItem({}, ui::TextTone::Default);
                if (column >= 3 && column <= 6)
                    item->setTextAlignment(number_alignment);
                units_->setItem(row, column, item);
            }
            auto* item = units_->item(row, 0);
            // Which folders a row sits in, nearest last, so collapsing can find it.
            item->setData(Qt::UserRole + 2, folder.path);
            item->setData(Qt::UserRole + 3, indent);
            if (entry.folder) {
                item->setData(Qt::UserRole + 1, entry.folder->path);
                auto font = units_->font();
                font.setBold(true);
                item->setFont(font);
                self(self, *entry.folder, depth + 1);
            } else {
                item->setData(Qt::UserRole, text(frame.units[entry.unit]->id));
                unit_rows_[entry.unit] = row;
            }
        }
    };
    list(list, root, 0);
    apply_unit_folders();
    if (!selected.isEmpty())
        for (int row = 0; row != units_->rowCount(); ++row)
            if (units_->item(row, 0)->data(Qt::UserRole).toString() == selected)
                units_->setCurrentCell(row, 0);
}
void LinkedExePage::apply_unit_folders()
{
    for (int row = 0; row != units_->rowCount(); ++row) {
        auto* item = units_->item(row, 0);
        const auto folder = item->data(Qt::UserRole + 1).toString();
        const auto in = item->data(Qt::UserRole + 2).toString();
        bool hidden = false;
        for (auto path = in; !path.isEmpty() && !hidden; path = path.left(std::max<qsizetype>(path.lastIndexOf(u'/'), 0)))
            hidden = collapsed_unit_folders_.contains(path);
        units_->setRowHidden(row, hidden);
        if (!folder.isEmpty()) {
            std::size_t count = 0;
            for (const auto& unit : frame_->units)
                count += unit->name.startsWith(folder + '/');
            item->setText(item->data(Qt::UserRole + 3).toString() + (collapsed_unit_folders_.contains(folder) ? QStringLiteral("▸ ") : QStringLiteral("▾ ")) +
                          folder.mid(folder.lastIndexOf(u'/') + 1) + QString("  %1").arg(count));
            item->setToolTip(folder);
        }
    }
}
// A folder's score: what its compared units match, weighted by what each one scores.
void LinkedExePage::update_unit_folder(const QString& name)
{
    for (auto path = name.left(std::max<qsizetype>(name.lastIndexOf(u'/'), 0)); !path.isEmpty();
         path = path.left(std::max<qsizetype>(path.lastIndexOf(u'/'), 0))) {
        double matched = 0, total = 0;
        for (const auto& unit : frame_->units)
            if (unit->totals && unit->totals->raw.strict_percent && unit->name.startsWith(path + '/')) {
                const auto weight = static_cast<double>(unit->totals->raw.denominator);
                matched += *unit->totals->raw.strict_percent * weight;
                total += weight;
            }
        for (int row = 0; row != units_->rowCount(); ++row)
            if (units_->item(row, 0)->data(Qt::UserRole + 1).toString() == path) {
                auto* item = static_cast<ToneItem*>(units_->item(row, 3));
                const auto score = total ? std::optional(matched / total) : std::nullopt;
                item->setText(score ? percent(score) : QString{});
                item->set_tone(score ? score_tone(*score) : ui::TextTone::Default);
                break;
            }
    }
}
void LinkedExePage::update_units(bool all, std::span<const std::size_t> changed)
{
    const auto& frame = *frame_;
    if (unit_rows_.size() != frame.units.size() || all) {
        layout_units();
        all = true;
    }
    const auto show = [&](std::size_t index) {
        const auto& row = *frame.units[index];
        const bool final = frame.complete && frame.mapped.has_value();
        const auto settled = row.totals && !row.totals->raw.extent_confirmed;
        const QString stage = row.state == LinkedUnitState::Compared
                               ? final                  ? QString(row.matched ? "Matched" : "Differs") + (settled ? " · size unconfirmed" : "")
                                 : frame.mapped_stopped ? QStringLiteral("May change: comparison stopped")
                                                        : QStringLiteral("May change")
                           : row.state == LinkedUnitState::Comparing ? QStringLiteral("Comparing")
                           : !row.origin.isEmpty() && row.input.isEmpty() ? row.origin
                           : !frame.source->project_source()         ? QStringLiteral("Needs inputs")
                                                                     : QStringLiteral("Pending");
        // The banner above says why, once; a table of "unavailable" only repeats it.
        const QString none = frame.source->project_source() ? QStringLiteral("unavailable") : QStringLiteral("-");
        const auto* raw = row.totals ? &row.totals->raw : nullptr;
        const auto* effective = row.totals ? &row.totals->effective : nullptr;
        auto notes = row.note;
        if (!row.presentation_problem.isEmpty()) {
            if (!notes.isEmpty())
                notes += "; ";
            const bool recovered =
                final && frame.browser && !frame.browser->provisional() && !frame.browser->inventory();
            notes +=
                (recovered ? "Earlier progress display: " : "Progress rows unavailable: ") + row.presentation_problem;
        }
        const auto table_row = unit_rows_[index];
        const auto indent = units_->item(table_row, 0)->data(Qt::UserRole + 3).toString();
        const QStringList values{indent + (row.object_file.isEmpty() ? row.name.mid(row.name.lastIndexOf(u'/') + 1) : row.object_file),
                                 row.input.isEmpty() ? "not bound" : row.input,
                                 stage,
                                 raw ? percent(raw->strict_percent) : none,
                                 raw ? percent(raw->code_only_percent) : none,
                                 effective ? percent(effective->strict_percent) : none,
                                 raw ? QString::number(raw->denominator) : none,
                                 raw ? QString("%1 / %2").arg(raw->matched_symbols).arg(raw->symbols) : none,
                                 raw ? raw->extent_confirmed ? "yes" : "no" : none,
                                 notes};
        for (int column = 0; column < values.size(); ++column) {
            auto* item = units_->item(table_row, column);
            if (column == 3 || column == 5) {
                const auto& score = column == 3 ? raw : effective;
                static_cast<ToneItem*>(item)->set_tone(score && score->strict_percent ? score_tone(*score->strict_percent) : ui::TextTone::Default);
            }
            if (column == 4)
                static_cast<ToneItem*>(item)->set_tone(raw && raw->code_only_percent ? score_tone(*raw->code_only_percent) : ui::TextTone::Default);
            if (column == 8)
                static_cast<ToneItem*>(item)->set_tone(values[column] == "no" ? ui::TextTone::Warning : ui::TextTone::Default);
            item->setText(values[column]);
            const auto tip = column ? values[column] : row.name + " [" + text(row.id) + "]";
            item->setToolTip("<qt>" + tip.toHtmlEscaped().replace("\n", "<br>") + "</qt>");
        }
        update_unit_folder(row.name);
    };
    if (all)
        for (std::size_t n = 0; n < frame.units.size(); ++n)
            show(n);
    else
        for (const auto index : changed)
            if (index < frame.units.size())
                show(index);
    const auto stale = current() ? QString{} : QString("Scores out of date. ");
    units_status_->setText(
        stale + (!frame.units_problem.isEmpty()    ? "Object progress unavailable: " + frame.units_problem
                 : !frame.source->project_source() ? QString{}
                 : frame.mapped
                     ? (frame.units_compared == 1
                            ? QString("1 object compared. Its match is for that object alone.")
                            : QString("%1 objects compared. Each match is for one object.").arg(frame.units_compared))
                 : frame.mapped_stopped
                     ? QString("%1 / %2 objects observed; report stopped. These results may change.")
                           .arg(frame.units_compared)
                           .arg(frame.units.size())
                     : QString("Compared %1 of %2 objects. Totals follow when all are done.")
                           .arg(frame.units_compared)
                           .arg(frame.units.size())));
    if (!draft_note_.isEmpty())
        units_status_->setText(draft_note_ + (units_status_->text().isEmpty() ? QString{} : " " + units_status_->text()));
    units_status_->setToolTip(draft_note_.isEmpty() ? QString{} : draft_details_);
    units_status_->setVisible(!units_status_->text().isEmpty());
}
void LinkedExePage::browse_unit()
{
    if (!current() || units_->currentRow() < 0)
        return;
    const auto* item = units_->item(units_->currentRow(), 0);
    const auto index = item ? browser_units_->findData(item->data(Qt::UserRole)) : -1;
    if (index >= 0)
        browser_units_->setCurrentIndex(index);
}
bool LinkedExePage::comparing() const
{
    return capturing_ || (runner_ && (runner_->active() || runner_->pending()));
}
void LinkedExePage::actions()
{
    if (const bool now = comparing(); std::exchange(reported_comparing_, now) != now)
        emit comparingChanged(now);
    if (frame_)
        update_units(false);
    const bool ready = current();
    if (section_layout_)
        section_layout_->set_current(ready);
    if (imports_)
        imports_->set_current(ready);
    if (resources_)
        resources_->set_current(ready);
    todo_->set_current(ready);
    image_->set_current(ready);
    cancel_->setEnabled(capturing_ || runner_->active() || symbol_runner_->active());
    cancel_->setVisible(cancel_->isEnabled());
    if(property("workspacePage").toBool())cancel_->setToolTip(cancel_->isEnabled()?QString("Stop this comparison"):QString("No comparison is running."));
    defaults_->setEnabled(ready && source_->currentIndex() == 0 && frame_->default_paths.has_value());
    defaults_->setToolTip(defaults_->isEnabled() ? QString(defaults_tip) :
        !ready ? QString("Compare a linked exe in Applied mapping before saving project defaults.") :
        source_->currentIndex()!=0 ? QString("Choose Applied mapping before saving project defaults.") : frame_->defaults_problem);
    const auto row = symbol_view_->selection().row();
    show_->setEnabled(ready && symbol_frame_ && row >= 0 && row < symbol_view_->row_count() &&
                      symbol_view_->projected_rows()[static_cast<std::size_t>(row)].target.has_value());
    show_->setToolTip(show_->isEnabled() ? QString("Shows this symbol's original address in the mapper (Ctrl+M).") : QString("Choose a current symbol row with bytes in the original."));
    bool proposed = false;
    if (ready && frame_->raw)
        for (const auto* masks : {&frame_->raw->target_masks, &frame_->raw->base_masks})
            for (const auto& r : masks->rules)
                proposed |= r.state == diff::PeRuleState::ConfirmationRequired;
    confirm_->setEnabled(proposed && !confirmation_);
    confirm_->setVisible(confirm_->isEnabled());
    if(property("workspacePage").toBool())confirm_->setToolTip(confirm_->isEnabled()?QString("Review the displayed large-rule proposals"):QString("No large-rule proposal needs confirmation."));
    proposed_ = proposed;
    if (browser_) {
        const auto* selected = browser_row();
        const auto* comparable = selected ? browser_comparison_row(*selected) : nullptr;
        browser_compare_->setEnabled(comparable && comparable->comparable && browser_input(*comparable).has_value());
        browser_compare_->setText(selected && selected->function_part() ? "Compare owning function" : "Compare selection");
        if (browser_compare_action_) browser_compare_action_->setText(browser_compare_->text());
        browser_show_->setEnabled(selected && selected->original_rva &&
                                  *selected->original_rva < frame_->source->original().image_size());
        if (property("workspacePage").toBool())
            browser_compare_->setToolTip(!browser_compare_->isEnabled() ? "Choose a comparable symbol whose object is in the input list."
                : selected->function_part() ? "Compare the function that owns these bytes." : "Compare this symbol.");
        update_browser();
    }
    update_chrome();
}
void LinkedExePage::update_chrome()
{
    const auto& info = session_.info();
    const auto* frame = frame_ && frame_->source ? frame_.get() : nullptr;
    QStringList verdict;
    if (const auto image = paths_[0]->text(); !image.isEmpty())
        verdict.push_back(QFileInfo(image).fileName());
    bool masked = false;
    QString mapped_strict;
    if (frame) {
        if (frame->raw) {
            const auto& raw = frame->raw->raw_file;
            // Only the unmasked raw file says byte-identical. Masks have a chip of their own.
            verdict.push_back(!raw.identical ? QString("raw file unavailable")
                              : *raw.identical ? QString("byte-identical")
                                               : QString("differs from the original"));
            if (frame->todo && !frame->todo->identical.value_or(false))
                verdict.push_back(QString("%1%2 to do").arg(frame->todo->to_fix()).arg(frame->todo->provisional ? "+" : ""));
            const auto target = frame->raw->target_masks.masked_bytes, base = frame->raw->base_masks.masked_bytes;
            masked = target || base;
            masked_chip_->setText(QString("masked exclusions %1 / %2 B").arg(target).arg(base));
        } else
            verdict.push_back(frame->raw_problem.isEmpty() ? "raw file pending" : "raw file unavailable");
        if (frame->mapped) {
            const auto& totals = frame->mapped->effective_totals ? *frame->mapped->effective_totals : frame->mapped->totals;
            const auto& measured = frame->mapped->measured;
            verdict.push_back(measured.functions
                ? QString("Code fuzzy %1 · Code exact %2 · Functions exact %3 of %4%5")
                      .arg(percent(measured.match_percent())).arg(percent(measured.exact_percent()))
                      .arg(measured.functions_full).arg(measured.functions)
                      .arg(measured.not_settled ? QString(" · %1 may change").arg(measured.not_settled) : QString{})
                : "mapped " + percent(totals.strict_percent) + " strict");
            mapped_strict = percent(totals.strict_percent);
        }
    }
    verdict_->setText(verdict.join(" · "));
    verdict_->setToolTip(summary_->text() + (mapped_strict.isEmpty() ? QString{} : QString("\n\nMapped symbols %1 strict, which counts an unfinished comparison as zero.").arg(mapped_strict)));
    masked_chip_->setVisible(masked);
    mapped_chip_->setVisible(frame && frame->mapped && !frame->mapped->threshold_ready);
    proposals_chip_->setVisible(proposed_);
    const auto optional = frame ? optional_problems(*frame->source) : QString{};
    optional_chip_->setVisible(!optional.isEmpty());
    optional_chip_->setToolTip(optional);
    unsaved_chip_->setVisible(source_->currentIndex() == 0 && info.dirty);
    stale_chip_->setText(capturing_ || runner_->active() ? "updating" : "stale");
    stale_chip_->set_level(capturing_ || runner_->active() ? ChipLevel::Info : ChipLevel::Warning);
    stale_chip_->setVisible(frame && !current());
    stale_chip_->setToolTip(status_->text());
    changed_chip_->setVisible(inputs_changed_ && frame && !capturing_ && !runner_->active());
    // A run says what it is doing in the status line's place; the summary returns when it ends.
    const bool running = capturing_ || runner_->active();
    run_panel_->setVisible(running);
    status_->setVisible(!running);
    // The window's own errors name the workbench, which is where the banner already is.
    QString message = problem_;
    banner_->set_error(!problem_.isEmpty());
    if (constexpr QLatin1StringView own_prefix("Linked exe: "); message.startsWith(own_prefix)) {
        message.remove(0, own_prefix.size());
        message[0] = message[0].toUpper();
    }
    if (message.isEmpty() && (!info.loaded || !info.has_image))
        message = "Open a mapping and attach its verified original executable.";
    else if (message.isEmpty() && frame && !frame->raw_problem.isEmpty())
        message = "Whole-file results unavailable: " + frame->raw_problem;
    const bool stale_view = message.isEmpty() && frame && !current() && !capturing_ && !runner_->active() && !suspended_ && !session_.busy();
    if (stale_view)
        message = "These results are out of date. " + status_->text().remove(QLatin1StringView("Scores out of date. "));
    // A refused input says what's wrong itself, rather than as a chip to hover.
    if (message.isEmpty() && !optional.isEmpty())
        message = optional;
    // The most likely reason, in place of what the check that refused it happened to look at.
    const auto chosen = paths_[0]->text();
    if (info.loaded && info.has_image && chosen.isEmpty()) {
        message = "Choose the exe your linker wrote.";
        banner_->set_error(false);
    }
    if (!problem_.isEmpty() && QDir::isAbsolutePath(chosen) && !network_path(chosen) && !QFileInfo::exists(chosen))
        message = display_path(chosen) + " does not exist. Build it, or choose another under Inputs…";
    const auto network_paths = blocked_network_paths(info.diff_configuration, info.root);
    const bool network_blocked = !network_paths.isEmpty();
    if (network_blocked) message = "Network path from the settings file.\n" + network_paths.front();
    if (!network_blocked && input_watch_ && !input_watch_->problem().isEmpty()) {
        if (!message.isEmpty()) message += '\n';
        message += input_watch_->problem();
    }
    network_use_->setVisible(network_blocked);
    banner_settings_->setVisible(network_blocked);
    banner_->set_message(message);
    banner_->setVisible(!message.isEmpty());
    // To do, Objects and Code / data offer a new list when there is none, or when the one chosen was refused.
    const bool needs_list = this->needs_list();
    if (needs_list) {
        const bool has_map = !frame->source->paths().map.empty();
        const bool refused = !paths_[2]->text().isEmpty() && !frame->source->paths().inputs.empty();
        units_setup_->set_error(!draft_problem_.isEmpty());
        units_setup_->set_message(!draft_problem_.isEmpty() ? "The list could not be drafted: " + draft_problem_
            : refused && has_map ? QStringLiteral("Object scores need an objects list that this build can use. Prepare a new one from the MAP, or choose another under Inputs…")
            : has_map ? QStringLiteral("Object scores need to know which object each part of the link came from. The MAP lists them and can supply a draft input list.")
                      : QStringLiteral("Object scores need the linker MAP, which lists the object for each part. Choose the MAP under Inputs… to draft an input list."));
        // The draft reads the captured project, so it waits for a capture of the current one.
        units_draft_->setEnabled(has_map && current() && !capturing_ && !draft_runner_->active());
        const auto tip = units_draft_->isEnabled() || !has_map || capturing_ || draft_runner_->active()
            ? QStringLiteral("Reads only the MAP and writes its list of objects beside it for you to review. It does not open the objects or run a command.")
            : QStringLiteral("Press Refresh first. The draft reads the project and the MAP from the last comparison.");
        for (auto* button : {units_draft_, todo_draft_, symbols_draft_}) {
            button->setEnabled(units_draft_->isEnabled());
            button->setToolTip(tip);
        }
        for (auto* other : {todo_->setup(), symbols_setup_}) {
            other->set_error(!draft_problem_.isEmpty());
            other->set_message(units_setup_->message());
        }
    }
    units_setup_->setVisible(needs_list);
    todo_->setup()->setVisible(needs_list);
    symbols_setup_->setVisible(needs_list);
    if (frame) {
        const auto compared = frame->units_compared;
        const auto note = !frame->todo_problem.isEmpty() ? "The list is unavailable: " + frame->todo_problem
            : frame->mapped_stopped ? QStringLiteral("The mapped comparison stopped, so this only knows the raw files.")
            : frame->todo && frame->todo->provisional && !frame->complete
                ? QString("Comparing objects, %1 of %2. These counts may change.").arg(compared).arg(frame->units.size())
                : QString{};
        QHash<QString, QString> object_names;
        if (frame->todo)
            for (const auto& object : frame->units)
                if (!object->input.isEmpty() && !object->object_file.isEmpty())
                    object_names.insert(object->input, object->object_file);
        todo_->install(frame->todo, note, object_names);
    }
    rules_banner_->set_message(proposed_ ? QStringLiteral("A large PE rule mask waits for your confirmation. The masked result leaves it out only once you agree.") : QString{});
    rules_banner_->setVisible(proposed_);
    banner_inputs_->setVisible(!stale_view);
    inputs_button_->setVisible(message.isEmpty() || stale_view);
    set_empty_text(*units_, !message.isEmpty() ? QString{}
        : paths_[0]->text().isEmpty() ? QString("Nothing compared yet. Choose the linked exe in Inputs, then press Refresh.")
        : paths_[2]->text().isEmpty() ? QString("Choose the Objects list in Inputs to compare each object.")
                                     : QString("Press Refresh to see the scores for objects in the linked exe."));
    tabs_->setTabText(tabs_->indexOf(headers_page_), proposed_ ? "Headers (confirm)" : "Headers");
    QStringList warnings;
    if (symbol_frame_) {
        const auto& comparison = symbol_frame_->comparison;
        const auto& scored = diff::scored_result(comparison.result);
        if (!comparison.ready && !scored.bytes_match_size_unknown)
            warnings.push_back("comparison unfinished");
        if (scored.bytes_match_size_unknown)
            warnings.push_back(state_label("bytes-match"));
        else if (!scored.extent_confirmed)
            warnings.push_back("size unconfirmed");
        if (!scored.placement_matches)
            warnings.push_back("section differs");
        if (!comparison.available)
            warnings.push_back("linked bytes unavailable");
    }
    symbol_chip_->setText(warnings.join(" · "));
    if (symbol_frame_) {
        QStringList reasons;
        const auto& scored = diff::scored_result(symbol_frame_->comparison.result);
        if (!symbol_frame_->comparison.ready && !scored.bytes_match_size_unknown)
            reasons.push_back(incomplete_tip(scored));
        if (scored.bytes_match_size_unknown)
            reasons.push_back(bytes_match_tip);
        else if (!scored.extent_confirmed)
            reasons.push_back(extent_unconfirmed_tip);
        if (!scored.placement_matches)
            reasons.push_back("The original and the linked exe use different sections for this symbol. They may differ by kind (code, "
                              "read-only, writable, uninitialized) or by grouped section such as .CRT$XCU. Details shows both.");
        if (!symbol_frame_->comparison.available)
            reasons.push_back("The linked exe's bytes for this symbol could not be read.");
        symbol_chip_->setToolTip(reasons.join("<br><br>"));
    }
    ui::set_text_tone(*symbol_status_, symbol_frame_ ? ui::TextTone::Default : ui::TextTone::Muted);
    for (auto* button : step_buttons_)
        if (button) {
            button->setEnabled(symbol_view_->row_count() > 0);
            const bool previous=button==step_buttons_[0];
            button->setToolTip(button->isEnabled() ?
                (previous ? QString("Previous difference (Ctrl+Up)") : QString("Next difference (Ctrl+Down)")) :
                (previous ? QString("There is no previous difference in this comparison.") :
                            QString("There is no next difference in this comparison.")));
        }
    symbol_chip_->set_level(warnings == QStringList{state_label("bytes-match")} ? ChipLevel::Info
                            : warnings == QStringList{"size unconfirmed"} ? ChipLevel::Caution : ChipLevel::Warning);
    symbol_chip_->setVisible(!warnings.isEmpty());
    symbol_score_->setVisible(symbol_frame_ != nullptr);
    symbol_status_->setToolTip(symbol_status_->text());
    data_mode_->setVisible(data_mode_->isEnabled());
}
void LinkedExePage::update_details()
{
    const bool on = details_action_->isChecked(), symbols = tabs_->currentWidget() == symbol_page_;
    // Imports and resources have row details of their own, so the report stays out of their way.
    const bool own_rows = tabs_->currentWidget() == imports_ || tabs_->currentWidget() == resources_ || tabs_->currentWidget() == image_;
    details_pane_->setVisible(on && !symbols && !own_rows);
    row_position_->setVisible(symbols && symbol_frame_ != nullptr);
    explain_->setVisible(on && symbols);
    browser_details_->setVisible(on && symbols);
    imports_->set_details_open(on);
    resources_->set_details_open(on);
}
void LinkedExePage::copy_identities()
{
    if (!frame_ || !frame_->source)
        return;
    const auto& source = *frame_->source;
    QStringList lines{"Original: " + text(source.original().sha256()), "Linked: " + text(source.image().sha256())};
    if (source.map())
        lines.push_back("MAP: " + text(source.map()->map.sha256()));
    if (!source.manifest_sha256().empty())
        lines.push_back("Objects list SHA-256: " + text(source.manifest_sha256()));
    if (const auto* unit = units_->currentRow() >= 0 ? units_->item(units_->currentRow(), 0) : nullptr)
        if (const auto id = unit->data(Qt::UserRole).toString(); !id.isEmpty())
            lines.push_back("Object: " + id);
    if (const auto* row = browser_row())
        lines.push_back("Symbol: " + row->id);
    QApplication::clipboard()->setText(lines.join('\n'));
    statusBar()->showMessage("Copied the input hashes and current IDs.", 3000);
}
} // namespace diffzilla::gui
