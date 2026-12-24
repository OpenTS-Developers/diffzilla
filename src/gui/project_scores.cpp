#include "project_data_problem.hpp"
#include "project_read_access.hpp"
#include "project_finish_cache.hpp"
#include "project_listing_cache.hpp"
#include "image_locations.hpp"
#include "diff_library_paths.hpp"
#include <QSettings>
#include "project_scores.hpp"
#include "data_view.hpp"
#include "diff_image_capture_builder.hpp"
#include "diff_replica_routes.hpp"
#include "match_scores.hpp"
#include "diff_project.hpp"
#include "diff_image_store.hpp"
#include "diff_image_history_fields.hpp"
#include "diff_image_figures.hpp"
#include "diff_workspace_projection.hpp"
#include "import_io.hpp"
#include <QCoreApplication>
#include <QApplication>
#include <QGuiApplication>
#include "project_context.hpp"
#include "project_page.hpp"
#include "diff_rows.hpp"
#include "input_stamp.hpp"
#include "input_path.hpp"
#include "input_settling.hpp"
#include "output_read_coordinator.hpp"
#include "diff_image_replay.hpp"
#include "diff_image_normalization_cache.hpp"
#include "diff_image_comparison_cache.hpp"
#include "diff_image_comparison_pool.hpp"
#include <QScopeGuard>
#include <QVariant>
#include <QJsonDocument>
#include <cstdlib>
#include <mutex>
#include <condition_variable>
#include <QThread>
#include <tuple>
#include <QLabel>
#include <QTimer>
#include <QCheckBox>
#include <QSignalBlocker>
#include <QTemporaryFile>
#include <cwctype>
namespace diffzilla::gui {
ProjectOverviewRanges::ProjectOverviewRanges(QJsonArray rows, std::vector<Description> descriptions)
    : rows_(std::move(rows))
{
    if (!descriptions.empty())
        descriptions_ = std::make_shared<const std::vector<Description>>(std::move(descriptions));
}

QJsonObject ProjectOverviewRanges::at(qsizetype index) const
{
    auto row = rows_.at(index).toObject();
    if (descriptions_ && index >= 0 && index < rows_.size()) {
        const auto& description = (*descriptions_)[static_cast<std::size_t>(index)];
        if (description.module) row.insert(QStringLiteral("module"), *description.module);
        if (description.symbol) row.insert(QStringLiteral("symbol"), *description.symbol);
        if (description.first_bytes) row.insert(QStringLiteral("first_bytes"), *description.first_bytes);
    }
    return row;
}

QJsonArray ProjectOverviewRanges::to_array() const
{
    if (!descriptions_) return rows_;
    QJsonArray result;
    for (qsizetype index = 0; index < rows_.size(); ++index)
        result.append(at(index));
    return result;
}
const std::string& project_score_tool_identity()
{
    static const std::string identity = [] {
        const auto bytes = detail::read_import_file(native_path(QCoreApplication::applicationFilePath()), 1024ull * 1024 * 1024);
        return "diffzilla-gui " + sha256(std::string_view(bytes));
    }();
    return identity;
}
namespace {
std::shared_ptr<const std::string_view> spool_project_report(std::size_t rows, const diff::ImageReportJsonWriter& write)
{
    // Small reports are cheaper to pass in memory. A large report uses a single
    // streaming pass and the parser and store share its read-only file view.
    if (rows < 16 * 1024) return {};
    struct Spool {
        QTemporaryFile file;
        std::string_view bytes;
        ~Spool()
        {
            if (!bytes.empty()) file.unmap(reinterpret_cast<uchar*>(const_cast<char*>(bytes.data())));
        }
    };
    auto spool = std::make_shared<Spool>();
    if (!spool->file.open()) return {};
    bool ok = true;
    write([&](std::string_view chunk) {
        if (ok) ok = spool->file.write(chunk.data(), static_cast<qint64>(chunk.size())) == static_cast<qint64>(chunk.size());
    });
    if (!ok || !spool->file.flush()) return {};
    const auto size = spool->file.size();
    const auto data = spool->file.map(0, size);
    if (!data) return {};
    spool->bytes = {reinterpret_cast<const char*>(data), static_cast<std::size_t>(size)};
    return {spool, &spool->bytes};
}

std::shared_ptr<const std::string> native_report_history(const std::shared_ptr<const diff::ImageModeReport>& report)
{
    if (report->spooled_json) return std::make_shared<const std::string>(report->json_bytes());
    return {report, &report->json};
}

struct WorkspaceJson {
    using Value=QJsonValue;
    static QJsonValue get(const Value& v,const QString& key){return v.toObject().value(key);}
    static QJsonValue get(const Value& v,const char* key){return v.toObject().value(QLatin1StringView(key));}
    static Value at(const Value& v,std::size_t n){return v.toArray().at(static_cast<qsizetype>(n));}
    static Value pointer(Value v,const QString& path){
        for(const auto& part:path.split(u'/',Qt::SkipEmptyParts)){
            if(v.isArray()){
                bool ok=false;const auto index=part.toULongLong(&ok);const auto array=v.toArray();
                if(!ok||index>=static_cast<qulonglong>(array.size()))
                    throw ValidationError(internal_error("The workspace report has an invalid array path"));
                v=array.at(static_cast<qsizetype>(index));
            }else v=v.toObject().value(QString(part).replace("~1","/").replace("~0","~"));
        }
        return v;
    }
    static QString text(const Value& v){return v.toString();}
    static std::size_t index(const Value& v){return static_cast<std::size_t>(v.toInteger());}
    static QJsonArray array(const Value& v){return v.toArray();}
    template<class Fn>static void fields(const Value& v,Fn fn){
        const auto object=v.toObject();for(auto it=object.begin();it!=object.end();++it)fn(it.key(),it.value());
    }
    template<class Key>static void set(Value& v,const Key& key,const Value& value){
        auto object=v.toObject();object.insert(key,value);v=object;
    }
    static void remove(Value& v,const QString& key){auto object=v.toObject();object.remove(key);v=object;}
    static bool contains(const Value& v,const char* key){return v.toObject().contains(QLatin1StringView(key));}
};

} // namespace

ProjectSymbolRows::ProjectSymbolRows(const QJsonObject& document, const NativeTaskControl& control)
    : native_(document["symbols"].toArray())
{
    const auto workspace = document["workspace"].toObject();
    const auto roster = workspace["all_symbols"].toObject();
    const auto segments = roster["segments"].toArray();
    if (segments.isEmpty() || segments.first().toObject() != QJsonObject{{"rows", "/symbols"}})
        throw ValidationError("The workspace roster does not begin with the report rows");
    for (qsizetype n = 1; n < segments.size(); ++n) {
        const auto segment = segments.at(n);
        const auto rows = WorkspaceJson::pointer(document, WorkspaceJson::text(WorkspaceJson::get(segment, "rows"))).toArray();
        for (const auto& source : rows) {
            detail::task_checkpoint(&control);
            append(workspace_transport::workspace_segment_row<WorkspaceJson>(source, segment).toObject());
        }
    }
    if (size() != roster["count"].toInteger())
        throw ValidationError("The workspace roster count differs from the number of rows");

    auto fields = std::make_shared<std::vector<QJsonObject>>(static_cast<std::size_t>(native_.size()));
    const auto add_fields = [&](qsizetype n, const QJsonObject& additions) {
        if (n < 0 || n >= size()) throw ValidationError("The workspace roster has an invalid row index");
        if (n < native_.size()) {
            auto& row = fields->at(n);
            if (row.isEmpty()) row = additions;
            else for (auto it = additions.constBegin(); it != additions.constEnd(); ++it) row.insert(it.key(), it.value());
        } else {
            const auto index = n - native_.size();
            auto row = extra_.at(index).toObject();
            for (auto it = additions.constBegin(); it != additions.constEnd(); ++it) row.insert(it.key(), it.value());
            extra_.replace(index, row);
        }
    };
    for (const auto& item : workspace.value("row_metadata").toArray()) {
        const auto entry = item.toArray();
        add_fields(entry.at(0).toInteger(-1), entry.at(1).toObject());
    }
    for (const auto& item : workspace.value("position_rows").toArray()) {
        const auto entry = item.toArray();
        add_fields(entry.at(0).toInteger(-1), {{"object_position", entry.at(1)}, {"object_total", entry.at(2)}});
    }
    native_fields_ = std::move(fields);
}

QJsonValue ProjectSymbolRows::at(qsizetype n) const
{
    if (n < 0 || n >= native_.size()) return extra_.at(n - native_.size());
    auto row = native_.at(n).toObject();
    const auto& fields = native_fields_->at(n);
    for (auto it = fields.constBegin(); it != fields.constEnd(); ++it) row.insert(it.key(), it.value());
    row["_native_row"] = row.contains("writing_problem") ? QJsonValue(-1) : QJsonValue(n);
    return row;
}

QJsonValue ProjectSymbolRows::value(qsizetype n, QLatin1StringView key) const
{
    if (n < 0 || n >= native_.size() || key == "_native_row") return at(n).toObject().value(key);
    const auto extra = native_fields_->at(n).value(key);
    return extra.isUndefined() ? native_.at(n).toObject().value(key) : extra;
}

void ProjectSymbolRows::append(QJsonObject row)
{
    row["_native_row"] = row.contains("writing_problem") ? QJsonValue(-1) : QJsonValue(size());
    extra_.append(row);
}

void ProjectSymbolRows::replace_extra(qsizetype n, QJsonObject row)
{
    row["_native_row"] = row.contains("writing_problem") ? QJsonValue(-1) : QJsonValue(n);
    extra_.replace(n - native_.size(), row);
}

QJsonArray ProjectSymbolRows::to_array() const
{
    QJsonArray result;
    for (const auto value : *this) result.append(value);
    return result;
}

namespace {
QJsonObject history_fields(const QJsonObject& object, std::span<const std::string_view> fields)
{
    QJsonObject selected;
    for (const auto field : fields) {
        const QLatin1StringView key(field.data(), static_cast<qsizetype>(field.size()));
        if (const auto value = object.value(key); !value.isUndefined())
            selected.insert(key, value);
    }
    return selected;
}

std::shared_ptr<const std::string> project_report_history(const QJsonObject& document, const NativeTaskControl* control)
{
    auto history = history_fields(document, diff::image_history_header);
    const auto missing = document["summary"].toObject()["not_in_any_object"].toObject();
    history["summary"] = QJsonObject{{"not_in_any_object", QJsonObject{{"complete", missing["complete"]}}}};
    QJsonArray symbols, inputs;
    for (const auto& value : document["symbols"].toArray()) {
        detail::task_checkpoint(control);
        symbols.append(history_fields(value.toObject(), diff::image_history_symbol));
    }
    for (const auto& value : document["inputs"].toArray()) {
        detail::task_checkpoint(control);
        auto input = history_fields(value.toObject(), diff::image_history_input);
        const auto figures = input["figures"].toObject();
        input["figures"] = QJsonObject{{"changes_since_last_build", figures["changes_since_last_build"]}};
        inputs.append(input);
    }
    history["symbols"] = symbols;
    history["inputs"] = inputs;
    const auto bytes = QJsonDocument(history).toJson(QJsonDocument::Compact);
    return std::make_shared<const std::string>(bytes.constData(), static_cast<std::size_t>(bytes.size()));
}

bool stored_inputs_current(const diff::ImageStoredResults& kept, const diff::ImageModeOptions& options,
                           const NativeTaskControl& control,const ProjectReadView& model)
{
    if(kept.settings_changed)return false;
    const auto root = options.rebuilt_root ? *options.rebuilt_root : options.rebuilt_object->parent_path();
    const auto stale = diff::ImageResultStore::stale(kept, root);
    if (std::ranges::any_of(stale, [](bool value) { return value; })) return false;
    std::set<std::filesystem::path> expected, found;
    for (const auto& stamp : kept.report.inventory) expected.insert(native_path(text(stamp.path)).lexically_normal());
    // A compiler can have an output open for writing before its stamp changes.
    // Defer to the normal read and retry path if a writer has the file open.
    std::set<std::filesystem::path> outputs;
    for (const auto& input : expected) outputs.insert(root / input);
    for (const auto& object : kept.entries) {
        if (const auto& pdb = object.key.type_discovery.pdb)
            outputs.insert(native_path(text(pdb->path)));
        for (const auto& refused : object.key.type_discovery.refused)
            outputs.insert(native_path(text(refused.stamp.path)));
    }
    for (const auto& output : outputs) {
        detail::task_checkpoint(&control);
        if (!output_readable_without_writer(output)) return false;
    }
    if (options.rebuilt_object) found.insert(options.rebuilt_object->filename());
    else {
        for (const auto& entry : std::filesystem::recursive_directory_iterator(root)) {
            detail::task_checkpoint(&control);
            auto extension = entry.path().extension().wstring();
            std::ranges::transform(extension, extension.begin(), [](wchar_t c) { return std::towlower(c); });
            if (entry.is_regular_file() && (extension == L".obj" || extension == L".lib" || extension == L".a"))
                found.insert(std::filesystem::relative(entry.path(), root).lexically_normal());
        }
        for (const auto& path : expected)
            if (path.is_absolute() || (!path.empty() && *path.begin() == "..")) found.insert(path);
    }
    // After a restart no library listing is in memory yet. The walk costs far less than comparing again, and the
    // comparison reuses its listing.
    const auto libraries=diff::configured_library_files(model,root,options,&control);
    if(!libraries.ready || !libraries.problems.empty())return false;
    for(const auto& [file,name]:libraries.files){(void)file;found.insert(native_path(text(name)).lexically_normal());}
    return expected == found;
}
MatchScore image_row_score(const QJsonObject& row)
{
    const auto strict = row["strict_percent"];
    const auto state = row["state"].toString();
    if (state == "not-built") return {std::nullopt, state};
    if (state == "unpaired" || state == "numbered" || state == "conflict") return {std::nullopt, "base-only"};
    return {strict.isDouble() ? std::optional(strict.toDouble()) : std::nullopt,
            !row["analysis_complete"].toBool() ? QString("incomplete")
            : state == "bytes-match" ? state
            : !row["extent_confirmed"].toBool() && !row["extent_settled_by_layout"].toBool() ? QString("extent-unconfirmed")
            : state == "matched" ? QString("exact") : state};
}
// Where inputs live, to watch. Nothing is opened.
std::vector<std::filesystem::path> input_directories(const std::filesystem::path& path, bool tree, const NativeTaskControl* control)
{
    if (!tree)
        return {path.parent_path()};
    std::vector<std::filesystem::path> directories{path};
    std::error_code error;
    std::filesystem::recursive_directory_iterator at(path, std::filesystem::directory_options::skip_permission_denied, error), end;
    for (; !error && at != end; at.increment(error)) {
        diffzilla::detail::task_checkpoint(control);
        if (at->is_directory(error))
            directories.push_back(at->path());
    }
    return directories;
}
void prepare_run_frame(ImageDiffFrame& frame, const NativeTaskControl& control)
{
    if (frame.capture.image)
        frame.image_base = frame.capture.image->image_base();
    std::size_t symbol_index = 0;
    for (const auto& symbol : frame.capture.revision.symbols()) {
        diffzilla::detail::task_checkpoint(&control);
        if (symbol.rva)
            frame.addresses.insert(text(symbol.id), ImageDiffFrame::Original{*symbol.rva, symbol_index});
        if (symbol.rva && symbol.kind == SymbolKind::Function && symbol.contribution_id.empty()) {
            auto& ids = frame.ownerless_entries[symbol.rva->value];
            if (ids.size() < 9)
                ids.push_back(symbol.id);
        }
        ++symbol_index;
    }
}
void describe_ranges(ImageDiffFrame& frame, const NativeTaskControl& control)
{
    auto overview = frame.document.value("settled_overview").toArray();
    auto effective = frame.document.value("settled_effective_overview").toArray();
    if (!frame.capture.image) {
        frame.overview = {std::move(overview), {}};
        frame.effective_overview = {std::move(effective), {}};
        return;
    }
    const auto& image = *frame.capture.image;
    const auto& revision = frame.capture.revision;
    QHash<QString, QString> modules;
    for (const auto& module : revision.modules())
        modules.insert(text(module.id), text(module.name));
    struct Owner {
        std::uint32_t begin;
        std::uint64_t end;
        QString module;
    };
    std::vector<Owner> owners;
    for (const auto& contribution : revision.contributions())
        if (contribution.size)
            owners.push_back({contribution.rva.value, std::uint64_t(contribution.rva.value) + contribution.size, modules.value(text(contribution.module_id))});
    std::ranges::sort(owners, {}, &Owner::begin);
    struct Name {
        std::uint32_t rva;
        std::string_view raw;
        std::optional<QString> readable;
    };
    std::vector<Name> names;
    for (const auto& symbol : revision.symbols())
        if (symbol.rva)
            names.push_back({symbol.extent_start().value, symbol.name, {}});
    std::ranges::sort(names, {}, &Name::rva);
    constexpr std::uint64_t shown_bytes = 16;
    const auto describe = [&](QJsonArray ranges) {
        std::vector<ProjectOverviewRanges::Description> descriptions;
        descriptions.reserve(static_cast<std::size_t>(ranges.size()));
        for (const auto& row : std::as_const(ranges)) {
            detail::task_checkpoint(&control);
            const auto range = row.toObject();
            const auto begin = static_cast<std::uint32_t>(range["rva"].toInteger());
            const auto size = static_cast<std::uint64_t>(range["size"].toInteger());
            auto& description = descriptions.emplace_back();
            const auto owner = std::ranges::upper_bound(owners, begin, {}, &Owner::begin);
            if (owner != owners.begin() && std::prev(owner)->end > begin) {
                description.module = std::prev(owner)->module;
                const auto name = std::ranges::upper_bound(names, begin, {}, &Name::rva);
                if (name != names.begin() && std::prev(name)->rva >= std::prev(owner)->begin) {
                    auto& entry = *std::prev(name);
                    if (!entry.readable) entry.readable = readable_symbol_name(text(entry.raw));
                    description.symbol = *entry.readable;
                }
            }
            const auto count = static_cast<std::size_t>(std::min(shown_bytes, size));
            if (const auto offset = image.file_offset(Rva{begin}, count)) {
                constexpr char16_t hex[] = u"0123456789ABCDEF";
                QString shown;
                shown.reserve(static_cast<qsizetype>(3 * count + 2));
                for (const auto byte : image.bytes().subspan(*offset, count)) {
                    if (!shown.isEmpty()) shown += u' ';
                    const auto value = std::to_integer<unsigned>(byte);
                    shown += hex[value >> 4];
                    shown += hex[value & 15];
                }
                if (size > count) shown += QStringLiteral(" \u2026");
                description.first_bytes = std::move(shown);
            }
        }
        return ProjectOverviewRanges(std::move(ranges), std::move(descriptions));
    };
    frame.overview = describe(std::move(overview));
    frame.effective_overview = describe(std::move(effective));
}
// Saved results can be of the folder without an object that is missing now. They would drop its last comparison.
bool expected_objects_present(const diff::ImageModeOptions& options, const NativeTaskControl& control)
{
    return !options.rebuilt_root || std::ranges::all_of(options.expected_objects, [&](const auto& path) {
        diffzilla::detail::task_checkpoint(&control);
        std::error_code error;
        return std::filesystem::exists(*options.rebuilt_root / native_path(text(path)), error);
    });
}
// The symbols the run's own rows define, some of them only as one of several candidates.
QSet<QString> defined_symbols(const ProjectSymbolRows& rows, qsizetype count, const NativeTaskControl& control)
{
    QSet<QString> defined;
    for (qsizetype n = 0; n < count; ++n) {
        diffzilla::detail::task_checkpoint(&control);
        if (const auto id = rows.value(n, QLatin1StringView("symbol_id")).toString(); !id.isEmpty()) defined.insert(id);
        for (const auto* key : {"candidates", "definition_candidates"})
            for (const auto& candidate : rows.value(n, QLatin1StringView(key)).toArray()) defined.insert(candidate.toString());
    }
    return defined;
}
ModuleOrigin origin_of(const QString& name) { return parse_module_origin(utf8(name)).value_or(ModuleOrigin::Object); }
// Puts the last scores of objects that are missing or unreadable into the totals of a run that could not read them.
// `rows` are the frame's rows of those objects.
void add_retained_totals(ImageDiffFrame& frame, QJsonObject& workspace, const std::vector<qsizetype>& rows,
                         const QHash<QPair<QString, QString>, QJsonObject>& inputs, const QSet<QString>& defined)
{
    auto summary = frame.document["summary"].toObject();
    auto missing = summary["not_in_any_object"].toObject();
    const bool complete = missing["complete"].toBool();
    // How the run counted each of its symbols that no object defines. It lists those of ordinary objects.
    QHash<QString, QJsonObject> listed;
    for (const auto& value : missing["symbols"].toArray())
        listed.insert(value.toObject()["symbol_id"].toString(), value.toObject());
    QHash<QString, qsizetype> chosen;
    QHash<QString, const ProjectSymbol*> originals;
    const auto rank = [&](const QJsonObject& row) {
        return std::pair{inputs.value({row["input"].toString(), row["member_identity"].toString()})["module_id"] == row["module_id"],
                         row["strict_percent"].toDouble(-1)};
    };
    for (const auto n : rows)
        if (const auto row = frame.symbols.at(n).toObject(); !row["symbol_id"].toString().isEmpty()) {
            const auto id = row["symbol_id"].toString();
            originals.insert(id, nullptr);
            if (const auto at = chosen.find(id); at == chosen.end()) chosen.insert(id, n);
            else if (rank(row) > rank(frame.symbols.at(*at).toObject())) *at = n;
        }
    std::unordered_map<std::string_view, const Contribution*> contributions;
    std::unordered_map<std::string_view, ModuleOrigin> modules;
    for (const auto& module : frame.capture.revision.modules()) modules.emplace(module.id, module.origin);
    for (const auto& contribution : frame.capture.revision.contributions()) contributions.emplace(contribution.id, &contribution);
    for (const auto& symbol : frame.capture.revision.symbols())
        if (const auto at = originals.find(text(symbol.id)); at != originals.end()) *at = &symbol;
    std::vector<diff::RetainedRow> retained;
    auto no_pair = workspace["no_pair"].toObject();
    auto no_pair_rows = no_pair["rows"].toArray();
    auto states = workspace["state_counts"].toObject();
    auto without_numbered = workspace["without_numbered"].toInteger();
    qint64 functions = 0, data = 0, bytes = 0;
    for (const auto n : rows) {
        const auto row = frame.symbols.at(n).toObject();
        auto& entry = retained.emplace_back();
        entry.row = nlohmann::json::parse(QJsonDocument(row).toJson(QJsonDocument::Compact).toStdString());
        entry.origin = origin_of(inputs.value({row["input"].toString(), row["member_identity"].toString()})["origin"].toString());
        const auto shown = row["display_state"].toString();
        states[shown] = states[shown].toInteger() + 1;
        without_numbered += shown != "numbered";
        if (row["state"] == "unpaired" && !row["own"].toBool() && entry.origin == ModuleOrigin::Object) no_pair_rows.append(n);
        const auto id = row["symbol_id"].toString();
        entry.counted = id.isEmpty() || (chosen.value(id, -1) == n && !defined.contains(id));
        const auto* original = originals.value(id);
        if (!entry.counted || !original) continue;
        diff::RetainedRow::Absent absent{ModuleOrigin::Object, original->kind == SymbolKind::Function,
                                         static_cast<std::uint64_t>(row["target_bytes"].toInteger())};
        if (const auto at = listed.constFind(id); at != listed.cend()) {
            absent.bytes = static_cast<std::uint64_t>((*at)["size"].toInteger());
            ++(absent.code ? functions : data);
            bytes += (*at)["size"].toInteger();
            entry.absent = absent;
            listed.erase(at);
            continue;
        }
        const auto owner = contributions.find(original->contribution_id);
        if (owner != contributions.end())
            if (const auto module = modules.find(owner->second->module_id); module != modules.end()) absent.origin = module->second;
        // An ordinary symbol the complete list leaves out was not counted: it is a second name for something else.
        if (absent.origin != ModuleOrigin::Object || (!complete && (owner != contributions.end() || original->size))) entry.absent = absent;
    }
    // Only the totals are needed there, not the lists.
    auto totals = summary;
    for (const auto* key : {"no_pair", "not_in_any_object"}) {
        auto part = totals[key].toObject();
        part.remove("rows");
        part.remove("symbols");
        part.remove("ranges");
        totals[key] = part;
    }
    auto native = nlohmann::json::parse(QJsonDocument(totals).toJson(QJsonDocument::Compact).toStdString());
    diff::add_retained_rows(native, retained);
    const auto text_form = native.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    totals = QJsonDocument::fromJson(QByteArray::fromRawData(text_form.data(), static_cast<qsizetype>(text_form.size()))).object();
    auto unpaired = totals["no_pair"].toObject();
    unpaired["rows"] = no_pair_rows;
    unpaired["count"] = no_pair_rows.size();
    unpaired["ordinary_count"] = no_pair_rows.size() - totals["no_pair_comdats"].toInteger();
    totals["no_pair"] = unpaired;
    no_pair["rows"] = no_pair_rows;
    no_pair["count"] = no_pair_rows.size();
    workspace["no_pair"] = no_pair;
    if (functions || data) {
        QJsonArray left;
        for (const auto& value : missing["symbols"].toArray())
            if (listed.contains(value.toObject()["symbol_id"].toString())) left.append(value);
        missing["symbols"] = left;
        missing["count"] = left.size();
        missing["functions"] = missing["functions"].toInteger() - functions;
        missing["data"] = missing["data"].toInteger() - data;
        missing["bytes"] = std::max<qint64>(0, missing["bytes"].toInteger() - bytes);
        // The merged ranges still cover the symbols taken out.
        missing["ranges_complete"] = false;
        auto list = workspace["not_in_any_object"].toObject();
        list["rows"] = left;
        list["count"] = left.size();
        list["ranges_complete"] = false;
        workspace["not_in_any_object"] = list;
    }
    totals["not_in_any_object"] = missing;
    workspace["state_counts"] = states;
    workspace["without_numbered"] = without_numbered;
    frame.document["summary"] = totals;
}
void complete_run_frame(ImageDiffFrame& frame, const diff::ImageModeReport& report, const NativeTaskControl& control,
                        const ImageDiffFrame* previous = nullptr, std::string_view relabel_base = {},
                        const std::shared_ptr<ProjectRunTimes>& times = {}, bool use_previous_document = false)
{
    diffzilla::detail::task_checkpoint(&control);
    ProjectRunTimer stage(times, "frame parse");
    frame.set_aside.clear();
    if (use_previous_document) {
        frame.document = previous->document;
        frame.set_aside = previous->set_aside;
    }
    else {
        QJsonParseError error;
        const auto bytes = report.json_bytes();
        const auto document = QJsonDocument::fromJson(
            QByteArray::fromRawData(bytes.data(), static_cast<qsizetype>(bytes.size())), &error);
        if (error.error != QJsonParseError::NoError || !document.isObject())
            throw ValidationError(internal_error("Could not read the image comparison report"));
        frame.document = document.object();
    }
    if (!relabel_base.empty()) {
        auto project = frame.document["project"].toObject();
        // A decision for a mask without a stable target can use the file digest as evidence.
        if (project["mapping_digest"] != text(relabel_base) ||
            !frame.document.value("unused_decision_history").toArray().isEmpty())
            throw ValidationError(internal_error("Saved mapping needs a new comparison report"));
        project["mapping_digest"] = text(frame.capture.revision.mapping_digest());
        frame.document["project"] = project;
    }
    frame.settings_problems = report.settings_problems;
    frame.report_findings = report.findings;
    frame.label_sites = report.label_sites;
    if (frame.label_sites) frame.report_text = std::make_shared<const std::string>(report.text);
    // The window reads the report's fields by name, so it reads only the version it knows.
    if (frame.document["schema"] != QLatin1String("diffzilla.image-report")
        || frame.document["schema_version"].toInteger(-1) != diff::image_mode_report_version)
        throw ValidationError("This report is from a different version of diffzilla. Press Refresh to compare again.");
    if (times) times->sample("frame parsed", &frame, previous, 0, report.json.capacity());
    stage.stop();
    ProjectRunTimer projection(times, "frame projection");
    frame.symbols = use_previous_document ? previous->symbols : ProjectSymbolRows(frame.document, control);
    auto pending = frame.document.value("writing_inputs").toArray();
    if (previous && !use_previous_document && previous->selection_scope == frame.selection_scope) {
        // An object that cannot be read now shows its last comparison too, as one that is missing does.
        QHash<QString, QString> unreadable;
        for (const auto& value : frame.document.value("rejected_inputs").toArray())
            if (const auto row = value.toObject(); !row["member_identity"].isString())
                unreadable.insert(row["path"].toString(), row["error"].toString());
        QSet<QString> compared;
        for (const auto& value : previous->document["inputs"].toArray())
            compared.insert(value.toObject()["path"].toString());
        for (auto at = unreadable.cbegin(); at != unreadable.cend(); ++at)
            if (compared.contains(at.key()) && frame.options.expected_objects.contains(utf8(at.key())))
                pending.append(QJsonObject{{"path", at.key()}, {"locked", false}, {"unreadable", true},
                    {"writing_problem", at.key() + " could not be read: " + at.value()}});
        if (!pending.isEmpty()) {
            frame.document["writing_inputs"] = pending;
            if (!frame.options.focus_object)
                frame.complete_document = previous->complete_document ? previous->complete_document : std::optional(previous->document);
        }
    }
    if (!pending.isEmpty()) {
        auto inputs = frame.document["inputs"].toArray();
        auto workspace = frame.document["workspace"].toObject();
        auto objects = workspace["objects"].toObject();
        auto object_rows = objects["rows"].toArray();
        const auto add_input = [&](const QJsonObject& input) {
            object_rows.append(inputs.size());
            inputs.append(input);
        };
        QHash<QString, QJsonObject> reasons;
        for (const auto& value : std::as_const(pending)) {
            const auto item = value.toObject();
            reasons.insert(item["path"].toString(), item);
        }
        const auto mark = [](QJsonObject& facts, const QJsonObject& reason) {
            facts["scores_out_of_date"] = true;
            facts["writing_problem"] = reason["writing_problem"];
            for (const auto* kind : {"missing", "unreadable"}) {
                if (reason[kind].toBool()) facts[kind] = true;
                else facts.remove(kind);
            }
        };
        // A comparison of one object shows the earlier results of that object only.
        const auto shows_earlier = [&](const QString& path) {
            return reasons.contains(path) && (!frame.options.focus_object || text(frame.options.focus_object->first) == path);
        };
        QSet<QString> retained;
        std::vector<qsizetype> retained_rows;
        QHash<QPair<QString, QString>, QJsonObject> retained_inputs;
        QSet<QString> defined;
        if (previous && previous->selection_scope == frame.selection_scope) {
            // The run lists the symbols of an object it could not read as not in any object. Their last rows
            // replace those rows.
            QHash<QString, qsizetype> absent;
            for (qsizetype n = frame.symbols.native_count(); n < frame.symbols.size(); ++n)
                if (const auto row = frame.symbols.at(n).toObject();
                    !row["input"].isString() && !row["symbol_id"].toString().isEmpty())
                    absent.insert(row["symbol_id"].toString(), n);
            QSet<QString> defined_before;
            if (!frame.options.focus_object) {
                defined = defined_symbols(frame.symbols, frame.symbols.native_count(), control);
                for (qsizetype n = 0; n < previous->symbols.size(); ++n)
                    if (!reasons.contains(previous->symbols.value(n, QLatin1StringView("input")).toString()))
                        defined_before.insert(previous->symbols.value(n, QLatin1StringView("symbol_id")).toString());
            }
            QHash<QString, const ProjectSymbol*> mapped;
            for (const auto& symbol : frame.capture.revision.symbols())
                mapped.insert(text(symbol.id), &symbol);
            QSet<QString> shown;
            QHash<qsizetype, qsizetype> row_indices;
            const std::array groups{"code", "data", "no_pair", "not_in_original"};
            // The list of each earlier row, to put it back there if it is set aside.
            QHash<qsizetype, QString> group_of;
            for (const auto& value : previous->document["inputs"].toArray())
                if (const auto input = value.toObject(); shows_earlier(input["path"].toString())) {
                    const auto lists = input["figures"].toObject()["workspace"].toObject();
                    for (const auto* group : groups)
                        for (const auto& index : lists[group].toObject()["rows"].toArray())
                            group_of.insert(index.toInteger(), group);
                }
            // Rows set aside before come back once the mapping has their symbol again.
            QHash<QPair<QString, QString>, QHash<QString, std::vector<qsizetype>>> restored;
            const auto earlier_rows = previous->symbols.size();
            for (qsizetype n = 0; n < earlier_rows + std::ssize(previous->set_aside); ++n) {
                diffzilla::detail::task_checkpoint(&control);
                const auto* aside = n < earlier_rows ? nullptr : &previous->set_aside[static_cast<std::size_t>(n - earlier_rows)];
                auto row = aside ? aside->row : previous->symbols.at(n).toObject();
                const auto path = row["input"].toString();
                if (!shows_earlier(path)) continue;
                const auto group = aside ? aside->group : group_of.value(n);
                mark(row, reasons.value(path));
                const auto symbol = row["symbol_id"].toString();
                if (!symbol.isEmpty()) {
                    // The mapping no longer has the symbol, or another object defines it now.
                    const auto original = mapped.constFind(symbol);
                    const bool twice = aside ? aside->defined_twice : defined_before.contains(symbol);
                    if (original == mapped.cend() || (defined.contains(symbol) && !twice)) {
                        frame.set_aside.push_back({row, group, twice});
                        continue;
                    }
                    row["original_name"] = text((*original)->name);
                    if ((*original)->rva) row["original_rva"] = static_cast<qint64>((*original)->rva->value);
                }
                if (aside && !group.isEmpty())
                    restored[{path, row["member_identity"].toString()}][group].push_back(n);
                if (const auto at = symbol.isEmpty() ? absent.end() : absent.find(symbol); at != absent.end()) {
                    row_indices.insert(n, *at);
                    retained_rows.push_back(*at);
                    frame.symbols.replace_extra(*at, row);
                    absent.erase(at);
                    shown.insert(symbol);
                    continue;
                }
                row_indices.insert(n, frame.symbols.size());
                retained_rows.push_back(frame.symbols.size());
                frame.symbols.append(row);
            }
            if (!shown.isEmpty()) {
                auto states = workspace["state_counts"].toObject();
                states["not-built"] = std::max<qint64>(0, states["not-built"].toInteger() - shown.size());
                workspace["state_counts"] = states;
                auto totals = frame.document["summary"].toObject();
                totals["not_built"] = std::max<qint64>(0, totals["not_built"].toInteger() - shown.size());
                frame.document["summary"] = totals;
            }
            QSet<QString> modules;
            for (const auto& value : previous->document["inputs"].toArray()) {
                auto input = value.toObject();
                const auto path = input["path"].toString();
                if (!shows_earlier(path)) continue;
                retained.insert(path);
                mark(input, reasons.value(path));
                auto figures = input["figures"].toObject();
                auto lists = figures["workspace"].toObject();
                const auto back = restored.value({path, input["member_identity"].toString()});
                for (const auto* group : groups) {
                    auto section = lists[group].toObject();
                    QJsonArray indices;
                    for (const auto& index : section["rows"].toArray())
                        if (const auto at = row_indices.constFind(index.toInteger()); at != row_indices.cend())
                            indices.append(*at);
                    for (const auto index : back.value(group))
                        if (const auto at = row_indices.constFind(index); at != row_indices.cend())
                            indices.append(*at);
                    section["rows"] = indices;
                    lists[group] = section;
                }
                figures["workspace"] = lists;
                input["figures"] = figures;
                retained_inputs.insert({path, input["member_identity"].toString()}, input);
                modules.insert(input["module_id"].toString());
                add_input(input);
            }
            if (const auto fixed = workspace["fixed_modules"].toArray(); !fixed.isEmpty()) {
                QJsonArray left;
                for (const auto& value : fixed)
                    if (!modules.contains(value.toObject()["module_id"].toString())) left.append(value);
                workspace["fixed_modules"] = left;
            }
        }
        for (auto at = reasons.cbegin(); at != reasons.cend(); ++at)
            if (!retained.contains(at.key())) {
                QJsonObject input{{"path", at.key()}, {"display_path", at.key()}, {"origin", "object"}};
                mark(input, at.value());
                add_input(input);
            }
        frame.document["inputs"] = inputs;
        const bool being_written = std::ranges::any_of(pending, [](const auto& value) { return input_being_written(value.toObject()); });
        if (!frame.options.focus_object && !retained.isEmpty() && !being_written)
            add_retained_totals(frame, workspace, retained_rows, retained_inputs, defined);
        else if (previous && !frame.options.focus_object && !retained.isEmpty() && previous->document["summary"].isObject()) {
            // A run that finds objects still being written has no project totals. Show the last ones until it has.
            const auto run = frame.document["summary"].toObject();
            auto totals = previous->document["summary"].toObject();
            for (const auto* key : {"inputs", "unreadable", "rejected_inputs", "complete"})
                if (run.contains(key)) totals[key] = run[key];
            frame.document["summary"] = totals;
        }
        auto totals = frame.document["summary"].toObject();
        totals["missing_inputs"] = std::ranges::count_if(pending, [](const auto& value) { return value.toObject()["missing"].toBool(); });
        frame.document["summary"] = totals;
        objects["rows"] = object_rows;
        objects["count"] = object_rows.size();
        workspace["objects"] = objects;
        auto all_symbols = workspace["all_symbols"].toObject();
        all_symbols["count"] = frame.symbols.size();
        workspace["all_symbols"] = all_symbols;
        frame.document["workspace"] = workspace;
    }
    projection.stop();
    ProjectRunTimer indexes(times, "frame indexes");
    frame.inventory = report.inventory;
    frame.object_rows.clear();
    frame.object_search.clear();
    frame.details = report.details;
    frame.inputs = report.inputs;
    frame.inputs_reused = report.inputs_reused;
    frame.comparisons_reused = report.comparisons_reused;
    frame.comparisons_computed = report.comparisons_computed;
    frame.normalizations_reused = report.normalizations_reused;
    frame.normalizations_computed = report.normalizations_computed;
    frame.object_results = report.object_results;
    frame.objects_reused = report.objects_reused;
    frame.objects_loaded = report.objects_loaded;
    frame.objects_computed = report.objects_computed;
    frame.retained_object_result_bytes = report.retained_object_result_bytes;
    if (!frame.from_disk) {
        frame.report_json_sha256 = frame.details.report_sha256();
        // Spooling seals the bytes before the native captures bind them.
        if (frame.report_json_sha256.empty() || (!report.spooled_json && frame.report_json_sha256 != sha256(report.json)))
            throw ValidationError(internal_error("Image detail manifest binding disagrees with the report"));
    }
    frame.report_document_reused = use_previous_document;
    if (use_previous_document) {
        frame.object_rows = previous->object_rows;
        frame.object_search = previous->object_search;
    } else {
        for (qsizetype n = 0; n < frame.symbols.size(); ++n) {
            const auto path = frame.symbols.value(n, QLatin1StringView("input")).toString();
            const auto member = frame.symbols.value(n, QLatin1StringView("member_identity")).toString();
            frame.object_rows[{path, member}].push_back(n);
            frame.object_search[path + QChar(0) + member] +=
                " " + frame.symbols.value(n, QLatin1StringView("name")).toString() +
                " " + frame.symbols.value(n, QLatin1StringView("original_name")).toString();
        }
        for(const auto& value:frame.document["inputs"].toArray()){
            const auto input=value.toObject();
            auto& indices=frame.object_rows[{input["path"].toString(),input["member_identity"].toString()}];indices.clear();
            const auto groups=input["figures"].toObject()["workspace"].toObject();
            for(const auto* group:{"code","data","no_pair","not_in_original"})for(const auto& index:groups[group].toObject()["rows"].toArray())indices.push_back(index.toInteger());
        }
    }
    const auto summary = frame.document["summary"].toObject();
    frame.below_full = summary["below_full"].toInteger();
    frame.no_pair_comdats = summary["no_pair_comdats"].toInteger();
    if (const QJsonValue data = summary["data"].toObject()["strict_percent"]; data.isDouble())
        frame.data_percent = data.toDouble();
    // The report settles each differing stretch by the rows over it, so the strip shows what the rows say.
    indexes.stop();
    const ProjectRunTimer ranges(times, "frame ranges");
    if (use_previous_document) {
        frame.overview = previous->overview;
        frame.effective_overview = previous->effective_overview;
    } else {
        describe_ranges(frame, control);
    }
    diffzilla::detail::task_checkpoint(&control);
    if (times) times->sample("frame built", &frame, previous, 0, report.json.capacity());
}
bool label_proofs_current(const diff::ImageRevisionChanges& changes, const PeImage& image,
                          const diff::ImageReportLabelSites& sites, const NativeTaskControl& control)
{
    const auto& before = changes.before();
    const auto& after = changes.after();
    if (after.required_features().contains("ordinary-data-view")) {
        // A metadata check covers the same module facts as the image-backed proof. A stale claim takes the full path.
        (void)detail::ordinary_data_views(before, nullptr, &control);
        (void)detail::ordinary_data_views(after, nullptr, &control);
    }
    if (!after.required_features().contains("replicated-definitions") || sites.replica_policies_label_independent) return true;
    const auto records = replicated_definitions(after, {}, &control);
    const auto renamed = [&](const auto& member) {
        return std::ranges::find(changes.module_label_changes(), member.module) != changes.module_label_changes().end();
    };
    if (std::ranges::none_of(records.copies, renamed) && std::ranges::none_of(records.roles, renamed)) return true;

    const auto old = diff::project_replica_routes(before, image, &control);
    if (!old) return false;
    const auto next = diff::project_replica_routes(after, image, &control);
    // Kept-copy choices are derived from these rules and the same compiler inputs.
    return next && old->rules == next->rules && old->home_storage == next->home_storage &&
        old->summary.groups == next->summary.groups && old->summary.stale == next->summary.stale;
}
bool relabel_frame(ImageDiffFrame& frame, diff::ImageModeReport& report, const diff::ImageRevisionChanges& changes,
                   const NativeTaskControl& control)
{
    QHash<QString, QString> renamed;
    QHash<QString, QString> units;
    for (const auto& module : changes.after().modules())
        if (std::ranges::find(changes.module_label_changes(), module.id) != changes.module_label_changes().end())
            renamed.insert(text(module.id), text(module.name));
    for (const auto& unit : changes.after().comparison_units())
        units.insert(text(unit.id), text(unit.name));
    const auto patch = [&](QJsonArray rows, const char* field) {
        for (qsizetype n = 0; n < rows.size(); ++n) {
            auto row = rows.at(n).toObject();
            if (const auto label = renamed.constFind(row["module_id"].toString()); label != renamed.cend()) {
                row[field] = *label;
                rows.replace(n, row);
            }
        }
        return rows;
    };
    for (const auto& [key, field] : {std::pair{"inputs", "module_name"}, {"not_built", "module"}, {"not_compared", "module"}})
        frame.document[key] = patch(frame.document[key].toArray(), field);
    auto workspace = frame.document["workspace"].toObject();
    workspace["fixed_modules"] = patch(workspace["fixed_modules"].toArray(), "name");
    frame.document["workspace"] = workspace;

    auto symbols = frame.document["symbols"].toArray();
    bool symbols_changed = false;
    auto sites = std::make_shared<diff::ImageReportLabelSites>(*frame.label_sites);
    for (const auto& site : sites->replicas) {
        detail::task_checkpoint(&control);
        const auto id = text(site.unit);
        const auto name = renamed.constFind(id);
        if (name == renamed.cend() || (!site.omitted && units.value(id, id) != id)) continue;
        const auto index = static_cast<qsizetype>(site.row);
        if (index < 0 || index >= symbols.size()) return false;
        const auto note = text(diff::replica_label(site.group, utf8(*name), site.omitted));
        const auto patch_note = [&](QJsonObject row) {
            auto annotations = row["annotations"].toArray();
            annotations.replace(static_cast<qsizetype>(site.annotation), note);
            row["annotations"] = annotations;
            if (site.omitted) row["reason"] = note;
            return row;
        };
        if (site.annotation >= static_cast<std::size_t>(symbols.at(index).toObject()["annotations"].toArray().size())) return false;
        symbols.replace(index, patch_note(symbols.at(index).toObject()));
        symbols_changed = true;
    }
    if (symbols_changed) {
        frame.document["symbols"] = symbols;
        frame.symbols.rebind_native(std::move(symbols));
    }

    std::size_t consumed = 0;
    const auto& old_text = *frame.report_text;
    for (auto& site : sites->text) {
        detail::task_checkpoint(&control);
        if (site.offset < consumed || site.offset > old_text.size() || site.size > old_text.size() - site.offset)
            return false;
        report.text.append(old_text, consumed, site.offset - consumed);
        consumed = site.offset + site.size;
        const auto next = report.text.size();
        if (const auto name = renamed.constFind(text(site.module)); name != renamed.cend()) {
            const auto label = utf8(*name);
            report.text += label;
            site.size = label.size();
        } else report.text.append(old_text, site.offset, site.size);
        site.offset = next;
    }
    report.text.append(old_text, consumed);
    struct RelabelledJson {
        QByteArray data;
        std::string_view bytes;
    };
    auto encoded = std::make_shared<RelabelledJson>();
    encoded->data = QJsonDocument(frame.document).toJson(QJsonDocument::Compact);
    encoded->bytes = {encoded->data.constData(), static_cast<std::size_t>(encoded->data.size())};
    report.spooled_json = spool_project_report(static_cast<std::size_t>(frame.symbols.size()),
        [&](const diff::ImageReportJsonSink& sink) { sink(encoded->bytes); });
    if (!report.spooled_json)
        report.spooled_json = {encoded, &encoded->bytes};
    encoded.reset();
    frame.report_document_reused = false;
    frame.report_json_sha256 = sha256(report.json_bytes());
    report.label_sites = sites;
    frame.label_sites = std::move(sites);
    frame.report_text = std::make_shared<const std::string>(report.text);
    if (frame.details.enabled())
        frame.details = diff::ImageCaptureBuilder::rebind(frame.details, report.json_bytes(), 576 * 1024 * 1024, &control);
    frame.inputs = frame.inputs.rebind_labels(changes.after());
    report.inputs = frame.inputs;
    report.inventory = frame.inventory;
    const auto summary = frame.document["summary"].toObject();
    report.findings = frame.report_findings;
    report.not_built = static_cast<std::size_t>(summary["not_built"].toInteger());
    report.ownership_disagreements = static_cast<std::size_t>(summary["ownership_disagreements"].toInteger());
    describe_ranges(frame, control);
    frame.scores_generation = frame.capture.generation;
    frame.native_report.reset();
    frame.objects_reused = frame.objects_computed = frame.objects_loaded = 0;
    frame.focus_dependencies = {};
    frame.inputs_reused = true;
    frame.from_disk = false;
    frame.comparisons_computed = frame.comparisons_reused = 0;
    frame.normalizations_computed = frame.normalizations_reused = 0;
    return true;
}
std::size_t input_cache_cost(const diff::ImageInputUpdate& input)
{
    constexpr std::size_t limit = 128 * 1024 * 1024;
    std::size_t used = 4096;
    for (const auto n : {input.json.size(), input.details.retained_bytes(), input.dependencies.retained_bytes()}) {
        if (n > limit - used)
            return limit + 1;
        used += n;
    }
    return used;
}
void retain_run_input(ImageRunSlot& slot, std::shared_ptr<const diff::ImageInputUpdate> input)
{
    if (!slot.source_admitted || input->object_result_reused || !input->problem.empty() ||
        !input->dependencies.known() || !input->details.enabled())
        return;
    // The full-project run already retains completed rows. Progress only
    // needs a small separate budget for interactive partial replays.
    const std::size_t limit = (slot.options.object_result_bytes ? 8 : 128) * 1024 * 1024;
    const auto cost = input_cache_cost(*input);
    const auto old = slot.cached.find(input->input_index);
    const auto old_cost = old == slot.cached.end() ? 0 : input_cache_cost(*old->second);
    if (cost > limit - (slot.cache_bytes - old_cost))
        return;
    slot.cached.insert_or_assign(input->input_index, std::move(input));
    slot.cache_bytes = slot.cache_bytes - old_cost + cost;
}
void retain_run_report(ImageRunSlot& slot, diff::ImageModeReport&& report)
{
    // Share the input-replay retention budget. Source backing and raw input
    // snapshots have independent admission; neither is made free by this handle.
    if (!slot.source_admitted || !report.dependencies.known())
        return;
    constexpr std::size_t limit = 128 * 1024 * 1024;
    std::size_t used = 4096;
    for (const auto bytes : {std::max(report.json.capacity(), report.json_bytes().size()), report.text.capacity(), report.details.retained_bytes(),
                             report.dependencies.retained_bytes()}) {
        if (bytes > limit - used)
            return;
        used += bytes;
    }
    if (used > limit - slot.cache_bytes)
        return;
    slot.native_report = std::make_shared<const diff::ImageModeReport>(std::move(report));
}
QString run_policy(const ImageDiffFrame& frame, const diff::ImageModeOptions& options)
{
    // Inherited defaults follow the mapping revision without changing the comparison scope.
    const auto prefs = options.preferences.value_or(DiffPreferences{});
    const QJsonObject values{{"source", static_cast<int>(frame.capture.source)},
                             {"project", text(frame.capture.revision.id())},
                             {"image", text(frame.capture.revision.image().sha256)},
                             {"toolchain", text(frame.capture.revision.toolchain())},
                             {"override", options.preferences.has_value()},
                             {"locate", options.locate},
                             {"name_proposals", options.capture_name_proposals},
                             {"create_module", options.capture_create_module},
                             {"discover_types", options.discover_type_servers},
                             {"masks_override", options.masks.has_value()},
                             {"masks", options.masks.value_or(true)},
                             {"name", prefs.name},
                             {"address", prefs.mapped_address},
                             {"value", prefs.data_value},
                             {"addend", prefs.addend},
                             {"storage", prefs.storage},
                             {"type", prefs.type},
                             {"extern", prefs.relax_externals},
                             {"padding", text(prefs.padding)}};
    return frame.selection_scope + "|" + QString::fromUtf8(QJsonDocument(values).toJson(QJsonDocument::Compact));
}
}
void ProjectPage::remember_pending_writes(std::shared_ptr<const ImageDiffFrame> basis, const QStringList& paths)
{
    decltype(writer_stamps_) pending;
    for (const auto& path : paths) {
        const auto key = utf8(path);
        if (const auto at = writer_stamps_.find(key); at != writer_stamps_.end())
            pending.emplace(key, at->second);
        else {
            const auto file = basis->options.rebuilt_object ? *basis->options.rebuilt_object
                : *basis->options.rebuilt_root / native_path(path);
            pending.emplace(key, diff::image_object_stamp(file, key));
        }
    }
    if (writer_stamps_.empty())
        writer_delay_ = std::chrono::seconds(2);
    writer_frame_ = pending.empty() ? nullptr : std::move(basis);
    writer_stamps_ = std::move(pending);
    if (writer_stamps_.empty())
        writer_timer_->stop();
    else
        arm_writer_retry();
}

void ProjectPage::retry_pending_writes()
{
    if (writer_stamps_.empty())
        return;
    if (affected_only_ && !full_refresh_pending_) {
        if (!may_read() || !held_.isEmpty() || run_in_flight()) {
            arm_writer_retry();
            return;
        }
        writer_stamps_.clear();
        writer_frame_.reset();
        schedule();
        return;
    }
    const auto reviewing = [this] {
        return review_loading_ || review_dialog_ || (bridge_scope_ && bridge_scope_->valid()) ||
            QApplication::activeModalWidget();
    };
    if (!may_read() || !held_.isEmpty() || pending_ || run_in_flight() || reviewing() ||
        (writer_runner_ && writer_runner_->active())) {
        arm_writer_retry();
        return;
    }
    const auto basis = writer_frame_;
    if (basis->capture.generation != session_.info().generation || basis->capture.epoch != session_.revision_epoch()) {
        arm_writer_retry();
        return;
    }
    if (!writer_runner_)
        writer_runner_ = std::make_unique<LatestTaskRunner>("object-writer-retry", QThread::LowPriority);
    const auto previous = frame_;
    const auto retained = runs_->inputs;
    const auto request = request_, epoch = input_epoch_;
    auto stamps = std::make_shared<decltype(writer_stamps_)>(writer_stamps_);
    auto result = std::make_shared<std::shared_ptr<ImageDiffFrame>>();
    auto released = std::make_shared<std::set<std::filesystem::path>>();
    auto attempted = std::make_shared<bool>(false);
    writer_runner_->submit([basis, previous, retained, stamps, result, released, attempted, focused = &scores_->focused_](std::stop_token stop) {
        NativeTaskControl control;
        control.stop_token = stop;
        auto options = basis->options;
        options.previous_inputs = retained;
        options.reuse_inputs = false;
        options.retry_writing.clear();
        std::set<std::filesystem::path> blocked;
        for (auto& [key, stamp] : *stamps) {
            diffzilla::detail::task_checkpoint(&control);
            if (!focused->load()) return;
            const auto file = options.rebuilt_object ? *options.rebuilt_object
                : *options.rebuilt_root / native_path(text(key));
            const auto current = diff::image_object_stamp(file, key);
            if (current.valid && current == stamp) {
                options.retry_writing.emplace(key, current);
                blocked.insert(file.lexically_normal());
            }
            stamp = current;
        }
        if (!focused->load()) return;
        *attempted = true;
        if (options.retry_writing.empty()) return;
        auto wait = output_read_wait(control, *focused, [] {}, std::move(blocked), {}, true);
        wait.read_cleanly = [released](const auto& file) { released->insert(file.lexically_normal()); };
        const detail::ScopedOutputReadWait settle_at_open(wait);
        auto report = diff::image_mode_report(basis->capture.revision, *basis->capture.image, options, &control);
        auto updated = std::make_shared<ImageDiffFrame>(*basis);
        complete_run_frame(*updated, report, control, previous.get());
        updated->native_report = std::make_shared<const diff::ImageModeReport>(std::move(report));
        *result = std::move(updated);
    }, [this, basis, request, epoch, stamps, result, released, attempted, reviewing](std::exception_ptr, auto) {
        if (epoch != input_epoch_ || writer_frame_ != basis)
            return;
        if (*attempted && scores_->focused_.load()) {
            writer_stamps_ = std::move(*stamps);
            writer_delay_ = std::min(writer_delay_ * 2, std::chrono::seconds(30));
        }
        if (*result && request == request_ && may_read() && !reviewing() && !run_in_flight()) {
            for (const auto& file : *released)
                scores_->blocked_inputs_.erase(file);
            QStringList pending;
            for (const auto& item : (*result)->document["writing_inputs"].toArray())
                if (input_being_written(item.toObject()))
                    pending.push_back(item.toObject()["path"].toString());
            remember_pending_writes(*result, pending);
            inputs_changed_ = false;
            adopt_frame(std::move(*result), request);
        }
        arm_writer_retry();
    });
}

ImageRunSlot::~ImageRunSlot() = default;
class ProjectScores::FrameRelease {
public:
    FrameRelease() : thread_(QThread::create([this] { run(); }))
    {
        thread_->setObjectName("project-frame-release");
        thread_->start(QThread::LowestPriority);
    }
    ~FrameRelease()
    {
        {
            std::lock_guard lock(mutex_);
            stopping_ = true;
        }
        ready_.notify_one();
        thread_->wait();
    }
    void add(std::shared_ptr<const ImageDiffFrame> frame)
    {
        {
            std::lock_guard lock(mutex_);
            frames_.push_back(std::move(frame));
        }
        ready_.notify_one();
    }

private:
    void run()
    {
        std::unique_lock lock(mutex_);
        for (;;) {
            ready_.wait(lock, [this] { return stopping_ || !frames_.empty(); });
            if (frames_.empty())
                return;
            auto frames = std::exchange(frames_, {});
            lock.unlock();
            frames.clear();
            lock.lock();
        }
    }
    std::mutex mutex_;
    std::condition_variable ready_;
    std::vector<std::shared_ptr<const ImageDiffFrame>> frames_;
    bool stopping_ = false;
    std::unique_ptr<QThread> thread_;
};
void ProjectScores::release(std::shared_ptr<const ImageDiffFrame> frame)
{
    if (!frame || frame.use_count() > 1)
        return;
    if (!frame_release_)
        frame_release_ = std::make_unique<FrameRelease>();
    frame_release_->add(std::move(frame));
}
ProjectScores::ProjectScores()
{
    setObjectName("projectScores");
    focused_=QGuiApplication::applicationState()==Qt::ApplicationActive;
    connect(qGuiApp,&QGuiApplication::applicationStateChanged,this,[this](Qt::ApplicationState state){
        focused_=state==Qt::ApplicationActive;
        if(!focused_)return;
        if(deferred_capture_){auto capture=std::move(*deferred_capture_);deferred_capture_.reset();const auto outputs=std::exchange(deferred_outputs_,false);recompare(std::move(capture),outputs,std::move(deferred_basis_),std::exchange(deferred_input_,{}),std::exchange(deferred_by_hand_,false));}
        auto selections=std::move(deferred_selections_);deferred_selections_.clear();for(auto& [owner,start]:selections){(void)owner;start();}
    });
    output_reads().register_reader(this, [this] {
        return (!detached_runner_ || (!detached_runner_->active() && !detached_runner_->pending())) &&
            std::ranges::all_of(selections_, [](const auto& item) { return !item.second->active() && !item.second->pending(); });
    });
}
ProjectScores::~ProjectScores()
{
    selections_.clear(); detached_runner_.reset();
    output_reads().remove_reader(this);
}
void ProjectScores::reset()
{
    if (store_runner_) store_runner_->cancel();
    blocked_inputs_.clear();
    ++detached_request_;++selection_request_;deferred_capture_.reset();deferred_selections_.clear();deferred_outputs_=false;deferred_by_hand_=false;deferred_input_.clear();
    clear_focused_frames();
    focused_inventory_ = {};
    selections_.clear();detached_runner_.reset();published_.reset();driver_.clear();frames_.clear();drivers_.clear();deferred_basis_.reset();
}
std::shared_ptr<ProjectScores> ProjectContext::project_scores()
{
    if (!scores_) scores_ = std::make_shared<ProjectScores>();
    return scores_;
}
void ProjectScores::stop(ProjectPage& page, std::uint64_t input_epoch_, bool clear_normalization)
{
    auto& normalization_cache_ = page.normalization_cache_;
    auto& runs_ = page.runs_;
    if (!page.draining_ && clear_normalization) normalization_cache_->clear(input_epoch_);
    if (!runs_)
        return;
    for (const auto& slot : {runs_->current, runs_->background, runs_->active})
        if (slot)
            slot->stop.request_stop();
    runs_->current.reset();
    runs_->background.reset();
    runs_->active.reset();
}
void ProjectScores::enqueue(ProjectPage& page, std::shared_ptr<ImageDiffFrame> frame, diff::ImageModeOptions options,
                                  std::uint64_t request)
{
    if (store_runner_)
        store_runner_->cancel();
    auto& runs_ = page.runs_;
    if (frame->metadata_only || options.focus_object || (runs_->current && runs_->current->options.focus_object))
        stop(page, frame->input_epoch, false);
    driver_ = &page;
    frame->options = options;
    last_options_ = options;
    auto slot = std::make_shared<ImageRunSlot>();
    slot->preparing = std::move(frame);
    slot->options = std::move(options);
    slot->preparing->preferences = slot->options.preferences.value_or(slot->preparing->capture.revision.diff_configuration().preferences());
    slot->preparing->masks = slot->options.masks;
    slot->request = request;
    slot->input_epoch = slot->preparing->input_epoch;
    slot->configuration = slot->preparing->capture.revision.diff_configuration();
    slot->policy = run_policy(*slot->preparing, slot->options);
    const auto previous = runs_->current;
    if (previous && (!previous->source_admitted || previous->policy != slot->policy ||
                     previous->configuration != slot->configuration || previous->input_epoch != slot->input_epoch)) {
        page.stop_runs();
    } else if (previous) {
        if (!runs_->background || previous->finished) {
            if (runs_->background)
                runs_->background->stop.request_stop();
            runs_->background = previous;
            // Give the current run its first definition slice, then allow replay
            // before a second slice can finish the object.
            if (previous->finished)
                runs_->cadence = 0;
        } else
            previous->stop.request_stop();
    }
    runs_->current = std::move(slot);
    page.drive_runs();
}
void ProjectScores::store_after_publish(ImageRunSlot& slot)
{
    if ((!slot.store && !slot.labels_replayed) || !slot.report_to_store)
        return;
    if (!store_runner_)
        store_runner_ = std::make_unique<LatestTaskRunner>("project-score-store", QThread::LowestPriority);
    std::shared_ptr<diff::ImageResultStore> store(std::move(slot.store));
    store_runner_->submit([store = std::move(store), report = std::move(slot.report_to_store),
                           relabelled = slot.labels_replayed ? slot.complete : nullptr,
                           report_digest = slot.complete->report_json_sha256,
                           times = run_times_](std::stop_token stop) mutable {
        const ProjectRunTimer timer(times, "store report");
        NativeTaskControl control;
        const diffzilla::detail::InputPathMemo resolved_paths; // Each input path is resolved once in this step.
        control.stop_token = stop;
        diff::ImageStoreWork work;
        if (relabelled) {
            const auto& capture = relabelled->capture;
            {
                const ProjectRunTimer context_time(times, "store context");
                store = std::make_shared<diff::ImageResultStore>(capture.revision.root(),
                    diff::image_store_context(capture.revision, *capture.image, relabelled->options, project_score_tool_identity()));
            }
            {
                const ProjectRunTimer labels_time(times, "store label inputs");
                if (!store->prepare_label_inputs(*relabelled->store_label_basis, &control)) return;
            }
        }
        if (times) times->sample("store begin", relabelled.get(), nullptr, 0, report->json_bytes().size());
        store->finish(*report, true, &control, times ? &work : nullptr, report_digest);
        if (times) {
            for (const auto& [name, time] : {std::pair{"store scan", work.scan}, {"store previous manifest", work.previous_manifest},
                     {"store previous objects", work.previous_objects}, {"store serialize", work.serialize},
                     {"store hash", work.hash}, {"store check files", work.check_files}, {"store write", work.write},
                     {"store publish files", work.publish_files}, {"store manifest", work.manifest}, {"store prune", work.prune},
                     {"store history", work.history}, {"store record digests", work.sources}})
                times->add(name, time);
            times->add("store objects serialized", {}, work.objects_serialized);
            times->add("store objects reused", {}, work.objects_reused);
            times->add("store records unread", {}, work.entries_unchanged);
            const auto& fragments = store->fragment_work();
            times->add("store results written", {}, fragments.written);
            times->add("store results already saved", {}, fragments.already_saved);
            times->add("store results refused", {}, fragments.refused);
            times->add("store results bytes", {}, static_cast<std::size_t>(fragments.bytes));
        }
        report.reset();
        if (times) times->sample("store end");
    }, [](std::exception_ptr, auto) {});
}
void ProjectScores::drive(ProjectPage& page)
{
    auto& runner_ = page.runner_;
    auto& runs_ = page.runs_;
    auto& normalization_cache_ = page.normalization_cache_;
    auto& draining_ = page.draining_;
    auto& delivering_ = page.delivering_;
    auto& request_ = page.request_;
    auto& frame_ = page.frame_;
    auto& source_retention_bytes_ = page.source_retention_bytes_;
    auto& input_stamp_ = page.input_stamp_;
    if (draining_ || delivering_ || !page.may_continue() || runner_->active() || !runs_->current)
        return;
    const auto current = runs_->current, background = runs_->background;
    if (current->request != request_ && !current->source_admitted)
        return;
    enum class Job { Prepare, Step, Replay, ReportReplay };
    Job kind = Job::Step;
    std::shared_ptr<ImageRunSlot> slot;
    std::shared_ptr<const diff::ImageInputUpdate> replay;
    std::shared_ptr<const diff::ImageModeReport> report_replay;
    std::shared_ptr<const diff::ImageAnalysisContext> original_context;
    if (!current->finished && !current->prepared) {
        slot = current;
        kind = Job::Prepare;
    } else if (!current->captured && !current->finished)
        slot = current;
    else if (!current->finished && !current->report_replay_tried && current->source_admitted && current->context &&
             background && background->source_admitted && background->native_report) {
        current->report_replay_tried = true;
        slot = current;
        kind = Job::ReportReplay;
        report_replay = background->native_report;
    } else {
        const auto phase = runs_->cadence++ % 3;
        // The native run with completed object results can publish each object
        // itself. Replaying a second copy only advances the progress display.
        if (phase == 1 && (!current->object_result_basis || current->options.preferred_symbol) &&
            current->source_admitted && background && background->source_admitted &&
            background->context && current->context &&
            background->context->capture_sha256 == current->context->capture_sha256 &&
            background->context->settings_sha256 == current->context->settings_sha256) {
            for (const auto& [index, value] : background->cached)
                if (!current->known.contains(index) && current->replay_tried.insert(index).second) {
                    slot = current;
                    kind = Job::Replay;
                    replay = value;
                    original_context = background->context;
                    break;
                }
        }
        if (!slot && phase == 2 && background && !background->finished) {
            slot = background;
            kind = background->prepared ? Job::Step : Job::Prepare;
        }
        if (!slot && !current->finished)
            slot = current;
        if (!slot && background && !background->finished) {
            slot = background;
            kind = background->prepared ? Job::Step : Job::Prepare;
        }
    }
    if (!slot)
        return;
    if (kind == Job::Prepare) {
        slot->options.previous_inputs = runs_->inputs;
        slot->options.reuse_inputs = runs_->inputs.valid() && runs_->inputs_epoch == slot->input_epoch;
        slot->options.rebind_retained = slot->options.reuse_inputs && frame_ &&
            frame_->capture.epoch == slot->preparing->capture.epoch &&
            frame_->capture.generation != slot->preparing->capture.generation;
        slot->options.changed_only = runs_->inputs.valid() && !slot->options.reuse_inputs;
        if (slot->options.focus_object) {
            if (focused_inventory_.valid())
                slot->options.previous_inputs = focused_inventory_;
            slot->options.reuse_inputs = false;
            slot->options.rebind_retained = false;
            slot->options.changed_only = true;
        }
        // Presentation options do not change the captured compiler outputs. A
        // different page can borrow those outputs; the core still checks stamps
        // and binds them against this request's mapping revision and scope.
        if (!slot->options.previous_inputs.valid())
            for (const auto& weak : frames_) {
                const auto candidate=weak.lock();
                if (!candidate || !candidate->inputs.valid() ||
                    candidate->capture.epoch != slot->preparing->capture.epoch ||
                    candidate->capture.revision.id() != slot->preparing->capture.revision.id() ||
                    candidate->capture.revision.image().sha256 != slot->preparing->capture.revision.image().sha256)
                    continue;
                if (slot->options.rebuilt_root && candidate->options.rebuilt_root == slot->options.rebuilt_root)
                    slot->options.previous_inputs = candidate->inputs;
                else if (slot->options.rebuilt_object)
                    for (const auto& value : candidate->document["inputs"].toArray()) {
                        const auto input = value.toObject();
                        const auto path = candidate->options.rebuilt_root
                            ? *candidate->options.rebuilt_root / native_path(input["path"].toString())
                            : *candidate->options.rebuilt_object;
                        if (path.lexically_normal() == slot->options.rebuilt_object->lexically_normal()) {
                            slot->options.previous_inputs = candidate->inputs.selected(utf8(input["path"].toString()), utf8(input["member_identity"].toString()));
                            break;
                        }
                    }
                if (slot->options.previous_inputs.valid()) {
                    slot->options.changed_only = true;
                    break;
                }
            }
        if (!listing_cache_)
            listing_cache_ = std::make_shared<diff::ProjectListingCache>();
        // The run compares a copy of the captured image, so a listing built from it can share the capture's image.
        slot->options.listing = [cache = listing_cache_, image_owner = slot->preparing->capture.image](
                                    const ProjectReadView& model, const PeImage& image) {
            return diff::project_listing(*cache, model, image, image_owner);
        };
        if (!finish_cache_)
            finish_cache_ = std::make_shared<diff::ProjectFinishCache>();
        slot->options.finish_cache = finish_cache_;
    }
    std::vector<ProjectReadView> sources;
    if (kind == Job::Prepare) {
        for (const auto& retained : {runs_->current, runs_->background, runs_->active})
            if (retained) {
                const auto frame = retained->basis ? retained->basis : retained->preparing;
                if (frame && frame->capture.revision.valid())
                    sources.push_back(frame->capture.revision);
            }
        if (frame_ && frame_->capture.revision.valid())
            sources.push_back(frame_->capture.revision);
        if (const auto cached = normalization_cache_->source(); cached.valid())
            sources.push_back(cached);
    }
    const auto source_limit = source_retention_bytes_;
    const auto previous_stamp = input_stamp_;
    const auto published = published_;
    const auto label_basis = kind == Job::Prepare ? frame_ : nullptr;
    const auto focus_basis = kind == Job::Prepare && slot->options.focus_object
        ? retained_focused_frame(text(slot->options.focus_object->first), text(slot->options.focus_object->second)) : nullptr;
    const auto earlier_focus = slot->options.focus_object
        ? retained_focused_frame(text(slot->options.focus_object->first), text(slot->options.focus_object->second)) : nullptr;
    const bool allow_kept = allow_kept_;
    const bool workspace = page.property("workspacePage").toBool();
    runs_->active = slot;
    const auto completed = current->known.size() + (replay && !current->known.contains(replay->input_index) ? 1 : 0);
    QPointer<ProjectPage> self(&page);
    runner_->submit(
        [self, slot, kind, replay, report_replay, original_context, completed, sources = std::move(sources),
         source_limit, previous_stamp, published, label_basis, focus_basis, earlier_focus, allow_kept, focused = &focused_, blocked = blocked_inputs_,
         limit = write_wait_limit_, times = run_times_, use_image_store = use_image_store_, workspace](std::stop_token) {
            ProjectRunTimer timer(times, kind == Job::Prepare ? "prepare" : kind == Job::ReportReplay ? "replay report" : kind == Job::Replay ? "replay object" : "compare");
            NativeTaskControl control;
            const diffzilla::detail::InputPathMemo resolved_paths; // Each input path is resolved once in this step.
            control.stop_token = slot->stop.get_token();
            const auto report_wait = [self, epoch = slot->input_epoch](QString message) {
                QMetaObject::invokeMethod(self.data(), [self, epoch, message = std::move(message)] {
                    if (self && self->input_epoch_ == epoch) {
                        if (self->showing_retained_coverage())
                            self->run_label_->setText(message);
                        else
                            self->status_->setText(self->frame_ ? "Scores out of date. " + message : message);
                    }
                });
            };
            const auto settling = [report_wait] { report_wait("Waiting for the object write to finish…"); };
            const auto writing = [report_wait] { report_wait("Waiting for an object that is being written…"); };
            const bool folder = slot->options.rebuilt_root && !slot->options.refresh_input;
            auto wait = output_read_wait(control, *focused, writing, blocked, limit, folder);
            if (folder) wait.before_open = [slot](const auto& path) {
                if (slot->unsettled.contains(path.lexically_normal()))
                    throw detail::OutputStillWriting(InputWaitInterrupted(InputWaitInterrupted::Changing, path)
                                                         .message().toUtf8().toStdString(), false);
            };
            if (!blocked.empty()) wait.read_cleanly = [slot, blocked](const auto& path) {
                if (blocked.contains(path.lexically_normal())) slot->released_writers.insert(path.lexically_normal());
            };
            const detail::ScopedOutputReadWait settle_at_open(wait);
            if (kind == Job::Prepare) {
                const auto& request = *slot->preparing;
                if (label_basis && label_basis->label_sites && label_basis->store_label_basis && !request.explicit_refresh &&
                    !request.metadata_only && !label_basis->metadata_only && !slot->options.focus_object && blocked.empty() &&
                    label_basis->input_epoch == slot->input_epoch && label_basis->capture.epoch == request.capture.epoch &&
                    label_basis->scores_generation == label_basis->capture.generation &&
                    label_basis->preferences == request.preferences && label_basis->masks == request.masks &&
                    run_policy(*label_basis, label_basis->options) == slot->policy &&
                    !label_basis->document["scores_out_of_date"].toBool() &&
                    label_basis->document["writing_inputs"].toArray().isEmpty() &&
                    label_basis->document["rejected_inputs"].toArray().isEmpty()) {
                    try {
                        const auto changes = diff::image_revision_changes(label_basis->capture.revision,
                            request.capture.revision, 4096, &control);
                        if (changes.labels_only()) {
                            const ProjectRunTimer timer(times, "relabel frame");
                            diff::ImageStoredResults observations;
                            observations.entries = label_basis->store_label_basis->label_input_evidence();
                            observations.report.inventory = label_basis->inventory;
                            if (observations.entries.size() == static_cast<std::size_t>(label_basis->document["inputs"].toArray().size()) &&
                                stored_inputs_current(observations, label_basis->options, control, changes.after()) &&
                                label_proofs_current(changes, *request.capture.image, *label_basis->label_sites, control)) {
                                auto frame = std::make_shared<ImageDiffFrame>(*label_basis);
                                frame->capture = request.capture;
                                frame->options = request.options;
                                frame->input_selection_request = request.input_selection_request;
                                frame->explicit_refresh = false;
                                auto report = std::make_shared<diff::ImageModeReport>();
                                if (relabel_frame(*frame, *report, changes, control)) {
                                    slot->complete = std::move(frame);
                                    slot->report_to_store = std::move(report);
                                    slot->labels_replayed = true;
                                    return;
                                }
                            }
                        }
                    } catch (const ValidationError&) {
                        // A cached result with insufficient evidence falls through to the normal comparison.
                    } catch (const std::filesystem::filesystem_error&) {
                        // The normal read path handles inputs that disappeared or became unavailable.
                    }
                }
                auto metadata_basis = std::move(slot->preparing->metadata_basis);
                if (metadata_basis && run_policy(*metadata_basis, metadata_basis->options) == slot->policy &&
                    metadata_basis->inputs.fully_resident()) {
                    try {
                        const auto& capture = slot->preparing->capture;
                        const auto changes = diff::image_revision_changes(metadata_basis->capture.revision, capture.revision, 4096, &control);
                        if (changes.global_observations_unchanged() && !changes.symbol_changes() &&
                            !changes.reference_changes() && !changes.owner_changes() &&
                            metadata_basis->inputs.folder_comparison_current(metadata_basis->capture.revision, metadata_basis->options, &control)) {
                            auto options = metadata_basis->options;
                            options.previous_inputs = metadata_basis->inputs;
                            options.reuse_inputs = true;
                            options.rebind_retained = true;
                            options.comparison_work.reset();
                            options.comparison_epoch.reset();
                            options.comparison_revision.reset();
                            options.normalization_cache.reset();
                            options.normalization_epoch.reset();
                            options.normalization_revision.reset();
                            auto run = diff::start_image_analysis(capture.revision, *capture.image, std::move(options), control, true, 1);
                            if (run.next()) {
                                const auto step = run.take_step();
                                if (step.context) {
                                    auto report = diff::replay_image_report(*metadata_basis->native_report, *step.context, changes, &control);
                                    if (report) {
                                        auto frame = std::make_shared<ImageDiffFrame>(*metadata_basis);
                                        frame->capture = capture;
                                        frame->input_epoch = slot->input_epoch;
                                        frame->scores_generation = capture.generation;
                                        complete_run_frame(*frame, *report, control, metadata_basis.get());
                                        frame->native_report = std::make_shared<const diff::ImageModeReport>(std::move(*report));
                                        slot->complete = std::move(frame);
                                        slot->metadata_replayed = true;
                                        return;
                                    }
                                }
                            }
                        }
                    } catch (const ValidationError&) {
                        // The optional replay could not prove the report current.
                    }
                }
                if (slot->preparing->metadata_only) {
                    slot->metadata_declined = true;
                    return;
                }
                // Before the read, so a change during it still counts as a change.
                if (slot->options.focus_object) {
                    const auto input = slot->options.rebuilt_root
                        ? *slot->options.rebuilt_root / native_path(text(slot->options.focus_object->first))
                        : *slot->options.rebuilt_object;
                    if (focus_basis && !slot->preparing->explicit_refresh &&
                        focus_basis->capture.epoch == slot->preparing->capture.epoch &&
                        run_policy(*focus_basis, focus_basis->options) == slot->policy &&
                        focus_basis->preferences == slot->preparing->preferences &&
                        focus_basis->masks == slot->preparing->masks) {
                        auto proof = focus_basis->focus_dependencies;
                        const bool same_mapping = focus_basis->scores_generation == slot->preparing->capture.generation;
                        bool matching_mapping = same_mapping;
                        if (!same_mapping && proof.known()) {
                            const auto changes = diff::image_revision_changes(proof.source(), slot->preparing->capture.revision, 4096, &control);
                            if (auto advanced = proof.advance(changes, &control)) {
                                proof = std::move(*advanced);
                                matching_mapping = changes.global_observations_unchanged();
                            }
                        }
                        if (matching_mapping) {
                            const auto& focus = *slot->options.focus_object;
                            const auto member = focus_basis->document["comparison_scope"].toObject()["member_identity"].toString();
                            auto inventory_proof = focus_basis->inputs.object_inventory_proof(focus.first, utf8(member));
                            if (!inventory_proof.empty()) {
                                slot->options.previous_focus_inventory = std::move(inventory_proof);
                                slot->focus_dependencies = std::move(proof);
                                slot->previous_focus = focus_basis;
                            }
                        }
                    }
                    slot->stamp = wait_for_settled_inputs(std::span(&input, 1), {}, &control, settling, focused, nullptr, limit);
                    slot->directories = input_directories(input, false, &control);
                } else if (!slot->options.reuse_inputs) {
                    const ProjectRunTimer settle(times, "detail prepare settle");
                    const bool tree = slot->options.rebuilt_root.has_value();
                    const auto& input = tree ? *slot->options.rebuilt_root : *slot->options.rebuilt_object;
                    std::function<void(const std::filesystem::path&)> still_writing;
                    if (folder) still_writing = [slot](const auto& path) { slot->unsettled.insert(path.lexically_normal()); };
                    slot->stamp = wait_for_settled_inputs(tree ? std::span<const std::filesystem::path>{} : std::span(&input, 1),
                                                         tree ? input : std::filesystem::path{}, &control, settling, focused, nullptr,
                                                         limit, still_writing);
                    slot->directories = input_directories(input, tree, &control);
                    // An explicit Refresh may force a capture. An incremental
                    // folder refresh always leaves the core's stamp check enabled.
                    if ((!tree || slot->preparing->explicit_refresh) && slot->stamp == previous_stamp && blocked.empty() &&
                        (!published || published->document["writing_inputs"].toArray().isEmpty()))
                        slot->options.changed_only = false;
                }
                auto frame = std::move(slot->preparing);
                ProjectRunTimer prepare_stage(times, "detail prepare mapping charge");
                try {
                    slot->source_charge =
                        diffzilla::detail::project_backing_charge(sources, {source_limit, 2000000}, &control);
                } catch (const ExportLimitError&) {
                    slot->source_problem = "Background preparation is off because the mapping snapshots exceed the retention limit.";
                } catch (const ValidationError&) {
                    slot->source_problem = "Background preparation is off because the mapping size could not be measured.";
                }
                diffzilla::detail::task_checkpoint(&control);
                frame->source_retention_problem = slot->source_problem;
                if (!slot->source_charge) slot->options.object_result_bytes = 0;
                if (!slot->source_charge && slot->options.normalization_cache) {
                    slot->options.normalization_cache->clear(slot->input_epoch);
                    slot->options.normalization_cache.reset();
                }
                slot->options.library_path_allowed=[root=QString::fromStdU16String(frame->capture.revision.root().u16string())](std::string_view value) {
                    QSettings settings;return may_probe_network_path(settings,root,QString::fromUtf8(value.data(),static_cast<qsizetype>(value.size())));
                };
                prepare_stage.next("detail prepare frame");
                prepare_run_frame(*frame, control);
                slot->basis = std::make_shared<const ImageDiffFrame>(*frame);
                prepare_stage.next("detail prepare store key");
                const bool same_capture = published && published->capture.generation == frame->capture.generation &&
                    published->capture.epoch == frame->capture.epoch && published->selection_scope == frame->selection_scope &&
                    published->document["writing_inputs"].toArray().isEmpty();
                const auto parsed_report = same_capture ? std::string_view(published->report_json_sha256) : std::string_view{};
                if (use_image_store && !slot->options.focus_object) try {
                    slot->store = std::make_unique<diff::ImageResultStore>(frame->capture.revision.root(),
                        diff::image_store_context(frame->capture.revision, *frame->capture.image, slot->options, project_score_tool_identity()));
                    const auto stamp_root = slot->options.rebuilt_root ? *slot->options.rebuilt_root
                                                                       : slot->options.rebuilt_object->parent_path();
                    // The published results came from the same saved-results key (mapping revision, original,
                    // options, settings, type PDB stamps) and every object they read is unchanged on disk, by the
                    // same check as saved results: show them again instead of loading the same results from disk.
                    if (allow_kept && slot->unsettled.empty() && blocked.empty() && same_capture && published &&
                        !published->metadata_only && published->store_label_basis &&
                        published->store_label_basis->store_context() == slot->store->store_context() &&
                        published->preferences == frame->preferences && published->masks == frame->masks &&
                        run_policy(*published, published->options) == slot->policy &&
                        !published->document["scores_out_of_date"].toBool() &&
                        published->document["rejected_inputs"].toArray().isEmpty()) {
                        diff::ImageStoredResults observations;
                        observations.entries = published->store_label_basis->label_input_evidence();
                        observations.report.inventory = published->inventory;
                        if (observations.entries.size() == static_cast<std::size_t>(published->document["inputs"].toArray().size()) &&
                            stored_inputs_current(observations, slot->options, control, frame->capture.revision)) {
                            auto same = std::make_shared<ImageDiffFrame>(*published);
                            same->capture = frame->capture;
                            same->options = frame->options;
                            same->input_selection_request = frame->input_selection_request;
                            same->explicit_refresh = frame->explicit_refresh;
                            same->input_epoch = frame->input_epoch;
                            // The work figures are those of a load from saved results: nothing compared now.
                            same->from_disk = true;
                            same->inputs_reused = false;
                            same->comparisons_reused = same->comparisons_computed = 0;
                            same->normalizations_reused = same->normalizations_computed = 0;
                            same->objects_reused = same->objects_computed = same->objects_loaded = 0;
                            slot->complete = std::move(same);
                            slot->republished = true;
                            return;
                        }
                    }
                    prepare_stage.next("detail prepare saved results load");
                    if (allow_kept && slot->unsettled.empty() && blocked.empty())
                        if (auto kept = slot->store->load(true, &control, !frame->unsaved_mapping, parsed_report,
                                                          &frame->capture.revision, &stamp_root);
                            kept && stored_inputs_current(*kept, slot->options, control, frame->capture.revision) &&
                            expected_objects_present(slot->options, control)) {
                            frame->from_disk = true;
                            if (times && kept->module_labels_replayed) times->add("saved module labels", {});
                            const bool same_report = kept->relabel_base_mapping_digest.empty() && published &&
                                published->report_json_sha256 == kept->report_json_sha256;
                            if (same_report) {
                                kept->report.inputs = published->inputs;
                                kept->report.details = published->details;
                                frame->inputs_restored_from_disk = published->inputs_restored_from_disk;
                            }
                            if (!kept->report.inputs.valid()) {
                                frame->inputs_restored_from_disk = true;
                                kept->report.inputs = slot->store->load_inputs(frame->capture.revision, &control);
                            }
                            frame->report_json_sha256 = kept->relabel_base_mapping_digest.empty() ? kept->report_json_sha256 : "";
                            complete_run_frame(*frame, kept->report, control, published.get(),
                                               kept->relabel_base_mapping_digest, times, same_report && same_capture);
                            if (published && slot->source_charge) {
                                frame->object_results = published->object_results;
                                frame->retained_object_result_bytes = published->retained_object_result_bytes;
                            }
                            frame->scores_generation = frame->capture.generation;
                            slot->store->remember_label_inputs(*kept);
                            frame->store_label_basis = std::make_shared<const diff::ImageResultStore>(*slot->store);
                            slot->complete = std::move(frame);
                            return;
                        }
                } catch (const TaskCancelled&) { throw; }
                  catch (const std::exception&) { slot->store.reset(); }
                prepare_stage.next("detail prepare start");
                if (!slot->options.focus_object && published && !published->metadata_only && slot->source_charge)
                    slot->options.previous_object_results = published->object_results;
                slot->object_result_basis = bool(slot->options.previous_object_results);
                if (allow_kept && !slot->options.previous_inputs.valid() && !previous_stamp && slot->store &&
                    slot->unsettled.empty()) {
                    slot->options.previous_inputs = slot->store->load_inputs(frame->capture.revision, &control);
                    slot->options.changed_only = slot->options.previous_inputs.valid();
                }
                if (!slot->options.focus_object && published &&
                    published->options.rebuilt_root == slot->options.rebuilt_root &&
                    published->options.rebuilt_object == slot->options.rebuilt_object &&
                    published->document["writing_inputs"].toArray().isEmpty())
                    slot->options.load_previous_report = [document = published->document, times](const NativeTaskControl* control) {
                        const ProjectRunTimer timer(times, "read report history");
                        return project_report_history(document, control);
                    };
                else if (!slot->options.focus_object && published && published->complete_document)
                    slot->options.load_previous_report = [document = *published->complete_document, times](const NativeTaskControl* control) {
                        const ProjectRunTimer timer(times, "read report history");
                        return project_report_history(document, control);
                    };
                else if (!slot->options.focus_object && published && published->native_report)
                    slot->options.previous_report = native_report_history(published->native_report);
                else if (slot->store)
                    slot->options.load_previous_report = [store = *slot->store, times](const NativeTaskControl* control) {
                        const ProjectRunTimer timer(times, "read report history");
                        return store.previous_report(control, true);
                    };
                auto options = slot->options;
                if (slot->store && options.object_result_bytes && slot->unsettled.empty() && blocked.empty()) {
                    // The results kept in memory have a size limit. Objects whose results were dropped load them
                    // from the last saved results instead of comparing again; the store's own key check proves each
                    // one current. The saved index is read only when the first object needs it.
                    struct Loader {
                        std::once_flag once;
                        decltype(options.load_object_result) load;
                    };
                    options.load_object_result = [lazy = std::make_shared<Loader>(), store = *slot->store,
                                                  revision = frame->capture.revision](
                        std::string_view path, std::string_view member, std::string_view key,
                        diff::ImageInputDependencies& proof, const NativeTaskControl* control)
                        -> std::shared_ptr<const diff::ImageObjectResult> {
                        std::call_once(lazy->once, [&] { lazy->load = store.object_loader(revision, control); });
                        return lazy->load ? lazy->load(path, member, key, proof, control) : nullptr;
                    };
                }
                if (workspace && options.object_result_bytes &&
                    frame->capture.revision.symbols().size() > diff::ImageComparisonCacheLimits{}.entries) {
                    // The comparison caches hold fewer definitions than this project has, so a whole-project
                    // traversal would only push out the open object's entries. Whole-object results, in memory
                    // or saved, cover the objects that did not change. Keep the caches for focused refreshes and
                    // detached replay through the published frame.
                    options.comparison_work.reset();
                    options.comparison_cache.reset();
                    options.comparison_epoch.reset();
                    options.comparison_revision.reset();
                    options.normalization_cache.reset();
                    options.normalization_epoch.reset();
                    options.normalization_revision.reset();
                }
                options.spool_report_json = spool_project_report;
                if (times) options.finish_part = [times](std::string_view part, auto elapsed, auto rows, auto bytes) {
                    if (part.starts_with("detail ")) {
                        times->add(std::string(part), elapsed);
                        return;
                    }
                    if (part != "edit run") times->add("finish " + std::string(part), elapsed);
                    times->sample(part, nullptr, nullptr, rows, bytes);
                };
                slot->run = diff::start_image_analysis(frame->capture.revision, *frame->capture.image,
                                                       std::move(options), control, true, 1);
                slot->options.previous_object_results.reset();
                slot->options.previous_report.reset();
                slot->options.load_previous_report = {};
            } else if (kind == Job::ReportReplay) {
                const auto changes = diff::image_revision_changes(report_replay->dependencies.source(),
                                                                  slot->basis->capture.revision, 4096, &control);
                if (changes.global_observations_unchanged())
                    if (auto report = diff::replay_image_report(*report_replay, *slot->context, changes, &control)) {
                        auto frame = std::make_shared<ImageDiffFrame>(*slot->basis);
                        complete_run_frame(*frame, *report, control, published.get());
                        retain_run_report(*slot, std::move(*report));
                        frame->native_report = slot->native_report;
                        slot->run = {};
                        slot->complete = std::move(frame);
                    }
            } else if (kind == Job::Replay) {
                const auto changes = diff::image_revision_changes(replay->dependencies.source(),
                                                                  slot->basis->capture.revision, 4096, &control);
                try {
                    slot->replayed = diff::replay_image_input(*replay, *original_context, *slot->context, changes,
                                                              completed, &control);
                } catch (const ExportLimitError&) {
                    slot->replayed.reset();
                } // Optional presentation cannot narrow the fresh run.
            } else {
                const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(25);
                while (slot->run.next()) {
                    auto step = slot->run.take_step();
                    if (step.boundary == diff::ImageAnalysisBoundary::Definitions) {
                        // Let the GUI react to the first definition and each completed object.
                        if (step.definitions_completed > 1 && std::chrono::steady_clock::now() < deadline)
                            continue;
                        timer.rename("compare definitions");
                    } else if (step.boundary == diff::ImageAnalysisBoundary::Captured)
                        timer.rename("read objects");
                    timer.stop();
                    if (slot->store && step.input) {
                        const ProjectRunTimer keep(times, "store object result");
                        try {
                            // An interrupted discovery does not account for every candidate that could supply types.
                            if (!step.input->type_discovery) slot->store.reset();
                            else slot->store->put(*step.input, &slot->basis->capture.revision, &control);
                        } catch (const TaskCancelled&) { throw; }
                          catch (const std::exception&) { slot->store.reset(); }
                    }
                    if (step.input) {
                        // Saved above or not at all. The kept update must not keep the object's result in memory.
                        step.input->object_result.reset();
                        step.input->object_result_proof = {};
                    }
                    slot->step.emplace(std::move(step));
                    return;
                }
                auto report = slot->run.take_report();
                timer.rename("finish report");
                timer.stop();
                const ProjectRunTimer build(times, "build frame");
                slot->run = {};
                auto frame = std::make_shared<ImageDiffFrame>(report.focus_inventory_unchanged ? *slot->previous_focus : *slot->basis);
                if (report.focus_inventory_unchanged) {
                    slot->focus_proven = true;
                    slot->fresh_focus_inventory = report.inputs;
                    frame->inventory = report.inventory;
                    frame->comparisons_computed = 0;
                    frame->normalizations_computed = 0;
                } else {
                    // A comparison of one object needs earlier results only when that object cannot be read.
                    complete_run_frame(*frame, report, control, slot->options.focus_object && earlier_focus ? earlier_focus.get()
                                                                                                            : published.get(), {}, times);
                }
                frame->scores_generation = slot->basis->capture.generation;
                if (slot->options.focus_object) {
                    const auto scope = frame->document["comparison_scope"].toObject();
                    frame->inputs = report.inputs.selected(utf8(scope["path"].toString()), utf8(scope["member_identity"].toString()), true);
                }
                frame->focus_dependencies = slot->focus_dependencies;
                const bool save = slot->store && !report.writing_pending &&
                    !report.unreadable && !slot->stop.stop_requested();
                if (save)
                    frame->store_label_basis = slot->store->share_label_basis();
                retain_run_report(*slot, std::move(report));
                if (save)
                    slot->report_to_store = slot->native_report ? slot->native_report
                        : std::make_shared<const diff::ImageModeReport>(std::move(report));
                frame->native_report = slot->native_report;
                slot->complete = std::move(frame);
            }
        },
        [self, slot, kind](std::exception_ptr failure, auto) {
            if (!self)
                return;
            self->delivering_ = true;
            const auto delivery = qScopeGuard([self] {
                if (!self)
                    return;
                self->delivering_ = false;
                self->actions();
                if (self)
                    self->queue_drive();
                if (self)
                    QTimer::singleShot(0, self, &ProjectPage::follow_missed_change);
            });
            try {
                if (self->runs_->active == slot)
                    self->runs_->active.reset();
                const bool retained = self->runs_->current == slot || self->runs_->background == slot;
                if (!retained || slot->input_epoch != self->input_epoch_ || slot->stop.stop_requested()) {
                    // This run cannot go on, and its frame may already be used up.
                    if (self->runs_->background == slot)
                        self->runs_->background.reset();
                    if (self->runs_->current == slot) {
                        self->runs_->current.reset();
                        if (slot->request == self->request_ && !self->capturing_) {
                            self->repeat_open_object_first();
                            self->schedule();
                        }
                    }
                    return;
                }
                const auto scores = self->context_->project_scores();
                for (const auto &path : slot->released_writers)
                    scores->blocked_inputs_.erase(path);
                if (failure) {
                    slot->finished = true;
                    if (self->runs_->background == slot)
                        self->runs_->background.reset();
                    if (self->runs_->current == slot && slot->request == self->request_) {
                        try {
                            std::rethrow_exception(failure);
                        } catch (const InputWaitInterrupted& wait) {
                            self->inputs_changed_ = true;
                            if (wait.reason == InputWaitInterrupted::Unfocused) {
                                self->repeat_open_object_first();
                                self->schedule();
                            } else {
                                auto basis = slot->basis ? slot->basis : std::shared_ptr<const ImageDiffFrame>(slot->preparing);
                                self->remember_pending_writes(basis, {QString::fromStdU16String(wait.path.filename().u16string())});
                                if (wait.reason == InputWaitInterrupted::Locked)
                                    self->context_->project_scores()->blocked_inputs_.insert(wait.path.lexically_normal());
                                const auto message = wait.message();
                                self->status_->setText(self->frame_ ? "Scores out of date. " + message : message);
                                self->run_label_->setText(message);
                                self->actions();
                            }
                        } catch (const std::exception& error) {
                            if (self)
                                self->report_problem(text(error.what()));
                        }
                    }
                    return;
                }
                if (slot->metadata_declined || slot->metadata_replayed || slot->labels_replayed) {
                    slot->finished = true;
                    if ((slot->metadata_replayed || slot->labels_replayed) && self->runs_->current == slot &&
                        self->run_is_current(*slot->complete, slot->request)) {
                        scores->clear_focused_frames();
                        scores->focused_inventory_ = {};
                        { const ProjectRunTimer show(scores->run_times_, "show frame");
                          if (scores->run_times_) scores->run_times_->sample("show begin", slot->complete.get(), self->frame_.get());
                          self->adopt_frame(slot->complete, slot->request);
                          if (self && scores->run_times_) scores->run_times_->sample("show end", slot->complete.get()); }
                        if (self && self->request_ == slot->request && slot->labels_replayed)
                            scores->store_after_publish(*slot);
                        if (self)
                            emit self->reportReused(slot->request);
                    }
                    return;
                }
                if (kind == Job::Prepare) {
                    slot->prepared = true;
                    slot->source_admitted = slot->source_charge.has_value();
                    if (self->runs_->current == slot) {
                        if (slot->stamp && !slot->options.focus_object)
                            self->input_stamp_ = slot->stamp;
                        if (slot->options.focus_object) {
                            if (!self->input_watch_)
                                self->watch_inputs(slot->directories);
                        } else {
                            const bool tree = slot->options.rebuilt_root.has_value();
                            self->stamp_tree_ = tree;
                            self->stamp_path_ = tree ? *slot->options.rebuilt_root : *slot->options.rebuilt_object;
                            self->watch_inputs(slot->directories);
                        }
                    }
                    if (!slot->source_admitted && self->runs_->current == slot) {
                        if (self->runs_->background)
                            self->runs_->background->stop.request_stop();
                        self->runs_->background.reset();
                    }
                }
                std::shared_ptr<const diff::ImageInputUpdate> input;
                std::optional<std::pair<std::size_t, std::size_t>> boundary;
                if (kind == Job::Replay && slot->replayed) {
                    input = std::make_shared<const diff::ImageInputUpdate>(std::move(*slot->replayed));
                    slot->replayed.reset();
                }
                if (slot->step) {
                    auto step = std::move(*slot->step);
                    slot->step.reset();
                    if (step.boundary == diff::ImageAnalysisBoundary::Definitions)
                        boundary = std::pair{step.input_index, step.definitions_completed};
                    if (step.boundary == diff::ImageAnalysisBoundary::Captured) {
                        slot->context = step.context;
                        slot->captured = true;
                        if (slot->options.focus_object && self->runs_->current == slot)
                            scores->focused_inventory_ = step.context->inputs;
                        if (!slot->options.focus_object && (self->runs_->current == slot || !self->runs_->inputs.valid())) {
                            self->runs_->inputs = step.context->inputs;
                            self->runs_->inputs_epoch = slot->input_epoch;
                        }
                    }
                    slot->input_count = step.input_count;
                    if (step.input)
                        input = std::make_shared<const diff::ImageInputUpdate>(std::move(*step.input));
                }
                bool first_input_update = false;
                if (input) {
                    if (slot->options.focus_object && input->dependencies.known() &&
                        slot->options.focus_object->first == input->stamp.path)
                        slot->focus_dependencies = input->dependencies;
                    first_input_update = slot->known.insert(input->input_index).second;
                    slot->input_count = input->input_count;
                    retain_run_input(*slot, input);
                }
                if (self->runs_->current == slot && slot->basis && self->run_is_current(*slot->basis, slot->request)) {
                    self->show_run_progress(*slot->basis, slot->known.size(), slot->input_count);
                    if (input) {
                        emit self->inputCompared(slot->request, static_cast<qsizetype>(slot->known.size()),
                                                 static_cast<qsizetype>(slot->input_count), static_cast<qsizetype>(input->input_index),
                                                 static_cast<quint64>(input->comparisons_computed));
                        if (self && (kind == Job::Replay || (first_input_update && input->object_result_reused)))
                            emit self->inputReused(slot->request, static_cast<qsizetype>(input->input_index));
                    }
                }
                if (!self)
                    return;
                if (slot->complete) {
                    slot->finished = true;
                    if (self->runs_->current == slot && slot->request == self->request_ && self->may_continue()) {
                        if (self->runs_->background)
                            self->runs_->background->stop.request_stop();
                        self->runs_->background.reset();
                        const auto pending = slot->complete->document["writing_inputs"].toArray();
                        QStringList paths, problems;
                        if (!pending.isEmpty()) {
                            for (const auto& value : pending) {
                                const auto item = value.toObject();
                                // The file watcher sees a missing or unreadable object change. Nothing polls it.
                                if (!input_being_written(item))
                                    continue;
                                paths.append(item["path"].toString());
                                problems.append(item["writing_problem"].toString());
                                if (item["locked"].toBool() && slot->options.rebuilt_root) {
                                    auto path = native_path(item["path"].toString());
                                    if (path.is_relative())
                                        path = *slot->options.rebuilt_root / path;
                                    scores->blocked_inputs_.insert(path.lexically_normal());
                                }
                            }
                            self->remember_pending_writes(slot->complete, paths);
                            if (!paths.isEmpty() && self->frame_ && slot->complete->document["summary"].toObject()["inputs"].toInteger() == 0) {
                                self->inputs_changed_ = true;
                                self->mark_outputs_changed(paths);
                                const auto message = problems.join(u'\n');
                                self->status_->setText("Scores out of date. " + message);
                                self->run_label_->setText(message);
                                self->actions();
                                return;
                            }
                        } else if (slot->options.reuse_inputs && !self->writer_stamps_.empty()) {
                            auto basis = std::make_shared<ImageDiffFrame>(*slot->complete);
                            basis->options = self->writer_frame_->options;
                            self->writer_frame_ = std::move(basis);
                        } else self->remember_pending_writes(slot->complete, {});
                        const auto& rejected = slot->complete->document["rejected_inputs"].toArray();
                        if (self->retain_failed_watch_ && self->frame_ &&
                            self->frame_->selection_scope == slot->complete->selection_scope &&
                            slot->complete->document["inputs"].toArray().isEmpty() && !rejected.isEmpty()) {
                            const auto first = rejected.first().toObject();
                            self->report_problem(first["path"].toString() + " is unreadable. " + first["error"].toString());
                            return;
                        }
                        if (const auto& focus = slot->options.focus_object) {
                            self->focused_stamp_.reset();
                            self->focused_file_ = slot->options.rebuilt_root
                                ? *slot->options.rebuilt_root / native_path(text(focus->first))
                                : *slot->options.rebuilt_object;
                            if (const auto at = std::ranges::find(slot->complete->inventory, focus->first, &diff::ImageObjectStamp::path);
                                at != slot->complete->inventory.end())
                                self->focused_stamp_ = *at;
                            if (slot->fresh_focus_inventory.valid())
                                scores->focused_inventory_ = std::move(slot->fresh_focus_inventory);
                            scores->remember_focused_frame(slot->complete);
                            const auto scope = slot->complete->document["comparison_scope"].toObject();
                            self->status_->setText(!scope["peer_inventory_complete"].toBool()
                                ? "Some objects could not be checked. The open object scores may be out of date."
                                : input_read_problem(*slot->complete, text(focus->first), text(focus->second))
                                    ? "The open object could not be compared. Its last scores are shown."
                                : slot->focus_proven ? "The open object scores are unchanged." : "Open object compared.");
                            emit scores->changed();
                            // The default mode compared the rebuilt open object first. The project follows.
                            if (self && std::exchange(self->open_first_run_, false) && !self->affected_only_) {
                                self->status_->setText(self->suspended_
                                    ? "Open object compared. The project is compared when you return to diffzilla."
                                    : "Open object compared. Comparing the project…");
                                QTimer::singleShot(0, self, [self] {
                                    if (!self)
                                        return;
                                    // A comparison that started meanwhile reads the current objects already.
                                    if (self->capturing_)
                                        return;
                                    self->advance_inputs(true);
                                    self->schedule();
                                });
                            }
                        } else {
                            self->full_refresh_pending_ = false;
                            self->focus_inventory_dirty_ = false;
                            scores->clear_focused_frames();
                            scores->focused_inventory_ = {};
                            { const ProjectRunTimer show(scores->run_times_, "show frame");
                              if (scores->run_times_) scores->run_times_->sample("show begin", slot->complete.get(), self->frame_.get());
                              self->adopt_frame(slot->complete, slot->request);
                              if (self && scores->run_times_) scores->run_times_->sample("show end", slot->complete.get()); }
                            if (self && self->request_ == slot->request)
                                scores->store_after_publish(*slot);                        }
                        if (self && kind == Job::ReportReplay && self->current() &&
                            self->displayed_request_ == slot->request)
                            emit self->reportReused(slot->request);
                        if (self && self->current() && self->displayed_request_ == slot->request &&
                            slot->complete->normalizations_reused)
                            emit self->definitionsReused(slot->request,
                                                         static_cast<qsizetype>(slot->complete->normalizations_reused));
                    }
                    slot->report_to_store.reset();
                }
                if (!self)
                    return;
                if (boundary)
                    emit self->normalizationBoundary(slot->request, static_cast<qsizetype>(boundary->first),
                                                     static_cast<qsizetype>(boundary->second),
                                                     self->runs_->current == slot && slot->request == self->request_);
                if (!self)
                    return;
            } catch (const std::exception& error) {
                if (self)
                    self->report_problem(text(error.what()));
            }
        });
    page.actions();
}

namespace {
std::shared_ptr<const UnitSymbolScores> scores_from_image(const QJsonObject& document, const diff::Object& object,
                                                        const ProjectReadView& revision, const QString& input,
                                                        const QString& member)
{
    auto scores = std::make_shared<UnitSymbolScores>();
    std::unordered_map<std::string_view, const ProjectSymbol*> symbols_by_id;
    QHash<quint64, QVector<const ProjectSymbol*>> symbols_by_rva;
    symbols_by_id.reserve(revision.symbols().size() * 2);
    for (const auto& symbol : revision.symbols()) {
        symbols_by_id.try_emplace(symbol.id, &symbol);
        if (symbol.rva)
            symbols_by_rva[symbol.rva->value].push_back(&symbol);
    }
    for (const auto& value : document["symbols"].toArray()) {
        const auto row = value.toObject();
        if (row["input"].toString() != input || row["member_identity"].toString() != member ||
            !row["base_symbol_index"].isDouble()) continue;
        const auto index = static_cast<std::size_t>(row["base_symbol_index"].toInteger());
        if (index >= object.symbols().size()) continue;
        const auto name = text(object.symbols()[index].name);
        auto score = image_row_score(row);
        scores->by_name.insert(name, score);
        QString id = row["emission_id"].isString() ? row["emission_id"].toString() : row["symbol_id"].toString();
        const bool linked = row.contains("linked") && row["state"] != "conflict" &&
            row["linked"].toObject()["addresses"].toArray().size() == 1;
        if (id.isEmpty() && linked && row["captured_target_rva"].isDouble())
            for (const auto* symbol : symbols_by_rva.value(static_cast<quint64>(row["captured_target_rva"].toInteger())))
                if (diff::paired_by_links(symbol->name, symbol->kind) &&
                    diff::same_numbered_scope(symbol->name, object.symbols()[index].name)) {
                    if (id.isEmpty() || symbol->name == object.symbols()[index].name) id = text(symbol->id);
                    scores->rebuilt_names.try_emplace(symbol->name, object.symbols()[index].name);
                }
        if (id.isEmpty() || row["state"] == "conflict") continue;
        auto rule = row["pairing_rule"].toString();
        if (rule == "exact") rule = text(diff::pairing_rule_label(diff::PairingRule::Exact));
        else if (rule == "saved") rule = text(diff::pairing_rule_label(diff::PairingRule::Saved));
        else if (rule == "msvc-anonymous") rule = text(diff::pairing_rule_label(diff::PairingRule::MsvcAnonymous));
        else if (rule == "alias") rule = text(diff::pairing_rule_label(diff::PairingRule::ObservedAlias));
        if (rule == "link" || linked) scores->linked.insert(name, id);
        else {
            const auto key = utf8(id);
            const auto at = symbols_by_id.find(key);
            const bool same = at != symbols_by_id.end() && at->second->name == object.symbols()[index].name;
            (same ? scores->named : scores->renamed).insert(name, {id, rule, index});
        }
    }
    for (const auto& value : document["numbered_labels"].toArray()) {
        const auto label = value.toObject(); const auto addresses = label["addresses"].toArray();
        if (label["input"].toString() != input || label["member_identity"].toString() != member ||
            label["state"] == "conflict" || addresses.size() != 1) continue;
        const auto name = label["name"].toString();
        scores->by_name.insert(name, image_row_score(label));
        for (const auto* symbol : symbols_by_rva.value(static_cast<quint64>(addresses.first().toObject()["rva"].toInteger())))
            if (diff::paired_by_links(symbol->name, symbol->kind) && diff::same_numbered_scope(symbol->name, utf8(name))) {
                scores->linked.insert(name, text(symbol->id));
                scores->rebuilt_names.try_emplace(symbol->name, utf8(name));
            }
    }
    QString module;
    for (const auto& value : document["inputs"].toArray()) {
        const auto captured = value.toObject();
        if (captured["path"].toString() == input && captured["member_identity"].toString() == member) {
            module = captured["module_id"].toString(); break;
        }
    }
    for (const auto& group : document["not_built"].toArray()) {
        if (module.isEmpty() || group.toObject()["module_id"].toString() != module) continue;
        for (const auto& value : group.toObject()["symbols"].toArray()) {
            const auto row = value.toObject();
            scores->original_only.push_back({row["name"].toString(), row["id"].toString()});
        }
    }
    return scores;
}
}
StableId ProjectScores::unit(const ProjectReadView& revision, const diff::SymbolInput& input)
{
    if (input.native_unit.empty() && input.native_owner.empty()) return {};
    return diff::symbol_unit(revision, input);
}
std::shared_ptr<const UnitSymbolScores> ProjectScores::object_scores(const ProjectScoreRow& row)
{
    auto document = row.frame->document;
    QJsonArray symbols;
    auto key = qMakePair(row.facts["input"].toString(), row.facts["member_identity"].toString());
    if (row.facts["state"] == "not-built")
        for (const auto& value : document["inputs"].toArray()) {
            const auto input = value.toObject();
            if (input["module_id"] == row.facts["module_id"]) {
                key = {input["path"].toString(), input["member_identity"].toString()}; break;
            }
        }
    const auto found = row.frame->object_rows.constFind(key);
    if (found != row.frame->object_rows.cend())
        for (const auto index : *found) symbols.append(row.frame->symbols[index]);
    document["symbols"] = symbols;
    return scores_from_image(document, *row.object, row.frame->capture.revision, key.first, key.second);
}
std::shared_ptr<const UnitSymbolScores> ProjectScores::object_scores(const DiffTargetCapture& capture,
    std::shared_ptr<const diff::Object> object, const QString& file, DiffPreferences preferences,
    std::optional<bool> masks, std::stop_token stop)
{
    NativeTaskControl control; control.stop_token = stop;
    diff::ImageModeOptions options;
    options.rebuilt_object = native_path(file); options.rebuilt_capture = object;
    const auto unit = ProjectScores::unit(capture.revision, *capture.input);
    if (!unit.empty()) options.input_unit = unit;
    options.preferences = std::move(preferences); options.masks = masks;
    options.type_servers = diff::UnitTypeServers{};
    const auto report = diff::image_mode_report(capture.revision, *capture.image, options, &control);
    const auto document = QJsonDocument::fromJson(QByteArray::fromStdString(report.json)).object();
    return scores_from_image(document, *object, capture.revision, QString::fromStdU16String(options.rebuilt_object->filename().u16string()), {});
}
std::shared_ptr<const ProjectScoreRow> ProjectScores::row(const QJsonObject& facts) const
{return row(published_,facts);}
std::shared_ptr<const ProjectScoreRow> ProjectScores::row(std::shared_ptr<const ImageDiffFrame> frame,const QJsonObject& facts) const
{
    if (!frame || !facts["_native_row"].isDouble()) return {};
    const auto index = facts["_native_row"].toInteger(-1);
    if (index < 0 || index >= frame->symbols.size() || frame->symbols[index].toObject() != facts) return {};
    auto pair = std::make_shared<ProjectScoreRow>();
    pair->frame = frame; pair->facts = facts;
    pair->preferences = frame->preferences;
    pair->ignore_masks = frame->masks && !*frame->masks;
    auto input_path = facts["input"].toString(), member = facts["member_identity"].toString();
    if (facts["state"] == "not-built")
        for (const auto& value : frame->document["inputs"].toArray()) {
            const auto input = value.toObject();
            if (input["module_id"] == facts["module_id"]) { input_path = input["path"].toString(); member = input["member_identity"].toString(); break; }
        }
    pair->path = frame->options.rebuilt_root
        ? QString::fromStdU16String((*frame->options.rebuilt_root / native_path(input_path)).u16string())
        : QString::fromStdU16String(frame->options.rebuilt_object->u16string());
    pair->object = frame->inputs.object(utf8(input_path), utf8(member));
    if (const auto stamp = std::ranges::find(frame->inventory, utf8(input_path), &diff::ImageObjectStamp::path);
        stamp != frame->inventory.end()) pair->stamp = *stamp;
    if (const auto comparison = frame->details.find(static_cast<std::size_t>(index))) pair->comparison = *comparison;
    return pair;
}
bool ProjectScoreRow::object_stamp_matches() const
{
    return stamp.valid && diff::image_object_stamp(native_path(path), stamp.path, stamp.member) == stamp;
}
void ProjectScores::materialize(std::shared_ptr<const ProjectScoreRow> selected,
    std::function<void(std::shared_ptr<const ProjectScoreRow>, QString)> receive,
    std::optional<DiffPreferences> local_preferences, bool ignore_masks, QObject*)
{
    if(!selected){receive({},"This row is no longer in its comparison. Choose its current row and try again.");return;}
    // Only the Symbol page's open row is materialized: the open object's own comparison, which runs while another
    // application has focus too.
    const auto& before = selected->preferences;
    const auto& after = local_preferences ? *local_preferences : before;
    const bool rescore = local_preferences && (after != before || ignore_masks != selected->ignore_masks);
    if (selected->object && (!selected->facts["strict_percent"].isDouble() || (!rescore && selected->comparison.valid()))) {
        if (local_preferences) { auto local = std::make_shared<ProjectScoreRow>(*selected); local->preferences = *local_preferences;
            local->ignore_masks = ignore_masks; selected = std::move(local); }
        receive(std::move(selected), {}); return;
    }
    auto output = std::make_shared<std::shared_ptr<const ProjectScoreRow>>();
    auto visits = std::make_shared<std::uint64_t>(0);
    auto options = selected->frame->options;
    if (rescore) { options.preferences = local_preferences; options.masks = ignore_masks ? std::optional(false) : std::optional<bool>{}; }
    const bool retained = bool(selected->object);
    options.rebuilt_root.reset(); options.rebuilt_object = native_path(selected->path);
    options.previous_inputs = selected->frame->inputs.selected(utf8(selected->facts["input"].toString()), utf8(selected->facts["member_identity"].toString()));
    options.retained = {}; options.reuse_inputs = false; options.changed_only = retained;
    options.comparison_work.reset(); options.comparison_epoch.reset(); options.comparison_revision.reset();
    options.normalization_cache.reset(); options.normalization_epoch.reset(); options.normalization_revision.reset();
    options.locate = false;
    options.focus_object.reset();
    options.refresh_input.reset();
    options.previous_report.reset();
    for (const auto& value : selected->frame->document["inputs"].toArray()) {
        const auto input = value.toObject();
        if (input["path"] == selected->facts["input"] && input["member_identity"] == selected->facts["member_identity"] && input["unit_id"].isString())
            options.input_unit = utf8(input["unit_id"].toString());
    }
    if (selected->facts["member_identity"].isString()) options.archive_member = "id:" + utf8(selected->facts["member_identity"].toString());
    const auto request = ++selection_request_;
    auto& runner = selections_[request];
    runner = std::make_unique<LatestTaskRunner>("project-score-selection", QThread::LowPriority);
    QPointer<ProjectScores> self(this);
    runner->submit([this, selected, options, output, visits, rescore, ignore_masks](std::stop_token stop) mutable {
        NativeTaskControl control; control.stop_token = stop;
        const auto& source = selected->frame->capture;
        if (!selected->object_stamp_matches())
            throw ValidationError("This object changed. Compare your objects again.");
        const auto before = diff::image_collect_work();
        const auto pair_matches = [&](const QJsonObject& row) {
            for (const auto* field : {"base_symbol_index", "name_sha256", "member_identity", "symbol_id",
                                      "captured_target_rva", "pairing_rule"})
                if (row[field] != selected->facts[field]) return false;
            return true;
        };
        const auto score_matches = [&](const QJsonObject& row) {
            for (const auto* field : {"strict_percent", "state", "effective_strict_percent", "extent_confirmed",
                                      "analysis_complete"})
                if (row[field] != selected->facts[field]) return false;
            return true;
        };
        diff::ImageModeReport report;
        // A COMDAT copy is one definition of its object like any other. Which copy counts for the project changes the
        // counts, not this copy's comparison, and the checks below fall back to the whole object if the row differs.
        if (!rescore && selected->facts["kind"] == "code" &&
            selected->facts["symbol_id"].isString() && selected->facts["strict_percent"].isDouble() &&
            selected->facts["extent_confirmed"].toBool() && !selected->facts.contains("extent_settled_by_layout") &&
            !selected->facts.contains("linked") && selected->facts["base_symbol_index"].isDouble() &&
            !diff::numbered_compiler_name(utf8(selected->facts["name"].toString()))) {
            auto detail = options;
            detail.detail_definition = static_cast<std::size_t>(selected->facts["base_symbol_index"].toInteger());
            detail.capture_create_module = detail.capture_name_proposals = false;
            report = diff::image_mode_report(source.revision, *source.image, std::move(detail), &control);
            if (!report.json.empty()) {
                const auto rows = QJsonDocument::fromJson(QByteArray::fromStdString(report.json)).object()["symbols"].toArray();
                if (rows.size() != 1 || !pair_matches(rows.first().toObject()) || !score_matches(rows.first().toObject())) {
                    selection_comparisons_.fetch_add(report.comparisons_computed);
                    report = {};
                }
            }
        }
        if (report.json.empty())
            report = diff::image_mode_report(source.revision, *source.image, options, &control);
        *visits = diff::image_collect_work() - before;
        selection_comparisons_.fetch_add(report.comparisons_computed);
        const auto document = QJsonDocument::fromJson(QByteArray::fromStdString(report.json)).object();
        const auto input_name = utf8(QString::fromStdU16String(options.rebuilt_object->filename().u16string()));
        const auto stamp = std::ranges::find(report.inventory, input_name, &diff::ImageObjectStamp::path);
        if (stamp == report.inventory.end() || !stamp->valid || stamp->size != selected->stamp.size ||
            stamp->write_time != selected->stamp.write_time || !selected->object_stamp_matches())
            throw ValidationError("This object changed. Compare your objects again.");
        const auto rows = document["symbols"].toArray();
        for (qsizetype n = 0; n < rows.size(); ++n) {
            const auto row = rows[n].toObject();
            if (row["base_symbol_index"] != selected->facts["base_symbol_index"] ||
                row["name_sha256"] != selected->facts["name_sha256"] ||
                row["member_identity"] != selected->facts["member_identity"] ||
                row["input"].toString() != text(input_name)) continue;
            if (!pair_matches(row) || (!rescore && !score_matches(row)))
                throw ValidationError("This pair changed. Compare your objects again.");
            const auto comparison = report.details.find(static_cast<std::size_t>(n));
            if (!comparison && row["strict_percent"].isDouble()) break;
            auto pair = std::make_shared<ProjectScoreRow>(*selected);
            pair->object = report.inputs.object(input_name, utf8(row["member_identity"].toString()));
            if (comparison) pair->comparison = *comparison;
            if (rescore) {
                ImageDiffFrame local;
                local.capture = source;
                local.options = options;
                local.preferences = *options.preferences;
                local.masks = options.masks;
                complete_run_frame(local, report, control);
                pair->facts = local.symbols[n].toObject();
                for (const auto* key : {"input", "member_identity", "input_display", "row_identity", "object_position", "object_total"})
                    pair->facts[key] = selected->facts[key];
                pair->preferences = local.preferences; pair->ignore_masks = ignore_masks;
            }
            *output = std::move(pair); return;
        }
        throw ValidationError("This symbol changed. Compare your objects again.");
    }, [self, request, output, visits, receive = std::move(receive)](std::exception_ptr error, auto) {
        if (!self) return;
        QTimer::singleShot(0, self, [self, request] { if (self) self->selections_.erase(request); });
        QString problem;
        if (error) try { std::rethrow_exception(error); } catch (const std::exception& e) { problem = text(e.what()); }
        self->setProperty("selectionObjectVisits", QVariant::fromValue<qulonglong>(*visits));
        receive(*output, problem);
    });
}
void ProjectScores::cache_frame(std::shared_ptr<const ImageDiffFrame> frame,ProjectPage* page)
{
    for(auto it=frames_.begin();it!=frames_.end();)if(it.value().expired()){drivers_.remove(it.key());it=frames_.erase(it);}else ++it;
    const auto key=run_policy(*frame,frame->options);
    if(const auto previous=frames_.value(key).lock();previous&&previous->capture.epoch==frame->capture.epoch&&previous->capture.generation>frame->capture.generation)return;
    frames_[key]=frame;
    if(page)drivers_[key]=page;
    published_=std::move(frame);
}
std::shared_ptr<const ImageDiffFrame> ProjectScores::frame_for(std::shared_ptr<const ImageDiffFrame> basis) const
{
    if(!basis)return published_;
    const auto current=frames_.value(run_policy(*basis,basis->options)).lock();return current?current:basis;
}
std::shared_ptr<const ImageDiffFrame> ProjectScores::focused_frame() const
{
    for (const auto& frame : focused_frames_)
        if (!stale_focused_frames_.contains(frame.get()))
            return frame;
    return {};
}
std::vector<std::shared_ptr<const ImageDiffFrame>> ProjectScores::focused_frames() const
{
    auto frames = focused_frames_;
    std::erase_if(frames, [this](const auto& frame) { return stale_focused_frames_.contains(frame.get()); });
    return frames;
}
std::shared_ptr<const ImageDiffFrame> ProjectScores::focused_frame(const QString& path, const QString& member) const
{
    const auto frame = retained_focused_frame(path, member);
    return stale_focused_frames_.contains(frame.get()) ? nullptr : frame;
}
std::shared_ptr<const ImageDiffFrame> ProjectScores::retained_focused_frame(const QString& path, const QString& member) const
{
    for (const auto& frame : focused_frames_) {
        const auto& focus = *frame->options.focus_object;
        if (text(focus.first) != path)
            continue;
        const auto scope = frame->document["comparison_scope"].toObject();
        if (text(focus.second) == member || scope["member_identity"].toString() == member)
            return frame;
    }
    return {};
}
qsizetype same_symbol_row(const ImageDiffFrame& frame, const QJsonObject& old, const QString& path, const QString& member)
{
    const auto rows = frame.object_rows.constFind({path, member});
    if (rows == frame.object_rows.cend())
        return -1;
    const auto identity = old["row_identity"].toString();
    if (!identity.isEmpty())
        for (const auto index : *rows)
            if (frame.symbols[index].toObject()["row_identity"].toString() == identity)
                return index;
    const bool hashed = old["name_sha256"].isString();
    const auto name = old["name"].toString();
    if (!hashed && name.isEmpty())
        return -1;
    const auto old_index = old["base_symbol_index"].toInteger(-1);
    qsizetype best = -1;
    std::tuple<bool, bool, qint64> best_rank{};
    for (const auto index : *rows) {
        const auto facts = frame.symbols[index].toObject();
        // Only the object's own definitions: a row for an original symbol the object lacks can carry the same name.
        if (!facts["base_symbol_index"].isDouble() ||
            (hashed && facts["name_sha256"].isString() ? facts["name_sha256"] != old["name_sha256"]
                                                       : facts["name"].toString() != name))
            continue;
        const std::tuple<bool, bool, qint64> rank{facts["kind"] != old["kind"], facts["comdat"].toBool() != old["comdat"].toBool(),
                                                  std::abs(facts["base_symbol_index"].toInteger(-1) - old_index)};
        if (best < 0 || rank < best_rank) {
            best = index;
            best_rank = rank;
        }
    }
    return best;
}
std::optional<std::string> editable_name(const QJsonObject& row)
{
    const auto name = utf8(row["name"].toString());
    if (name.empty() || name.size() > 4096 || sha256(name) != utf8(row["name_sha256"].toString()) ||
        std::ranges::any_of(name, [](unsigned char c) { return c < 0x20 || c == 0x7f; }))
        return {};
    return name;
}
bool lost_pair(const QJsonObject& old, const QJsonObject& now)
{
    return !old["symbol_id"].toString().isEmpty() && now["base_symbol_index"].isDouble() &&
           now["symbol_id"].toString().isEmpty();
}
bool input_being_written(const QJsonObject& pending)
{
    return !pending["missing"].toBool() && !pending["unreadable"].toBool();
}
QString build_missing_object(const ImageDiffFrame& frame)
{
    const auto pending = frame.document["writing_inputs"].toArray();
    if (pending.isEmpty() || std::ranges::any_of(pending, [](const auto& value) { return input_being_written(value.toObject()); }))
        return {};
    if (pending.size() > 1)
        return QString("%1 objects are missing or could not be read. Build them").arg(pending.size());
    const auto item = pending.first().toObject();
    return item["path"].toString() + (item["missing"].toBool() ? " is missing. Build it" : " could not be read. Build it");
}
QString input_problem_label(const QJsonObject& facts)
{
    return facts["missing"].toBool() ? QString("missing") : facts["unreadable"].toBool() ? QString("unreadable")
                                                                                          : QString("being written");
}
InputReadProblem input_read_problem(const ImageDiffFrame& frame, const QString& path, const QString& member)
{
    using Kind = InputReadProblem::Kind;
    // A pending entry is for the whole file, so for every member of a library.
    for (const auto& value : frame.document["writing_inputs"].toArray())
        if (const auto input = value.toObject(); input["path"].toString() == path)
            return {input["missing"].toBool() ? Kind::Missing : input["unreadable"].toBool() ? Kind::Unreadable : Kind::Writing,
                    input["writing_problem"].toString()};
    bool file = false;
    for (const auto& value : frame.document["inputs"].toArray())
        if (const auto input = value.toObject(); input["path"].toString() == path) {
            file = true;
            if (input["member_identity"].toString() == member)
                return {};
        }
    for (const auto& value : frame.document["rejected_inputs"].toArray())
        if (const auto row = value.toObject(); row["path"].toString() == path &&
            (!row["member_identity"].isString() || row["member_identity"].toString() == member))
            return {Kind::Unreadable, path + " could not be read: " + row["error"].toString()};
    if (file && !member.isEmpty())
        return {Kind::Missing, "This object is not in " + path + " now. Build it to compare it again."};
    return {Kind::Missing, path + " is not in this comparison. Build it to compare it again."};
}
QString current_member(const ImageDiffFrame& frame, const QString& path, const QString& member, const QString& name)
{
    if (member.isEmpty() || name.isEmpty())
        return member;
    QString same;
    qsizetype matches = 0;
    for (const auto& value : frame.document["inputs"].toArray()) {
        const auto input = value.toObject();
        if (input["path"].toString() != path)
            continue;
        const auto identity = input["member_identity"].toString();
        if (identity == member)
            return member;
        if (input["member_name"].toString() == name) {
            same = identity;
            ++matches;
        }
    }
    return matches == 1 ? same : member;
}
namespace {
// A focused result is mostly its symbol details, its one object and its report, which is also parsed into the
// document. The mapping revision and the image are shared with the published comparison.
std::size_t focused_frame_bytes(const ImageDiffFrame& frame)
{
    const auto report = frame.native_report ? frame.native_report->json_bytes().size() : 0;
    return frame.details.retained_bytes() + frame.inputs.retained_bytes() + 2 * report;
}
// Two focused runs at their 128 MiB detail limit: the most the earlier limit of two results could retain.
constexpr std::size_t focused_frames_budget = 256 * 1024 * 1024;
// Each result from an older mapping keeps that revision alive. They cannot be shown, and only make a later check of
// their object quicker, so as many stay as before.
constexpr std::size_t focused_frames_on_older_mappings = 2;
}
void ProjectScores::remember_focused_frame(std::shared_ptr<const ImageDiffFrame> frame)
{
    const auto& focus = *frame->options.focus_object;
    const auto existing = retained_focused_frame(text(focus.first), text(focus.second));
    stale_focused_frames_.erase(existing.get());
    std::erase(focused_frames_, existing);
    focused_frames_.insert(focused_frames_.begin(), std::move(frame));
    // Each object's fresh result stays until its object or the mapping changes. Only memory drops the oldest.
    const auto& newest = *focused_frames_.front();
    std::size_t bytes = focused_frame_bytes(newest), older = 0;
    std::vector<std::shared_ptr<const ImageDiffFrame>> kept{focused_frames_.front()};
    for (auto at = std::next(focused_frames_.begin()); at != focused_frames_.end(); ++at) {
        const auto& retained = **at;
        const auto size = focused_frame_bytes(retained);
        const bool same_mapping = retained.capture.epoch == newest.capture.epoch &&
            retained.scores_generation == newest.scores_generation && retained.capture.source == newest.capture.source;
        if (size <= focused_frames_budget - std::min(bytes, focused_frames_budget) &&
            (same_mapping || older < focused_frames_on_older_mappings)) {
            bytes += size;
            older += same_mapping ? 0 : 1;
            kept.push_back(*at);
        } else
            stale_focused_frames_.erase(at->get());
    }
    focused_frames_ = std::move(kept);
}
void ProjectScores::invalidate_focused_frames(const QStringList& paths)
{
    // Notifications invalidate display without discarding the evidence a recheck needs.
    for (const auto& frame : focused_frames_)
        if (paths.contains(text(frame->options.focus_object->first)))
            stale_focused_frames_.insert(frame.get());
}
void ProjectScores::clear_focused_frames()
{
    stale_focused_frames_.clear();
    focused_frames_.clear();
}
std::shared_ptr<const ImageDiffFrame> ProjectScores::frame_for_row(const ProjectScoreRow& row) const
{
    const auto overlay = focused_frame(row.facts["input"].toString(), row.facts["member_identity"].toString());
    if (overlay && run_policy(*overlay, overlay->options) == run_policy(*row.frame, row.frame->options))
        return overlay;
    return frame_for(row.frame);
}
bool ProjectScores::project_row_actionable(const ProjectScoreRow& row) const
{
    if (!affected_driver_)
        return true;
    if (affected_driver_->comparison_queued_or_running() || affected_driver_->focus_inventory_dirty_)
        return false;
    if (!row.frame->options.focus_object)
        return !affected_driver_->project_scores_out_of_date_;
    const auto frame = focused_frame(row.facts["input"].toString(), row.facts["member_identity"].toString());
    return frame == row.frame && !row.facts["scores_out_of_date"].toBool() &&
           row.frame->document["comparison_scope"].toObject()["peer_inventory_complete"].toBool();
}
void ProjectScores::detached_publish(std::shared_ptr<ImageDiffFrame> frame)
{
    cache_frame(std::move(frame));emit changed();
}

void ProjectScores::prepare_actions(std::shared_ptr<const ImageDiffFrame> source,QObject* owner,
    std::function<void(std::shared_ptr<const ImageDiffFrame>,QString)> receive, ActionPreparation purpose,
    std::function<bool()> admit, std::function<void()> deferred)
{
    if(!source){receive({},"This comparison is no longer available. Compare your objects again.");return;}
    const bool module_review = purpose == ActionPreparation::ModuleReview;
    if (source->options.focus_object) {
        receive({}, "Choose Compare everything to prepare this review.");
        return;
    }
    if (module_review ? bool(source->inputs.create_module_capture()) : source->native_report && !source->native_report->name_proposals.digest.empty()) {
        receive(source, {});
        return;
    }
    const QPointer<QObject> alive(owner);
    if (!focused_) {
        if (deferred) deferred();
        else deferred_selections_[owner] = [this, source, alive, purpose, receive = std::move(receive)]() mutable {
            if (alive) prepare_actions(source, alive, std::move(receive), purpose);
        };
        return;
    }
    if(!source->inputs.fully_resident()){receive({},"The object data is no longer in the cache. Press Refresh to compare your objects again.");return;}
    const auto request=++selection_request_;auto& runner=selections_[request];runner=std::make_unique<LatestTaskRunner>("project-action-review",QThread::LowPriority);
    auto result = std::make_shared<std::shared_ptr<ImageDiffFrame>>();
    QPointer<ProjectScores> self(this);
    runner->submit([source, result, module_review, admit = std::move(admit)](std::stop_token stop) {
        if (admit && !admit()) return;
        auto frame = std::make_shared<ImageDiffFrame>(*source);
        NativeTaskControl control;control.stop_token=stop;auto options=source->options;
        options.previous_inputs=source->inputs;options.reuse_inputs=true;options.changed_only=false;options.previous_report.reset();
        if (!module_review)
            options.capture_name_proposals = true;
        if (module_review) {
            options.capture_create_module = true;
            // Preparing a review may finish after focus leaves. Use only the comparison's retained outputs.
            options.retained = source->inputs;
            options.rebind_retained = true;
        }
        auto report=diff::image_mode_report(source->capture.revision,*source->capture.image,options,&control);
        complete_run_frame(*frame,report,control,source.get());frame->native_report=std::make_shared<const diff::ImageModeReport>(std::move(report));
        *result = std::move(frame);
    },[self,alive,request,result,receive=std::move(receive),deferred=std::move(deferred)](std::exception_ptr error,auto){
        if(!self)return;QTimer::singleShot(0,self,[self,request]{if(self)self->selections_.erase(request);});if(!alive)return;
        if (!error && !*result && deferred) { deferred(); return; }
        QString problem;if(error)try{std::rethrow_exception(error);}catch(const std::exception& failure){problem=text(failure.what());}
        receive(std::move(*result),std::move(problem));
    });
}

bool ProjectScores::refresh_after_mapping(const ImageDiffFrame& basis) const
{
    const auto driver = drivers_.value(run_policy(basis, basis.options));
    return !driver || driver->automatic_->isChecked();
}

void ProjectScores::recompare(ImageContextCapture capture, bool changed_outputs, std::shared_ptr<const ImageDiffFrame> basis,QString refresh_input, bool by_hand)
{
    if (affected_driver_) {
        if (by_hand && refresh_input.isEmpty())
            affected_driver_->refresh(false, changed_outputs, by_hand);
        return;
    }
    const auto published=frame_for(basis);
    if(!focused_){deferred_basis_=std::move(basis);deferred_capture_=std::move(capture);deferred_outputs_|=changed_outputs;deferred_by_hand_|=by_hand;deferred_input_=std::move(refresh_input);return;}
    if (!published || !capture.problem.isEmpty()) return;
    if (!changed_outputs && published->capture.epoch == capture.epoch &&
        published->capture.generation == capture.generation && published->capture.source == capture.source)
        return;
    if (!changed_outputs && published->inputs_restored_from_disk && !published->inputs.fully_resident()) { emit unavailable("The object data is no longer in the cache. Press Refresh to compare your objects again."); return; }
    const auto policy = run_policy(*published, published->options);
    const auto driver = drivers_.value(policy);
    // The Project page can move to different inputs or criteria while a Symbol page still uses this frame.
    if (driver && driver->frame_ && refresh_input.isEmpty() &&
        run_policy(*driver->frame_, driver->frame_->options) == policy) {
        if (by_hand || (!driver->run_in_flight() && (changed_outputs || !driver->comparison_queued_or_running())))
            driver->refresh(false, changed_outputs, by_hand);
        return;
    }
    if (!published->inputs.valid() && !changed_outputs) { emit unavailable("The object data is no longer in the cache. Press Refresh to compare your objects again."); return; }
    if (!detached_runner_) detached_runner_ = std::make_unique<LatestTaskRunner>("project-scores-replay", QThread::LowPriority);
    if (!by_hand && (detached_runner_->active() || detached_runner_->pending())) return;
    const auto request = ++detached_request_;
    auto frame = std::make_shared<ImageDiffFrame>();
    frame->capture = std::move(capture); frame->selection_scope = published->selection_scope;
    frame->input_selection_request = published->input_selection_request;
    frame->options = published->options;
    auto options = published->options; options.previous_inputs = published->inputs;
    if (published->native_report)
        options.previous_report = native_report_history(published->native_report);
    frame->preferences = options.preferences.value_or(frame->capture.revision.diff_configuration().preferences());
    frame->masks = options.masks;
    options.reuse_inputs = !changed_outputs; options.changed_only = true;
    if(!refresh_input.isEmpty()){options.refresh_input=utf8(refresh_input);options.reuse_inputs=false;}
    options.comparison_work = std::make_shared<diff::ImageComparisonWorkPool>(options.comparison_cache);
    options.comparison_epoch = options.comparison_work->stats().epoch;
    options.comparison_revision = options.comparison_revision.value_or(0) + 1;
    options.normalization_revision = options.normalization_revision.value_or(0) + 1;
    frame->options = options;
    QPointer<ProjectScores> self(this);
    const auto previous = published;
    const auto released_writers = std::make_shared<std::set<std::filesystem::path>>();
    detached_runner_->submit([self, frame, options, previous, request, focused = &focused_, blocked = blocked_inputs_,
                              limit = write_wait_limit_, released_writers](std::stop_token stop) {
        NativeTaskControl control; control.stop_token = stop;
        const auto waiting = [self, request] {
            QMetaObject::invokeMethod(self.data(), [self, request] {
                if (self && self->detached_request_ == request)
                    emit self->unavailable("The object is being written.");
            });
        };
        auto wait = output_read_wait(control, *focused, waiting, blocked, limit);
        if (!blocked.empty()) wait.read_cleanly = [blocked, released_writers](const auto& path) {
            if (blocked.contains(path.lexically_normal())) released_writers->insert(path.lexically_normal());
        };
        const detail::ScopedOutputReadWait settle_at_open(wait);
        prepare_run_frame(*frame, control);
        auto comparison = options;
        comparison.previous_object_results = previous->object_results;
        auto run = diff::start_image_analysis(frame->capture.revision, *frame->capture.image, std::move(comparison),
                                              control, true, 1);
        std::optional<diff::ImageModeReport> replayed;
        while (run.next()) {
            const auto step = run.take_step();
            if (step.context && options.reuse_inputs && previous->native_report) {
                const auto changes = diff::image_revision_changes(previous->capture.revision, frame->capture.revision, 4096, &control);
                if (changes.global_observations_unchanged())
                    replayed = diff::replay_image_report(*previous->native_report, *step.context, changes, &control);
                if (replayed) break;
            }
        }
        auto report = replayed ? std::move(*replayed) : run.take_report();
        complete_run_frame(*frame, report, control, previous.get());
        ImageRunSlot retained; retained.source_admitted = bool(previous->native_report);
        retain_run_report(retained, std::move(report));
        frame->native_report = std::move(retained.native_report);
    }, [self, request, frame, previous, changed_outputs, refresh_input, by_hand, released_writers](std::exception_ptr error, auto) {
        if (!self || request != self->detached_request_) return;
        for (const auto &path : *released_writers)
            self->blocked_inputs_.erase(path);
        if (error) {
            try { std::rethrow_exception(error); }
            catch (const InputWaitInterrupted& wait) {
                if (!self->deferred_capture_) {
                    self->deferred_capture_ = frame->capture;
                    self->deferred_basis_ = previous;
                    self->deferred_outputs_ = changed_outputs;
                    self->deferred_by_hand_ = by_hand;
                    self->deferred_input_ = refresh_input;
                }
                if (wait.reason != InputWaitInterrupted::Unfocused) {
                    if (wait.reason == InputWaitInterrupted::Locked)
                        self->blocked_inputs_.insert(wait.path.lexically_normal());
                    emit self->unavailable(wait.message());
                }
            }
            catch (const TaskCancelled&) { emit self->unavailable("Comparison cancelled. Press Refresh to compare your objects again."); }
            catch (const std::exception& failure) { emit self->unavailable(text(failure.what()) + " Press Refresh to try again."); }
            return;
        }
        frame->options.refresh_input.reset();
        if (!refresh_input.isEmpty() && self->frame_for(previous) != previous)
            return;
        self->detached_publish(frame);
    });
}

void ProjectRunTimes::add(std::string_view part, std::chrono::nanoseconds time, std::uint64_t count)
{
    const std::lock_guard lock(mutex);
    auto at = parts.find(part);
    if (at == parts.end())
        at = parts.emplace(std::string(part), Part{}).first;
    at->second.count += count;
    at->second.time += time;
}
}
