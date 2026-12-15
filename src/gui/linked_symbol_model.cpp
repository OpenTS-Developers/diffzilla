#include "project_data_problem.hpp"
#include "linked_symbol_model.hpp"
#include "symbol_names.hpp"
#include "diff_chrome.hpp"
#include "diff_rows.hpp"
#include "diffzilla/diff_report.hpp"
#include "theme.hpp"
#include <QBrush>
#include "diffzilla/model.hpp"
#include "diff_linked_workbench.hpp"
#include "diff_project.hpp"
#include "diff_report_json.hpp"
#include "diff_report_project.hpp"
#include <QColor>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QSet>
#include <QThread>
#include <algorithm>
#include <cmath>
#include <limits>
#include <numeric>
#include <map>
#include <tuple>
#include <set>
namespace diffzilla::gui
{
namespace
{
QString text(std::string_view s) { return QString::fromUtf8(s.data(), static_cast<qsizetype>(s.size())); }
// A report value as Qt reads it from the report's text.
class QtValue
{
  public:
    QtValue() = default;
    explicit QtValue(QJsonValue value) : value_(std::move(value)) {}
    bool isUndefined() const { return value_.isUndefined(); }
    bool isNull() const { return value_.isNull(); }
    bool isString() const { return value_.isString(); }
    bool isBool() const { return value_.isBool(); }
    bool isDouble() const { return value_.isDouble(); }
    bool isObject() const { return value_.isObject(); }
    bool isArray() const { return value_.isArray(); }
    QString toString() const { return value_.toString(); }
    bool toBool() const { return value_.toBool(); }
    double toDouble() const { return value_.toDouble(); }
    qint64 toInteger(qint64 fallback) const { return value_.toInteger(fallback); }
    QtValue toObject() const { return QtValue(QJsonValue(value_.toObject())); }
    QtValue toArray() const { return QtValue(QJsonValue(value_.toArray())); }
    QtValue operator[](const char* key) const { return QtValue(value_.toObject().value(QLatin1StringView(key))); }
    bool contains(const char* key) const { return value_.toObject().contains(QLatin1StringView(key)); }
    qsizetype size() const { return value_.toArray().size(); }
    QtValue at(qsizetype n) const { return QtValue(value_.toArray().at(n)); }
    bool equals(const QString& s) const { return value_ == QJsonValue(s); }

  private:
    QJsonValue value_;
};
// A value of the report's tree as QtValue gives it from the text the tree writes. Writing replaces bytes that
// are not UTF-8 and writes a number that is not finite as null. Qt reads a whole number written without a
// fraction as an integer when it fits in 64 bits, and any other number as a double.
class TreeValue
{
  public:
    TreeValue() = default;
    explicit TreeValue(const nlohmann::json* value) : value_(value) {}
    bool isUndefined() const { return !value_; }
    bool isNull() const { return value_ && diff::report_json::written_null(*value_); }
    bool isString() const { return value_ && value_->is_string(); }
    bool isBool() const { return value_ && value_->is_boolean(); }
    bool isDouble() const { return value_ && diff::report_json::written_number(*value_); }
    bool isObject() const { return value_ && value_->is_object(); }
    bool isArray() const { return value_ && value_->is_array(); }
    QString toString() const
    {
        if (!isString())
            return {};
        const auto& s = value_->get_ref<const std::string&>();
        return diff::report_json::written_unchanged(s) ? text(s) : text(diff::report_json::written_string(s));
    }
    bool toBool() const { return isBool() && value_->get<bool>(); }
    double toDouble() const { return isDouble() ? value_->get<double>() : 0.0; }
    qint64 toInteger(qint64 fallback) const
    {
        if (!isDouble())
            return fallback;
        if (value_->is_number_unsigned()) {
            const auto n = value_->get<std::uint64_t>();
            return n <= static_cast<std::uint64_t>(std::numeric_limits<qint64>::max()) ? static_cast<qint64>(n)
                                                                                        : fallback;
        }
        if (value_->is_number_integer())
            return value_->get<std::int64_t>();
        const auto n = value_->get<double>();
        return n >= -9223372036854775808.0 && n < 9223372036854775808.0 && std::trunc(n) == n ? static_cast<qint64>(n)
                                                                                                : fallback;
    }
    TreeValue toObject() const { return isObject() ? *this : TreeValue(); }
    TreeValue toArray() const { return isArray() ? *this : TreeValue(); }
    TreeValue operator[](const char* key) const
    {
        if (!isObject())
            return {};
        const auto at = value_->find(key);
        return at == value_->end() ? TreeValue() : TreeValue(&*at);
    }
    bool contains(const char* key) const { return isObject() && value_->contains(key); }
    qsizetype size() const { return isArray() ? static_cast<qsizetype>(value_->size()) : 0; }
    TreeValue at(qsizetype n) const { return TreeValue(&(*value_)[static_cast<std::size_t>(n)]); }
    bool equals(const QString& s) const { return isString() && toString() == s; }

  private:
    const nlohmann::json* value_ = nullptr;
};
template <class Value> QString string(const Value& o, const char* key, qsizetype limit = 4096)
{
    const auto v = o[key];
    if (v.isUndefined() || v.isNull())
        return {};
    if (!v.isString())
        throw ValidationError(internal_error("Linked browser string has an invalid type"));
    const auto result = v.toString();
    if (result.size() > limit || result.contains(QChar(0)))
        throw ValidationError(internal_error("Linked browser string is oversized or contains NUL"));
    return result;
}
template <class Value> std::optional<double> score(const Value& o, const char* key)
{
    const auto v = o[key];
    if (v.isNull() || v.isUndefined())
        return {};
    if (!v.isDouble() || !std::isfinite(v.toDouble()) || v.toDouble() < 0 || v.toDouble() > 100)
        throw ValidationError(internal_error("Linked browser score is invalid"));
    return v.toDouble();
}
template <class Value> std::optional<quint64> integer(const Value& o, const char* key)
{
    const auto v = o[key];
    if (v.isNull() || v.isUndefined())
        return {};
    const auto n = v.toInteger(-1);
    if (!v.isDouble() || n < 0 || v.toDouble() != static_cast<double>(n))
        throw ValidationError(internal_error("Linked browser count or address is invalid"));
    return static_cast<quint64>(n);
}
QString percent(std::optional<double> n) { return n ? QString::number(*n, 'f', 2) + "%" : "unavailable"; }
template <class Value> std::optional<qint64> delta(const Value& object, const char* key)
{
    const auto value = object[key];
    if (value.isUndefined() || value.isNull())
        return {};
    const auto n = value.toInteger(std::numeric_limits<qint64>::min());
    if (!value.isDouble() || n < -qint64{0x100000000} || n > qint64{0x100000000} ||
        value.toDouble() != static_cast<double>(n))
        throw ValidationError(internal_error("Linked browser layout delta is invalid"));
    return n;
}
QString signed_count(std::optional<qint64> n)
{
    return n ? (*n > 0 ? "+" : "") + QString::number(*n) : QString("unavailable");
}
QString rva_text(std::optional<quint32> n) { return n ? "0x" + QString::number(*n, 16) : QString("unavailable"); }
QString count(std::optional<quint64> n) { return n ? QString::number(*n) : "unavailable"; }
template <class Value> void notes(QStringList& lines, const Value& o, const char* key)
{
    const auto v = o[key];
    if (v.isNull() || v.isUndefined())
        return;
    if (!v.isArray())
        throw ValidationError(internal_error("Linked browser diagnostics have an invalid type"));
    const auto a = v.toArray();
    for (qsizetype n = 0; n < std::min(qsizetype{8}, a.size()); ++n) {
        if (!a.at(n).isString())
            throw ValidationError(internal_error("Linked browser diagnostic is not text"));
        lines.push_back(a.at(n).toString().left(1024));
    }
    if (a.size() > 8)
        lines.push_back("The full report has more diagnostics.");
}
// The checks made before a report is read, in the order every form of the report meets them.
bool check_capture(std::size_t bytes, const LinkedSymbolIdentity& identity, const NativeTaskControl* control,
                   LinkedSymbolProjection kind)
{
    detail::task_checkpoint(control);
    if (kind != LinkedSymbolProjection::Report && kind != LinkedSymbolProjection::UnitProgress)
        throw ValidationError(internal_error("Linked browser projection kind is invalid"));
    const bool provisional = kind == LinkedSymbolProjection::UnitProgress;
    if (provisional && bytes > 8 * 1024 * 1024)
        throw ExportLimitError(too_large("Linked unit progress exceeds the 8 MiB browser limit"));
    if (identity.project.empty() || identity.project.size() > 1024 * 1024)
        throw ValidationError(internal_error("Linked browser project identity is missing or oversized"));
    for (const auto* s : {&identity.revision, &identity.original, &identity.linked})
        if (s->empty() || s->size() > 4096)
            throw ValidationError(internal_error("Linked browser context is missing or oversized"));
    return provisional;
}
} // namespace
// Reads the symbol rows from a report that is either Qt's reading of its text or its tree.
struct LinkedSymbolReport {
    template <class Value>
    static std::shared_ptr<const LinkedSymbolSnapshot> capture(const Value& document, const LinkedSymbolIdentity& identity,
                                                               const NativeTaskControl* control, bool provisional);
};
QString LinkedSymbolRow::part_label() const
{
    return "Part of " + printable_symbol_name(function_storage_owner_name).left(256);
}
std::shared_ptr<const LinkedSymbolSnapshot> capture_linked_symbol_rows(std::string_view public_json,
                                                                       const LinkedSymbolIdentity& public_identity,
                                                                       const NativeTaskControl* control,
                                                                       LinkedSymbolProjection kind)
{
    const bool provisional = check_capture(public_json.size(), public_identity, control, kind);
    const std::string json(public_json);
    const auto identity = public_identity;
    detail::task_progress(control, "linked-browser-input-sealed", 0, 1);
    QJsonParseError error;
    const auto parsed =
        QJsonDocument::fromJson(QByteArray::fromRawData(json.data(), static_cast<qsizetype>(json.size())), &error);
    if (error.error != QJsonParseError::NoError || !parsed.isObject())
        throw ValidationError(internal_error("Could not read the linked symbol report"));
    return LinkedSymbolReport::capture(QtValue(QJsonValue(parsed.object())), identity, control, provisional);
}
std::shared_ptr<const LinkedSymbolSnapshot> capture_linked_symbol_rows(const QJsonDocument& document, std::size_t bytes,
                                                                       const LinkedSymbolIdentity& public_identity,
                                                                       const NativeTaskControl* control,
                                                                       LinkedSymbolProjection kind)
{
    const bool provisional = check_capture(bytes, public_identity, control, kind);
    const auto identity = public_identity;
    detail::task_progress(control, "linked-browser-input-sealed", 0, 1);
    // QJsonDocument::fromJson gives a null document for text it cannot read.
    if (!document.isObject())
        throw ValidationError(internal_error("Could not read the linked symbol report"));
    return LinkedSymbolReport::capture(QtValue(QJsonValue(document.object())), identity, control, provisional);
}
std::shared_ptr<const LinkedSymbolSnapshot> capture_linked_symbol_rows(const diff::ProjectReport& report,
                                                                       const LinkedSymbolIdentity& public_identity,
                                                                       const NativeTaskControl* control)
{
    if (!report.document)
        return capture_linked_symbol_rows(report.json, public_identity, control);
    check_capture(0, public_identity, control, LinkedSymbolProjection::Report);
    const auto identity = public_identity;
    detail::task_progress(control, "linked-browser-input-sealed", 0, 1);
    if (!report.document->is_object())
        throw ValidationError(internal_error("Could not read the linked symbol report"));
    return LinkedSymbolReport::capture(TreeValue(&*report.document), identity, control, false);
}
template <class Value>
std::shared_ptr<const LinkedSymbolSnapshot> LinkedSymbolReport::capture(const Value& document,
                                                                        const LinkedSymbolIdentity& identity,
                                                                        const NativeTaskControl* control,
                                                                        bool provisional)
{
    // One unit's progress update is small by nature. A whole report is as large as the project.
    const std::size_t retained = provisional ? 64 * 1024 * 1024 : std::numeric_limits<std::size_t>::max();
    const auto project = document["project"].toObject(), image = document["image"].toObject(),
               linked = document["linked_inputs"].toObject();
    const bool schema =
        provisional ? document["schema"].equals("diffzilla.project-unit-progress") &&
                          document["schema_version"].toInteger(-1) == 1 && document["stage"].equals("compared") &&
                          document["provisional"].isBool() && document["provisional"].toBool() &&
                          document["threshold_ready"].isBool() && !document["threshold_ready"].toBool()
                    : document["schema"].equals("diffzilla.diff-report") &&
                          document["schema_version"].toInteger(-1) == diff::unit_report_version;
    if (!schema || !document["mode"].equals("linked") || !project["id"].equals(text(identity.project)) ||
        !project["project_digest"].equals(text(identity.revision)) || !image["sha256"].equals(text(identity.original)) ||
        !linked["image_sha256"].equals(text(identity.linked)))
        throw ValidationError(project_data_problem("The linked symbol report is for a different project or different images"));
    if (!document["symbols"].isArray() || !document["units"].isArray())
        throw ValidationError(internal_error("Linked browser report has no symbol or unit array"));
    const auto records = document["symbols"].toArray();
    const auto unit_id = provisional ? string(document, "unit_id") : QString{};
    std::size_t progress_index = 0, progress_count = 0;
    if (provisional) {
        const auto index = integer(document, "unit_index"), count = integer(document, "unit_count"),
                   completed = integer(document, "completed_units"), rows = integer(document, "row_count");
        if (!index || !count || !*count || *index >= *count || !completed ||
            *completed != *index + 1 || !rows || *rows != static_cast<quint64>(records.size()) || unit_id.isEmpty() ||
            document["units"].toArray().size() != 1 ||
            string(document["units"].toArray().at(0).toObject(), "id") != unit_id)
            throw ValidationError(internal_error("Linked unit progress has inconsistent scope or counts"));
        progress_index = static_cast<std::size_t>(*index);
        progress_count = static_cast<std::size_t>(*count);
    }
    auto out = std::shared_ptr<LinkedSymbolSnapshot>(new LinkedSymbolSnapshot);
    out->retained_ = provisional ? 4096 : 65536;
    const auto charge = [&](std::size_t n) {
        if (n > retained - out->retained_)
            throw ExportLimitError(too_large("Linked browser exceeds its display retention bound"));
        out->retained_ += n;
    };
    out->provisional_ = provisional;
    out->progress_index_ = progress_index;
    out->progress_count_ = progress_count;
    out->updated_units_ = provisional ? 1 : 0;
    charge(256 + 4 * (identity.project.size() + identity.revision.size() + identity.original.size() +
                      identity.linked.size()));
    out->identity_ = identity;
    out->rows_.reserve(static_cast<std::size_t>(records.size()));
    charge(static_cast<std::size_t>(records.size()) * (sizeof(LinkedSymbolRow) + sizeof(std::size_t)));
    QSet<QString> units;
    const auto unit_values = document["units"].toArray();
    for (qsizetype n = 0; n < unit_values.size(); ++n) {
        const auto value = unit_values.at(n);
        detail::task_checkpoint(control);
        if (!value.isObject())
            throw ValidationError(internal_error("Linked browser unit is not an object"));
        const auto id = string(value.toObject(), "id");
        if (id.isEmpty() || units.contains(id))
            throw ValidationError(internal_error("Linked browser unit identity is missing or repeated"));
        charge(256 + 2 * static_cast<std::size_t>(id.size()));
        units.insert(id);
        out->units_.push_back(id);
    }
    out->units_.sort(Qt::CaseSensitive);
    std::set<std::pair<QString, QString>> keys;
    for (qsizetype n = 0; n < records.size(); ++n) {
        const auto value = records.at(n);
        detail::task_checkpoint(control);
        if (!value.isObject())
            throw ValidationError(internal_error("Linked browser record is not an object"));
        const auto o = value.toObject();
        LinkedSymbolRow r;
        r.id = string(o, "id", 2 * 1024 * 1024);
        r.unit = string(o, "unit_id");
        if (r.id.isEmpty() || !units.contains(r.unit) || !keys.emplace(r.unit, r.id).second)
            throw ValidationError(internal_error("Linked browser scope identity is missing, repeated or outside its unit"));
        if (provisional && r.unit != unit_id)
            throw ValidationError(internal_error("Linked unit progress contains another unit's rows"));
        r.name = string(o, "name", 1024 * 1024);
        r.base_name = string(o, "base_name", 1024 * 1024);
        r.input = string(o, "linked_input_id", 1024 * 1024);
        r.state = string(o, "state");
        r.kind = string(o, "kind");
        r.disposition = string(o, "disposition");
        if (!o["count_symbol"].isBool())
            throw ValidationError(internal_error("Linked browser record has no logical-definition classification"));
        r.logical = o["count_symbol"].toBool();
        const auto emission = string(o, "emission_id", 1024 * 1024);
        r.selector = emission.isEmpty() ? string(o, "symbol_id", 1024 * 1024) : emission;
        r.comparable = r.logical && !r.selector.isEmpty() && r.id == "definition:" + r.selector;
        r.paired_by_links = o["pairing_rule"].toString() == QLatin1String("link");
        if (o["numbered_unpaired"].toBool())
            r.comparable = false;
        r.strict = score(o, "strict_percent");
        r.code = score(o, "code_only_percent");
        r.function_storage_owner = string(o, "function_storage_owner_id", 1024 * 1024);
        r.function_storage_owner_name = string(o, "function_storage_owner_name", 1024 * 1024);
        if (r.function_part() && (r.logical || r.selector.isEmpty() || r.selector == r.function_storage_owner ||
                                  r.disposition != "view" || r.kind != "data" || r.strict || r.code))
            throw ValidationError(internal_error("Linked function storage row has inconsistent classification"));
        r.effective_strict = r.strict;
        r.effective_code = r.code;
        const auto masked = o["masked_measures"];
        if (!masked.isNull() && !masked.isUndefined()) {
            if (!masked.isObject())
                throw ValidationError(internal_error("Linked browser masked measures are not an object"));
            r.effective_strict = score(masked.toObject(), "strict_percent");
            r.effective_code = score(masked.toObject(), "code_only_percent");
        }
        const auto original_bytes = integer(o, "coverage_target_bytes"),
                   linked_bytes = integer(o, "coverage_base_bytes");
        if (!original_bytes || !linked_bytes)
            throw ValidationError(internal_error("Linked browser record has no scored-byte counts"));
        r.original_bytes = *original_bytes;
        r.linked_bytes = *linked_bytes;
        r.mapping_causes = integer(o, "mapping_causes");
        if (const auto rva = integer(o, "target_rva")) {
            if (*rva > std::numeric_limits<quint32>::max())
                throw ValidationError(internal_error("Linked browser original RVA exceeds PE32"));
            r.original_rva = static_cast<quint32>(*rva);
        }
        if (const auto rva = integer(o, "base_rva")) {
            if (*rva > std::numeric_limits<quint32>::max())
                throw ValidationError(internal_error("Linked browser rebuilt RVA exceeds PE32"));
            r.linked_rva = static_cast<quint32>(*rva);
        }
        QStringList lines;
        if (r.function_part()) {
            lines = {r.part_label(), "Original raw name: " + r.name, "Original RVA: " + rva_text(r.original_rva),
                     "Original size: " + count(integer(o, "target_bytes")) + " bytes",
                     "Compared with the owning function, without a separate score."};
        } else lines = {
            "Scope: " + r.id,
            "Object: " + r.unit,
            "Selector: " + r.selector,
            "Original raw name: " + r.name,
            "Linked raw name: " + r.base_name,
            "Input: " + r.input,
            "Raw state: " + r.state,
            "Disposition: " + r.disposition,
            "Raw: " + percent(r.strict) + " strict / " + percent(r.code) + " code-only",
            "Effective: " + percent(r.effective_strict) + " strict / " + percent(r.effective_code) + " code-only",
            "Original / linked scored bytes: " + count(r.original_bytes) + " / " + count(r.linked_bytes),
            "Original / linked size: " + count(integer(o, "target_bytes")) + " / " +
                count(integer(o, "base_bytes")),
            "Mapping causes: " + count(r.mapping_causes),
            QString("Analysis complete: %1; size confirmed: %2; section matches: %3")
                .arg(o["analysis_complete"].toBool() ? "yes" : "no", o["extent_confirmed"].toBool() ? "yes" : "no",
                     o["placement_matches"].toBool() ? "yes" : "no")};
        const auto layout_value = o["linked_layout"];
        if (!layout_value.isUndefined() && !layout_value.isNull()) {
            if (!layout_value.isObject())
                throw ValidationError(internal_error("Linked browser layout is not an object"));
            const auto layout = layout_value.toObject();
            const auto coordinate = [](const Value& location) -> std::optional<quint32> {
                const auto n = integer(location, "rva");
                if (!n)
                    return {};
                if (*n > std::numeric_limits<quint32>::max())
                    throw ValidationError(internal_error("Linked browser layout RVA exceeds PE32"));
                return static_cast<quint32>(*n);
            };
            const auto target_rva = coordinate(layout["target"].toObject());
            const auto base_rva = coordinate(layout["base"].toObject());
            if (target_rva)
                r.original_rva = target_rva;
            if (base_rva)
                r.linked_rva = base_rva;
            r.rva_delta = delta(layout, "rva_delta");
            r.declared_size_delta = delta(layout, "declared_size_delta");
            if (r.declared_size_delta && (!layout["paired"].isBool() || !layout["paired"].toBool()))
                throw ValidationError(internal_error("The linked symbol report gives a size difference for a symbol with no pair"));
            if (r.rva_delta && (!layout["paired"].isBool() || !layout["paired"].toBool() || !target_rva || !base_rva ||
                                *r.rva_delta != qint64{*base_rva} - *target_rva))
                throw ValidationError(internal_error("Linked browser layout delta disagrees with the paired starts"));
            r.layout_difference =
                (r.rva_delta && *r.rva_delta != 0) || (r.declared_size_delta && *r.declared_size_delta != 0);
            const auto order = layout["relative_order"].toObject();
            const auto inverted = order["inverted"], ties = order["start_ties_changed"];
            if (inverted.isBool() != ties.isBool())
                throw ValidationError(internal_error("Linked browser relative order flags disagree on availability"));
            if ((!inverted.isNull() && !inverted.isUndefined() && !inverted.isBool()) ||
                (!ties.isNull() && !ties.isUndefined() && !ties.isBool()))
                throw ValidationError(internal_error("Linked browser relative order flags are invalid"));
            if (inverted.isBool() && ties.isBool()) {
                const auto scope = string(order, "scope");
                if (scope != "selected-paired-inventory" && scope != "unit-provisional")
                    throw ValidationError(internal_error("Linked browser relative order scope is invalid"));
                r.order_difference = inverted.toBool() || ties.toBool();
                r.layout_difference |= r.order_difference;
                if (!layout["paired"].toBool() || !target_rva || !base_rva || !integer(order, "target_start_group") ||
                    !integer(order, "base_start_group"))
                    throw ValidationError(internal_error("Linked browser relative order has no paired starts"));
                r.start_order = inverted.toBool() ? "inverted" : "no known inversion";
                if (ties.toBool())
                    r.start_order += "; ties changed";
            }
            lines << "Layout RVA delta (linked - original): " + signed_count(r.rva_delta)
                  << "Layout original / linked RVA: " + rva_text(target_rva) + " / " + rva_text(base_rva)
                  << "Layout declared-size delta: " + signed_count(r.declared_size_delta)
                  << "Paired-start order: " + (r.start_order.isEmpty() ? "unavailable" : r.start_order)
                  << "Order scope: " + string(order, "scope") + ". This shows order within the listed pairs."
                  << "Original / linked dense start groups: " + count(integer(order, "target_start_group")) + " / " +
                         count(integer(order, "base_start_group"))
                  << "Layout original / linked declared bytes: " +
                         count(integer(layout["target"].toObject(), "declared_bytes")) + " / " +
                         count(integer(layout["base"].toObject(), "declared_bytes"))
                  << QString("Layout size equality: ") + (layout["size_equal"].isBool()
                                                              ? (layout["size_equal"].toBool() ? "equal" : "different")
                                                              : "unconfirmed")
                  << "Observed layout does not change code/data scores.";
        }
        if (!r.function_part() && !r.comparable)
            lines.push_back(r.logical ? "No original definition selector is available."
                                      : "This row shows coverage within another symbol.");
        const auto data = o["data_measures"].toObject();
        for (const auto* key :
             {"value_bytes", "equal_value_bytes", "relocated_fields", "equal_fields", "mapping_only_fields"})
            if (data.contains(key))
                lines.push_back(QString::fromLatin1(key) + ": " + count(integer(data, key)));
        if (masked.isObject())
            lines.push_back(
                "Masked original / linked bytes: " + count(integer(masked.toObject(), "target_masked_bytes")) + " / " +
                count(integer(masked.toObject(), "base_masked_bytes")) +
                ". Masks add no exact credit.");
        notes(lines, o, "diagnostics");
        notes(lines, o, "annotations");
        if (provisional)
            lines.prepend("This object's result may change until every object is compared.");
        r.details = lines.join('\n').left(16384);
        for (const auto* s : {&r.id, &r.unit, &r.name, &r.base_name, &r.selector, &r.input, &r.state, &r.kind,
                              &r.disposition, &r.details, &r.start_order, &r.function_storage_owner, &r.function_storage_owner_name})
            charge(128 + 4 * static_cast<std::size_t>(s->size()));
        out->logical_ += r.logical;
        out->rows_.push_back(std::move(r));
    }
    out->index_rows(control);
    for (const auto& row : out->rows_) {
        detail::task_checkpoint(control);
        if (!row.function_part()) continue;
        const auto owner = out->find(row.unit, "definition:" + row.function_storage_owner);
        if (!owner || !out->rows_[*owner].logical || out->rows_[*owner].kind != "code")
            throw ValidationError(internal_error("Linked function storage row has no owning function in its object"));
    }
    detail::task_progress(control, "linked-browser-ready", out->rows_.size(), out->rows_.size());
    return out;
}
std::shared_ptr<const LinkedSymbolSnapshot>
capture_linked_symbol_inventory(const ProjectReadView& public_model, const diff::LinkedWorkbenchSource& public_source,
                                LinkedInventoryLimits limits, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto model = public_model;
    const auto source = public_source;
    const auto& image = source.original();
    if (!limits.rows || !limits.retained_bytes || !limits.work)
        throw ValidationError(internal_error("Linked inventory limits are invalid"));
    if (!model.structurally_validated() || model.image().sha256 != image.sha256() ||
        model.image().image_base != image.image_base() || model.image().image_size != image.image_size())
        throw ValidationError("Choose the original executable (File > Choose executable…).");
    const auto work = [&](std::uint64_t count) {
        detail::task_checkpoint(control);
        if (count > limits.work)
            throw ExportLimitError(too_large("Linked inventory work limit exceeded"));
        limits.work -= static_cast<std::size_t>(count);
    };
    auto out = std::shared_ptr<LinkedSymbolSnapshot>(new LinkedSymbolSnapshot);
    out->inventory_ = true;
    const auto charge = [&](std::uint64_t count) {
        if (count > limits.retained_bytes - out->retained_)
            throw ExportLimitError(too_large("Linked inventory display retention limit exceeded"));
        out->retained_ += static_cast<std::size_t>(count);
    };
    charge(65536);
    charge(256 +
           4ull * (model.id().size() + model.digest().size() + image.sha256().size() + source.image().sha256().size()));
    out->identity_ = {model.id(), model.digest(), image.sha256(), source.image().sha256()};
    // Cheap immutable handles are owned before callbacks can replace the callers.
    detail::task_progress(control, "linked-inventory-owned", 0, 1);
    const auto units = diff::project_comparison_units(model, control);
    if (const auto* bound = source.project_source())
        for (const auto& input : bound->evidence().objects) {
            work(1);
            if (!input.input.comparison_unit.empty() &&
                resolve_comparison_unit(model, input.input.comparison_unit).id != input.input.comparison_unit)
                throw ValidationError("The Objects list has an unknown object ID. Fix the ID in the list, then press Refresh.");
        }
    const auto routes = diff::project_replica_routes(model, image, control);
    // A retained view's rows keep no ID index; the project's fixed index answers for them.
    const auto names = model.fixed_name_index();
    const auto find = [&]<class T>(const ProjectRecords<T>& rows, std::string_view id) -> const T* {
        work(rows.has_id_index() || (names && name_indexed_by_id<T>) ? 1 : rows.size());
        return find_by_id(names.get(), rows, id);
    };
    const auto value = [&](std::string_view s, std::size_t maximum = 1024 * 1024) {
        if (s.size() > maximum || s.find('\0') != s.npos)
            throw ValidationError(project_data_problem("Linked inventory text exceeds display bounds or contains NUL"));
        charge(128 + 8ull * s.size());
        auto result = text(s);
        const auto round_trip = result.toUtf8();
        if (std::string_view(round_trip.constData(), static_cast<std::size_t>(round_trip.size())) != s)
            throw ValidationError(project_data_problem("Linked inventory text is not valid UTF-8"));
        return result;
    };
    std::set<std::pair<StableId, StableId>> seen;
    std::size_t completed = 0;
    const bool indexed = names != nullptr;
    for (const auto& unit : units) {
        work(1);
        // Admit selector loops and linear record lookups before the helper walks. With the project's
        // index the helper reads only this unit's symbols, which the rows below charge; without one
        // it walks every emission and group, and every symbol for a unit that owns its layout.
        const bool owns = comparison_unit_owns_layout(model, unit);
        if (!indexed)
            work(2ull * model.fold_emissions().size() + model.fold_groups().size() + (owns ? model.symbols().size() : 0));
        const auto linear = [&](std::size_t queries, std::size_t rows) {
            if (queries && rows > limits.work / queries)
                throw ExportLimitError(too_large("Linked inventory linear lookup work limit exceeded"));
            work(static_cast<std::uint64_t>(queries) * rows);
        };
        if (!indexed && !model.fold_members().has_id_index())
            linear(model.fold_emissions().size(), model.fold_members().size());
        if (!indexed && owns && !model.contributions().has_id_index())
            linear(model.symbols().size(), model.contributions().size());
        const auto selectors = diff::project_definition_selectors(model, unit, routes.get(), owns, control);
        charge(1024 + 8ull * (unit.id.size() + unit.module_id.size() + unit.name.size() + unit.object_path.size() +
                              unit.translation_unit.size() + unit.source_view.size() + unit.provenance.size()));
        out->units_.push_back(value(unit.id, 4096));
        const auto selected = source.project_source() ? source.project_source()->input(unit.id) : std::nullopt;
        for (const auto& selector : selectors) {
            work(1);
            if (out->rows_.size() >= limits.rows)
                throw ExportLimitError(too_large("Linked inventory row limit exceeded"));
            charge(2048 + 4ull * (unit.id.size() + selector.size()));
            if (!seen.emplace(unit.id, selector).second)
                throw ValidationError(project_data_problem("Linked inventory contains a repeated unit/definition identity"));
            LinkedSymbolRow row;
            row.id = "definition:" + value(selector);
            row.selector = value(selector);
            row.unit = value(unit.id, 4096);
            row.logical = row.comparable = true;
            row.state = selected ? "pending" : "input-unavailable";
            row.disposition = "not analysed";
            if (const auto* symbol = find(model.symbols(), selector)) {
                row.name = value(symbol->name);
                row.kind = symbol->kind == SymbolKind::Function ? "code" : "data";
                if (symbol->rva)
                    row.original_rva = symbol->rva->value;
            } else if (const auto* emission = find(model.fold_emissions(), selector)) {
                const auto* member = find(model.fold_members(), emission->member_id);
                const auto* group = member ? find(model.fold_groups(), member->group_id) : nullptr;
                if (!emission->enabled || emission->unit_id != unit.id || !member || !group)
                    throw ValidationError(project_data_problem("Linked inventory has an unavailable folded emission"));
                row.name = value(member->name);
                row.kind = "code";
                row.original_rva = group->start.value;
            } else
                throw ValidationError(project_data_problem("Linked inventory definition selector is unavailable"));
            if (selected)
                row.input = value(source.project_source()->evidence().objects[*selected].input.id);
            row.details = "Defined, no score: not compared yet.\nUnit: " + row.unit +
                          "\nSelector: " + row.selector + "\nMapped raw name: " + row.name +
                          "\nInput: " + row.input +
                          "\nThe comparison checks saved pairs and sizes. The report "
                          "can show data at addresses inside another symbol as coverage.";
            charge(512 + 4ull * row.details.size());
            if (!selected)
                row.details += "\nThis object has no assigned linked input to compare.";
            out->rows_.push_back(std::move(row));
        }
        detail::task_progress(control, "linked-inventory-unit", ++completed, units.size());
    }
    out->index_rows(control);
    detail::task_progress(control, "linked-inventory-ready", out->rows_.size(), out->rows_.size());
    return out;
}
void LinkedSymbolSnapshot::index_rows(const NativeTaskControl* control)
{
    order_.resize(rows_.size());
    std::iota(order_.begin(), order_.end(), 0);
    std::size_t work = 0;
    std::ranges::sort(order_, [&](auto a, auto b) {
        if (!(++work % 1024))
            detail::task_checkpoint(control);
        return std::tie(rows_[a].unit, rows_[a].id) < std::tie(rows_[b].unit, rows_[b].id);
    });
    detail::task_checkpoint(control);
}
std::optional<std::size_t> LinkedSymbolSnapshot::find(const QString& unit, const QString& scope) const noexcept
{
    if (!groups_.empty()) {
        const auto group = std::lower_bound(groups_.begin(), groups_.end(), unit,
                                            [](const auto& g, const QString& key) { return g->unit < key; });
        if (group == groups_.end() || (*group)->unit != unit)
            return {};
        const auto leaf = (*group)->source->find(unit, scope);
        if (!leaf)
            return {};
        const auto at = std::lower_bound((*group)->indices.begin(), (*group)->indices.end(), *leaf);
        if (at == (*group)->indices.end() || *at != *leaf)
            return {};
        return prefixes_[static_cast<std::size_t>(group - groups_.begin())] +
               static_cast<std::size_t>(at - (*group)->indices.begin());
    }
    const auto key = std::tie(unit, scope);
    const auto at = std::lower_bound(order_.begin(), order_.end(), key, [&](auto index, const auto& selected) {
        return std::tie(rows_[index].unit, rows_[index].id) < selected;
    });
    return at == order_.end() || std::tie(rows_[*at].unit, rows_[*at].id) != key ? std::nullopt : std::optional(*at);
}
std::size_t LinkedSymbolSnapshot::row_count() const noexcept
{
    return groups_.empty() ? rows_.size() : prefixes_.back();
}
const LinkedSymbolRow& LinkedSymbolSnapshot::row_at(std::size_t index) const noexcept
{
    if (groups_.empty())
        return rows_[index];
    const auto at = std::upper_bound(prefixes_.begin(), prefixes_.end(), index);
    const auto group = static_cast<std::size_t>(at - prefixes_.begin() - 1);
    return groups_[group]->source->rows_[groups_[group]->indices[index - prefixes_[group]]];
}
std::shared_ptr<const LinkedSymbolSnapshot>
replace_linked_unit_rows(const std::shared_ptr<const LinkedSymbolSnapshot>& public_prior,
                         const std::shared_ptr<const LinkedSymbolSnapshot>& public_update,
                         const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto prior = public_prior, update = public_update;
    if (!prior || !update || (!prior->inventory_ && prior->groups_.empty()) || !update->provisional_ ||
        !update->groups_.empty() || update->units_.size() != 1 || prior->identity_ != update->identity_)
        throw ValidationError(internal_error("Linked unit replacement has an invalid source or context"));
    const auto unit = update->units_.front();
    if (update->progress_count_ != static_cast<std::size_t>(prior->units_.size()) ||
        update->progress_index_ >= static_cast<std::size_t>(prior->units_.size()) ||
        prior->units_.at(static_cast<qsizetype>(update->progress_index_)) != unit)
        throw ValidationError(internal_error("Linked unit replacement changed the run's unit order or count"));
    auto out = std::shared_ptr<LinkedSymbolSnapshot>(new LinkedSymbolSnapshot);
    out->identity_ = prior->identity_;
    out->units_ = prior->units_;
    out->provisional_ = true;
    if (!prior->groups_.empty())
        out->groups_ = prior->groups_;
    else {
        std::map<QString, std::shared_ptr<LinkedSymbolSnapshot::Group>> groups;
        for (const auto& id : prior->units_) {
            detail::task_checkpoint(control);
            auto g = std::make_shared<LinkedSymbolSnapshot::Group>();
            g->unit = id;
            g->source = prior;
            groups.emplace(id, std::move(g));
        }
        for (std::size_t n = 0; n < prior->rows_.size(); ++n) {
            detail::task_checkpoint(control);
            const auto at = groups.find(prior->rows_[n].unit);
            if (at == groups.end())
                throw ValidationError(internal_error("Linked inventory row has no unit group"));
            at->second->indices.push_back(n);
        }
        for (auto& [id, group] : groups) {
            (void)id;
            out->groups_.push_back(std::move(group));
        }
    }
    auto replacement = std::make_shared<LinkedSymbolSnapshot::Group>();
    replacement->unit = unit;
    replacement->source = update;
    replacement->indices.resize(update->rows_.size());
    std::iota(replacement->indices.begin(), replacement->indices.end(), 0);
    const auto at = std::lower_bound(out->groups_.begin(), out->groups_.end(), unit,
                                     [](const auto& g, const QString& key) { return g->unit < key; });
    if (at == out->groups_.end() || (*at)->unit != unit)
        throw ValidationError(internal_error("Linked unit replacement lost its destination group"));
    if (!prior->groups_.empty()) {
        out->predecessor_ = prior;
        out->changed_group_ = static_cast<std::size_t>(at - out->groups_.begin());
    }
    *at = std::move(replacement);
    constexpr std::size_t maximum = 256 * 1024 * 1024;
    std::size_t bytes = 65536;
    const auto charge = [&](std::size_t count) {
        if (count > maximum - bytes)
            throw ExportLimitError(too_large("Linked partial browser retention limit exceeded"));
        bytes += count;
    };
    charge(256 + 4 * (out->identity_.project.size() + out->identity_.revision.size() + out->identity_.original.size() +
                      out->identity_.linked.size()));
    std::set<const LinkedSymbolSnapshot*> owners;
    out->prefixes_.push_back(0);
    for (const auto& group : out->groups_) {
        detail::task_checkpoint(control);
        charge(256 + 4 * static_cast<std::size_t>(group->unit.size()) + group->indices.size() * sizeof(std::size_t));
        if (owners.insert(group->source.get()).second)
            charge(group->source->retained_bytes());
        const auto size = out->prefixes_.back() + group->indices.size();
        if (size > 100000)
            throw ExportLimitError(too_large("Linked partial browser row limit exceeded"));
        out->prefixes_.push_back(size);
        out->updated_units_ += group->source->provisional_;
    }
    out->retained_ = bytes;
    detail::task_progress(control, "linked-unit-browser-ready", out->row_count(), out->row_count());
    detail::task_checkpoint(control);
    return out;
}
LinkedSymbolModel::LinkedSymbolModel(QObject* parent) : QAbstractTableModel(parent) {}
void LinkedSymbolModel::install(std::shared_ptr<const LinkedSymbolSnapshot> snapshot)
{
    Q_ASSERT(thread() == QThread::currentThread());
    if (snapshot && snapshot_ && snapshot->changed_group_ && snapshot->predecessor_.lock() == snapshot_) {
        const auto group = *snapshot->changed_group_;
        const int start = static_cast<int>(snapshot_->prefixes_[group]);
        const int old_count = static_cast<int>(snapshot_->groups_[group]->indices.size());
        const int new_count = static_cast<int>(snapshot->groups_[group]->indices.size());
        if (old_count) {
            beginRemoveRows({}, start, start + old_count - 1);
            removed_unit_ = std::pair{start, old_count};
            endRemoveRows();
        }
        if (new_count) {
            beginInsertRows({}, start, start + new_count - 1);
            snapshot_ = std::move(snapshot);
            removed_unit_.reset();
            endInsertRows();
        } else {
            snapshot_ = std::move(snapshot);
            removed_unit_.reset();
        }
        return;
    }
    beginResetModel();
    removed_unit_.reset();
    snapshot_ = std::move(snapshot);
    endResetModel();
}
const LinkedSymbolRow* LinkedSymbolModel::row(int n) const noexcept
{
    if (!snapshot_ || n < 0 || n >= rowCount())
        return nullptr;
    if (removed_unit_ && n >= removed_unit_->first)
        n += removed_unit_->second;
    return &snapshot_->rows()[static_cast<std::size_t>(n)];
}
int LinkedSymbolModel::rowCount(const QModelIndex& p) const
{
    return p.isValid() || !snapshot_
               ? 0
               : static_cast<int>(snapshot_->rows().size()) - (removed_unit_ ? removed_unit_->second : 0);
}
int LinkedSymbolModel::columnCount(const QModelIndex& p) const { return p.isValid() ? 0 : Columns; }
namespace
{
bool number_column(int column)
{
    switch (column) {
    case LinkedSymbolModel::Strict:
    case LinkedSymbolModel::Code:
    case LinkedSymbolModel::OriginalBytes:
    case LinkedSymbolModel::LinkedBytes:
    case LinkedSymbolModel::EffectiveStrict:
    case LinkedSymbolModel::EffectiveCode:
    case LinkedSymbolModel::RvaDelta:
    case LinkedSymbolModel::DeclaredSizeDelta:
        return true;
    default:
        return false;
    }
}
} // namespace
QVariant LinkedSymbolModel::headerData(int section, Qt::Orientation orientation, int role) const
{
    if (orientation == Qt::Horizontal && role == Qt::TextAlignmentRole)
        return number_column(section) ? QVariant(static_cast<int>(number_alignment)) : QVariant{};
    static const QStringList labels{"Raw name",
                                    "Match (separate column)",
                                    "Excusing mapping",
                                    "State",
                                    "Kind",
                                    "Original scored bytes",
                                    "Linked exe scored bytes",
                                    "Mapping causes",
                                    "Object",
                                    "Linked input",
                                    "Disposition",
                                    "Match with masks",
                                    "Match with masks, excusing mapping",
                                    "Original RVA",
                                    "Linked RVA",
                                    "Address change (bytes)",
                                    "Declared size change (bytes)",
                                    "Paired-start order"};
    static const QStringList tips{"The linkage name, as the object stores it.",
                                  "Bytes that match under the enabled criteria, with masks not applied.",
                                  "Also counts as matching any difference that a relocation in the mapping could explain. Check that relocation before editing the mapping.",
                                  "The comparison's result. Comparison unfinished and size unconfirmed mean the score can still change.",
                                  QString{},
                                  "The original bytes the score counts.",
                                  "The linked bytes the score counts.",
                                  "Differences a relocation in the mapping could explain. Each one is a suggestion to review.",
                                  QString{},
                                  "The linker input this symbol was read from.",
                                  "What the report did with this symbol, such as not analysed.",
                                  "The match score with masks applied. It adds no exact-match credit.",
                                  "The score excusing mapping, with masks applied. It adds no exact-match credit."};
    if (orientation == Qt::Horizontal && role == Qt::ToolTipRole && section >= 0 && section < tips.size())
        return tips.at(section);
    if (orientation == Qt::Horizontal && role == Qt::ToolTipRole && section >= OriginalRva && section < Columns)
        return QString(
            "Uses the addresses and sizes recorded in the PE images. Deltas subtract the original from the "
            "linked exe. Start order lists known pairs separately, including ties. These findings leave code "
            "and data scores unchanged. Linker input order is unknown.");
    return orientation == Qt::Horizontal && role == Qt::DisplayRole && section >= 0 && section < Columns
               ? QVariant(labels[section])
               : QVariant{};
}
QVariant LinkedSymbolModel::data(const QModelIndex& index, int role) const
{
    const auto* r = index.model() == this && index.isValid() ? row(index.row()) : nullptr;
    if (!r || index.column() < 0 || index.column() >= Columns)
        return {};
    if (role == Qt::TextAlignmentRole)
        return number_column(index.column()) ? QVariant(static_cast<int>(number_alignment)) : QVariant{};
    if (role == Qt::ToolTipRole)
        return "<qt>" + (r->state == QLatin1String("bytes-match") ? QString(bytes_match_tip) + "<br><br>" : QString{}) +
               r->details.toHtmlEscaped().replace("\n", "<br>") + "</qt>";
    if (role == Qt::ForegroundRole) {
        if (r->function_part()) return QBrush(ui::tone_color(ui::TextTone::Muted));
        if ((index.column() == RvaDelta && r->rva_delta && *r->rva_delta != 0) ||
            (index.column() == DeclaredSizeDelta && r->declared_size_delta && *r->declared_size_delta != 0) ||
            (index.column() == StartOrder && r->order_difference))
            return QBrush(ui::tone_color(ui::TextTone::Partial));
        if (index.column() == Strict || index.column() == Code || index.column() == EffectiveStrict || index.column() == EffectiveCode) {
            const auto value = index.column() == Strict ? r->strict : index.column() == Code ? r->code : index.column() == EffectiveStrict ? r->effective_strict : r->effective_code;
            return value ? QVariant(QBrush(ui::tone_color(score_tone(*value, r->state == "incomplete")))) : QVariant{};
        }
        if (index.column() != State)
            return {};
        // An exact row needs no attention, and its score already says so.
        return QBrush(ui::tone_color(!r->logical ? ui::TextTone::Muted : state_tone(r->state, ui::TextTone::Differs)));
    }
    if (index.column() == Name) {
        // The Diff window's list: a score, then the name, and a word for what a score can't say.
        const bool waiting = r->state == QLatin1String("input-unavailable");
        const bool one_sided = r->state == QLatin1String("base-only") || r->state == QLatin1String("discarded-duplicate") ||
                               r->state == QLatin1String("not-in-original");
        switch (role) {
        case SymbolListDelegate::score_role:
            return r->strict && !waiting && !one_sided ? QVariant(*r->strict) : QVariant{};
        case SymbolListDelegate::uncertain_role:
            return r->state == QLatin1String("extent-unconfirmed");
        case SymbolListDelegate::incomplete_role:
            return !r->function_part() && r->state == QLatin1String("incomplete");
        case SymbolListDelegate::note_role:
            if (r->function_part()) return r->part_label();
            // With no input every row would say so. The banner above says it once.
            return r->state == QLatin1String("base-only") ? QStringLiteral("linked only") : one_sided ? state_label(r->state, StateSides::LinkedExe) : r->strict || waiting || !r->logical ? QString{} : state_label(r->state, StateSides::LinkedExe);
        default:
            break;
        }
    }
    const auto score_value = [&]() -> std::optional<double> {
        switch (index.column()) {
        case Strict:
            return r->strict;
        case Code:
            return r->code;
        case EffectiveStrict:
            return r->effective_strict;
        case EffectiveCode:
            return r->effective_code;
        default:
            return {};
        }
    };
    if (role == Sort) {
        if (index.column() == OriginalRva || index.column() == LinkedRva) {
            const auto value = index.column() == OriginalRva ? r->original_rva : r->linked_rva;
            // Rows with no address on this side go last, so address order reads as the file does.
            return QVariant::fromValue<qint64>(value ? static_cast<qint64>(*value) : std::numeric_limits<qint64>::max());
        }
        if (index.column() == RvaDelta || index.column() == DeclaredSizeDelta) {
            const auto value = index.column() == RvaDelta ? r->rva_delta : r->declared_size_delta;
            return QVariant::fromValue<qint64>(value.value_or(std::numeric_limits<qint64>::min()));
        }
        if (index.column() == Strict || index.column() == Code || index.column() == EffectiveStrict ||
            index.column() == EffectiveCode)
            return score_value().value_or(-1);
        if (index.column() == OriginalBytes || index.column() == LinkedBytes) {
            const auto bytes = index.column() == OriginalBytes ? r->original_bytes : r->linked_bytes;
            return QVariant::fromValue<qint64>(bytes ? static_cast<qint64>(*bytes) : -1);
        }
        if (index.column() == Causes)
            return r->mapping_causes ? QVariant(static_cast<double>(*r->mapping_causes)) : QVariant(-1.0);
    }
    if (role != Qt::DisplayRole && role != Copy && role != Sort)
        return {};
    QString value;
    switch (index.column()) {
    case Name:
        value = role == Qt::DisplayRole ? printable_symbol_name(r->name) : r->name;
        break;
    case Strict:
    case Code:
    case EffectiveStrict:
    case EffectiveCode:
        if (!r->function_part()) value = percent(score_value());
        break;
    case State:
        value = r->function_part() ? r->part_label() :
                role == Qt::DisplayRole ? state_label(r->state, StateSides::LinkedExe) : r->state;
        break;
    case Kind:
        value = r->kind;
        break;
    case OriginalBytes:
        value = count(r->original_bytes);
        break;
    case LinkedBytes:
        value = count(r->linked_bytes);
        break;
    case Causes:
        value = count(r->mapping_causes);
        break;
    case Unit:
        value = r->unit;
        break;
    case Input:
        value = r->input;
        break;
    case Disposition:
        value = r->disposition;
        break;
    case OriginalRva:
        value = rva_text(r->original_rva);
        break;
    case LinkedRva:
        value = rva_text(r->linked_rva);
        break;
    case RvaDelta:
        value = signed_count(r->rva_delta);
        break;
    case DeclaredSizeDelta:
        value = signed_count(r->declared_size_delta);
        break;
    case StartOrder:
        value = r->start_order.isEmpty() ? "unavailable" : r->start_order;
        break;
    default:
        break;
    }
    return role == Qt::DisplayRole ? value.left(256) : value;
}
LinkedSymbolFilter::LinkedSymbolFilter(QObject* parent) : QSortFilterProxyModel(parent)
{
    setSortRole(LinkedSymbolModel::Sort);
    setSortCaseSensitivity(Qt::CaseSensitive);
    setDynamicSortFilter(true);
}
void LinkedSymbolFilter::set_filters(QString query, QString unit, QString state, QString kind, bool scopes)
{
    beginFilterChange();
    query_ = std::move(query);
    unit_ = std::move(unit);
    state_ = std::move(state);
    kind_ = std::move(kind);
    scopes_ = scopes;
    endFilterChange(Direction::Rows);
}
bool LinkedSymbolFilter::filterAcceptsRow(int index, const QModelIndex&) const
{
    const auto* model = dynamic_cast<const LinkedSymbolModel*>(sourceModel());
    const auto* r = model ? model->row(index) : nullptr;
    if (!r || (!scopes_ && !r->logical && !r->function_part()) || (!unit_.isEmpty() && r->unit != unit_) ||
        (!kind_.isEmpty() && r->kind != kind_))
        return false;
    if (!state_.isEmpty()) {
        if (r->function_part()) return false;
        if (state_ == "layout-differences") {
            if (!r->layout_difference)
                return false;
        } else if (state_ == "layout-order") {
            if (!r->order_difference)
                return false;
        } else if (state_ == "differences") {
            if (r->state == "exact" || r->state == "padding-only" || r->state == "pending" ||
                r->state == "input-unavailable" || r->state == "discarded-duplicate" || r->state == "not-in-original")
                return false;
        } else if (state_ == "unknown") {
            if (r->state != "incomplete" && r->state != "extent-unconfirmed" && r->state != "pending" &&
                r->state != "input-unavailable")
                return false;
        } else if (state_ != r->state)
            return false;
    }
    return query_.isEmpty() || r->name.contains(query_, Qt::CaseSensitive) ||
           r->base_name.contains(query_, Qt::CaseSensitive) || r->selector.contains(query_, Qt::CaseSensitive) ||
           r->unit.contains(query_, Qt::CaseSensitive) || r->input.contains(query_, Qt::CaseSensitive);
}
} // namespace diffzilla::gui
