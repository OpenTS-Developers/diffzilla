#pragma once
#include "diff_incomplete_cause.hpp"
#include "symbol_names.hpp"
#include "diff_chrome.hpp"
#include "theme.hpp"
#include "diffzilla/diff_data_view.hpp"
#include <QAbstractTableModel>
#include <QJsonArray>
#include <QJsonObject>
#include <QItemSelectionModel>
#include <QAction>
#include <QMenu>
#include <QMouseEvent>
#include <QPainter>
#include <QSettings>
#include <QStyledItemDelegate>
#include <QTableView>
#include <QtMath>
#include <algorithm>
#include <array>
#include <ranges>
#include <span>
#include <unordered_map>
#include <vector>
namespace diffzilla::testing::compare { struct WorkerProbe; }
namespace diffzilla::gui
{
QString va_text(std::uint64_t rva, std::uint32_t image_base); // session.cpp
inline constexpr auto diff_row_legend = "Row marks: \u2260 arguments differ, ~ instruction differs, \u2212 only in the original, + only in your object. "
                                        "The same operand value has the same colour on both sides, so you can follow it when it moves. "
                                        "F only a flag differs that VC6 sets or leaves out regardless of the class, and it doesn't count. "
                                        "An amber name with a dotted underline was read from the original's bytes: the mapping has no reference there.";
// Adds the lines that aren't there yet: a note about one row is also an annotation of the whole comparison.
inline void add_new_lines(QStringList& lines, const QStringList& more)
{
    const auto before = lines;
    for (const auto& line : more)
        if (!before.contains(line)) lines.push_back(line);
}
inline constexpr auto bytes_match_tip =
    "Every byte of your object's symbol matches the original. The original's size is unknown, so this is counted separately from Exact.";
// The same, and what the mapping needs for the size to become known. `missing` is the row's size_missing.
inline QString bytes_match_tip_with(const QJsonObject& missing, std::uint32_t image_base)
{
    const auto reason = missing["reason"].toString();
    const auto name = missing["next_name"].toString().left(256).toHtmlEscaped();
    // Only the original's code shows some functions, so they have no name.
    const auto next = name.isEmpty() ? QString("at %1").arg(va_text(static_cast<std::uint64_t>(missing["next_rva"].toInteger()), image_base)) : name;
    const auto at = va_text(static_cast<std::uint64_t>(missing["rva"].toInteger()), image_base);
    QString add;
    if (reason == "unnamed-bytes") {
        const auto bytes = missing["bytes"].toInteger();
        const auto amount = bytes == 1 ? QStringLiteral("1 byte") : QString("%1 bytes").arg(bytes);
        if (!bytes) add = QString("The code at %1 belongs to nothing in the mapping. If a function starts there, add it.").arg(at);
        else if (name.isEmpty() && !missing.contains("next_rva")) add = QString("%1 at %2 belong to nothing in the mapping. If a function starts there, add it.").arg(amount, at);
        else add = QString("%1 at %2, in front of the next function %3, belong to nothing in the mapping. If a function starts there, add it.").arg(amount, at, next);
    } else if (reason == "jump-tables")
        add = QString("The next function %1 has jump tables at %2. Record them: save the output of <b>diffzilla symbol-leads --preview</b>, "
                      "copy the rows you agree with into its <b>selected</b> array, and apply that file.").arg(next, at);
    else if (reason == "next-unclear")
        add = QString("The code at %2 may call or point to the next function %1, but diffzilla can't follow the code there. "
                      "Add the function around that place, or its jump tables, to the mapping.").arg(next, at);
    else if (reason == "next-unused")
        add = QString("diffzilla found no call or pointer to the next function %1 from another function, so it could be a part of this one. "
                      "Match the next function, or, if you know the size of this one, enter it in <b>Size</b> on the Symbol tab.").arg(next);
    else if (reason == "own-jump")
        add = QString("This function jumps to %1 or to code behind its start, or to an address that it computes, so the code there could be a "
                      "part of it. diffzilla found no call from another function that rules this out. If you know the size, enter it in <b>Size</b> on the Symbol tab.")
                  .arg(name.isEmpty() ? "the code " + next : name);
    else if (reason == "no-relocations")
        add = QString("diffzilla found no call to the next function %1 from another function, so it could be a part of this one. The original has no "
                      "relocations, so pointers to it can't be found. Match the next function, or, if you know the size of this one, enter it in "
                      "<b>Size</b> on the Symbol tab.").arg(next);
    else if (reason == "next-tables")
        add = QString("The jump tables that the mapping has for the next function at %1 don't fit its code. Check its lead with "
                      "<b>diffzilla symbol-leads --preview</b>.").arg(at);
    else if (reason == "next-other")
        add = QString("The next symbol in the mapping, %1, is not a function. Check its kind and its address.").arg(next);
    else if (reason == "fill-used")
        add = QString("Something at %1 jumps, calls or points to the bytes behind the function. If another function starts there, add it.").arg(at);
    else if (reason == "name-inside")
        add = QString("The mapping has another function at %1, inside this one. Check the addresses of both.").arg(at);
    else if (reason == "start-inside")
        add = QString("Something in the original calls or points to %1, inside this function. If another function starts there, add it.").arg(at);
    else if (reason == "inside-unclear")
        add = QString("The code at %1 may call or point into this function, but diffzilla can't follow the code there. "
                      "Add the function around that place, or its jump tables, to the mapping.").arg(at);
    else if (reason == "own-tables")
        add = QString("The jump tables that the mapping has for this function don't fit its code. Check its lead with "
                      "<b>diffzilla symbol-leads --preview</b>.");
    else if (reason == "code-unread")
        add = QString("diffzilla can't follow the function's code at %1. Check that the function starts at the right address and that its "
                      "jump tables are recorded.").arg(at);
    else if (reason == "code-ends-before")
        add = QString("The code that diffzilla can follow from the function's start ends at %1, before the end of your object's function. "
                      "If another function starts there, add it. If you know the size, enter it in <b>Size</b> on the Symbol tab.").arg(at);
    else if (reason == "not-a-function")
        add = QString("The mapping doesn't say that a function starts here. If one does, set the symbol's kind to function.");
    else if (reason == "code-goes-on")
        add = QString("The original's code goes on behind %1, where your object's function ends. Check the address of the next function, "
                      "or whether one is missing.").arg(at);
    return add.isEmpty() ? QString(bytes_match_tip) : QString("%1<br>%2").arg(bytes_match_tip, add);
}
inline QString several_objects_tip(const QJsonObject& row, const QJsonObject& document)
{
    const auto competition = row["competition"].toString();
    auto group = row;
    for (const auto& value : document["competitions"].toArray())
        if (!competition.isEmpty() && value.toObject()["id"].toString() == competition) {
            group = value.toObject();
            break;
        }
    QStringList objects;
    for (const auto& object : group["defined_in"].toArray())
        if (const auto name = object.toString(); !name.isEmpty()) objects.push_back(name.toHtmlEscaped());
    if (objects.isEmpty()) {
        auto input = row["input"].toString();
        auto member = row["member_name"].toString();
        if (member.isEmpty() && row["member_identity"].toString().startsWith("name:")) member = row["member_identity"].toString();
        if (!member.isEmpty()) {
            if (member.startsWith("name:")) member.remove(0, 5);
            input += "(" + member + ")";
        }
        if (!input.isEmpty()) objects.push_back(input.toHtmlEscaped());
    }
    const auto where = objects.isEmpty() ? QStringLiteral("Defined in several objects.")
                                        : QString("Defined in %1.").arg(objects.join(", "));
    return where + " Remove the stale object, or create a module for the one that should own it.";
}
inline constexpr auto extent_unconfirmed_tip =
    "One side gives no size. The comparison ends at the next symbol or the end of its storage. Check where the rows end. Size on the Symbol tab gives the "
    "original's size. A COFF function size or debug types give the size in your object.";
inline constexpr auto trailing_filler_tip =
    "The last %1 rows of the original are NOP or INT3 padding past the end of your object's function, inside the size recorded for this symbol, so they count against this score: "
    "without them it would be %2%. A Size on the Symbol tab that ends at the last instruction removes them.";
inline constexpr auto numbered_names_tip =
    "The only differences are compiler-numbered names such as $T43391 and $T43398. Each build renumbers them, so they count as equal when their data matches. Here "
    "the data differs or could not be read.";
namespace diff_rows_detail
{
// Brackets, signs and separators: what an operand is written with, as opposed to what it says.
inline bool punctuation_only(const QString& text)
{
    return std::ranges::none_of(text, [](QChar c) { return c.isLetterOrNumber(); });
}
// The analysis reports what stopped it in its own terms; these say what that means for the score.
inline QString incomplete_reason(const std::string& diagnostic)
{
    switch (diff::incomplete_cause(diagnostic)) {
    case diff::IncompleteCause::AlignmentLimit:
        return "These functions are so large and so different that lining them up would take too long, so their rows are compared by position. One inserted instruction makes everything after it differ, so the score is probably too low.";
    case diff::IncompleteCause::StorageIncomplete:
        return "Your object's code and data could not be told apart from the object alone, for example around a switch table.";
    case diff::IncompleteCause::StorageRangeEvidence:
        return "Which bytes in your object are code is unknown. The mapping's ranges apply only to the original.";
    case diff::IncompleteCause::FoldedPreview:
        return "This symbol shares folded code, and this view cannot compare each copy separately.";
    case diff::IncompleteCause::ObjectUnavailable:
        return "Your object was not found. Build it, or check the objects folder.";
    case diff::IncompleteCause::Other:
        break;
    }
    return QString::fromUtf8(diagnostic).left(240).toHtmlEscaped();
}
}
// What stopped the analysis, and the next step: the chip's own word cannot say either.
inline QString incomplete_tip(const diff::Result& result)
{
    QStringList lines{"This score cannot be relied on yet, because the analysis could not account for everything."};
    QStringList seen;
    for (const auto& diagnostic : result.diagnostics) {
        const auto reason = diff_rows_detail::incomplete_reason(diagnostic);
        if (!seen.contains(reason))
            seen.push_back(reason);
    }
    lines += seen.mid(0, 3);
    if (seen.size() > 3)
        lines.push_back(QString("And %1 more, under View > Details.").arg(seen.size() - 3));
    lines.push_back("The score may change. Open View > Details to see why.");
    return lines.join("<br>");
}
// References of the original read from its bytes, which the mapping does not have.
inline std::size_t observed_reference_count(const diff::SymbolInput& input)
{
    return static_cast<std::size_t>(std::ranges::count(input.references, diff::ReferenceState::Observed, &diff::Reference::state));
}
inline QString observed_reference_summary(std::size_t count)
{
    return count == 1 ? QStringLiteral("1 reference read from the bytes is not in the mapping")
                      : QString("%1 references read from the bytes are not in the mapping").arg(count);
}
namespace diff_rows_detail
{
inline QString line_text(const diff::Line& line)
{
    const auto tokens = diff::line_tokens_text(line);
    return QString::number(line.offset, 16) + ": " + QString::fromUtf8(tokens.data(), static_cast<qsizetype>(tokens.size()));
}
inline QString byte_text(std::byte value)
{
    return QString("%1").arg(std::to_integer<uint>(value), 2, 16, QLatin1Char('0')).toUpper();
}
inline const diff::Line* side_line(const diff::Row& row, int column)
{
    const auto& line = column ? row.base : row.target;
    return line ? &*line : nullptr;
}
inline bool same_alignment(std::span<const diff::Row> before, std::span<const diff::Row> after)
{
    const auto same_span = [](const auto& a, const auto& b) {
        return a && b ? a->offset == b->offset && a->length == b->length : !a && !b;
    };
    return std::ranges::equal(before, after, [&](const auto& a, const auto& b) {
        return same_span(a.target, b.target) && same_span(a.base, b.base);
    });
}
// The row's kind of change without relying on its colour: operands, a replacement, one side only.
inline QString change_glyph(diff::Change value)
{
    switch (value) {
    case diff::Change::Equal:
        return {};
    case diff::Change::Arguments:
        return QStringLiteral("\u2260");
    case diff::Change::Opcode:
    case diff::Change::Replace:
        return QStringLiteral("~");
    case diff::Change::TargetOnly:
        return QStringLiteral("\u2212");
    case diff::Change::BaseOnly:
        return QStringLiteral("+");
    case diff::Change::Unknown:
        return QStringLiteral("?");
    }
    return {};
}
inline QColor change_glyph_color(diff::Change value)
{
    const auto& colors = ui::colors();
    switch (value) {
    case diff::Change::Opcode:
    case diff::Change::Replace:
        return colors.diff_replace;
    case diff::Change::TargetOnly:
        return colors.diff_delete;
    case diff::Change::BaseOnly:
        return colors.diff_insert;
    default:
        return colors.text_muted;
    }
}
inline QString change_label(diff::Change value)
{
    switch (value) {
    case diff::Change::Equal:
        return "equal";
    case diff::Change::Arguments:
        return "different operands";
    case diff::Change::Opcode:
        return "different opcode";
    case diff::Change::Replace:
        return "replacement";
    case diff::Change::TargetOnly:
        return "original only";
    case diff::Change::BaseOnly:
        return "your object only";
    case diff::Change::Unknown:
        return "unknown";
    }
    return "unknown";
}
} // namespace diff_rows_detail
struct OriginalCallNotes {
    std::unordered_map<std::uint32_t, QString> by_offset;
    QString evidence;
};
class DiffModel final : public QAbstractTableModel
{
  public:
    using QAbstractTableModel::QAbstractTableModel;
    QString target_title = "Original (applied mapping)";
    QString base_title = "Your object";
    std::shared_ptr<const diff::Result> result;
    std::shared_ptr<const diff::DataView> projection;
    bool show_bytes = false;
    // The relocated field the user clicked, as its target-side offset. Marks it, and Follow goes there.
    std::optional<std::uint32_t> selected_field;
    // Data rows already show their bytes.
    bool bytes_shown() const { return show_bytes && result && !result->data_statistics; }
    // A copy, because a comparison's inputs can be replaced while its rows stay on screen. Display only.
    void set_inputs(const diff::SymbolInput& target, const diff::SymbolInput& base)
    {
        const auto code_bytes = [](const diff::SymbolInput& input) { return input.storage == diff::Storage::Code ? input.bytes : std::vector<std::byte>{}; };
        target_bytes_ = code_bytes(target);
        base_bytes_ = code_bytes(base);
        const auto fields = [](const diff::SymbolInput& input) {
            std::vector<diff::Reference> kept;
            for (const auto& reference : input.references)
                if (reference.state != diff::ReferenceState::Rejected)
                    kept.push_back(reference);
            std::ranges::sort(kept, {}, &diff::Reference::offset);
            return kept;
        };
        target_fields_ = fields(target);
        base_fields_ = fields(base);
    }
    // One relocated field of a data row, as each side has it. The sides' own offsets differ on realigned rows.
    struct RowField {
        const diff::Reference* target = nullptr;
        const diff::Reference* base = nullptr;
    };
    std::vector<RowField> row_fields(const diff::Row& row) const
    {
        const auto in_line = [](const std::vector<diff::Reference>& fields, const std::optional<diff::Line>& line) {
            std::vector<const diff::Reference*> found;
            if (line && line->kind == diff::Line::Kind::Data)
                for (const auto& field : fields)
                    if (std::uint64_t(field.offset) + field.width > line->offset && field.offset < std::uint64_t(line->offset) + line->length)
                        found.push_back(&field);
            return found;
        };
        const auto left = in_line(target_fields_, row.target), right = in_line(base_fields_, row.base);
        const auto place = [](const diff::Reference* field, const std::optional<diff::Line>& line) {
            return std::int64_t(field->offset) - std::int64_t(line->offset);
        };
        std::vector<RowField> out;
        std::size_t l = 0, r = 0;
        while (l < left.size() || r < right.size()) {
            const bool take_left = l < left.size() && (r >= right.size() || place(left[l], row.target) <= place(right[r], row.base));
            const bool take_right = r < right.size() && (l >= left.size() || place(right[r], row.base) <= place(left[l], row.target));
            out.push_back({take_left ? left[l] : nullptr, take_right ? right[r] : nullptr});
            l += take_left;
            r += take_right;
        }
        return out;
    }
    // A field's own offset on the target side, or where it would be for a field only the rebuilt side has.
    static std::optional<std::uint32_t> target_offset(const RowField& field, const diff::Row& row)
    {
        if (field.target)
            return field.target->offset;
        if (field.base && row.target && row.base)
            return row.target->offset + (field.base->offset - row.base->offset);
        return std::nullopt;
    }
    // Every relocated field in the row, the given one first: what it points at on each side and whether they agree.
    QStringList field_lines(const diff::Row& row, std::optional<std::uint32_t> first = {}) const
    {
        auto fields = row_fields(row);
        if (first)
            std::ranges::stable_partition(fields, [&](const RowField& field) { return target_offset(field, row) == first; });
        QStringList lines;
        for (const auto& field : fields)
            lines += field_description(field);
        return lines;
    }
    // The relocated operand a click on a code row's name means.
    std::optional<std::uint32_t> code_field(const diff::Row& row, const QString& name) const
    {
        if (!row.target || row.target->kind != diff::Line::Kind::Code)
            return std::nullopt;
        std::vector<const diff::Reference*> found;
        for (const auto& field : target_fields_)
            if (std::uint64_t(field.offset) + field.width > row.target->offset && field.offset < std::uint64_t(row.target->offset) + row.target->length)
                found.push_back(&field);
        std::optional<std::uint32_t> matching;
        for (const auto* field : found)
            if (QString::fromStdString(field->target_name) == name || (!field->recorded_alias.empty() && QString::fromStdString(field->recorded_alias) == name)) {
                if (matching) return {};
                matching = field->offset;
            }
        if (matching) return matching;
        return found.size() == 1 ? std::optional(found.front()->offset) : std::nullopt;
    }
    std::span<const std::byte> line_bytes(const diff::Line& line, int column) const
    {
        const std::span<const std::byte> bytes = column ? base_bytes_ : target_bytes_;
        return std::size_t{line.offset} + line.length <= bytes.size() ? bytes.subspan(line.offset, line.length) : std::span<const std::byte>{};
    }
    std::span<const diff::Row> rows() const
    {
        return projection ? std::span<const diff::Row>(projection->rows)
               : result   ? std::span<const diff::Row>(result->rows)
                          : std::span<const diff::Row>{};
    }
    int rowCount(const QModelIndex& parent = {}) const override
    {
        return parent.isValid() || !result ? 0 : static_cast<int>(rows().size());
    }
    int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : 2; }
    QVariant headerData(int section, Qt::Orientation orientation, int role) const override
    {
        if (orientation == Qt::Horizontal && role == Qt::ToolTipRole)
            return QString(diff_row_legend);
        if (orientation == Qt::Horizontal && role == Qt::DisplayRole)
            return section ? base_title : target_title;
        return {};
    }
    const QString* original_call_note(std::uint32_t offset) const
    {
        if (projection) return nullptr;
        const auto at = call_notes_.by_offset.find(offset);
        return at == call_notes_.by_offset.end() ? nullptr : &at->second;
    }
    const QString& original_call_evidence() const { return call_notes_.evidence; }
    bool has_original_call_notes() const { return !projection && !call_notes_.by_offset.empty(); }
    QString instruction_text(const QModelIndex& index) const
    {
        if (!index.isValid() || index.row() < 0 || index.row() >= rowCount()) return {};
        const auto* line = diff_rows_detail::side_line(rows()[static_cast<std::size_t>(index.row())], index.column());
        if (!line) return {};
        auto value = diff_rows_detail::line_text(*line);
        if (line->source_line) value += QString("  ; line %1").arg(*line->source_line);
        return value;
    }
    QVariant data(const QModelIndex& index, int role) const override
    {
        if (!index.isValid() || !result || index.row() < 0 || index.row() >= rowCount())
            return {};
        const auto* line = diff_rows_detail::side_line(rows()[static_cast<std::size_t>(index.row())], index.column());
        if (line && (role == Qt::DisplayRole || role == Qt::ToolTipRole)) {
            auto value = role == Qt::DisplayRole ? instruction_text(index) : diff_rows_detail::line_text(*line);
            const auto& row = rows()[static_cast<std::size_t>(index.row())];
            if (role == Qt::ToolTipRole && row.masked_change)
                value += QString("\nOwn mask bytes: original %1 / your object %2. Raw row: %3; effective row: %4.")
                             .arg(row.target_masked_bytes)
                             .arg(row.base_masked_bytes)
                             .arg(diff_rows_detail::change_label(row.change),
                                  diff_rows_detail::change_label(*row.masked_change));
            if (role == Qt::ToolTipRole && line->source_line)
                value += QString("\nSource line %1.").arg(*line->source_line);
            if (!index.column())
                if (const auto* note = original_call_note(line->offset)) {
                    value += '\n' + *note;
                    if (role == Qt::ToolTipRole) value += '\n' + original_call_evidence();
                }
            if (role == Qt::ToolTipRole && line->branch_row && *line->branch_row >= static_cast<unsigned>(rowCount()))
                value += "\nThis branch lands outside displayed rows.";
            if (role == Qt::ToolTipRole && !line_bytes(*line, index.column()).empty()) {
                QStringList bytes;
                for (const auto byte : line_bytes(*line, index.column()))
                    bytes.push_back(diff_rows_detail::byte_text(byte));
                value += "\nBytes: " + bytes.join(' ');
            }
            if (role == Qt::ToolTipRole)
                if (const auto fields = field_lines(row); !fields.isEmpty())
                    value += '\n' + fields.join('\n');
            if (role == Qt::ToolTipRole && std::ranges::any_of(line->tokens, &diff::Token::observed))
                value += '\n' + QString::fromUtf8(diff::observed_explanation.data(), static_cast<qsizetype>(diff::observed_explanation.size()));
            return value;
        }
        return {};
    }
    void install(std::shared_ptr<const diff::Result> value, OriginalCallNotes notes = {})
    {
        beginResetModel();
        result = std::move(value);
        call_notes_ = std::move(notes);
        projection.reset();
        index_rows();
        endResetModel();
    }
    void project(std::shared_ptr<const diff::DataView> value)
    {
        // A projection can change the text without changing either side's rows.
        // Keep indexes and selection in that case.
        const bool same_rows = value && diff_rows_detail::same_alignment(rows(), value->rows);
        if (!same_rows)
            beginResetModel();
        projection = std::move(value);
        index_rows();
        if (!same_rows)
            endResetModel();
        else if (rowCount())
            emit dataChanged(index(0, 0), index(rowCount() - 1, 1));
    }
    // How wide a side's line-number column is, or 0 when it has no line numbers.
    int line_digits(int column) const { return sides_[column ? 1 : 0].line_digits; }
    bool has_branch_targets(int column) const { return !sides_[column ? 1 : 0].branch_sources.empty(); }
    // Which colour this row's branches use, in the order the destinations come. Negative if nothing lands here.
    int branch_hue(int row) const
    {
        const auto found = branch_hues_.find(row);
        return found == branch_hues_.end() ? -1 : found->second;
    }
    // The first row that branches to this one, like objdiff's arrow at a branch's destination.
    std::optional<int> branch_source(int row, int column) const
    {
        const auto& sources = sides_[column ? 1 : 0].branch_sources;
        const auto found = sources.find(row);
        return found == sources.end() ? std::nullopt : std::optional(found->second);
    }

  private:
    // One name, or a library alias of the mapping and its default.
    static bool same_name(const diff::Reference& a, const diff::Reference& b)
    {
        return a.target_name == b.target_name || (!a.link_alias_default.empty() && a.link_alias_default == b.target_name)
            || (!b.link_alias_default.empty() && b.link_alias_default == a.target_name);
    }
    QStringList field_description(const RowField& field) const
    {
        const auto hex = [](std::uint64_t value) { return "0x" + QString::number(value, 16); };
        const auto* own = field.target ? field.target : field.base;
        const auto* source = field.base && field.base->type ? field.base : own;
        QString agreement = "differs";
        if (!field.target || !field.base)
            agreement = field.target ? "only in the original" : "only in your object";
        else if (field.target->offset != field.base->offset)
            agreement = same_name(*field.target, *field.base) && field.target->addend == field.base->addend ? "same target" : "differs";
        else if (result)
            for (const auto& outcome : result->data_fields)
                if (outcome.offset == field.target->offset)
                    agreement = outcome.equal ? "same" : outcome.code_equal ? "mapping differs" : "differs";
        QString place = "+" + hex(own->offset);
        if (field.target && field.base && field.target->offset != field.base->offset)
            place += " (your object +" + hex(field.base->offset) + ")";
        const auto type = source->type == 6 ? QString("DIR32") : source->type == 7 ? QString("DIR32NB") : source->type == 0x14 ? QString("REL32")
                          : source->type ? "type " + hex(source->type) : QString("pointer");
        QStringList lines{place + " · " + type + " · " + agreement};
        const auto side = [&](const char* label, const diff::Reference* reference) {
            if (!reference) {
                lines.push_back(QString(label) + ": no relocation here");
                return;
            }
            const auto raw = QString::fromStdString(reference->target_name).left(512);
            const auto readable = printable_symbol_name(readable_symbol_name(raw));
            QStringList parts;
            if (reference->target_address)
                parts.push_back(hex(*reference->target_address) + ' ' + readable);
            else
                parts.push_back(readable);
            if (reference->addend)
                parts.push_back((reference->addend < 0 ? "addend -" : "addend ") + hex(reference->addend < 0 ? std::uint64_t{0} - std::uint64_t(reference->addend) : std::uint64_t(reference->addend)));
            if (printable_symbol_name(raw) != readable)
                parts.push_back(printable_symbol_name(raw));
            if (reference->target_storage)
                parts.push_back(*reference->target_storage == diff::Storage::Code ? "code"
                                : *reference->target_storage == diff::Storage::ReadOnlyData ? "read-only data"
                                : *reference->target_storage == diff::Storage::Bss ? "BSS"
                                : *reference->target_storage == diff::Storage::Data ? "data" : "metadata");
            if (reference->coff_undefined_external)
                parts.push_back("extern");
            if (!reference->recorded_alias.empty())
                parts.push_back("library alias " + printable_symbol_name(QString::fromStdString(reference->recorded_alias).left(512)));
            if (!reference->link_alias_default.empty())
                parts.push_back("weak alias of " + printable_symbol_name(QString::fromStdString(reference->link_alias_default).left(512)));
            lines.push_back(QString(label) + ": " + parts.join(" · "));
        };
        side("Original", field.target);
        side("Your object", field.base);
        return lines;
    }
    void index_rows()
    {
        selected_field.reset();
        const auto all = rows();
        for (int column = 0; column < 2; ++column) {
            auto& side = sides_[column];
            side = {};
            for (std::size_t row = 0; row < all.size(); ++row) {
                const auto* line = diff_rows_detail::side_line(all[row], column);
                if (!line)
                    continue;
                if (line->source_line)
                    side.line_digits = std::max(side.line_digits, static_cast<int>(QString::number(*line->source_line).size()));
                if (line->branch_row && *line->branch_row < all.size())
                    side.branch_sources.try_emplace(static_cast<int>(*line->branch_row), static_cast<int>(row));
            }
        }
        branch_hues_.clear();
        std::vector<int> targets;
        for (const auto& side : sides_)
            for (const auto& [target, source] : side.branch_sources)
                targets.push_back(target);
        std::ranges::sort(targets);
        for (const auto target : targets)
            branch_hues_.try_emplace(target, static_cast<int>(branch_hues_.size()));
    }
    struct Side {
        int line_digits = 0;
        std::unordered_map<int, int> branch_sources;
    };
    OriginalCallNotes call_notes_;
    std::vector<std::byte> target_bytes_, base_bytes_;
    std::vector<diff::Reference> target_fields_, base_fields_;
    Side sides_[2];
    std::unordered_map<int, int> branch_hues_;
};
namespace diff_rows_detail {
// An equal row with a flag that differs and doesn't count. The row's note says which.
inline bool ignored_flag(const diff::Row& row) { return !row.note.empty() && row.change == diff::Change::Equal; }
}
// Target rows at the end that do nothing and have no counterpart: padding the mapping's inferred end ran into.
inline std::size_t trailing_filler_rows(std::span<const diff::Row> rows)
{
    std::size_t count = 0;
    for (auto at = rows.rbegin(); at != rows.rend(); ++at, ++count) {
        if (at->change != diff::Change::TargetOnly || !at->target || at->target->tokens.empty())
            break;
        const auto& mnemonic = at->target->tokens.front().text;
        if (mnemonic != "nop" && mnemonic != "int3")
            break;
    }
    return count;
}
// A comparison whose every difference is a numbered compiler name, which each build renumbers.
inline bool only_numbered_differences(std::span<const diff::Row> rows)
{
    bool any = false;
    for (const auto& row : rows) {
        const auto change = row.masked_change.value_or(row.change);
        if (change == diff::Change::Equal)
            continue;
        if (change != diff::Change::Arguments)
            return false;
        for (const auto* line : {row.target ? &*row.target : nullptr, row.base ? &*row.base : nullptr}) {
            if (!line)
                return false;
            for (const auto& token : line->tokens)
                if (token.differs && !token.masked) {
                    if (!diff::numbered_compiler_name(token.text))
                        return false;
                    any = true;
                }
        }
    }
    return any;
}
// A status bar's place among the differences, which are ascending row numbers.
inline QString row_position_text(std::span<const int> differences, int row, int rows)
{
    if (rows <= 0)
        return {};
    const auto count = static_cast<int>(differences.size());
    const auto found = std::ranges::lower_bound(differences, row);
    auto position = found != differences.end() && *found == row
                        ? QString("difference %1 of %2").arg(found - differences.begin() + 1).arg(count)
                    : count == 0 ? QString("no differences")
                    : count == 1 ? QString("1 difference")
                                 : QString("%1 differences").arg(count);
    if (row >= 0 && row < rows)
        position += QString(" · row %1 of %2").arg(row + 1).arg(rows);
    return position;
}
// That place for a window that only shows rows, kept current with them and the selection.
class RowPositionLabel final : public QLabel
{
  public:
    RowPositionLabel(const DiffModel& model, const QTableView& view, const QString& name, QWidget* parent)
        : QLabel(parent), model_(model), view_(view)
    {
        setObjectName(name);
        setContentsMargins(ui::status_item_margins);
        const auto recount = [this] {
            differences_.clear();
            const auto rows = model_.rows();
            for (std::size_t row = 0; row < rows.size(); ++row)
                if (rows[row].masked_change.value_or(rows[row].change) != diff::Change::Equal)
                    differences_.push_back(static_cast<int>(row));
            refresh();
        };
        connect(&model, &QAbstractItemModel::modelReset, this, recount);
        connect(&model, &QAbstractItemModel::dataChanged, this, recount);
        connect(view.selectionModel(), &QItemSelectionModel::currentChanged, this, [this] { refresh(); });
    }

  private:
    void refresh() { setText(row_position_text(differences_, view_.currentIndex().row(), model_.rowCount())); }
    const DiffModel& model_;
    const QTableView& view_;
    std::vector<int> differences_;
};
// The same View menu entry in every window that shows diff rows; the choice is remembered between them.
inline QAction* add_show_bytes_action(QMenu& menu, DiffModel& model, QTableView& view)
{
    auto* action = menu.addAction("Show bytes");
    action->setObjectName("diffShowBytes");
    action->setCheckable(true);
    action->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_B));
    action->setToolTip("Shows each code row's bytes at its offset (Ctrl+B). Use it when two rows read the same but encode "
                       "differently. Marked bytes differ. A relocated field shows the bytes stored on each side.");
    action->setChecked(QSettings().value("diff/showBytes", false).toBool());
    model.show_bytes = action->isChecked();
    QObject::connect(action, &QAction::toggled, &view, [target = &model, table = &view](bool shown) {
        target->show_bytes = shown;
        QSettings().setValue("diff/showBytes", shown);
        table->viewport()->update();
    });
    return action;
}

class DiffDelegate final : public QStyledItemDelegate
{
  public:
    DiffDelegate(DiffModel& model, QTableView& view, bool omit_clipped_ascii = false)
        : QStyledItemDelegate(&view), model_(model), view_(view), omit_clipped_ascii_(omit_clipped_ascii) {}
    // Every left click on a row: the token it landed on, or null for the rest of the row.
    std::function<void(int row, int column, const diff::Token* token)> token_clicked;
    const diff::Token* token_at(const QModelIndex& index, QPointF position) const
    {
        if (!model_.result || !index.isValid() || index.row() >= model_.rowCount())
            return nullptr;
        const auto& row = model_.rows()[static_cast<std::size_t>(index.row())];
        const auto* line = diff_rows_detail::side_line(row, index.column());
        if (!line)
            return nullptr;
        const auto* other = diff_rows_detail::side_line(row, index.column() ? 0 : 1);
        const QFontMetricsF metrics(ui::code_font());
        const auto rect = view_.visualRect(index);
        if (!on_instruction(rect, position)) return nullptr;
        qreal x = row_layout(metrics, rect, index.column()).tokens;
        const auto tokens = visible_tokens(*line, other, metrics, x, cutoff(rect, metrics));
        for (const auto& token : tokens | std::views::join) {
            const auto width = metrics.horizontalAdvance(token_text(token, *line, other));
            if (position.x() >= x && position.x() < x + width)
                return &token;
            x += width;
        }
        return nullptr;
    }
    void paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const override
    {
        if (!model_.result || index.row() < 0 || index.row() >= model_.rowCount())
            return;
        const auto& row = model_.rows()[static_cast<std::size_t>(index.row())];
        const auto change = row.masked_change.value_or(row.change);
        painter->save();
        painter->setClipRect(option.rect);
        const bool selected = option.state.testFlag(QStyle::State_Selected);
        const auto& colors = ui::colors();
        const auto fill_row = [&](const QRect& area) {
            // Opaque first: the style's selection marker would show through in each column.
            painter->fillRect(area, colors.base);
            if (selected)
                painter->fillRect(area, option.state.testFlag(QStyle::State_Active) ? colors.selection : colors.selection_inactive);
            else if (change == diff::Change::TargetOnly)
                painter->fillRect(area, colors.diff_delete_row);
            else if (change == diff::Change::BaseOnly)
                painter->fillRect(area, colors.diff_insert_row);
            else if (change != diff::Change::Equal)
                painter->fillRect(area, colors.diff_changed_row);
        };
        fill_row(option.rect);
        const auto* line = diff_rows_detail::side_line(row, index.column());
        const auto* other = diff_rows_detail::side_line(row, index.column() ? 0 : 1);
        if (line) {
            painter->setFont(ui::code_font());
            const QFontMetricsF metrics(painter->font());
            const auto height = instruction_height(option.rect);
            const qreal baseline = option.rect.top() + (height - metrics.height()) / 2 + metrics.ascent();
            const auto at = row_layout(metrics, option.rect, index.column());
            if (const auto glyph = diff_rows_detail::change_glyph(change); !glyph.isEmpty()) {
                painter->setPen(diff_rows_detail::change_glyph_color(change));
                painter->drawText(QPointF(at.glyph, baseline), glyph);
            }
            painter->setPen(colors.text_muted);
            if (line->source_line)
                painter->drawText(QPointF(at.line, baseline), QString::number(*line->source_line).rightJustified(model_.line_digits(index.column()), ' '));
            painter->drawText(QPointF(at.offset, baseline), QString::number(line->offset, 16).rightJustified(6, ' ') + ':');
            if (!(row.masked_change ? row.masked_causes : row.causes).empty()) {
                painter->setPen(colors.warning);
                painter->drawText(QPointF(at.cause, baseline), "M");
            } else if (!row.encoding.empty() && change != diff::Change::Equal) {
                // Not a mapping matter: the same instruction, assembled to other bytes.
                painter->setPen(colors.text_muted);
                painter->drawText(QPointF(at.cause, baseline), "E");
            } else if (diff_rows_detail::ignored_flag(row)) {
                painter->setPen(colors.text_muted);
                painter->drawText(QPointF(at.cause, baseline), "F");
            }
            if (model_.bytes_shown())
                paint_bytes(*painter, metrics, QPointF(at.bytes, baseline), row, *line, index.column());
            if (model_.branch_source(index.row(), index.column())) {
                painter->setPen(branch_color(index.row()));
                painter->drawText(QPointF(at.arrow, baseline), branch_arrow());
            }
            const auto cut_mark = QStringLiteral("\u2026");
            const auto cut_at = cutoff(option.rect, metrics);
            const auto cut_width = option.rect.right() + 1 - cut_at;
            bool cut_difference = false;
            qreal x = at.tokens;
            const auto tokens = visible_tokens(*line, other, metrics, x, cut_at);
            for (const auto& t : tokens | std::views::join) {
                const auto text = token_text(t, *line, other);
                const auto width = metrics.horizontalAdvance(text);
                cut_difference = cut_difference || (x + width > cut_at && t.differs && !t.masked);
                const QRectF token_area(x, option.rect.top() + ui::spacing_tight, width, height - 2 * ui::spacing_tight);
                // A field's held-back bytes tint in turn, as in the mapping window, so its four bytes read as one.
                const bool field_bytes = t.field && t.kind != diff::TokenKind::Symbol && (text == QLatin1String("??") || text == QLatin1String("?"));
                const bool field_teal = t.field && (*t.field / 4) % 2 == 0;
                if (field_bytes)
                    painter->fillRect(token_area, field_teal ? colors.field_a_fill : colors.field_b_fill);
                if (t.field && model_.selected_field == t.field)
                    painter->fillRect(token_area, colors.diff_highlight);
                if (!highlight_.isEmpty() && highlight_ == text && kind_ == t.kind && (sides_ & (1u << index.column()))) {
                    painter->fillRect(token_area, colors.diff_highlight);
                    painter->setPen(colors.diff_highlight_border);
                    painter->drawRect(token_area);
                }
                QColor color = colors.text;
                // Two operands of different shapes line up token by token, so a bracket can land on a register.
                if (t.differs && !t.masked && !diff_rows_detail::punctuation_only(text))
                    color = colors.diff_args[qHash(text) % ui::diff_argument_colors];
                if (change == diff::Change::TargetOnly)
                    color = colors.diff_delete;
                if (change == diff::Change::BaseOnly)
                    color = colors.diff_insert;
                if (change == diff::Change::Replace ||
                    (change == diff::Change::Opcode && t.kind == diff::TokenKind::Mnemonic))
                    color = colors.diff_replace;
                if (t.masked) {
                    painter->fillRect(token_area, colors.mask_fill);
                    color = colors.text_muted;
                }
                // The pipes around a data row's ASCII column frame it; they carry no difference.
                if (t.kind == diff::TokenKind::Padding || line->kind == diff::Line::Kind::Padding || text == QLatin1String("|"))
                    color = colors.text_muted;
                if (field_bytes)
                    color = field_teal ? colors.field_a_text : colors.field_b_text;
                // A target read from the original's bytes is not in the mapping: amber with a dotted underline,
                // so it never reads as a recorded reference with the same name.
                if (t.observed && !t.masked) {
                    color = colors.warning;
                    QPen dotted(color, ui::border_width, Qt::DotLine);
                    painter->setPen(dotted);
                    const auto under = baseline + metrics.descent() / 2;
                    painter->drawLine(QPointF(x, under), QPointF(x + width, under));
                }
                painter->setPen(color);
                painter->drawText(QPointF(x, baseline), text);
                x += width;
            }
            const auto masked = index.column() ? row.base_masked_bytes : row.target_masked_bytes;
            if (masked) {
                const auto badge = QString("[%1 masked %2]").arg(masked).arg(masked == 1 ? "byte" : "bytes");
                painter->setPen(colors.text_muted);
                painter->drawText(QPointF(x + ui::spacing_group, baseline), badge);
                x += metrics.horizontalAdvance(badge) + 2 * ui::spacing_group;
            }
            if (line->branch_row) {
                // The operand already says where it lands, in the offset column's terms.
                const auto label = branch_label(*line);
                painter->setPen(branch_color(static_cast<int>(*line->branch_row)));
                painter->drawText(QPointF(x + ui::spacing_group, baseline), label);
                x += metrics.horizontalAdvance(label) + 2 * ui::spacing_group;
            }
            // A row is never cut silently: the tooltip has all of it, and amber says the cut part holds a difference.
            if (x > cut_at) {
                const QRect area(cut_at, option.rect.top(), cut_width, height);
                fill_row(area);
                painter->setPen(cut_difference ? colors.warning : colors.text_muted);
                painter->drawText(QPointF(cut_at + ui::spacing_tight, baseline), cut_mark);
            }
            if (index.column() == 0 && option.rect.height() >= ui::diff_call_row_height)
                if (const auto* note = model_.original_call_note(line->offset)) {
                    // Use a separate line. Show bytes and long names cannot steal space from the instruction.
                    const auto width = option.rect.right() + 1 - at.offset - ui::cell_padding_right;
                    painter->setPen(colors.text_muted);
                    painter->drawText(QPointF(at.offset, baseline + diff_row_height),
                                      metrics.elidedText(*note, Qt::ElideRight, width));
                }
        }
        if (selected) {
            // The current row keeps its diff colours, so it is only outlined.
            painter->setPen(option.widget && option.widget->hasFocus() ? colors.focus : colors.border_strong);
            const auto area = option.rect.adjusted(0, 0, index.column() == 0 ? 0 : -1, -1);
            painter->drawLine(area.topLeft(), area.topRight());
            painter->drawLine(area.bottomLeft(), area.bottomRight());
            if (index.column() == 0) painter->drawLine(area.topLeft(), area.bottomLeft());
            else painter->drawLine(area.topRight(), area.bottomRight());
        }
        painter->restore();
    }
    QSize sizeHint(const QStyleOptionViewItem&, const QModelIndex&) const override { return {0, diff_row_height}; }
    bool editorEvent(QEvent* event, QAbstractItemModel*, const QStyleOptionViewItem& option,
                     const QModelIndex& index) override
    {
        if (event->type() != QEvent::MouseButtonRelease || !model_.result || !index.isValid())
            return false;
        const auto* mouse = static_cast<QMouseEvent*>(event);
        if (mouse->button() != Qt::LeftButton)
            return false;
        if (!on_instruction(option.rect, mouse->position())) {
            if (token_clicked) token_clicked(index.row(), index.column(), nullptr);
            return false;
        }
        const auto& row = model_.rows()[static_cast<std::size_t>(index.row())];
        const auto* line = diff_rows_detail::side_line(row, index.column());
        if (!line)
            return false;
        const auto* other = diff_rows_detail::side_line(row, index.column() ? 0 : 1);
        const QFontMetricsF metrics(ui::code_font());
        const auto at = row_layout(metrics, option.rect, index.column());
        const auto go_to_row = [&](int destination) {
            view_.setCurrentIndex(model_.index(destination, index.column()));
            view_.scrollTo(view_.currentIndex(), QAbstractItemView::PositionAtCenter);
            return true;
        };
        if (const auto source = model_.branch_source(index.row(), index.column());
            source && mouse->position().x() >= at.arrow && mouse->position().x() < at.tokens)
            return go_to_row(*source);
        if (token_clicked)
            token_clicked(index.row(), index.column(), token_at(index, mouse->position()));
        qreal x = at.tokens;
        for (const auto& token : line->tokens) {
            const auto text = token_text(token, *line, other);
            const auto width = metrics.horizontalAdvance(text);
            if (mouse->position().x() >= x && mouse->position().x() < x + width &&
                token.kind != diff::TokenKind::Text) {
                if (highlight_ == text && kind_ == token.kind)
                    sides_ = sides_ == 3 ? 0 : 3;
                else {
                    highlight_ = text;
                    kind_ = token.kind;
                    sides_ = 1u << index.column();
                }
                view_.viewport()->update();
                return true;
            }
            x += width;
        }
        const auto masked = index.column() ? row.base_masked_bytes : row.target_masked_bytes;
        if (masked)
            x += metrics.horizontalAdvance(QString("[%1 masked %2]").arg(masked).arg(masked == 1 ? "byte" : "bytes")) + 2 * ui::spacing_group;
        if (line->branch_row && *line->branch_row < static_cast<unsigned>(model_.rowCount()) && mouse->position().x() >= x &&
            mouse->position().x() < x + metrics.horizontalAdvance(branch_label(*line)) + 2 * ui::spacing_group)
            return go_to_row(static_cast<int>(*line->branch_row));
        return false;
    }
    void clear_highlight()
    {
        sides_ = 0;
        highlight_.clear();
        view_.viewport()->update();
    }

  private:
    int instruction_height(const QRect& cell) const
    {
        return model_.has_original_call_notes() ? std::min(cell.height(), diff_row_height) : cell.height();
    }
    bool on_instruction(const QRect& cell, QPointF point) const
    {
        return point.x() >= cell.left() && point.x() < cell.left() + cell.width() &&
            point.y() >= cell.top() && point.y() < cell.top() + instruction_height(cell);
    }
    static int cutoff(const QRect& rect, const QFontMetricsF& metrics)
    {
        return rect.right() + 1 - qCeil(metrics.horizontalAdvance(QStringLiteral("\u2026"))) - ui::spacing_compact;
    }
    std::array<std::span<const diff::Token>, 2> visible_tokens(const diff::Line& line, const diff::Line* other, const QFontMetricsF& metrics,
                                                            qreal left, qreal right) const
    {
        const std::span<const diff::Token> tokens(line.tokens);
        if (!omit_clipped_ascii_)
            return {tokens, {}};
        const auto begin = std::ranges::find_if(tokens, [](const diff::Token& token) {
            return token.kind == diff::TokenKind::Text && token.text == " |";
        });
        if (begin == tokens.end())
            return {tokens, {}};
        const auto end = std::find_if(begin + 1, tokens.end(), [](const diff::Token& token) {
            return token.kind == diff::TokenKind::Text && token.text == "|";
        });
        if (end == tokens.end())
            return {tokens, {}};
        for (auto token = tokens.begin(); token != end + 1; ++token)
            left += metrics.horizontalAdvance(token_text(*token, line, other));
        if (left <= right)
            return {tokens, {}};
        // Remove the spacing that lined up the text column. Relocations following it still have room to show.
        auto bytes_end = begin;
        while (bytes_end != tokens.begin() && (bytes_end - 1)->text.find_first_not_of(' ') == std::string::npos)
            --bytes_end;
        return {tokens.first(bytes_end - tokens.begin()), tokens.subspan(end + 1 - tokens.begin())};
    }
    // A relocated field's target reads as a name. Display only: the rows keep what was compared.
    // Two different names on the sides of a row stay raw when they read the same.
    static QString token_text(const diff::Token& token, const diff::Line& line, const diff::Line* other)
    {
        const auto raw = [](const diff::Token& shown) {
            return QString::fromUtf8(shown.text.data(), static_cast<qsizetype>(shown.text.size())).left(2048);
        };
        const auto target = [](const diff::Token& shown) { return shown.field && shown.kind == diff::TokenKind::Symbol; };
        const auto text = raw(token);
        if (line.kind == diff::Line::Kind::Code || !target(token)) return text;
        const auto readable = readable_symbol_name(text);
        if (other && readable != text)
            for (const auto& across : other->tokens)
                if (target(across) && across.text != token.text && readable_symbol_name(raw(across)) == readable) return text;
        return readable;
    }
    // Eight bytes cover nearly every instruction; a longer one ends in a mark, and its tooltip has them all.
    static constexpr std::size_t byte_slots = 8;
    static QString branch_arrow() { return QStringLiteral("\u2192"); }
    // Each destination has its own colour, on both sides of the row, so an arrow can be told from its neighbours.
    QColor branch_color(int target) const
    {
        const auto hue = model_.branch_hue(target);
        return hue < 0 ? QColor(ui::colors().diff_branch) : QColor(ui::colors().diff_args[hue % ui::diff_argument_colors]);
    }
    QString branch_label(const diff::Line& line) const
    {
        return *line.branch_row < static_cast<unsigned>(model_.rowCount()) ? branch_arrow() : branch_arrow() + " not displayed";
    }
    // Where each part of a row starts: change glyph, line number, offset, bytes, mapping-cause mark, arrow, instruction.
    struct RowLayout {
        qreal glyph, line, offset, bytes, cause, arrow, tokens;
    };
    RowLayout row_layout(const QFontMetricsF& metrics, const QRect& cell, int column) const
    {
        RowLayout at{};
        at.glyph = cell.left() + ui::spacing_compact;
        at.line = at.glyph + metrics.horizontalAdvance(QStringLiteral("~ "));
        const auto digits = model_.line_digits(column);
        at.offset = at.line + (digits ? metrics.horizontalAdvance(QString(digits, u'0')) : 0);
        at.bytes = at.offset + metrics.horizontalAdvance(QStringLiteral("000000: "));
        at.cause = at.bytes + (model_.bytes_shown() ? metrics.horizontalAdvance(QStringLiteral("00 00 00 00 00 00 00 00 ")) : 0);
        at.arrow = at.cause + metrics.horizontalAdvance(QStringLiteral("M "));
        at.tokens = at.arrow + (model_.has_branch_targets(column) ? metrics.horizontalAdvance(QStringLiteral("  ")) : 0);
        return at;
    }
    void paint_bytes(QPainter& painter, const QFontMetricsF& metrics, QPointF at, const diff::Row& row, const diff::Line& line, int column) const
    {
        const auto& colors = ui::colors();
        const auto bytes = model_.line_bytes(line, column);
        const auto* other_line = diff_rows_detail::side_line(row, column ? 0 : 1);
        const auto other = other_line ? model_.line_bytes(*other_line, column ? 0 : 1) : std::span<const std::byte>{};
        const bool differing = row.masked_change.value_or(row.change) != diff::Change::Equal;
        const auto differs = [&](std::size_t n) { return differing && !other.empty() && (n >= other.size() || other[n] != bytes[n]); };
        const auto step = metrics.horizontalAdvance(QStringLiteral("00 "));
        for (std::size_t n = 0; n < bytes.size() && n < byte_slots; ++n) {
            const bool last = n + 1 == byte_slots && bytes.size() > byte_slots;
            bool marked = differs(n);
            for (std::size_t rest = n + 1; last && rest < bytes.size(); ++rest)
                marked = marked || differs(rest);
            painter.setPen(marked ? colors.diff_replace : colors.text_muted);
            painter.drawText(at + QPointF(step * static_cast<qreal>(n), 0), last ? QStringLiteral("\u2026") : diff_rows_detail::byte_text(bytes[n]));
        }
    }
    friend struct diffzilla::testing::compare::WorkerProbe;
    DiffModel& model_;
    QTableView& view_;
    bool omit_clipped_ascii_;
    QString highlight_;
    diff::TokenKind kind_ = diff::TokenKind::Text;
    unsigned sides_ = 0;
};

} // namespace diffzilla::gui
