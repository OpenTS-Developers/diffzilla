#include "project_data_problem.hpp"
#include "settings_window.hpp"
#include "image_locations.hpp"
#include <QSettings>
#include "ownership_range_dialog.hpp"
#include "pair_picker_dialog.hpp"
#include "row_action_delegate.hpp"
#include "diff_rows.hpp"
#include "input_stamp.hpp"
#include "source_change_watcher.hpp"
#include "symbol_names.hpp"
#include "listing_models.hpp"
#include "theme.hpp"
#include "project_page.hpp"
#include "diff_chrome.hpp"
#include "input_path_metadata.hpp"
#include "image_coverage_strip.hpp"
#include "symbol_page.hpp"
#include "project_scores.hpp"
#include "create_module.hpp"
#include "output_read_coordinator.hpp"
#include "input_settling.hpp"
#include "path_probe.hpp"
#include "diff_image_mode.hpp"
#include "diff_image_run.hpp"
#include "diff_image_replay.hpp"
#include "diff_image_normalization_cache.hpp"
#include "project_read_backing.hpp"
#include <QScopeGuard>
#include <set>
#include "diff_image_comparison_cache.hpp"
#include "diff_image_comparison_pool.hpp"
#include "diff_image_delivery.hpp"
#include <map>
#include <QAbstractTableModel>
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QCloseEvent>
#include <QColor>
#include <QComboBox>
#include <QDir>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMenuBar>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QShowEvent>
#include <QSignalBlocker>
#include <QProgressBar>
#include <QSortFilterProxyModel>
#include <QTime>
#include <QSplitter>
#include <QStatusBar>
#include <QTableView>
#include <QTableWidget>
#include <QTabWidget>
#include <QTimer>
#include <QVBoxLayout>
#include <algorithm>
#include <cmath>
#include <limits>

namespace diffzilla::gui
{
namespace
{
std::uint64_t checked_source_limit(std::uint64_t bytes)
{
    if (bytes < 4096 || bytes > 8ull * 1024 * 1024 * 1024)
        throw ValidationError(internal_error("Invalid image source retention budget"));
    return bytes;
}
QString percent(const QJsonValue& value)
{
    return value.isDouble() ? text(diff::format_percent(value.toDouble())) + "%" : QString("n/a");
}
QString hex(const QJsonValue& value)
{
    return value.isDouble() ? "0x" + QString::number(value.toInteger(), 16).toUpper() : QString();
}
// What a row is, for its label and the Show list. A COMDAT with no pair reads apart from the rows that
// can be real gaps.
QString definition_label(const QString& state)
{
    if (state == QLatin1String("not-in-original"))
        return QStringLiteral("Not in the original");
    if (state == QLatin1String("not-built"))
        return QStringLiteral("not in any object");
    if (state == QLatin1String("no-pair-comdat"))
        return QStringLiteral("no pair, COMDAT");
    if (state == QLatin1String("unpaired"))
        return QStringLiteral("no pair");
    if (state == QLatin1String("placement-only"))
        return QStringLiteral("section differs");
    if (state == QLatin1String("numbered"))
        return QStringLiteral("not checked");
    if (state == QLatin1String("address-only"))
        return QStringLiteral("address only");
    return state_label(state);
}
QString references_text(qint64 count)
{
    return QString("via %1 %2").arg(count).arg(count == 1 ? "reference" : "references");
}
// A numbered definition's row says how it got its result.
QString linked_label(const QJsonObject& row, const QString& state)
{
    const auto linked = row["linked"].toObject();
    if (state == QLatin1String("numbered"))
        return QStringLiteral("not checked: nothing refers to it");
    if (linked.isEmpty())
        return definition_label(state);
    const auto via = references_text(linked["references"].toInteger());
    if (state == QLatin1String("matched"))
        return "exact " + via;
    if (state == QLatin1String("consistent"))
        return "consistent, " + via;
    if (state == QLatin1String("differing")) {
        if (!linked["first_difference"].isDouble())
            return "differs, " + via;
        return QString("differs at +0x%1, %2").arg(linked["first_difference"].toInteger(), 0, 16).arg(via);
    }
    if (state == QLatin1String("conflict"))
        return QString("conflict: %1 addresses").arg(linked["addresses"].toArray().size());
    return definition_label(state);
}
QString link_sources_text(const QJsonArray& sources)
{
    QStringList names;
    for (const auto& source : sources) {
        const auto name = source.toObject()["name"].toString().left(256).toHtmlEscaped();
        if (!names.contains(name)) names.push_back(name);
    }
    if (names.size() > 4) {
        const auto more = names.size() - 4;
        names = names.mid(0, 4);
        names.push_back(QString("%1 more").arg(more));
    }
    return names.join(", ");
}
QString linked_tip(const QJsonObject& row, const QString& state, std::uint32_t image_base)
{
    const auto linked = row["linked"].toObject();
    const auto addresses = linked["addresses"].toArray();
    const auto base = [&](qint64 rva) { return va_text(static_cast<std::uint64_t>(rva), image_base); };
    QStringList lines;
    if (state == QLatin1String("conflict")) {
        lines.push_back("What refers to this disagrees about where it is. Nothing is compared, and nothing goes on from it.");
        for (const auto& value : addresses) {
            const auto address = value.toObject();
            lines.push_back(QString("%1 says %2").arg(link_sources_text(address["sources"].toArray()), base(address["rva"].toInteger())));
        }
        return lines.join("<br>");
    }
    const auto first = addresses.isEmpty() ? QJsonObject{} : addresses.first().toObject();
    if (state == QLatin1String("matched"))
        lines.push_back("All its bytes and relocations are equal, at the address what refers to it gives.");
    else if (state == QLatin1String("bytes-match"))
        lines.push_back(bytes_match_tip);
    else if (state == QLatin1String("consistent"))
        lines.push_back("The bytes it has match, but its pointers have only their own link to go on, so they are not checked.");
    else if (state == QLatin1String("address-only"))
        lines.push_back("It has no bytes to compare, such as BSS or an empty string, so this only gives its address.");
    else if (state == QLatin1String("differing"))
        lines.push_back("It differs at the address what refers to it gives. Open it to see where.");
    lines.push_back(QString("%1 gives %2").arg(link_sources_text(first["sources"].toArray()), base(first["rva"].toInteger())));
    if (linked["sources_read_equal"].toBool())
        lines.push_back("The function that refers to it can still read 100%, because it reads only the bytes its instruction uses.");
    if (linked["same_name_rva"].isDouble())
        lines.push_back(QString("The mapping has this name at %1, and a number does not say they are the same.").arg(base(linked["same_name_rva"].toInteger())));
    if (const auto shared = linked["shared_with"].toArray(); !shared.isEmpty())
        lines.push_back(QString("It shares this address with %1, which is not a finding: merged strings and folded data do this.")
                            .arg(shared.first().toString().left(256).toHtmlEscaped()));
    if (linked["past_contribution"].toBool())
        lines.push_back("It runs past the end of the allocation there.");
    if (linked["unmapped"].toBool())
        lines.push_back("The mapping has nothing at this address.");
    return lines.join("<br>");
}
ui::TextTone definition_tone(const QString& state)
{
    if (state == QLatin1String("conflict"))
        return ui::TextTone::Warning;
    if (state == QLatin1String("consistent"))
        return ui::TextTone::Default;
    return state == QLatin1String("unpaired") || state == QLatin1String("no-pair-comdat") ||
           state == QLatin1String("numbered") || state == QLatin1String("address-only")
               ? ui::TextTone::Muted
               : state_tone(state);
}
QString layout_finding_text(const QJsonObject& finding)
{
    const auto bytes = finding["bytes"].toInteger();
    const auto next = finding["next_name"].toString().left(256).toHtmlEscaped();
    if (finding["kind"] == QLatin1String("overlap"))
        return QString("This overlaps %1 by %2 bytes. Mapping work: one of the two has the wrong address or size.").arg(next).arg(bytes);
    const auto expected = finding["expected_gap"].isDouble()
                              ? QString("your object leaves %1 before the same symbol").arg(finding["expected_gap"].toInteger())
                              : QString("alignment %1").arg(finding["alignment"].toInteger());
    return QString("A %1-byte gap before %2, and %3. Mapping work: something may be unmapped here, or this size may be wrong.")
        .arg(bytes).arg(next, expected);
}
// The same finding in a few words, as plain text for the State cell.
QString layout_finding_summary(const QJsonObject& finding)
{
    const auto bytes = finding["bytes"].toInteger();
    const auto next = printable_symbol_name(finding["next_name"].toString().left(256));
    if (finding["kind"] == QLatin1String("overlap"))
        return QString("overlaps %1 by %2 bytes").arg(next).arg(bytes);
    return next.isEmpty() ? QString("%1-byte gap").arg(bytes) : QString("%1-byte gap before %2").arg(bytes).arg(next);
}
QString definition_state_tip(const QString& state)
{
    if (state == QLatin1String("not-built"))
        return "The mapping gives this symbol to a module these objects supply, and none of them defines it. It has no score.";
    if (state == QLatin1String("no-pair-comdat") || state == QLatin1String("unpaired"))
        return "No pair.";
    if (state == QLatin1String("numbered"))
        return "A compiler-numbered name such as $T12. Each build renumbers them, so the name does not say where it is. Nothing paired "
               "refers to it, so it was not compared.";
    return {};
}
// Why a row has no address. These sort last, kept together by reason.
std::pair<QString, unsigned> no_address_reason(const QString& state)
{
    if (state == QLatin1String("unpaired"))
        return {QStringLiteral("no pair"), 1};
    if (state == QLatin1String("ambiguous"))
        return {QStringLiteral("several possible pairs"), 2};
    if (state == QLatin1String("no-pair-comdat"))
        return {QStringLiteral("no pair"), 3};
    if (state == QLatin1String("numbered"))
        return {QStringLiteral("nothing refers to it"), 4};
    if (state == QLatin1String("rejected"))
        return {QStringLiteral("unreadable"), 5};
    return {QStringLiteral("no address"), 0};
}
std::optional<Rva> coordinate(const QJsonValue& value)
{
    const auto n = value.toDouble(-1);
    if (!value.isDouble() || n < 0 || n > std::numeric_limits<std::uint32_t>::max() || n != std::floor(n))
        return {};
    return Rva{static_cast<std::uint32_t>(n)};
}
QJsonObject input_for(const QJsonObject& document, const QJsonObject& row)
{
    for (const auto& value : document["inputs"].toArray()) {
        const auto input = value.toObject();
        if (input["path"] == row["input"] && input["member_identity"] == row["member_identity"])
            return input;
    }
    return {};
}
std::optional<QByteArray> input_stamp(const std::filesystem::path& path, bool tree, const NativeTaskControl* control)
{
    return tree ? diffzilla::gui::input_stamp({}, path, control) : diffzilla::gui::input_stamp(std::span(&path, 1), {}, control);
}
} // namespace
namespace
{
// The row state for each of the bar's states, in its order. The others cover bytes no definition row is about.
constexpr auto layout_findings_filter = "~layout-finding";
constexpr std::array<const char*, 7> coverage_row_states{"matched", "extent-unconfirmed", "", "", "", "incomplete", "differing"};
QString symbol_at(const ImageDiffFrame& frame, std::uint64_t rva)
{
    const ProjectSymbol* nearest = nullptr;
    for (const auto& symbol : frame.capture.revision.symbols())
        if (symbol.rva && symbol.extent_start().value <= rva && (!nearest || symbol.extent_start().value > nearest->extent_start().value))
            nearest = &symbol;
    if (!nearest)
        return {};
    // Only inside the record it belongs to: past that, the bytes are someone else's.
    for (const auto& contribution : frame.capture.revision.contributions())
        if (contribution.id == nearest->contribution_id)
            return contribution.rva.value + std::uint64_t(contribution.size) > rva ? printable_symbol_name(text(nearest->name)) : QString{};
    return {};
}
// What a range of the original holds: the symbol and module it falls in, and its first bytes.
qint64 range_bytes(const QJsonArray& ranges, const QString& state)
{
    qint64 total = 0;
    for (const auto& item : ranges) {
        const auto range = item.toObject();
        if (range["state"].toString() == state)
            total += range["size"].toInteger();
    }
    return total;
}
} // namespace

namespace
{
const ProjectSymbol* symbol_for(const ImageDiffFrame& frame, const QJsonObject& row)
{
    const auto at = frame.addresses.constFind(row["symbol_id"].toString());
    return at == frame.addresses.cend() ? nullptr : &frame.capture.revision.symbols().at(at->index);
}
} // namespace
class ImageReportModel final : public QAbstractTableModel
{
  public:
    static constexpr int va_column = 9, own_column = 10, state_role = Qt::UserRole + 3;
    ImageReportModel(bool ranges, QObject* parent) : QAbstractTableModel(parent), ranges_(ranges) {}
    std::uint64_t address_key(int row) const { return address_keys_.at(static_cast<std::size_t>(row)); }
    void set_frame(std::shared_ptr<const ImageDiffFrame> frame, bool keep_marks = false)
    {
        beginResetModel();
        frame_ = std::move(frame);
        if (!keep_marks)
            changed_paths_.clear();
        columns_.assign(static_cast<std::size_t>(rowCount()), {});
        index_definitions();
        endResetModel();
    }
    void set_changed_paths(const QStringList& paths)
    {
        // Recorded with no rows too: the frame may be waiting for its page to come to the front.
        if (ranges_)
            return;
        bool changed = false;
        for (auto path : paths) {
            path.replace(u'\\', u'/');
            if (!changed_paths_.contains(path)) {
                changed_paths_.insert(path);
                changed = true;
            }
        }
        if (changed && rowCount())
            emit dataChanged(index(0, 0), index(rowCount() - 1, columnCount() - 1));
    }

    bool out_of_date(const QJsonObject& row) const
    {
        return !ranges_ && ((!score_problem_.isEmpty() && row["strict_percent"].isDouble()) ||
            row["scores_out_of_date"].toBool() ||
            (!changed_paths_.isEmpty() && changed_paths_.contains(row["input"].toString().replace(u'\\', u'/'))));
    }
    void set_score_problem(const QString& problem)
    {
        if (score_problem_ == problem)
            return;
        score_problem_ = problem;
        if (rowCount())
            emit dataChanged(index(0, 0), index(rowCount() - 1, columnCount() - 1));
    }
    void set_effective(bool effective)
    {
        if (effective_ == effective)
            return;
        beginResetModel();
        effective_ = effective;
        columns_.assign(static_cast<std::size_t>(rowCount()), {});
        endResetModel();
    }
    const QJsonArray& entries() const { return overview().raw(); }
    QJsonValue entry(qsizetype n) const
    {
        return ranges_ ? QJsonValue(overview().at(n)) : frame_->symbols.at(n);
    }
    int rowCount(const QModelIndex& parent = {}) const override
    {
        return parent.isValid() || !frame_ ? 0 : static_cast<int>(ranges_ ? entries().size() : frame_->symbols.size());
    }
    int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : ranges_ ? 6 : 11; }
    bool number_column(int column) const
    {
        return ranges_ ? column == 1 : column == 2 || column == 3 || column == 6 || column == 7;
    }
    QVariant headerData(int section, Qt::Orientation orientation, int role) const override
    {
        if (orientation == Qt::Horizontal && role == Qt::TextAlignmentRole)
            return number_column(section) ? QVariant(static_cast<int>(number_alignment)) : QVariant{};
        if (orientation == Qt::Horizontal && role == Qt::ToolTipRole) {
            const QStringList tips =
                ranges_
                    ? QStringList{QString{}, QString{},
                                  "How these original bytes compare. Size unconfirmed means they match but "
                                  "nothing confirms where the symbol ends. Comparison unfinished means the "
                                  "comparison stopped before the end.",
                                  "The nearest mapped symbol at or before this address, within the same "
                                  "allocation.",
                                  QString{},
                                  "The first bytes of the original at this address. Blank when the file has no bytes here."}
                    : QStringList{"The linkage name, as the inputs store it.",
                                  "The comparison's result. Comparison unfinished and size unconfirmed mean "
                                  "the score may change. Hover a row for why.",
                                  "How much of this symbol matches under the enabled criteria, before masks. "
                                  "For code it scores instructions like objdiff's fuzzy match. For data it "
                                  "is the share of equal bytes.",
                                  "Also counts as matching any difference that a relocation in the mapping could explain. "
                                  "Check that relocation before editing the mapping.",
                                  QString{},
                                  "Your object or object in a library it was compared from.",
                                  "The match score with masks applied. It adds no exact-match credit.",
                                  "The score excusing mapping causes, with masks applied. It adds no "
                                  "exact-match credit.",
                                  "The result with masks applied.",
                                  "The address the mapping gives this symbol in the original. A row without "
                                  "one says why, and sorts last."};
            return section >= 0 && section < tips.size() ? tips.at(section) : QVariant{};
        }
        if (orientation != Qt::Horizontal || role != Qt::DisplayRole)
            return {};
        const QStringList labels =
            ranges_ ? QStringList{"Address", "Size", "Coverage", "Symbol", "Module", "First bytes"}
                    : QStringList{"Name", "State", "Match", "Match, excusing mapping",
                                  "Module ID", "Object", "Match with masks", "Match with masks, excusing mapping",
                                  "State with masks", "Address"};
        return section >= 0 && section < labels.size() ? labels.at(section) : QVariant{};
    }
    QVariant data(const QModelIndex& index, int role) const override
    {
        if (!index.isValid() || index.row() >= rowCount())
            return {};
        if (!ranges_ && index.column() == own_column)
            return {};
        if (role == Qt::TextAlignmentRole)
            return number_column(index.column()) ? QVariant(static_cast<int>(number_alignment)) : QVariant{};
        if (!ranges_ && role == state_role)
            return states_.at(index.row());
        if (!ranges_ && role == Qt::UserRole + 2 && index.column() == va_column)
            return static_cast<qulonglong>(address_key(index.row()));
        // Sorting asks for one column of a row many times.
        if (role == Qt::UserRole + 2 && index.column() >= (ranges_ ? 2 : 0) &&
            (ranges_ || (index.column() != 2 && index.column() != 3 && index.column() != 6 && index.column() != 7)))
            return index.column() < columnCount() ? columns_of(index.row()).at(index.column()) : QVariant{};
        if (role == Qt::UserRole)
            return entry(index.row()).toObject();
        const auto row = (ranges_ ? entries().at(index.row()) : frame_->symbols.at(index.row())).toObject();
        const bool writing = !ranges_ && row.contains("writing_problem");
        const bool stale = out_of_date(row);
        if (role == Qt::FontRole && (ranges_ ? index.column() == 5 || index.column() == 0 : index.column() == va_column))
            return ui::code_font();
        if (role == Qt::ForegroundRole) {
            if (stale && (index.column() == 1 || index.column() == 8))
                return ui::tone_color(ui::TextTone::Warning);
            if (stale && number_column(index.column()))
                return ui::tone_color(ui::TextTone::Muted);
            if (ranges_ && index.column() == 2)
                return QBrush(ui::tone_color(state_tone(row["state"].toString())));
            if (!ranges_ && index.column() == 1)
                return QBrush(ui::tone_color(definition_tone(states_.at(index.row()))));
            if (!ranges_ && index.column() == va_column && address_keys_.at(static_cast<std::size_t>(index.row())) >= no_address_key)
                return QBrush(ui::tone_color(ui::TextTone::Muted));
            if (!ranges_ && index.column() == 8)
                return QBrush(ui::tone_color(state_tone(row["effective_state"].toString())));
            if (!ranges_ && (index.column() == 2 || index.column() == 3 || index.column() == 6 || index.column() == 7)) {
                const auto value = row[index.column() == 2   ? "strict_percent"
                                       : index.column() == 3 ? "code_only_percent"
                                       : index.column() == 6 ? "effective_strict_percent"
                                                             : "effective_code_only_percent"];
                return value.isDouble() ? QVariant(QBrush(ui::tone_color(score_tone(value.toDouble(), row["state"] == "incomplete")))) : QVariant{};
            }
            return {};
        }
        const auto& columns = columns_of(index.row());
        if (stale && (index.column() == 1 || index.column() == 8)) {
            if (role == Qt::DisplayRole)
                return writing ? input_problem_label(row) : QString("out of date");
            if (role == Qt::ToolTipRole)
                return writing ? row["writing_problem"].toString().toHtmlEscaped()
                               : !score_problem_.isEmpty() ? score_problem_
                               : QString("This object changed on disk. Compare again to update its score.");
        }
        if (role == Qt::UserRole + 1)
            return columns.join('\n') + (ranges_ ? QString{} : '\n' + row["state"].toString());
        if (role == Qt::ToolTipRole && !ranges_ && index.column() == 1) {
            const auto state = row["state"].toString();
            if (const auto finding = row["layout_finding"].toObject(); !finding.isEmpty())
                return layout_finding_text(finding);
            if (row.contains("linked"))
                return linked_tip(row, state, frame_->image_base);
            if (const auto elsewhere = row["linked_elsewhere"].toArray(); !elsewhere.isEmpty()) {
                QStringList places;
                for (const auto& place : elsewhere) places.push_back(va_text(static_cast<std::uint64_t>(place.toObject()["rva"].toInteger()), frame_->image_base));
                return QString("Relocations point to %1. This row compares the address in the mapping.").arg(places.join(", "));
            }
            if (const auto labels = row["linked_labels"].toArray(); !labels.isEmpty()) {
                QStringList differing;
                for (const auto& value : labels) {
                    const auto label = value.toObject();
                    const auto how = label["state"].toString();
                    if (how == "differing")
                        differing.push_back(QString("Its stub label %1 differs at +0x%2.")
                                                .arg(label["name"].toString().left(256).toHtmlEscaped())
                                                .arg(label["first_difference"].toInteger(), 0, 16));
                    else if (how == "conflict")
                        differing.push_back(QString("Its stub label %1 has a conflict.").arg(label["name"].toString().left(256).toHtmlEscaped()));
                }
                if (!differing.isEmpty())
                    return differing.join("<br>");
            }
            if (state == "bytes-match") return bytes_match_tip_with(row["size_missing"].toObject(), frame_->image_base);
            if (state == "several-objects") return several_objects_tip(row, frame_->document);
            if (state == "extent-unconfirmed")
                return QString(extent_unconfirmed_tip);
            const auto fill_text = [fill = row["fill_bytes"].toInteger()](const char* where) {
                return fill ? QString("%1%2 byte%3 of fill").arg(where).arg(fill).arg(fill == 1 ? "" : "s") : QString{};
            };
            if (row["extent_settled_by"] == QLatin1String("original-code"))
                return QString("Neither side gives the original's size. Its code ends here and the next function starts after it%1, so the size is known.")
                    .arg(fill_text(", behind "));
            if (row["extent_settled_by_layout"].toBool())
                return QString("One side gives no size. The next item in the original starts where the layout says%1, so the size is known.")
                    .arg(fill_text(", after "));
            if (auto tip = definition_state_tip(states_.at(index.row())); !tip.isEmpty()) {
                tip += (row["state"] == QLatin1String("unpaired")
                    ? (row["referenced_in_objects"].toBool() ? QStringLiteral(" Your objects refer to it.")
                                                          : QStringLiteral(" Nothing in your objects refers to it."))
                    : QString{});
                if (row["state"] == QLatin1String("unpaired"))
                    for (const auto& reason : row["diagnostics"].toArray())
                        if (const auto line = reason.toString(); !line.startsWith("No pair."))
                            tip += ' ' + line.toHtmlEscaped() + '.';
                return tip;
            }
            if (state == "rejected")
                return row["error"].toString().left(4096).toHtmlEscaped();
            if (state == "incomplete") {
                QStringList reasons;
                for (const auto& diagnostic : row["diagnostics"].toArray())
                    if (const auto reason = diff_rows_detail::incomplete_reason(utf8(diagnostic.toString())); !reasons.contains(reason))
                        reasons.push_back(reason);
                return reasons.mid(0, 3).join("<br>");
            }
        }
        if (index.column() < 0 || index.column() >= columns.size())
            return {};
        if (role == Qt::ToolTipRole)
            return columns.at(index.column()).left(4096).toHtmlEscaped();
        if (role == Qt::DisplayRole) {
            return columns.at(index.column()).left(256);
        }
        if (role == Qt::UserRole + 2) {
            if (ranges_ && index.column() < 2)
                return row[index.column() ? "size" : "rva"].toInteger();
            if (!ranges_ &&
                (index.column() == 2 || index.column() == 3 || index.column() == 6 || index.column() == 7)) {
                const auto key = index.column() == 2   ? "strict_percent"
                                 : index.column() == 3 ? "code_only_percent"
                                 : index.column() == 6 ? "effective_strict_percent"
                                                       : "effective_code_only_percent";
                return row[key].toDouble(101);
            }
        }
        return {};
    }

  private:
    const ProjectOverviewRanges& overview() const
    {
        return effective_ ? frame_->effective_overview : frame_->overview;
    }
    static constexpr std::uint64_t no_address_key = std::uint64_t{1} << 40;
    void index_definitions()
    {
        states_.clear();
        address_keys_.clear();
        if (ranges_ || !frame_)
            return;
        states_.reserve(frame_->symbols.size());
        address_keys_.reserve(static_cast<std::size_t>(frame_->symbols.size()));
        for (qsizetype n = 0; n < frame_->symbols.size(); ++n) {
            const auto display = frame_->symbols.value(n, QLatin1StringView("display_state"));
            states_.push_back(display.isString() ? display.toString()
                : frame_->symbols.value(n, QLatin1StringView("state")).toString());
            const auto found = frame_->addresses.constFind(frame_->symbols.value(n, QLatin1StringView("symbol_id")).toString());
            address_keys_.push_back(found != frame_->addresses.cend() ? found->address.value
                                                                       : no_address_key + no_address_reason(states_.back()).second);
        }
    }
    const QStringList& columns_of(int n) const
    {
        auto& columns = columns_[static_cast<std::size_t>(n)];
        if (!columns.isEmpty())
            return columns;
        const auto row = entry(n).toObject();
        columns =
            ranges_
                ? QStringList{va_text(static_cast<std::uint64_t>(row["rva"].toInteger()), frame_->image_base),
                              QString::number(row["size"].toInteger()), state_label(row["state"].toString()),
                              row["symbol"].toString(), row["module"].toString(), row["first_bytes"].toString()}
                : QStringList{printable_symbol_name(row["name"].toString()),
                              linked_label(row, states_.at(n)),
                              percent(row["strict_percent"]),
                              percent(row["code_only_percent"]),
                              row["ownership"].toObject()["finding"].toString() == QLatin1String("not-owned")
                                  ? QStringLiteral("no module") : row["module_id"].toString(),
                              states_.at(n) == QLatin1String("not-built")
                                  ? QStringLiteral("no object defines it")
                                  : row["member_identity"].toString().isEmpty()
                                      ? row["input"].toString() : row["input_display"].toString(row["input"].toString()),
                              percent(row["effective_strict_percent"]),
                              percent(row["effective_code_only_percent"]),
                              definition_label(row["effective_state"].toString()),
                              address_keys_.at(static_cast<std::size_t>(n)) < no_address_key
                                  ? va_text(address_keys_.at(static_cast<std::size_t>(n)), frame_->image_base)
                                  : no_address_reason(states_.at(n)).first};
        return columns;
    }
    bool ranges_, effective_ = false;
    std::shared_ptr<const ImageDiffFrame> frame_;
    mutable std::vector<QStringList> columns_;
    QStringList states_;
    QSet<QString> changed_paths_;
    QString score_problem_;
    std::vector<std::uint64_t> address_keys_;
};
// The Show list on top of the text filter. A leading ! leaves that state out.
class DefinitionFilter final : public QSortFilterProxyModel
{
  public:
    using QSortFilterProxyModel::QSortFilterProxyModel;
    void set_state(const QString& state)
    {
        if (state == state_)
            return;
        beginFilterChange();
        state_ = state;
        endFilterChange(Direction::Rows);
    }
    // While the list shows gaps and overlaps, the State cell says which one, so the row doesn't look ordinary.
    QVariant data(const QModelIndex& index, int role) const override
    {
        if (role == Qt::DisplayRole && index.column() == 1 && state_ == layout_findings_filter)
            if (const auto finding = mapToSource(index).siblingAtColumn(0).data(Qt::UserRole).toJsonObject().value(QLatin1String("layout_finding")).toObject();
                !finding.isEmpty())
                return layout_finding_summary(finding);
        return QSortFilterProxyModel::data(index, role);
    }

  protected:
    bool lessThan(const QModelIndex& left, const QModelIndex& right) const override
    {
        // Address is the default sort and each row already has a numeric key.
        if (left.column() == ImageReportModel::va_column) {
            const auto* model = static_cast<const ImageReportModel*>(sourceModel());
            return model->address_key(left.row()) < model->address_key(right.row());
        }
        return QSortFilterProxyModel::lessThan(left, right);
    }
    bool filterAcceptsRow(int row, const QModelIndex& parent) const override
    {
        if (state_ == layout_findings_filter) {
            // value(), not [], which would add the key to the copy and let every row through.
            if (!sourceModel()->index(row, 0, parent).data(Qt::UserRole).toJsonObject().value(QLatin1String("layout_finding")).isObject())
                return false;
        } else if (!state_.isEmpty()) {
            const auto state = sourceModel()->index(row, 0, parent).data(ImageReportModel::state_role).toString();
            if (state_ == QLatin1String("unknown-size") ? state != "extent-unconfirmed" && state != "bytes-match"
                : state_.startsWith('!') ? state == QStringView(state_).sliced(1) : state != state_)
                return false;
        }
        return QSortFilterProxyModel::filterAcceptsRow(row, parent);
    }

  private:
    QString state_;
};
ProjectPage::ProjectPage(std::shared_ptr<ProjectContext> context, std::function<void(Rva)> navigate,
                                 QMainWindow& host, ImageReviewBridge bridge, std::uint64_t source_retention_bytes)
    : QWidget(&host), host_(host), context_(std::move(context)), session_(context_->session()),
      bridge_(std::move(bridge)), navigate_(std::move(navigate)),
      source_retention_bytes_(checked_source_limit(source_retention_bytes)),
      scores_(context_->project_scores()), runner_(std::make_unique<LatestTaskRunner>("project-scores-page")), runs_(std::make_unique<ImageRunDriverState>()),
      stamp_runner_(std::make_unique<LatestTaskRunner>("image-input-stamp")),
      comparison_cache_(std::make_shared<diff::ImageComparisonCache>()), comparison_work_(std::make_shared<diff::ImageComparisonWorkPool>(comparison_cache_)),
      normalization_cache_(std::make_shared<diff::ImageNormalizationCache>()), root_(session_.info().root),
      observed_generation_(session_.info().generation), observed_epoch_(session_.revision_epoch())
{
    writer_timer_ = new QTimer(this);
    writer_timer_->setSingleShot(true);
    writer_timer_->setTimerType(Qt::PreciseTimer);
    connect(writer_timer_, &QTimer::timeout, this, &ProjectPage::retry_pending_writes);
    output_reads().register_reader(this, [this] {
        return !capturing_ && (!runner_ || (!runner_->active() && !runner_->pending())) &&
            (!writer_runner_ || !writer_runner_->active());
    });
    scores_->driver_ = this;
    chrome_=std::make_unique<CompareActionList>(host_,*this);auto& chrome=*chrome_;
    chrome.activated=[this] { actions(); };
    review_separator_=chrome.separator();
    auto* central = this;
    auto* layout = new QVBoxLayout(central);
    layout->setContentsMargins(ui::flush_margins);
    layout->setSpacing(ui::no_spacing);
    // Inputs and rare settings open on request; the window itself is for reading results.
    inputs_ = new OptionsWindow("Your objects", "imageDiffInputs", this);
    options_ = new OptionsWindow("Project options", "imageDiffOptions", this);
    auto* settings_button = new QPushButton("Settings\u2026", options_); settings_button->setObjectName("imageDiffOpenSettings"); options_->section("Settings")->addWidget(settings_button);
    connect(settings_button, &QPushButton::clicked, this, &ProjectPage::open_project_settings);
    auto* inputs_settings = new QPushButton("Settings\u2026", inputs_); inputs_settings->setObjectName("imageDiffInputsSettings"); inputs_->section("Settings")->addWidget(inputs_settings);
    connect(inputs_settings, &QPushButton::clicked, this, &ProjectPage::open_project_settings);
    auto* input_section = inputs_->section("Your objects");
    auto* input_path = new QHBoxLayout;
    input_section->addLayout(input_path);
    input_mode_ = new QComboBox(inputs_);
    input_mode_->setObjectName("imageDiffInputMode");
    input_mode_->addItems({"Object tree", "Single object / library"});
    input_mode_->setToolTip("Object tree scans an objects folder. Single object / library compares one file.");
    path_ = new QLineEdit(inputs_);
    path_->setObjectName("imageDiffPath");
    path_->setMaxLength(4096);
    path_->setMinimumWidth(ui::path_field_width);
    path_->setPlaceholderText("Objects folder, object or library");
    choose_ = new QPushButton("Choose…", inputs_);
    choose_->setObjectName("imageDiffChoose");
    input_path->addWidget(input_mode_);
    input_path->addWidget(path_, 1);
    input_path->addWidget(choose_);
    auto* input_scope = new QHBoxLayout;
    input_section->addLayout(input_scope);
    unit_ = new QLineEdit(inputs_);
    unit_->setObjectName("imageDiffUnit");
    unit_->setMaxLength(4096);
    unit_->setPlaceholderText("Object ID (optional, for a single object)");
    member_ = new QLineEdit(inputs_);
    member_->setObjectName("imageDiffMember");
    member_->setMaxLength(4096);
    member_->setPlaceholderText("Object in the library (optional)");
    for(auto* field:{unit_,member_})field->setToolTip("Choose Single object / library to select by object ID or choose an object in a library.");
    input_scope->addWidget(unit_, 1);
    input_scope->addWidget(member_, 1);
    // On by default: a /Zi object's PDB states its data sizes. It takes no extra refreshes, and a missing PDB changes nothing.
    discover_types_ = new QCheckBox("Find type PDBs from objects", inputs_);
    discover_types_->setObjectName("imageDiffDiscoverTypes");
    discover_types_->setChecked(true);
    discover_types_->setToolTip("If you did not select a PDB for the object, use the one listed in it, from the recorded path "
                                "or next to the object, if its signature and age match. Its types give data sizes. The PDB and "
                                "object are read in the same refresh.");
    input_section->addWidget(discover_types_);
    auto* compare_section = options_->section("Compare");
    const auto criteria = add_criteria(*compare_section, options_,
                                       {"imageDiffName", "imageDiffAddress", "imageDiffValue", "imageDiffAddend",
                                        "imageDiffStorage", "imageDiffType", "imageDiffExternals"});
    names_ = criteria.name;
    addresses_ = criteria.mapped_address;
    values_ = criteria.data_value;
    addends_ = criteria.addend;
    storage_ = criteria.storage;
    types_ = criteria.type;
    externs_ = criteria.relax_externals;
    auto* padding_row = new QHBoxLayout;
    padding_ = add_padding_choice(*padding_row, options_, "imageDiffPadding");
    padding_row->addStretch();
    compare_section->addLayout(padding_row);
    ignore_masks_ = new QCheckBox("Ignore masks", options_);
    ignore_masks_->setObjectName("imageDiffIgnoreMasks");
    ignore_masks_->setToolTip("Compares without the masks in this window. Raw findings and original coverage are "
                              "still shown. Project settings do not change.");
    compare_section->addWidget(ignore_masks_);
    connect(ignore_masks_, &QCheckBox::toggled, this, [this] {
        scores_->clear_focused_frames();
        invalidate("Mask setting changed.");
        schedule();
    });
    auto* behaviour_section = options_->section("Behaviour");
    locate_ = new QCheckBox("Find similar code for functions with no pair", options_);
    locate_->setObjectName("imageDiffLocate");
    locate_->setToolTip("Lists up to three places with similar code for a row with no pair. Choosing one does not pair it or change the mapping. Apply names in the mapping on an object's page then also lists its functions with no pair, and ticks those whose code is in one place in the original.");
    automatic_ = new QCheckBox("Refresh after mapping edits", options_);
    automatic_->setObjectName("imageDiffAutomatic");
    // One choice for every project and window, remembered between sessions.
    automatic_->setChecked(QSettings().value("diff/refreshAfterMappingEdits", true).toBool());
    automatic_->setToolTip("Updates the overview after each mapping edit. Turn it off to refresh after edits only with F5. A changed object is still picked up when you come back to diffzilla.");
    behaviour_section->addWidget(locate_);
    behaviour_section->addWidget(automatic_);
    auto* project_section = options_->section("Project");
    auto* project_row = new QHBoxLayout;
    project_section->addLayout(project_row);
    auto* project_defaults = new QPushButton("Use project defaults", options_);
    project_defaults->setObjectName("imageDiffProjectDefaults");
    project_defaults->setToolTip("Goes back to the selected mapping's saved criteria, padding and mask policy.");
    connect(project_defaults, &QPushButton::clicked, this, [this] {
        preferences_override_ = false;
        {
            QSignalBlocker block(ignore_masks_);
            ignore_masks_->setChecked(false);
        }
        invalidate("Using selected mapping preferences.");
        schedule();
    });
    save_defaults_ = new QPushButton("Set as project default", options_);
    save_defaults_->setObjectName("imageDiffSaveDefaults");
    save_defaults_->setToolTip("Makes these criteria and padding the project's default. Ignore masks applies only in this "
                               "window. File > Save saves it. Undo reverses it.");
    project_row->addWidget(project_defaults);
    project_row->addWidget(save_defaults_);
    project_row->addStretch();
    set_preferences(session_.info().diff_configuration.preferences());

    auto* header = new HeaderBar(central);
    header->setObjectName("imageDiffHeader");
    auto* header_layout = new QVBoxLayout(header);
    header_layout->setContentsMargins(ui::header_margins);
    header_layout->setSpacing(ui::spacing_compact);
    layout->addWidget(header);
    auto* input = new QHBoxLayout;
    header_layout->addLayout(input);
    source_ = new QComboBox(options_);
    source_->setObjectName("imageDiffSource");
    source_->addItems({"Applied mapping", "Saved mapping"});
    source_->setToolTip("Which mapping the comparison reads: the applied mapping, which includes edits not saved yet, or the last save.");
    input_summary_ = new ElidedLabel(header);
    input_summary_->setObjectName("imageDiffInputSummary");
    input_summary_->setTextFormat(Qt::PlainText);
    ui::set_text_tone(*input_summary_, ui::TextTone::Secondary);
    run_ = new QPushButton("Refresh", header);
    run_->setObjectName("imageDiffRun");
    run_->setToolTip("Reads your objects again (F5).");
    cancel_ = new QPushButton("Cancel", header);
    cancel_->setObjectName("imageDiffCancel");
    inputs_button_ = new QPushButton("Inputs…", header);
    inputs_button_->setObjectName("imageDiffInputsButton");
    inputs_button_->setToolTip("Chooses the objects folder, object or library to compare. Use it to compare a different build.");
    connect(inputs_button_, &QPushButton::clicked, inputs_, &OptionsWindow::present);
    auto* options_button = new QPushButton("Options…", header);
    options_button->setObjectName("imageDiffOptionsButton");
    options_button->setToolTip("Comparison criteria, padding and project defaults (Ctrl+,).");
    connect(options_button, &QPushButton::clicked, options_, &OptionsWindow::present);
    auto* comparison_source = new QHBoxLayout;
    auto* source_label = new QLabel("Compare against", options_);
    source_label->setBuddy(source_);
    comparison_source->addWidget(source_label);
    comparison_source->addWidget(source_, 1);
    compare_section->insertLayout(0, comparison_source);
    input->addWidget(input_summary_, 1);
    for (auto* button : {cancel_, run_, inputs_button_, options_button})
        input->addWidget(button);
    auto* counts = new QVBoxLayout;
    header_layout->addLayout(counts);
    headline_ = new QLabel(header);
    headline_->setWordWrap(true);
    headline_->setObjectName("imageDiffHeadline");
    headline_->setTextFormat(Qt::PlainText);
    headline_->setFont(ui::bold_font(font()));
    headline_->setToolTip("Code exact: the share of all named program code bytes in exact functions. Code fuzzy: the size-weighted match of all named program code. "
                          "Functions exact includes functions not in any object. Data: equal bytes in all named program data, including data not in any object, and the number of exact data symbols. "
                          "Libraries and code made by the linker have separate figures.");
    counts->addWidget(headline_);
    counts_ = new QLabel(header);
    counts_->setWordWrap(true);
    counts_->setObjectName("imageDiffCounts");
    counts_->setTextFormat(Qt::PlainText);
    counts->addWidget(counts_);
    auto* chips = new QHBoxLayout;
    header_layout->addLayout(chips);
    const CountChip count_chips[] = {
        {nullptr, "rejected_inputs", "unreadable", "unreadable", ChipLevel::Error,
         "These objects could not be read. The table lists them. The totals use the last scores of those that were compared before, and leave out the symbols of the others."},
        {nullptr, "missing_inputs", "object missing", "objects missing", ChipLevel::Caution,
         "These objects are missing from your objects folder, and the totals use their last scores. Build them to compare them again. If you deleted them, press Refresh to take them out."},
        {nullptr, "not_built", "not in any object", "not in any object", ChipLevel::Caution,
         "Mapped symbols that none of the objects read here defines. They are not counted in the totals. Choose Not in any object in the list above the table to list them."},
        {nullptr, "layout_findings", "gap or overlap in the mapping", "gaps and overlaps in the mapping", ChipLevel::Caution,
         "A symbol that overlaps the next one, or leaves a gap too big for alignment. These are mapping work, and nothing is changed for them. Choose Gaps and overlaps in the mapping in the list above the table; State then says what was found."},
        {nullptr, "discovered_pdbs", "PDB read from objects", "PDBs read from objects", ChipLevel::Info,
         "The PDBs listed in your objects were found and matched, so their types give data sizes. Turn this off with Find type PDBs from objects under Inputs."},
        {nullptr, "bytes_match", "bytes match (size unknown)", "bytes match (size unknown)", ChipLevel::Info, bytes_match_tip},
        {nullptr, "not_owned", "no module", "no module", ChipLevel::Info,
         "Symbols paired by name that no module owns. Create a module for the object that should own them."},
        {nullptr, "several_objects", "in several objects", "in several objects", ChipLevel::Warning,
         "Remove the stale object, or create a module for the one that should own it. Hover a row to see the objects."},
        {nullptr, "extent_unconfirmed", "size unconfirmed", "sizes unconfirmed", ChipLevel::Caution,
         "Symbols that match at 100%, but one side does not state where they end, so the score covers only the bytes inside that guess. Filter on size unconfirmed to list them."},
        {nullptr, "ownership_disagreements", "in another module", "in another module", ChipLevel::Warning,
         "An object defines a non-COMDAT external that the mapping places in another module. Right-click the row and choose Review allocation ownership… to fix it."},
        {nullptr, "placement_only", "section differs", "section differs", ChipLevel::Caution,
         "Symbols whose bytes all match but whose kind of section differs. Filter on section differs to list them."},
        {nullptr, "ambiguous", "ambiguous", "ambiguous", ChipLevel::Caution,
         "Symbols whose name fits more than one mapped symbol, so they were not paired and have no score. Choose Pair with… to pair one. Filter on ambiguous to list them."},
        {nullptr, "conflict", "numbered conflict", "numbered conflicts", ChipLevel::Caution,
         "What refers to these numbered symbols disagrees about where they are. Nothing is compared for them. Choose Conflict in the list above the table to list them."},
        {nullptr, "labels_differing", "exception stub differs", "exception stubs differ", ChipLevel::Caution,
         "A numbered label that an exception frame goes through differs or has a conflict. Labels have no row of their own, so it shows in the tooltip of the function that refers to it."},
        {nullptr, "numbered", "numbered name not checked", "numbered names not checked", ChipLevel::Info,
         "Compiler-numbered names such as $T12 change with each build. The comparison checks them when a function or table refers to them. They have no score of their own. Under Show, choose Numbered to list them or Without numbered names to hide them."},
        {nullptr, "skipped_library_files", "library file skipped", "library files skipped", ChipLevel::Info,
         "Files in a library folder that could not be read, or only in part. What could not be read is left out of the comparison. A library listed by its own path in Library paths shows as unreadable instead."}};
    for (auto chip : count_chips) {
        chip.chip = new StatusChip({}, "imageDiffCountChip", header, chip.level);
        chip.chip->setObjectName(QString("imageDiffCountChip_%1").arg(chip.key));
        chip.chip->setToolTip(chip.tip);
        chips->addWidget(chip.chip);
        count_chips_.push_back(chip);
    }
    masks_chip_ = new StatusChip({}, "imageDiffChipMasks", header, ChipLevel::Info);
    normalization_chip_ = new StatusChip("comparison may take longer", "imageDiffChipNormalization", header, ChipLevel::Info);
    effective_chip_ = new StatusChip("effective view: no new exact credit", "imageDiffChipEffective", header, ChipLevel::Info);
    unsaved_chip_ = new StatusChip("mapping not saved", "imageDiffChipUnsaved", header, ChipLevel::Info);
    stale_chip_ = new StatusChip("stale", "imageDiffChipStale", header, ChipLevel::Warning);
    changed_chip_ = new StatusChip("objects changed", "imageDiffChipChanged", header, ChipLevel::Caution);
    changed_chip_->setToolTip("One of your objects changed on disk. Nothing has been read: press F5 to compare it.");
    for (auto* chip : {masks_chip_, normalization_chip_, effective_chip_, unsaved_chip_, changed_chip_, stale_chip_})
        chips->addWidget(chip);
    chips->addStretch();
    coverage_row_ = new QWidget(header);
    auto* coverage_line = new QHBoxLayout(coverage_row_);
    coverage_line->setContentsMargins(ui::flush_margins);
    header_layout->addWidget(coverage_row_);
    coverage_strip_ = new ImageCoverageStrip(coverage_row_);
    coverage_legend_ = new ImageCoverageLegend(*coverage_strip_, header);
    coverage_legend_->setContentsMargins(ui::flush_margins);
    header_layout->addWidget(coverage_legend_);
    coverage_strip_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    coverage_line->addWidget(coverage_strip_, 1);
    coverage_mode_ = new QComboBox(coverage_row_);
    coverage_mode_->setObjectName("imageDiffCoverageMode");
    coverage_mode_->addItems({"Ignoring masks", "With masks"});
    coverage_mode_->setToolTip("Which coverage the strip and table show. With masks also shows what they exclude, once every comparison covering a byte excludes it. Exact-match counts do not change.");
    coverage_line->addWidget(coverage_mode_);
    connect(coverage_mode_, &QComboBox::currentIndexChanged, this, &ProjectPage::show_coverage);
    banner_ = new SetupBanner("imageDiffBanner", central);
    banner_inputs_ = new QPushButton("Inputs…", banner_);
    banner_inputs_->setObjectName("imageDiffBannerInputs");
    connect(banner_inputs_, &QPushButton::clicked, inputs_, &OptionsWindow::present);
    banner_->add_button(banner_inputs_);
    auto* settings_fix = new QPushButton("Settings…", banner_); settings_fix->setObjectName("imageDiffBannerSettings"); banner_->add_button(settings_fix);
    banner_settings_ = settings_fix;
    settings_fix->hide();
    connect(settings_fix, &QPushButton::clicked, this, &ProjectPage::open_project_settings);
    network_use_ = new QPushButton("Use it", banner_);
    network_use_->setObjectName("imageDiffUseNetworkPath");
    banner_->add_button(network_use_);
    connect(network_use_, &QPushButton::clicked, this, [this] {
        try {
            use_network_path(session_.info().diff_configuration, session_.info().root);
            refresh();
        } catch (const std::exception& error) { report_problem(QString::fromUtf8(error.what())); }
    });
    layout->addWidget(banner_);
    // Rows wait for the complete report, so this is what a run shows.
    run_panel_ = new QWidget(central);
    run_panel_->setObjectName("imageDiffRunPanel");
    auto* run_line = new QHBoxLayout(run_panel_);
    run_line->setContentsMargins(ui::header_margins);
    run_label_ = new ElidedLabel("Reading your objects…", run_panel_);
    run_label_->setObjectName("imageDiffRunLabel");
    run_label_->setTextFormat(Qt::PlainText);
    run_line->addWidget(run_label_, 1);
    run_bar_ = new QProgressBar(run_panel_);
    run_bar_->setObjectName("imageDiffRunBar");
    run_bar_->setRange(0, 0);
    run_bar_->setMaximumWidth(ui::short_field_width);
    run_bar_->setTextVisible(false);
    run_bar_->setFixedHeight(ui::spacing_row);
    run_line->addWidget(run_bar_, 1);
    run_panel_->hide();
    layout->addWidget(run_panel_);
    auto* split = new QSplitter(Qt::Vertical, this);
    layout->addWidget(split, 1);
    tabs_ = new QTabWidget(this);
    tabs_->setObjectName("imageDiffTabs");
    tabs_->setDocumentMode(true);
    split->addWidget(tabs_);
    // The tab bar sizes a corner widget from its size hint, so the width goes on a layout.
    auto* filter_corner = new QWidget(this);
    auto* filter_layout = new QHBoxLayout(filter_corner);
    filter_layout->setContentsMargins(ui::filter_margins);
    filter_ = new QLineEdit(filter_corner);
    filter_->setPlaceholderText("Filter name, address, state, module or object");
    filter_->setToolTip("Shows rows whose name, address, state, module or object contains this text (Ctrl+F).");
    filter_->setObjectName("imageDiffFilter");
    filter_->setMinimumWidth(ui::filter_width);
    filter_layout->addWidget(filter_);
    state_filter_ = new QComboBox(filter_corner);
    state_filter_->setObjectName("imageDiffStateFilter");
    state_filter_->setSizeAdjustPolicy(QComboBox::AdjustToContents);
    state_filter_->setToolTip("Shows the symbols in one state, with how many there are of each.");
    state_filter_->addItem("All symbols", QString{});
    filter_layout->addWidget(state_filter_);
    tabs_->setCornerWidget(filter_corner, Qt::TopRightCorner);
    show_gaps_ = new QCheckBox("Show small gaps", filter_corner);
    show_gaps_->setObjectName("imageDiffShowGaps");
    show_gaps_->setToolTip("Lists short stretches between symbols that no comparison covers. These gaps are hidden by default.");
    show_gaps_->hide();
    filter_layout->addWidget(show_gaps_);
    connect(tabs_, &QTabWidget::currentChanged, filter_corner, [this](int tab) { filter_->setVisible(tab == 0); state_filter_->setVisible(tab == 0); show_gaps_->setVisible(tab == 1); });
    connect(show_gaps_, &QCheckBox::toggled, this, &ProjectPage::update_gap_rows);
    symbols_ = new QTableView(this);
    symbols_->setObjectName("imageDiffSymbols");
    symbol_model_ = new ImageReportModel(false, this);
    proxy_ = new DefinitionFilter(this);
    proxy_->setSourceModel(symbol_model_);
    proxy_->setFilterKeyColumn(-1);
    proxy_->setFilterRole(Qt::UserRole + 1);
    proxy_->setSortRole(Qt::UserRole + 2);
    symbols_->setModel(proxy_);
    symbols_->setItemDelegateForColumn(ImageReportModel::own_column, new RowActionDelegate(
        mark_own_text(), [this](const QJsonObject &row) { return editable() && can_mark_own(row); },
        [this](const QJsonObject &row) { toggle_own(row); }, symbols_,
        [](const QJsonObject &row) { return row["own"].toBool(); }));
    symbols_->setColumnWidth(ImageReportModel::own_column, own_column_width(symbols_->fontMetrics()));
    symbols_->setSortingEnabled(true);
    // In the order of the image, so a row reads beside its neighbours. A row with no address goes last and says why.
    symbols_->horizontalHeader()->moveSection(ImageReportModel::va_column, 0);
    symbols_->sortByColumn(ImageReportModel::va_column, Qt::AscendingOrder);
    ranges_ = new QTableView(this);
    ranges_->setObjectName("imageDiffRanges");
    range_model_ = new ImageReportModel(true, this);
    ranges_->setModel(range_model_);
    for (auto* table : {symbols_, ranges_}) {
        configure_result_table(*table);
        table->setContextMenuPolicy(Qt::CustomContextMenu);
        connect(table, &QWidget::customContextMenuRequested, this,
                [this, table](QPoint at) { show_review_menu(*table, at); });
    }
    symbols_->setColumnWidth(ImageReportModel::va_column, 130);
    symbols_->setColumnWidth(0, 420);
    symbols_->setColumnWidth(1, 150);
    for (int column : {2, 3, 6, 7})
        symbols_->setColumnWidth(column, 140);
    // The code-only score and module ID stay a right-click on the header away.
    symbols_->setColumnHidden(3, true);
    symbols_->setColumnHidden(4, true);
    for (int column = 6; column <= 8; ++column)
        symbols_->setColumnHidden(column, true);
    add_column_menu(*symbols_, 1, 5);
    ranges_->setColumnWidth(0, 110);
    ranges_->setColumnWidth(1, 90);
    ranges_->setColumnWidth(2, 130);
    ranges_->setColumnWidth(3, 300);
    ranges_->setColumnWidth(4, 170);
    tabs_->addTab(symbols_, "All symbols");
    tabs_->addTab(ranges_, "Coverage");
    lower_ = new QWidget(this);
    auto* lower_layout = new QVBoxLayout(lower_);
    lower_layout->setContentsMargins(ui::panel_margins);
    split->addWidget(lower_);
    split->setStretchFactor(0, 3);
    split->setStretchFactor(1, 2);
    // Locate's warning and candidates show while Locate is on, whatever Details does.
    locate_pane_ = new QWidget(lower_);
    auto* locate_layout = new QVBoxLayout(locate_pane_);
    locate_layout->setContentsMargins(ui::flush_margins);
    lower_layout->addWidget(locate_pane_);
    auto* locate_notice = new QLabel("Rows are ranked by instruction shape. Choose Pair with… to make a pair.", locate_pane_);
    locate_notice->setObjectName("imageDiffLocateNotice");
    locate_notice->setTextFormat(Qt::PlainText);
    locate_layout->addWidget(locate_notice);
    candidates_ = new QTableWidget(0, 5, locate_pane_);
    candidates_->setObjectName("imageDiffCandidates");
    candidates_->setHorizontalHeaderLabels({"Similar code", "VA", "Shape %", "Match %", "Tie"});
    configure_result_table(*candidates_);
    candidates_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    candidates_->setMaximumHeight(ui::text_panel_height);
    locate_layout->addWidget(candidates_);
    details_pane_ = new QWidget(lower_);
    details_pane_->setObjectName("imageDiffDetailsPane");
    auto* details_layout = new QVBoxLayout(details_pane_);
    details_layout->setContentsMargins(ui::flush_margins);
    lower_layout->addWidget(details_pane_, 1);
    summary_ = new QLabel(details_pane_);
    summary_->setObjectName("imageDiffSummary");
    summary_->setTextFormat(Qt::PlainText);
    summary_->setWordWrap(true);
    details_layout->addWidget(summary_);
    coverage_ = new QLabel(details_pane_);
    coverage_->setObjectName("imageDiffCoverage");
    coverage_->setTextFormat(Qt::PlainText);
    coverage_->setWordWrap(true);
    details_layout->addWidget(coverage_);
    auto* notice = new QLabel("Coverage can show ranges with or without masks. Masks do not add exact credit.",
                              details_pane_);
    notice->setWordWrap(true);
    notice->setTextFormat(Qt::PlainText);
    details_layout->addWidget(notice);
    details_ = new QPlainTextEdit(details_pane_);
    details_->setObjectName("imageDiffDetails");
    details_->setFont(ui::code_font());
    details_->setReadOnly(true);
    details_layout->addWidget(details_, 1);
    status_ = new StatusLine("Choose the objects folder in Settings, then press Compare everything.", this);
    status_->setObjectName("imageDiffStatus");
    status_->setTextFormat(Qt::PlainText);
    status_->setContentsMargins(ui::status_item_margins);
    chrome.status(status_, 1);
    open_diff_ = new QAction("Open", this);
    open_diff_->setObjectName("imageDiffOpenInDiff");
    open_diff_->setToolTip("Opens this row's pair at Symbol.");
    connect(open_diff_, &QAction::triggered, this, [this] {
        const auto row = symbols_->currentIndex().data(Qt::UserRole).toJsonObject();
        if (row.contains("writing_problem") && bridge_.open_unread) { bridge_.open_unread(row); return; }
        if (!current() || !bridge_.open_row) return;
        const auto selected = scores_->row(frame_,row);
        if (!selected) return;
        bridge_.open_row(selected);
    });
    original_ = new QAction("Show in mapper", this);
    original_->setObjectName("imageDiffShowOriginal");
    candidate_ = new QAction("Show similar code in mapper", this);
    candidate_->setObjectName("imageDiffShowCandidate");
    picker_ = new QAction("Pair with\u2026", this);
    picker_->setObjectName("imageDiffPairPicker");
    connect(picker_, &QAction::triggered, this, [this] { pick_pair(selected_action_row()); });
    own_ = new QAction("Not in the original", this);
    own_->setObjectName("imageDiffOwn");
    own_->setCheckable(true);
    own_->setToolTip("Choose a current symbol with no pair.");
    connect(own_, &QAction::triggered, this, [this] { toggle_own(selected_action_row()); });
    ownership_ = new QAction("Review allocation ownership…", this);
    ownership_->setObjectName("imageDiffOwnership");
    partial_ = new QAction("Review partial allocation…", this);
    partial_->setObjectName("imageDiffPartialOwnership");
    add_to_module_ = new QAction("Add to module…", this);
    add_to_module_->setObjectName("imageDiffAssign");
    connect(partial_, &QAction::triggered, this, &ProjectPage::review_partial_ownership);
    connect(add_to_module_, &QAction::triggered, this, &ProjectPage::review_add_to_module);
    connect(ownership_, &QAction::triggered, this, &ProjectPage::review_ownership);
    connect(symbols_, &QAbstractItemView::activated, this, [this] {
        if (open_diff_->isEnabled())
            open_diff_->trigger();
        else
            original_->trigger();
    });
    connect(ranges_, &QAbstractItemView::activated, original_, &QAction::trigger);
    debounce_ = new QTimer(this);
    debounce_->setSingleShot(true);
    debounce_->setInterval(250);
    connect(debounce_, &QTimer::timeout, this, [this] { refresh(true, false); });
    connect(run_, &QPushButton::clicked, this, &ProjectPage::refresh_by_hand);
    connect(cancel_, &QPushButton::clicked, this, [this] {
        advance_inputs();
        invalidate("Cancelled. Press Refresh to read your objects and compare again.");
        pending_ = false;
        full_refresh_pending_ = false;
    });
    connect(filter_, &QLineEdit::textChanged, proxy_, &QSortFilterProxyModel::setFilterFixedString);
    connect(state_filter_,&QComboBox::activated,this,[this]{
        set_workspace_filter(filter_->text(),state_filter_->currentIndex());
    });
    connect(coverage_legend_, &ImageCoverageLegend::stateClicked, this, &ProjectPage::filter_coverage);
    coverage_strip_->set_namer([this](std::uint64_t rva) { return frame_ ? symbol_at(*frame_, rva) : QString{}; });
    connect(original_, &QAction::triggered, this, &ProjectPage::show_original);
    connect(candidate_, &QAction::triggered, this, &ProjectPage::show_candidate);
    connect(save_defaults_, &QPushButton::clicked, this, &ProjectPage::save_preferences);
    connect(symbols_->selectionModel(), &QItemSelectionModel::currentChanged, this, &ProjectPage::show_row);
    connect(ranges_->selectionModel(), &QItemSelectionModel::currentChanged, this, &ProjectPage::show_row);
    connect(ranges_->selectionModel(), &QItemSelectionModel::currentChanged, this,
            [this](const QModelIndex& index) { coverage_strip_->set_selected(index.row()); });
    connect(coverage_strip_, &ImageCoverageStrip::rangeSelected, this, [this](int row) {
        tabs_->setCurrentIndex(1);
        ranges_->setRowHidden(row, false);
        const auto index = range_model_->index(row, 0);
        ranges_->setCurrentIndex(index);
        ranges_->scrollTo(index);
    });
    connect(coverage_strip_, &ImageCoverageStrip::rangeActivated, this, [this](int) { show_original(); });
    connect(tabs_, &QTabWidget::currentChanged, this, [this](int tab) {
        if (keeping_coverage_ && tab != 1) {
            keeping_coverage_ = false;
            if (frame_ && !current())
                status_->setText("Scores out of date. Reading your objects…");
        }
        show_row();
    });
    connect(candidates_, &QTableWidget::itemSelectionChanged, this, &ProjectPage::actions);
    for (auto* edit : {path_, unit_, member_}) {
        connect(edit, &QLineEdit::textChanged, this, [this] {
            advance_inputs();
            invalidate("Objects changed. Press Refresh.");
            pending_ = false;
        });
        connect(edit, &QLineEdit::returnPressed, this, [this] { refresh(); });
    }
    connect(input_mode_, &QComboBox::currentIndexChanged, this, [this] {
        advance_inputs();
        invalidate("Input mode changed; refresh required.");
        pending_ = false;
        unit_->setEnabled(input_mode_->currentIndex() == 1);
        member_->setEnabled(input_mode_->currentIndex() == 1);
    });
    unit_->setEnabled(false);
    member_->setEnabled(false);
    connect(source_, &QComboBox::currentIndexChanged, this, [this] {
        preferences_override_ = false;
        scores_->clear_focused_frames();
        invalidate("Mapping source changed.");
        schedule();
    });
    auto change_preferences = [this] {
        preferences_override_ = true;
        scores_->clear_focused_frames();
        invalidate("Comparison settings changed.");
        schedule();
    };
    for (auto* c : {names_, addresses_, values_, addends_, storage_, types_, externs_})
        connect(c, &QCheckBox::toggled, this, change_preferences);
    connect(padding_, &QComboBox::currentIndexChanged, this, change_preferences);
    connect(locate_, &QCheckBox::toggled, this, [this] {
        update_lower();
        invalidate("Similar code settings changed.");
        schedule();
    });
    connect(discover_types_, &QCheckBox::toggled, this, [this] {
        scores_->clear_focused_frames();
        invalidate("Type PDB discovery changed.");
        schedule();
    });
    connect(automatic_, &QCheckBox::toggled, this, [this](bool on) {
        QSettings().setValue("diff/refreshAfterMappingEdits", on);
        if (on) {
            advance_inputs();
            invalidate("Automatic refresh is on. Reading outputs.");
            schedule();
        }
    });
    // Typing in Inputs does not start a comparison, but its old frame cannot authorize a module review.
    for (auto* field : {path_, unit_, member_})
        connect(field, &QLineEdit::textChanged, this, [this] { ++input_selection_request_; });
    connect(input_mode_, &QComboBox::currentIndexChanged, this, [this] { ++input_selection_request_; });
    connect(path_, &QLineEdit::textEdited, this, [this] { path_->setProperty("pathChosenHere", path_->text()); });
    connect(choose_, &QPushButton::clicked, this, [this] {
        QPointer<ProjectPage> self(this);
        const auto selected =
            input_mode_->currentIndex() == 0
                ? QFileDialog::getExistingDirectory(this, "Choose the objects folder", path_->text())
                : QFileDialog::getOpenFileName(this, "Choose your object or library", path_->text(),
                                               "Objects and libraries (*.obj *.lib *.a);;All files (*)");
        if (!self || selected.isEmpty())
            return;
        try {
            QSettings settings;
            remember_network_path(settings, self->session_.info().root, selected);
            self->path_->setText(selected);
            self->refresh();
        } catch (const std::exception& error) { self->report_problem(QString::fromUtf8(error.what())); }
    });

    connect(&output_reads(), &OutputReadCoordinator::buildActivityChanged, this, [this](bool active) {
        if (affected_only_ && !full_refresh_pending_) {
            if (active) {
                ++stamp_request_;
                advance_inputs(true);
                invalidate(output_reads().wait_text(), true, false, true, false);
                pending_ = true;
            } else {
                schedule();
            }
            return;
        }
        advance_inputs(false, true);
        invalidate(active ? output_reads().wait_text() : "Build finished; refreshing inputs.", true, false, true, false);
        pending_ = true;
        if (!active)
            schedule();
    });
    connect(qApp, &QGuiApplication::applicationStateChanged, this, [this](Qt::ApplicationState state) {set_application_active(state==Qt::ApplicationActive); });
    connect(&session_, &Session::busyChanged, this, [this](bool busy) {
        if (property("workspacePage").toBool() && !property("workspaceProjectStarted").toBool())
            return;
        if (busy)
            invalidate("Mapping operation in progress.", false, true, false);
        else if (automatic_->isChecked() || pending_)
            schedule();
        actions();
    });
    connect(&session_, &Session::infoChanged, this, [this] {
        if (root_ != session_.info().root ||
            (property("workspacePage").toBool() && !property("workspaceProjectStarted").toBool())) {
            return;
        }
        if (observed_generation_ != session_.info().generation || observed_epoch_ != session_.revision_epoch()) {
            observed_generation_ = session_.info().generation;
            observed_epoch_ = session_.revision_epoch();
            invalidate("The mapping changed.", true, true);
            if (automatic_->isChecked())
                schedule();
        }
        actions();
    });
    connect(&session_, &Session::saved, this, [this] {
        if (property("workspacePage").toBool() && !property("workspaceProjectStarted").toBool())
            return;
        invalidate("Saved snapshot changed.", true, true);
        if (automatic_->isChecked())
            schedule();
    });
    auto* file_menu = chrome.menu("File"); file_menu->setObjectName("imageDiffFileMenu");
    file_menu->addAction("Settings\u2026", this, &ProjectPage::open_project_settings)->setObjectName("imageDiffSettingsAction");
    file_menu->addAction("Inputs…", inputs_, &OptionsWindow::present)->setObjectName("imageDiffInputsAction");
    file_menu->addAction("Refresh", QKeySequence(Qt::Key_F5), this, &ProjectPage::refresh_by_hand)->setObjectName("imageDiffRefreshAction");
    file_menu->addAction(mirror_button(*cancel_, this));
    file_menu->addSeparator();
    auto* save = file_menu->addAction("Save", QKeySequence::Save, this, [this] {
        if (!session_.busy())
            session_.save();
    });
    save->setObjectName("imageDiffSave");
    file_menu->addSeparator();
    file_menu->addAction("Close", QKeySequence::Close, &host_, &QWidget::close)->setObjectName("imageDiffCloseAction");
    auto* edit_menu = chrome.menu("Edit"); edit_menu->setObjectName("imageDiffEditMenu");
    auto* undo = edit_menu->addAction("Undo", QKeySequence::Undo, this, [this] {
        if (!session_.busy())
            session_.undo();
    });
    undo->setObjectName("imageDiffUndo");
    auto* redo = edit_menu->addAction("Redo", QKeySequence::Redo, this, [this] {
        if (!session_.busy())
            session_.redo();
    });
    redo->setObjectName("imageDiffRedo");
    edit_menu->addSeparator();
    copy_id_ = edit_menu->addAction("Copy ID", this, &ProjectPage::copy_identifiers);
    copy_id_->setObjectName("imageDiffCopyId");
    copy_id_->setToolTip("Copies the stable IDs of the current row.");
    auto* view_menu = chrome.menu("View"); view_menu->setObjectName("imageDiffViewMenu");
    details_action_ = view_menu->addAction("Details");
    details_action_->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_D));
    details_action_->setObjectName("imageDiffDetailsAction");
    details_action_->setCheckable(true);
    details_action_->setToolTip("Full totals and details for the current row.");
    connect(details_action_, &QAction::toggled, this, &ProjectPage::update_lower);
    view_menu->addAction("Find", QKeySequence(Qt::CTRL | Qt::Key_F), this, [this] { filter_->setFocus(); })->setObjectName("imageDiffFindAction");
    view_menu->addSeparator();
    view_menu->addAction(mirror_checkbox(*automatic_, this));
    view_menu->addAction(mirror_checkbox(*locate_, this));
    view_menu->addSeparator();
    view_menu->append([](QMenu& menu) { add_theme_menu(menu); });
    auto* review_menu = chrome.menu("Review"); review_menu_ = review_menu->widget();
    review_menu->setToolTipsVisible(true);
    review_menu->addActions({open_diff_, original_, candidate_});
    review_menu->addSeparator();
    review_menu->addActions({picker_, own_, ownership_, partial_, add_to_module_});
    auto* compare_menu = chrome.menu("Compare"); compare_menu->setObjectName("imageDiffCompareMenu");
    auto* options_action = compare_menu->addAction("Options…", options_, &OptionsWindow::present);
    options_action->setObjectName("imageDiffOptionsAction");
    options_action->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_Comma));
    compare_menu->addSeparator();
    compare_menu->addAction(mirror_button(*project_defaults, this));
    compare_menu->addAction(mirror_button(*save_defaults_, this));

    update_lower();
    actions();
    connect(scores_.get(),&ProjectScores::changed,this,[this]{
        if(!frame_||run_in_flight())return;
        const auto current=scores_->frame_for(frame_);
        if(current!=frame_&&current->capture.generation==session_.info().generation&&current->capture.epoch==session_.revision_epoch())adopt_frame(current,request_);
    });
}
ProjectPage::~ProjectPage()
{
    draining_ = true;
    if (bridge_scope_)
        bridge_scope_->revoke();
    delete review_dialog_.data();
    disconnect(&session_, nullptr, this, nullptr);
    disconnect(qApp, nullptr, this, nullptr);
    for (auto* menu : chrome_->menus()) disconnect(menu, nullptr, this, nullptr);
    disconnect(&output_reads(), nullptr, this, nullptr);
    output_reads().remove_reader(this);
    if (scores_->driver_ == this) scores_->driver_.clear();
    stop_runs();
    comparison_work_->cancel_all();
    runner_.reset();
    stamp_runner_.reset();
    writer_runner_.reset();
    comparison_work_.reset();

}
void ProjectPage::set_application_active(bool active)
{
        suspended_ = !active;
        if (!suspended_) {
            if (frame_ && output_reads().building())
                status_->setText("Scores out of date. " + output_reads().wait_text());
            focus_returned();
            return;
        }
        // Another application has focus: what is running finishes, and only the open object's own comparison
        // starts. A review stops, because what it showed can change out of sight.
        ++stamp_request_;
        if (!may_read_open_object())
            debounce_->stop();
        writer_timer_->stop();
        if (pending_ && !run_in_flight() && !output_reads().building() && !may_read_open_object())
            status_->setText("The comparison will start when you return to diffzilla.");
        review_loading_ = false;
        if (bridge_scope_) {
            bridge_scope_->revoke();
            bridge_scope_.clear();
        }
        if (review_dialog_)
            review_dialog_->reject();
        actions();
}

void ProjectPage::shown()
{
    check_objects_folder();
    if (!objects_folder_problem().isEmpty()) {
        pending_ = false;
        if (!run_in_flight())
            status_->setText(frame_ ? QString("Scores out of date.") : QString{});
        actions();
        return;
    }
    // Opening is asking for the comparison, so it starts here and not when focus next comes back.
    if (pending_ || (!frame_ && !run_in_flight() && has_input())) {
        if (may_read() && !held_.isEmpty())
            status_->setText(frame_ ? "Scores out of date. " + held_ : held_);
        else if (may_read())
            status_->setText("Starting the comparison…");
        else if (output_reads().building() && !showing_retained_coverage())
            status_->setText(frame_ ? "Scores out of date. Waiting for the build to finish."
                                   : "Waiting for the build to finish.");
        else if (suspended_ && !run_in_flight())
            status_->setText("The comparison will start when you return to diffzilla.");
        schedule();
    }
    actions();
}
void ProjectPage::closing()
{
    draining_ = true;
    advance_inputs();
    invalidate("Closing.");
}
void ProjectPage::open_root(const QString& value, bool explicit_full)
{
    const bool changed = input_mode_->currentIndex() != 0 || path_->text() != value;
    {
        const QSignalBlocker mode_changed(input_mode_), path_changed(path_);
        input_mode_->setCurrentIndex(0);
        path_->setText(value);
    }
    unit_->setEnabled(false);
    member_->setEnabled(false);
    check_objects_folder(true);
    if (changed && (!run_in_flight() || objects_folder_problem().isEmpty())) {
        advance_inputs();
        invalidate("Objects changed. Press Refresh.");
    }
    if (explicit_full)
        refresh_everything();
    else
        refresh();
}
void ProjectPage::open_input(const QString& value, const QString& unit, const QString& member)
{
    input_mode_->setCurrentIndex(1);
    path_->setText(value);
    unit_->setText(unit);
    member_->setText(member);
    refresh();
}
bool ProjectPage::may_continue() const
{
    const bool visible = property("workspacePage").toBool()
        ? host_.isVisible() && property("workspaceProjectStarted").toBool() : isVisible();
    return !draining_ && visible && !output_reads().building() && !session_.busy() && session_.info().loaded &&
           session_.info().has_image;
}
bool ProjectPage::may_read() const { return may_continue() && !suspended_; }
bool ProjectPage::has_input() const
{
    return !path_->text().isEmpty() || (input_mode_->currentIndex() == 0 && !session_.info().diff_configuration.rebuilt_root().empty());
}
QString ProjectPage::objects_folder_setting() const
{
    if (input_mode_->currentIndex() != 0)
        return {};
    return path_->text().isEmpty() ? text(session_.info().diff_configuration.rebuilt_root()) : path_->text();
}
QString ProjectPage::objects_folder_problem() const
{
    return checked_folder_problem_.isEmpty() || checked_folder_root_ != session_.info().root ||
        checked_folder_setting_ != objects_folder_setting() ? QString{} : checked_folder_problem_;
}
void ProjectPage::open_project_settings()
{
    auto* settings = open_settings(session_, &host_);
    connect(settings, &QDialog::finished, this, &ProjectPage::recheck_missing_objects_folder,
            Qt::ConnectionType(Qt::UniqueConnection | Qt::SingleShotConnection));
}

void ProjectPage::recheck_missing_objects_folder()
{
    if (!objects_folder_problem().isEmpty()) {
        check_objects_folder(true);
        actions();
    }
}

void ProjectPage::check_objects_folder(bool recheck)
{
    if (!may_read())
        return;
    const auto& root = session_.info().root;
    const auto setting = objects_folder_setting();
    if (!recheck && setting == checked_folder_setting_ && root == checked_folder_root_)
        return;
    checked_folder_setting_ = setting;
    checked_folder_root_ = root;
    checked_folder_problem_.clear();
    if (setting.isEmpty())
        return;
    try {
        const auto path = resolve_settings_path(native_path(root), utf8(setting)).lexically_normal();
        const auto folder = QDir::toNativeSeparators(QString::fromStdU16String(path.u16string()));
        if (network_path(folder))
            return;
        detail::note_path_probe(path);
        const QFileInfo input(folder);
        if (!input.isDir())
            checked_folder_problem_ = QString(input.exists() ? "%1 is a file. Choose an objects folder."
                : "%1 does not exist. Choose an existing folder or create it.").arg(folder);
    } catch (const ValidationError&) {
        // The comparison reports unsafe or invalid paths without probing them here.
    }
}
bool ProjectPage::run_in_flight() const { return capturing_ || (runs_->current && !runs_->current->finished); }
bool ProjectPage::comparison_queued_or_running() const
{
    return run_in_flight() || (pending_ && may_read() && objects_folder_problem().isEmpty());
}
bool ProjectPage::showing_retained_coverage() const
{
    return keeping_coverage_ && tabs_->currentIndex() == 1 && may_read() && frame_ &&
           frame_->capture.generation == session_.info().generation &&
           frame_->capture.epoch == session_.revision_epoch();
}
void ProjectPage::arm_writer_retry()
{
    if (!writer_stamps_.empty() && !draining_ && !suspended_ && !writer_timer_->isActive())
        writer_timer_->start(writer_delay_);
}

void ProjectPage::focus_returned(bool watcher)
{
    if (!watcher && !objects_folder_problem().isEmpty()) {
        check_objects_folder(true);
        if (objects_folder_problem().isEmpty())
            schedule();
        actions();
        return;
    }
    if (!watcher && !writer_stamps_.empty()) {
        arm_writer_retry();
        if (pending_)
            schedule();
        if (!other_outputs_changed_)
            return;
    }
    if (affected_only_ && !full_refresh_pending_) {
        if (pending_ || focus_inventory_dirty_) {
            schedule();
            return;
        }
        if (focused_path_.isEmpty() || run_in_flight())
            return;
        const auto known = focused_stamp_;
        if (!known) {
            schedule();
            return;
        }
        const auto request = ++stamp_request_;
        auto unchanged = std::make_shared<bool>(false);
        auto basis = scores_->focused_frame(focused_path_, focused_member_);
        const auto member = basis ? basis->document["comparison_scope"].toObject()["member_identity"].toString() : focused_member_;
        if (!basis)
            basis = frame_;
        QPointer<ProjectPage> self(this);
        stamp_runner_->submit([known, unchanged, basis, member, file = focused_file_](std::stop_token) {
            if (basis)
                *unchanged = basis->inputs.object_comparison_current(known->path, utf8(member), file);
        }, [self, request, unchanged](std::exception_ptr error, auto) {
            if (!self || request != self->stamp_request_ || self->suspended_ || error)
                return;
            if (!*unchanged) {
                self->mark_outputs_changed({self->focused_path_});
                self->advance_inputs(true);
                self->invalidate("The open object changed on disk.", true, false, true, false);
                self->schedule();
            }
        });
        return;
    }
    // Refreshing on focus means checking first: rereading outputs nothing changed would throw work away.
    const auto request = ++stamp_request_;
    auto fresh = std::make_shared<std::optional<QByteArray>>();
    auto gone = std::make_shared<bool>(false);
    QPointer<ProjectPage> self(this);
    stamp_runner_->submit(
        [fresh, gone, path = stamp_path_, tree = stamp_tree_, known = input_stamp_.has_value()](std::stop_token stop) {
            NativeTaskControl control;
            control.stop_token = stop;
            if (known) {
                *fresh = input_stamp(path, tree, &control);
                if (!tree && !*fresh) {
                    std::error_code error;
                    *gone = !std::filesystem::exists(path, error) && !error;
                }
            }
        },
        [self, request, fresh, gone, watcher](std::exception_ptr, auto) {
            if (!self || request != self->stamp_request_ || (self->suspended_ && !self->may_read_open_object()))
                return;
            if (self->stamp_tree_ && self->input_stamp_ && !*fresh) {
                self->check_objects_folder(true);
                if (!self->objects_folder_problem().isEmpty()) {
                    self->pending_ = false;
                    if (!self->run_in_flight())
                        self->status_->setText(self->frame_ ? QString("Scores out of date.") : QString{});
                    self->actions();
                    return;
                }
            }
            if (self->input_stamp_ && *fresh != self->input_stamp_) {
                if (*gone && self->frame_) {
                    self->inputs_changed_ = true;
                    self->actions();
                    return;
                }
                self->keeping_coverage_ = watcher && self->tabs_->currentIndex() == 1 && self->current();
                self->retain_failed_watch_ = watcher;
                self->advance_inputs(true);
                self->invalidate("Focus returned; an input changed.", true, false, true, false);
                self->schedule();
                return;
            }
            if (self->pending_ || (!self->frame_ && !self->run_in_flight() && self->has_input()))
                self->schedule();
            else
                self->actions();
            // The files can have changed again after they were checked.
            if (self)
                QTimer::singleShot(0, self, &ProjectPage::follow_missed_change);
        });
    actions();
}
bool ProjectPage::reserve_selected_refresh()
{
    if (run_in_flight())
        return false;
    check_objects_folder(true);
    if (!objects_folder_problem().isEmpty()) {
        actions();
        return false;
    }
    // The selected-object run has its own worker. Keep any queued folder
    // refresh, which may also cover other objects written by the same build.
    inputs_changed_ = true;
    return true;
}
DiffTargetSource ProjectPage::mapping_source() const
{
    return static_cast<DiffTargetSource>(source_->currentIndex());
}
std::optional<std::uint64_t> ProjectPage::comparison_request(const ImageDiffFrame& frame) const
{
    if (!project_scores_out_of_date_ && frame_ && (affected_only_ || displayed_request_ == request_) && frame.input_selection_request == input_selection_request_ &&
        frame.capture.source == mapping_source())
        return displayed_request_;
    return std::nullopt;
}
bool ProjectPage::current() const
{
    return !project_scores_out_of_date_ && may_read() && frame_ && (affected_only_ || displayed_request_ == request_) &&
           frame_->capture.epoch == session_.revision_epoch() &&
           frame_->capture.generation == session_.info().generation &&
           frame_->capture.source == static_cast<DiffTargetSource>(source_->currentIndex());
}
void ProjectPage::invalidate(const QString& reason, bool revoke_scope, bool retain_work, bool mark_project_stale,
                             bool clear_normalization)
{
    if (mark_project_stale && affected_only_ && frame_ && !project_scores_out_of_date_) {
        project_scores_out_of_date_ = true;
        emit comparisonQueueChanged();
    }
    ++request_;
    if (scores_->driver_ == this && scores_->store_runner_)
        scores_->store_runner_->cancel();
    if (revoke_scope && bridge_scope_) {
        bridge_scope_->revoke();
        bridge_scope_.clear();
    }
    review_loading_ = false;
    if (review_dialog_)
        review_dialog_->reject();
    capturing_ = false;
    if (!retain_work) {
        repeat_open_object_first();
        scores_->stop(*this, input_epoch_, mark_project_stale && clear_normalization);
        runner_->cancel();
    }
    debounce_->stop();
    if (!showing_retained_coverage())
        status_->setText(frame_ ? "Scores out of date. " + reason : QString{});
    run_label_->setText("Reading your objects…");
    run_bar_->setRange(0, 0);
    actions();
}
void ProjectPage::follow_missed_change()
{
    // While another application has focus, a waiting comparison of the project does not delay the open object's own.
    const bool waiting = pending_ && !(suspended_ && open_object_first_ && may_read_open_object() && !debounce_->isActive());
    if (!change_missed_ || !property("workspacePage").toBool() || (suspended_ && !may_read_open_object()) || waiting ||
        run_in_flight() || stamp_runner_->active())
        return;
    change_missed_ = false;
    focus_returned(true);
}
void ProjectPage::repeat_open_object_first()
{
    // A run of the open object that is replaced before it ends is still due. Without this, the next run is one of
    // the whole project, which waits while another application has focus.
    open_object_first_ |= std::exchange(open_first_run_, false);
}
void ProjectPage::advance_inputs(bool retain_inputs, bool retain_normalization)
{
    ++input_epoch_;
    change_missed_ = false;
    repeat_open_object_first();
    writer_timer_->stop();
    writer_stamps_.clear();
    writer_frame_.reset();
    writer_delay_ = std::chrono::seconds(2);
    if (writer_runner_)
        writer_runner_->cancel();
    if (!retain_inputs)
        runs_->inputs = {};
    if (retain_inputs || retain_normalization) {
        scores_->stop(*this, input_epoch_, false);
        normalization_cache_->retain_for_epoch(input_epoch_);
    } else
        stop_runs();
    comparison_work_->cancel_all();
}
bool ProjectPage::may_replay_metadata() const
{
    return affected_only_ && !full_refresh_pending_ && frame_ && frame_->native_report &&
           frame_->capture.generation != session_.info().generation &&
           frame_->capture.epoch == session_.revision_epoch() &&
           frame_->capture.source == mapping_source() &&
           frame_->capture.revision.diff_configuration().digest() !=
               session_.info().diff_configuration.digest();
}
void ProjectPage::schedule()
{
    if (draining_)
        return;
    check_objects_folder();
    if (!objects_folder_problem().isEmpty()) {
        pending_ = false;
        actions();
        return;
    }
    if (affected_only_ && !full_refresh_pending_ &&
        (!has_input() || (focused_path_.isEmpty() && !may_replay_metadata()))) {
        pending_ = false;
        debounce_->stop();
        actions();
        return;
    }
    if (!affected_only_ && frame_ && frame_->inputs_restored_from_disk && !frame_->inputs.fully_resident() &&
        frame_->capture.generation != session_.info().generation) {
        debounce_->stop(); pending_ = false;
        status_->setText("Scores out of date. The object data is no longer in the cache. Press Refresh to compare your objects again.");
        actions(); return;
    }
    pending_ = true;
    if ((may_read() || may_read_open_object()) && (held_.isEmpty() || next_run_focused()))
        debounce_->start();
}
bool ProjectPage::may_read_open_object() const
{
    // The open object's own comparison runs while another application has focus, so a rebuild in the editor is
    // compared by the time you come back. A run of the whole project waits for you to return.
    return may_continue() && next_run_focused();
}
bool ProjectPage::next_run_focused() const
{
    // The same choice refresh() makes for a run that was not asked for by hand. A run of the open object alone is
    // small, so a Linked exe comparison does not delay it.
    const bool restricted = affected_only_ && input_mode_->currentIndex() == 0 && !full_refresh_pending_;
    const bool open_first = open_object_first_ && !affected_only_ && input_mode_->currentIndex() == 0;
    return (restricted || open_first) && !focused_path_.isEmpty();
}
DiffPreferences ProjectPage::preferences() const
{
    DiffPreferences p;
    p.name = names_->isChecked();
    p.mapped_address = addresses_->isChecked();
    p.data_value = values_->isChecked();
    p.addend = addends_->isChecked();
    p.storage = storage_->isChecked();
    p.type = types_->isChecked();
    p.relax_externals = externs_->isChecked();
    p.padding = utf8(padding_->currentData().toString());
    return p;
}
void ProjectPage::set_preferences(const DiffPreferences& p)
{
    const std::pair<QCheckBox*, bool> fields[] = {{names_, p.name},
                                                  {addresses_, p.mapped_address},
                                                  {values_, p.data_value},
                                                  {addends_, p.addend},
                                                  {storage_, p.storage},
                                                  {types_, p.type},
                                                  {externs_, p.relax_externals}};
    for (const auto& [box, value] : fields) {
        QSignalBlocker block(box);
        box->setChecked(value);
    }
    QSignalBlocker block(padding_);
    padding_->setCurrentIndex(padding_->findData(text(p.padding)));
}

void ProjectPage::report_problem(const QString& problem)
{
    full_refresh_pending_ = false;
    keeping_coverage_ = false;
    retain_failed_watch_ = false;
    invalidate(problem);
    problem_ = problem;
    const auto chosen = path_->text();
    if (input_mode_->currentIndex() == 1 && QDir::isAbsolutePath(chosen) && !network_path(chosen)) {
        try {
            const auto path = resolve_settings_path(native_path(session_.info().root), utf8(chosen));
            detail::note_path_probe(path);
            if (!QFileInfo::exists(chosen))
                problem_ = display_path(chosen) + " does not exist. Build it, or choose another under Inputs…";
        } catch (const ValidationError&) {
            // Keep the comparison's rejection for a path we cannot check safely.
        }
    }
    actions();
}
void ProjectPage::report_detail(const QString& detail)
{
    details_->setPlainText(detail);
    details_action_->setChecked(true);
}
void ProjectPage::refresh_by_hand()
{
    retain_failed_watch_ = false;
    if (affected_only_ && focused_path_.isEmpty())
        refresh_everything();
    else if (!output_reads().read_despite_outside_compile())
        refresh(false, true, true);
}
void ProjectPage::set_affected_only(bool enabled)
{
    if (affected_only_ == enabled)
        return;
    const auto settled_status = enabled && current() && !pending_ && !run_in_flight() ? status_->text() : QString{};
    affected_only_ = enabled;
    full_refresh_pending_ = false;
    if (enabled)
        scores_->affected_driver_ = this;
    else if (scores_->affected_driver_ == this)
        scores_->affected_driver_.clear();
    ++stamp_request_;
    scores_->clear_focused_frames();
    scores_->focused_inventory_ = {};
    ++scores_->detached_request_;
    if (scores_->detached_runner_)
        scores_->detached_runner_->cancel();
    scores_->deferred_capture_.reset();
    scores_->deferred_basis_.reset();
    scores_->deferred_outputs_ = scores_->deferred_by_hand_ = false;
    scores_->deferred_input_.clear();
    advance_inputs(true);
    invalidate("Automatic comparison scope changed.", true, false, false);
    if (settled_status.isEmpty())
        inputs_changed_ = true;
    else
        status_->setText(settled_status);
    if (!enabled || !focused_path_.isEmpty())
        schedule();
    emit scores_->changed();
}
void ProjectPage::set_focused_object(QString path, QString member)
{
    if (focused_path_ == path && focused_member_ == member)
        return;
    focused_stamp_.reset();
    focused_path_ = std::move(path);
    focused_member_ = std::move(member);
    if (!affected_only_ || full_refresh_pending_)
        return;
    const auto slot = runs_->current;
    if (run_in_flight() && (!slot || !slot->options.focus_object))
        return;
    ++stamp_request_;
    if (run_in_flight() || pending_) {
        if (run_in_flight())
            advance_inputs(true);
        invalidate("The open object changed.", true, false, false);
    }
    auto basis = scores_->focused_frame(focused_path_, focused_member_);
    if (!basis)
        basis = frame_;
    if (basis && basis->options.rebuilt_root && basis->capture.source == mapping_source() &&
        basis->capture.epoch == session_.revision_epoch()) {
        if (const auto at = std::ranges::find(basis->inventory, utf8(focused_path_), &diff::ImageObjectStamp::path);
            at != basis->inventory.end()) {
            focused_stamp_ = *at;
            focused_file_ = *basis->options.rebuilt_root / native_path(focused_path_);

        }
    }
    if (current() && !pending_ && !run_in_flight() && !focus_inventory_dirty_ &&
        !other_outputs_changed_ && writer_stamps_.empty() && !focused_path_.isEmpty() &&
        frame_->input_selection_request == input_selection_request_ && frame_->object_results &&
        !frame_->metadata_only && !frame_->document["scores_out_of_date"].toBool()) {
        try {
            if (frame_->inputs.published_object_current(frame_->capture.revision, frame_->options,
                    *frame_->object_results, utf8(focused_path_), utf8(focused_member_)))
                return;
        } catch (const ValidationError&) {
            // The normal refresh reports unavailable input paths.
        }
    }
    schedule();
}
void ProjectPage::refresh_everything()
{
    retain_failed_watch_ = false;
    full_refresh_pending_ = true;
    if (!output_reads().read_despite_outside_compile())
        refresh(false, true, true);
}
void ProjectPage::set_build_failed(bool failed)
{
    build_failed_ = failed;
    lost_in_build_.clear();
    if (!failed || !frame_ || !frame_->options.rebuilt_root)
        return;
    for (const auto& value : frame_->document["inputs"].toArray()) {
        const auto input = value.toObject();
        const auto path = input["path"].toString();
        std::error_code error;
        if (!input["missing"].toBool() && !std::filesystem::exists(*frame_->options.rebuilt_root / native_path(path), error))
            lost_in_build_.insert(path);
    }
}
std::set<std::string, std::less<>> ProjectPage::expected_objects(const QString& scope, bool by_hand) const
{
    std::set<std::string, std::less<>> paths;
    const auto open = open_object_ ? open_object_() : OpenObject{focused_path_, true};
    const auto accept_missing = [&](const QJsonObject& input) {
        const auto path = input["path"].toString();
        return input["missing"].toBool() && !(build_failed_ && lost_in_build_.contains(path)) && !(open.diff && path == open.path);
    };
    if (frame_ && frame_->selection_scope == scope && frame_->capture.epoch == session_.revision_epoch())
        for (const auto& value : frame_->document["inputs"].toArray())
            // A refresh by hand accepts the folder as it is now, except for the open object and after a failed build.
            if (const auto input = value.toObject(); !by_hand ||
                ((build_failed_ || input["path"].toString() == open.path) && !accept_missing(input)))
                paths.insert(utf8(input["path"].toString()));
    if (!by_hand && !focused_path_.isEmpty() && scores_->retained_focused_frame(focused_path_, focused_member_))
        paths.insert(utf8(focused_path_));
    return paths;
}
void ProjectPage::refresh(bool preserve_review, bool reread_inputs, bool by_hand)
{
    const bool restricted = affected_only_ && input_mode_->currentIndex() == 0 && !full_refresh_pending_;
    repeat_open_object_first();
    // After a rebuild of the open object, its comparison comes first. The whole project follows when it is shown.
    const bool open_first = open_object_first_ && !affected_only_ && !by_hand &&
        input_mode_->currentIndex() == 0 && !focused_path_.isEmpty();
    const bool focus_only = (restricted || open_first) && !focused_path_.isEmpty();
    const auto metadata_basis = may_replay_metadata() ? frame_ : nullptr;
    if (restricted && !focus_only && !metadata_basis) {
        pending_ = false;
        actions();
        return;
    }
    const auto focus = focus_only ? std::optional(std::pair{utf8(focused_path_), utf8(focused_member_)}) : std::nullopt;
    if (by_hand && !path_->text().isEmpty() && path_->property("pathChosenHere").toString() == path_->text()) {
        try {
            QSettings settings;
            remember_network_path(settings, session_.info().root, path_->text());
            path_->setProperty("pathChosenHere", QVariant{});
        }
        catch (const std::exception& error) { report_problem(QString::fromUtf8(error.what())); return; }
    }
    if (!blocked_network_paths(session_.info().diff_configuration, session_.info().root).isEmpty()) {
        problem_ = "Network path from the settings file.";
        pending_ = false;
        actions();
        return;
    }
    output_reads().check_outside_compile();
    problem_.clear();
    // A build can delete the folder, or bring it back.
    check_objects_folder(by_hand || reread_inputs);
    if (!objects_folder_problem().isEmpty() && run_in_flight()) {
        pending_ = false;
        debounce_->stop();
        actions();
        return;
    }
    if (reread_inputs) {
        ++stamp_request_;
        advance_inputs(true);
    }
    if (!objects_folder_problem().isEmpty()) {
        pending_ = false;
        invalidate("Your objects folder is unavailable.", !preserve_review);
        return;
    }
    invalidate("Reading image comparison inputs.", !preserve_review, !reread_inputs, !focus_only, !reread_inputs);
    pending_ = true;
    if (!(may_read() || (focus_only && may_read_open_object())) || (!held_.isEmpty() && !focus_only)) {
        if (!session_.info().loaded || !session_.info().has_image)
            status_->setText("Choose the original executable (File > Choose executable…).");
        else if (suspended_)
            status_->setText("Scores out of date. They refresh when you return to diffzilla.");
        else if (output_reads().building())
            status_->setText("Scores out of date. " + output_reads().wait_text().replace(0, 1, 'w'));
        else if (!held_.isEmpty())
            status_->setText(frame_ ? "Scores out of date. " + held_ : QString{});
        actions();
        return;
    }
    pending_ = false;
    if (focus_only)
        focus_inventory_dirty_ = false;
    open_object_first_ = false;
    open_first_run_ = open_first;
    capturing_ = true;
    const auto request = request_, input_epoch = input_epoch_, work_epoch = comparison_work_->stats().epoch;
    const auto input_selection_request = input_selection_request_;
    const auto row = tables_behind_ ? table_selection_.row : symbols_->currentIndex().data(Qt::UserRole).toJsonObject();
    const auto preferred = frame_ ? input_for(frame_->document, row)["unit_id"].toString() : QString{};
    const auto preferred_symbol = row["symbol_id"].toString();
    const auto selected_path = path_->text();
    const bool single = input_mode_->currentIndex() == 1, locate = locate_->isChecked(),
               discover = discover_types_->isChecked();
    const auto unit = utf8(unit_->text()), member = utf8(member_->text());
    const auto prefs = preferences_override_ ? std::optional(preferences()) : std::nullopt;
    const auto masks = ignore_masks_->isChecked() ? std::optional(false) : std::nullopt;
    const auto source = static_cast<DiffTargetSource>(source_->currentIndex());
    QPointer<ProjectPage> self(this);
    session_.read_image_context(
        [self, request, input_epoch, work_epoch, input_selection_request, preferred, preferred_symbol, selected_path,
         single, locate, discover, unit, member, prefs, masks, by_hand, focus, metadata_basis, restricted](ImageContextCapture capture) {
            if (!self || request != self->request_)
                return;
            self->capturing_ = false;
            if (input_epoch != self->input_epoch_) {
                // The objects changed after this comparison was asked for. It would use what was read before that.
                self->repeat_open_object_first();
                self->schedule();
                self->actions();
                return;
            }
            // Nothing new starts while another application has focus, or while the workspace asks the page to wait,
            // except the open object's own comparison. This waits for it to come back.
            // refresh() already chose a run of the open object alone, so only whether the page may continue matters.
            if (!(self->may_read() || (focus && self->may_continue())) || (!self->held_.isEmpty() && !focus)) {
                self->pending_ = true;
                self->actions();
                return;
            }
            try {
                if (!capture.problem.isEmpty())
                    throw ValidationError(utf8(capture.problem));
                if (!blocked_network_paths(capture.revision.diff_configuration(), QString::fromStdU16String(capture.revision.root().u16string())).isEmpty())
                    throw ValidationError("Network path from the settings file.");
                if (!prefs)
                    self->set_preferences(capture.revision.diff_configuration().preferences());
                auto frame = std::make_shared<ImageDiffFrame>();
                frame->unsaved_mapping = capture.draft_base.has_value();
                capture.draft_base.reset();
                frame->capture = std::move(capture);
                frame->input_epoch = input_epoch;
                frame->input_selection_request = input_selection_request;
                frame->explicit_refresh = by_hand;
                frame->metadata_basis = metadata_basis;
                frame->metadata_only = restricted && !focus;
                diff::ImageModeOptions options;
                options.focus_object = focus;

                options.locate = locate;
                options.discover_type_servers = discover;
                const bool retain_object_results = !focus && !single;
                // Whole-project details can be reopened on demand. Leave room
                // for the results retained alongside the published frame.
                options.detail_bytes = (retain_object_results ? 16 : 128) * 1024 * 1024;
                // Full refresh rereads evicted COFF data before rebuilding
                // the global report. The compact results cover the scoring cache.
                options.input_cache_bytes = (retain_object_results ? 192 : 512) * 1024 * 1024;
                options.reread_evicted = !focus;
                options.object_result_bytes = retain_object_results ? 256 * 1024 * 1024 : 0;
                options.dependency_proofs = true;
                options.comparison_cache = self->comparison_cache_;
                options.comparison_work = self->comparison_work_;
                options.comparison_epoch = work_epoch;
                options.comparison_revision = request;
                options.normalization_cache = self->normalization_cache_;
                options.normalization_epoch = input_epoch;
                options.normalization_revision = request;
                options.preferences = prefs;
                options.masks = masks;
                options.capture_name_proposals = self->property("workspacePage").toBool();
                options.capture_create_module = self->property("workspacePage").toBool();
                if (!preferred.isEmpty())
                    options.preferred_unit = utf8(preferred);
                if (!preferred_symbol.isEmpty())
                    options.preferred_symbol = utf8(preferred_symbol);
                std::filesystem::path path;
                if (!selected_path.isEmpty())
                    path = native_path(selected_path);
                else if (!single && !frame->capture.revision.diff_configuration().rebuilt_root().empty())
                    path = resolve_settings_path(frame->capture.revision.root(), frame->capture.revision.diff_configuration().rebuilt_root());
                else
                    throw ValidationError("Choose the objects folder to compare. Open settings.");
                path = detail::absolute_input_selection(path);
                if (single)
                    options.rebuilt_object = path;
                else
                    options.rebuilt_root = path;
                if (single) {
                    if (!unit.empty())
                        options.input_unit = unit;
                    if (!member.empty())
                        options.archive_member = member;
                }
                frame->selection_scope = QString::fromStdU16String(path.u16string()) + "|" + text(unit) + "|" +
                                         text(member) + (single ? "|single" : "|tree");
                if (!single)
                    options.expected_objects = focus ? std::set<std::string, std::less<>>{focus->first}
                                                     : self->expected_objects(frame->selection_scope, by_hand);
                if (!self->showing_retained_coverage())
                    self->status_->setText("Reading and comparing your objects…");
                self->enqueue_run(std::move(frame), std::move(options), request);
            } catch (const std::exception& error) {
                if (self)
                    self->report_problem(text(error.what()));
            }
            if (self)
                self->actions();
        },
        source);
    actions();
}
void ProjectPage::stop_runs() { scores_->stop(*this, input_epoch_); }
void ProjectPage::enqueue_run(std::shared_ptr<ImageDiffFrame> frame, diff::ImageModeOptions options, std::uint64_t request)
{
    scores_->enqueue(*this, std::move(frame), std::move(options), request);
}
void ProjectPage::queue_drive()
{
    if (draining_ || drive_queued_)
        return;
    drive_queued_ = true;
    QPointer<ProjectPage> self(this);
    QTimer::singleShot(0, this, [self] {
        if (!self)
            return;
        self->drive_queued_ = false;
        try {
            self->drive_runs();
        } catch (const std::exception& error) {
            if (self)
                self->report_problem(text(error.what()));
        }
    });
}
void ProjectPage::drive_runs() { scores_->drive(*this); }

bool ProjectPage::run_is_current(const ImageDiffFrame& basis, std::uint64_t request) const
{
    return request == request_ && may_continue() && basis.input_epoch == input_epoch_ &&
           basis.capture.epoch == session_.revision_epoch() && basis.capture.generation == session_.info().generation &&
           basis.capture.source == static_cast<DiffTargetSource>(source_->currentIndex());
}
void ProjectPage::show_run_progress(const ImageDiffFrame& basis, std::size_t completed, std::size_t total)
{
    if (!total)
        return;
    const QString rows = frame_ ? " The table still shows the last comparison." : "";
    if (completed < total) {
        run_bar_->setRange(0, static_cast<int>(total));
        run_bar_->setValue(static_cast<int>(completed));
        run_label_->setText(QString("Comparing your objects: %1 of %2.%3").arg(completed).arg(total).arg(rows));
    } else {
        run_bar_->setRange(0, 0);
        run_label_->setText("Finishing the report." + rows);
    }
    if (!showing_retained_coverage())
        status_->setText(QString("Comparing: %1 / %2 inputs · %3 mapping · generation %4")
                         .arg(completed)
                         .arg(total)
                         .arg(basis.capture.source == DiffTargetSource::Saved ? "saved" : "applied")
                         .arg(basis.capture.generation));
}
void ProjectPage::adopt_frame(std::shared_ptr<const ImageDiffFrame> frame, std::uint64_t request)
{
    project_scores_out_of_date_ = false;
    keeping_coverage_ = false;
    retain_failed_watch_ = false;
    if (bridge_scope_ && frame_ && frame_->details.report_sha256() != frame->details.report_sha256()) {
        bridge_scope_->revoke();
        bridge_scope_.clear();
    }
    if (!tables_behind_) {
        const auto row = symbols_->currentIndex().data(Qt::UserRole).toJsonObject();
        table_selection_ = {bool(frame_), frame_ ? frame_->selection_scope : QString{}, row,
                            ranges_->currentIndex().data(Qt::UserRole).toJsonObject(),
                            frame_ ? input_for(frame_->document, row) : QJsonObject{}};
    }
    auto old_frame = std::exchange(frame_, frame);
    scores_->cache_frame(frame,this);
    if (frame->inputs.valid()) {
        runs_->inputs = frame->inputs;
        runs_->inputs_epoch = input_epoch_;
    }
    displayed_request_ = request;
    const auto summary = frame->document["summary"].toObject();
    summary_->setText(QString("%1 objects · %2 unreadable · %3 paired · %4 exact · %5 differing · %6 comparison unfinished · "
                              "%7 no pair · %8 · %9 in another module")
                          .arg(summary["inputs"].toInteger())
                          .arg(summary["rejected_inputs"].toInteger())
                          .arg(summary["paired"].toInteger())
                          .arg(summary["matched"].toInteger())
                          .arg(summary["differing"].toInteger())
                          .arg(summary["incomplete"].toInteger())
                          .arg(summary["no_pair"].toObject()["count"].toInteger()
                               + summary["libraries"].toObject()["counts"].toObject()["no_pair"].toInteger()
                               + summary["made_by_the_linker"].toObject()["counts"].toObject()["no_pair"].toInteger())
                          .arg(summary["figures_scope"]=="project"&&summary["not_in_any_object"].toObject()["complete"].toBool()?QString("%1 not in any object").arg(summary["not_in_any_object"].toObject()["count"].toInteger()):QString("not in any object: not counted"))
                          .arg(summary["ownership_disagreements"].toInteger()) +
                      QString(" · %1 %2 · %3 section differs · %4 ambiguous · %5 numbered names not checked")
                          .arg(summary["extent_unconfirmed"].toInteger())
                          .arg(summary["extent_unconfirmed"].toInteger() == 1 ? "size unconfirmed" : "sizes unconfirmed")
                          .arg(summary["placement_only"].toInteger())
                          .arg(summary["ambiguous"].toInteger())
                          .arg(summary["numbered"].toInteger()));
    for (const auto& [key, label] : {std::pair{"bytes_match", "bytes match (size unknown)"},
                                    std::pair{"not_owned", "no module"}, std::pair{"several_objects", "in several objects"}})
        if (const auto count = summary[key].toInteger())
            summary_->setText(summary_->text() + QString(" \u00b7 %1 %2").arg(count).arg(label));
    const auto masking = frame->document["masking"].toObject();
    const bool listed = !masking["definitions"].toArray().isEmpty();
    if (listed)
        summary_->setText(summary_->text() +
                          QString(" · masks %1 · listed ranges %2 original / %3 your object B · matches with masks %4")
                              .arg(masking["enabled"].toBool() ? "on" : "off")
                              .arg(masking["resolved_own_target_bytes"].toInteger())
                              .arg(masking["resolved_own_base_bytes"].toInteger())
                              .arg(summary["effective_states"].toObject()["masked_match"].toInteger()));
    QStringList mask_kinds;
    const auto breakdown = masking["bytes_by_kind"].toObject();
    for (auto at = breakdown.constBegin(); at != breakdown.constEnd(); ++at) {
        const auto count = at.value().toObject();
        const auto target = count["target_bytes"].toInteger(), base = count["base_bytes"].toInteger();
        if (target || base)
            mask_kinds.push_back(QString("%1 %2/%3 B").arg(at.key()).arg(target).arg(base));
    }
    if (!mask_kinds.empty())
        summary_->setText(summary_->text() + " · kinds (original/your object; may overlap): " + mask_kinds.join("; "));
    status_->setText(
        QString("Ready: %1 mapping · compared %7 · generation %2 · build %3 · %4 · comparisons %5 reused / %6 computed")
            .arg(frame->capture.source == DiffTargetSource::Saved ? "saved" : "applied")
            .arg(frame->capture.generation)
            .arg(frame->document["build_sha256"].toString().left(12))
            .arg(frame->inputs_reused    ? "inputs reused"
                 : frame->inputs.valid() ? "inputs read"
                                         : "inputs read; cache unavailable")
            .arg(frame->comparisons_reused)
            .arg(frame->comparisons_computed)
            .arg(QTime::currentTime().toString("HH:mm:ss")) +
        QString("; symbols %1 reused / %2 normalized")
            .arg(frame->normalizations_reused)
            .arg(frame->normalizations_computed));
    if (!frame->source_retention_problem.empty())
        status_->setText(status_->text() +
                         " · comparison may take longer. " + text(frame->source_retention_problem));
    const auto writing = frame->document["writing_inputs"].toArray();
    if (!writing.isEmpty()) {
        QStringList pending, missing;
        for (const auto& value : writing) {
            const auto input = value.toObject();
            // An unreadable object has its own chip and row.
            if (!input["unreadable"].toBool())
                (input["missing"].toBool() ? missing : pending) << input["writing_problem"].toString();
        }
        // A build that starts with a clean step can delete every object.
        if (missing.size() > 1)
            missing = {QString("%1 objects are missing from your objects folder. Their last scores are shown.").arg(missing.size())};
        pending << missing;
        if (!pending.isEmpty())
            status_->setText(pending.join('\n') + '\n' + status_->text());
    }
    if (in_front_) {
        ProjectRunTimer part(scores_->run_times_, "show project tables");
        show_tables(false);
    } else {
        // The tables wait for the page to come to the front, so a frame costs the other pages nothing here.
        tables_behind_ = true;
        symbol_model_->set_frame(nullptr);
        range_model_->set_frame(nullptr);
        show_row();
    }
    actions();
    {
        ProjectRunTimer part(scores_->run_times_, "show listeners");
        emit scores_->changed();
    }
    scores_->release(std::move(old_frame));
}
void ProjectPage::set_held(const QString& reason)
{
    if (held_ == reason)
        return;
    held_ = reason;
    if (!held_.isEmpty()) {
        // A comparison waiting for its debounce starts when the hold ends, from the change it was for.
        if (debounce_->isActive() && !next_run_focused()) {
            debounce_->stop();
            pending_ = true;
        }
        if (pending_ && !run_in_flight())
            status_->setText(frame_ ? "Scores out of date. " + held_ : QString{});
    } else if (pending_)
        schedule();
    actions();
}
void ProjectPage::set_in_front(bool front)
{
    in_front_ = front;
    if (front && tables_behind_ && frame_) {
        ProjectRunTimer part(scores_->run_times_, "show project tables");
        show_tables(true);
        actions();
    }
}
void ProjectPage::show_tables(bool keep_marks)
{
    const auto frame = frame_;
    tables_behind_ = false;
    const auto selection = std::exchange(table_selection_, {});
    const bool preserve = selection.known && selection.scope == frame->selection_scope;
    const auto& old_row = selection.row;
    symbol_model_->set_frame(frame, keep_marks);
    range_model_->set_frame(frame);
    update_state_filter();
    coverage_strip_->set_image_base(frame->image_base);
    const bool listed = !frame->document["masking"].toObject()["definitions"].toArray().isEmpty();
    for (int column = 6; column <= 8; ++column)
        symbols_->setColumnHidden(column, !listed);
    // With no masks both coverage views are the same, so there is nothing to choose.
    if (!listed && coverage_mode_->currentIndex() != 0)
        coverage_mode_->setCurrentIndex(0);
    coverage_mode_->setVisible(listed);
    show_coverage();
    // Rows are looked up by field in the frame, not through the table, which would build each row whole.
    const auto& rows = frame->symbols;
    const auto field = [&rows](qsizetype n, const char* key) { return rows.value(n, QLatin1StringView(key)); };
    const auto proxy_row = [this](qsizetype n) { return proxy_->mapFromSource(symbol_model_->index(static_cast<int>(n), 0)).row(); };
    int selected = -1;
    if (preserve && old_row["name_sha256"].isString()) {
        std::vector<int> matches;
        int exact = -1;
        for (qsizetype n = 0; n < rows.size(); ++n) {
            if (field(n, "input") != old_row["input"] || field(n, "name_sha256") != old_row["name_sha256"])
                continue;
            const auto at = proxy_row(n);
            if (at < 0)
                continue;
            const auto row = rows.at(n).toObject();
            const auto input = input_for(frame->document, row);
            const bool member = row["member_identity"] == old_row["member_identity"];
            const bool unit = selection.input["unit_id"].isString() && input["unit_id"] == selection.input["unit_id"];
            if (!member && !unit)
                continue;
            matches.push_back(at);
            // Of several, the last in table order, as a walk down the table finds it.
            if (member && input["sha256"] == selection.input["sha256"] &&
                row["base_symbol_index"] == old_row["base_symbol_index"])
                exact = std::max(exact, at);
        }
        selected = exact >= 0 ? exact : matches.size() == 1 ? matches.front() : -1;
    } else if (preserve && old_row["symbol_id"].isString()) {
        for (qsizetype n = 0; n < rows.size(); ++n)
            if (field(n, "symbol_id") == old_row["symbol_id"]) {
                const auto at = proxy_row(n);
                if (at < 0)
                    continue;
                if (selected >= 0) {
                    selected = -1;
                    break;
                }
                selected = at;
            }
    } else if ((!preserve || old_row.isEmpty()) && proxy_->rowCount())
        selected = 0;
    if (selected >= 0)
        symbols_->setCurrentIndex(proxy_->index(selected, 0));
    if (preserve)
        if (const auto rva = coordinate(selection.range["rva"])) {
            const auto& entries = range_model_->entries();
            for (qsizetype n = 0; n < entries.size(); ++n) {
                const auto row = entries.at(n).toObject();
                const auto begin = coordinate(row["rva"]);
                if (begin && begin->value <= rva->value &&
                    std::uint64_t(begin->value) + row["size"].toInteger() > rva->value) {
                    ranges_->setCurrentIndex(range_model_->index(static_cast<int>(n), 0));
                    break;
                }
            }
        }
    show_row();
}
void ProjectPage::show_coverage()
{
    if (!frame_ || tables_behind_)
        return;
    const auto selected = ranges_->currentIndex().data(Qt::UserRole).toJsonObject();
    const auto old = coordinate(selected["rva"]);
    const bool effective = coverage_mode_->currentIndex() == 1;
    range_model_->set_effective(effective);
    const auto& ranges = range_model_->entries();
    const bool valid_ranges = coverage_strip_->set_ranges(ranges);
    const auto summary = frame_->document["summary"].toObject();
    const auto bytes = summary[effective ? "effective_overview_bytes" : "overview_bytes"].toObject();
    const auto bytes_in_state = [&](const QString& state) {
        return valid_ranges ? static_cast<qint64>(coverage_strip_->state_bytes().at(ImageCoverageStrip::state_index(state)))
                            : range_bytes(ranges, state);
    };
    const auto differing = bytes_in_state("differing");
    const auto unresolved = bytes_in_state("unresolved");
    const auto unconfirmed = bytes_in_state("unconfirmed");
    const auto unsettled = (unconfirmed ? QString(" · size unconfirmed %1 B").arg(unconfirmed) : QString{}) + (unresolved ? QString(" · comparison unfinished %1 B").arg(unresolved) : QString{});
    update_gap_rows();
    if (effective)
        coverage_->setText(QString("Coverage with masks: matching %1 B · differing %2 B%3 · excluded %4 B · "
                                   "not compared %5 B · unmapped %6 B. No new exact credit.")
                               .arg(bytes["matching"].toInteger())
                               .arg(differing)
                               .arg(unsettled)
                               .arg(bytes["excluded"].toInteger())
                               .arg(bytes["mapped"].toInteger())
                               .arg(bytes["unmapped"].toInteger()));
    else
        coverage_->setText(QString("Original coverage: exact %1 B · differing %2 B%3 · "
                                   "not compared %4 B · unmapped %5 B")
                               .arg(bytes["matched"].toInteger())
                               .arg(differing)
                               .arg(unsettled)
                               .arg(bytes["mapped"].toInteger())
                               .arg(bytes["unmapped"].toInteger()));
    coverage_strip_->set_caption(coverage_->text());
    if (old)
        for (int n = 0; n < range_model_->rowCount(); ++n) {
            const auto row = range_model_->index(n, 0).data(Qt::UserRole).toJsonObject();
            const auto begin = coordinate(row["rva"]);
            if (begin && old->value >= begin->value && old->value - begin->value < row["size"].toInteger()) {
                ranges_->setCurrentIndex(range_model_->index(n, 0));
                break;
            }
        }
    show_row();
}
void ProjectPage::watch_inputs(const std::vector<std::filesystem::path>& directories)
{
    inputs_changed_ = false;
    other_outputs_changed_ = false;
    // A watch with a problem is stopped, for example after its folder was deleted.
    if (directories.empty() || (directories == watched_directories_ && input_watch_ && input_watch_->problem().isEmpty()))
        return;
    watched_directories_ = directories;
    input_watch_ = std::make_unique<SourceChangeWatcher>(directories, [this](std::vector<std::filesystem::path> paths, bool rescan) {
        const auto rebuilt = [this](const std::filesystem::path& file) {
            const auto extension = QString::fromStdU16String(file.extension().u16string()).toLower();
            return extension == QLatin1String(".obj") || extension == QLatin1String(".lib") ||
                   (affected_only_ && extension == QLatin1String(".pdb"));
        };
        if(!output_reads().building()&&frame_){
            QStringList changed;
            if(rescan)for(const auto& value:frame_->document["inputs"].toArray())changed<<value.toObject()["path"].toString();
            else for(const auto& path:paths)if(rebuilt(path))changed<<QString::fromStdU16String((frame_->options.rebuilt_root?path.lexically_normal().lexically_relative(frame_->options.rebuilt_root->lexically_normal()):path.filename()).generic_u16string());
            if (!changed.isEmpty())
                mark_outputs_changed(changed);
        }
        const auto label = [&](const std::filesystem::path& path) {
            return QString::fromStdU16String((stamp_tree_ ? path.lexically_normal().lexically_relative(stamp_path_.lexically_normal())
                                                           : path.filename()).generic_u16string());
        };
        const auto fresh_path = [&](const auto& path) {
            return rebuilt(path) && !writer_stamps_.contains(utf8(label(path)));
        };
        const auto open_object = [&](const auto& path) { return fresh_path(path) && label(path) == focused_path_; };
        if (affected_only_ && !full_refresh_pending_) {
            if (rescan || std::ranges::any_of(paths, fresh_path)) {
                focus_inventory_dirty_ = true;
                // While another application has focus, only a change to the open object starts its comparison.
                if (!output_reads().building() &&
                    (!suspended_ || (may_read_open_object() && std::ranges::any_of(paths, open_object))))
                    schedule();
            }
            return;
        }
        if (output_reads().building() || (!rescan && !std::ranges::any_of(paths, fresh_path)))
            return;
        // The open object is compared first, then the whole project; see refresh().
        if (!rescan && !focused_path_.isEmpty() && property("workspacePage").toBool() &&
            std::ranges::any_of(paths, open_object))
            open_object_first_ = true;
        other_outputs_changed_ = true;
        change_missed_ = true;
        if (!inputs_changed_ || !writer_stamps_.empty()) {
            inputs_changed_ = true;
            actions();
        }
        // While another application has focus, the open object is compared first; the project waits.
        follow_missed_change();
    }, this);
    connect(input_watch_.get(), &SourceChangeWatcher::problemChanged, this, [this] { update_chrome(); });
}
void ProjectPage::mark_outputs_changed(const QStringList& paths)
{
    if (affected_only_)
        project_scores_out_of_date_ = true;
    scores_->invalidate_focused_frames(paths);
    symbol_model_->set_changed_paths(paths);
    emit outputsChanged(paths);
}
void ProjectPage::set_global_score_problem(const QString& problem)
{
    symbol_model_->set_score_problem(problem);
}
void ProjectPage::update_gap_rows()
{
    if (!range_model_->rowCount())
        return;
    const bool show = show_gaps_->isChecked();
    bool changed = false;
    {
        // Recalculate the table geometry once after changing all hidden rows.
        const QSignalBlocker batch(ranges_->verticalHeader());
        int row = 0;
        for (const auto& item : range_model_->entries()) {
            const auto entry = item.toObject();
            const bool hidden = (!show && entry[QLatin1StringView("fill")].toBool()) ||
                (coverage_filter_ >= 0 && ImageCoverageStrip::state_index(entry[QLatin1StringView("state")].toString()) != coverage_filter_);
            if (ranges_->isRowHidden(row) != hidden) {
                ranges_->setRowHidden(row, hidden);
                changed = true;
            }
            ++row;
        }
    }
    if (changed)
        ranges_->doItemsLayout();
}
void ProjectPage::set_workspace_filter(const QString& query,int state_index)
{
    filter_->setText(query);
    state_filter_->setCurrentIndex(state_index);
        const auto state = state_filter_->currentData().toString();
        proxy_->set_state(state);
        // The bar's states have a row state each, so the legend and the list agree on what's showing.
        coverage_filter_ = -1;
        for (int n = 0; n < static_cast<int>(coverage_row_states.size()); ++n)
            if (!state.isEmpty() && state == QLatin1String(coverage_row_states[static_cast<std::size_t>(n)]))
                coverage_filter_ = n;
        if (state == QLatin1String("unknown-size")) coverage_filter_ = 1;
        else if (state == QLatin1String("extent-unconfirmed") && state_filter_->findData("unknown-size") >= 0)
            coverage_filter_ = -1;
        coverage_legend_->set_selected(coverage_filter_);
        update_gap_rows();
    show_row();
}

void ProjectPage::update_state_filter()
{
    const auto workspace=frame_?frame_->document["workspace"].toObject():QJsonObject{};
    const auto counts=workspace["state_counts"].toObject();
    const auto chosen = state_filter_->currentData().toString();
    QSignalBlocker block(state_filter_);
    state_filter_->clear();
    state_filter_->addItem(QString("All symbols (%1)").arg(workspace["all_symbols"].toObject()["count"].toInteger()), QString{});
    if (counts["numbered"].toInteger())
        state_filter_->addItem(QString("Without unchecked numbered names (%1)").arg(workspace["without_numbered"].toInteger()), QStringLiteral("!numbered"));
    if (workspace["unknown_size"].toInteger())
        state_filter_->addItem(QString("Size unconfirmed or bytes match (size unknown) (%1)")
                                  .arg(workspace["unknown_size"].toInteger()), QStringLiteral("unknown-size"));
    // What needs work first; a state this list doesn't know still gets a line.
    QStringList order{"differing",     "conflict", "incomplete",   "extent-unconfirmed", "placement-only", "ambiguous", "unpaired",
                      "not-built",     "no-pair-comdat", "numbered", "consistent",        "address-only",   "matched",   "rejected"};
    for (auto it = counts.constBegin(); it != counts.constEnd(); ++it)
        if (!order.contains(it.key()))
            order.push_back(it.key());
    for (const auto& state : order)
        if (const auto count = counts.value(state).toInteger()) {
            auto label = definition_label(state);
            label[0] = label[0].toUpper();
            state_filter_->addItem(QString("%1 (%2)").arg(label).arg(count), state);
        }
    if (frame_)
        if (const auto findings = frame_->document["summary"].toObject()["layout_findings"].toInteger())
            state_filter_->addItem(QString("Gaps and overlaps in the mapping (%1)").arg(findings), QString(layout_findings_filter));
    const auto kept = state_filter_->findData(chosen);
    state_filter_->setCurrentIndex(std::max(0, kept));
    proxy_->set_state(state_filter_->currentData().toString());
    std::array<qsizetype, 7> definitions{};
    const auto native_definitions=workspace["coverage_definitions"].toArray();
    for (std::size_t n = 0; n < definitions.size(); ++n)
        definitions[n] = n<static_cast<std::size_t>(native_definitions.size())?native_definitions[n].toInteger():0;
    coverage_legend_->set_definitions(definitions);
}
void ProjectPage::filter_coverage(int state)
{
    // Clicking the state already showing takes the filter off.
    const bool clear = state == coverage_filter_;
    coverage_filter_ = clear ? -1 : state;
    coverage_legend_->set_selected(coverage_filter_);
    const auto wanted = clear ? QString{} : state == 1 && state_filter_->findData("unknown-size") >= 0
                                               ? QStringLiteral("unknown-size")
                                               : QString(coverage_row_states[static_cast<std::size_t>(state)]);
    const auto at = wanted.isEmpty() ? -1 : state_filter_->findData(wanted);
    state_filter_->setCurrentIndex(std::max(0, at));
    proxy_->set_state(state_filter_->currentData().toString());
    update_gap_rows();
    // Mapped, unmapped and excluded bytes have no definition rows, so these show in the coverage list.
    if (!clear && at < 0)
        tabs_->setCurrentIndex(1);
}
void ProjectPage::show_row()
{
    candidates_->setRowCount(0);
    const auto index = tabs_->currentIndex() == 0 ? symbols_->currentIndex() : ranges_->currentIndex();
    const auto row = index.data(Qt::UserRole).toJsonObject();
    if (!frame_ || row.isEmpty()) {
        details_->clear();
        actions();
        return;
    }
    auto detail = row;
    detail.remove("_native_row");
    detail["image_report_complete"] = true;
    detail["comparison_settings"] = frame_->document["settings"];
    detail["listed_masks"] = frame_->document["masking"];
    detail["original_image"] = frame_->document["image"];
    detail["source_context"] =
        QJsonObject{{"kind", frame_->capture.source == DiffTargetSource::Saved ? "saved" : "applied"},
                    {"session_generation", static_cast<qint64>(frame_->capture.generation)},
                    {"session_epoch", static_cast<qint64>(frame_->capture.epoch)},
                    {"mapping_digest_role", "loaded-origin"}};
    for (const auto& value : frame_->document["inputs"].toArray()) {
        const auto input = value.toObject();
        if (input["path"] == row["input"] && input["member_identity"] == row["member_identity"]) {
            detail["captured_input"] = input;
            break;
        }
    }
    const auto serialized = QJsonDocument(detail).toJson(QJsonDocument::Indented);
    constexpr qsizetype limit = 256 * 1024;
    details_->setPlainText(
        QString::fromUtf8(serialized.first(std::min(limit, serialized.size()))) +
        (serialized.size() > limit ? "\n[Details cut short. See the JSON report for the full record.]" : ""));
    const auto found = row["locate"].toArray();
    for (qsizetype n = 0; n < std::min<qsizetype>(3, found.size()); ++n) {
        const auto candidate = found.at(n).toObject();
        candidates_->insertRow(static_cast<int>(n));
        const QStringList labels{candidate["name"].toString(candidate["kind"].toString()),
                                 va_text(static_cast<std::uint64_t>(candidate["rva"].toInteger()), frame_->image_base),
                                 percent(candidate["similarity"]), percent(candidate["strict_percent"]),
                                 candidate["tied"].toBool() ? "tied" : ""};
        for (int c = 0; c < labels.size(); ++c) {
            auto* item = new QTableWidgetItem(labels.at(c).left(256));
            item->setData(Qt::UserRole, candidate);
            candidates_->setItem(static_cast<int>(n), c, item);
        }
    }
    actions();
}
QJsonObject ProjectPage::selected_action_row() const
{
    if (!action_row_.isEmpty())
        return action_row_;
    return (tabs_->currentIndex() == 1 ? ranges_->currentIndex() : symbols_->currentIndex())
        .data(Qt::UserRole).toJsonObject();
}
QString ProjectPage::review_row(const QString& destination, const QJsonObject& captured)
{
    QJsonObject current_row;
    if (frame_)
        for (const auto& value : frame_->symbols) {
            const auto row = value.toObject();
            if (!captured["row_identity"].toString().isEmpty() &&
                row["row_identity"] == captured["row_identity"]) {
                current_row = row;
                break;
            }
        }
    if (frame_ && current_row.isEmpty())
        if (const auto index = same_symbol_row(*frame_, captured, captured["input"].toString(),
                                               captured["member_identity"].toString()); index >= 0)
            current_row = frame_->symbols[index].toObject();
    if (current_row.isEmpty())
        return "This symbol is no longer in the comparison. Refresh the workspace and choose its current row.";
    action_row_ = current_row;
    actions();
    auto* action = findChild<QAction*>(destination);
    QString reason;
    QPointer<ProjectPage> self(this);
    if (action && action->isEnabled())
        action->trigger();
    else
        reason = action && !action->toolTip().isEmpty() ? action->toolTip() :
            QString("This action is not available for this row. Choose its current row and try again.");
    if (self) {
        action_row_ = {};
        actions();
    }
    return reason;
}
void ProjectPage::actions()
{
    const bool running = run_in_flight();
    const auto folder_problem = objects_folder_problem();
    const bool queued = pending_ && may_read() && (held_.isEmpty() || next_run_focused()) && folder_problem.isEmpty();
    if (std::exchange(announced_folder_problem_, folder_problem) != folder_problem)
        emit objectsFolderProblemChanged();
    const bool comparing = running && (!affected_only_ || full_refresh_pending_ ||
        (runs_->current && !runs_->current->options.focus_object && !runs_->current->preparing) ||
        (runs_->current && runs_->current->options.focus_object && runs_->current->captured));
    if (std::exchange(reported_running_, comparing) != comparing)
        emit comparisonActivityChanged(comparing);
    if (std::exchange(reported_queued_, queued) != queued)
        emit comparisonQueueChanged();
    const bool ready = current();
    coverage_strip_->set_navigation_enabled(ready || showing_retained_coverage());
    const auto row = selected_action_row();
    original_->setEnabled(
        ready && navigate_ && (coordinate(row["rva"]).has_value() || frame_->addresses.contains(row["symbol_id"].toString())));
    const auto* selected = action_row_.isEmpty() ? candidates_->currentItem() : nullptr;
    candidate_->setEnabled(ready && selected &&
                           coordinate(selected->data(Qt::UserRole).toJsonObject()["rva"]).has_value());
    if(property("workspacePage").toBool())candidate_->setToolTip(candidate_->isEnabled()?QString("Show the selected similar code in the mapper."):QString("Choose a Similar code row with an address in the original."));
    open_diff_->setEnabled((ready || row.contains("writing_problem")) && tabs_->currentIndex() == 0 &&
        ((row["base_symbol_index"].isDouble() && row["input"].isString()) || row["state"] == "not-built"));
    const auto native_name = editable_name(row);
    picker_->setEnabled(editable() && native_name && row["base_symbol_index"].isDouble() &&
                        !row["own"].toBool() && !symbol_model_->out_of_date(row));
    picker_->setToolTip(picker_->isEnabled() ? QString("Choose the original symbol for this row.")
                                           : QString("Choose a current symbol of your object."));
    own_->setEnabled(editable() && can_mark_own(row));
    own_->setChecked(row["own"].toBool());
    const auto chosen = selected ? selected->data(Qt::UserRole).toJsonObject() : QJsonObject{};
    const auto* owned = frame_ ? symbol_for(*frame_, row) : nullptr;
    ownership_->setEnabled(editable() && owned && !owned->contribution_id.empty() &&
                           row["ownership"].toObject()["finding"] == "ownership-disagreement" &&
                           row["external"].toBool() && !row["comdat"].toBool());
    partial_->setEnabled(ownership_->isEnabled());
    const auto ownership_reason=QString("This symbol has no allocation ownership disagreement to review.");
    ownership_->setToolTip(ownership_->isEnabled()?QString{}:ownership_reason);
    partial_->setToolTip(partial_->isEnabled()?QString{}:ownership_reason);
    const auto assignment=add_to_module_availability(row);
    add_to_module_->setEnabled(assignment.first && (!action_row_.isEmpty() || tabs_->currentIndex() == 0));
    add_to_module_->setToolTip(assignment.second);
    save_defaults_->setEnabled(ready && source_->currentIndex() == 0);
    save_defaults_->setToolTip(save_defaults_->isEnabled() ? QString("Makes these criteria and padding the project's default. Ignore masks applies only in this "
                               "window. File > Save saves it. Undo reverses it.") : QString("Choose Applied mapping before saving project defaults."));
    run_->setEnabled(may_read() || (output_reads().waiting_for_outside_compile() && !suspended_));
    choose_->setEnabled(!draining_ && !suspended_ && !output_reads().building());
    const bool suspended_run =
        (runs_->current && !runs_->current->finished) || (runs_->background && !runs_->background->finished);
    cancel_->setEnabled(!draining_ && (capturing_ || runner_->active() || pending_ || suspended_run));
    cancel_->setVisible(cancel_->isEnabled());
    if(property("workspacePage").toBool())cancel_->setToolTip(cancel_->isEnabled()?QString("Stop this comparison"):QString("No comparison is running."));
    copy_id_->setEnabled(!row.isEmpty());
    update_chrome();
    emit editStateChanged();
}
void ProjectPage::update_chrome()
{
    const auto& info = session_.info();
    auto input = path_->text();
    if (input.isEmpty() && input_mode_->currentIndex() == 0)
        input = text(info.diff_configuration.rebuilt_root());
    const bool folder = input_mode_->currentIndex() == 0;
    if (!input.isEmpty() && !network_path(input) && (folder || current()))
        input = QDir::toNativeSeparators(QDir::cleanPath(QDir(info.root).absoluteFilePath(input)));
    input_summary_->setText(input.isEmpty() ? (folder ? QString("Choose the objects folder in Settings.")
                                                     : QString("Choose the object in Inputs."))
                                            : (folder ? QString("Objects folder: ") : QString("Your object: ")) + input);
    input_summary_->setToolTip(input);
    const auto folder_problem = objects_folder_problem();
    const bool running = comparison_queued_or_running();
    QString message = problem_;
    if (showing_retained_coverage())
        message = "Scores out of date. Showing the last comparison while your objects refresh.";
    if (message.isEmpty() && (!info.loaded || !info.has_image))
        message = "Choose the original executable (File > Choose executable…).";
    const bool missing_folder = !folder_problem.isEmpty();
    const bool needs_objects_folder = info.loaded && info.has_image && folder &&
        ((message.isEmpty() && !frame_ && input.isEmpty()) || missing_folder);
    if (needs_objects_folder)
        message = missing_folder ? folder_problem
                                 : QString("Choose the objects folder to compare your objects with the original.");
    const bool workspace_build = property("workspacePage").toBool() && output_reads().gui_building();
    status_->setVisible(!workspace_build);
    const bool stale_view = message.isEmpty() && frame_ && !current() && !running && !suspended_ &&
        !session_.busy() && !workspace_build;
    if (stale_view)
        message = "These results are out of date. " + status_->text().remove(QLatin1StringView("Scores out of date. "));
    banner_->set_error(!problem_.isEmpty() && !needs_objects_folder);
    const auto network_paths = blocked_network_paths(info.diff_configuration, info.root);
    const bool network_blocked = !network_paths.isEmpty();
    if (network_blocked) message = "Network path from the settings file.\n" + network_paths.front();
    const bool watch_failed = !missing_folder && input_watch_ && !input_watch_->problem().isEmpty();
    if (!network_blocked && watch_failed) {
        if (!message.isEmpty()) message += '\n';
        message += input_watch_->problem();
    }
    network_use_->setVisible(network_blocked);
    banner_settings_->setVisible(network_blocked || needs_objects_folder);
    banner_->set_message(message);
    banner_->setVisible(!message.isEmpty());
    const bool object_notice = network_blocked || missing_folder || !problem_.isEmpty() || watch_failed;
    if (std::exchange(object_notice_, object_notice) != object_notice)
        emit objectNoticeChanged();
    banner_inputs_->setVisible(!stale_view && !needs_objects_folder);
    inputs_button_->setVisible(message.isEmpty() || stale_view);
    ui::set_text_tone(*headline_, stale_view ? ui::TextTone::Muted : ui::TextTone::Default);
    const bool complete = frame_ != nullptr;
    const auto summary = complete ? frame_->document["summary"].toObject() : QJsonObject{};
    if (complete) {
        const auto measured = summary["measured"].toObject();
        // Only what changes how far to trust the headline; the tooltip has the rest.
        QStringList parts;
        if (measured["functions"].toInteger()) {
            parts.push_back(QString("%1 exact").arg(measured["confirmed"].toInteger()));
            parts.push_back(QString("%1 may change").arg(summary["may_change"].toInteger()));
        }
        if (const auto count = summary["differing"].toInteger())
            parts.push_back(QString("%1 differing").arg(count));
        if (const auto count = summary["no_pair"].toObject()["count"].toInteger()
            + summary["libraries"].toObject()["counts"].toObject()["no_pair"].toInteger()
            + summary["made_by_the_linker"].toObject()["counts"].toObject()["no_pair"].toInteger())
            parts.push_back(QString("%1 with no pair").arg(count));
        if (frame_->no_pair_comdats)
            parts.push_back(QString(frame_->no_pair_comdats == 1 ? "includes %1 COMDAT with no pair" : "includes %1 COMDATs with no pair").arg(frame_->no_pair_comdats));
        counts_->setText(parts.join(" · "));
        QStringList headline;
        const auto percent = [](const QJsonValue& value) {
            return value.isDouble() ? text(diff::format_percent(value.toDouble())) + u'%' : QStringLiteral("n/a");
        };
        if (measured["functions"].toInteger())
            headline.push_back(QString("Code fuzzy %1 · Code exact %2 · Functions exact %3 of %4")
                                   .arg(percent(measured["match_percent"]), percent(measured["exact_code_percent"]))
                                   .arg(measured["confirmed"].toInteger())
                                   .arg(measured["functions"].toInteger()));
        const auto data_figures = summary["measured_data"].toObject();
        if (data_figures["symbols"].toInteger())
            headline.push_back(QString("Data %1 · %2 of %3 exact").arg(percent(data_figures["percent"]))
                                   .arg(data_figures["exact"].toInteger()).arg(data_figures["symbols"].toInteger()));
        headline_->setText(headline.join(" · "));
    } else {
        counts_->setText(summary_->text());
        headline_->clear();
    }
    headline_->setVisible(!headline_->text().isEmpty());
    ui::set_text_tone(*counts_, ui::TextTone::Secondary);
    counts_->setToolTip(summary_->text() + (complete
        ? QString("\n\nExact: functions at 100%, with nothing left to check. May change: a size is unconfirmed or the comparison stopped short. "
                  "These say how sure a score is; they don't lower it.%1")
              .arg(frame_->below_full ? QString("\n\n%1 symbols are below 100%, whatever their state. Sort by Match to list them.").arg(frame_->below_full) : QString{})
        : QString{}));
    counts_->setVisible(!counts_->text().isEmpty());
    for (const auto& [chip, key, one, many, level, tip] : count_chips_) {
        const auto count = summary[key].toInteger();
        chip->setText(QString("%1 %2").arg(count).arg(count == 1 ? one : many));
        chip->setVisible(count != 0);
        // Each unreadable input and why, since the reason is what decides what to do.
        if (count && QLatin1String(key) == QLatin1String("rejected_inputs")) {
            QStringList lines{QString(tip)};
            const auto rejected = frame_->document["rejected_inputs"].toArray();
            for (qsizetype n = 0; n < std::min<qsizetype>(5, rejected.size()); ++n) {
                const auto item = rejected.at(n).toObject();
                const auto path = item["path"].toString();
                const auto rejection = frame_->inputs.rejected_object(utf8(path), utf8(item["member_identity"].toString()));
                const auto reason = rejection.detail.empty() ? item["error"].toString() : text(rejection.detail);
                lines.push_back((path + ": " + reason).toHtmlEscaped());
            }
            if (rejected.size() > 5)
                lines.push_back(QString("And %1 more.").arg(rejected.size() - 5));
            chip->setToolTip(lines.join("<br>"));
        }
        if (count && QLatin1String(key) == QLatin1String("missing_inputs")) {
            QStringList paths;
            for (const auto& value : frame_->document["writing_inputs"].toArray())
                if (value.toObject()["missing"].toBool()) paths.push_back(value.toObject()["path"].toString().toHtmlEscaped());
            QStringList lines{QString(tip)};
            lines += paths.mid(0, 5);
            if (paths.size() > 5)
                lines.push_back(QString("And %1 more.").arg(paths.size() - 5));
            chip->setToolTip(lines.join("<br>"));
        }
        if (count && QLatin1String(key) == QLatin1String("skipped_library_files")) {
            QStringList lines{QString(tip)};
            const auto skipped = frame_->document["skipped_library_files"].toArray();
            for (qsizetype n = 0; n < std::min<qsizetype>(5, skipped.size()); ++n) {
                const auto item = skipped.at(n).toObject();
                lines.push_back((item["path"].toString() + ": " + item["error"].toString()).toHtmlEscaped());
            }
            if (skipped.size() > 5)
                lines.push_back(QString("And %1 more.").arg(skipped.size() - 5));
            chip->setToolTip(lines.join("<br>"));
        }
    }
    const auto masking = complete ? frame_->document["masking"].toObject() : QJsonObject{};
    masks_chip_->setText(QString("masks %1").arg(masking["enabled"].toBool() ? "on" : "off"));
    masks_chip_->setVisible(!masking["definitions"].toArray().isEmpty());
    normalization_chip_->setVisible(frame_ && !frame_->source_retention_problem.empty());
    normalization_chip_->setToolTip(frame_ ? text(frame_->source_retention_problem) : QString{});
    effective_chip_->setVisible(complete && coverage_mode_->currentIndex() == 1);
    unsaved_chip_->setVisible(source_->currentIndex() == 0 && info.dirty);
    stale_chip_->setText(capturing_ || runner_->active() ? "updating" : "stale");
    // Switching to another application changes nothing about what is on screen.
    stale_chip_->setVisible(frame_ && !current() && !(suspended_ && displayed_request_ == request_));
    stale_chip_->setToolTip(status_->text());
    changed_chip_->setVisible(inputs_changed_ && frame_ && !capturing_ && !runner_->active());
    coverage_row_->setVisible(complete);
    coverage_legend_->setVisible(complete);
    const bool show_run = running && (problem_.isEmpty() || run_in_flight()) && !output_reads().building();
    run_panel_->setVisible(show_run);
    run_label_->setVisible(!property("workspacePage").toBool() || showing_retained_coverage());
    const QString empty = show_run ? "Results appear when the comparison finishes."
        : !problem_.isEmpty() || missing_folder ? "See the message above."
        : input.isEmpty() ? "All symbols lists the symbols in your objects. Choose the objects folder in Settings."
                          : "No object compared yet. Press Compare everything to list its symbols.";
    if (empty != empty_text_) {
        empty_text_ = empty;
        for (auto* table : {symbols_, ranges_})
            set_empty_text(*table, empty);
    }
}
void ProjectPage::update_lower()
{
    const bool locate = locate_->isChecked(), details = details_action_->isChecked();
    locate_pane_->setVisible(locate);
    details_pane_->setVisible(details);
    lower_->setVisible(locate || details);
}
void ProjectPage::copy_identifiers()
{
    const auto row = selected_action_row();
    if (row.isEmpty() || !frame_)
        return;
    QStringList lines;
    const auto add = [&](const char* label, const QJsonValue& value) {
        if (value.isString() && !value.toString().isEmpty())
            lines.push_back(QString("%1: %2").arg(label, value.toString()));
    };
    add("Symbol", row["symbol_id"]);
    add("Module", row["module_id"]);
    add("Object", input_for(frame_->document, row)["unit_id"]);
    add("Name SHA-256", row["name_sha256"]);
    add("Build SHA-256", frame_->document["build_sha256"]);
    QApplication::clipboard()->setText(lines.join('\n'));
    statusBar()->showMessage("Copied the row's stable IDs.", 3000);
}
void ProjectPage::show_review_menu(QTableView& table, QPoint at)
{
    if (const auto index = table.indexAt(at); index.isValid())
        table.setCurrentIndex(index);
    auto entries=chrome_->entries(review_menu_);entries.append(review_separator_);entries.append(copy_id_);
    chrome_->popup(table.objectName(),entries,table.viewport()->mapToGlobal(at),true);
}
void ProjectPage::show_original()
{
    if (!navigate_) return;
    if (!current() && !showing_retained_coverage())
        return;
    const auto row = selected_action_row();
    if (const auto rva = coordinate(row["rva"]))
        navigate_(*rva);
    else if (const auto at = frame_->addresses.constFind(row["symbol_id"].toString()); at != frame_->addresses.cend())
        navigate_(at->address);
}
void ProjectPage::show_candidate()
{
    if (!navigate_) return;
    if (!current() || !candidates_->currentItem())
        return;
    if (const auto rva = coordinate(candidates_->currentItem()->data(Qt::UserRole).toJsonObject()["rva"]))
        navigate_(*rva);
}
void ProjectPage::save_preferences()
{
    if (!current() || source_->currentIndex() != 0)
        return;
    try {
        session_.update_diff_configuration(
            with_diff_preferences(frame_->capture.revision.diff_configuration(), preferences()),
            frame_->capture.generation);
    } catch (const std::exception& e) {
        status_->setText(text(e.what()));
    }
}
} // namespace diffzilla::gui


namespace diffzilla::gui
{
bool ProjectPage::editable() const
{
    return !project_scores_out_of_date_ && current() && frame_->capture.source == DiffTargetSource::Applied && !review_loading_ &&
           !review_dialog_;
}
bool ProjectPage::confirm_review(const QString& title, const QString& description, bool whole,
                                   std::function<void()> review_symbol)
{
    if (!editable())
        return false;
    const auto request = request_;
    QPointer<ProjectPage> self(this);
    QPointer<QDialog> dialog = new QDialog(this);
    review_dialog_ = dialog;
    dialog->setObjectName("imageMappingReview");
    dialog->setWindowTitle(title);
    dialog->resize(720, 500);
    auto* layout = new QVBoxLayout(dialog);
    auto* detail = new QPlainTextEdit(dialog);
    detail->setObjectName("imageReviewDescription");
    detail->setReadOnly(true);
    detail->setPlainText(description);
    layout->addWidget(detail);
    auto* all = new QCheckBox("Move the entire allocation, including records not shown in the preview", dialog);
    all->setObjectName("imageReviewWholeAllocation");
    all->setVisible(whole);
    layout->addWidget(all);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, dialog);
    auto* apply = buttons->button(QDialogButtonBox::Ok);
    apply->setObjectName("imageReviewApply");
    apply->setText("Apply to draft");
    apply->setEnabled(!whole);
    constexpr int symbol_review_requested = 2;
    if (review_symbol) {
        auto* symbol = buttons->addButton("Review symbol move…", QDialogButtonBox::ActionRole);
        symbol->setObjectName("imageReviewMoveSymbol");
        connect(symbol, &QPushButton::clicked, dialog, [dialog] { dialog->done(symbol_review_requested); });
    }
    connect(all, &QCheckBox::toggled, apply, &QWidget::setEnabled);
    connect(buttons, &QDialogButtonBox::accepted, dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
    layout->addWidget(buttons);
    const auto outcome = dialog->exec();
    if (!self)
        return false;
    const bool accepted = dialog && outcome == QDialog::Accepted && (!whole || all->isChecked());
    delete dialog.data();
    review_dialog_.clear();
    actions();
    if (outcome == symbol_review_requested && request == request_ && editable() && review_symbol)
        review_symbol();
    return accepted && request == request_ && editable();
}
void ProjectPage::review_symbol_owner(std::shared_ptr<const ImageDiffFrame> frame, std::string object,
                                       StableId symbol)
{
    if (!editable() || frame != frame_)
        return;
    const auto request = request_;
    auto description = std::make_shared<QString>("Move this symbol to the module of your object.");
    QPointer<ProjectPage> self(this);
    review_loading_ = true;
    actions();
    runner_->submit([frame, object, symbol, description](std::stop_token stop) {
        NativeTaskControl control;
        control.stop_token = stop;
        const auto before = frame->capture.revision.materialize();
        auto after = before;
        const auto warnings = diff::install_symbol_owner(after, *frame->capture.image, frame->inputs,
                                                        object, symbol, &control);
        diff::validate_symbol_owner_move(before, after, *frame->capture.image, &control);
        for (const auto& warning : warnings)
            *description += "\n\n" + text(warning);
    }, [self, frame, object, symbol, description, request](std::exception_ptr error, auto) {
        if (!self || self->request_ != request)
            return;
        self->review_loading_ = false;
        self->actions();
        if (error) {
            try { std::rethrow_exception(error); }
            catch (const std::exception& failure) { self->report_problem(text(failure.what())); }
            return;
        }
        QTimer::singleShot(0, self, [self, frame, object, symbol, description, request] {
            if (self && self->request_ == request && self->editable() &&
                self->confirm_review("Move symbol owner", *description) && self)
                self->session_.move_symbol_owner(frame->inputs, object, symbol, frame->capture.generation,
                                                 frame->capture.epoch);
        });
    });
}
QString ProjectPage::stale_comparison_problem() const
{
    if (comparison_queued_or_running())
        return "Wait for the comparison to finish before changing the mapping.";
    if (!automatic_->isChecked())
        return "Refresh after mapping edits is off. Press F5 to compare again before changing the mapping.";
    return "Compare again before changing the mapping, so the scores match your objects.";
}
QString ProjectPage::row_edit_problem(const QJsonObject &row, bool own) const
{
    if (!editable())
        return stale_comparison_problem();
    if (own ? row["scores_out_of_date"].toBool() : symbol_model_->out_of_date(row))
        return row["writing_problem"].isString() ? row["writing_problem"].toString()
                                                 : QString("This object changed on disk. Compare again to update its scores.");
    if (!editable_name(row) || !row["base_symbol_index"].isDouble())
        return "The mapping cannot record this symbol's name.";
    if (own ? !can_mark_own(row) : row["own"].toBool())
        return own ? QString("Only a symbol without a pair can be marked Not in the original.")
                   : QString("This symbol is marked Not in the original. Remove the mark before you pair it.");
    return {};
}
QString ProjectPage::toggle_own(const QJsonObject &row)
{
    if (auto problem = row_edit_problem(row, true); !problem.isEmpty())
        return problem;
    const auto name = editable_name(row);
    const auto object = utf8(input_for(frame_->document, row)["object_key"].toString());
    if (object.empty())
        return {};
    const auto &configuration = frame_->capture.revision.diff_configuration();
    try
    {
        session_.update_diff_configuration(row["own"].toBool() ? without_diff_own(configuration, object, *name)
                                                              : with_diff_own(configuration, object, *name),
                                           frame_->capture.generation);
    }
    catch (const std::exception &error)
    {
        report_problem(text(error.what()));
    }
    return {};
}
ImageReviewEdit ProjectPage::review_edit(const std::shared_ptr<const ImageDiffFrame> &captured,
                                         const QJsonObject &row, const QString &input_path, const StableId &symbol,
                                         std::optional<Rva> address, SymbolKind kind) const
{
    const auto input = input_for(captured->document, row);
    ImageReviewEdit edit;
    edit.rebuilt_name = editable_name(row).value_or(std::string{});
    edit.symbol = symbol;
    edit.address = address;
    edit.symbol_kind = kind;
    const auto origin = scores_->row(captured, row);
    const auto index = row["base_symbol_index"].toInteger(-1);
    const auto definitions = origin && origin->object ? origin->object->symbols() : std::span<const diff::Symbol>{};
    const bool external = index >= 0 && static_cast<std::size_t>(index) < definitions.size()
        ? definitions[index].storage_class == 2 || definitions[index].storage_class == 105
        : row["external"].toBool();
    edit.binding = external ? SymbolBinding::External : SymbolBinding::Local;
    edit.unit = utf8(input["unit_id"].toString(input["object_key"].toString()));
    edit.input_path = input_path;
    edit.input_member = input["member_identity"].toString();
    if (!edit.input_member.isEmpty() && captured->options.rebuilt_root && !captured->options.archive_member &&
        !captured->document["rejected_inputs_omitted"].toInteger() &&
        !captured->document["writing_inputs"].toArray().size())
    {
        edit.archive_members.emplace();
        const auto append = [&](const QJsonArray &entries) {
            for (const auto &value : entries)
            {
                const auto entry = value.toObject();
                if (entry["path"] == input["path"] && entry["member_identity"].isString())
                    edit.archive_members->emplace_back(utf8(entry["member_identity"].toString()),
                                                       utf8(entry["member_name"].toString()));
            }
        };
        append(captured->document["inputs"].toArray());
        append(captured->document["rejected_inputs"].toArray());
    }
    return edit;
}
QString ProjectPage::pair_rows(const std::shared_ptr<const ImageDiffFrame> &captured, const QJsonObject &rebuilt,
                               const QJsonObject &original)
{
    // The pair list's choice: the same saved pair Pair with… records, as one undo step. Like a rename on the Symbol
    // page, it needs a current comparison of this object, not of the whole project: the pair is recorded for this
    // object and checked against the mapping's generation.
    ImageReviewEdit edit;
    if (auto problem = list_edit(captured, rebuilt, original, edit); !problem.isEmpty())
        return problem;
    edit.kind = ImageReviewKind::PairSymbol;
    session_.apply_image_review(std::move(edit), captured->capture);
    return {};
}
QString ProjectPage::list_edit(const std::shared_ptr<const ImageDiffFrame> &captured, const QJsonObject &rebuilt,
                               const QJsonObject &original, ImageReviewEdit &edit)
{
    if (session_.busy())
        return "Wait for the mapping operation to finish.";
    if (!captured || captured->capture.source != DiffTargetSource::Applied)
        return "Choose Applied mapping in Options before changing the mapping.";
    if (captured->capture.generation != session_.info().generation || captured->capture.epoch != session_.revision_epoch())
        return "The comparison is updating. Wait for it to finish, then choose again.";
    const auto symbol = utf8(original["symbol_id"].toString());
    const auto selected = scores_->row(captured, rebuilt);
    if (symbol.empty() || !selected)
        return "This row is no longer in its comparison. Choose its current row and try again.";
    if (!selected->object_stamp_matches())
        return "This object changed on disk. Compare again to update its scores.";
    if (!editable_name(rebuilt) || !rebuilt["base_symbol_index"].isDouble())
        return "The mapping cannot record this symbol's name.";
    if (rebuilt["own"].toBool())
        return "This symbol is marked Not in the original. Remove the mark before you pair it.";
    edit = review_edit(captured, rebuilt, selected->path, symbol, coordinate(original["original_rva"]),
                       rebuilt["kind"] == "code" ? SymbolKind::Function : SymbolKind::Data);
    return {};
}
QString ProjectPage::check_original_rename(const std::shared_ptr<const ImageDiffFrame> &captured,
                                           const QJsonObject &rebuilt, const QJsonObject &original,
                                           std::function<void(QString, bool)> receive)
{
    // The same review Apply name in Pair with… makes: the name is not used by another symbol, no recorded decision
    // refuses it, and the objects that use the old name still match.
    ImageReviewEdit edit;
    if (auto problem = list_edit(captured, rebuilt, original, edit); !problem.isEmpty())
        return problem;
    edit.kind = ImageReviewKind::RenameSymbol;
    edit.replace_pairs = true;
    session_.preview_image_rename(std::move(edit), captured->capture, std::move(receive));
    return {};
}
QString ProjectPage::rename_original_rows(const std::shared_ptr<const ImageDiffFrame> &captured,
                                          const QJsonObject &rebuilt, const QJsonObject &original, bool unchecked,
                                          std::function<void(QString)> done)
{
    ImageReviewEdit edit;
    if (auto problem = list_edit(captured, rebuilt, original, edit); !problem.isEmpty())
        return problem;
    edit.kind = ImageReviewKind::RenameSymbol;
    edit.allow_unchecked_rename = unchecked;
    edit.replace_pairs = true;
    session_.apply_image_review(std::move(edit), captured->capture, std::move(done));
    return {};
}
QString ProjectPage::pick_pair(const QJsonObject &row)
{
    if (auto problem = row_edit_problem(row, false); !problem.isEmpty())
        return problem;
    const auto name = editable_name(row);
    auto captured = frame_;
    auto source = captured->capture;
    auto input = input_for(captured->document, row);
    auto reviewed_row = row;
    const auto selected = scores_->row(captured, row);
    if (input.isEmpty() || !selected)
        return {};
    const auto kind = row["kind"] == "code" ? SymbolKind::Function : SymbolKind::Data;
    const auto definition = static_cast<std::size_t>(row["base_symbol_index"].toInteger());
    auto input_path = selected->path;
    PairPickerDialog::Search search{source.image, source.revision, selected->object, definition,
        [scores = scores_] { return scores->focused() && !output_reads().building(); }};
    QPointer<ProjectPage> self(this);
    QPointer<PairPickerDialog> dialog = new PairPickerDialog(session_, text(*name), kind, std::move(search), this,
        bool(bridge_.discover), navigate_);
    dialog->validate = [&, self](PairPickerDialog::Outcome outcome, const PairPickerDialog::Candidate &choice) -> QString {
        if (!self || !frame_ || !editable() || session_.busy())
            return "The comparison is updating. Wait for it to finish, then choose again.";
        if (frame_ != captured)
        {
            QJsonObject updated;
            const auto indices = frame_->object_rows.constFind({row["input"].toString(), row["member_identity"].toString()});
            if (indices != frame_->object_rows.cend())
                for (const auto index : *indices)
                {
                    const auto current = frame_->symbols[index].toObject();
                    if (current["kind"] == row["kind"] && current["external"] == row["external"] &&
                        editable_name(current) == name && !symbol_model_->out_of_date(current))
                    {
                        if (!updated.isEmpty())
                        {
                            updated = {};
                            break;
                        }
                        updated = current;
                    }
                }
            const bool has_original = std::ranges::any_of(frame_->capture.revision.symbols(), [&](const auto &symbol) {
                return symbol.rva == choice.address && (choice.symbol.empty() || symbol.id == choice.symbol);
            });
            const bool same_target = has_original != choice.symbol.empty();
            std::optional<PairPickerDialog::Search> next_search;
            const auto next = updated.isEmpty() ? nullptr : scores_->row(frame_, updated);
            if (next && updated["base_symbol_index"].isDouble())
                next_search = PairPickerDialog::Search{frame_->capture.image, frame_->capture.revision, next->object,
                    static_cast<std::size_t>(updated["base_symbol_index"].toInteger()),
                    [scores = scores_] { return scores->focused() && !output_reads().building(); }};
            if (updated.isEmpty() || updated["own"].toBool())
            {
                dialog->update_search({});
                return "The symbol of your object changed in the new comparison. Choose Pair with… on it again.";
            }
            const bool original_changed = !same_target ||
                (frame_->capture.image && source.image && frame_->capture.image->sha256() != source.image->sha256());
            captured = frame_;
            source = frame_->capture;
            reviewed_row = updated;
            input = input_for(captured->document, updated);
            if (next)
                input_path = next->path;
            if (original_changed)
            {
                dialog->update_search(std::move(next_search));
                return "The original symbol or address changed. Choose again from the updated mapping.";
            }
        }
        if (outcome == PairPickerDialog::DefineHere && choice.address &&
            !frame_->ownerless_entries.value(choice.address->value).empty())
            return "This address already has a function without a module. Pair with that function first.";
        return {};
    };
    const auto edit_for = [&](const PairPickerDialog::Candidate &choice) {
        return review_edit(captured, reviewed_row, input_path, choice.symbol, choice.address, kind);
    };
    dialog->review_rename = [&](const auto &choice, auto receive) {
        session_.preview_image_rename(edit_for(choice), source, std::move(receive));
    };
    std::vector<PairPickerDialog::Candidate> available;
    for (const auto &value : row["locate"].toArray())
    {
        const auto item = value.toObject();
        if (const auto address = coordinate(item["rva"]); address)
            available.push_back({utf8(item["symbol_id"].toString()), item["name"].toString(), {},
                                 *address, item["similarity"].toDouble()});
    }
    std::optional<PairPickerDialog::Candidate> seed;
    if (symbols_->currentIndex().data(Qt::UserRole).toJsonObject() == row && candidates_->currentItem())
    {
        const auto candidate = candidates_->currentItem()->data(Qt::UserRole).toJsonObject();
        if (const auto address = coordinate(candidate["rva"]))
            seed = PairPickerDialog::Candidate{utf8(candidate["symbol_id"].toString()), {}, {}, *address, {}};
    }
    dialog->show_candidates(std::move(available), seed);
    const auto result = dialog->exec();
    const auto chosen = dialog && result == QDialog::Accepted ? dialog->candidate() : std::nullopt;
    const auto outcome = dialog ? dialog->outcome() : PairPickerDialog::Pair;
    const bool unchecked = dialog && dialog->unchecked_rename();
    delete dialog.data();
    if (!self || !chosen)
        return {};
    if (outcome == PairPickerDialog::DefineHere)
    {
        if (bridge_.discover)
            if (auto *scope = begin_bridge_review())
                bridge_.discover(*chosen->address, text(*name), utf8(input["module_id"].toString()),
                                 edit_for(*chosen).binding, scope);
        return {};
    }
    auto edit = edit_for(*chosen);
    edit.allow_unchecked_rename = unchecked;
    edit.kind = outcome == PairPickerDialog::Pair ? ImageReviewKind::PairSymbol
                : chosen->symbol.empty() ? ImageReviewKind::NameAddress : ImageReviewKind::RenameSymbol;
    session_.apply_image_review(std::move(edit), source);
    return {};
}
void ProjectPage::review_ownership()
{
    if (!editable() || !ownership_->isEnabled())
        return;
    const auto row = selected_action_row();
    const auto object = utf8(row["input"].toString());
    const auto* symbol = symbol_for(*frame_, row);
    if (!symbol)
        return;
    ImageReviewEdit edit;
    edit.kind = ImageReviewKind::MoveAllocation;
    edit.symbol = symbol->id;
    edit.module = utf8(row["ownership"].toObject()["suggested_module"].toString());
    const auto frame = frame_;
    const auto request = request_;
    const auto owner = symbol->contribution_id;
    auto description = std::make_shared<QString>();
    review_loading_ = true;
    status_->setText("Preparing allocation ownership review…");
    actions();
    QPointer<ProjectPage> self(this);
    runner_->submit(
        [frame, edit, owner, description](std::stop_token stop) {
            NativeTaskControl control;
            control.stop_token = stop;
            const auto& model = frame->capture.revision;
            const Contribution* allocation = nullptr;
            for (const auto& value : model.contributions()) {
                diffzilla::detail::task_checkpoint(&control);
                if (value.id == owner) {
                    allocation = &value;
                    break;
                }
            }
            if (!allocation)
                throw ValidationError("Reviewed allocation no longer exists");
            std::size_t symbols = 0, references = 0;
            QStringList names;
            for (const auto& value : model.symbols()) {
                diffzilla::detail::task_checkpoint(&control);
                if (value.contribution_id == owner) {
                    ++symbols;
                    if (names.size() < 64)
                        names.push_back(text(value.id) + " : " + text(value.name).left(4096));
                }
            }
            for (const auto& value : model.references()) {
                diffzilla::detail::task_checkpoint(&control);
                if (value.contribution_id == owner)
                    ++references;
            }
            *description =
                QString("Move the whole allocation to the suggested module.\n\nSelected symbol ID: %1\nAllocation "
                        "ID: %2\nCurrent module ID: %3\nProposed module ID: %4\nRVA range: 0x%5..0x%6\nAffected "
                        "symbols: %7; saved reference fields: %8\n\n%9\n%10\nBytes, names, symbol IDs, relocation "
                        "decisions and addends are unchanged. The move may invalidate layout verification records. Use "
                        "Review partial allocation for a subrange. File > Save saves it.")
                    .arg(text(edit.symbol), text(owner), text(allocation->module_id), text(edit.module))
                    .arg(allocation->rva.value, 0, 16)
                    .arg(allocation->rva.value + allocation->size, 0, 16)
                    .arg(symbols)
                    .arg(references)
                    .arg(names.join('\n'),
                         symbols > 64
                             ? "Further symbols are omitted from the preview; the entire allocation still moves."
                             : "");
        },
        [self, frame, edit, object, request, description](std::exception_ptr error, auto) {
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
            });
            if (request != self->request_)
                return;
            self->review_loading_ = false;
            self->actions();
            if (error) {
                try {
                    std::rethrow_exception(error);
                } catch (const std::exception& e) {
                    self->report_detail(text(e.what()));
                }
                return;
            }
            if (!self->editable())
                return;
            // Leave the runner's completion stack before entering a nested dialog loop.
            QTimer::singleShot(0, self, [self, frame, edit, object, description, request] {
                if (!self || request != self->request_ || !self->editable())
                    return;
                std::function<void()> review_symbol;
                if (!object.empty() && frame->inputs.create_module_capture())
                    review_symbol = [self, frame, object, symbol = edit.symbol] {
                        if (self)
                            self->review_symbol_owner(frame, object, symbol);
                    };
                if (self->confirm_review("Review whole-allocation ownership", *description, true,
                                         std::move(review_symbol)) && self)
                    self->session_.apply_image_review(edit, frame->capture);
            });
        });
}
} // namespace diffzilla::gui

namespace diffzilla::gui
{
ImageReviewScope* ProjectPage::begin_bridge_review()
{
    if (!editable())
        return nullptr;
    if (bridge_scope_) {
        bridge_scope_->revoke();
        bridge_scope_->deleteLater();
    }
    bridge_scope_ = new ImageReviewScope(frame_->capture, this);
    return bridge_scope_;
}
void ProjectPage::review_partial_ownership()
{
    if (!editable() || !partial_->isEnabled())
        return;
    const auto row = selected_action_row();
    const auto* symbol = symbol_for(*frame_, row);
    if (!symbol)
        return;
    const auto module = utf8(row["ownership"].toObject()["suggested_module"].toString());
    if (auto* scope = begin_bridge_review()) {
        auto* dialog = new OwnershipRangeDialog(context_, *symbol, module, scope, navigate_, this);
        dialog->open();
    }
}
std::pair<bool,QString> ProjectPage::add_to_module_availability(
    const QJsonObject& row) const
{
    const auto selected = module_row(row);
    const auto* symbol = frame_ ? symbol_for(*frame_, selected) : nullptr;
    if (!symbol || !symbol->rva)
        return {false, "Choose a paired symbol."};
    // The row's object in the current comparison. A row shown before that comparison does not say whether the
    // object is being written now; its input does.
    QJsonObject input;
    for (const auto& value : frame_->document["inputs"].toArray())
        if (value.toObject()["path"] == selected["input"] && value.toObject()["member_identity"] == selected["member_identity"]) {
            input = value.toObject();
            break;
        }
    // A row of an object being written is out of date too; its own text says why.
    const auto writing = selected["writing_problem"].toString(input["writing_problem"].toString());
    if (editable() && !writing.isEmpty())
        return {false, writing};
    if (!editable() || symbol_model_->out_of_date(selected))
        return {false, "Compare this object again before adding a symbol to its module."};
    if (symbol->contribution_id.empty())
        return {true, {}};
    // Owned: Add to module reviews the relocations your object proves, only in data its object's module owns.
    const auto& revision = frame_->capture.revision;
    const auto* owner = find_by_id(nullptr, revision.contributions(), symbol->contribution_id);
    const auto* module = owner ? find_by_id(nullptr, revision.modules(), owner->module_id) : nullptr;
    const auto name = module ? text(module->name) : owner ? text(owner->module_id) : QString{};
    const auto object_module = input["module_id"].toString();
    if (!owner || object_module.isEmpty() || utf8(object_module) != owner->module_id)
        return {false, QString("Module %1 owns this symbol, so Add to module does not change it.").arg(name)};
    if (symbol->kind == SymbolKind::Function)
        return {false, QString("Module %1 already owns this function.").arg(name)};
    return {true, "Review the relocations your object proves for this symbol."};
}
QJsonObject ProjectPage::module_row(const QJsonObject& row) const
{
    if (!frame_) return {};
    if (row["input"].isString()) return row;
    const auto address = coordinate(row["rva"]);
    const auto id = row["symbol_id"].toString();
    if (!address && id.isEmpty()) return {};
    QJsonObject paired;
    for (const auto& value : frame_->symbols) {
        const auto candidate = value.toObject();
        if (!candidate["input"].isString() || !candidate["symbol_id"].isString()) continue;
        const auto* symbol = symbol_for(*frame_, candidate);
        if (!symbol || (id.isEmpty() ? symbol->rva != address : text(symbol->id) != id)) continue;
        if (!paired.isEmpty()) return {};
        paired = candidate;
    }
    return paired;
}
void ProjectPage::review_add_to_module()
{
    if (!editable() || !add_to_module_->isEnabled())
        return;
    const auto row = selected_action_row();
    const auto selected = module_row(row);
    if (!selected.isEmpty()) emit addToModuleRequested(selected);
}
} // namespace diffzilla::gui
