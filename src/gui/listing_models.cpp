#include "project_data_problem.hpp"
#include "listing_models.hpp"
#include "diffzilla/diff.hpp"
#include "diff_chrome.hpp"
#include "theme.hpp"

#include "symbol_names.hpp"

#include <QApplication>
#include <QBrush>
#include <QFontMetrics>
#include <QFontMetricsF>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QPainter>
#include <QStyle>
#include <QTableView>
#include <QSet>
#include <QStringTokenizer>
#include <QTextLayout>

#include <algorithm>
#include <cmath>
#include <iterator>
#include <limits>
#include <stdexcept>
#include <type_traits>

namespace diffzilla::gui {

bool listing_row_is_unassigned(const ViewRow& row) noexcept
{
    return row.owner_count == 0 && row.owners.empty() && row.owner_records.empty();
}

namespace {

constexpr std::uint64_t rva_limit = std::uint64_t{1} << 32;

QString chunk_error(const ViewPage& page, bool allow_pending)
{
    if (page.pending && (!allow_pending || !page.rows.empty())) return QString::fromStdString(internal_error("Pending chunks cannot be merged"));
    if (page.rows.size() > ListingModel::max_chunk_rows) return QString::fromStdString(internal_error("Listing chunk exceeds 256 rows"));
    for (std::size_t i = 0; i < page.rows.size(); ++i) {
        const auto& row = page.rows[i];
        if (row.end <= row.start.value || row.end > rva_limit) return QString::fromStdString(internal_error("Listing row has an invalid address range"));
        if (i != 0 && page.rows[i - 1].end != row.start.value) return QString::fromStdString(internal_error("Listing chunk contains a missing or overlapping interval"));
    }
    return {};
}

int locate_row(const std::vector<ViewRow>& rows, Rva address) noexcept
{
    auto found = std::upper_bound(rows.begin(), rows.end(), address.value,
        [](std::uint32_t value, const ViewRow& row) { return value < row.start.value; });
    if (found == rows.begin()) return -1;
    --found;
    return address.value < found->end ? static_cast<int>(found - rows.begin()) : -1;
}

std::optional<Rva> preceding_address(Rva first)
{
    return first.value == 0 ? std::nullopt : std::optional<Rva>{Rva{first.value - 1}};
}

std::optional<Rva> following_address(std::uint64_t end)
{
    return end < rva_limit ? std::optional<Rva>{Rva{static_cast<std::uint32_t>(end)}} : std::nullopt;
}

QString raw_name(const CatalogEntry& entry)
{
    return entry.raw_name.isEmpty() ? entry.name : entry.raw_name;
}

QString display_name(const CatalogEntry& entry, bool raw)
{
    if (raw) return printable_symbol_name(raw_name(entry));
    return printable_symbol_name(entry.raw_name.isEmpty() ? readable_symbol_name(entry.name) : entry.name);
}

QString entry_tooltip(const CatalogEntry& entry)
{
    const auto original = raw_name(entry);
    const auto signature = entry.signature.isEmpty() ? full_symbol_signature(original) : entry.signature;
    QStringList details{QStringLiteral("Raw name: ") + original};
    if (signature != original) details.push_back(QStringLiteral("Signature: ") + signature);
    details.push_back(QStringLiteral("ID: ") + text(entry.id));
    details.push_back(QStringLiteral("Kind: ") + entry.kind);
    if (!entry.owner.isEmpty()) details.push_back(QStringLiteral("Module: ") + entry.owner);
    if (!entry.module_id.empty()) details.push_back(QStringLiteral("Module ID: ") + text(entry.module_id));
    return details.join(u'\n');
}

ListingRowKind row_kind(const ViewRow& row)
{
    return row.conflict || row.owner_count > 1 || row.owners.size() > 1 || row.owner_records.size() > 1
        ? ListingRowKind::Overlap : row.kind;
}

// Native tentative also covers owned storage outside verified executable spans.
// Keep this distinction in presentation only, without changing the native row kind.
enum class PresentationKind { Code, CodePreview, CodeUnverified, CodeNotAnalysed, Filler, Data, Bss, Gap, Conflict, Metadata };

// An owned instruction nothing reaches and that does nothing: alignment padding between functions.
bool padding_instruction(const ViewRow& row)
{
    return row.tentative && !row.analysis_stopped && !listing_row_is_unassigned(row) && row_kind(row) == ListingRowKind::Instruction
        && (row.text == QLatin1String("nop") || row.text == QLatin1String("int3"));
}

PresentationKind presentation_kind(const ViewRow& row)
{
    switch (row_kind(row)) {
    case ListingRowKind::Instruction:
        if (row.filler_rows || padding_instruction(row)) return PresentationKind::Filler;
        if (row.tentative) return listing_row_is_unassigned(row) ? PresentationKind::CodePreview : row.analysis_stopped ? PresentationKind::CodeNotAnalysed : PresentationKind::CodeUnverified;
        return PresentationKind::Code;
    case ListingRowKind::Bytes: return PresentationKind::Data;
    case ListingRowKind::Bss: return PresentationKind::Bss;
    case ListingRowKind::Gap:
        // What the file explains isn't a hole in the mapping.
        if (explained_gap(row.text).name.isEmpty()) return PresentationKind::Gap;
        return row.text == text(listing_pe_headers) ? PresentationKind::Metadata : PresentationKind::Filler;
    case ListingRowKind::Overlap: return PresentationKind::Conflict;
    case ListingRowKind::Metadata: return PresentationKind::Metadata;
    }
    return PresentationKind::Metadata;
}

QString kind_label(PresentationKind kind)
{
    switch (kind) {
    case PresentationKind::Code: return QStringLiteral("Code");
    case PresentationKind::CodePreview: return QStringLiteral("Code preview");
    case PresentationKind::CodeUnverified: return QStringLiteral("Not reached");
    case PresentationKind::CodeNotAnalysed: return QStringLiteral("Not analysed");
    case PresentationKind::Filler: return QStringLiteral("Padding");
    case PresentationKind::Data: return QStringLiteral("Data");
    case PresentationKind::Bss: return QStringLiteral("BSS");
    case PresentationKind::Gap: return QStringLiteral("Gap");
    case PresentationKind::Conflict: return QStringLiteral("Conflict");
    case PresentationKind::Metadata: return QStringLiteral("No bytes");
    }
    return QStringLiteral("Unknown");
}

QString kind_label(const ViewRow& row)
{
    if (row_kind(row) == ListingRowKind::Metadata && !row.owner_records.empty())
        return std::ranges::any_of(row.owner_records, [](const auto& owner) { return owner.kind == SectionKind::Code; })
            ? QStringLiteral("Code") : QStringLiteral("Data");
    return kind_label(presentation_kind(row));
}

QString kind_description(const ViewRow& row)
{
    const auto kind = presentation_kind(row);
    if (kind == PresentationKind::CodePreview) return QStringLiteral("Code preview (unassigned)");
    if (kind == PresentationKind::CodeUnverified) return QStringLiteral("Not reached: these bytes decode as instructions, but no analysed path leads to them. Nothing needs doing.");
    if (kind == PresentationKind::CodeNotAnalysed) return QStringLiteral("Not analysed: the analysis stopped before it got here, so this says nothing about whether the code is used.");
    if (kind == PresentationKind::Filler) return QStringLiteral("Padding: no-op instructions that no analysed path reaches, usually alignment between functions.");
    return kind_label(kind);
}

QColor kind_color(PresentationKind kind)
{
    const auto& colors = ui::colors();
    switch (kind) {
    case PresentationKind::Code:
    case PresentationKind::CodeUnverified:
    case PresentationKind::CodeNotAnalysed: return colors.kind_code;
    case PresentationKind::CodePreview: return colors.kind_preview;
    case PresentationKind::Filler: return colors.text_muted;
    case PresentationKind::Data: return colors.kind_data;
    case PresentationKind::Bss: return colors.text_muted;
    case PresentationKind::Gap: return colors.kind_gap;
    case PresentationKind::Conflict: return colors.kind_conflict;
    case PresentationKind::Metadata: return colors.kind_metadata;
    }
    return colors.text;
}

bool tinted_background(PresentationKind kind)
{
    return kind == PresentationKind::CodePreview || kind == PresentationKind::Gap || kind == PresentationKind::Conflict;
}

QColor row_background(PresentationKind kind)
{
    const auto& colors = ui::colors();
    switch (kind) {
    case PresentationKind::CodePreview: return ui::over(colors.kind_preview_row, colors.base);
    case PresentationKind::Gap: return ui::over(colors.kind_gap_row, colors.base);
    case PresentationKind::Conflict: return ui::over(colors.kind_conflict_row, colors.base);
    default: return colors.base;
    }
}

QString row_labels(const ViewRow& row, bool raw, bool at_start = false)
{
    if (row.symbols.empty()) return at_start ? QString{} : row.labels;
    QStringList labels;
    for (const auto& id : row.symbols) {
        const auto found = std::ranges::find(row.anchors, id, &CatalogEntry::id);
        if (found == row.anchors.end()) {
            if (!at_start) return row.labels;
            continue;
        }
        if (!at_start || found->rva == row.start) labels.push_back(display_name(*found, raw));
    }
    return labels.join(QStringLiteral("; "));
}

struct GroupInfo {
    QString name, context, offset;
    bool heading = false, begin = false, end = false, continuation = false, tail = false, function = false;
};

// The function a row starts: a mapped function symbol at exactly its first byte.
const CatalogEntry* function_at_start(const ViewRow& row)
{
    for (const auto& id : row.symbols) {
        const auto found = std::ranges::find(row.anchors, id, &CatalogEntry::id);
        if (found != row.anchors.end() && found->function && found->rva == row.start) return &*found;
    }
    return nullptr;
}

bool same_owners(const ViewRow& left, const ViewRow& right)
{
    if (row_kind(left) == ListingRowKind::Overlap || row_kind(right) == ListingRowKind::Overlap) {
        if (row_kind(left) != row_kind(right)) return false;
    }
    if (left.owner_records.empty() || right.owner_records.empty()) {
        return left.owner_records.empty() && right.owner_records.empty()
            && left.owner_count == right.owner_count && left.owners == right.owners
            && presentation_kind(left) == presentation_kind(right) && left.backing == right.backing;
    }
    if (left.owner_records.size() != right.owner_records.size()) return false;
    return std::ranges::all_of(left.owner_records, [&](const auto& owner) {
        return std::ranges::find(right.owner_records, owner.id, &ViewOwner::id) != right.owner_records.end();
    });
}

std::optional<std::uint64_t> owner_end(const ViewOwner& owner)
{
    if (owner.size > std::numeric_limits<std::uint64_t>::max() - owner.start.value) return {};
    return owner.start.value + owner.size;
}

QString owner_label(const ViewOwner& owner, bool raw)
{
    if (raw && !owner.raw_name.isEmpty()) return owner.raw_name;
    if (!owner.name.isEmpty()) return owner.name;
    if (!owner.raw_name.isEmpty()) return readable_symbol_name(owner.raw_name);
    return QStringLiteral("Unnamed allocation");
}

GroupInfo group_info(const ListingModel& model, int position, bool raw)
{
    GroupInfo result;
    const auto* row = model.row(position);
    if (!row) return result;
    const auto* previous = model.row(position - 1);
    const auto* next = model.row(position + 1);
    const auto kind = row_kind(*row);
    const bool transition = !previous || !same_owners(*previous, *row);
    if (row->owner_records.empty()) {
        const auto shown = presentation_kind(*row);
        const bool unassigned = listing_row_is_unassigned(*row);
        const bool explained = kind == ListingRowKind::Gap && shown != PresentationKind::Gap;
        if (kind != ListingRowKind::Gap && kind != ListingRowKind::Overlap
            && shown != PresentationKind::CodePreview && !row->tentative) return result;
        result.begin = transition;
        result.heading = transition;
        result.end = next ? !same_owners(*row, *next) : !model.next_address();
        result.tail = !next && model.next_address().has_value();
        if (kind == ListingRowKind::Overlap) {
            result.name = QStringLiteral("Overlapping allocations");
            result.context = QStringLiteral("Ownership needs review");
        } else if (shown == PresentationKind::CodePreview) {
            result.name = QStringLiteral("Code preview (unassigned)");
            result.context = QStringLiteral("Decoded on request; no allocation owns these bytes");
        } else if (explained) {
            const auto gap = explained_gap(row->text);
            result.name = gap.name;
            result.context = gap.context;
        } else if (!unassigned) {
            result.name = QStringLiteral("Assigned image range");
            result.context = QStringLiteral("Ownership details unavailable");
        } else {
            result.name = kind == ListingRowKind::Gap ? QStringLiteral("No module owns these bytes")
                                                       : QStringLiteral("Original bytes");
            if (kind != ListingRowKind::Gap) result.context = QStringLiteral("Raw bytes; no decoded instruction");
        }
        return result;
    }
    QStringList names, contexts;
    for (const auto& owner : row->owner_records) {
        result.begin |= owner.start == row->start;
        const auto end = owner_end(owner);
        result.end |= end && *end == row->end;
        names.push_back(owner_label(owner, raw));
        QStringList context;
        if (!owner.module.isEmpty()) context.push_back(owner.module);
        if (!owner.section.isEmpty()) context.push_back(owner.section);
        context.push_back(QStringLiteral("0x%1 bytes").arg(owner.size, 0, 16));
        contexts.push_back(context.join(QStringLiteral(" / ")));
        result.tail |= !next && (!end || *end > row->end);
    }
    result.heading = result.begin || transition;
    result.continuation = result.heading && !result.begin;
    result.end |= next && !same_owners(*row, *next);
    // Contributions can hold many functions, and a function start is what a reader looks for.
    const auto* function = kind == ListingRowKind::Overlap ? nullptr : function_at_start(*row);
    result.function = function != nullptr;
    if (function && !result.heading) {
        result.heading = true;
        result.name = display_name(*function, raw);
        return result;
    }
    result.name = names.join(QStringLiteral(" | "));
    if (kind == ListingRowKind::Overlap) result.name.prepend(QStringLiteral("Conflict: "));
    result.context = contexts.join(QStringLiteral(" | "));
    if (result.continuation) result.context.prepend(QStringLiteral("continued / "));
    if (row->owner_count > row->owner_records.size()) {
        result.context += QStringLiteral(" / %1 claims (%2 shown)").arg(row->owner_count).arg(row->owner_records.size());
    }
    if (row->owner_records.size() == 1 && row->owner_count <= 1) {
        const auto& owner = row->owner_records.front();
        if (owner.kind != SectionKind::Code && row->start.value >= owner.start.value) {
            const auto offset = row->start.value - owner.start.value;
            result.offset = QStringLiteral("+0x%1").arg(offset, 2, 16, QLatin1Char('0'));
        }
    }
    return result;
}

// A row's details stop at what a tooltip can show: IDs and the long lists of what a row holds stay in the Inspector.
QString brief_details(const QString& details)
{
    constexpr qsizetype shown_lines = 8;
    static const QStringList hidden{QStringLiteral("Symbol ID: "), QStringLiteral("Allocation ID: "), QStringLiteral("Module ID: "),
        QStringLiteral("Relocation: "), QStringLiteral("Target ID: "), QStringLiteral("Annotations truncated: ")};
    QStringList kept;
    qsizetype rest = 0;
    for (const auto line : QStringTokenizer(details, u'\n')) {
        if (std::ranges::any_of(hidden, [&](const QString& prefix) { return line.startsWith(prefix); })) continue;
        if (kept.size() < shown_lines) kept.push_back(line.toString());
        else ++rest;
    }
    if (rest) kept.push_back(QStringLiteral("And %1 more lines. The Inspector has the details.").arg(rest));
    return kept.join(u'\n');
}

// A run of padding instructions reads as one row. Only the display folds them: the addresses stay exact.
void fold_padding(std::vector<ViewRow>& rows)
{
    std::vector<ViewRow> folded;
    folded.reserve(rows.size());
    for (auto& row : rows) {
        auto* last = folded.empty() ? nullptr : &folded.back();
        const bool plain = padding_instruction(row) && row.symbols.empty() && row.references.empty();
        const auto instruction = row.text;
        if (plain && last && last->end == row.start.value && last->owners == row.owners && last->symbols.empty() && last->references.empty()
            && (last->filler_rows ? last->text.startsWith(instruction + u' ') : padding_instruction(*last) && last->text == instruction)) {
            last->filler_rows = std::max<std::size_t>(last->filler_rows, 1) + 1;
            last->end = row.end;
            last->bytes += u' ' + row.bytes;
            last->text = QStringLiteral("%1 \u00d7 %2").arg(instruction).arg(last->filler_rows);
            continue;
        }
        folded.push_back(std::move(row));
    }
    rows = std::move(folded);
}

QString backing_label(ListingBacking backing)
{
    switch (backing) {
    case ListingBacking::FileBytes: return QStringLiteral("Original file bytes available");
    case ListingBacking::VirtualZeroFill: return QStringLiteral("Virtual zero-filled storage");
    case ListingBacking::Unbacked: return QStringLiteral("No original file bytes at this address");
    case ListingBacking::NoImage: return QStringLiteral("No executable is attached, so bytes are not shown.");
    }
    return QStringLiteral("Unknown backing");
}

} // namespace

int CatalogModel::rowCount(const QModelIndex& parent) const
{
    return parent.isValid() ? 0 : static_cast<int>(entries_.size());
}

int CatalogModel::columnCount(const QModelIndex& parent) const
{
    return parent.isValid() ? 0 : 5;
}

const CatalogEntry* CatalogModel::entry(int row) const
{
    return row >= 0 && static_cast<std::size_t>(row) < entries_.size() ? &entries_[static_cast<std::size_t>(row)] : nullptr;
}

QVariant CatalogModel::data(const QModelIndex& index, int role) const
{
    const auto* value = entry(index.row());
    if (!index.isValid() || index.column() < 0 || index.column() >= columnCount() || !value) return {};
    if (role == Qt::UserRole) return text(value->id);
    if (index.column() == catalog_match_column) {
        const auto found = scores_ ? scores_->constFind(text(value->id)) : MatchScores::const_iterator{};
        if (!scores_ || found == scores_->cend()) {
            if (role == Qt::ToolTipRole) return scores_ ? QStringLiteral("Not in the last match report") : QStringLiteral("No match scores yet");
            return {};
        }
        if (role == Qt::ToolTipRole)
            return state_label(found->state) + (found->unproven.isEmpty() ? QString{} : "\n" + found->unproven)
                   + (!stale_        ? QString{}
                      : other_build_ ? QStringLiteral("; scores out of date: made by another build of diffzilla")
                                     : QStringLiteral("; scores out of date: computed before the latest mapping change"));
        if (role == Qt::ForegroundRole && stale_) return QBrush(ui::colors().text_muted.color());
        if (role == Qt::TextAlignmentRole) return QVariant(Qt::AlignRight | Qt::AlignVCenter);
        if (role != Qt::DisplayRole) return {};
        if (!found->strict || !std::isfinite(*found->strict)) return QStringLiteral("-");
        return text(diff::format_percent(std::clamp(*found->strict, 0.0, 100.0))) + QLatin1Char('%');
    }
    if (role == Qt::ToolTipRole)
        return index.column() == 1 && !value->rva ? QString("No address in the original (external).")
                                                : entry_tooltip(*value);
    if (role != Qt::DisplayRole) return {};
    switch (index.column()) {
    case 0: return display_name(*value, raw_names_);
    case 1: return value->rva ? address_text(std::uint64_t{base_} + value->rva->value) : QStringLiteral("—");
    case 2: return !value->note.isEmpty() ? value->note
        : value->kind == "symbol" ? (value->function ? QString("Function") : QString("Data")) : value->kind;
    case 3: return value->owner;
    default: return {};
    }
}

QVariant CatalogModel::headerData(int section, Qt::Orientation orientation, int role) const
{
    if (orientation == Qt::Horizontal && role == Qt::ToolTipRole && section == 4)
        return QStringLiteral(
            "The strict score from View > Refresh match scores. Blank until a refresh; a dash means Defined, "
            "no score; hover the row for the cause; greyed out if the mapping has changed since.");
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole) return {};
    return QStringList{QStringLiteral("Name"), QStringLiteral("VA"), QStringLiteral("Kind"), QStringLiteral("Module"),
                       QStringLiteral("Match")}.value(section);
}

void CatalogModel::set_entries(std::vector<CatalogEntry> entries, std::uint32_t base)
{
    beginResetModel(); entries_ = std::move(entries); base_ = base; endResetModel();
}

void CatalogModel::append_entries(std::vector<CatalogEntry> entries)
{
    if (entries.empty()) return;
    beginInsertRows({}, rowCount(), rowCount() + static_cast<int>(entries.size()) - 1);
    entries_.insert(entries_.end(), std::make_move_iterator(entries.begin()), std::make_move_iterator(entries.end()));
    endInsertRows();
}

void CatalogModel::set_scores(std::shared_ptr<const MatchScores> scores, bool stale, bool other_build)
{
    if (scores_ == scores && stale_ == stale && other_build_ == other_build) return;
    scores_ = std::move(scores);
    stale_ = stale;
    other_build_ = other_build;
    if (!entries_.empty())
        emit dataChanged(index(0, catalog_match_column), index(rowCount() - 1, catalog_match_column));
}

void CatalogModel::set_raw_names(bool enabled)
{
    if (raw_names_ == enabled) return;
    raw_names_ = enabled;
    if (!entries_.empty()) emit dataChanged(index(0, 0), index(rowCount() - 1, 0), {Qt::DisplayRole});
}

int ListingModel::rowCount(const QModelIndex& parent) const
{
    return parent.isValid() ? 0 : static_cast<int>(page_.rows.size());
}

int ListingModel::columnCount(const QModelIndex& parent) const
{
    return parent.isValid() ? 0 : 8;
}

const ViewRow* ListingModel::row(int index) const
{
    return index >= 0 && static_cast<std::size_t>(index) < page_.rows.size() ? &page_.rows[static_cast<std::size_t>(index)] : nullptr;
}

QVariant ListingModel::data(const QModelIndex& index, int role) const
{
    const auto* value = row(index.row());
    if (!index.isValid() || index.column() < 0 || index.column() >= columnCount() || !value) return {};
    const auto shown = presentation_kind(*value);
    const bool active = !module_id_.empty() && std::ranges::find(value->module_ids, module_id_) != value->module_ids.end();
    if (role == Qt::UserRole) return value->start.value;
    if (role >= listing_heading_role && role <= listing_group_function_role) {
        const auto group = group_info(*this, index.row(), raw_names_);
        switch (role) {
        case listing_heading_role: return group.heading ? group.name + QStringLiteral(" / ") + group.context : QString{};
        case listing_group_begin_role: return group.begin;
        case listing_group_end_role: return group.end;
        case listing_group_continuation_role: return group.continuation;
        case listing_group_tail_role: return group.tail;
        case listing_group_function_role: return group.function;
        case listing_offset_role: return group.offset;
        case listing_heading_name_role: return group.heading ? group.name : QString{};
        case listing_heading_context_role: return group.heading ? group.context : QString{};
        default: return {};
        }
    }
    if (role == Qt::AccessibleTextRole && index.column() == 2) return kind_description(*value);
    if (role == Qt::AccessibleDescriptionRole) {
        const auto group = group_info(*this, index.row(), raw_names_);
        QStringList details{kind_description(*value), backing_label(value->backing)};
        if (!group.name.isEmpty()) details.push_back(group.name + QStringLiteral(" / ") + group.context);
        if (!value->kind_notes.isEmpty()) details.push_back(value->kind_notes);
        if (!value->details.isEmpty()) details.push_back(value->details);
        return details.join(u'\n');
    }
    if (role == Qt::ToolTipRole) {
        const auto brief = brief_details(value->details);
        if (index.column() == 7 && !value->bytes.isEmpty()) return QStringLiteral("Bytes: ") + value->bytes + u'\n' + brief;
        if (index.column() == 3 || index.column() == 4) {
            const auto group = group_info(*this, index.row(), raw_names_);
            if (group.heading) return (listing_row_is_unassigned(*value) ? QStringLiteral("Listing group: ") : QStringLiteral("Allocation: "))
                + group.name + u'\n' + group.context + u'\n' + brief;
            if (index.column() == 4)
                return raw_names_ ? value->raw_references_summary : value->references_summary;
        }
        if (index.column() == 2) {
            QStringList details{kind_description(*value), backing_label(value->backing)};
            if (!value->kind_notes.isEmpty()) details.push_back(value->kind_notes);
            if (!brief.isEmpty()) details.push_back(brief);
            return details.join(u'\n');
        }
        if (index.column() == 5 && !value->symbols.empty()) {
            QStringList details;
            for (const auto& anchor : value->anchors) {
                if (std::ranges::find(value->symbols, anchor.id) != value->symbols.end()) details.push_back(entry_tooltip(anchor));
            }
            if (!details.isEmpty()) return details.join(QStringLiteral("\n\n"));
        }
        if (index.column() == 6 && active) return QStringLiteral("Selected module: ") + text(module_id_) + u'\n' + brief;
        return brief;
    }
    if (role == Qt::ForegroundRole && index.column() == 2) return QBrush(kind_color(shown));
    if (role == Qt::ForegroundRole && shown == PresentationKind::Filler) return QBrush(ui::colors().text_muted.color());
    if (role == Qt::BackgroundRole && tinted_background(shown)) {
        return QBrush(row_background(shown));
    }
    if (role == Qt::FontRole && index.column() == 6 && active) {
        return ui::bold_font(qobject_cast<QWidget*>(parent()) ? qobject_cast<QWidget*>(parent())->font() : QApplication::font());
    }
    if (role == listing_field_role && index.column() == 7) {
        QVariantList fields;
        for (std::size_t i = 0; i < value->fields.size(); ++i) {
            const auto state = i < value->field_states.size() ? value->field_states[i] : ReferenceState::Accepted;
            fields.push_back(QVariantList{value->fields[i].first, value->fields[i].second,
                                          static_cast<int>(state)});
        }
        return fields;
    }
    if (role != Qt::DisplayRole && role != Qt::AccessibleTextRole) return {};
    switch (index.column()) {
    case 0: return address_text(std::uint64_t{base_} + value->start.value);
    case 1: return address_text(value->start.value);
    case 2: return kind_label(*value);
    case 3: return shown == PresentationKind::Gap ? row_labels(*value, raw_names_, true)
        : value->backing == ListingBacking::NoImage && !value->owner_records.empty()
            ? QString("(no bytes: no executable attached)")
        : value->preview.isEmpty() ? value->text : value->preview;
    case 4: return raw_names_ ? value->raw_references_summary : value->references_summary;
    case 5: return row_labels(*value, raw_names_);
    case 6: return value->ownership;
    case 7: return value->bytes;
    default: return {};
    }
}

QVariant ListingModel::headerData(int section, Qt::Orientation orientation, int role) const
{
    if (orientation == Qt::Horizontal && role == Qt::ToolTipRole)
        return QStringList{"Virtual address based on where the original is loaded.",
                           "Offset from the original's load address.", "Describes how the original uses these bytes.",
                           "Decoded instructions or data at this address.", "Shows where a relocation points.",
                           "Symbols mapped to addresses on this row.", "The module that owns these bytes.",
                           "Underlined bytes are relocation fields."}.value(section);
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole) return {};
    return QStringList{QStringLiteral("VA"), QStringLiteral("RVA"), QStringLiteral("Kind"),
        QStringLiteral("Instruction / data"), QStringLiteral("Relocation"), QStringLiteral("Symbols"),
        QStringLiteral("Module"), QStringLiteral("Bytes")}.value(section);
}

void ListingModel::set_page(ViewPage page, std::uint32_t base, const QString& module_id)
{
    const auto problem = chunk_error(page, true);
    if (!problem.isEmpty()) throw std::invalid_argument(utf8(problem));
    fold_padding(page.rows);
    auto selected_module = utf8(module_id);
    beginResetModel();
    page_ = std::move(page); base_ = base; module_id_.swap(selected_module);
    endResetModel();
}

int ListingModel::row_for_address(Rva address) const noexcept
{
    return locate_row(page_.rows, address);
}

std::optional<Rva> ListingModel::first_address() const noexcept
{
    return page_.rows.empty() ? std::nullopt : std::optional<Rva>{page_.rows.front().start};
}

std::optional<std::uint64_t> ListingModel::end_address() const noexcept
{
    return page_.rows.empty() ? std::nullopt : std::optional<std::uint64_t>{page_.rows.back().end};
}

ListingMergeResult ListingModel::append_page(ViewPage page, std::span<const Rva> preserve, ListingTrim trim)
{
    return merge_page(std::move(page), false, preserve, trim);
}

ListingMergeResult ListingModel::prepend_page(ViewPage page, std::span<const Rva> preserve, ListingTrim trim)
{
    return merge_page(std::move(page), true, preserve, trim);
}

ListingMergeResult ListingModel::merge_page(ViewPage page, bool before, std::span<const Rva> preserve, ListingTrim trim)
{
    static_assert(std::is_nothrow_move_constructible_v<ViewRow> && std::is_nothrow_move_assignable_v<ViewRow>);
    ListingMergeResult result;
    result.problem = chunk_error(page, false);
    if (!result.problem.isEmpty()) return result;
    if (page.rows.empty()) { result.problem = QString::fromStdString(internal_error("Listing chunk is empty")); return result; }
    fold_padding(page.rows);
    if (page_.pending) { result.problem = QStringLiteral("The direct address request is still pending"); return result; }
    if (trim != ListingTrim::Front && trim != ListingTrim::Back) {
        result.problem = QStringLiteral("Unknown listing trim direction"); return result;
    }
    const int old_count = rowCount(), incoming_count = static_cast<int>(page.rows.size());
    if (old_count != 0 && (before ? page.rows.back().end != page_.rows.front().start.value
                                 : page_.rows.back().end != page.rows.front().start.value)) {
        result.problem = QString::fromStdString(internal_error("Listing chunk is not adjacent to the current address window")); return result;
    }
    const int total = old_count + incoming_count, excess = std::max(0, total - max_rows);
    int first_protected = total, last_protected = -1;
    for (const auto address : preserve) {
        auto row_index = locate_row(page_.rows, address);
        if (row_index >= 0) row_index += before ? incoming_count : 0;
        else {
            row_index = locate_row(page.rows, address);
            if (row_index >= 0) row_index += before ? 0 : old_count;
        }
        if (row_index >= 0) {
            first_protected = std::min(first_protected, row_index);
            last_protected = std::max(last_protected, row_index);
        }
    }
    int front = 0, back = 0;
    if (trim == ListingTrim::Front) {
        front = std::min(excess, first_protected); back = excess - front;
    } else {
        back = std::min(excess, total - last_protected - 1); front = excess - back;
    }
    if (front > first_protected || back > total - last_protected - 1) {
        result.problem = QStringLiteral("The visible or selected rows leave no room for the next chunk"); return result;
    }
    const int incoming_trim = before ? front : back;
    if (incoming_trim >= incoming_count) {
        result.problem = QStringLiteral("The entire incoming chunk would be discarded to protect these rows"); return result;
    }
    const int existing_trim = before ? back : front;
    const int inserted = incoming_count - incoming_trim;
    if (before) page.rows.erase(page.rows.begin(), page.rows.begin() + incoming_trim);
    else page.rows.resize(static_cast<std::size_t>(inserted));
    page_.rows.reserve(static_cast<std::size_t>(old_count - existing_trim + inserted));

    if (existing_trim != 0) {
        if (before) {
            beginRemoveRows({}, old_count - existing_trim, old_count - 1);
            page_.rows.erase(page_.rows.end() - existing_trim, page_.rows.end());
            result.removed_back = existing_trim;
        } else {
            beginRemoveRows({}, 0, existing_trim - 1);
            page_.rows.erase(page_.rows.begin(), page_.rows.begin() + existing_trim);
            result.removed_front = existing_trim;
        }
        endRemoveRows();
    }
    const int position = before ? 0 : rowCount();
    beginInsertRows({}, position, position + inserted - 1);
    page_.rows.insert(page_.rows.begin() + position,
        std::make_move_iterator(page.rows.begin()), std::make_move_iterator(page.rows.end()));
    if (old_count == 0) {
        page_.requested = page.requested; page_.previous = page.previous; page_.next = page.next;
    } else if (before) {
        page_.previous = page.previous;
    } else {
        page_.next = page.next;
    }
    if (front != 0) page_.previous = preceding_address(page_.rows.front().start);
    if (back != 0) page_.next = following_address(page_.rows.back().end);
    page_.pending = false;
    endInsertRows();
    emit dataChanged(index(0, 0), index(rowCount() - 1, 7),
        {Qt::SizeHintRole, listing_heading_role, listing_group_begin_role, listing_group_end_role,
         listing_group_continuation_role, listing_group_tail_role, listing_heading_name_role, listing_heading_context_role});
    result.accepted = true; result.inserted = inserted;
    return result;
}

void ListingModel::set_raw_names(bool enabled)
{
    if (raw_names_ == enabled) return;
    raw_names_ = enabled;
    if (!page_.rows.empty()) emit dataChanged(index(0, 0), index(rowCount() - 1, 7),
        {Qt::DisplayRole, Qt::ToolTipRole, listing_heading_role, listing_heading_name_role});
}

int listing_heading_height(const QModelIndex& index, const QFontMetrics& metrics)
{
    return index.data(listing_heading_role).toString().isEmpty() ? 0 : metrics.height() + 6;
}

QRect listing_body_rect(const QModelIndex& index, const QRect& row_rect, const QFontMetrics& metrics)
{
    const int heading = std::min(row_rect.height(), listing_heading_height(index, metrics));
    return row_rect.adjusted(0, heading, 0, 0);
}

namespace {
int listing_body_height(const QFontMetrics& metrics) { return std::max(ui::result_row_height, metrics.height() + ui::row_text_padding); }
} // namespace

int listing_row_height(const ListingModel& model, int row, const QFontMetrics& metrics)
{
    return listing_body_height(metrics) + listing_heading_height(model.index(row, 0), metrics);
}

void update_listing_row_geometry(QTableView* view)
{
    if (!view) return;
    const auto* model = dynamic_cast<const ListingModel*>(view->model());
    if (!model) return;
    for (int row = 0; row < model->rowCount(); ++row) {
        const int height = listing_row_height(*model, row, view->fontMetrics());
        if (view->rowHeight(row) != height) view->setRowHeight(row, height);
    }
}

namespace {

QStyleOptionViewItem body_option(const QStyleOptionViewItem& item, const QModelIndex& index)
{
    auto body = item;
    // Keyboard focus belongs to the current row, not one address/byte cell.
    body.state &= ~(QStyle::State_HasFocus | QStyle::State_MouseOver);
    body.rect = listing_body_rect(index, item.rect, item.fontMetrics);
    if (index.column() == 0) body.rect.adjust(3, 0, 0, 0);
    return body;
}

QTextLine layout_line(QTextLayout& layout, const QRect& rect)
{
    QTextOption options;
    options.setWrapMode(QTextOption::NoWrap);
    layout.setTextOption(options);
    layout.beginLayout();
    auto line = layout.createLine();
    if (line.isValid()) line.setLineWidth(std::max(0, rect.width()));
    layout.endLayout();
    return line;
}

QPointF text_origin(const QTextLayout& layout, const QRect& rect)
{
    return {qreal(rect.left()), rect.top() + (rect.height() - layout.boundingRect().height()) / 2};
}

// The view paints the style's per-cell selection marks before any delegate runs, so each cell starts opaque.
void paint_row_background(QPainter* painter, const QStyleOptionViewItem& item, QStyleOptionViewItem& body)
{
    const auto& colors = ui::colors();
    painter->fillRect(item.rect, colors.base);
    if (!(item.state & QStyle::State_Selected)) return;
    const QRect row(item.rect.left(), body.rect.top(), item.rect.width(), body.rect.height());
    painter->fillRect(row, (item.state & QStyle::State_Active) ? colors.selection : colors.selection_inactive);
    body.backgroundBrush = Qt::NoBrush;
}

void paint_group(QPainter* painter, const QStyleOptionViewItem& item, const QModelIndex& index)
{
    const auto* model = dynamic_cast<const ListingModel*>(index.model());
    const auto* row = model ? model->row(index.row()) : nullptr;
    if (!row) return;
    const auto kind = presentation_kind(*row);
    const bool selected = item.state & QStyle::State_Selected;
    const auto& colors = ui::colors();
    const QColor kind_mark = selected ? colors.text.color() : kind_color(kind);
    // The bracket runs the height of the listing, so it stays well below text strength.
    const QColor accent = selected ? kind_mark : ui::mix(colors.base, kind_mark, 0.55);
    const QColor band_background = !selected ? colors.panel.color()
        : (item.state & QStyle::State_Active) ? colors.selection.color() : colors.selection_inactive.color();
    const QColor band_foreground = colors.text;
    const bool begin = index.data(listing_group_begin_role).toBool();
    const bool end = index.data(listing_group_end_role).toBool();
    const bool continuation = index.data(listing_group_continuation_role).toBool();
    const bool tail = index.data(listing_group_tail_role).toBool();
    const int heading = listing_heading_height(index, item.fontMetrics);
    const auto body = listing_body_rect(index, item.rect, item.fontMetrics);
    painter->save(); painter->setClipRect(item.rect);
    if (heading) {
        const QRect band(item.rect.left(), item.rect.top(), item.rect.width(), heading);
        painter->fillRect(band, band_background);
        QPen border(accent); border.setStyle(continuation ? Qt::DashLine : Qt::SolidLine);
        painter->setPen(border); painter->drawLine(band.topLeft(), band.topRight());
        QString caption;
        if (index.column() == 0) caption = kind == PresentationKind::Conflict ? QStringLiteral("Conflict")
            : kind == PresentationKind::CodePreview ? QStringLiteral("Preview")
            : kind == PresentationKind::Gap ? QStringLiteral("Gap")
            : index.data(listing_group_function_role).toBool() ? QStringLiteral("Function")
            : continuation ? QStringLiteral("Continued") : kind_label(*row);
        else if (index.column() == 3 || index.column() == 4) {
            caption = index.data(listing_heading_name_role).toString();
            const auto context = index.data(listing_heading_context_role).toString().remove(QStringLiteral("continued / "));
            if (!context.isEmpty() && !caption.contains(context))
                caption += caption.isEmpty() ? context : QString(" · ") + context;
        }
        const bool instruction_heading = index.column() == 3 || index.column() == 4;
        const auto font = instruction_heading ? ui::bold_font(item.font) : item.font;
        painter->setFont(font); painter->setPen(band_foreground);
        auto rect = band.adjusted(ui::cell_padding_left, 1, -ui::cell_padding_right, -1);
        if (instruction_heading)
            if (const auto* view = qobject_cast<const QTableView*>(item.widget)) {
                if (!view->isColumnHidden(3))
                    rect.setLeft(view->columnViewportPosition(3) + ui::cell_padding_left);
                if (!view->isColumnHidden(4))
                    rect.setRight(view->columnViewportPosition(4) + view->columnWidth(4) - ui::cell_padding_right);
                // A heading wider than the visible listing ends in an ellipsis there; its tooltip has the full text.
                rect.setRight(std::min(rect.right(), view->viewport()->width() - ui::cell_padding_right));
            }
        painter->drawText(rect, Qt::AlignVCenter | Qt::AlignLeft,
            QFontMetrics(font).elidedText(caption, Qt::ElideRight, std::max(0, rect.width())));
    }
    if (end) {
        painter->setPen(ui::mix(colors.base, kind_mark, selected ? 0.7 : 0.45));
        painter->drawLine(item.rect.bottomLeft(), item.rect.bottomRight());
    }
    if (index.column() == 0 && (!row->owner_records.empty() || tinted_background(kind))) {
        const int x = item.rect.left() + 3;
        painter->setPen(QPen(accent, 2));
        painter->drawLine(x, body.top(), x, item.rect.bottom() - 1);
        if (begin) painter->drawLine(x, body.top(), x + 4, body.top());
        if (end) painter->drawLine(x, item.rect.bottom() - 1, x + 4, item.rect.bottom() - 1);
        if (continuation) {
            painter->drawLine(x - 3, body.top() + 4, x, body.top() + 1);
            painter->drawLine(x, body.top() + 1, x + 3, body.top() + 4);
        }
        if (tail) {
            painter->drawLine(x - 3, item.rect.bottom() - 5, x, item.rect.bottom() - 2);
            painter->drawLine(x, item.rect.bottom() - 2, x + 3, item.rect.bottom() - 5);
        }
    }
    painter->restore();
}

void paint_row_focus(QPainter* painter, const QStyleOptionViewItem& item, const QModelIndex& index)
{
    const auto* view = qobject_cast<const QTableView*>(item.widget);
    if (!view || !view->hasFocus() || view->model() != index.model()) return;
    const auto current = view->currentIndex();
    if (!current.isValid() || current.row() != index.row() || current.parent() != index.parent()) return;
    const auto* header = view->horizontalHeader();
    int left = -1, right = -1;
    int left_edge = std::numeric_limits<int>::max(), right_edge = std::numeric_limits<int>::min();
    for (int visual = 0; visual < header->count(); ++visual) {
        const int logical = header->logicalIndex(visual);
        if (view->isColumnHidden(logical)) continue;
        // Header visual order reverses in RTL; use physical viewport edges.
        const int position = header->sectionViewportPosition(logical);
        if (position < left_edge) { left_edge = position; left = logical; }
        const int end = position + header->sectionSize(logical);
        if (end > right_edge) { right_edge = end; right = logical; }
    }
    const auto rect = listing_body_rect(index, item.rect, item.fontMetrics).adjusted(0, 1, 0, -1);
    if (rect.isEmpty()) return;
    auto color = ui::colors().focus.color();
    color.setAlphaF(0.55F);
    painter->save(); painter->setClipRect(item.rect);
    painter->setPen(QPen(color, 1));
    painter->drawLine(rect.topLeft(), rect.topRight());
    painter->drawLine(rect.bottomLeft(), rect.bottomRight());
    if (index.column() == left) painter->drawLine(rect.topLeft(), rect.bottomLeft());
    if (index.column() == right) painter->drawLine(rect.topRight(), rect.bottomRight());
    painter->restore();
}

QRect byte_text_rect(const QStyleOptionViewItem& body)
{
    const auto* style = body.widget ? body.widget->style() : QApplication::style();
    // The base rectangle leaves out the margin the style adds when it draws text itself.
    const int margin = style->pixelMetric(QStyle::PM_FocusFrameHMargin, &body, body.widget) + 1;
    return style->subElementRect(QStyle::SE_ItemViewItemText, &body, body.widget).adjusted(margin, 0, 0, 0);
}

struct ByteClip {
    bool elided = false;
    qreal visible_width = 0;
    QRectF marker;
};

ByteClip byte_clip(const QString& text, const QFont& font, const QTextLine& line, const QRect& rect)
{
    ByteClip result;
    if (!line.isValid()) return result;
    result.visible_width = line.naturalTextWidth();
    if (result.visible_width <= rect.width()) return result;
    result.elided = true;
    const qreal marker_width = QFontMetricsF(font).horizontalAdvance(QStringLiteral("\u2026"));
    result.marker = QRectF(rect.x() + rect.width() - marker_width, rect.y(), marker_width, rect.height());
    const qreal available = std::max(qreal{0}, rect.width() - marker_width - 4);
    result.visible_width = 0;
    for (qsizetype end = 2; end <= text.size(); end += 3) {
        const auto position = line.cursorToX(static_cast<int>(end));
        if (position > available) break;
        result.visible_width = position;
    }
    return result;
}

// What the words of an instruction are, so the listing can colour them. The text stays as the decoder wrote it.
QList<QTextLayout::FormatRange> instruction_formats(const QString& instruction, int start, const ViewRow& row, std::uint32_t base)
{
    static const QSet<QString> registers{"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "ax", "bx", "cx", "dx", "si", "di", "bp", "sp",
        "al", "ah", "bl", "bh", "cl", "ch", "dl", "dh", "cs", "ds", "es", "fs", "gs", "ss", "st0", "st1", "st2", "st3", "st4", "st5", "st6", "st7",
        "mm0", "mm1", "mm2", "mm3", "mm4", "mm5", "mm6", "mm7", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7"};
    static const QSet<QString> keywords{"byte", "word", "dword", "qword", "tword", "tbyte", "xmmword", "mmword", "ptr", "short", "near", "far", "offset"};
    const auto& colors = ui::colors();
    // The values the row's reference fields encode, as an absolute address or relative to the next instruction.
    std::vector<std::pair<qulonglong, ReferenceState>> referred;
    for (std::size_t n = 0; n < row.fields.size(); ++n) {
        const auto [offset, size] = row.fields[n];
        if (size != 4) continue;
        const auto bytes = QStringView(row.bytes).mid(offset * 3, 11);
        bool ok = bytes.size() == 11;
        std::uint32_t value = 0;
        for (unsigned at = 0; ok && at < 4; ++at) value |= bytes.mid(at * 3, 2).toUInt(&ok, 16) << (8 * at);
        if (!ok) continue;
        const auto state = n < row.field_states.size() ? row.field_states[n] : ReferenceState::Accepted;
        referred.emplace_back(value, state);
        referred.emplace_back(static_cast<std::uint32_t>(row.end + base + value), state);
    }
    QList<QTextLayout::FormatRange> formats;
    const auto add = [&](qsizetype from, qsizetype length, const QColor& color) {
        QTextLayout::FormatRange range;
        range.start = start + static_cast<int>(from); range.length = static_cast<int>(length);
        range.format.setForeground(color);
        formats.push_back(range);
    };
    bool mnemonic = true;
    for (qsizetype at = 0; at < instruction.size();) {
        const auto first = instruction[at];
        if (!first.isLetterOrNumber() && first != u'_' && first != u'?' && first != u'$' && first != u'@' && first != u'.') {
            mnemonic = mnemonic && first != u' ';
            ++at;
            continue;
        }
        auto end = at + 1;
        while (end < instruction.size() && (instruction[end].isLetterOrNumber() || instruction[end] == u'_' || instruction[end] == u'?'
            || instruction[end] == u'$' || instruction[end] == u'@' || instruction[end] == u'.')) ++end;
        const auto word = instruction.mid(at, end - at);
        if (mnemonic) {
            // Prefixes belong to the mnemonic, which keeps the text colour.
            mnemonic = word == QLatin1String("rep") || word == QLatin1String("repne") || word == QLatin1String("repe") || word == QLatin1String("lock");
        } else if (registers.contains(word)) add(at, end - at, colors.syntax_register);
        else if (keywords.contains(word)) add(at, end - at, colors.syntax_keyword);
        else if (first.isDigit()) {
            bool ok = false;
            const auto value = word.toULongLong(&ok, 0);
            const auto found = ok ? std::ranges::find(referred, value, [](const auto& entry) { return entry.first; }) : referred.end();
            if (found == referred.end()) add(at, end - at, colors.syntax_number);
            else {
                // The same mark as the bytes column, so the eye can go between the two.
                QTextLayout::FormatRange range;
                range.start = start + static_cast<int>(at); range.length = static_cast<int>(end - at);
                range.format.setBackground(colors.field_b_fill.color());
                range.format.setForeground(colors.field_b_text.color());
                range.format.setUnderlineStyle(found->second == ReferenceState::Unresolved ? QTextCharFormat::DashUnderline : QTextCharFormat::SingleUnderline);
                range.format.setFontStrikeOut(found->second == ReferenceState::Rejected);
                formats.push_back(range);
            }
        } else add(at, end - at, colors.syntax_symbol);
        at = end;
    }
    return formats;
}

} // namespace

void ListingRowDelegate::paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const
{
    QStyleOptionViewItem item(option); initStyleOption(&item, index);
    auto body = body_option(item, index);
    const auto* style = option.widget ? option.widget->style() : QApplication::style();
    const auto offset = index.column() == 3 ? index.data(listing_offset_role).toString() : QString{};
    const auto* model = index.column() == 3 ? dynamic_cast<const ListingModel*>(index.model()) : nullptr;
    const auto* row = model ? model->row(index.row()) : nullptr;
    const bool instruction = row && row_kind(*row) == ListingRowKind::Instruction && !row->filler_rows && !padding_instruction(*row);
    paint_row_background(painter, item, body);
    if (offset.isEmpty() && !instruction) {
        if (index.column() == 4)
            body.text = body.fontMetrics.elidedText(body.text, Qt::ElideRight,
                                                   std::max(0, byte_text_rect(body).width()));
        style->drawControl(QStyle::CE_ItemViewItem, &body, painter, option.widget);
    }
    else {
        const auto text_rect = byte_text_rect(body);
        const auto lead = offset.isEmpty() ? QString{} : offset + QStringLiteral("  ");
        const auto value = lead + body.text;
        auto formats = instruction ? instruction_formats(body.text, static_cast<int>(lead.size()), *row, model->image_base()) : QList<QTextLayout::FormatRange>{};
        body.text.clear(); style->drawControl(QStyle::CE_ItemViewItem, &body, painter, option.widget);
        QTextLayout layout(value, item.font);
        if (!offset.isEmpty()) {
            QTextLayout::FormatRange prefix;
            prefix.start = 0; prefix.length = static_cast<int>(offset.size());
            prefix.format.setForeground(ui::colors().text_muted.color());
            formats.push_back(prefix);
        }
        layout.setFormats(formats);
        const auto line = layout_line(layout, text_rect);
        const auto origin = text_origin(layout, text_rect);
        const auto marker = QFontMetricsF(item.font).horizontalAdvance(QStringLiteral("\u2026"));
        const bool cut = line.isValid() && line.naturalTextWidth() > text_rect.width();
        painter->save(); painter->setClipRect(body.rect);
        painter->setPen(ui::colors().text);
        painter->save();
        if (cut) painter->setClipRect(QRectF(origin.x(), body.rect.top(), std::max(qreal{0}, text_rect.width() - marker), body.rect.height()), Qt::IntersectClip);
        layout.draw(painter, origin);
        painter->restore();
        if (cut) {
            painter->setFont(item.font);
            painter->drawText(QRectF(text_rect.right() + 1 - marker, text_rect.y(), marker, text_rect.height()), Qt::AlignLeft | Qt::AlignVCenter, QStringLiteral("\u2026"));
        }
        painter->restore();
    }
    paint_group(painter, item, index);
    paint_row_focus(painter, item, index);
}

QSize ListingRowDelegate::sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const
{
    auto size = QStyledItemDelegate::sizeHint(option, index);
    size.setHeight(listing_body_height(option.fontMetrics) + listing_heading_height(index, option.fontMetrics));
    return size;
}

void BytesDelegate::paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const
{
    QStyleOptionViewItem item(option); initStyleOption(&item, index);
    auto body = body_option(item, index);
    const auto text_rect = byte_text_rect(body);
    const auto* style = option.widget ? option.widget->style() : QApplication::style();
    const QString value = body.text; body.text.clear();
    paint_row_background(painter, item, body);
    style->drawControl(QStyle::CE_ItemViewItem, &body, painter, option.widget);
    QTextLayout layout(value, item.font);
    QList<QTextLayout::FormatRange> formats;
    const auto& colors = ui::colors();
    unsigned field_index = 0;
    for (const auto& entry : index.data(listing_field_role).toList()) {
        const auto pair = entry.toList();
        if (pair.size() < 2) continue;
        bool start_valid = false, count_valid = false;
        const auto start = pair[0].toULongLong(&start_valid), count = pair[1].toULongLong(&count_valid);
        const auto visible_bytes = static_cast<qulonglong>((value.size() + 1) / 3);
        if (!start_valid || !count_valid || count == 0 || start >= visible_bytes) continue;
        const auto bounded_count = std::min(count, visible_bytes - start);
        const auto state = pair.size() > 2 ? static_cast<ReferenceState>(pair[2].toInt())
                                           : ReferenceState::Accepted;
        // Colors separate adjacent fields; the line style says what a field is.
        const bool teal = (field_index++ % 2) != 0;
        QTextLayout::FormatRange range;
        range.start = static_cast<int>(start * 3); range.length = static_cast<int>(bounded_count * 3 - 1);
        range.format.setBackground((teal ? colors.field_a_fill : colors.field_b_fill).color());
        range.format.setForeground((teal ? colors.field_a_text : colors.field_b_text).color());
        range.format.setUnderlineStyle(state == ReferenceState::Unresolved ? QTextCharFormat::DashUnderline
                                                                           : QTextCharFormat::SingleUnderline);
        range.format.setFontStrikeOut(state == ReferenceState::Rejected);
        formats.push_back(range);
    }
    layout.setFormats(formats);
    const auto line = layout_line(layout, text_rect);
    const auto clip = byte_clip(value, item.font, line, text_rect);
    const auto origin = text_origin(layout, text_rect);
    painter->save(); painter->setClipRect(body.rect);
    painter->setPen(colors.text);
    painter->save();
    if (clip.elided) painter->setClipRect(QRectF(origin.x(), body.rect.top(), clip.visible_width, body.rect.height()), Qt::IntersectClip);
    layout.draw(painter, origin); painter->restore();
    if (clip.elided) {
        painter->setFont(item.font);
        painter->drawText(clip.marker, Qt::AlignLeft | Qt::AlignVCenter, QStringLiteral("\u2026"));
    }
    painter->restore();
    paint_group(painter, item, index);
    paint_row_focus(painter, item, index);
}

std::optional<unsigned> BytesDelegate::byte_offset_at(const QTableView* view, const QModelIndex& index, const QPoint& point) const
{
    if (!view || !index.isValid() || index.column() != 7 || index.model() != view->model() || view->isColumnHidden(7)) return {};
    QStyleOptionViewItem item; item.initFrom(view); item.widget = view; item.rect = view->visualRect(index);
    item.font = view->font(); item.fontMetrics = QFontMetrics(item.font);
    initStyleOption(&item, index);
    const auto body = body_option(item, index);
    if (!body.rect.contains(point)) return {};
    const auto rect = byte_text_rect(body);
    QTextLayout layout(item.text, item.font);
    const auto line = layout_line(layout, rect);
    if (!line.isValid()) return {};
    const auto origin = text_origin(layout, rect);
    const auto clip = byte_clip(item.text, item.font, line, rect);
    const qreal x = point.x() - origin.x(), y = point.y() - origin.y();
    if (x < 0 || x >= clip.visible_width || y < 0 || y >= layout.boundingRect().height()) return {};
    const int cursor = line.xToCursor(x, QTextLine::CursorOnCharacter);
    if (cursor < 0 || cursor >= item.text.size() || cursor % 3 == 2) return {};
    const int byte_start = cursor - cursor % 3;
    if (byte_start + 1 >= item.text.size()) return {};
    const auto hexadecimal = [](QChar value) {
        return (value >= u'0' && value <= u'9') || (value >= u'a' && value <= u'f') || (value >= u'A' && value <= u'F');
    };
    if (!hexadecimal(item.text[byte_start]) || !hexadecimal(item.text[byte_start + 1])) return {};
    return static_cast<unsigned>(byte_start / 3);
}

std::optional<unsigned> listing_byte_offset_at(QTableView* view, const QModelIndex& index, const QPoint& viewport_point)
{
    if (!view) return {};
    const auto* delegate = dynamic_cast<const BytesDelegate*>(view->itemDelegateForIndex(index));
    return delegate ? delegate->byte_offset_at(view, index, viewport_point) : std::nullopt;
}

void configure_listing_view(QTableView* view)
{
    if (!view) return;
    view->setSelectionBehavior(QAbstractItemView::SelectRows);
    view->setSelectionMode(QAbstractItemView::ExtendedSelection);
    view->setEditTriggers(QAbstractItemView::NoEditTriggers);
    view->setAlternatingRowColors(false);
    view->setWordWrap(false);
    view->setShowGrid(false);
    view->verticalHeader()->hide();
    const int row_height = listing_body_height(view->fontMetrics());
    view->verticalHeader()->setMinimumSectionSize(row_height);
    view->verticalHeader()->setDefaultSectionSize(row_height);
    view->horizontalHeader()->setFont(ui::ui_font());
    view->horizontalHeader()->setStretchLastSection(true);
    view->horizontalHeader()->setMinimumSectionSize(40);
    view->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    view->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Interactive);
    const auto metrics = view->fontMetrics();
    const auto width = [&](const QString& sample, int margin = 16) { return metrics.horizontalAdvance(sample) + margin; };
    int kind_width = width(QStringLiteral("Kind"));
    for (const auto kind : {PresentationKind::Code, PresentationKind::CodePreview, PresentationKind::CodeUnverified, PresentationKind::CodeNotAnalysed, PresentationKind::Filler,
             PresentationKind::Data, PresentationKind::Bss, PresentationKind::Gap, PresentationKind::Conflict, PresentationKind::Metadata}) {
        kind_width = std::max(kind_width, width(kind_label(kind)));
    }
    const int widths[]{width(QStringLiteral("0x00400000"), 22), width(QStringLiteral("0x00000000")),
        kind_width, width(QStringLiteral("mov eax, dword ptr [eax+0x00000000]")),
        width(QStringLiteral("SomeContribution + 0x00000004")), width(QStringLiteral("SomeContribution")),
        width(QStringLiteral("SomeModule")), width(QStringLiteral("00 00 00 00 00 00 00 00"))};
    for (int column = 0; column < 8; ++column) view->setColumnWidth(column, widths[column]);
    view->horizontalHeader()->moveSection(view->horizontalHeader()->visualIndex(7), 1);
    view->setColumnHidden(7, false);
    view->setItemDelegate(new ListingRowDelegate(view));
    view->setItemDelegateForColumn(7, new BytesDelegate(view));
    if (auto* selection = view->selectionModel()) {
        QObject::connect(selection, &QItemSelectionModel::currentChanged, view,
            [view](const QModelIndex& current, const QModelIndex& previous) {
                // Ctrl+arrows can move the current cell without changing selection.
                // Qt then dirties only those cells, but our focus cue spans the row.
                for (const auto& index : {previous, current}) {
                    if (!index.isValid() || index.model() != view->model() || view->isRowHidden(index.row())) continue;
                    view->viewport()->update(QRect(0, view->rowViewportPosition(index.row()),
                        view->viewport()->width(), view->rowHeight(index.row())));
                }
            });
    }
    update_listing_row_geometry(view);
}

QString listing_legend()
{
    QStringList entries;
    for (const auto kind : {PresentationKind::Code, PresentationKind::Data, PresentationKind::Bss,
             PresentationKind::Gap, PresentationKind::Conflict, PresentationKind::Metadata, PresentationKind::CodeUnverified, PresentationKind::CodeNotAnalysed,
             PresentationKind::Filler, PresentationKind::CodePreview}) {
        const auto label = kind == PresentationKind::CodePreview ? QStringLiteral("Code preview (unassigned)") : kind_label(kind);
        entries.push_back(QStringLiteral("<span style=\"color:%1\">%2</span>")
            .arg(kind_color(kind).name(), label));
    }
    return entries.join(QStringLiteral(" &nbsp;·&nbsp; "))
        + QStringLiteral("<br>Underlined bytes: relocation fields — solid relocations, "
                         "dashed: undecided (older project), struck out");
}

} // namespace diffzilla::gui
