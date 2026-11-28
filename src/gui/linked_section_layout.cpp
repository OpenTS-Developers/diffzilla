#include "linked_section_layout.hpp"
#include "theme.hpp"
#include "diff_chrome.hpp"
#include "diffzilla/diff.hpp"
#include <QApplication>
#include <QClipboard>
#include <QColor>
#include <QHeaderView>
#include <QLabel>
#include <QPainter>
#include <QStringList>
#include <QStyledItemDelegate>
#include <QScrollBar>
#include <QTableWidget>
#include <QVBoxLayout>
#include <algorithm>
#include <array>
#include <optional>
#include <tuple>
#include <vector>
namespace diffzilla::gui
{
namespace
{
constexpr std::size_t per_side_limit = 128;
QString hex(std::uint64_t value) { return "0x" + QString::number(value, 16); }
enum Column { Name, Address, Offset, RawBytes, Virtual, Flags, Same, First, Shift, Note, Reserved, RawPast, EqualBytes, Columns };
// The figure over a bar, in proportion to the largest shift in the file.
class ShiftDelegate final : public QStyledItemDelegate
{
  public:
    static constexpr int fraction_role = Qt::UserRole + 1;
    using QStyledItemDelegate::QStyledItemDelegate;
    void paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const override
    {
        const auto fraction = index.data(fraction_role);
        if (fraction.isValid() && !(option.state & QStyle::State_Selected)) {
            auto bar = option.rect.adjusted(0, ui::spacing_tight, 0, -ui::spacing_tight);
            bar.setWidth(std::max(ui::spacing_tight, static_cast<int>(bar.width() * fraction.toDouble())));
            painter->fillRect(bar, ui::colors().diff_changed_row.color());
        }
        QStyledItemDelegate::paint(painter, option, index);
    }
};
bool same_section(const ImageSection& a, const ImageSection& b)
{
    return std::tie(a.name, a.rva, a.virtual_size, a.raw_offset, a.raw_size, a.characteristics) ==
           std::tie(b.name, b.rva, b.virtual_size, b.raw_offset, b.raw_size, b.characteristics);
}
} // namespace
LinkedSectionLayoutView::LinkedSectionLayoutView(QWidget* parent) : QWidget(parent)
{
    setObjectName("linkedSectionLayoutView");
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(ui::flush_margins);
    layout->setSpacing(ui::no_spacing);
    status_ = new StatusLine(this);
    status_->setObjectName("linkedDiffSectionStatus");
    status_->setTextFormat(Qt::PlainText);
    status_->setContentsMargins(ui::cell_margins);
    status_->setToolTip("Sections pair by name, in file order. Each same-address figure compares that section's own span against the other "
                        "image. Reserved space earns no credit. The raw bytes beyond the virtual size can include more than padding. "
                        "Masks do not change these figures. Non-ASCII name bytes use ASCII escapes.");
    layout->addWidget(status_);
    rows_ = new QTableWidget(0, Columns, this);
    rows_->setObjectName("linkedDiffSectionLayout");
    rows_->setHorizontalHeaderLabels({"Section", "Address", "File offset", "File size", "Memory size", "Flags", "Same address", "First difference", "Shift",
                                      "Note", "Reserved bytes", "File bytes past memory size", "Equal / total bytes"});
    rows_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    configure_result_table(*rows_);
    rows_->setItemDelegateForColumn(Shift, new ShiftDelegate(rows_));
    rows_->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    rows_->horizontalHeader()->setSectionsMovable(true);
    rows_->horizontalHeader()->setStretchLastSection(false);
    rows_->horizontalHeader()->setSectionResizeMode(Note, QHeaderView::Stretch);
    const auto width = [this](const char* sample) { return rows_->fontMetrics().horizontalAdvance(sample) + 2 * ui::spacing_group; };
    rows_->setColumnWidth(Name, width(".section8"));
    for (const int column : {Address, Offset, First})
        rows_->setColumnWidth(column, width("0x123456 → 0x123456"));
    for (const int column : {RawBytes, Virtual, Flags})
        rows_->setColumnWidth(column, width("1234567 → 1234567"));
    rows_->setColumnWidth(Same, width("100.00% / 100.00%"));
    rows_->setColumnWidth(Shift, width("+0x123456 0000000000"));
    rows_->horizontalHeaderItem(Shift)->setToolTip("How far the section starts in the linked exe from where it starts in the original.");
    rows_->horizontalHeaderItem(Same)->setToolTip("Bytes equal at the same address, over this section's span. Two figures when each side's own span gives a different one.");
    for (const int column : {Reserved, RawPast, EqualBytes})
        rows_->setColumnHidden(column, true);
    add_column_menu(*rows_, Address, Columns - 1);
    layout->addWidget(rows_, 1);
    status();
}
void LinkedSectionLayoutView::set_current(bool current)
{
    current_ = current;
    status();
}
void LinkedSectionLayoutView::status()
{
    if (!has_context_) {
        status_->setText("Waiting for the PE images to be read.");
        return;
    }
    // One line shows, so whatever needs action comes first.
    status_->setText((current_ ? QString{} : QString("Out of date. ")) +
                     (pending_              ? QString("Same-address figures are pending. ")
                      : !problem_.isEmpty() ? "Same-address figures unavailable: " + problem_.left(1024) + " "
                                            : QString{}) +
                     (shown_ != total_ ? QString("Showing %1 of %2 sections, up to 128 per side.").arg(shown_).arg(total_) : QString{}));
    status_->setVisible(!status_->text().isEmpty());
    set_warning_text(*status_, !current_ || !problem_.isEmpty() || shown_ != total_);
}
void LinkedSectionLayoutView::install(const PeImage& target, const PeImage& base, const diff::LinkedImageReport* report,
                                      const QString& problem)
{
    const bool same = has_context_ && target_ == target.sha256() && base_ == base.sha256();
    const auto selected =
        same && rows_->currentRow() >= 0 ? rows_->item(rows_->currentRow(), 0)->data(Qt::UserRole) : QVariant{};
    const int column = rows_->currentColumn();
    const int vertical = rows_->verticalScrollBar()->value(), horizontal = rows_->horizontalScrollBar()->value();
    has_context_ = true;
    target_ = target.sha256();
    base_ = base.sha256();
    total_ = target.sections().size() + base.sections().size();
    shown_ = 0;
    native_rows_ = 0;
    pending_ = !report && problem.isEmpty();
    problem_ = problem;
    std::array<std::array<const diff::LinkedSectionLayout*, per_side_limit>, 2> measures{};
    if (report) {
        bool valid = report->target_sha256 == target.sha256() && report->base_sha256 == base.sha256() &&
                     report->target_section_count == target.sections().size() &&
                     report->base_section_count == base.sections().size() && report->section_layout.size() <= 8192;
        if (valid)
            for (const auto& row : report->section_layout) {
                const bool original = row.side == DiffMaskSide::Target;
                const auto sections = original ? target.sections() : base.sections();
                if ((row.side != DiffMaskSide::Target && row.side != DiffMaskSide::Base) ||
                    row.section_index >= sections.size() || !same_section(row.section, sections[row.section_index])) {
                    valid = false;
                    break;
                }
                if (row.section_index < per_side_limit) {
                    auto& entry = measures[original ? 0 : 1][row.section_index];
                    if (entry) {
                        valid = false;
                        break;
                    }
                    entry = &row;
                }
            }
        if (valid)
            native_rows_ = report->section_layout.size();
        else {
            measures = {};
            problem_ = "The section report is for different inputs. Refresh to compare again.";
        }
    }
    rows_->setUpdatesEnabled(false);
    rows_->setRowCount(0);
    const auto unavailable = pending_             ? QString("pending")
                             : problem_.isEmpty() ? QString("not stored")
                                                  : QString("unavailable");
    // A section takes its place from the original; what only the rebuilt file has follows.
    struct Pair {
        std::optional<std::size_t> left, right;
    };
    std::vector<Pair> pairs;
    const auto left_sections = target.sections(), right_sections = base.sections();
    std::vector<bool> taken(std::min(right_sections.size(), per_side_limit));
    for (std::size_t n = 0; n != std::min(left_sections.size(), per_side_limit); ++n) {
        Pair pair{n, std::nullopt};
        for (std::size_t m = 0; m != taken.size() && !pair.right; ++m)
            if (!taken[m] && right_sections[m].name == left_sections[n].name) {
                taken[m] = true;
                pair.right = m;
            }
        pairs.push_back(pair);
    }
    for (std::size_t m = 0; m != taken.size(); ++m)
        if (!taken[m])
            pairs.push_back({std::nullopt, m});
    std::int64_t largest_shift = 0;
    for (const auto& pair : pairs)
        if (pair.left && pair.right) {
            const auto shift = std::int64_t{right_sections[*pair.right].rva} - left_sections[*pair.left].rva;
            largest_shift = std::max(largest_shift, shift < 0 ? -shift : shift);
        }
    int restore = -1;
    for (std::size_t index = 0; index != pairs.size(); ++index) {
        const auto& pair = pairs[index];
        const auto* left = pair.left ? &left_sections[*pair.left] : nullptr;
        const auto* right = pair.right ? &right_sections[*pair.right] : nullptr;
        const auto* left_scope = pair.left ? measures[0][*pair.left] : nullptr;
        const auto* right_scope = pair.right ? measures[1][*pair.right] : nullptr;
        shown_ += (left != nullptr) + (right != nullptr);
        const auto& any = left ? *left : *right;
        const auto escaped = diff::escaped_section_name(any.name);
        std::array<QString, Columns> values;
        std::array<bool, Columns> differs{};
        const auto set = [&](int field, const auto& text_of) {
            const auto a = left ? text_of(*left) : QString{};
            const auto b = right ? text_of(*right) : QString{};
            values[field] = !left ? b : !right || a == b ? a : a + " → " + b;
            differs[field] = left && right && a != b;
        };
        values[Name] = QString::fromUtf8(escaped.data(), static_cast<qsizetype>(escaped.size()));
        set(Address, [](const ImageSection& s) { return hex(s.rva); });
        set(Offset, [](const ImageSection& s) { return s.raw_size ? hex(s.raw_offset) : QString("none"); });
        set(RawBytes, [](const ImageSection& s) { return QString::number(s.raw_size); });
        set(Virtual, [](const ImageSection& s) { return QString::number(s.virtual_size); });
        set(Flags, [](const ImageSection& s) { return hex(s.characteristics); });
        set(Reserved, [](const ImageSection& s) { return QString::number(s.virtual_size > s.raw_size ? s.virtual_size - s.raw_size : 0); });
        set(RawPast, [](const ImageSection& s) { return QString::number(s.raw_size > s.virtual_size ? s.raw_size - s.virtual_size : 0); });
        const auto measure_text = [&](const diff::LinkedSectionLayout* scope, const auto& of) {
            return scope ? of(scope->raw_same_rva) : unavailable;
        };
        const auto percent_of = [](const auto& m) { return m.percent ? QString::fromStdString(diff::format_percent(*m.percent)) + "%" : QString("unavailable"); };
        const auto first_of = [](const auto& m) { return m.first_difference ? hex(*m.first_difference) : QString("none"); };
        const auto equal_of = [](const auto& m) { return QString("%1 / %2").arg(m.equal_bytes).arg(m.compared_bytes); };
        const auto both = [&](const auto& of) {
            const auto a = left ? measure_text(left_scope, of) : QString{};
            const auto b = right ? measure_text(right_scope, of) : QString{};
            return !left ? b : !right || a == b ? a : a + " / " + b;
        };
        values[Same] = both(percent_of);
        values[First] = both(first_of);
        values[EqualBytes] = both(equal_of);
        std::optional<double> worst;
        for (const auto* scope : {left_scope, right_scope})
            if (scope && scope->raw_same_rva.percent)
                worst = std::min(worst.value_or(100.0), *scope->raw_same_rva.percent);
        std::optional<double> shift_fraction;
        if (left && right) {
            const auto shift = std::int64_t{right->rva} - left->rva;
            if (shift) {
                values[Shift] = (shift < 0 ? "-0x" : "+0x") + QString::number(shift < 0 ? -shift : shift, 16);
                shift_fraction = largest_shift ? double(shift < 0 ? -shift : shift) / double(largest_shift) : 0.0;
            }
        }
        const bool geometry_differs = (left_scope && !left_scope->raw_same_rva.geometry_equal) || (right_scope && !right_scope->raw_same_rva.geometry_equal);
        values[Note] = !left ? "only in the linked exe" : !right ? "only in the original" : geometry_differs ? "geometry differs" : QString{};
        const int at = rows_->rowCount();
        rows_->insertRow(at);
        for (int field = 0; field != Columns; ++field) {
            const auto tone = field == Same && worst ? score_tone(*worst) : differs[field] ? ui::TextTone::Differs : ui::TextTone::Default;
            auto* item = new ToneItem(values[field], tone);
            item->setToolTip("<qt>" + values[field].toHtmlEscaped() + "</qt>");
            rows_->setItem(at, field, item);
        }
        if (shift_fraction)
            rows_->item(at, Shift)->setData(ShiftDelegate::fraction_role, *shift_fraction);
        auto* identity = rows_->item(at, 0);
        identity->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(index));
        if (selected.isValid() && selected == identity->data(Qt::UserRole))
            restore = at;
        rows_->item(at, Offset)->setToolTip("A section with no raw bytes has no initialized backing here.");
        rows_->item(at, RawPast)->setToolTip("Raw size minus virtual size when the raw size is larger. The difference alone gives neither padding nor the size of an object.");
        rows_->item(at, Note)->setToolTip("Geometry: same-address backing kind, whether initialized, reserved, gap or outside.");
    }
    if (restore >= 0)
        rows_->setCurrentCell(restore, std::max(column, 0));
    if (same) {
        rows_->verticalScrollBar()->setValue(vertical);
        rows_->horizontalScrollBar()->setValue(horizontal);
    }
    rows_->setUpdatesEnabled(true);
    status();
}
bool LinkedSectionLayoutView::copy_if_focused()
{
    auto* focus = QApplication::focusWidget();
    if (!focus || (focus != rows_ && !rows_->isAncestorOf(focus)))
        return false;
    copy_row();
    return true;
}
void LinkedSectionLayoutView::copy_row()
{
    const int row = rows_->currentRow();
    if (row < 0)
        return;
    QStringList values;
    for (int visual = 0; visual < rows_->columnCount(); ++visual) {
        const int column = rows_->horizontalHeader()->logicalIndex(visual);
        values.push_back(rows_->item(row, column)->text());
    }
    QApplication::clipboard()->setText(values.join('\t'));
}
} // namespace diffzilla::gui
