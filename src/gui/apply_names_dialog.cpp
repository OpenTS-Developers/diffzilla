#include <algorithm>
#include "apply_names_dialog.hpp"
#include "diff_chrome.hpp"
#include "theme.hpp"
#include <QDialogButtonBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>

namespace diffzilla::gui {
namespace {
QString text(std::string_view value) { return QString::fromUtf8(value.data(), static_cast<qsizetype>(value.size())); }
QString details(const diff::NameProposal& row) {
    if (!row.conflict.empty()) return text(row.conflict);
    QStringList parts;
    if (row.action == diff::NameProposal::Action::Size) parts << "Adds only the size";
    if (!row.second_name_of.empty()) parts << "Second name of " + text(row.second_name_of);
    if (row.source == diff::NameProposal::Source::Code)
        parts << (row.evidence.empty() ? QStringLiteral("Found by its code") : "Found by its code: " + text(row.evidence.front().instruction));
    if (row.binding == SymbolBinding::Local) parts << "Static";
    if (row.size) parts << QString("%1 bytes").arg(*row.size);
    return parts.join(", ");
}
// Sorts by the box or by the number, not by the text.
class SortItem final : public QTableWidgetItem {
public:
    static constexpr int box = UserType;
    using QTableWidgetItem::QTableWidgetItem;
    bool operator<(const QTableWidgetItem& other) const override {
        if (type() == box) return checkState() < other.checkState();
        return text().toULongLong() < other.text().toULongLong();
    }
};
}
ApplyNamesDialog::ApplyNamesDialog(const diff::NameProposalPlan& plan, std::uint32_t image_base,
                                   std::span<const std::size_t> selected, QWidget* parent) : QDialog(parent) {
    setObjectName("applyNamesDialog"); setWindowTitle("Apply names in the mapping");
    setMinimumWidth(ui::wide_review_width);
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(ui::header_margins); layout->setSpacing(ui::spacing_group);
    auto* note = new QLabel("Only ticked names change the mapping. Relocations still point to the same addresses.", this);
    note->setWordWrap(true); layout->addWidget(note);
    auto* tools = new QHBoxLayout; tools->setSpacing(ui::spacing_row);
    filter_ = new QLineEdit(this); filter_->setObjectName("applyNamesFilter");
    filter_->setPlaceholderText("Filter addresses, names and details"); filter_->setClearButtonEnabled(true);
    tools->addWidget(filter_, 1);
    const auto button = [&](const QString& label, const char* name, const QString& tooltip, Qt::CheckState state) {
        auto* made = new QPushButton(label, this); made->setObjectName(name); made->setToolTip(tooltip);
        made->setAutoDefault(false); made->setEnabled(false);
        connect(made, &QPushButton::clicked, this, [this, state] { set_selected(state); });
        tools->addWidget(made);
        return made;
    };
    auto* tick_selected = button("Tick selected", "applyNamesTick", "Ticks every selected row that can be ticked. Select several rows with Ctrl or Shift.", Qt::Checked);
    auto* untick_selected = button("Untick selected", "applyNamesUntick", "Removes the tick from every selected row.", Qt::Unchecked);
    layout->addLayout(tools);
    rows_ = new QTableWidget(static_cast<int>(selected.size()), 6, this); rows_->setObjectName("applyNamesRows");
    rows_->setHorizontalHeaderLabels({"Apply", "Address", "Name in the original now", "Name from your object", "Relocations", "Details"});
    rows_->horizontalHeaderItem(5)->setToolTip("What else a row adds to the mapping, or why it is not ticked.");
    rows_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    rows_->setWordWrap(false); // A name such as ?Set@Class would break after the question mark.
    rows_->setSelectionBehavior(QAbstractItemView::SelectRows); rows_->setSelectionMode(QAbstractItemView::ExtendedSelection);
    rows_->verticalHeader()->setDefaultSectionSize(ui::result_row_height);
    rows_->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    for (std::size_t i = 0; i < selected.size(); ++i) {
        const auto& row = plan.rows.at(selected[i]);
        auto* tick = new SortItem(SortItem::box);
        tick->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(selected[i]));
        tick->setData(Qt::UserRole + 1, row.action == diff::NameProposal::Action::Size);
        tick->setFlags(row.selectable ? Qt::ItemIsUserCheckable | Qt::ItemIsEnabled | Qt::ItemIsSelectable : Qt::NoItemFlags);
        tick->setCheckState(row.ticked && row.selectable ? Qt::Checked : Qt::Unchecked);
        rows_->setItem(static_cast<int>(i), 0, tick);
        const QStringList values{"0x" + QString("%1").arg(std::uint64_t(image_base) + row.rva, 8, 16, QLatin1Char('0')).toUpper(),
            row.current_name.empty() ? QStringLiteral("(no name)") : text(row.current_name), text(row.proposed),
            QString::number(row.rebinds ? row.rebinds->size() : 0), details(row)};
        for (int column = 0; column < values.size(); ++column) {
            auto* item = column == 3 ? new SortItem(values[column]) : new QTableWidgetItem(values[column]); item->setToolTip(values[column]);
            if (column == 3) item->setTextAlignment(number_alignment);
            rows_->setItem(static_cast<int>(i), column + 1, item);
        }
    }
    rows_->setColumnHidden(5, std::ranges::none_of(selected, [&](auto index) {
        return !details(plan.rows.at(index)).isEmpty();
    }));
    // The names get the width that they need first. A long reason is cut off, and its tooltip has all of it.
    rows_->horizontalHeader()->setSectionResizeMode(5, QHeaderView::Stretch);
    for (const int column : {2, 3})
        if (rows_->isColumnHidden(5)) rows_->horizontalHeader()->setSectionResizeMode(column, QHeaderView::Stretch);
        else fit_name_column(*rows_, column);
    layout->addWidget(rows_, 1);
    // A click on a title sorts once. With live sorting a row would move away as soon as its box changes.
    auto* header = rows_->horizontalHeader();
    header->setSectionsClickable(true); header->setSortIndicatorShown(true); header->setSortIndicator(-1, Qt::AscendingOrder);
    connect(header, &QHeaderView::sortIndicatorChanged, this, [this](int column, Qt::SortOrder order) {
        if (column < 0) return;
        rows_->sortItems(column, order);
        apply_filter(); // The table hides positions, and other rows are there now.
    });
    connect(filter_, &QLineEdit::textChanged, this, &ApplyNamesDialog::apply_filter);
    connect(rows_, &QTableWidget::itemSelectionChanged, this, [this, tick_selected, untick_selected] {
        const bool any = rows_->selectionModel()->hasSelection();
        tick_selected->setEnabled(any); untick_selected->setEnabled(any);
    });
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
    apply_ = buttons->addButton("Apply names", QDialogButtonBox::AcceptRole); apply_->setObjectName("applyNamesApply");
    ui::set_primary(*apply_);
    connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(rows_, &QTableWidget::itemChanged, this, [this] { update_count(); });
    layout->addWidget(buttons); update_count();
    apply_->setFocus();
    adjustSize();
}
std::vector<std::size_t> ApplyNamesDialog::ticked() const {
    std::vector<std::size_t> selected;
    for (int row = 0; row < rows_->rowCount(); ++row)
        if (const auto* item = rows_->item(row, 0); item->checkState() == Qt::Checked)
            selected.push_back(static_cast<std::size_t>(item->data(Qt::UserRole).toULongLong()));
    return selected;
}
void ApplyNamesDialog::keyPressEvent(QKeyEvent* event) {
    // Enter in the filter would press Apply names.
    if ((event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter) && filter_->hasFocus()) { rows_->setFocus(); return; }
    QDialog::keyPressEvent(event);
}
void ApplyNamesDialog::apply_filter() {
    const auto wanted = filter_->text();
    for (int row = 0; row < rows_->rowCount(); ++row) {
        bool shown = wanted.isEmpty();
        for (int column = 1; column < rows_->columnCount() && !shown; ++column) shown = rows_->item(row, column)->text().contains(wanted, Qt::CaseInsensitive);
        rows_->setRowHidden(row, !shown);
    }
}
void ApplyNamesDialog::set_selected(Qt::CheckState state) {
    {
        const QSignalBlocker quiet(rows_);
        for (const auto& index : rows_->selectionModel()->selectedRows(1))
            if (auto* item = rows_->item(index.row(), 0); !rows_->isRowHidden(index.row()) && item->flags().testFlag(Qt::ItemIsUserCheckable)) item->setCheckState(state);
    }
    rows_->viewport()->update();
    update_count();
}
void ApplyNamesDialog::update_count() {
    int names = 0, sizes = 0;
    for (int row = 0; row < rows_->rowCount(); ++row)
        if (const auto* item = rows_->item(row, 0); item->checkState() == Qt::Checked) ++(item->data(Qt::UserRole + 1).toBool() ? sizes : names);
    QStringList parts;
    if (names) parts << (names == 1 ? QStringLiteral("1 name") : QString("%1 names").arg(names));
    if (sizes) parts << (sizes == 1 ? QStringLiteral("1 size") : QString("%1 sizes").arg(sizes));
    apply_->setText(parts.isEmpty() ? QStringLiteral("Apply names") : "Apply " + parts.join(" and "));
    apply_->setEnabled(names || sizes);
}
}
