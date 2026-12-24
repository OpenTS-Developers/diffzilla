#include <algorithm>
#include "apply_names_dialog.hpp"
#include "diff_chrome.hpp"
#include "theme.hpp"
#include <QDialogButtonBox>
#include <QHeaderView>
#include <QLabel>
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
}
ApplyNamesDialog::ApplyNamesDialog(const diff::NameProposalPlan& plan, std::uint32_t image_base,
                                   std::span<const std::size_t> selected, QWidget* parent) : QDialog(parent) {
    setObjectName("applyNamesDialog"); setWindowTitle("Apply names in the mapping");
    setMinimumWidth(ui::wide_review_width);
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(ui::header_margins); layout->setSpacing(ui::spacing_group);
    auto* note = new QLabel("Only ticked names change the mapping. Relocations still point to the same addresses.", this);
    note->setWordWrap(true); layout->addWidget(note);
    rows_ = new QTableWidget(static_cast<int>(selected.size()), 6, this); rows_->setObjectName("applyNamesRows");
    rows_->setHorizontalHeaderLabels({"Apply", "Address", "Name in the original now", "Name from your object", "Relocations", "Details"});
    rows_->horizontalHeaderItem(5)->setToolTip("What else a row adds to the mapping, or why it is not ticked.");
    rows_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    rows_->verticalHeader()->setDefaultSectionSize(ui::result_row_height);
    rows_->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    for (std::size_t i = 0; i < selected.size(); ++i) {
        const auto& row = plan.rows.at(selected[i]);
        auto* tick = new QTableWidgetItem;
        tick->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(selected[i]));
        tick->setData(Qt::UserRole + 1, row.action == diff::NameProposal::Action::Size);
        tick->setFlags(row.selectable ? Qt::ItemIsUserCheckable | Qt::ItemIsEnabled : Qt::NoItemFlags);
        tick->setCheckState(row.ticked && row.selectable ? Qt::Checked : Qt::Unchecked);
        rows_->setItem(static_cast<int>(i), 0, tick);
        const QStringList values{"0x" + QString("%1").arg(std::uint64_t(image_base) + row.rva, 8, 16, QLatin1Char('0')).toUpper(),
            row.current_name.empty() ? QStringLiteral("(no name)") : text(row.current_name), text(row.proposed),
            QString::number(row.rebinds ? row.rebinds->size() : 0), details(row)};
        for (int column = 0; column < values.size(); ++column) {
            auto* item = new QTableWidgetItem(values[column]); item->setToolTip(values[column]);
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
