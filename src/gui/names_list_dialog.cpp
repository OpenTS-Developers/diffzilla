#include "names_list_dialog.hpp"
#include "diff_chrome.hpp"
#include "disclosure.hpp"
#include "diffzilla/names_list.hpp"
#include "session.hpp"
#include "theme.hpp"
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFileInfo>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QTableView>
#include <QVBoxLayout>
#include <set>

namespace diffzilla::gui
{
namespace
{
class NamesListRows final : public QAbstractTableModel
{
  public:
    using QAbstractTableModel::QAbstractTableModel;
    enum Column { Line, Address, Kind, Current, Proposed, Replace, Result, Columns };

    void present(std::shared_ptr<const NamesListPlan> plan)
    {
        beginResetModel();
        plan_ = std::move(plan);
        rows_.clear();
        selected_.clear();
        for (const auto& entry : plan_->entries)
            if (entry.replacement_available) rows_.push_back(&entry);
        const auto available = rows_.size();
        for (const auto outcome : {NamesListOutcome::Skip, NamesListOutcome::SetBinding, NamesListOutcome::AddSize,
                                   NamesListOutcome::Grade, NamesListOutcome::Add, NamesListOutcome::Unchanged}) {
            int additions = 0;
            for (const auto& entry : plan_->entries) {
                if (entry.outcome != outcome || entry.replacement_available)
                    continue;
                if (outcome == NamesListOutcome::Add && additions++ == 20)
                    break;
                rows_.push_back(&entry);
            }
        }
        endResetModel();
        available_ = available;
    }

    std::size_t available() const { return available_; }
    std::size_t selected_count() const { return selected_.size(); }
    std::vector<std::size_t> selected_lines() const { return {selected_.begin(), selected_.end()}; }

    int rowCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : static_cast<int>(rows_.size()); }
    int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : Columns; }
    QVariant headerData(int column, Qt::Orientation orientation, int role) const override
    {
        static const QStringList labels{"Line", "Address", "Kind", "Current name", "CSV name", "Replace", "Result"};
        return orientation == Qt::Horizontal && role == Qt::DisplayRole ? labels.value(column) : QVariant{};
    }
    Qt::ItemFlags flags(const QModelIndex& index) const override
    {
        auto result = QAbstractTableModel::flags(index);
        if (index.isValid() && index.column() == Replace && rows_.at(index.row())->replacement_available)
            result |= Qt::ItemIsUserCheckable;
        return result;
    }
    bool setData(const QModelIndex& index, const QVariant& value, int role) override
    {
        if (role != Qt::CheckStateRole || !flags(index).testFlag(Qt::ItemIsUserCheckable)) return false;
        const auto line = rows_.at(index.row())->line;
        if (value.toInt() == Qt::Checked) selected_.insert(line);
        else selected_.erase(line);
        emit dataChanged(index, index.siblingAtColumn(Result), {Qt::CheckStateRole, Qt::DisplayRole, Qt::ForegroundRole});
        return true;
    }
    QVariant data(const QModelIndex& index, int role) const override
    {
        if (!index.isValid())
            return {};
        const auto& entry = *rows_.at(index.row());
        const auto selected = entry.replacement_available && selected_.contains(entry.line);
        if (role == Qt::CheckStateRole && index.column() == Replace && entry.replacement_available)
            return selected ? Qt::Checked : Qt::Unchecked;
        if (role == Qt::ForegroundRole && entry.outcome == NamesListOutcome::Skip && !entry.replacement_available)
            return ui::tone_color(ui::TextTone::Warning);
        if (role != Qt::DisplayRole && role != Qt::ToolTipRole)
            return {};
        const auto show = [role](const std::string& value) {
            return role == Qt::ToolTipRole && !value.empty() ? QString("<qt>%1</qt>").arg(text(value).toHtmlEscaped()) : text(value);
        };
        switch (index.column()) {
        case Line: return QString::number(entry.line);
        case Address: return entry.address ? address_text(*entry.address) : QString{};
        case Kind: return !entry.kind ? QString{} : *entry.kind == SymbolKind::Function ? QString("Function") : QString("Data");
        case Current: return show(entry.current_name);
        case Proposed: return show(entry.name);
        case Result:
            switch (entry.outcome) {
            case NamesListOutcome::Skip:
                if (entry.replacement_available) return selected ? QString("Replace existing name") : QString("Leave existing name unchanged");
                return show("Skipped: " + entry.reason);
            case NamesListOutcome::Rename: return QString("Replace existing name");
            case NamesListOutcome::AddSize: return QString("Add size: %1 bytes").arg(entry.size.value_or(0));
            case NamesListOutcome::Grade: return QString("Change evidence grades");
            case NamesListOutcome::SetBinding: return entry.binding == SymbolBinding::Local ? QString("Change to static") : QString("Change to external");
            case NamesListOutcome::Add:
                if (!entry.second_name_of.empty()) return show("Add as a second name of " + entry.second_name_of);
                return entry.binding == SymbolBinding::Local ? QString("Add to the mapping as a static") : QString("Add to the mapping");
            case NamesListOutcome::Unchanged: return QString("Already in the mapping");
            }
            break;
        }
        return {};
    }

  private:
    std::shared_ptr<const NamesListPlan> plan_;
    std::vector<const NamesListEntry*> rows_;
    std::set<std::size_t> selected_;
    std::size_t available_ = 0;
};
}

void import_names_list(Session &session, QWidget &parent)
{
    const QPointer<QWidget> owner(&parent);
    const auto path = QFileDialog::getOpenFileName(&parent, "Import names list", {}, "Names lists (*.csv);;Executables with Watcom debug information (*.exe *.dll *.dat);;All files (*)");
    if (!path.isEmpty() && owner)
        show_names_list_review(session, *owner, path);
}

void show_names_list_review(Session &session, QWidget &parent, const QString& path)
{
    if (session.busy() || !session.info().has_image)
    {
        auto *problem = new QMessageBox(QMessageBox::Warning, "Import names list", session.busy()
            ? "The mapping is being changed. Wait for it to finish, then import the names list again."
            : "Choose the original executable before importing a names list (File > Choose executable…).", QMessageBox::Ok, &parent);
        problem->setAttribute(Qt::WA_DeleteOnClose);
        problem->open();
        return;
    }
    auto *dialog = new QDialog(&parent);
    dialog->setObjectName("namesListReview");
    dialog->setWindowTitle("Import names list");
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setWindowModality(Qt::WindowModal);
    dialog->setMinimumWidth(ui::wide_review_width);
    auto *layout = new QVBoxLayout(dialog);
    layout->setContentsMargins(ui::panel_margins);
    layout->setSpacing(ui::spacing_row);
    auto *notice = new QLabel("Reading the names list\u2026", dialog);
    notice->setTextFormat(Qt::PlainText);
    notice->setWordWrap(true);
    layout->addWidget(notice);
    auto* table = new QTableView(dialog);
    table->setObjectName("namesListRows");
    configure_result_table(*table);
    auto* rows = new NamesListRows(table);
    table->setModel(rows);
    table->setMinimumHeight(ui::names_review_min_rows * ui::result_row_height + table->horizontalHeader()->sizeHint().height());
    auto* header = table->horizontalHeader();
    for (const auto column : {NamesListRows::Line, NamesListRows::Address, NamesListRows::Kind, NamesListRows::Replace})
        header->setSectionResizeMode(column, QHeaderView::ResizeToContents);
    for (const auto column : {NamesListRows::Current, NamesListRows::Proposed, NamesListRows::Result})
        header->setSectionResizeMode(column, QHeaderView::Stretch);
    table->hide();
    layout->addWidget(table, 1);
    auto *report = new QPlainTextEdit(dialog);
    report->setObjectName("namesListReport");
    report->setReadOnly(true);
    report->setMinimumHeight(ui::tall_text_height);
    auto* technical = make_disclosure("Technical details", "namesListDetailsToggle", *report, dialog);
    technical->hide();
    layout->addWidget(technical, 0, Qt::AlignLeft);
    layout->addWidget(report);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, dialog);
    auto *apply = buttons->addButton("Apply to mapping", QDialogButtonBox::AcceptRole);
    apply->setObjectName("namesListApply");
    apply->setEnabled(false);
    ui::set_primary(*apply);
    auto *cancel = buttons->button(QDialogButtonBox::Cancel);
    cancel->setDefault(true);
    apply->setAutoDefault(false);
    layout->addWidget(buttons);
    QObject::connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
    const auto generation = session.info().generation, epoch = session.revision_epoch();
    const auto current = [&session, generation, epoch] {
        return session.info().generation == generation && session.revision_epoch() == epoch;
    };
    dialog->open();
    session.preview_names_list(path, [owner = QPointer<QDialog>(dialog), &session, path, notice, table, rows, technical,
                                     report, apply, cancel, generation, epoch, current](std::shared_ptr<NamesListPlan> plan, QString problem) {
        if (!owner)
            return;
        if (!current())
        {
            notice->setText("The mapping changed. Import the names list again.");
            return;
        }
        if (!problem.isEmpty())
        {
            auto details = problem;
            if (details.endsWith(u'.')) details.chop(1);
            ui::set_text_tone(*notice, ui::TextTone::Error);
            notice->setText(plan ? QString("%1 could not be imported. Choose another file, or correct this one and import it again.\nDetails: %2.")
                .arg(QFileInfo(path).fileName(), details) : problem);
            cancel->setText("Close");
            apply->hide();
            return;
        }
        report->setPlainText(text(names_list_report(*plan)));
        rows->present(plan);
        table->show();
        technical->show();
        const auto refresh = [apply, cancel, notice, table, rows, &session, current, plan] {
            const auto valid = current();
            const auto selected = rows->selected_count();
            apply->setEnabled(valid && !session.busy() && (!plan->empty() || selected));
            table->setEnabled(valid && !session.busy());
            if (!valid) {
                notice->setText("The mapping changed. Import the names list again.");
                cancel->setText("Close");
                ui::set_text_tone(*notice, ui::TextTone::Warning);
                return;
            }
            const auto& count = plan->counts;
            const auto skipped = count.skipped - selected;
            auto summary = QString("%1 to add · %2 already in the mapping · %3 to add a size · %4 skipped")
                .arg(count.added).arg(count.unchanged).arg(count.sizes_added).arg(skipped);
            if (count.grades_changed) summary += QString(" · %1 grade changes").arg(count.grades_changed);
            if (count.bindings_changed) summary += QString(" · %1 to make static or external").arg(count.bindings_changed);
            if (count.leads) summary += QString(" · jump tables of %1 functions").arg(count.leads);
            if (rows->available()) {
                summary += QString(" · %1 to replace\nCheck each address against the original, then tick Replace for each name you want to change.")
                    .arg(selected);
            } else if (plan->empty()) {
                summary += "\nThere is nothing to import.";
                cancel->setText("Close");
            }
            if (count.added > 20) summary += "\nThe table shows the first 20 new names.";
            if (plan->needs_confirmation) summary += '\n' + text(plan->warnings.front());
            notice->setText(summary);
            set_warning_text(*notice, plan->needs_confirmation || skipped > 0);
        };
        const auto details = [rows, report, plan, technical] {
            if (technical->isChecked())
                report->setPlainText(text(names_list_report(select_names_list_replacements(*plan, rows->selected_lines()))));
        };
        QObject::connect(technical, &QToolButton::toggled, owner, details);
        QObject::connect(rows, &QAbstractItemModel::dataChanged, owner, [refresh, details] { refresh(); details(); });
        QObject::connect(&session, &Session::infoChanged, owner, refresh);
        QObject::connect(&session, &Session::busyChanged, owner, refresh);
        QObject::connect(apply, &QPushButton::clicked, owner, [owner, &session, path, generation, epoch, plan, rows, current] {
            if (!current() || session.busy())
                return;
            auto selected = rows->selected_lines();
            owner->accept();
            session.import_names_list(path, plan->digest, std::move(selected), generation, epoch);
        });
        refresh();
    });
}
}
