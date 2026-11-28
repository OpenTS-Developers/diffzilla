#include "export_browser.hpp"
#include "theme.hpp"
#include "diff_chrome.hpp"

#include <QHeaderView>
#include <QLabel>
#include <QStandardItemModel>
#include <QTableView>
#include <QVBoxLayout>

namespace diffzilla::gui {

ExportBrowser::ExportBrowser(Session& session, QWidget* parent) : QWidget(parent), session_(session)
{
    setObjectName("exportBrowser");
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(ui::compact_margins);
    summary_ = new QLabel("Choose File > Export to see a module's or the whole project's result here.", this);
    summary_->setObjectName("exportSummary"); summary_->setWordWrap(true); summary_->setTextFormat(Qt::PlainText);
    layout->addWidget(summary_);
    view_ = new QTableView(this); view_->setObjectName("exportResults");
    view_->setEditTriggers(QAbstractItemView::NoEditTriggers); configure_result_table(*view_);
    layout->addWidget(view_, 1);
    connect(view_, &QTableView::doubleClicked, this, [this](const QModelIndex& index) {
        const auto id = index.siblingAtColumn(0).data(Qt::UserRole).toString();
        if (!id.isEmpty()) emit moduleActivated(id.toUtf8().toStdString());
    });
    clear();
}

void ExportBrowser::clear()
{
    summary_->setText("Choose File > Export to see a module's or the whole project's result here.");
    auto* model = new QStandardItemModel(0, 5, view_);
    model->setHorizontalHeaderLabels({"Module", "Result", "Object", "Errors", "Detail"});
    auto* previous = view_->model();
    view_->setModel(model);
    if (previous) previous->deleteLater();
}

void ExportBrowser::receive()
{
    const auto& result = session_.export_result();
    auto* model = new QStandardItemModel(0, 5, view_);
    model->setHorizontalHeaderLabels({"Module", "Result", "Object", "Errors", "Detail"});
    for (const auto& unit : result.units) {
        auto* name = new QStandardItem(unit.name);
        name->setData(QString::fromUtf8(unit.module_id.data(), static_cast<qsizetype>(unit.module_id.size())),
                      Qt::UserRole);
        auto* status = new QStandardItem(unit.status);
        auto* object = new QStandardItem(unit.object);
        auto* errors = new QStandardItem(unit.errors ? QString::number(unit.errors) : QString());
        auto* detail = new QStandardItem(unit.detail);
        detail->setToolTip(unit.detail_tip.isEmpty() ? unit.detail : unit.detail_tip);
        model->appendRow({name, status, object, errors, detail});
    }
    auto* previous = view_->model();
    view_->setModel(model);
    if (previous) previous->deleteLater();
    view_->resizeColumnsToContents();
    QString text = QStringLiteral("%1: %2 exported").arg(result.directory).arg(result.exported);
    if (result.blocked) text += QStringLiteral(", %1 blocked").arg(result.blocked);
    if (result.empty) text += QStringLiteral(", %1 without allocations").arg(result.empty);
    for (const auto& note : result.notes) text += QStringLiteral("\nWarning: ") + note;
    summary_->setText(text);
}

} // namespace diffzilla::gui
