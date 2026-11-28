#include "linked_todo_view.hpp"
#include "diff_chrome.hpp"
#include "session.hpp"
#include "theme.hpp"
#include <QApplication>
#include <QClipboard>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QTreeWidget>
#include <QVBoxLayout>
namespace diffzilla::gui
{
namespace
{
constexpr int item_role = Qt::UserRole + 1;
enum Column { Cause, Where, Change, Detail, Address, Columns };
QString hex(std::uint32_t value) { return "0x" + QString::number(value, 16); }
QString sentence(std::string_view words)
{
    auto out = text(words);
    if (!out.isEmpty())
        out[0] = out[0].toUpper();
    return out;
}
QString percent(std::optional<double> value) { return value ? text(diff::format_percent(*value)) + "%" : QStringLiteral("unavailable"); }
} // namespace
LinkedTodoView::LinkedTodoView(QWidget* parent) : QWidget(parent)
{
    setObjectName("linkedTodoPage");
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(ui::flush_margins);
    layout->setSpacing(ui::no_spacing);
    setup_ = new SetupBanner("linkedTodoSetup", this);
    setup_->hide();
    layout->addWidget(setup_);
    status_ = new QLabel(this);
    status_->setObjectName("linkedTodoStatus");
    status_->setTextFormat(Qt::PlainText);
    status_->setWordWrap(true);
    status_->setContentsMargins(ui::cell_margins);
    status_->hide();
    layout->addWidget(status_);
    rows_ = new QTreeWidget(this);
    rows_->setObjectName("linkedTodo");
    rows_->setColumnCount(Columns);
    rows_->setHeaderLabels({"Cause", "Where", "Change", "Detail", "Address"});
    configure_result_tree(*rows_);
    rows_->setExpandsOnDoubleClick(false);
    rows_->setTextElideMode(Qt::ElideMiddle);
    rows_->header()->setStretchLastSection(false);
    rows_->header()->setSectionResizeMode(QHeaderView::Interactive);
    rows_->header()->setSectionResizeMode(Detail, QHeaderView::Stretch);
    const auto width = [this](const char* sample) { return rows_->fontMetrics().horizontalAdvance(sample) + 2 * ui::spacing_group; };
    rows_->setColumnWidth(Cause, width("Vehicle::fire_at_target_with_a_name"));
    rows_->setColumnWidth(Where, width("library/pathfind.cpp"));
    rows_->setColumnWidth(Change, width("-0x12345"));
    rows_->setColumnHidden(Address, true);
    add_column_menu(*rows_, Where, Columns - 1);
    set_empty_text(*rows_, "Nothing compared yet. Choose the linked exe and its map with Inputs\u2026, then press Refresh.");
    layout->addWidget(rows_, 1);
    auto* foot = new QWidget(this);
    auto* foot_layout = new QVBoxLayout(foot);
    foot_layout->setContentsMargins(ui::panel_margins);
    foot_layout->setSpacing(ui::spacing_compact);
    accounted_ = new ElidedLabel(foot);
    accounted_->setObjectName("linkedTodoAccounted");
    accounted_->setTextFormat(Qt::PlainText);
    foot_layout->addWidget(accounted_);
    unexplained_row_ = new QWidget(foot);
    auto* unexplained_layout = new QHBoxLayout(unexplained_row_);
    unexplained_layout->setContentsMargins(ui::flush_margins);
    unexplained_layout->setSpacing(ui::spacing_row);
    unexplained_ = new QLabel(unexplained_row_);
    unexplained_->setObjectName("linkedTodoUnexplained");
    unexplained_->setTextFormat(Qt::PlainText);
    unexplained_layout->addWidget(unexplained_);
    open_unexplained_ = new QPushButton("Open in Whole image", unexplained_row_);
    open_unexplained_->setObjectName("linkedTodoOpenUnexplained");
    open_unexplained_->setToolTip("Shows the bytes no rule could classify.");
    unexplained_layout->addWidget(open_unexplained_);
    unexplained_layout->addStretch();
    foot_layout->addWidget(unexplained_row_);
    auto* strip = new QHBoxLayout;
    strip->setSpacing(ui::spacing_section);
    auto* heading = new QLabel("Final check", foot);
    ui::set_text_tone(*heading, ui::TextTone::Muted);
    strip->addWidget(heading);
    raw_ = new QLabel(foot);
    raw_->setObjectName("linkedTodoRawFile");
    raw_->setToolTip("Each byte against the one at the same file offset. Only this says whether the file is byte-identical.");
    image_ = new QLabel(foot);
    image_->setObjectName("linkedTodoSameAddress");
    image_->setToolTip("Compares bytes at the same loaded address. A change in size shifts the bytes after it, which can lower the percentage until the sizes match.");
    masked_ = new QLabel(foot);
    masked_->setObjectName("linkedTodoMasked");
    masked_->setToolTip("The raw file again, leaving out what your masks and PE rules exclude.");
    for (auto* label : {raw_, image_, masked_}) {
        label->setTextFormat(Qt::PlainText);
        strip->addWidget(label);
    }
    strip->addStretch();
    foot_layout->addLayout(strip);
    layout->addWidget(foot);
    connect(rows_, &QTreeWidget::itemActivated, this, [this](QTreeWidgetItem* item) {
        if (item->childCount())
            item->setExpanded(!item->isExpanded());
        else
            open_current();
    });
    connect(open_unexplained_, &QPushButton::clicked, this, [this] {
        if (on_unexplained)
            on_unexplained();
    });
    install(nullptr, {});
}
void LinkedTodoView::install(std::shared_ptr<const diff::LinkedTodoReport> report, const QString& note,
                            const QHash<QString, QString>& object_names)
{
    const bool changed = report_ != report;
    report_ = std::move(report);
    note_ = note;
    if (changed)
        fill(object_names);
    status();
}
void LinkedTodoView::set_current(bool current)
{
    current_ = current;
    status();
}
void LinkedTodoView::status()
{
    open_unexplained_->setEnabled(current_&&report_&&report_->unexplained()!=0);
    open_unexplained_->setToolTip(open_unexplained_->isEnabled()?QString("Shows the bytes no rule could classify."):QString("There are no unexplained bytes in a current comparison to open."));
    QStringList words;
    if (!current_ && report_)
        words.push_back("Scores out of date. The inputs or mapping changed.");
    if (!note_.isEmpty())
        words.push_back(note_);
    status_->setText(words.join(' '));
    status_->setVisible(!words.isEmpty());
}
void LinkedTodoView::fill(const QHash<QString, QString>& object_names)
{
    rows_->clear();
    const auto have = report_ != nullptr;
    accounted_->setVisible(have);
    unexplained_row_->setVisible(have);
    for (auto* label : {raw_, image_, masked_})
        label->setText({});
    if (!have)
        return;
    const auto& report = *report_;
    set_empty_text(*rows_, report.identical.value_or(false) ? QStringLiteral("Byte-identical: nothing left to do") : QStringLiteral("Nothing listed"));
    QFont bold = rows_->font();
    bold.setBold(true);
    for (std::size_t group = 0; group != diff::linked_todo_group_count; ++group) {
        const auto kind = static_cast<diff::LinkedTodoGroup>(group);
        if (!report.group_counts[group])
            continue;
        auto* top = new QTreeWidgetItem(rows_);
        const auto count = kind == diff::LinkedTodoGroup::NotProved
                               ? QString("%1 %2").arg(report.not_proved_fields).arg(report.not_proved_fields == 1 ? "field" : "fields")
                               : QString::number(report.group_counts[group]);
        auto title = sentence(diff::linked_todo_group_name(kind)) + " · " + count;
        if (const auto hint = diff::linked_todo_group_hint(kind); !hint.empty())
            title += "  " + text(hint);
        top->setText(Cause, title);
        top->setFont(Cause, bold);
        top->setFirstColumnSpanned(true);
        QTreeWidgetItem* library = nullptr;
        std::size_t library_count = 0;
        for (std::size_t n = 0; n != report.items.size(); ++n) {
            const auto& item = report.items[n];
            if (item.group != kind)
                continue;
            auto* parent = top;
            if (!item.own) {
                if (!library) {
                    library = new QTreeWidgetItem(top);
                    library->setFont(Cause, bold);
                    library->setFirstColumnSpanned(true);
                }
                parent = library;
                ++library_count;
            }
            auto* row = new QTreeWidgetItem(parent);
            row->setData(Cause, item_role, static_cast<qulonglong>(n));
            row->setText(Cause, text(item.name));
            const auto where = text(item.where.empty() ? item.section : item.where);
            const auto object_name = item.where.empty() ? QString{} : object_names.value(text(item.input));
            row->setText(Where, object_name.isEmpty() ? where : object_name);
            if (!object_name.isEmpty()) row->setToolTip(Where, where);
            row->setText(Change, text(item.change));
            row->setText(Detail, text(item.detail));
            QStringList places;
            if (item.target_rva)
                places.push_back(hex(*item.target_rva));
            if (item.base_rva)
                places.push_back("Linked exe " + hex(*item.base_rva));
            row->setText(Address, places.join(", "));
            row->setToolTip(Cause, text(item.name) + (places.isEmpty() ? QString{} : "\n" + places.join(", ")));
            row->setToolTip(Detail, text(item.detail));
        }
        if (library) {
            library->setText(Cause, QString("Runtime and library · %1").arg(library_count));
            library->setExpanded(true);
        }
        // Causes open; what's long or follows from a setting opens on request.
        top->setExpanded(kind == diff::LinkedTodoGroup::Moves || kind == diff::LinkedTodoGroup::CodeDiffers);
    }
    const auto accounted = text(diff::linked_todo_accounted(report));
    accounted_->setText(accounted.isEmpty() ? QString{} : "Accounted for: " + accounted);
    QStringList classes;
    for (std::size_t n = 0; n != diff::linked_byte_class_count; ++n)
        classes.push_back(text(diff::linked_byte_class_name(static_cast<diff::LinkedByteClass>(n))) + " " + QString::number(report.bytes[n]));
    accounted_->setToolTip(QString("%1\n%2 of %3 differing bytes classified").arg(classes.join(", ")).arg(report.classified()).arg(report.raw_difference_bytes));
    unexplained_->setText(QString("Unexplained bytes: %1").arg(report.unexplained()));
    ui::set_text_tone(*unexplained_, report.unexplained() ? ui::TextTone::Warning : ui::TextTone::Default);
    open_unexplained_->setVisible(report.unexplained() != 0);
    raw_->setText("Raw file " + percent(report.raw_percent));
    image_->setText("Same-address " + percent(report.image_percent));
    masked_->setText("Masked " + percent(report.masked_percent));
}
void LinkedTodoView::open_current()
{
    const auto* row = rows_->currentItem();
    if (!row || !report_ || !on_open)
        return;
    const auto index = row->data(Cause, item_role);
    if (index.isValid())
        on_open(report_->items[index.toULongLong()]);
}
bool LinkedTodoView::copy_if_focused()
{
    if (!rows_->hasFocus() || !rows_->currentItem())
        return false;
    QStringList fields;
    for (int column = 0; column != Columns; ++column)
        fields.push_back(rows_->currentItem()->text(column));
    QApplication::clipboard()->setText(fields.join('\t'));
    return true;
}
} // namespace diffzilla::gui
