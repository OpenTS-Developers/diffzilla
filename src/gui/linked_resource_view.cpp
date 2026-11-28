#include "linked_resource_view.hpp"
#include "theme.hpp"
#include "diff_chrome.hpp"
#include "diff_pe_resources_json.hpp"
#include "diff_rows.hpp"
#include "resource_preview.hpp"
#include "linked_resource_inputs_view.hpp"
#include "resource_export_dialog.hpp"
#include <QApplication>
#include <QClipboard>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollBar>
#include <QSignalBlocker>
#include <QSplitter>
#include <QTableWidget>
#include <QToolButton>
#include <QTabWidget>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <algorithm>
namespace diffzilla::gui
{
namespace
{
using Json = nlohmann::json;
constexpr int KeyRole = Qt::UserRole, TargetRole = Qt::UserRole + 1, BaseRole = Qt::UserRole + 2,
              DifferenceRole = Qt::UserRole + 3, DetailRole = Qt::UserRole + 4;
QString text(const std::string& s) { return QString::fromUtf8(s.data(), static_cast<qsizetype>(s.size())); }
QString value(const Json& v) { return v.is_null() ? "unknown" : text(v.dump()); }
QString verdict(const Json& v) { return v.is_null() ? "unknown" : v.get<bool>() ? "same" : "different"; }
QString hex(const Json& v) { return v.is_null() ? "unavailable" : "0x" + QString::number(v.get<qulonglong>(), 16); }
void cell(QTableWidget* table, int row, int column, const QString& value)
{
    table->setItem(row, column, new QTableWidgetItem(value));
}
QTableWidget* table(QWidget* parent, const QStringList& labels, const char* name)
{
    auto* t = new QTableWidget(0, static_cast<int>(labels.size()), parent);
    t->setObjectName(name);
    t->setHorizontalHeaderLabels(labels);
    t->setEditTriggers(QAbstractItemView::NoEditTriggers);
    configure_result_table(*t);
    return t;
}
} // namespace
LinkedResourceView::LinkedResourceView(std::function<void(Rva)> navigate, QWidget* parent)
    : QWidget(parent), navigate_(std::move(navigate))
{
    setObjectName("linkedResourceView");
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(ui::flush_margins);
    layout->setSpacing(ui::no_spacing);
    auto* bar = new QHBoxLayout;
    bar->setContentsMargins(ui::cell_margins);
    bar->setSpacing(ui::spacing_row);
    status_ = new StatusLine(this);
    status_->setObjectName("linkedDiffResourceStatus");
    status_->setTextFormat(Qt::PlainText);
    bar->addWidget(status_, 1);
    query_ = new QLineEdit(this);
    query_->setObjectName("linkedDiffResourceFilter");
    query_->setPlaceholderText("Filter paths, RVAs and states");
    query_->setToolTip("The filter is case-sensitive.");
    query_->setFixedWidth(ui::filter_width);
    bar->addWidget(query_);
    const auto steps = add_step_buttons(*bar, this, [this](bool forward) {
        rows_->setFocus();
        difference_if_focused(forward);
    });
    previous_ = steps.previous;
    next_ = steps.next;
    previous_->setToolTip("Previous resource difference");
    next_->setToolTip("Next resource difference");
    show_ = new QPushButton("Show original payload", this);
    show_->setObjectName("linkedDiffResourceShow");
    show_->setToolTip("Shows this resource's original payload in Mapper while the results are current.");
    bar->addWidget(show_);
    export_ = new QPushButton("Export PE resources…", this);
    export_->setObjectName("linkedDiffResourceExport");
    export_->setToolTip("Prepares a RES build input from the resources read from the image. You review it before anything is saved.");
    export_->setEnabled(false);
    export_->setToolTip(export_->isEnabled() ? QString("Prepares a RES build input from the resources read from the image. You review it before anything is saved.") : QString("Compare the image resources before preparing a RES build input."));
    bar->addWidget(export_);
    connect(export_, &QPushButton::clicked, this, &LinkedResourceView::open_export);
    layout->addLayout(bar);
    split_ = new QSplitter(Qt::Vertical, this);
    tabs_ = new QTabWidget(split_);
    tabs_->setObjectName("linkedResourceTabs");
    tabs_->setDocumentMode(true);
    rows_ = table(this,
                  {"Resource key", "Original RVA", "Original bytes", "Linked RVA", "Linked bytes", "Content",
                   "Placement", "Codepage", "Reserved"},
                  "linkedDiffResources");
    set_empty_text(*rows_, "Neither the original nor the linked exe has resources.");
    rows_->setColumnWidth(0, 320);
    rows_->horizontalHeader()->setSortIndicator(0, Qt::AscendingOrder);
    for (int c = 1; c < 9; ++c)
        rows_->setColumnWidth(c, 100);
    tabs_->addTab(rows_, "By key");
    comparisons_ = table(this, {"Independent finding", "Result"}, "linkedDiffResourceComparisons");
    comparisons_->setColumnWidth(0, 330);
    tabs_->addTab(comparisons_, "Findings");
    structure_ = new QTreeWidget(this);
    structure_->setObjectName("linkedDiffResourceStructure");
    structure_->setHeaderLabels(
        {"Side / unique node / edge", "Directory-relative offset", "Raw name", "Raw target / fields"});
    structure_->setColumnWidth(0, 340);
    structure_->setColumnWidth(1, 170);
    structure_->setColumnWidth(2, 150);
    tabs_->addTab(structure_, "Structure");
    statistics_ = table(this, {"Measurement / object", "Original", "Linked"}, "linkedDiffResourceStatistics");
    statistics_->setColumnWidth(0, 330);
    tabs_->addTab(statistics_, "Statistics");
    inputs_ = new LinkedResourceInputsView(navigate_, this);
    tabs_->addTab(inputs_, "RES inputs");
    auto* preview_page = new QWidget(split_);
    auto* preview_layout = new QVBoxLayout(preview_page);
    preview_layout->setContentsMargins(ui::flush_margins);
    preview_layout->setSpacing(ui::no_spacing);
    preview_status_ = new ElidedLabel(preview_page);
    preview_status_->setObjectName("linkedDiffResourcePreviewStatus");
    preview_status_->setTextFormat(Qt::PlainText);
    preview_status_->setContentsMargins(ui::cell_margins);
    preview_layout->addWidget(preview_status_);
    preview_ = new QTableView(preview_page);
    preview_->setObjectName("linkedDiffResourcePreview");
    configure_diff_rows(*preview_);
    preview_->horizontalHeader()->show();
    model_ = new DiffModel(preview_);
    model_->target_title = "Original payload prefix (relative offset)";
    model_->base_title = "Linked payload prefix (relative offset)";
    preview_->setModel(model_);
    delegate_ = new DiffDelegate(*model_, *preview_);
    preview_->setItemDelegate(delegate_);
    preview_layout->addWidget(preview_, 1);
    details_ = new QPlainTextEdit(split_);
    details_->setObjectName("linkedDiffResourceDetails");
    details_->setFrameShape(QFrame::NoFrame);
    details_->setReadOnly(true);
    details_->setMaximumBlockCount(4096);
    // Details stay collapsed until View > Details or a drag on the handle opens them, and collapsed they ask for no room.
    details_->setSizePolicy(details_->sizePolicy().horizontalPolicy(), QSizePolicy::Ignored);
    split_->setSizes({300, 260, 0});
    layout->addWidget(split_, 1);
    connect(tabs_, &QTabWidget::currentChanged, this, [this, preview_page, bar] {
        const bool pe = tabs_->currentWidget() != inputs_;
        query_->setVisible(pe);
        preview_page->setVisible(pe);
        details_->setVisible(pe && !no_resources_);
        for (int n = 0; n < bar->count(); ++n)
            if (auto* widget = bar->itemAt(n)->widget())
                widget->setVisible(pe);
        status();
    });
    connect(query_, &QLineEdit::textChanged, this, [this] { filter(); });
    connect(rows_, &QTableWidget::currentCellChanged, this, [this] { selection(); });
    connect(show_, &QPushButton::clicked, this, [this] {
        if (current_ && original_rva_ && navigate_)
            navigate_(*original_rva_);
    });
    status();
    selection();
}
LinkedResourceView::~LinkedResourceView()
{
    delete exporter_.data(); // Stop workers while this view and its source context still exist.
}
void LinkedResourceView::set_details_open(bool open)
{
    if (details_open_ == open)
        return;
    details_open_ = open;
    auto sizes = split_->sizes();
    sizes[2] = open ? 140 : 0;
    split_->setSizes(sizes);
}
void LinkedResourceView::open_export()
{
    if (!current_ || !source_ || no_resources_) return;
    if (exporter_) exporter_->set_source(source_);
    if (!exporter_) exporter_ = new ResourceExportDialog(source_, this);
    exporter_->set_current(true);
    exporter_->show();
    exporter_->raise();
    exporter_->activateWindow();
}
void LinkedResourceView::install(std::shared_ptr<const diff::LinkedWorkbenchSource> source)
{
    if (source_ == source)
        return;
    if (exporter_) exporter_->set_current(false);
    const auto* previous = rows_->item(rows_->currentRow(), 0);
    const auto key = previous ? previous->data(KeyRole).toString() : QString{};
    const auto scroll = rows_->verticalScrollBar()->value();
    const QSignalBlocker block(rows_);
    rows_->setSortingEnabled(false);
    rows_->setRowCount(0);
    comparisons_->setRowCount(0);
    statistics_->setRowCount(0);
    structure_->clear();
    source_ = std::move(source);
    if (exporter_) exporter_->set_source(source_);
    inputs_->install(source_);
    counts_.clear();
    no_resources_ = false;
    if (!source_) {
        status();
        selection();
        return;
    }
    const auto observations =
        diff::pe_resources_json(source_->resources(), source_->original().sha256(), source_->image().sha256(), 512);
    const auto& comparison = observations.at("comparison");
    no_resources_ = !comparison.is_null() &&
        comparison.at("matched_resources") == 0 &&
        comparison.at("target_only_resources") == 0 &&
        comparison.at("base_only_resources") == 0 &&
        comparison.at("problem").get_ref<const Json::string_t&>().empty();
    if (no_resources_ && tabs_->currentWidget() != inputs_)
        tabs_->setCurrentWidget(rows_);
    for (auto* page : {static_cast<QWidget*>(comparisons_), static_cast<QWidget*>(structure_),
                       static_cast<QWidget*>(statistics_)})
        tabs_->setTabVisible(tabs_->indexOf(page), !no_resources_);
    rows_->horizontalHeader()->setVisible(!no_resources_);
    split_->widget(1)->setVisible(tabs_->currentWidget() != inputs_);
    preview_->horizontalHeader()->setVisible(!no_resources_);
    details_->setVisible(!no_resources_ && tabs_->currentWidget() != inputs_);
    export_->setEnabled(current_ && !no_resources_);
    if (!comparison.is_null()) {
        // What differs comes first. What agrees stays below it, in the order the report has it.
        std::size_t findings_differ = 0;
        for (const bool wanted : {true, false})
            for (const auto& [name, result] : comparison.items()) {
                if (!name.ends_with("_equal"))
                    continue;
                const auto word = verdict(result);
                const bool differs = word != QLatin1String("same") && word != QLatin1String("yes") && word != QLatin1String("equal");
                if (differs != wanted)
                    continue;
                findings_differ += differs;
                const auto n = comparisons_->rowCount();
                comparisons_->insertRow(n);
                cell(comparisons_, n, 0, text(name).replace('_', ' '));
                cell(comparisons_, n, 1, word);
            }
        tabs_->setTabText(tabs_->indexOf(comparisons_), findings_differ ? QString("Findings · %1 differ").arg(findings_differ) : QStringLiteral("Findings"));
        int selected = -1;
        const auto row_changed = [](const auto& row) {
            bool changed = row.at("ambiguous").template get<bool>();
            for (const auto* k : {"content_equal", "declared_layout_equal", "codepage_equal", "reserved_equal"})
                changed |= row.at(k).is_null() || !row.at(k).template get<bool>();
            return changed;
        };
        std::vector<const Json*> ordered;
        std::size_t rows_differ = 0;
        for (const bool wanted : {true, false})
            for (const auto& row : comparison.at("rows"))
                if (row_changed(row) == wanted) {
                    ordered.push_back(&row);
                    rows_differ += wanted;
                }
        tabs_->setTabText(tabs_->indexOf(rows_), rows_differ ? QString("By key · %1 differ").arg(rows_differ) : QStringLiteral("By key"));
        for (const auto* row_pointer : ordered) {
            const auto& row = *row_pointer;
            const auto n = rows_->rowCount();
            rows_->insertRow(n);
            cell(rows_, n, 0, text(row.at("path").get<std::string>()));
            auto* item = rows_->item(n, 0);
            item->setData(KeyRole, text(row.at("key_hex").get<std::string>()));
            item->setData(DetailRole, text(row.dump(2)));
            bool changed = row.at("ambiguous").get<bool>();
            for (const auto* k : {"content_equal", "declared_layout_equal", "codepage_equal", "reserved_equal"})
                changed |= row.at(k).is_null() || !row.at(k).get<bool>();
            item->setData(DifferenceRole, changed);
            if (item->data(KeyRole).toString() == key)
                selected = n;
            int side_index = 0;
            for (const auto* side : {"target", "base"}) {
                const auto& index = row.at(side_index == 0 ? "target_data_index" : "base_data_index");
                QString rva = "absent", bytes = "0";
                if (row.at("ambiguous").get<bool>())
                    rva = bytes = "ambiguous";
                else if (!index.is_null()) {
                    const auto i = index.get<std::size_t>();
                    const auto& capture = side_index == 0 ? source_->resources().target : source_->resources().base;
                    if (capture.layout && i < capture.layout->data_entries().size()) {
                        const auto& d = capture.layout->data_entries()[i];
                        rva = "0x" + QString::number(d.data_rva, 16);
                        bytes = QString::number(d.size);
                        item->setData(side_index == 0 ? TargetRole : BaseRole, QVariant::fromValue<qulonglong>(i));
                    }
                }
                cell(rows_, n, 1 + side_index * 2, rva);
                cell(rows_, n, 2 + side_index * 2, bytes);
                ++side_index;
                (void)side;
            }
            for (int c = 0;
                 const auto* k : {"content_equal", "declared_layout_equal", "codepage_equal", "reserved_equal"}) {
                cell(rows_, n, 5 + c, row.at("ambiguous").get<bool>() ? "ambiguous" : verdict(row.at(k)));
                ++c;
            }
        }
        counts_ =
            "Matched occurrences " + value(comparison.at("matched_resources")) + ", original only " +
            value(comparison.at("target_only_resources")) + ", linked only " +
            value(comparison.at("base_only_resources")) + "; equal/different/unknown payloads " +
            value(comparison.at("equal_payloads")) + "/" + value(comparison.at("different_payloads")) + "/" +
            value(comparison.at("unknown_payloads")) + ". Displayed key rows " + QString::number(rows_->rowCount()) +
            (comparison.at("presentation").at("rows_complete").get<bool>() ? " (complete)." : " (first entries only).");
        if (!comparison.at("problem").get_ref<const Json::string_t&>().empty())
            counts_ += " " + text(comparison.at("problem").get<std::string>());
        if (selected >= 0)
            rows_->setCurrentCell(selected, 0);
        else if (rows_->rowCount())
            rows_->setCurrentCell(0, 0);
    } else
        counts_ = text(observations.at("comparison_problem").get<std::string>());
    for (const auto* side : {"target", "base"}) {
        const auto& capture = observations.at(side);
        const auto label = QString(side) == "target" ? QString("Original") : QString("Linked");
        auto* top = new QTreeWidgetItem(structure_, {label});
        top->setExpanded(true);
        top->setToolTip(0, text(capture.dump(2)).left(65536));
        if (!diff::import_output_detail::is_text(capture.at("state"), "captured")) {
            top->setText(1, "unavailable");
            counts_ += " " + label + ": " + text(capture.at("problem").get<std::string>());
            continue;
        }
        top->setText(1, text(capture.at("graph_state").get<std::string>()));
        counts_ += " " + label + " graph: " + top->text(1) + ".";
        if (!capture.at("problem").get_ref<const Json::string_t&>().empty())
            counts_ += " " + text(capture.at("problem").get<std::string>());
        for (const auto& d : capture.at("directories")) {
            auto metadata = d;
            metadata.erase("entries");
            auto* node = new QTreeWidgetItem(
                top, {"Directory [" + value(d.at("index")) + "]", hex(d.at("offset")), {}, text(metadata.dump())});
            for (const auto& edge : d.at("entries")) {
                const auto& name = edge.at("name");
                const auto spelling = name.at("id").is_null()
                                          ? "UTF16LE:" + text(name.at("utf16le_hex").get<std::string>())
                                          : "#" + value(name.at("id"));
                auto* e =
                    new QTreeWidgetItem(node, {spelling, hex(edge.at("offset")), hex(edge.at("raw_name")),
                                               (edge.at("subdirectory").get<bool>() ? "directory [" : "data [") +
                                                   value(edge.at("target_index")) + "] " + hex(edge.at("raw_target"))});
                e->setToolTip(0, text(edge.dump(2)));
            }
        }
        for (const auto& d : capture.at("data_entries")) {
            auto* node = new QTreeWidgetItem(
                top, {"Data [" + value(d.at("index")) + "]", hex(d.at("offset")), hex(d.at("rva")), text(d.dump())});
            node->setToolTip(0, text(d.dump(2)));
        }
        if (!capture.at("presentation").at("rows_complete").get<bool>())
            counts_ += " " + label + " structure shows the first entries only.";
    }
    const auto& a = observations.at("target");
    const auto& b = observations.at("base");
    const auto* stats = a.contains("statistics") && !a.at("statistics").is_null()   ? &a.at("statistics")
                        : b.contains("statistics") && !b.at("statistics").is_null() ? &b.at("statistics")
                                                                                    : nullptr;
    if (stats)
        for (const auto& [name, unused] : stats->items()) {
            const auto n = statistics_->rowCount();
            statistics_->insertRow(n);
            cell(statistics_, n, 0, text(name).replace('_', ' '));
            int c = 1;
            for (const auto* side : {&a, &b}) {
                cell(statistics_, n, c++,
                     side->contains("statistics") && !side->at("statistics").is_null()
                         ? value(side->at("statistics").at(name))
                         : "unknown");
            }
            (void)unused;
        }
    rows_->sortItems(0, Qt::AscendingOrder);
    rows_->setSortingEnabled(true);
    rows_->verticalScrollBar()->setValue(scroll);
    filter();
    status();
    selection();
}
void LinkedResourceView::set_current(bool value)
{
    current_ = value;
    inputs_->set_current(value);
    export_->setEnabled(current_ && source_ && !no_resources_);
    export_->setToolTip(export_->isEnabled() ? QString("Opens a review of the resources to export.")
                               : no_resources_ ? QString("Neither executable has resources to export.")
                                               : QString("Compare resources before preparing a RES build input."));
    if (exporter_) exporter_->set_current(value && exporter_->uses_source(source_));
    status();
    show_->setEnabled(current_ && original_rva_.has_value());
    show_->setToolTip(show_->isEnabled() ? QString("Shows this resource's original payload in Mapper while the results are current.") : QString("Choose a resource with an address in the original while this comparison is current."));
}
void LinkedResourceView::status()
{
    status_->setVisible(tabs_->currentWidget() != inputs_ && (!no_resources_ || !current_));
    if (no_resources_) {
        status_->setText(current_ ? "Neither the original nor the linked exe has resources."
                                  : "These resource results are out of date. The last comparison found no resources.");
        set_warning_text(*status_, !current_);
        return;
    }
    status_->setText((current_ ? QString{} : QString("These resource results are out of date. ")) + counts_ +
                     "\nIndependent resource findings; no masks or score changes. Declared-byte sums and distinct RVA "
                     "unions have different units.");
    set_warning_text(*status_, !current_);
}
void LinkedResourceView::filter()
{
    for (int n = 0; n < rows_->rowCount(); ++n) {
        QString fields;
        for (int c = 0; c < rows_->columnCount(); ++c)
            fields += rows_->item(n, c)->text() + '\t';
        rows_->setRowHidden(n, !fields.contains(query_->text(), Qt::CaseSensitive));
    }
    if (rows_->currentRow() >= 0 && rows_->isRowHidden(rows_->currentRow()))
        rows_->setCurrentCell(-1, -1);
    previous_->setEnabled(rows_->rowCount() != 0);
    next_->setEnabled(rows_->rowCount() != 0);
}
void LinkedResourceView::selection()
{
    original_rva_.reset();
    show_->setEnabled(false);
    show_->setToolTip(show_->isEnabled() ? QString("Shows this resource's original payload in Mapper while the results are current.") : QString("Choose a resource with an address in the original while this comparison is current."));
    delegate_->clear_highlight();
    model_->install({});
    details_->clear();
    preview_status_->setText(rows_->rowCount() == 0
        ? QString{}
        : QString("Select a resource. Payload preview is limited to 4096 bytes per side; unknown backing is ??."));
    preview_status_->setVisible(rows_->rowCount() != 0);
    const auto* item = rows_->item(rows_->currentRow(), 0);
    if (!source_ || !item)
        return;
    details_->setPlainText(item->data(DetailRole).toString());
    std::optional<diff::LinkedResourcePreview> a, b;
    QStringList captions;
    for (int side = 0; side < 2; ++side) {
        const auto index = item->data(side == 0 ? TargetRole : BaseRole);
        const auto name = side == 0 ? QString("Original") : QString("Linked");
        if (!index.isValid()) {
            captions << name + ": absent or ambiguous (no inferred pairing)";
            continue;
        }
        try {
            auto p = source_->read_resource_preview(side == 0 ? DiffMaskSide::Target : DiffMaskSide::Base,
                                                    index.toULongLong());
            const auto& capture = side == 0 ? source_->resources().target : source_->resources().base;
            if (capture.layout && p.data_index < capture.layout->data_entries().size()) {
                const auto& record = capture.layout->data_entries()[p.data_index];
                details_->appendPlainText(
                    name + QString(" data[%1]: codepage %2, reserved 0x%3, payload state %4, SHA-256 %5")
                               .arg(p.data_index)
                               .arg(record.codepage)
                               .arg(record.reserved, 0, 16)
                               .arg(text(std::string(pe_resource_state_name(record.payload_state))))
                               .arg(record.payload_sha256 ? text(*record.payload_sha256) : QString("unavailable")));
            }
            const auto known =
                std::count_if(p.bytes.begin(), p.bytes.end(), [](const auto& x) { return x.has_value(); });
            captions << name + QString(": %1/%2 declared bytes, %3 initialized%4 at RVA 0x%5")
                                   .arg(p.bytes.size())
                                   .arg(p.declared_size)
                                   .arg(known)
                                   .arg(p.truncated ? " (prefix truncated)" : "")
                                   .arg(p.rva, 0, 16);
            if (side == 0) {
                if (p.declared_size)
                    original_rva_ = Rva{p.rva};
                a = std::move(p);
            } else
                b = std::move(p);
        } catch (const std::bad_alloc&) {
            throw;
        } catch (const ValidationError& e) {
            captions << name + ": " + text(e.what());
        }
    }
    model_->install(
        resource_preview_result(a ? std::optional<ResourcePrefixView>{{a->declared_size, a->bytes}} : std::nullopt,
                                b ? std::optional<ResourcePrefixView>{{b->declared_size, b->bytes}} : std::nullopt,
                                !item->data(TargetRole).isValid(), !item->data(BaseRole).isValid()));
    preview_status_->setText(captions.join("; ") +
                             ". Prefix only; full-payload verdicts are above. ?? has no initialized backing.");
    show_->setEnabled(current_ && original_rva_.has_value());
    show_->setToolTip(show_->isEnabled() ? QString("Shows this resource's original payload in Mapper while the results are current.") : QString("Choose a resource with an address in the original while this comparison is current."));
}
bool LinkedResourceView::copy_if_focused()
{
    if (inputs_->copy_if_focused())
        return true;
    auto* focus = QApplication::focusWidget();
    if (!focus || (focus != this && !isAncestorOf(focus)))
        return false;
    if (auto* edit = qobject_cast<QLineEdit*>(focus)) {
        edit->copy();
        return true;
    }
    if (auto* edit = qobject_cast<QPlainTextEdit*>(focus)) {
        edit->copy();
        return true;
    }
    QStringList fields;
    if (focus == preview_ || preview_->isAncestorOf(focus)) {
        const auto index = preview_->currentIndex();
        if (index.isValid())
            fields << model_->data(index, Qt::DisplayRole).toString();
    } else if (focus == structure_ || structure_->isAncestorOf(focus)) {
        const auto* item = structure_->currentItem();
        if (item)
            for (int c = 0; c < structure_->columnCount(); ++c)
                fields << item->text(c);
    } else {
        auto* table = focus == comparisons_ || comparisons_->isAncestorOf(focus) ? comparisons_
                      : focus == statistics_ || statistics_->isAncestorOf(focus) ? statistics_
                                                                                 : rows_;
        for (int c = 0; c < table->columnCount(); ++c)
            if (const auto* item = table->item(table->currentRow(), c))
                fields << item->text();
    }
    if (!fields.isEmpty())
        QApplication::clipboard()->setText(fields.join('\t'));
    return true;
}
bool LinkedResourceView::difference_if_focused(bool forward)
{
    if (inputs_->difference_if_focused(forward))
        return true;
    auto* focus = QApplication::focusWidget();
    if (!focus || (focus != this && !isAncestorOf(focus)))
        return false;
    tabs_->setCurrentWidget(rows_);
    const int step = forward ? 1 : -1;
    for (int n = rows_->currentRow() < 0 ? (forward ? 0 : rows_->rowCount() - 1) : rows_->currentRow() + step;
         n >= 0 && n < rows_->rowCount(); n += step) {
        if (!rows_->isRowHidden(n) && rows_->item(n, 0)->data(DifferenceRole).toBool()) {
            rows_->setCurrentCell(n, 0);
            rows_->scrollToItem(rows_->item(n, 0));
            break;
        }
    }
    return true;
}
} // namespace diffzilla::gui
