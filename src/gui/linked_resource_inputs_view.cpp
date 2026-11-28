#include "linked_resource_inputs_view.hpp"
#include "diff_chrome.hpp"
#include "diff_resource_inputs_json.hpp"
#include "diff_rows.hpp"
#include "resource_preview.hpp"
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
#include <QTabWidget>
#include <QTreeWidget>
#include <QTreeWidgetItemIterator>
#include <QVBoxLayout>
namespace diffzilla::gui
{
namespace
{
using Json = nlohmann::json;
constexpr int KeyRole = Qt::UserRole, InputRole = Qt::UserRole + 1, RecordRole = Qt::UserRole + 2,
              DetailRole = Qt::UserRole + 3, NativeRowRole = Qt::UserRole + 4, ChangedRole = Qt::UserRole + 5;
QString text(const std::string& s) { return QString::fromUtf8(s.data(), static_cast<qsizetype>(s.size())); }
QString value(const Json& j) { return j.is_null() ? "unknown" : text(j.dump()); }
QString verdict(const Json& j) { return j.is_null() ? "unknown" : j.get<bool>() ? "same" : "different"; }
void cell(QTableWidget* t, int r, int c, const QString& s) { t->setItem(r, c, new QTableWidgetItem(s)); }
QString metadata(Json j)
{
    j.erase("records");
    j.erase("rows");
    return text(j.dump(2));
}
const diff::ResourceInputMatch* match(const diff::ResourceInputEvidence& evidence, std::string_view key)
{
    if (!evidence.comparison || !evidence.comparison->inventory_complete)
        return nullptr;
    const auto& rows = evidence.comparison->rows;
    const auto at =
        std::lower_bound(rows.begin(), rows.end(), key, [](const auto& r, std::string_view k) { return r.key < k; });
    return at != rows.end() && at->key == key ? &*at : nullptr;
}
} // namespace
LinkedResourceInputsView::LinkedResourceInputsView(std::function<void(Rva)> navigate, QWidget* parent)
    : QWidget(parent), navigate_(std::move(navigate))
{
    setObjectName("linkedResourceInputsView");
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(ui::compact_margins);
    layout->setSpacing(ui::spacing_compact);
    status_ = new QLabel(this);
    status_->setObjectName("linkedDiffResourceInputsStatus");
    status_->setTextFormat(Qt::PlainText);
    status_->setWordWrap(true);
    layout->addWidget(status_);
    query_ = new QLineEdit(this);
    query_->setObjectName("linkedDiffResourceInputsFilter");
    query_->setMaxLength(4096);
    query_->setPlaceholderText("Filter by the full ID, path, resource key or metadata (case sensitive)");
    layout->addWidget(query_);
    auto* split = new QSplitter(Qt::Vertical, this);
    tabs_ = new QTabWidget(split);
    tabs_->setObjectName("linkedResourceInputTabs");
    matches_ = new QTableWidget(0, 9, this);
    matches_->setObjectName("linkedDiffResourceInputMatches");
    matches_->setHorizontalHeaderLabels({"Resource key", "RES input / record", "RES bytes", "Linked RVA",
                                         "Linked bytes", "Content", "Input occurrences", "Image occurrences",
                                         "Pairing"});
    matches_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    configure_result_table(*matches_);
    matches_->setColumnWidth(0, 280);
    matches_->setColumnWidth(1, 180);
    matches_->horizontalHeader()->setSectionResizeMode(6, QHeaderView::ResizeToContents);
    matches_->horizontalHeader()->setSectionResizeMode(7, QHeaderView::ResizeToContents);
    matches_->horizontalHeader()->setStretchLastSection(true);
    tabs_->addTab(matches_, "Matches");
    records_ = new QTreeWidget(this);
    records_->setObjectName("linkedDiffResourceInputRecords");
    records_->setHeaderLabels({"Input / physical record", "File offset", "Payload offset", "Bytes", "Memory flags",
                               "Data version", "Version", "Characteristics"});
    records_->setColumnWidth(0, 350);
    for (int c = 1; c < 8; ++c)
        records_->setColumnWidth(c, 100);
    tabs_->addTab(records_, "Source records");
    findings_ = new QTableWidget(0, 2, this);
    findings_->setObjectName("linkedDiffResourceInputFindings");
    findings_->setHorizontalHeaderLabels({"Observation", "Value"});
    findings_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    configure_result_table(*findings_);
    findings_->setColumnWidth(0, 420);
    findings_->horizontalHeader()->setStretchLastSection(true);
    tabs_->addTab(findings_, "Findings");
    auto* panel = new QWidget(split);
    auto* bytes_layout = new QVBoxLayout(panel);
    bytes_layout->setContentsMargins(ui::flush_margins);
    preview_status_ = new QLabel(panel);
    preview_status_->setObjectName("linkedDiffResourceInputPreviewStatus");
    preview_status_->setTextFormat(Qt::PlainText);
    preview_status_->setWordWrap(true);
    bytes_layout->addWidget(preview_status_);
    preview_ = new QTableView(panel);
    preview_->setObjectName("linkedDiffResourceInputPreview");
    configure_diff_rows(*preview_);
    preview_->horizontalHeader()->show();
    model_ = new DiffModel(preview_);
    model_->target_title = "RES payload prefix (relative offset)";
    model_->base_title = "Linked payload prefix (relative offset)";
    preview_->setModel(model_);
    delegate_ = new DiffDelegate(*model_, *preview_);
    preview_->setItemDelegate(delegate_);
    bytes_layout->addWidget(preview_, 1);
    details_ = new QPlainTextEdit(split);
    details_->setObjectName("linkedDiffResourceInputDetails");
    details_->setReadOnly(true);
    details_->setMaximumBlockCount(4096);
    split->setSizes({240, 150, 100});
    // This page is rarely open, so it does not set how small the whole window can get.
    split->setMinimumHeight(ui::compact_text_height);
    layout->addWidget(split, 1);
    auto* buttons = new QHBoxLayout;
    for (bool forward : {false, true}) {
        auto* b = new QPushButton(forward ? "Next input difference" : "Previous input difference", this);
        b->setObjectName(forward ? "linkedResourceInputNextDifference" : "linkedResourceInputPreviousDifference");
        buttons->addWidget(b);
        connect(b, &QPushButton::clicked, this, [this, forward] {
            matches_->setFocus();
            difference_if_focused(forward);
        });
    }
    show_ = new QPushButton("Show original resource key", this);
    show_->setObjectName("linkedDiffResourceInputShow");
    buttons->addWidget(show_);
    layout->addLayout(buttons);
    connect(query_, &QLineEdit::textChanged, this, [this] { filter(); });
    connect(records_, &QTreeWidget::currentItemChanged, this, [this] { selection(true); });
    connect(matches_, &QTableWidget::currentCellChanged, this, [this] { selection(false); });
    connect(tabs_, &QTabWidget::currentChanged, this, [this] {
        if (tabs_->currentWidget() == records_)
            selection(true);
        else if (tabs_->currentWidget() == matches_)
            selection(false);
    });
    connect(show_, &QPushButton::clicked, this, [this] {
        if (current_ && original_ && navigate_)
            navigate_(*original_);
    });
    status();
    selection(false);
}
void LinkedResourceInputsView::install(std::shared_ptr<const diff::LinkedWorkbenchSource> source)
{
    if (source_ == source)
        return;
    const auto record_key = records_->currentItem() ? records_->currentItem()->data(0, KeyRole).toString() : QString{};
    const auto* old_match = matches_->item(matches_->currentRow(), 0);
    const auto match_key = old_match ? old_match->data(KeyRole).toString() : QString{};
    const auto old_scroll = matches_->verticalScrollBar()->value(),
               old_record_scroll = records_->verticalScrollBar()->value();
    const QSignalBlocker record_block(records_), match_block(matches_);
    records_->clear();
    matches_->setRowCount(0);
    findings_->setRowCount(0);
    source_ = std::move(source);
    counts_.clear();
    if (!source_) {
        status();
        selection(false);
        return;
    }
    const auto& evidence = source_->resource_inputs();
    if (!evidence.selected) {
        counts_ = "No RES input manifest selected. Use the optional RES input manifest field above.";
        status();
        selection(false);
        return;
    }
    const auto observations = diff::resource_inputs_json(evidence, source_->image().sha256(), 512);
    const auto& captured = observations.at("capture");
    const auto& compared = observations.at("comparison");
    QTreeWidgetItem* selected_record = nullptr;
    if (!captured.is_null()) {
        counts_ = "Inputs " + value(captured.at("input_count")) + ", supplied records " +
                  value(captured.at("record_count")) + ". Image pin " +
                  (captured.at("image_pinned").get<bool>() ? "present" : "absent") + ". ";
        for (const auto& file : captured.at("files")) {
            auto* node = new QTreeWidgetItem(records_, {text(file.at("id").get<std::string>()) + " - " +
                                                        text(file.at("declared_path").get<std::string>())});
            const auto prefix = "file/" + text(diff::import_output_detail::hex(file.at("id").get<std::string>()));
            node->setData(0, KeyRole, prefix);
            node->setData(0, DetailRole, metadata(file));
            node->setExpanded(true);
            if (node->data(0, KeyRole).toString() == record_key)
                selected_record = node;
            for (const auto& r : file.at("records")) {
                auto* item = new QTreeWidgetItem(
                    node, {"[" + value(r.at("index")) + "] " + text(r.at("path").get<std::string>()),
                           "0x" + QString::number(r.at("offset").get<qulonglong>(), 16),
                           "0x" + QString::number(r.at("payload_offset").get<qulonglong>(), 16), value(r.at("size")),
                           "0x" + QString::number(r.at("memory_flags").get<qulonglong>(), 16),
                           value(r.at("data_version")), value(r.at("version")), value(r.at("characteristics"))});
                const auto key = prefix + "/" + text(r.at("key_hex").get<std::string>()) +
                                 (r.at("duplicate_key").get<bool>() ? "/" + value(r.at("index")) : QString{});
                item->setData(0, KeyRole, key);
                item->setData(0, InputRole, QVariant::fromValue<qulonglong>(file.at("index").get<qulonglong>()));
                item->setData(0, RecordRole, QVariant::fromValue<qulonglong>(r.at("index").get<qulonglong>()));
                item->setData(0, DetailRole, text(r.dump(2)));
                if (item->data(0, KeyRole).toString() == record_key)
                    selected_record = item;
            }
        }
        if (!captured.at("presentation").at("rows_complete").get<bool>())
            counts_ += "Only the first source rows are shown. ";
    } else
        counts_ =
            "Could not read the RES inputs: " + text(observations.at("capture_problem").get<std::string>()) + ". ";
    if (!compared.is_null()) {
        for (const auto& [name, v] : compared.items()) {
            if (v.is_array() || v.is_object() || v.is_string())
                continue;
            const auto n = findings_->rowCount();
            findings_->insertRow(n);
            cell(findings_, n, 0, text(name).replace('_', ' '));
            const bool comparison = name.ends_with("_equal") || name == "record_order_compatible";
            cell(findings_, n, 1, comparison ? verdict(v) : v.is_boolean() ? (v.get<bool>() ? "yes" : "no") : value(v));
        }
        int selected = -1;
        for (const auto& r : compared.at("rows")) {
            const auto n = matches_->rowCount();
            matches_->insertRow(n);
            cell(matches_, n, 0, text(r.at("path").get<std::string>()));
            const auto& where = r.at("input");
            cell(matches_, n, 1,
                 where.is_null() ? "unavailable"
                                 : text(where.at("id").get<std::string>()) + " / " + value(where.at("record")));
            cell(matches_, n, 2, where.is_null() ? "unknown" : value(where.at("size")));
            cell(matches_, n, 3,
                 r.at("declared_image_rva").is_null()
                     ? "unavailable"
                     : "0x" + QString::number(r.at("declared_image_rva").get<qulonglong>(), 16));
            cell(matches_, n, 4, value(r.at("declared_image_size")));
            cell(matches_, n, 5, verdict(r.at("content_equal")));
            cell(matches_, n, 6, value(r.at("input_occurrences")));
            cell(matches_, n, 7, value(r.at("image_occurrences")));
            cell(matches_, n, 8,
                 r.at("ambiguous").get<bool>()    ? "ambiguous"
                 : r.at("input_occurrences") == 0 ? "image only"
                 : r.at("image_occurrences") == 0 ? "input only"
                                                  : "paired");
            auto* item = matches_->item(n, 0);
            const auto key = text(r.at("key_hex").get<std::string>());
            item->setData(KeyRole, key);
            item->setData(DetailRole, text(r.dump(2)));
            item->setData(ChangedRole, r.at("content_equal").is_null() || !r.at("content_equal").get<bool>() ||
                                           r.at("ambiguous").get<bool>());
            // Rendered match rows retain their native bounded-prefix indexes.
            item->setData(NativeRowRole, QVariant::fromValue<qulonglong>(static_cast<qulonglong>(n)));
            if (key == match_key)
                selected = n;
        }
        counts_ += "Matched keys " + value(compared.at("matched_keys")) + ", input only " +
                   value(compared.at("input_only_keys")) + ", image only " + value(compared.at("image_only_keys")) +
                   ", ambiguous " + value(compared.at("ambiguous_keys")) + ". ";
        if (!compared.at("presentation").at("rows_complete").get<bool>())
            counts_ += "Only the first match rows are shown. ";
        if (!compared.at("problem").get_ref<const Json::string_t&>().empty())
            counts_ += text(compared.at("problem").get<std::string>()) + ". ";
        if (selected >= 0)
            matches_->setCurrentCell(selected, 0);
        else if (matches_->rowCount())
            matches_->setCurrentCell(0, 0);
    } else
        counts_ += "Comparison unavailable: " + text(observations.at("comparison_problem").get<std::string>()) + ". ";
    if (selected_record)
        records_->setCurrentItem(selected_record);
    else if (records_->topLevelItemCount())
        records_->setCurrentItem(records_->topLevelItem(0));
    matches_->verticalScrollBar()->setValue(old_scroll);
    records_->verticalScrollBar()->setValue(old_record_scroll);
    filter();
    status();
    selection(selecting_record_);
}
void LinkedResourceInputsView::set_current(bool v)
{
    current_ = v;
    status();
    show_->setEnabled(current_ && original_.has_value());
    show_->setToolTip(show_->isEnabled()?QString("Show the original resource in the mapper."):QString("Choose a resource with an address in the original while the comparison is current."));
}
void LinkedResourceInputsView::status()
{
    status_->setText((current_ ? QString{} : QString("Out of date. Waiting for current inputs. ")) + counts_ +
                     "Supplied observations; final link selection unavailable. No masks or score changes.");
}
void LinkedResourceInputsView::filter()
{
    const bool record =
        tabs_->currentWidget() == records_ || (tabs_->currentWidget() == findings_ && selecting_record_);
    const QSignalBlocker record_block(records_), match_block(matches_);
    for (int n = 0; n < matches_->rowCount(); ++n) {
        const auto* item = matches_->item(n, 0);
        matches_->setRowHidden(n, !item->data(DetailRole).toString().contains(query_->text(), Qt::CaseSensitive));
    }
    if (matches_->currentRow() >= 0 && matches_->isRowHidden(matches_->currentRow()))
        matches_->setCurrentCell(-1, -1);
    for (int n = 0; n < records_->topLevelItemCount(); ++n) {
        auto* file = records_->topLevelItem(n);
        const bool parent = file->text(0).contains(query_->text(), Qt::CaseSensitive) ||
                            file->data(0, DetailRole).toString().contains(query_->text(), Qt::CaseSensitive);
        bool visible = parent;
        for (int c = 0; c < file->childCount(); ++c) {
            auto* child = file->child(c);
            const bool hit =
                parent || child->data(0, DetailRole).toString().contains(query_->text(), Qt::CaseSensitive);
            child->setHidden(!hit);
            visible |= hit;
        }
        file->setHidden(!visible);
    }
    if (records_->currentItem() && records_->currentItem()->isHidden())
        records_->setCurrentItem(nullptr);
    selection(record);
}
void LinkedResourceInputsView::selection(bool record)
{
    selecting_record_ = record;
    details_->clear();
    original_.reset();
    show_->setEnabled(false);
    show_->setToolTip("Choose a resource with an address in the original while the comparison is current.");
    model_->install({});
    delegate_->clear_highlight();
    preview_status_->setText(
        "Select a match or physical source record. Prefix limit 4096 bytes; ?? means unavailable backing.");
    if (!source_)
        return;
    const auto& evidence = source_->resource_inputs();
    if (record) {
        const auto* item = records_->currentItem();
        if (!item)
            return;
        details_->setPlainText(item->data(0, DetailRole).toString());
        if (!evidence.capture || !item->data(0, InputRole).isValid())
            return;
        const diff::ResourceInputLocation at{static_cast<std::size_t>(item->data(0, InputRole).toULongLong()),
                                             static_cast<std::size_t>(item->data(0, RecordRole).toULongLong())};
        if (at.input >= evidence.capture->inputs.size() ||
            at.record >= evidence.capture->inputs[at.input].file.records().size())
            return;
        preview(at, match(evidence, evidence.capture->inputs[at.input].file.records()[at.record].key), true);
    } else {
        const auto* item = matches_->item(matches_->currentRow(), 0);
        if (!item || !evidence.comparison)
            return;
        details_->setPlainText(item->data(DetailRole).toString());
        const auto at = static_cast<std::size_t>(item->data(NativeRowRole).toULongLong());
        if (at >= evidence.comparison->rows.size())
            return;
        const auto& row = evidence.comparison->rows[at];
        preview(row.input, &row, false);
    }
}
void LinkedResourceInputsView::preview(std::optional<diff::ResourceInputLocation> where,
                                       const diff::ResourceInputMatch* row, bool explicit_record)
{
    std::vector<std::optional<std::byte>> input_bytes;
    std::optional<ResourcePrefixView> a, b;
    std::optional<diff::LinkedResourcePreview> linked;
    QStringList captions;
    if (where && source_->resource_inputs().capture) {
        const auto& capture = *source_->resource_inputs().capture;
        if (where->input < capture.inputs.size() &&
            where->record < capture.inputs[where->input].file.records().size()) {
            const auto& file = capture.inputs[where->input].file;
            const auto& record = file.records()[where->record];
            const auto bytes = file.payload(where->record).first(std::min<std::size_t>(4096, record.size));
            input_bytes.reserve(bytes.size());
            for (const auto byte : bytes)
                input_bytes.push_back(byte);
            a = ResourcePrefixView{record.size, input_bytes};
            captions << QString("RES: %1/%2 bytes at file offset 0x%3%4")
                            .arg(bytes.size())
                            .arg(record.size)
                            .arg(record.payload_offset, 0, 16)
                            .arg(bytes.size() != record.size ? " (truncated)" : "");
        }
    }
    if (!a)
        captions << "RES: absent or ambiguous (no source winner inferred)";
    if (row && row->image) {
        try {
            linked = source_->read_resource_preview(DiffMaskSide::Base, *row->image);
            b = ResourcePrefixView{linked->declared_size, linked->bytes};
            captions << QString("Linked: %1/%2 bytes at RVA 0x%3%4")
                            .arg(linked->bytes.size())
                            .arg(linked->declared_size)
                            .arg(linked->rva, 0, 16)
                            .arg(linked->truncated ? " (truncated)" : "");
        } catch (const ValidationError& e) {
            captions << "Linked: " + text(e.what());
        }
    } else
        captions << "Linked: absent, ambiguous or unavailable";
    if (explicit_record && row && row->ambiguous)
        captions << "Preview of the selected record only. Which duplicate the linker picked is unknown";
    model_->install(
        resource_preview_result(a, b, row && row->input_occurrences == 0, row && row->image_occurrences == 0));
    preview_status_->setText(captions.join("; ") + ". Prefix only; no full-payload score.");
    if (row && source_->resources().comparison && source_->resources().comparison->inventory_complete &&
        source_->resources().target.layout) {
        const auto& rows = source_->resources().comparison->rows;
        const auto at = std::lower_bound(rows.begin(), rows.end(), std::string_view(row->key),
                                         [](const auto& r, std::string_view key) { return r.key < key; });
        if (at != rows.end() && at->key == row->key && !at->ambiguous && at->target &&
            *at->target < source_->resources().target.layout->data_entries().size()) {
            const auto& geometry = source_->resources().target.layout->data_entries()[*at->target];
            if (geometry.size && geometry.data_rva < source_->original().image_size() &&
                geometry.size <= source_->original().image_size() - geometry.data_rva)
                original_ = Rva{geometry.data_rva};
        }
    }
    show_->setEnabled(current_ && original_.has_value());
    show_->setToolTip(show_->isEnabled()?QString("Show the original resource in the mapper."):QString("Choose a resource with an address in the original while the comparison is current."));
}
bool LinkedResourceInputsView::copy_if_focused()
{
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
    if (focus == records_ || records_->isAncestorOf(focus)) {
        if (const auto* item = records_->currentItem())
            for (int c = 0; c < records_->columnCount(); ++c)
                fields << item->text(c);
    } else if (focus == preview_ || preview_->isAncestorOf(focus)) {
        const auto index = preview_->currentIndex();
        if (index.isValid())
            fields << model_->data(index, Qt::DisplayRole).toString();
    } else {
        auto* table = focus == findings_ || findings_->isAncestorOf(focus) ? findings_ : matches_;
        for (int c = 0; c < table->columnCount(); ++c)
            if (const auto* item = table->item(table->currentRow(), c))
                fields << item->text();
    }
    if (!fields.isEmpty())
        QApplication::clipboard()->setText(fields.join('\t'));
    return true;
}
bool LinkedResourceInputsView::difference_if_focused(bool forward)
{
    auto* focus = QApplication::focusWidget();
    if (!focus || (focus != this && !isAncestorOf(focus)))
        return false;
    tabs_->setCurrentWidget(matches_);
    const int step = forward ? 1 : -1;
    for (int n = matches_->currentRow() < 0 ? (forward ? 0 : matches_->rowCount() - 1) : matches_->currentRow() + step;
         n >= 0 && n < matches_->rowCount(); n += step)
        if (!matches_->isRowHidden(n) && matches_->item(n, 0)->data(ChangedRole).toBool()) {
            matches_->setCurrentCell(n, 0);
            matches_->scrollToItem(matches_->item(n, 0));
            break;
        }
    return true;
}
} // namespace diffzilla::gui
