#include "resource_export_dialog.hpp"
#include "diff_chrome.hpp"
#include "disclosure.hpp"
#include "latest_task_runner.hpp"
#include "output_read_coordinator.hpp"
#include "resource_record_draft.hpp"
#include "diff_linked_workbench.hpp"
#include <QApplication>
#include <QClipboard>
#include <QCloseEvent>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFormLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSplitter>
#include <QSignalBlocker>
#include <QTableWidget>
#include <QVBoxLayout>
#include <algorithm>
namespace diffzilla::gui
{
namespace
{
QString text(const std::string& value) { return QString::fromUtf8(value.data(), static_cast<qsizetype>(value.size())); }
std::uint32_t number(const QString& input, std::uint64_t maximum)
{
    const auto value = input.trimmed();
    bool ok = false;
    const auto parsed = value.toULongLong(&ok, value.startsWith("0x", Qt::CaseInsensitive) ? 16 : 10);
    if (!ok || value.startsWith('-') || parsed > maximum)
        throw ValidationError("Enter unsigned decimal or 0x hexadecimal values within each field's width");
    return static_cast<std::uint32_t>(parsed);
}
} // namespace
ResourceExportDialog::ResourceExportDialog(std::shared_ptr<const diff::LinkedWorkbenchSource> source, QWidget* parent)
    : QDialog(parent), source_owner_(std::move(source)), runner_(std::make_unique<LatestTaskRunner>("resource-export"))
{
    setObjectName("resourceExportDialog");
    setAttribute(Qt::WA_DeleteOnClose);
    setWindowTitle("Export a RES proposal");
    resize(1150, 880);
    auto* layout = new QVBoxLayout(this);
    auto* explanation =
        new QLabel("Choose defaults for the RES headers and an ordering proposal. The original RC order "
                   "and the linker's final selection are unknown. Fields from the PE image are shown only in the review report.",
                   this);
    explanation->setTextFormat(Qt::PlainText);
    explanation->setWordWrap(true);
    layout->addWidget(explanation);
    auto* form = new QFormLayout;
    side_ = new QComboBox(this);
    side_->setObjectName("resourceExportSide");
    side_->addItems({"Original image", "Linked image"});
    form->addRow("Source", side_);
    order_ = new QComboBox(this);
    order_->setObjectName("resourceExportOrder");
    order_->addItems({"Declared RVA (proposal)", "Lookup-tree order (proposal)", "Edited record order"});
    order_->setToolTip("Choosing an automatic proposal restores all source records. Header overrides still apply.");
    form->addRow("Record order", order_);
    const char* names[]{"resourceExportDataVersion", "resourceExportVersion", "resourceExportCharacteristics",
                        "resourceExportFlags"};
    const char* labels[]{"Data version (32 bits)", "Resource version (32 bits)", "Characteristics (32 bits)",
                         "Memory flags (16 bits)"};
    for (std::size_t n = 0; n < fields_.size(); ++n) {
        fields_[n] = new QLineEdit(n == 3 ? "0x30" : "0", this);
        fields_[n]->setObjectName(names[n]);
        fields_[n]->setMaxLength(32);
        form->addRow(labels[n], fields_[n]);
        connect(fields_[n], &QLineEdit::textChanged, this, [this] { invalidate("Defaults changed; prepare again."); });
    }
    layout->addLayout(form);
    status_ = new QLabel("Prepare a proposal from the current source.", this);
    status_->setObjectName("resourceExportStatus");
    status_->setTextFormat(Qt::PlainText);
    status_->setWordWrap(true);
    layout->addWidget(status_);
    summary_ = new QLabel(this);
    summary_->setObjectName("resourceExportSummary");
    summary_->setTextFormat(Qt::PlainText);
    summary_->setWordWrap(true);
    summary_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    layout->addWidget(summary_);
    hashes_ = new QLabel(this);
    hashes_->setObjectName("resourceExportHashes");
    hashes_->setTextFormat(Qt::PlainText);
    hashes_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    layout->addWidget(make_disclosure("Technical details", "resourceExportTechnicalToggle", *hashes_, this));
    layout->addWidget(hashes_);
    record_status_ = new QLabel("Prepare a proposal to edit its records.", this);
    record_status_->setObjectName("resourceRecordStatus");
    record_status_->setTextFormat(Qt::PlainText);
    record_status_->setWordWrap(true);
    layout->addWidget(record_status_);
    auto* record_buttons = new QHBoxLayout;
    const auto record_button = [&](const char* label, const char* name) {
        auto* button = new QPushButton(label, this);
        button->setObjectName(name);
        record_buttons->addWidget(button);
        return button;
    };
    record_edit_ = record_button("Edit headers…", "resourceRecordEdit");
    record_inherit_ = record_button("Use global headers", "resourceRecordInherit");
    record_omit_ = record_button("Omit", "resourceRecordOmit");
    record_up_ = record_button("Move up", "resourceRecordUp");
    record_down_ = record_button("Move down", "resourceRecordDown");
    record_reset_ = record_button("Reset record draft", "resourceRecordReset");
    record_reset_->setToolTip(
        "Clear record selection, headers and local undo history for this source. Global defaults are unchanged.");
    layout->addLayout(record_buttons);
    auto* history_buttons = new QHBoxLayout;
    record_undo_ = new QPushButton("Undo record edit", this);
    record_redo_ = new QPushButton("Redo record edit", this);
    record_undo_->setObjectName("resourceRecordUndo");
    record_redo_->setObjectName("resourceRecordRedo");
    history_buttons->addWidget(record_undo_);
    history_buttons->addWidget(record_redo_);
    history_buttons->addStretch();
    layout->addLayout(history_buttons);
    auto* split = new QSplitter(Qt::Vertical, this);
    rows_ = new QTableWidget(0, 9, split);
    rows_->setObjectName("resourceExportRows");
    rows_->setHorizontalHeaderLabels({"Resource key", "Source RVA", "Bytes", "Language", "PE codepage", "PE reserved",
                                      "Payload SHA-256", "Entry offsets (type / name / language)",
                                      "Authored RES headers"});
    rows_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    configure_result_table(*rows_);
    rows_->setColumnWidth(0, 250);
    rows_->setColumnWidth(6, 220);
    rows_->setColumnWidth(7, 260);
    rows_->setColumnWidth(8, 320);
    rows_->horizontalHeader()->setSectionsMovable(true);
    rows_->horizontalHeader()->moveSection(8, 4);
    rows_->setColumnHidden(6, true);
    add_column_menu(*rows_, 1, 8);
    report_ = new QPlainTextEdit(split);
    report_->setObjectName("resourceExportReport");
    report_->setReadOnly(true);
    split->setSizes({230, 170});
    layout->addWidget(split, 1);
    auto* buttons = new QHBoxLayout;
    prepare_ = new QPushButton("Prepare RES", this);
    prepare_->setObjectName("resourceExportPrepare");
    save_ = new QPushButton("Save RES…", this);
    ui::set_primary(*save_);
    save_->setObjectName("resourceExportSave");
    cancel_ = new QPushButton("Cancel work", this);
    cancel_->setObjectName("resourceExportCancel");
    copy_ = new QPushButton("Copy review report", this);
    copy_->setObjectName("resourceExportCopy");
    auto* close = new QPushButton("Close", this);
    for (auto* button : {prepare_, save_, cancel_, copy_, close})
        buttons->addWidget(button);
    layout->addLayout(buttons);
    connect(prepare_, &QPushButton::clicked, this, &ResourceExportDialog::prepare);
    connect(save_, &QPushButton::clicked, this, &ResourceExportDialog::choose_save);
    connect(cancel_, &QPushButton::clicked, this, [this] { invalidate("Cancelled work; prepare again to save."); });
    connect(copy_, &QPushButton::clicked, this, [this] { QApplication::clipboard()->setText(report_->toPlainText()); });
    connect(close, &QPushButton::clicked, this, &QDialog::close);
    connect(rows_, &QTableWidget::currentCellChanged, this, [this] { actions(); });
    connect(record_edit_, &QPushButton::clicked, this, &ResourceExportDialog::edit_record_headers);
    connect(record_inherit_, &QPushButton::clicked, this, &ResourceExportDialog::inherit_record_headers);
    connect(record_omit_, &QPushButton::clicked, this, &ResourceExportDialog::omit_record);
    connect(record_up_, &QPushButton::clicked, this, [this] { move_record(-1); });
    connect(record_down_, &QPushButton::clicked, this, [this] { move_record(1); });
    connect(record_reset_, &QPushButton::clicked, this, &ResourceExportDialog::reset_record_draft);
    connect(record_undo_, &QPushButton::clicked, this, [this] { record_history(false); });
    connect(record_redo_, &QPushButton::clicked, this, [this] { record_history(true); });
    connect(side_, &QComboBox::currentIndexChanged, this,
            [this] { invalidate("Source choice changed; prepare again."); });
    connect(order_, &QComboBox::currentIndexChanged, this, &ResourceExportDialog::order_changed);
    suspended_ = qApp->applicationState() != Qt::ApplicationActive;
    connect(qApp, &QGuiApplication::applicationStateChanged, this, [this](Qt::ApplicationState state) {
        suspended_ = state != Qt::ApplicationActive;
        if (suspended_)
            current_ = false;
        invalidate(suspended_ ? "Focus left diffzilla; prepare after focus returns."
                              : "Focus returned; prepare again.");
    });
    connect(&output_reads(), &OutputReadCoordinator::buildActivityChanged, this, [this](bool active) {
        if (active)
            current_ = false;
        invalidate(active ? "Waiting for approved builds." : "Build finished. Refresh the source before preparing a proposal.");
    });
    output_reads().register_reader(this, [this] { return !runner_->active(); });
    actions();
}
ResourceExportDialog::~ResourceExportDialog()
{
    closing_ = true;
    if (save_gate_)
        save_gate_->cancel();
    runner_.reset(); // Stop/join before build admission or source owner release.
    output_reads().remove_reader(this);
}
bool ResourceExportDialog::uses_source(const std::shared_ptr<const diff::LinkedWorkbenchSource>& source) const noexcept
{
    return source_owner_ == source;
}
void ResourceExportDialog::set_source(std::shared_ptr<const diff::LinkedWorkbenchSource> source)
{
    if (uses_source(source))
        return;
    current_ = false;
    invalidate("The source changed. Refresh, then prepare the proposal again.");
    source_owner_ = std::move(source);
    actions();
}
bool ResourceExportDialog::may_act() const
{
    return !closing_ && current_ && !suspended_ && !output_reads().building();
}
DiffMaskSide ResourceExportDialog::selected_side() const noexcept
{
    return side_->currentIndex() == 0 ? DiffMaskSide::Target : DiffMaskSide::Base;
}
bool ResourceExportDialog::draft_current() const
{
    if (!record_draft_ || !source_owner_ || !may_act())
        return false;
    const auto& image = selected_side() == DiffMaskSide::Target ? source_owner_->original() : source_owner_->image();
    return record_draft_->matches(selected_side(), image.sha256());
}
ResourceHeaderDefaults ResourceExportDialog::default_headers() const
{
    return {number(fields_[0]->text(), UINT32_MAX), number(fields_[1]->text(), UINT32_MAX),
            number(fields_[2]->text(), UINT32_MAX), static_cast<std::uint16_t>(number(fields_[3]->text(), 65535))};
}
std::optional<ResourceRoute> ResourceExportDialog::selected_route() const
{
    const auto n = rows_->currentRow();
    if (!record_draft_ || n < 0 || static_cast<std::size_t>(n) >= record_draft_->routes().size())
        return {};
    return record_draft_->routes()[static_cast<std::size_t>(n)];
}
void ResourceExportDialog::sync_order()
{
    if (!record_draft_)
        return;
    const QSignalBlocker blocked(order_);
    order_->setCurrentIndex(record_draft_->explicit_selection()                              ? 2
                            : record_draft_->basis() == ResourceExtractionOrder::DeclaredRva ? 0
                                                                                             : 1);
}
void ResourceExportDialog::render_records(std::optional<ResourceRoute> selected)
{
    const QSignalBlocker blocked(rows_);
    rows_->setRowCount(0);
    if (!record_draft_) {
        actions();
        return;
    }
    const auto routes = record_draft_->routes();
    for (std::size_t n = 0; n < std::min(std::size_t{512}, routes.size()); ++n) {
        rows_->insertRow(static_cast<int>(n));
        const auto* metadata = record_draft_->row(routes[n]);
        for (int column = 0; column < 9; ++column) {
            QString value;
            if (column == 8) {
                const auto headers = record_draft_->header(routes[n]);
                value = headers ? QString("Override: flags 0x%1; data %2; version %3; characteristics 0x%4")
                                      .arg(headers->memory_flags, 0, 16)
                                      .arg(headers->data_version)
                                      .arg(headers->version)
                                      .arg(headers->characteristics, 0, 16)
                                : QString("Inherit current global headers");
            } else if (metadata)
                value = metadata->columns[static_cast<std::size_t>(column)];
            else if (column == 0)
                value = "Prepare a proposal to review this row";
            else if (column == 7)
                value = QString("0x%1 / 0x%2 / 0x%3")
                            .arg(routes[n][0], 0, 16)
                            .arg(routes[n][1], 0, 16)
                            .arg(routes[n][2], 0, 16);
            else
                value = "unavailable";
            auto* item = new QTableWidgetItem(value);
            item->setToolTip("<pre>" + value.toHtmlEscaped() + "</pre>");
            rows_->setItem(static_cast<int>(n), column, item);
        }
        if (selected && routes[n] == *selected)
            rows_->setCurrentCell(static_cast<int>(n), 0);
    }
    if (rows_->currentRow() < 0 && rows_->rowCount())
        rows_->setCurrentCell(0, 0);
    sync_order();
    actions();
}
void ResourceExportDialog::order_changed()
{
    if (!record_draft_) {
        if (order_->currentIndex() == 2) {
            const QSignalBlocker blocked(order_);
            order_->setCurrentIndex(0);
        }
        invalidate("Order changed; prepare an automatic proposal before editing records.");
        return;
    }
    if (!draft_current()) {
        sync_order();
        invalidate("Record decisions belong to an out-of-date or different source; return to it or reset the record draft.");
        return;
    }
    try {
        const auto selected = selected_route();
        if (order_->currentIndex() == 2)
            record_draft_->make_explicit();
        else
            record_draft_->set_basis(order_->currentIndex() == 0 ? ResourceExtractionOrder::DeclaredRva
                                                                 : ResourceExtractionOrder::LookupTree);
        invalidate("Record order changed; automatic proposals restore all source records. Prepare again.");
        render_records(selected);
    } catch (const std::exception& error) {
        sync_order();
        status_->setText(text(error.what()));
        actions();
    }
}
void ResourceExportDialog::inherit_record_headers()
{
    const auto route = selected_route();
    if (!draft_current() || runner_->active() || !route || !record_draft_->row(*route))
        return;
    try {
        if (record_draft_->set_header(*route, {})) {
            invalidate("Record now inherits global headers; prepare again.");
            render_records(route);
        }
    } catch (const std::exception& error) {
        status_->setText(text(error.what()));
        actions();
    }
}
void ResourceExportDialog::omit_record()
{
    const auto route = selected_route();
    if (!draft_current() || runner_->active() || !route || !record_draft_->row(*route))
        return;
    try {
        record_draft_->omit(*route);
        invalidate("Record omitted from this proposal. Undo restores it; prepare again.");
        render_records();
    } catch (const std::exception& error) {
        status_->setText(text(error.what()));
        actions();
    }
}
void ResourceExportDialog::move_record(int direction)
{
    const auto route = selected_route();
    if (!draft_current() || runner_->active() || !route)
        return;
    if ((direction < 0 && !record_up_->isEnabled()) || (direction > 0 && !record_down_->isEnabled()))
        return;
    try {
        if (record_draft_->move(*route, direction)) {
            invalidate("Edited record order changed; prepare again.");
            render_records(route);
        }
    } catch (const std::exception& error) {
        status_->setText(text(error.what()));
        actions();
    }
}
void ResourceExportDialog::record_history(bool redo)
{
    if (!draft_current() || runner_->active())
        return;
    const auto selected = selected_route();
    try {
        if (redo ? record_draft_->redo() : record_draft_->undo()) {
            invalidate(redo ? "Redid record edit; prepare again." : "Undid record edit; prepare again.");
            render_records(selected);
        }
    } catch (const std::exception& error) {
        status_->setText(text(error.what()));
        actions();
    }
}
void ResourceExportDialog::reset_record_draft()
{
    if (!may_act() || runner_->active())
        return;
    const auto basis = record_draft_                 ? record_draft_->basis()
                       : order_->currentIndex() == 1 ? ResourceExtractionOrder::LookupTree
                                                     : ResourceExtractionOrder::DeclaredRva;
    record_draft_.reset();
    {
        const QSignalBlocker blocked(order_);
        order_->setCurrentIndex(basis == ResourceExtractionOrder::LookupTree ? 1 : 0);
    }
    invalidate("Record decisions and local history for this source were cleared. Global defaults are unchanged. "
               "Prepare the proposal again.");
    render_records();
}
void ResourceExportDialog::edit_record_headers()
{
    const auto route = selected_route();
    if (!draft_current() || runner_->active() || !route)
        return;
    const auto* row = record_draft_->row(*route);
    if (!row)
        return;
    ResourceHeaderDefaults initial;
    try {
        const auto override = record_draft_->header(*route);
        initial = override ? *override : default_headers();
    } catch (const std::exception& error) {
        status_->setText(text(error.what()));
        return;
    }
    const auto request = request_;
    QPointer<ResourceExportDialog> self(this);
    QPointer<QDialog> editor = new QDialog(this);
    record_editor_ = editor;
    editor->setObjectName("resourceRecordHeaderDialog");
    editor->setWindowTitle("Authored headers for one resource");
    auto* layout = new QVBoxLayout(editor);
    auto* key = new QLabel(row->columns[0].left(4096), editor);
    key->setTextFormat(Qt::PlainText);
    key->setWordWrap(true);
    layout->addWidget(key);
    auto* note = new QLabel("All four fields override the global headers for this source record. Key, "
                            "language and payload bytes are unchanged.",
                            editor);
    note->setWordWrap(true);
    note->setTextFormat(Qt::PlainText);
    layout->addWidget(note);
    auto* form = new QFormLayout;
    const std::uint32_t values[]{initial.data_version, initial.version, initial.characteristics, initial.memory_flags};
    const char* labels[]{"Data version (32 bits)", "Resource version (32 bits)", "Characteristics (32 bits)",
                         "Memory flags (16 bits)"};
    const char* names[]{"resourceHeaderDataVersion", "resourceHeaderVersion", "resourceHeaderCharacteristics",
                        "resourceHeaderFlags"};
    std::array<QLineEdit*, 4> fields{};
    for (std::size_t n = 0; n < fields.size(); ++n) {
        fields[n] = new QLineEdit("0x" + QString::number(values[n], 16), editor);
        fields[n]->setObjectName(names[n]);
        fields[n]->setMaxLength(32);
        form->addRow(labels[n], fields[n]);
    }
    layout->addLayout(form);
    auto* error = new QLabel(editor);
    error->setTextFormat(Qt::PlainText);
    error->setWordWrap(true);
    error->setObjectName("resourceHeaderError");
    layout->addWidget(error);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, editor);
    buttons->setObjectName("resourceHeaderButtons");
    auto* inherit = buttons->addButton("Inherit global headers", QDialogButtonBox::ResetRole);
    inherit->setObjectName("resourceHeaderInherit");
    layout->addWidget(buttons);
    std::optional<std::optional<ResourceHeaderDefaults>> result;
    connect(buttons, &QDialogButtonBox::accepted, editor, [&, editor] {
        try {
            result.emplace(ResourceHeaderDefaults{
                number(fields[0]->text(), UINT32_MAX), number(fields[1]->text(), UINT32_MAX),
                number(fields[2]->text(), UINT32_MAX), static_cast<std::uint16_t>(number(fields[3]->text(), 65535))});
            editor->accept();
        } catch (const std::exception& failure) {
            error->setText(text(failure.what()));
        }
    });
    connect(buttons, &QDialogButtonBox::rejected, editor, &QDialog::reject);
    connect(inherit, &QPushButton::clicked, editor, [&, editor] {
        result.emplace(std::nullopt);
        editor->accept();
    });
    const auto accepted = editor->exec() == QDialog::Accepted;
    if (!self)
        return;
    delete editor.data();
    self->record_editor_.clear();
    if (!accepted || !result)
        return;
    if (request != self->request_ || !self->draft_current()) {
        self->status_->setText("The source or draft changed while you were editing. The header edit was not applied.");
        return;
    }
    try {
        if (self->record_draft_->set_header(*route, *result)) {
            self->invalidate("Authored record headers changed; prepare again.");
            self->render_records(route);
        }
    } catch (const std::exception& failure) {
        self->status_->setText(text(failure.what()));
        self->actions();
    }
}
void ResourceExportDialog::set_current(bool value)
{
    if (current_ != value) {
        current_ = value;
        invalidate(value ? "The source is current. Prepare a proposal."
                         : "The inputs are out of date. Refresh before exporting.");
    }
    actions();
}
void ResourceExportDialog::invalidate(const QString& reason)
{
    ++request_;
    if (save_gate_)
        save_gate_->cancel();
    runner_->cancel();
    if (prepared_ && !summary_->text().startsWith("OUT OF DATE: "))
        summary_->setText("OUT OF DATE: " + summary_->text());
    prepared_.reset();
    status_->setText(save_gate_ && save_gate_->phase() == ResourceSavePhase::Publishing
                         ? "Finishing the approved atomic save."
                         : reason);
    actions();
}
void ResourceExportDialog::actions()
{
    const bool idle = !runner_->active() && !runner_->pending();
    prepare_->setEnabled(may_act() && idle);
    save_->setEnabled(may_act() && idle && prepared_.has_value());
    const bool publishing = save_gate_ && save_gate_->phase() == ResourceSavePhase::Publishing;
    cancel_->setEnabled(!idle && !publishing);
    copy_->setEnabled(!report_->toPlainText().isEmpty());
    side_->setEnabled(!saving_);
    order_->setEnabled(may_act() && idle && !saving_);
    for (auto* field : fields_)
        field->setEnabled(!saving_);
    const bool editable = may_act() && idle && draft_current();
    const auto route = selected_route();
    const bool known = editable && route && record_draft_->row(*route);
    record_edit_->setEnabled(known);
    record_inherit_->setEnabled(known && record_draft_->header(*route).has_value());
    record_omit_->setEnabled(known);
    const auto selected = rows_->currentRow();
    const auto routes = record_draft_ ? record_draft_->routes() : std::span<const ResourceRoute>{};
    record_up_->setEnabled(known && selected > 0 && record_draft_->row(routes[static_cast<std::size_t>(selected - 1)]));
    record_down_->setEnabled(known && selected >= 0 && static_cast<std::size_t>(selected + 1) < routes.size() &&
                             static_cast<std::size_t>(selected + 1) < 512 &&
                             record_draft_->row(routes[static_cast<std::size_t>(selected + 1)]));
    record_undo_->setEnabled(editable && record_draft_->can_undo());
    record_redo_->setEnabled(editable && record_draft_->can_redo());
    record_reset_->setEnabled(may_act() && idle && record_draft_ != nullptr);
    if (record_draft_) {
        record_status_->setText(
            QString("%1 selected; %2 header overrides. %3%4")
                .arg(routes.size())
                .arg(record_draft_->override_count())
                .arg(record_draft_->explicit_selection() ? "Edited record order." : "Automatic ordering proposal.")
                .arg(draft_current() ? " Record edits use local undo; Prepare RES applies the current draft."
                                     : " Draft source is out of date or belongs to the other side; return to that source or "
                                       "reset the record draft."));
    } else
        record_status_->setText("Prepare an automatic proposal to review and edit records.");
}
void ResourceExportDialog::prepare()
{
    if (!may_act() || runner_->active())
        return;
    invalidate("Preparing resource bytes…");
    ResourceExportOptions options;
    try {
        options.side = selected_side();
        options.order =
            order_->currentIndex() == 0 ? ResourceExtractionOrder::DeclaredRva : ResourceExtractionOrder::LookupTree;
        options.headers = default_headers();
        if (record_draft_ && !draft_current()) {
            if (record_draft_->has_decisions())
                throw ValidationError(
                    "Record decisions belong to another source. Reset the draft to use this source.");
            record_draft_.reset();
        }
        if (record_draft_)
            record_draft_->apply(options);
        else if (order_->currentIndex() == 2)
            throw ValidationError("Prepare an automatic proposal before editing record order.");
    } catch (const std::exception& error) {
        status_->setText(text(error.what()));
        actions();
        return;
    }
    const auto request = request_;
    const auto result = std::make_shared<std::optional<PreparedResource>>();
    QPointer<ResourceExportDialog> self(this);
    runner_->submit(
        [source = source_owner_, options, result](std::stop_token stop) {
            NativeTaskControl control{stop};
            result->emplace(prepare_resource_export(source, options, &control));
        },
        [self, result, request, side = options.side, basis = options.order](std::exception_ptr error, auto) {
            if (!self)
                return;
            self->actions();
            if (request != self->request_ || !self->may_act())
                return;
            if (error) {
                try {
                    std::rethrow_exception(error);
                } catch (const std::exception& failure) {
                    self->status_->setText(text(failure.what()));
                }
                return;
            }
            if (!result->has_value()) {
                self->status_->setText("Preparation returned no resource proposal.");
                return;
            }
            const auto selected = self->selected_route();
            try {
                if (!self->record_draft_)
                    self->record_draft_ = std::make_unique<ResourceRecordDraft>(result->value(), side, basis);
                else
                    self->record_draft_->observe(result->value(), side);
            } catch (const std::exception& failure) {
                self->status_->setText(text(failure.what()));
                return;
            }
            self->prepared_ = result->value();
            const auto& prepared = *self->prepared_;
            self->render_records(selected);
            self->report_->setPlainText(prepared.report());
            self->hashes_->setText("Source SHA-256 " + text(prepared.source_sha256()) + "\nRES SHA-256 " + text(prepared.sha256()));
            self->summary_->setText(
                QString("Review rows %1/%2%3. PE-only fields are listed separately from the RES defaults.")
                    .arg(prepared.rows().size())
                    .arg(prepared.record_count())
                    .arg(prepared.rows_complete() ? "" : " (first rows only)"));
            self->status_->setText(QString("Ready to save: %1 records, %2 payload bytes, %3 RES bytes.")
                                       .arg(prepared.record_count())
                                       .arg(prepared.payload_bytes())
                                       .arg(prepared.bytes().size()));
            self->actions();
        });
    actions();
    emit preparationStarted();
}
void ResourceExportDialog::choose_save()
{
    if (!may_act() || !prepared_ || runner_->active())
        return;
    const auto request = request_;
    const auto prepared = *prepared_;
    QPointer<ResourceExportDialog> self(this);
    QPointer<QFileDialog> dialog = new QFileDialog(this, "Save reviewed RES proposal", "resources.res");
    chooser_ = dialog;
    dialog->setObjectName("resourceExportFileDialog");
    dialog->setAcceptMode(QFileDialog::AcceptSave);
    dialog->setFileMode(QFileDialog::AnyFile);
    dialog->setNameFilter("Win32 resource input (*.res)");
    dialog->setDefaultSuffix("res");
    const auto result = dialog->exec();
    if (!self)
        return;
    const auto files = dialog && result == QDialog::Accepted ? dialog->selectedFiles() : QStringList{};
    delete dialog.data();
    self->chooser_.clear();
    if (files.isEmpty())
        return;
    if (request != self->request_ || !self->may_act() || !self->prepared_ ||
        self->prepared_->sha256() != prepared.sha256()) {
        self->status_->setText("The reviewed proposal changed while choosing a path; prepare again.");
        return;
    }
    self->save_to(files.front());
}
void ResourceExportDialog::save_to(const QString& path)
{
    if (!may_act() || !prepared_ || runner_->active())
        return;
    const auto prepared = *prepared_;
    const auto gate = std::make_shared<ResourceSaveGate>();
    save_gate_ = gate;
    saving_ = true;
    const auto saved = std::make_shared<bool>(false);
    const auto request = request_;
    QPointer<ResourceExportDialog> self(this);
    status_->setText("Saving reviewed RES proposal…");
    runner_->submit(
        [prepared, path, gate, saved](std::stop_token stop) {
            save_prepared_resource(prepared, path, gate, stop);
            *saved = true;
        },
        [self, saved, path, request](std::exception_ptr error, auto) {
            if (!self)
                return;
            self->saving_ = false;
            if (*saved)
                self->status_->setText("Saved RES proposal: " + path +
                                       (self->may_act() && request == self->request_
                                            ? QString{}
                                            : QString(" (from the previous reviewed snapshot)")));
            else if (request == self->request_) {
                try {
                    if (error)
                        std::rethrow_exception(error);
                } catch (const std::exception& failure) {
                    self->status_->setText(text(failure.what()));
                }
            }
            self->actions();
        });
    actions();
    emit saveStarted();
}
void ResourceExportDialog::closeEvent(QCloseEvent* event)
{
    closing_ = true;
    invalidate("Closing resource export.");
    if (chooser_)
        chooser_->reject();
    if (record_editor_)
        record_editor_->reject();
    event->accept();
}
} // namespace diffzilla::gui
