#include "contribution_inspector.hpp"
#include "theme.hpp"
#include "combo_box.hpp"
#include "diff_chrome.hpp"
#include "disclosure.hpp"

#include <QCheckBox>
#include <QFormLayout>
#include <QGridLayout>
#include <QLineEdit>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QSignalBlocker>
#include <QTableView>
#include <QTextBrowser>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>

#include <array>

namespace diffzilla::gui {
namespace {
constexpr std::size_t page_size = 256;
QString size_text(std::uint64_t size) { return QStringLiteral("0x%1 (%2 bytes)").arg(size, 0, 16).arg(size); }
QString kind_text(SectionKind kind)
{
    if (kind == SectionKind::Code) return QStringLiteral("Code");
    if (kind == SectionKind::Bss) return QStringLiteral("BSS");
    if (kind == SectionKind::ReadOnlyData) return QStringLiteral("Read-only data");
    return QStringLiteral("Data");
}
constexpr SectionKind kinds[]{SectionKind::Code, SectionKind::ReadOnlyData, SectionKind::Data, SectionKind::Bss};
// Initialized data wholly past its section's stored bytes: loading fills zeros there, so it is BSS in the original.
bool zero_filled_initialized(const ContributionView& value)
{
    if (!value.contribution || !value.has_image || !value.contribution->size) return false;
    const auto kind = value.contribution->kind;
    return (kind == SectionKind::Data || kind == SectionKind::ReadOnlyData) && !value.file_backed_bytes && !value.unbacked_bytes
        && value.virtual_bytes == value.contribution->size;
}
}

ContributionInspector::ContributionInspector(Session& session, QWidget* parent) : QWidget(parent), session_(session)
{
    setObjectName("contributionInspector");
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(ui::compact_margins); layout->setSpacing(ui::spacing_compact);
    candidates_ = new ComboBox(this); candidates_->setObjectName("contributionCandidates"); candidates_->set_bounded_width(); candidates_->hide(); layout->addWidget(candidates_);
    auto* owners = new QGridLayout;
    owner_previous_ = new QPushButton("Earlier owners", this); owner_previous_->setObjectName("contributionOwnersPrevious"); owners->addWidget(owner_previous_, 0, 0);
    owner_next_ = new QPushButton("Later owners", this); owner_next_->setObjectName("contributionOwnersNext"); owners->addWidget(owner_next_, 0, 1);
    owner_page_ = new QLabel(this); owner_page_->setObjectName("contributionOwnerPage"); owner_page_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    owner_page_->setWordWrap(true); owner_page_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    owners->addWidget(owner_page_, 1, 0, 1, 2); layout->addLayout(owners);
    for (QWidget* control : std::array<QWidget*, 3>{owner_previous_, owner_next_, owner_page_}) control->hide();
    summary_ = new QTextBrowser(this); summary_->setObjectName("contributionSummary"); summary_->setOpenLinks(false);
    set_flat_text_panel(*summary_); fit_text_panel(*summary_); layout->addWidget(summary_);
    auto* references = new QGridLayout;
    incoming_ = new QPushButton("All incoming", this); incoming_->setObjectName("contributionIncomingButton"); incoming_->setToolTip("Lists relocations to the whole allocation."); references->addWidget(incoming_, 0, 0);
    outgoing_ = new QPushButton("All outgoing", this); outgoing_->setObjectName("contributionOutgoingButton"); outgoing_->setToolTip("Lists relocations from the whole allocation."); references->addWidget(outgoing_, 0, 1); layout->addLayout(references);
    symbols_heading_ = new QLabel("Owned symbols", this); layout->addWidget(symbols_heading_);
    symbols_ = new QTableView(this); symbols_->setObjectName("contributionSymbols");
    symbols_->setEditTriggers(QAbstractItemView::NoEditTriggers); configure_result_table(*symbols_);
    symbols_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    model_ = new CatalogModel(symbols_); symbols_->setModel(model_); symbols_->hideColumn(3); symbols_->hideColumn(catalog_match_column);
    symbols_->horizontalHeader()->setStretchLastSection(false); symbols_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    symbols_->setColumnWidth(1, symbols_->fontMetrics().horizontalAdvance("0x00400000") + 18); symbols_->setMinimumHeight(ui::compact_text_height);
    // The table takes spare room but never asks for it, so the panel only scrolls when it must.
    symbols_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Ignored); layout->addWidget(symbols_, 1);
    auto* pages = new QGridLayout;
    symbol_previous_ = new QPushButton("Previous", this); symbol_previous_->setObjectName("contributionSymbolsPrevious"); symbol_previous_->setToolTip("Previous symbols"); pages->addWidget(symbol_previous_, 0, 0);
    symbol_next_ = new QPushButton("Next", this); symbol_next_->setObjectName("contributionSymbolsNext"); symbol_next_->setToolTip("Next symbols"); pages->addWidget(symbol_next_, 0, 1);
    symbol_page_ = new QLabel(this); symbol_page_->setObjectName("contributionSymbolPage"); symbol_page_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    symbol_page_->setWordWrap(true); symbol_page_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    pages->addWidget(symbol_page_, 1, 0, 1, 2); layout->addLayout(pages);
    for (QWidget* control : std::array<QWidget*, 3>{symbol_previous_, symbol_next_, symbol_page_}) control->hide();
    technical_ = new QTextBrowser(this); technical_->setObjectName("contributionTechnical"); technical_->setOpenLinks(false);
    set_flat_text_panel(*technical_); fit_text_panel(*technical_);
    technical_toggle_ = make_disclosure("Technical details", "contributionTechnicalToggle", *technical_, this); layout->addWidget(technical_toggle_); layout->addWidget(technical_);
    build_editor(layout);
    // Keeps the prompt at the top while the table that normally takes spare room is hidden.
    layout->addStretch();
    connect(candidates_, &QComboBox::currentIndexChanged, this, [this] {
        if (!current_ || current_->pending || candidates_->currentIndex() < 0) return;
        const auto chosen = utf8(candidates_->currentData().toString());
        if (chosen.empty() || chosen == selected_) return;
        selected_ = chosen; request(current_->owner_offset, 0);
    });
    connect(owner_previous_, &QPushButton::clicked, this, [this] { if (current_) request(current_->owner_offset >= page_size ? current_->owner_offset - page_size : 0, current_->symbol_offset); });
    connect(owner_next_, &QPushButton::clicked, this, [this] { if (current_) request(current_->owner_offset + page_size, current_->symbol_offset); });
    connect(symbol_previous_, &QPushButton::clicked, this, [this] { if (current_) request(current_->owner_offset, current_->symbol_offset >= page_size ? current_->symbol_offset - page_size : 0); });
    connect(symbol_next_, &QPushButton::clicked, this, [this] { if (current_) request(current_->owner_offset, current_->symbol_offset + page_size); });
    connect(incoming_, &QPushButton::clicked, this, [this] { if (const auto value = subject()) emit queryRequested(*value, ReferenceMatch::Bound); });
    connect(outgoing_, &QPushButton::clicked, this, [this] { if (const auto value = subject()) emit queryRequested(*value, ReferenceMatch::Owned); });
    connect(symbols_, &QTableView::doubleClicked, this, [this] { if (const auto* symbol = current_symbol(); symbol && symbol->rva) emit symbolActivated(symbol->id, *symbol->rva); });
    connect(summary_, &QTextBrowser::anchorClicked, this, [this](const QUrl& url) {
        if (url.scheme() == "references" && subject() && current_->here) {
            const auto& here = *current_->here;
            emit queryRequested(ReferenceSubject{ReferenceSubjectKind::Symbol, here.symbol.id, here.start},
                                url.path() == QLatin1String("outgoing") ? ReferenceMatch::Owned : ReferenceMatch::Bound);
            return;
        }
        if (url.scheme() == "kind" && url.path() == QLatin1String("bss")) {
            // Only the kind changes; the allocation keeps its place, module, section and alignment.
            if (current_ && zero_filled_initialized(*current_) && can_edit() && current_->presentation_ready) {
                const auto& contribution = *current_->contribution;
                ContributionEdit edit;
                edit.contribution_id = contribution.id; edit.module_id = contribution.module_id;
                edit.section_id = contribution.section_id; edit.kind = SectionKind::Bss;
                edit.alignment = contribution.alignment; edit.comdat = contribution.comdat; edit.common = contribution.common;
                edit.start = contribution.rva; edit.end = current_->end;
                session_.update_contribution(edit);
                emit allocationChanged();
            }
            return;
        }
        if (url.scheme() != "rva" || !subject()) return;
        bool valid = false; const auto address = url.path().toUInt(&valid); if (valid) emit addressActivated(Rva{address});
    });
    connect(&session_, &Session::busyChanged, this, [this](bool busy) {
        setEnabled(!busy); actions_->setEnabled(!busy);
        if (!busy) QTimer::singleShot(0, this, [this] {
            if (!session_.busy() && (pending_request_ || !current_ || current_->pending
                || current_->generation != session_.info().generation))
                request(deferred_owner_offset_, deferred_symbol_offset_);
        });
    });
    connect(&session_, &Session::contributionChanged, this, &ContributionInspector::receive);
    render();
}
void ContributionInspector::build_editor(QVBoxLayout* layout)
{
    allocation_ = new QWidget(this); allocation_->setObjectName("contributionAllocation");
    allocation_toggle_ = make_disclosure("Edit allocation", "contributionEditToggle", *allocation_, this); layout->addWidget(allocation_toggle_);
    auto* allocation_layout = new QVBoxLayout(allocation_); allocation_layout->setContentsMargins(ui::flush_margins);
    auto* form = new QFormLayout;
    form->setRowWrapPolicy(QFormLayout::WrapLongRows);
    module_edit_ = new ComboBox(allocation_); module_edit_->setObjectName("contributionModuleEdit"); module_edit_->set_bounded_width(); form->addRow("Module", module_edit_);
    section_edit_ = new ComboBox(allocation_); section_edit_->setObjectName("contributionSectionEdit"); section_edit_->set_bounded_width(); form->addRow("Section", section_edit_);
    kind_edit_ = new ComboBox(allocation_); kind_edit_->setObjectName("contributionKindEdit"); kind_edit_->set_bounded_width();
    for (const auto kind : kinds) kind_edit_->addItem(kind_text(kind), static_cast<int>(kind));
    form->addRow("Kind", kind_edit_);
    alignment_edit_ = new ComboBox(allocation_); alignment_edit_->setObjectName("contributionAlignmentEdit"); alignment_edit_->set_bounded_width();
    alignment_edit_->addItem("Unknown", 0);
    for (int value = 1; value <= 8192; value *= 2) alignment_edit_->addItem(QString::number(value), value);
    form->addRow("Alignment", alignment_edit_);
    alignment_edit_->setToolTip("The storage alignment, if known. Check mapping warns while it is unknown, and comparison exports then use 1.");
    start_edit_ = new QLineEdit(allocation_); start_edit_->setObjectName("contributionStartEdit"); form->addRow("Start VA", start_edit_);
    end_edit_ = new QLineEdit(allocation_); end_edit_->setObjectName("contributionEndEdit"); form->addRow("End VA (exclusive)", end_edit_);
    comdat_edit_ = new QCheckBox("COMDAT", allocation_); comdat_edit_->setObjectName("contributionComdatEdit"); form->addRow(comdat_edit_);
    comdat_edit_->setToolTip("Exports this allocation as a COMDAT with selection ANY, so the linker can merge it with your object's copy. "
                             "Use it for definitions the compiler emits as mergeable copies, such as inline functions and pooled strings. "
                             "It must contain exactly one external symbol at the start.");
    common_edit_ = new QCheckBox("COMMON", allocation_); common_edit_->setObjectName("contributionCommonEdit"); form->addRow(common_edit_);
    common_edit_->setToolTip("The linker allocated this BSS range from COMMON symbols. An export writes each symbol with its size and no section.");
    deliberate_ = new QCheckBox("Allow overlaps and\nsection crossings", allocation_);
    deliberate_->setObjectName("contributionDeliberateCheck"); form->addRow(deliberate_);
    deliberate_->setToolTip("Marks this overlap or section crossing as intended. Diagnostics still report it.");
    allocation_layout->addLayout(form);
    editor_status_ = new QLabel(allocation_); editor_status_->setObjectName("contributionEditStatus"); editor_status_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    editor_status_->setWordWrap(true); editor_status_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    allocation_layout->addWidget(editor_status_);
    allocation_->hide(); layout->addWidget(allocation_);
    actions_ = new QWidget(this); actions_->setObjectName("contributionActions");
    auto* buttons = new QGridLayout(actions_); buttons->setContentsMargins(ui::compact_margins);
    apply_ = new QPushButton("Apply", actions_); apply_->setObjectName("applyContributionButton"); buttons->addWidget(apply_, 0, 0);
    split_ = new QPushButton("Split at cursor", actions_); split_->setObjectName("splitContributionButton"); buttons->addWidget(split_, 0, 1);
    merge_ = new QPushButton("Merge next", actions_); merge_->setObjectName("mergeContributionButton"); merge_->setToolTip("Merges this allocation with the next one."); buttons->addWidget(merge_, 1, 0);
    remove_ = new QPushButton("Delete", actions_); remove_->setObjectName("deleteContributionButton"); buttons->addWidget(remove_, 1, 1);
    actions_->hide();
    connect(allocation_toggle_, &QToolButton::toggled, actions_, &QWidget::setVisible);
    connect(apply_, &QPushButton::clicked, this, &ContributionInspector::apply_edit);
    connect(split_, &QPushButton::clicked, this, &ContributionInspector::split);
    connect(merge_, &QPushButton::clicked, this, &ContributionInspector::merge);
    connect(remove_, &QPushButton::clicked, this, &ContributionInspector::remove);
}
bool ContributionInspector::editable() const
{
    return !session_.busy() && session_.info().loaded && session_.info().save_problem.isEmpty();
}
bool ContributionInspector::can_edit() const
{
    return editable() && current_ && !current_->pending && current_->contribution.has_value()
        && current_->generation == session_.info().generation;
}
bool ContributionInspector::can_merge() const { return can_edit() && current_->mergeable; }
bool ContributionInspector::can_split() const
{
    return can_edit() && cursor_ && cursor_->value > current_->contribution->rva.value;
}
void ContributionInspector::render_editor()
{
    const bool ready = can_edit() && current_->presentation_ready;
    const std::array<QWidget*, 11> controls{module_edit_, section_edit_, kind_edit_, alignment_edit_,
        start_edit_, end_edit_, comdat_edit_, common_edit_, deliberate_, apply_, remove_};
    for (QWidget* control : controls) control->setEnabled(ready);
    split_->setEnabled(ready && can_split());
    merge_->setEnabled(ready && can_merge());
    if (!ready) { editor_status_->clear(); return; }
    const QSignalBlocker modules(module_edit_), sections(section_edit_), kinds_blocked(kind_edit_), alignments(alignment_edit_);
    const auto& contribution = *current_->contribution;
    module_edit_->clear();
    for (const auto& module : session_.info().modules) module_edit_->addItem(module.name, text(module.id));
    module_edit_->setCurrentIndex(std::max(0, module_edit_->findData(text(contribution.module_id))));
    section_edit_->clear();
    for (const auto& section : session_.info().sections) {
        section_edit_->addItem(section.name + " " + va_text(section.start.value, session_.info().image_base), text(section.id));
    }
    section_edit_->setCurrentIndex(std::max(0, section_edit_->findData(text(contribution.section_id))));
    kind_edit_->setCurrentIndex(std::max(0, kind_edit_->findData(static_cast<int>(contribution.kind))));
    alignment_edit_->setCurrentIndex(std::max(0, alignment_edit_->findData(
        contribution.alignment ? static_cast<int>(*contribution.alignment) : 0)));
    comdat_edit_->setChecked(contribution.comdat);
    common_edit_->setChecked(contribution.common);
    start_edit_->setText(va_text(contribution.rva.value, session_.info().image_base));
    end_edit_->setText(va_text(current_->end, session_.info().image_base));
    editor_status_->setText(current_->next
        ? "Next allocation: " + current_->next->name + (current_->mergeable ? QString{} : " (not mergeable)")
        : QStringLiteral("Nothing is allocated where this one ends."));
}
void ContributionInspector::apply_edit()
{
    if (!presentation_active_ || !current_ || !current_->contribution || !current_->presentation_ready) return;
    const auto base = session_.info().image_base;
    const auto start = rva_from_va(start_edit_->text(), base), end = rva_from_va(end_edit_->text(), base);
    if (!start || !end || *end <= *start || *start > 0xffffffffu) {
        editor_status_->setText("Enter hexadecimal VAs at or above the image base, with a valid start and a larger exclusive end."); return;
    }
    ContributionEdit edit;
    edit.contribution_id = current_->contribution->id;
    edit.module_id = utf8(module_edit_->currentData().toString());
    edit.section_id = utf8(section_edit_->currentData().toString());
    edit.kind = static_cast<SectionKind>(kind_edit_->currentData().toInt());
    const auto alignment = alignment_edit_->currentData().toUInt();
    if (alignment) edit.alignment = alignment;
    edit.comdat = comdat_edit_->isChecked();
    edit.common = common_edit_->isChecked();
    edit.start = Rva{static_cast<std::uint32_t>(*start)};
    edit.end = *end;
    edit.deliberate = deliberate_->isChecked();
    session_.update_contribution(edit);
    emit allocationChanged();
}
void ContributionInspector::split()
{
    if (!can_split()) return;
    session_.split_contribution(current_->contribution->id, *cursor_);
    emit allocationChanged();
}
void ContributionInspector::merge()
{
    if (!current_ || !current_->contribution) return;
    session_.merge_contribution(current_->contribution->id);
    emit allocationChanged();
}
void ContributionInspector::remove()
{
    if (!current_ || !current_->contribution) return;
    session_.delete_contribution(current_->contribution->id);
    emit allocationChanged();
}
void ContributionInspector::set_cursor(Rva cursor, const StableId& selected)
{
    if (!session_.info().loaded || cursor.value >= session_.info().image_size) { clear(); return; }
    if (cursor_ && *cursor_ == cursor && selected.empty() && current_ && !current_->pending
        && current_->generation == session_.info().generation
        && (!presentation_active_ || current_->presentation_ready)) return;
    if (!selected.empty()) selected_ = selected;
    else if (!current_ || !current_->contribution || cursor.value < current_->contribution->rva.value
        || std::uint64_t{cursor.value - current_->contribution->rva.value} >= current_->contribution->size) selected_.clear();
    cursor_ = cursor; request(0, contribution_page_of_cursor);
}
void ContributionInspector::set_presentation_active(bool active)
{
    if (presentation_active_ == active) return;
    presentation_active_ = active;
    if (current_ && !current_->pending && current_->generation == session_.info().generation
        && (!active || current_->presentation_ready)) {
        if (active && (rendered_request_ != current_->request_id || presentation_dirty_)) render();
        return;
    }
    request(deferred_owner_offset_, deferred_symbol_offset_);
}
void ContributionInspector::request(std::size_t owner_offset, std::size_t symbol_offset)
{
    deferred_owner_offset_ = owner_offset; deferred_symbol_offset_ = symbol_offset;
    if (!cursor_) return;
    if (session_.busy()) {
        pending_request_ = true; current_.reset(); request_ = 0; model_->set_entries({}, session_.info().image_base); render(); emit selectionChanged(); return;
    }
    pending_request_ = false;
    if (presentation_active_) session_.inspect_contribution(*cursor_, selected_, owner_offset, symbol_offset);
    else session_.inspect_contribution_commands(*cursor_, selected_);
}
void ContributionInspector::receive()
{
    const auto& value = session_.contribution_view();
    if (!value.request_id) {
        request_ = 0; rendered_request_ = 0; current_.reset(); model_->set_entries({}, session_.info().image_base); render(); emit selectionChanged(); return;
    }
    if (session_.busy() || !cursor_ || value.cursor != *cursor_ || value.generation != session_.info().generation) return;
    if (value.pending) {
        request_ = value.request_id; rendered_request_ = 0; current_ = value; model_->set_entries({}, session_.info().image_base); render(); emit selectionChanged(); return;
    }
    if (value.request_id != request_) return;
    current_ = value;
    selected_ = value.contribution ? value.contribution->id : StableId{};
    render(); emit selectionChanged();
}
void ContributionInspector::render()
{
    if (!presentation_active_) return;
    if (current_ && !current_->pending && current_->presentation_ready
        && current_->generation == session_.info().generation && rendered_request_ != current_->request_id) {
        model_->set_entries(current_->symbols, session_.info().image_base);
        rendered_request_ = current_->request_id;
        // The list covers the whole record, so it shows where the cursor is in it.
        symbols_->clearSelection(); symbols_->setCurrentIndex({});
        if (const auto& here = current_->here; here && here->position >= current_->symbol_offset
            && here->position - current_->symbol_offset < current_->symbols.size()) {
            const auto row = model_->index(static_cast<int>(here->position - current_->symbol_offset), 0);
            symbols_->setCurrentIndex(row); symbols_->scrollTo(row);
        }
    }
    presentation_dirty_ = false;
    render_editor();
    if (current_ && !current_->pending && !current_->presentation_ready) {
        for (auto* control : {owner_previous_, owner_next_, symbol_previous_, symbol_next_, incoming_, outgoing_}) control->setEnabled(false);
        candidates_->setEnabled(false); symbols_->setEnabled(false);
        return;
    }
    const QSignalBlocker candidates(candidates_);
    candidates_->clear();
    const bool ready = !session_.busy() && current_ && !current_->pending && current_->generation == session_.info().generation;
    const bool selected = ready && current_->contribution.has_value();
    candidates_->setEnabled(ready && current_->owner_total > 1);
    owner_previous_->setEnabled(ready && current_->owner_offset != 0);
    owner_next_->setEnabled(ready && current_->owner_offset + current_->owners.size() < current_->owner_total);
    symbol_previous_->setEnabled(selected && current_->symbol_offset != 0);
    symbol_next_->setEnabled(selected && current_->symbol_offset + current_->symbols.size() < current_->symbol_total);
    incoming_->setEnabled(selected); outgoing_->setEnabled(selected); symbols_->setEnabled(selected);
    incoming_->setText("All incoming"); outgoing_->setText("All outgoing");
    owner_page_->clear(); symbol_page_->clear(); technical_->clear();
    if (!current_ || !current_->pending) {
        const bool owner_pages = current_ && current_->owner_total > current_->owners.size();
        const bool symbol_pages = current_ && current_->symbol_total > current_->symbols.size();
        candidates_->setVisible(current_ && current_->owner_total > 1);
        for (QWidget* control : std::array<QWidget*, 3>{owner_previous_, owner_next_, owner_page_}) control->setVisible(owner_pages);
        for (QWidget* control : std::array<QWidget*, 3>{symbol_previous_, symbol_next_, symbol_page_}) control->setVisible(symbol_pages);
    }
    // Before an address is chosen there is nothing to act on, so only the prompt shows.
    for (QWidget* control : std::array<QWidget*, 6>{incoming_, outgoing_, symbols_heading_, symbols_, technical_toggle_, allocation_toggle_})
        control->setVisible(current_.has_value());
    technical_->setVisible(current_ && technical_toggle_->isChecked());
    allocation_->setVisible(current_ && allocation_toggle_->isChecked());
    actions_->setVisible(current_ && allocation_toggle_->isChecked());
    if (!current_) {
        summary_->setHtml(pending_request_ ? "<p>Waiting for the active operation before refreshing this address…</p>"
            : "<b>Allocation</b><p>Choose an address to see its allocation and symbols.</p>"); return;
    }
    if (current_->pending) { summary_->setHtml("<p>Loading allocation details…</p>"); return; }
    if (!ready) { summary_->setHtml("<p>Refreshing allocation details…</p>"); return; }
    const auto& value = *current_;
    incoming_->setEnabled(selected && value.incoming_count > 0);
    outgoing_->setEnabled(selected && value.outgoing_count > 0);
    if (selected && value.incoming_count) incoming_->setText(QString("All incoming (%1)").arg(value.incoming_count));
    if (selected && value.outgoing_count) outgoing_->setText(QString("All outgoing (%1)").arg(value.outgoing_count));
    const auto explained = explained_gap(value.gap_text);
    candidates_->addItem(value.owner_total > 1 ? "Choose an overlapping allocation" : value.owner_total ? "Allocation"
        : !explained.name.isEmpty() ? explained.name : "Gap", QString{});
    for (const auto& owner : value.owners) {
        const auto name = raw_ && !owner.raw_name.isEmpty() ? owner.raw_name : owner.name;
        candidates_->addItem(name + " / " + owner.module + " / " + va_text(owner.start.value, session_.info().image_base), text(owner.id));
        candidates_->setItemData(candidates_->count() - 1, text(owner.id), Qt::ToolTipRole);
    }
    int chosen = candidates_->findData(text(selected_));
    if (selected && chosen < 0) {
        candidates_->addItem((raw_ ? value.raw_name : value.name) + " (selected)", text(selected_)); chosen = candidates_->count() - 1;
    }
    candidates_->setCurrentIndex(chosen >= 0 ? chosen : 0);
    if (value.owner_total) owner_page_->setText(QStringLiteral("%1–%2 of %3").arg(value.owner_offset + 1).arg(value.owner_offset + value.owners.size()).arg(value.owner_total));
    if (!selected) {
        QString html = value.owner_total ? QStringLiteral("<b>Overlapping allocations</b><p>%1 allocations contain this address. Choose one from the list above.</p>").arg(value.owner_total)
            : !explained.name.isEmpty() ? QStringLiteral("<b>%1</b><p>%2.</p>").arg(explained.name.toHtmlEscaped(), explained.context.toHtmlEscaped())
            : QStringLiteral("<b>Gap</b><p>No module owns the bytes at %1.</p>").arg(va_text(value.cursor.value, session_.info().image_base));
        if (!value.problem.isEmpty()) html += "<p>" + value.problem.toHtmlEscaped() + "</p>";
        summary_->setHtml(html); return;
    }
    const auto& contribution = *value.contribution;
    const auto name = raw_ && !value.raw_name.isEmpty() ? value.raw_name : value.name;
    const auto base = session_.info().image_base;
    // A contribution can hold a whole module's functions, so it isn't headed by any one of them.
    QString html = "<b>" + value.module.toHtmlEscaped() + " / " + value.section.toHtmlEscaped()
        + "</b> \u00b7 " + kind_text(contribution.kind).toLower() + " allocation";
    if (value.here) {
        const auto& here = *value.here;
        const auto shown = raw_ && !here.symbol.raw_name.isEmpty() ? here.symbol.raw_name : here.symbol.name;
        html += "<p><b>" + shown.toHtmlEscaped() + "</b>" + (here.symbol.note.isEmpty() ? QString{} : " (" + here.symbol.note.toLower() + ")") + "<br>VA <a href=\"rva:" + QString::number(here.start.value) + "\">"
            + va_text(here.start.value, base) + "</a> – " + va_text(here.end, base) + " (exclusive)<br>"
            + size_text(here.end - here.start.value) + "<br>Cursor +0x" + QString::number(value.cursor.value - here.start.value, 16) + "<br>"
            + QStringLiteral("<a href=\"references:incoming\">%1 incoming</a> · <a href=\"references:outgoing\">%2 outgoing</a>").arg(here.incoming).arg(here.outgoing) + "</p>";
    }
    // One symbol filling the whole contribution would only repeat the lines above.
    if (!value.here || value.here->start != contribution.rva || value.here->end != value.end) {
        html += "<p>VA <a href=\"rva:" + QString::number(contribution.rva.value) + "\">"
            + va_text(contribution.rva.value, base) + "</a> – " + va_text(value.end, base) + " (exclusive)<br>"
            + size_text(contribution.size) + "<br>Cursor +0x" + QString::number(value.cursor.value - contribution.rva.value, 16);
        html += "</p>";
    }
    if (value.overlap_count) html += "<b>Span overlaps " + QString::number(value.overlap_count) + " other allocations</b><br>";
    if (value.outside_image_bytes) html += "<b>Outside image: " + size_text(value.outside_image_bytes) + "</b><br>";
    if (value.owner_total > 1) html += "<b>Overlap at this address: " + QString::number(value.owner_total) + " allocations</b><br>";
    if (!value.has_image) html += "No executable is attached, so bytes are not shown.<br>";
    if (zero_filled_initialized(value))
        html += "<p>This allocation lies wholly past its section's stored bytes (SizeOfRawData), where loading fills zeros, "
                "so the original has no initializer here. <a href=\"kind:bss\">Set its kind to BSS</a></p>";
    if (!value.problem.isEmpty()) html += "<p>" + value.problem.toHtmlEscaped() + "</p>";
    summary_->setHtml(html);
    QString technical = contribution.alignment ? "Alignment " + QString::number(*contribution.alignment) + " bytes<br>" : "Alignment unknown<br>";
    if (value.file_offset) technical += "First byte file offset " + address_text(*value.file_offset) + "<br>";
    if (value.has_image) technical += "File-backed " + size_text(value.file_backed_bytes) + "<br>Virtual " + size_text(value.virtual_bytes)
        + "<br>Unbacked " + size_text(value.unbacked_bytes) + "<br>";
    if (contribution.kind == SectionKind::Bss) technical += "BSS is uninitialized allocation; physically backed bytes are original-image observations.<br>";
    technical += QStringLiteral("Fields touching span: %1").arg(value.touching_count);
    const auto states = [](const ListingReferenceCounts& counts) {
        return QStringLiteral("%1 relocations / %2 without a target / %3 struck out / %4 undecided").arg(counts.relocations).arg(counts.no_target).arg(counts.struck_out).arg(counts.undecided);
    };
    technical += "<p>Incoming: " + states(value.incoming_states) + "<br>Owned sources: " + states(value.outgoing_states)
        + "<br>Touching fields: " + states(value.touching_states) + "</p>";
    if (!value.provenance.isEmpty()) technical += "<p>Source: " + value.provenance.toHtmlEscaped() + "</p>";
    technical += "<p>Allocation ID: " + text(contribution.id).toHtmlEscaped() + "</p>";
    technical_->setHtml(technical);
    symbol_page_->setText(value.symbol_total ? QStringLiteral("%1–%2 of %3").arg(value.symbol_offset + 1).arg(value.symbol_offset + value.symbols.size()).arg(value.symbol_total) : "No symbols");
}
void ContributionInspector::clear()
{
    cursor_.reset(); selected_.clear(); current_.reset(); request_ = 0; rendered_request_ = 0;
    pending_request_ = false; presentation_dirty_ = false; model_->set_entries({}, session_.info().image_base);
    session_.clear_contribution(); render();
}
const CatalogEntry* ContributionInspector::current_symbol() const
{
    return presentation_active_ && !session_.busy() && current_ && !current_->pending && current_->presentation_ready
        && current_->generation == session_.info().generation ? model_->entry(symbols_->currentIndex().row()) : nullptr;
}
std::optional<ReferenceSubject> ContributionInspector::subject() const
{
    if (session_.busy() || !current_ || current_->pending || current_->generation != session_.info().generation || !current_->contribution) return {};
    return ReferenceSubject{ReferenceSubjectKind::Contribution, current_->contribution->id, current_->contribution->rva};
}
void ContributionInspector::set_raw_names(bool raw) { raw_ = raw; presentation_dirty_ = true; model_->set_raw_names(raw); render(); }

} // namespace diffzilla::gui
