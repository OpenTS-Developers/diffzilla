#include "symbol_inspector.hpp"
#include "theme.hpp"
#include "combo_box.hpp"
#include "diff_chrome.hpp"
#include "creation_defaults.hpp"

#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSignalBlocker>
#include <QTextBrowser>
#include <QTimer>
#include <QVBoxLayout>

#include <array>

namespace diffzilla::gui {
namespace {
QString kind_text(SymbolKind kind) { return kind == SymbolKind::Function ? QStringLiteral("Function") : QStringLiteral("Data"); }
QString binding_text(SymbolBinding binding)
{
    return binding == SymbolBinding::Local ? QStringLiteral("Local") : QStringLiteral("External");
}
std::optional<std::uint64_t> hex_value(const QString& value)
{
    auto trimmed = value.trimmed();
    if (trimmed.isEmpty()) return std::nullopt;
    if (trimmed.startsWith("0x", Qt::CaseInsensitive)) trimmed = trimmed.mid(2);
    bool valid = false;
    const auto number = trimmed.toULongLong(&valid, 16);
    return valid ? std::optional<std::uint64_t>{number} : std::nullopt;
}
}

SymbolInspector::SymbolInspector(Session& session, QWidget* parent) : QWidget(parent), session_(session)
{
    setObjectName("symbolInspector");
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(ui::compact_margins);
    candidates_ = new ComboBox(this); candidates_->setObjectName("symbolCandidates"); candidates_->set_bounded_width(); layout->addWidget(candidates_);
    summary_ = new QTextBrowser(this); summary_->setObjectName("symbolSummary"); summary_->setOpenLinks(false);
    set_flat_text_panel(*summary_); summary_->setMinimumHeight(ui::tall_text_height); layout->addWidget(summary_, 1);
    editor_ = new QWidget(this); editor_->setObjectName("symbolEditor");
    auto* editor_layout = new QVBoxLayout(editor_); editor_layout->setContentsMargins(ui::flush_margins);
    auto* form = new QFormLayout;
    form->setRowWrapPolicy(QFormLayout::WrapLongRows);
    name_edit_ = new QLineEdit(this); name_edit_->setObjectName("symbolNameEdit"); form->addRow("Linkage name", name_edit_);
    name_edit_->setToolTip("The linker sees this name. Exports and name comparisons use it.");
    display_edit_ = new QLineEdit(this); display_edit_->setObjectName("symbolDisplayNameEdit");
    form->addRow("Display name", display_edit_);
    display_edit_->setToolTip("A readable name for this tool's views. It does not change what is exported.");
    binding_edit_ = new ComboBox(this); binding_edit_->setObjectName("symbolBindingEdit"); binding_edit_->set_bounded_width();
    for (const auto binding : {SymbolBinding::External, SymbolBinding::Local})
        binding_edit_->addItem(binding_text(binding), static_cast<int>(binding));
    form->addRow("Binding", binding_edit_);
    binding_edit_->setToolTip("External symbols are visible to other modules. Local is refused while relocations from another module target this symbol.");
    absolute_edit_ = new QLineEdit(this); absolute_edit_->setObjectName("symbolAbsoluteValueEdit");
    form->addRow("Fixed value", absolute_edit_);
    absolute_edit_->setToolTip("Uses this number when exporting relocations to the symbol. A fixed value has no address in the original.");
    kind_edit_ = new ComboBox(this); kind_edit_->setObjectName("symbolKindEdit"); kind_edit_->set_bounded_width();
    for (const auto kind : {SymbolKind::Function, SymbolKind::Data})
        kind_edit_->addItem(kind_text(kind), static_cast<int>(kind));
    form->addRow("Kind", kind_edit_);
    size_edit_ = new QLineEdit(this); size_edit_->setObjectName("symbolSizeEdit");
    size_edit_->setPlaceholderText("Unknown"); form->addRow("Size", size_edit_);
    owner_edit_ = new ComboBox(this); owner_edit_->setObjectName("symbolOwnerEdit"); owner_edit_->set_bounded_width(); form->addRow("Allocation", owner_edit_);
    owner_edit_->setToolTip("The allocation that contains and owns this symbol.");
    type_edit_ = new ComboBox(this); type_edit_->setObjectName("symbolTypeEdit"); type_edit_->set_bounded_width(); form->addRow("Type", type_edit_); type_row_ = form;
    type_edit_->setToolTip("An existing opaque type. No type clears it.");
    editor_layout->addLayout(form);
    editor_status_ = new QLabel(this); editor_status_->setObjectName("symbolEditStatus"); editor_status_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    editor_status_->setWordWrap(true); editor_status_->setTextInteractionFlags(Qt::TextBrowserInteraction);
    editor_status_->setOpenExternalLinks(false);
    connect(editor_status_, &QLabel::linkActivated, this, [this](const QString& link) {
        const QUrl url(link);
        bool valid = false; const auto address = url.path().toUInt(&valid);
        if (url.scheme() == "rva" && valid) emit addressActivated(Rva{address});
    });
    editor_layout->addWidget(editor_status_);
    auto* buttons = new QHBoxLayout;
    apply_ = new QPushButton("Apply", this); apply_->setObjectName("applySymbolButton"); buttons->addWidget(apply_);
    ui::set_primary(*apply_);
    buttons->addStretch();
    remove_ = new QPushButton("Delete symbol", this); remove_->setObjectName("deleteSymbolButton"); buttons->addWidget(remove_);
    editor_layout->addLayout(buttons); layout->addWidget(editor_);
    connect(apply_, &QPushButton::clicked, this, &SymbolInspector::apply_edit);
    connect(remove_, &QPushButton::clicked, this, &SymbolInspector::remove);
    connect(candidates_, &QComboBox::currentIndexChanged, this, [this] {
        if (!current_ || current_->pending || candidates_->currentIndex() < 0) return;
        const auto chosen = utf8(candidates_->currentData().toString());
        if (chosen.empty() || chosen == selected_) return;
        selected_ = chosen; request();
    });
    connect(size_edit_, &QLineEdit::textEdited, this, [this] {
        if (!can_edit()) return;
        const auto problem = size_problem();
        const auto removed = size_claims_note(hex_value(size_edit_->text()));
        if (!problem.isEmpty()) editor_status_->setText(problem);
        else if (!removed.isEmpty()) editor_status_->setText(removed);
        else if (editor_status_->text().startsWith(QStringLiteral("The size does not fit"))
                 || editor_status_->text().startsWith(QStringLiteral("The size ends inside"))
                 || editor_status_->text().startsWith(QStringLiteral("Growing to this size removes")))
            editor_status_->clear();
    });
    connect(summary_, &QTextBrowser::anchorClicked, this, [this](const QUrl& url) {
        if (url.scheme() == "literal") {
            if (can_edit() && current_->presentation_ready) {
                session_.name_string_literal(current_->symbol->id, url.path() == "wide");
                emit symbolChanged();
            }
            return;
        }
        if (url.scheme() != "rva") return;
        bool valid = false; const auto address = url.path().toUInt(&valid);
        if (valid) emit addressActivated(Rva{address});
    });
    connect(&session_, &Session::busyChanged, this, [this](bool busy) {
        setEnabled(!busy);
        if (!busy) QTimer::singleShot(0, this, [this] {
            if (!session_.busy() && (pending_request_ || !current_ || current_->pending
                || current_->generation != session_.info().generation)) request();
        });
    });
    connect(&session_, &Session::symbolChanged, this, &SymbolInspector::receive);
    render();
}

bool SymbolInspector::editable() const
{
    return !session_.busy() && session_.info().loaded && session_.info().save_problem.isEmpty();
}

bool SymbolInspector::can_edit() const
{
    return editable() && current_ && !current_->pending && current_->symbol.has_value()
        && current_->generation == session_.info().generation;
}

bool SymbolInspector::can_create() const
{
    return editable() && current_ && !current_->pending && !current_->symbol.has_value()
        && current_->cursor.has_value() && !current_->owners.empty()
        && current_->generation == session_.info().generation;
}

void SymbolInspector::set_cursor(std::optional<Rva> cursor, const StableId& selected)
{
    if (!session_.info().loaded) { clear(); return; }
    if (!cursor && selected.empty()) { clear(); return; }
    if (cursor_ == cursor && selected == selected_ && current_ && !current_->pending
        && current_->generation == session_.info().generation
        && (!presentation_active_ || current_->presentation_ready)) return;
    selected_ = selected;
    cursor_ = cursor;
    request();
}

void SymbolInspector::set_presentation_active(bool active)
{
    if (presentation_active_ == active) return;
    presentation_active_ = active;
    if (current_ && !current_->pending && current_->generation == session_.info().generation
        && (!active || current_->presentation_ready)) return;
    request();
}

void SymbolInspector::request()
{
    if (!cursor_ && selected_.empty()) return;
    if (session_.busy()) {
        pending_request_ = true; current_.reset(); request_ = 0; render(); return;
    }
    pending_request_ = false;
    if (presentation_active_) session_.inspect_symbol(cursor_, selected_);
    else session_.inspect_symbol_commands(cursor_, selected_);
}

void SymbolInspector::receive()
{
    const auto& value = session_.symbol_view();
    if (!value.request_id) { request_ = 0; current_.reset(); render(); return; }
    if (session_.busy() || value.cursor != cursor_ || value.generation != session_.info().generation) return;
    if (value.pending) { request_ = value.request_id; current_ = value; render(); return; }
    if (value.request_id != request_ && request_ != 0 && value.request_id < request_) return;
    request_ = value.request_id;
    current_ = value;
    selected_ = value.symbol ? value.symbol->id : StableId{};
    render();
    emit symbolChanged();
}

SymbolEdit SymbolInspector::edited() const
{
    SymbolEdit edit;
    if (!current_ || !current_->symbol) return edit;
    if (!current_->presentation_ready) {
        // Command facts have no editable widget model. Preserve every untouched field.
        const auto& symbol = *current_->symbol;
        return {symbol.id, text(symbol.name), text(symbol.display_name), symbol.contribution_id,
                symbol.rva, symbol.binding, symbol.kind, symbol.size, symbol.type_id, symbol.absolute_value};
    }
    edit.symbol_id = current_->symbol->id;
    edit.name = name_edit_->text();
    edit.display_name = display_edit_->text();
    edit.contribution_id = utf8(owner_edit_->currentData().toString());
    edit.rva = current_->symbol->rva;
    edit.absolute_value = current_->symbol->absolute_value;
    if (edit.absolute_value) {
        const auto value = hex_value(absolute_edit_->text());
        if (!value || *value > UINT32_MAX) throw ValidationError("Fixed value must fit 32 bits");
        edit.absolute_value = static_cast<std::uint32_t>(*value);
    }
    edit.binding = static_cast<SymbolBinding>(binding_edit_->currentData().toInt());
    edit.kind = static_cast<SymbolKind>(kind_edit_->currentData().toInt());
    edit.size = hex_value(size_edit_->text());
    edit.type_id = utf8(type_edit_->currentData().toString());
    return edit;
}

void SymbolInspector::apply_edit()
{
    if (!can_edit() || !current_->presentation_ready) return;
    if (name_edit_->text().trimmed().isEmpty()) {
        editor_status_->setText("A symbol needs a linkage name."); return;
    }
    if (!size_edit_->text().trimmed().isEmpty() && !hex_value(size_edit_->text())) {
        editor_status_->setText("Enter a hexadecimal size, or leave it empty for unknown."); return;
    }
    if (const auto problem = size_problem(); !problem.isEmpty()) { editor_status_->setText(problem); return; }
    session_.update_symbol(edited());
    emit symbolChanged();
}

namespace {
QString size_text(std::uint64_t value) { return QStringLiteral("0x%1").arg(value, 0, 16); }
}

const SymbolView::SizeClaim* SymbolInspector::size_cuts_claim(std::optional<std::uint64_t> size) const
{
    if (!current_ || !current_->symbol || !current_->symbol->rva || !size || size == current_->symbol->size) return nullptr;
    if (utf8(owner_edit_->currentData().toString()) != current_->symbol->contribution_id) return nullptr;
    const auto end = std::uint64_t{current_->symbol->rva->value} + *size;
    for (const auto& claim : current_->size_claims)
        if (claim.start < end && end < claim.end) return &claim;
    return nullptr;
}

QString SymbolInspector::size_claims_note(std::optional<std::uint64_t> size) const
{
    if (!current_ || !current_->symbol || !current_->symbol->rva || !size || size == current_->symbol->size) return {};
    if (utf8(owner_edit_->currentData().toString()) != current_->symbol->contribution_id) return {};
    if (current_->size_limit && *size > *current_->size_limit) return {};
    const auto end = std::uint64_t{current_->symbol->rva->value} + *size;
    QStringList removed;
    for (const auto& claim : current_->size_claims)
        if (claim.end <= end) removed.push_back(claim.text.toHtmlEscaped());
    if (removed.isEmpty()) return {};
    return QStringLiteral("Growing to this size removes %1 %2: the symbol takes all %3 bytes.")
        .arg(removed.size() == 1 ? QStringLiteral("claim") : QStringLiteral("claims"), removed.join(QStringLiteral(", ")),
             removed.size() == 1 ? QStringLiteral("its") : QStringLiteral("their"));
}

QString SymbolInspector::size_problem() const
{
    if (const auto* claim = size_cuts_claim(hex_value(size_edit_->text())))
        return QStringLiteral("The size ends inside claim %1. Split the claim or remove it in the same batch, before this edit.")
            .arg(claim->text.toHtmlEscaped());
    if (!current_ || !current_->symbol || !current_->size_limit) return {};
    const auto size = hex_value(size_edit_->text());
    if (!size || *size <= *current_->size_limit || size == current_->symbol->size) return {};
    // Only a size in the same place grows the allocation; another owner or address is not checked here.
    if (utf8(owner_edit_->currentData().toString()) != current_->symbol->contribution_id) return {};
    QString text = QStringLiteral("The size does not fit: at most %1 bytes can follow the address.")
                       .arg(size_text(*current_->size_limit));
    if (!current_->size_blocker.isEmpty()) {
        text += ' ' + current_->size_blocker.toHtmlEscaped();
        if (current_->size_blocker_rva && !current_->size_blocker_name.isEmpty())
            text += QStringLiteral(" <a href=\"rva:%1\">Go to %2</a>")
                        .arg(current_->size_blocker_rva->value).arg(current_->size_blocker_name.toHtmlEscaped());
    }
    return text;
}

void SymbolInspector::rename()
{
    if (!can_edit() && !can_create()) return;
    const bool creating = !can_edit();
    QDialog dialog(this);
    dialog.setObjectName(creating ? "newSymbolDialog" : "renameSymbolDialog");
    dialog.setWindowTitle(creating ? "Create symbol" : "Rename symbol");
    QFormLayout layout(&dialog);
    QLineEdit name(creating ? QString{} : text(current_->symbol->name), &dialog);
    name.setObjectName("symbolName");
    layout.addRow("Linkage name", &name);
    QLineEdit display(creating ? QString{} : text(current_->symbol->display_name), &dialog);
    display.setObjectName("symbolDisplayName");
    layout.addRow("Display name", &display);
    QComboBox* binding = nullptr;
    QComboBox* kind = nullptr;
    CreationDefaults defaults(session_.info().root, "symbol");
    if (creating) {
        binding = new ComboBox(&dialog); binding->setObjectName("symbolBinding");
        kind = new ComboBox(&dialog); kind->setObjectName("symbolKind");
        for (const auto value : {SymbolBinding::External, SymbolBinding::Local})
            binding->addItem(binding_text(value), static_cast<int>(value));
        for (const auto value : {SymbolKind::Function, SymbolKind::Data})
            kind->addItem(kind_text(value), static_cast<int>(value));
        binding->setCurrentIndex(std::max(0, binding->findData(defaults.choice("binding", static_cast<int>(SymbolBinding::External)))));
        const auto proposed = defaults.symbol_kind(current_->owners.front().kind);
        kind->setCurrentIndex(std::max(0, kind->findData(static_cast<int>(proposed))));
        layout.addRow("Binding", binding);
        layout.addRow("Kind", kind);
    }
    QLabel problem(&dialog); problem.setWordWrap(true);
    QDialogButtonBox buttons(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    layout.addRow(&problem); layout.addRow(&buttons);
    connect(&buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(&buttons, &QDialogButtonBox::accepted, &dialog, [&] {
        if (name.text().trimmed().isEmpty()) { problem.setText("A symbol needs a linkage name."); return; }
        dialog.accept();
    });
    if (dialog.exec() != QDialog::Accepted) return;
    if (creating) {
        SymbolEdit edit;
        edit.name = name.text(); edit.display_name = display.text();
        edit.contribution_id = current_->owners.front().id;
        edit.rva = current_->cursor;
        edit.binding = static_cast<SymbolBinding>(binding->currentData().toInt());
        edit.kind = static_cast<SymbolKind>(kind->currentData().toInt());
        defaults.remember_symbol(edit.kind, edit.binding, current_->owners.front().kind);
        session_.create_symbol(edit);
    } else {
        auto edit = edited();
        edit.name = name.text(); edit.display_name = display.text();
        session_.update_symbol(edit);
    }
    emit symbolChanged();
}

void SymbolInspector::set_size()
{
    if (!can_edit()) return;
    QDialog dialog(this); dialog.setObjectName("symbolSizeDialog"); dialog.setWindowTitle("Set symbol size");
    QFormLayout layout(&dialog);
    QLineEdit size(current_->symbol->size ? address_text(*current_->symbol->size) : QString{}, &dialog);
    size.setObjectName("symbolSize"); size.setPlaceholderText("Empty clears the recorded size");
    layout.addRow("Size (hex)", &size);
    QLabel problem(&dialog); problem.setWordWrap(true);
    QDialogButtonBox buttons(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    layout.addRow(&problem); layout.addRow(&buttons);
    connect(&buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(&buttons, &QDialogButtonBox::accepted, &dialog, [&] {
        if (!size.text().trimmed().isEmpty() && !hex_value(size.text())) {
            problem.setText("Enter a hexadecimal size, or leave it empty for unknown."); return;
        }
        const auto wanted = hex_value(size.text());
        if (wanted && current_->size_limit && *wanted > *current_->size_limit && wanted != current_->symbol->size) {
            problem.setText(QStringLiteral("The size does not fit: at most %1 bytes can follow the address. %2")
                                .arg(size_text(*current_->size_limit), current_->size_blocker));
            return;
        }
        if (const auto* claim = size_cuts_claim(wanted)) {
            problem.setText(QStringLiteral("The size ends inside claim %1. Split the claim or remove it in the same batch, "
                                           "before this edit.").arg(claim->text));
            return;
        }
        dialog.accept();
    });
    // Before OK, say which claims the growth removes.
    connect(&size, &QLineEdit::textEdited, &dialog, [&] { problem.setText(size_claims_note(hex_value(size.text()))); });
    if (dialog.exec() != QDialog::Accepted) return;
    auto edit = edited();
    edit.size = hex_value(size.text());
    session_.update_symbol(edit);
    emit symbolChanged();
}

void SymbolInspector::create()
{
    if (can_create()) rename();
}

void SymbolInspector::remove()
{
    if (!can_edit()) return;
    session_.delete_symbol(current_->symbol->id);
    emit symbolChanged();
}

void SymbolInspector::clear()
{
    cursor_.reset(); selected_.clear(); current_.reset(); request_ = 0; pending_request_ = false;
    type_rows_ = QList<CatalogEntry>{}; type_positions_ = decltype(type_positions_){};
    type_model_ready_ = false; type_edit_->clear();
    session_.clear_symbol(); render();
}

std::optional<ReferenceSubject> SymbolInspector::subject() const
{
    if (!can_edit() || !current_->symbol->rva) return {};
    return ReferenceSubject{ReferenceSubjectKind::Symbol, current_->symbol->id, *current_->symbol->rva};
}

void SymbolInspector::set_raw_names(bool raw) { raw_ = raw; render(); }

void SymbolInspector::render()
{
    const bool ready = can_edit();
    const std::array<QWidget*, 10> controls{absolute_edit_, name_edit_, display_edit_, binding_edit_, kind_edit_, size_edit_,
        owner_edit_, type_edit_, apply_, remove_};
    for (QWidget* control : controls) control->setEnabled(ready && current_->presentation_ready);
    // Without a symbol there is nothing to edit, so only the prompt shows. Left alone while loading, so the panel doesn't jump.
    if (!current_ || !current_->pending) {
        editor_->setVisible(current_ && current_->symbol.has_value());
        candidates_->setVisible(current_ && current_->candidates.size() > 1);
    }
    if (current_ && !current_->pending && !current_->presentation_ready) {
        candidates_->setEnabled(false);
        return;
    }
    const QSignalBlocker choices(candidates_), bindings(binding_edit_), kinds(kind_edit_),
        owners(owner_edit_), types(type_edit_);
    candidates_->clear();
    candidates_->setEnabled(!session_.busy() && current_ && !current_->pending && current_->candidates.size() > 1);
    if (!current_) {
        summary_->setHtml(pending_request_ ? "<p>Waiting for the active operation before refreshing this address…</p>"
            : "<b>Symbol</b><p>Select an address or a symbol to view and edit its definition.</p>");
        editor_status_->clear(); return;
    }
    if (current_->pending) { summary_->setHtml("<p>Loading symbol details…</p>"); editor_status_->clear(); return; }
    const auto& value = *current_;
    candidates_->addItem(value.candidates.size() > 1 ? "Choose a symbol at this address"
        : value.candidates.empty() ? "No symbol here" : "Symbol", QString{});
    for (const auto& candidate : value.candidates) {
        candidates_->addItem(raw_ && !candidate.raw_name.isEmpty() ? candidate.raw_name : candidate.name, text(candidate.id));
        candidates_->setItemData(candidates_->count() - 1, text(candidate.id), Qt::ToolTipRole);
    }
    const auto chosen = value.symbol ? candidates_->findData(text(value.symbol->id)) : -1;
    candidates_->setCurrentIndex(chosen >= 0 ? chosen : 0);
    const auto base = std::uint64_t{session_.info().image_base};
    if (!value.symbol) {
        QString html = "<b>No symbol</b><p>";
        html += value.cursor ? QStringLiteral("No symbol has the address %1.").arg(address_text(base + value.cursor->value))
                             : QStringLiteral("No symbol is selected.");
        if (!value.owners.empty()) html += " Rename (N) creates one here.";
        html += "</p>";
        if (!value.problem.isEmpty()) html += "<p>" + value.problem.toHtmlEscaped() + "</p>";
        summary_->setHtml(html);
        editor_status_->clear();
        return;
    }
    const auto& symbol = *value.symbol;
    const auto name = raw_ && !value.raw_name.isEmpty() ? value.raw_name : value.name;
    QString html = "<b>" + name.toHtmlEscaped() + "</b><br>" + value.module.toHtmlEscaped();
    if (value.owner) html += " / " + value.owner->name.toHtmlEscaped();
    html += "<p>" + kind_text(symbol.kind) + "<br>";
    if (symbol.absolute_value) html += "Fixed value: " + address_text(*symbol.absolute_value) + "<br>";
    html += symbol.rva ? QStringLiteral("<a href=\"rva:%1\">%2</a><br>").arg(symbol.rva->value)
                             .arg(address_text(base + symbol.rva->value))
                       : symbol.absolute_value ? QStringLiteral("No image storage<br>") : QStringLiteral("Address unknown<br>");
    html += symbol.size ? QStringLiteral("Size 0x%1 (%2 bytes)").arg(*symbol.size, 0, 16).arg(*symbol.size)
                        : QStringLiteral("Size unknown");
    if (symbol.lead && symbol.rva)
        html += QStringLiteral("<br>Lead 0x%1 (%2 bytes before the address); range %3..%4")
                    .arg(symbol.lead, 0, 16).arg(symbol.lead)
                    .arg(address_text(base + symbol.extent_start().value))
                    .arg(address_text(base + symbol.extent_end()));
    html += "</p>";
    if (value.raw_name != name) html += "Linkage: " + value.raw_name.toHtmlEscaped() + "<br>";
    if (value.signature != value.raw_name) html += "Signature: " + value.signature.toHtmlEscaped() + "<br>";
    if (!value.type_name.isEmpty()) html += "Type: " + value.type_name.toHtmlEscaped() + "<br>";
    const auto link = [&](const CatalogEntry& entry) {
        const auto label = (raw_ && !entry.raw_name.isEmpty() ? entry.raw_name : entry.name).toHtmlEscaped();
        return entry.rva ? QStringLiteral("<a href=\"rva:%1\">%2</a>").arg(entry.rva->value).arg(label) : label;
    };
    if (!value.generated_role.isEmpty()) {
        html += "Generated: " + value.generated_role.toHtmlEscaped();
        if (value.generated_owner) html += " of " + link(*value.generated_owner);
        html += "<br>";
    }
    if (value.generated_total) {
        html += QStringLiteral("Generated symbols (%1):").arg(value.generated_total);
        for (const auto& [role, child] : value.generated) html += "<br>\u203a " + role.toHtmlEscaped() + " " + link(child);
        if (value.generated_total > static_cast<std::size_t>(value.generated.size()))
            html += QStringLiteral("<br>\u203a and %1 more").arg(value.generated_total - value.generated.size());
        html += "<br>";
    }
    if (!value.owner) html += "No allocation declares it; it is an external definition.<br>";
    // Offered only when the bytes read as text, so other data stays quiet.
    if (value.narrow_literal.text || value.wide_literal.text) {
        const auto& shown = value.narrow_literal.text ? value.narrow_literal : value.wide_literal;
        QStringList actions;
        if (value.narrow_literal.text && value.narrow_literal.available) actions << QStringLiteral("<a href=\"literal:narrow\">Name as string literal</a>");
        if (value.wide_literal.text && value.wide_literal.available) actions << QStringLiteral("<a href=\"literal:wide\">Name as wide string literal</a>");
        if (!actions.isEmpty())
            html += "<p>String literal name: " + shown.name.toHtmlEscaped() + "<br>" + actions.join(" \u00b7 ") + "</p>";
        else if (!shown.refusal.isEmpty())
            html += "<p>String literal name: " + shown.refusal.toHtmlEscaped() + "</p>";
    }
    html += QStringLiteral("<p>Relocations to it: %1 · from other modules: %2</p>")
        .arg(value.bound_references).arg(value.foreign_references);
    if (!value.problem.isEmpty()) html += "<p>" + value.problem.toHtmlEscaped() + "</p>";
    summary_->setHtml(html);
    // Where a record came from and its ID matter when doubting it, not while reading it.
    summary_->setToolTip(QStringLiteral("Symbol ID: %1").arg(text(symbol.id))
        + (value.provenance.isEmpty() ? QString{} : QStringLiteral("\nSource: %1").arg(value.provenance)));

    name_edit_->setText(text(symbol.name));
    display_edit_->setText(text(symbol.display_name));
    binding_edit_->setCurrentIndex(std::max(0, binding_edit_->findData(static_cast<int>(symbol.binding))));
    absolute_edit_->setText(symbol.absolute_value ? address_text(*symbol.absolute_value) : QString{});
    absolute_edit_->setEnabled(can_edit() && symbol.absolute_value.has_value());
    if (symbol.absolute_value) {
        binding_edit_->setEnabled(false); kind_edit_->setEnabled(false); owner_edit_->setEnabled(false); size_edit_->setEnabled(false);
    }
    kind_edit_->setCurrentIndex(std::max(0, kind_edit_->findData(static_cast<int>(symbol.kind))));
    size_edit_->setText(symbol.size ? address_text(*symbol.size) : QString{});
    size_edit_->setToolTip(value.size_limit
        ? QStringLiteral("The symbol's optional size, in hexadecimal. At most %1 bytes fit. "
                         "A size past the allocation's end grows the allocation over free bytes.").arg(size_text(*value.size_limit))
        : QStringLiteral("The symbol's optional size, in hexadecimal."));
    owner_edit_->clear();
    owner_edit_->addItem("No allocation", QString{});
    for (const auto& owner : value.owners) owner_edit_->addItem(owner.name + " / " + owner.module, text(owner.id));
    if (value.owner && owner_edit_->findData(text(value.owner->id)) < 0)
        owner_edit_->addItem(value.owner->name + " / " + value.owner->module, text(value.owner->id));
    owner_edit_->setCurrentIndex(std::max(0, owner_edit_->findData(text(symbol.contribution_id))));
    if (!type_model_ready_ || type_rows_.constData() != value.types.constData() || type_rows_.size() != value.types.size()) {
        type_rows_ = value.types; type_positions_ = decltype(type_positions_){};
        type_edit_->clear(); type_edit_->addItem("No type", QString{});
        for (const auto& type : value.types) {
            type_positions_.emplace(type.id, type_edit_->count());
            type_edit_->addItem(type.name, text(type.id));
        }
        type_model_ready_ = true;
    }
    const auto type = type_positions_.find(symbol.type_id);
    type_edit_->setCurrentIndex(type == type_positions_.end() ? 0 : type->second);
    // With no types in the project there is nothing to choose.
    type_row_->setRowVisible(type_edit_, type_edit_->count() > 1);
    editor_status_->setText(value.foreign_references && symbol.binding == SymbolBinding::External
        ? QStringLiteral("%1 relocations from other modules. A local binding would break them.")
              .arg(value.foreign_references)
        : QString{});
}

} // namespace diffzilla::gui
