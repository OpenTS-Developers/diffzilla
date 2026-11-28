#include "weak_declaration_dialog.hpp"
#include "review_work.hpp"
#include "theme.hpp"
#include "diff_chrome.hpp"
#include "disclosure.hpp"
#include "diffzilla/weak.hpp"
#include "latest_task_runner.hpp"
#include "weak_context_view.hpp"
#include <QAbstractListModel>
#include <QAbstractTableModel>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QListView>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSplitter>
#include <QStringList>
#include <QTabWidget>
#include <QTableView>
#include <QTimer>
#include <QVBoxLayout>
#include <algorithm>
#include <map>
#include <set>
namespace diffzilla::gui
{
namespace
{
namespace d = diffzilla::diff;
QString text(std::string_view s) { return QString::fromUtf8(s.data(), static_cast<qsizetype>(s.size())); }
QString shown(std::string_view s)
{
    return text(s.substr(0, 4096)) + (s.size() > 4096 ? QStringLiteral("…") : QString{});
}
QString hex(std::uint64_t n) { return "0x" + QString::number(n, 16); }
void need(bool yes, std::string_view why)
{
    if (!yes)
        throw ValidationError("Declaration browser: " + std::string(why));
}
struct RawChoice {
    d::WeakDeclaration record;
    std::size_t primary = 0;
};
struct FallbackChoice {
    StableId id;
    std::string label;
};
struct FallbackGroup {
    std::vector<FallbackChoice> rows;
    bool truncated = false;
};
} // namespace
struct DeclarationBrowser {
    std::vector<RawChoice> records;
    std::vector<WeakExternalDeclaration> declarations;
    std::map<std::string, FallbackGroup, std::less<>> fallbacks;
};
namespace
{
std::shared_ptr<const DeclarationBrowser> capture_browser(const ProjectReadView& model, const d::Object& object,
                                                          std::string_view unit, const NativeTaskControl* control)
{
    auto result = std::make_shared<DeclarationBrowser>();
    std::size_t visits = 0, bytes = 0;
    const auto limit = detail::review_work_limit(model);
    const auto step = [&] {
        detail::task_checkpoint(control);
        need(++visits <= limit, "work limit exceeded");
    };
    const auto charge = [&](std::size_t n) {
        constexpr auto cap = 64ull * 1024 * 1024;
        need(n <= cap && bytes <= cap - n, "owned fact limit exceeded");
        bytes += n;
    };
    d::WeakDeclarationLimits limits;
    limits.retained_bytes = 16ull * 1024 * 1024;
    auto records = d::object_weak_declarations(object, limits, control);
    std::map<std::uint32_t, std::size_t> primaries;
    for (std::size_t n = 0; n < object.symbols().size(); ++n) {
        step();
        if (object.symbols()[n].weak) {
            charge(96);
            primaries.emplace(object.symbols()[n].raw_index, n);
        }
    }
    for (auto& r : records) {
        step();
        need(r.raw_symbol_index.has_value(), "the primary symbol has no raw slot");
        const auto at = primaries.find(*r.raw_symbol_index);
        need(at != primaries.end(), "the primary symbol was not read");
        charge(sizeof(RawChoice) + 2 * (r.id.size() + r.name.size() + r.contract.fallback_name.size()) + 128);
        for (const auto& message : r.diagnostics)
            charge(64 + 2 * message.size());
        result->fallbacks.try_emplace(r.contract.fallback_name);
        result->records.push_back({std::move(r), at->second});
    }
    bool explicit_unit = false;
    for (const auto& u : model.comparison_units()) {
        step();
        explicit_unit |= u.id == unit;
    }
    const auto scope_kind = explicit_unit ? WeakUnitKind::Unit : WeakUnitKind::Module;
    const auto weak = weak_externals(model, {}, control);
    for (const auto& record : weak.declarations) {
        step();
        if (record.unit_id != unit || record.unit_kind != scope_kind)
            continue;
        charge(2 * sizeof(WeakExternalDeclaration) +
               2 * (record.id.size() + record.unit_id.size() + record.module_id.size() + record.name.size() +
                    record.fallback_id.size() + record.fallback_name.size() + record.provenance.size()));
        result->declarations.push_back(record);
    }
    const auto add = [&](std::string_view name, const StableId& id, bool member) {
        const auto at = result->fallbacks.find(name);
        if (at == result->fallbacks.end())
            return;
        auto& group = at->second;
        if (group.rows.size() == 256) {
            group.truncated = true;
            return;
        }
        charge(256 + 4 * (name.size() + id.size()));
        group.rows.push_back({id, std::string(name) + " [" + id + "]" + (member ? " · member" : " · image symbol")});
    };
    for (const auto& s : model.symbols()) {
        step();
        if (s.binding == SymbolBinding::External && s.rva && !s.absolute_value)
            add(s.name, s.id, false);
    }
    for (const auto& m : model.fold_members()) {
        step();
        if (m.binding == SymbolBinding::External)
            add(m.name, m.id, true);
    }
    detail::task_checkpoint(control);
    return result;
}
// Identities and raw record positions, for debugging a review rather than reading it.
QString describe_technical(const d::WeakDeclarationRepairSummary& s)
{
    const auto identities = [](const WeakExternalDeclaration& r) {
        return text(r.id) + " · fallback " + text(r.fallback_id);
    };
    QString result;
    if (s.before)
        result += "Declaration before: " + identities(*s.before) + "\n";
    result += "Declaration after: " + identities(s.after) + "\n";
    result += "Object SHA-256: " + text(s.object_sha256) +
              "\nRaw primary slot: " + QString::number(s.primary_raw_index) +
              " · fallback slot: " + QString::number(s.fallback_raw_index) +
              "\nPrimary file offset: " + hex(s.primary_offset) +
              " · one-based Source record: " + QString::number(s.primary_offset + 1) +
              "\nFallback in your object: " + shown(s.captured.fallback_name) + " · search " +
              QString::number(s.captured.search) + " · storage class " +
              QString::number(s.captured.fallback_storage_class) + " · type " + hex(s.captured.fallback_type) + "\n";
    const auto location = [](d::Location value) -> QString {
        switch (value) {
        case d::Location::Undefined:
            return "not-weak external";
        case d::Location::Defined:
            return "section definition";
        case d::Location::Absolute:
            return "fixed ABS";
        case d::Location::Common:
            return "common reservation";
        case d::Location::Debug:
            return "debug metadata";
        }
        return "unknown";
    };
    const auto storage = [](d::Storage value) -> QString {
        switch (value) {
        case d::Storage::Code:
            return "code";
        case d::Storage::ReadOnlyData:
            return "read-only data";
        case d::Storage::Data:
            return "data";
        case d::Storage::Bss:
            return "BSS";
        case d::Storage::Metadata:
            return "metadata";
        }
        return "unknown";
    };
    result += "Fallback COFF domain: " + location(s.captured.fallback_location);
    if (s.captured.fallback_storage)
        result += " · " + storage(*s.captured.fallback_storage);
    return result;
}
QString describe(const d::WeakDeclarationRepairSummary& s)
{
    const auto declaration = [](const WeakExternalDeclaration& r) {
        return shown(r.name) + "\n  fallback: " + shown(r.fallback_name) + " " +
               (r.fallback_kind == WeakFallbackKind::Member ? "member" : "image symbol") +
               " · search " + QString::number(r.search) +
               "\n  recorded original fallback RVA: " + hex(r.fallback_rva.value);
    };
    QString result = "Object ID: " + text(s.unit) + "\n";
    result += s.before ? "Before: " + declaration(*s.before) + "\n" : "Before: no declaration\n";
    result += "After: " + declaration(s.after) + "\n";
    result += "\nDependent projections: " + QString::number(s.affected_projections) +
              " · checked original fields: " + QString::number(s.fields.size()) +
              " · contextual effects: " + QString::number(s.effects.size()) + "\n";
    if (!s.affected_projections)
        result += "This declaration has no projected fields. It still adds a weak primary to the "
                  "object.\n";
    result += "Mapping relocations, observations, projection addends and not-weak overrides are unchanged.\n"
              "The saved fallback RVA is from the original mapping. The linked address of the weak primary is "
              "unknown.\n";
    if (s.adds_project_feature)
        result += "The edit adds the weak-externals project feature.\n";
    result += "\nVerification records rechecked: " + QString::number(s.refreshed_proofs.size()) + ". Out-of-date verification records cleared: " +
              QString::number(s.cleared_proofs.size()) + ". Only changes are listed.\n";
    result += s.changed ? "Apply groups the changes so Undo reverses them together. File > Save saves them."
                        : "No changes. The recorded source is unchanged.";
    return result;
}
} // namespace
class DeclarationRecordModel final : public QAbstractTableModel
{
  public:
    using QAbstractTableModel::QAbstractTableModel;
    std::shared_ptr<const DeclarationBrowser> owner;
    std::vector<std::size_t> visible;
    void install(std::shared_ptr<const DeclarationBrowser> next, std::vector<std::size_t> rows)
    {
        beginResetModel();
        owner = std::move(next);
        visible = std::move(rows);
        endResetModel();
    }
    const RawChoice* record(int row) const
    {
        return owner && row >= 0 && static_cast<std::size_t>(row) < visible.size() ? &owner->records[visible[row]]
                                                                                   : nullptr;
    }
    int rowCount(const QModelIndex& parent = {}) const override
    {
        return parent.isValid() ? 0 : static_cast<int>(visible.size());
    }
    int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : 4; }
    QVariant headerData(int n, Qt::Orientation o, int role) const override
    {
        if (o == Qt::Horizontal && role == Qt::DisplayRole && n >= 0 && n < 4)
            return QStringList{"Raw primary slot", "Primary symbol in your object", "Fallback in your object", "Search"}[n];
        return {};
    }
    QVariant data(const QModelIndex& index, int role) const override
    {
        const auto* r = record(index.row());
        if (!r)
            return {};
        if (role == Qt::UserRole)
            return *r->record.raw_symbol_index;
        if (role == Qt::ToolTipRole)
            return "<qt>" + shown(r->record.name).toHtmlEscaped() + "<br/>" +
                   shown(r->record.contract.fallback_name).toHtmlEscaped() + "</qt>";
        if (role != Qt::DisplayRole)
            return {};
        switch (index.column()) {
        case 0:
            return QString::number(*r->record.raw_symbol_index);
        case 1:
            return shown(r->record.name);
        case 2:
            return shown(r->record.contract.fallback_name);
        case 3:
            return QString::number(r->record.contract.search);
        }
        return {};
    }
};
class DeclarationChoiceModel final : public QAbstractListModel
{
  public:
    using QAbstractListModel::QAbstractListModel;
    std::shared_ptr<const DeclarationBrowser> owner;
    void install(std::shared_ptr<const DeclarationBrowser> next)
    {
        beginResetModel();
        owner = std::move(next);
        endResetModel();
    }
    int rowCount(const QModelIndex& parent = {}) const override
    {
        return parent.isValid() ? 0 : 1 + static_cast<int>(owner ? owner->declarations.size() : 0);
    }
    QVariant data(const QModelIndex& index, int role) const override
    {
        if (!index.isValid() || index.row() < 0 || index.row() >= rowCount())
            return {};
        if (index.row() == 0) {
            if (role == Qt::DisplayRole)
                return QStringLiteral("Create a new declaration");
            if (role == Qt::UserRole)
                return QString{};
            return {};
        }
        const auto& d = owner->declarations[static_cast<std::size_t>(index.row() - 1)];
        if (role == Qt::UserRole)
            return text(d.id);
        const auto label = "Update " + shown(d.name) + " [" + text(d.id) + "]";
        if (role == Qt::DisplayRole)
            return label;
        if (role == Qt::ToolTipRole)
            return "<qt>" + label.toHtmlEscaped() + "</qt>";
        return {};
    }
};
class DeclarationFieldModel final : public QAbstractTableModel
{
  public:
    using QAbstractTableModel::QAbstractTableModel;
    std::shared_ptr<const d::WeakDeclarationRepair> owner;
    void install(std::shared_ptr<const d::WeakDeclarationRepair> next)
    {
        beginResetModel();
        owner = std::move(next);
        endResetModel();
    }
    int rowCount(const QModelIndex& parent = {}) const override
    {
        return parent.isValid() || !owner ? 0 : static_cast<int>(owner->summary().fields.size());
    }
    int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : 4; }
    const d::WeakDeclarationFieldFact* field(int row) const
    {
        return row >= 0 && row < rowCount() ? &owner->summary().fields[static_cast<std::size_t>(row)] : nullptr;
    }
    QVariant headerData(int n, Qt::Orientation o, int role) const override
    {
        if (o == Qt::Horizontal && role == Qt::DisplayRole && n >= 0 && n < 4)
            return QStringList{"Relocation ID", "Original RVA", "Raw word", "Destination RVA"}[n];
        return {};
    }
    QVariant data(const QModelIndex& i, int role) const override
    {
        const auto* f = field(i.row());
        if (!f || role != Qt::DisplayRole)
            return {};
        switch (i.column()) {
        case 0:
            return shown(f->reference.id);
        case 1:
            return hex(f->reference.source.value);
        case 2:
            return hex(f->word);
        case 3:
            return hex(f->destination);
        }
        return {};
    }
};
class DeclarationProofModel final : public QAbstractTableModel
{
  public:
    using QAbstractTableModel::QAbstractTableModel;
    std::shared_ptr<const d::WeakDeclarationRepair> owner;
    void install(std::shared_ptr<const d::WeakDeclarationRepair> next)
    {
        beginResetModel();
        owner = std::move(next);
        endResetModel();
    }
    int rowCount(const QModelIndex& p = {}) const override
    {
        return p.isValid() || !owner ? 0
                                     : static_cast<int>(owner->summary().refreshed_proofs.size() +
                                                        owner->summary().cleared_proofs.size());
    }
    int columnCount(const QModelIndex& p = {}) const override { return p.isValid() ? 0 : 2; }
    QVariant headerData(int n, Qt::Orientation o, int role) const override
    {
        if (o == Qt::Horizontal && role == Qt::DisplayRole && n >= 0 && n < 2)
            return QStringList{"Change", "Verification or group ID"}[n];
        return {};
    }
    QVariant data(const QModelIndex& i, int role) const override
    {
        if (!i.isValid() || i.row() < 0 || i.row() >= rowCount() ||
            (role != Qt::DisplayRole && role != Qt::ToolTipRole))
            return {};
        const auto& s = owner->summary();
        const auto n = static_cast<std::size_t>(i.row());
        const bool refreshed = n < s.refreshed_proofs.size();
        const auto& id = refreshed ? s.refreshed_proofs[n] : s.cleared_proofs[n - s.refreshed_proofs.size()];
        return i.column() == 0 ? QString(refreshed ? "Rechecked" : "Out-of-date record cleared") : text(id);
    }
};
namespace
{
void table(QTableView* view, const QString& name)
{
    view->setObjectName(name);
    view->setEditTriggers(QAbstractItemView::NoEditTriggers);
    configure_result_table(*view);
}
} // namespace
WeakDeclarationDialog::WeakDeclarationDialog(ProjectReadView revision, std::shared_ptr<const PeImage> image,
                                             d::Object object, StableId unit, StableId declaration,
                                             std::optional<std::uint32_t> raw, QWidget* parent)
    : QDialog(parent), revision_(std::move(revision)), image_(std::move(image)), object_(std::move(object)),
      unit_(std::move(unit)), preferred_declaration_(std::move(declaration)), selected_raw_(raw),
      runner_(std::make_unique<LatestTaskRunner>("weak-declaration-review-worker"))
{
    setObjectName("weakDeclarationDialog");
    setWindowTitle("Review weak declaration");
    resize(1100, 850);
    auto* layout = new QVBoxLayout(this);
    auto* caption = new QLabel("Choose a weak primary read from your object, create or update its declaration in "
                               "the mapping, then review the mapped fallback. No function selection is required.",
                               this);
    caption->setTextFormat(Qt::PlainText);
    caption->setWordWrap(true);
    layout->addWidget(caption);
    status_ = new QLabel("Reading declarations…", this);
    status_->setObjectName("weakDeclarationStatus");
    status_->setTextFormat(Qt::PlainText);
    status_->setWordWrap(true);
    layout->addWidget(status_);
    filter_ = new QLineEdit(this);
    filter_->setObjectName("weakDeclarationFilter");
    filter_->setPlaceholderText("Filter raw primary or fallback names (case-sensitive)");
    filter_->setMaxLength(4096);
    layout->addWidget(filter_);
    records_ = new QTableView(this);
    table(records_, "weakDeclarationRecords");
    record_model_ = new DeclarationRecordModel(this);
    records_->setModel(record_model_);
    records_->setMinimumHeight(ui::compact_text_height);
    records_->setMaximumHeight(ui::tall_text_height);
    records_->setColumnWidth(0, 125);
    records_->setColumnWidth(1, 300);
    records_->setColumnWidth(2, 300);
    records_->setColumnHidden(0, true);
    add_column_menu(*records_, 0, 3);
    layout->addWidget(records_);
    auto* form = new QFormLayout;
    declaration_ = new QComboBox(this);
    declaration_->setObjectName("weakDeclarationExisting");
    declaration_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    declaration_->setMinimumContentsLength(36);
    if (auto* view = qobject_cast<QListView*>(declaration_->view()))
        view->setUniformItemSizes(true);
    choice_model_ = new DeclarationChoiceModel(this);
    declaration_->setModel(choice_model_);
    form->addRow("Mapping action", declaration_);
    fallback_ = new QComboBox(this);
    fallback_->setObjectName("weakDeclarationFallback");
    fallback_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    fallback_->setMinimumContentsLength(36);
    fallback_->setEditable(true);
    fallback_->setInsertPolicy(QComboBox::NoInsert);
    fallback_->setCompleter(nullptr);
    fallback_->lineEdit()->setMaxLength(4096);
    fallback_->lineEdit()->setPlaceholderText(
        "Mapped symbol or member ID. Suggestions match the raw fallback name in your object.");
    form->addRow("Mapped fallback ID", fallback_);
    layout->addLayout(form);
    auto* tabs = new QTabWidget(this);
    tabs->setObjectName("weakDeclarationTabs");
    summary_ = new QPlainTextEdit(tabs);
    summary_->setObjectName("weakDeclarationSummary");
    summary_->setReadOnly(true);
    tabs->addTab(summary_, "Summary");
    effects_ = new WeakContextView("weakDeclaration", tabs);
    tabs->addTab(effects_, "Contextual effects");
    auto* field_split = new QSplitter(Qt::Vertical, tabs);
    fields_ = new QTableView(field_split);
    table(fields_, "weakDeclarationFields");
    field_model_ = new DeclarationFieldModel(this);
    fields_->setModel(field_model_);
    for (int n = 0; n < 3; ++n)
        fields_->setColumnWidth(n, n ? 180 : 260);
    fields_->setColumnHidden(0, true);
    add_column_menu(*fields_, 0, 3);
    field_details_ = new QPlainTextEdit(field_split);
    field_details_->setReadOnly(true);
    field_details_->setObjectName("weakDeclarationFieldDetails");
    field_split->setSizes({230, 120});
    tabs->addTab(field_split, "Original fields");
    proofs_ = new QTableView(tabs);
    table(proofs_, "weakDeclarationProofs");
    proof_model_ = new DeclarationProofModel(this);
    proofs_->setModel(proof_model_);
    proofs_->setColumnWidth(0, 160);
    tabs->addTab(proofs_, "Verification changes");
    layout->addWidget(tabs, 1);
    technical_ = new QPlainTextEdit(this);
    technical_->setObjectName("weakDeclarationTechnical");
    technical_->setReadOnly(true);
    technical_->setMaximumHeight(ui::text_panel_height);
    layout->addWidget(make_disclosure("Technical details", "weakDeclarationTechnicalToggle", *technical_, this));
    layout->addWidget(technical_);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
    prepare_ = buttons->addButton("Prepare review", QDialogButtonBox::ActionRole);
    prepare_->setObjectName("weakDeclarationPrepare");
    apply_ = buttons->addButton("Apply mapping edit", QDialogButtonBox::ActionRole);
    ui::set_primary(*apply_);
    apply_->setObjectName("weakDeclarationApply");
    apply_->setEnabled(false);
    prepare_->setEnabled(false);
    layout->addWidget(buttons);
    debounce_ = new QTimer(this);
    debounce_->setSingleShot(true);
    debounce_->setInterval(120);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(apply_, &QPushButton::clicked, this, [this] {
        if (review_ && review_->summary().changed && !stale_ && !closed_)
            accept();
    });
    connect(prepare_, &QPushButton::clicked, this, &WeakDeclarationDialog::prepare);
    connect(debounce_, &QTimer::timeout, this, &WeakDeclarationDialog::filter_records);
    connect(filter_, &QLineEdit::textChanged, this, [this] {
        if (filling_ || !browser_ || closed_ || stale_)
            return;
        filtering_ = true;
        clear_review();
        records_->setEnabled(false);
        declaration_->setEnabled(false);
        fallback_->setEnabled(false);
        debounce_->start();
    });
    connect(records_->selectionModel(), &QItemSelectionModel::currentRowChanged, this, [this] { selected(); });
    connect(declaration_, &QComboBox::currentIndexChanged, this, [this] {
        if (!filling_) {
            choose_fallback();
            clear_review();
        }
    });
    connect(fallback_, &QComboBox::editTextChanged, this, [this] {
        if (!filling_)
            clear_review();
    });
    connect(fields_->selectionModel(), &QItemSelectionModel::currentRowChanged, this, [this] { field_details(); });
    filter_->setEnabled(false);
    records_->setEnabled(false);
    declaration_->setEnabled(false);
    fallback_->setEnabled(false);
    capture();
}
WeakDeclarationDialog::~WeakDeclarationDialog() { runner_.reset(); }
void WeakDeclarationDialog::done(int outcome)
{
    closed_ = true;
    ++serial_;
    debounce_->stop();
    runner_->cancel();
    if (outcome != QDialog::Accepted)
        review_.reset();
    QDialog::done(outcome);
}
void WeakDeclarationDialog::clear_review()
{
    ++serial_;
    runner_->cancel();
    review_.reset();
    effects_->install({});
    field_model_->install({});
    proof_model_->install({});
    field_details_->clear();
    technical_->clear();
    apply_->setEnabled(false);
    prepare_->setEnabled(!stale_ && !closed_ && !filtering_ && image_ && request().has_value());
    if (!stale_ && !closed_)
        summary_->setPlainText("Choose the inputs, then prepare and check the candidate before applying it.");
}
void WeakDeclarationDialog::invalidate(const QString& why)
{
    stale_ = true;
    filtering_ = false;
    debounce_->stop();
    clear_review();
    filter_->setEnabled(false);
    records_->setEnabled(false);
    declaration_->setEnabled(false);
    fallback_->setEnabled(false);
    status_->setText("Declarations out of date. " + why);
    summary_->setPlainText(why);
}
void WeakDeclarationDialog::capture()
{
    const auto serial = ++serial_;
    auto result = std::make_shared<std::shared_ptr<const DeclarationBrowser>>();
    const auto model = revision_;
    const auto object = object_;
    const auto unit = unit_;
    QPointer<WeakDeclarationDialog> self(this);
    runner_->submit(
        [model, object, unit, result](std::stop_token stop) {
            NativeTaskControl c;
            c.stop_token = stop;
            *result = capture_browser(model, object, unit, &c);
        },
        [self, result, serial](std::exception_ptr error, auto) {
            if (!self || self->serial_ != serial || self->stale_ || self->closed_)
                return;
            if (error) {
                try {
                    std::rethrow_exception(error);
                } catch (const std::exception& e) {
                    self->status_->setText("Could not read declarations: " + text(e.what()));
                }
                return;
            }
            self->browser_ = *result;
            self->filling_ = true;
            self->choice_model_->install(*result);
            int chosen = 0;
            if (!self->preferred_declaration_.empty()) {
                const auto& declarations = (*result)->declarations;
                const auto at =
                    std::ranges::find(declarations, self->preferred_declaration_, &WeakExternalDeclaration::id);
                if (at == declarations.end()) {
                    self->filling_ = false;
                    self->invalidate("The selected declaration is missing.");
                    return;
                }
                chosen = 1 + static_cast<int>(at - declarations.begin());
            }
            self->declaration_->setCurrentIndex(chosen);
            self->filling_ = false;
            self->filter_->setEnabled(true);
            if (!self->selected_raw_ && !(*result)->records.empty())
                self->selected_raw_ = (*result)->records.front().record.raw_symbol_index;
            self->filter_records();
        });
}
void WeakDeclarationDialog::filter_records()
{
    if (stale_ || closed_ || !browser_)
        return;
    filtering_ = true;
    clear_review();
    records_->setEnabled(false);
    declaration_->setEnabled(false);
    fallback_->setEnabled(false);
    const auto serial = serial_;
    const auto browser = browser_;
    const auto query = filter_->text().toUtf8().toStdString();
    auto rows = std::make_shared<std::vector<std::size_t>>();
    QPointer<WeakDeclarationDialog> self(this);
    runner_->submit(
        [browser, query, rows](std::stop_token stop) {
            for (std::size_t n = 0; n < browser->records.size(); ++n) {
                if (stop.stop_requested())
                    throw TaskCancelled{};
                const auto& r = browser->records[n].record;
                if (r.name.find(query) != std::string::npos ||
                    r.contract.fallback_name.find(query) != std::string::npos)
                    rows->push_back(n);
            }
        },
        [self, serial, browser, rows](std::exception_ptr error, auto) {
            if (!self || self->serial_ != serial || self->stale_ || self->closed_)
                return;
            if (error) {
                self->status_->setText("Record filtering stopped. Change the filter to retry.");
                return;
            }
            self->filling_ = true;
            self->record_model_->install(browser, std::move(*rows));
            int selected = -1;
            if (self->selected_raw_)
                for (int n = 0; n < self->record_model_->rowCount(); ++n)
                    if (self->record_model_->record(n)->record.raw_symbol_index == self->selected_raw_) {
                        selected = n;
                        break;
                    }
            if (selected >= 0) {
                self->records_->setCurrentIndex(self->record_model_->index(selected, 0));
                self->records_->selectRow(selected);
            } else
                self->records_->setCurrentIndex({});
            self->filling_ = false;
            self->filtering_ = false;
            self->records_->setEnabled(true);
            self->declaration_->setEnabled(true);
            self->fallback_->setEnabled(selected >= 0);
            self->status_->setText("Object " + shown(self->unit_) + " · " +
                                   QString::number(self->record_model_->rowCount()) + " of " +
                                   QString::number(browser->records.size()) + " weak primary symbols. " +
                                   (self->image_ ? "Check the mapping change against the verified original image."
                                                 : "Attach the verified original image to prepare a review."));
            self->selected();
        });
}
void WeakDeclarationDialog::selected()
{
    if (filling_ || stale_ || closed_ || filtering_)
        return;
    if (const auto* raw = record_model_->record(records_->currentIndex().row())) {
        const bool same = selected_raw_ == raw->record.raw_symbol_index;
        selected_raw_ = raw->record.raw_symbol_index;
        if (!same || (fallback_->count() == 0 && fallback_->currentText().isEmpty()))
            choose_fallback();
        else
            fallback_->setEnabled(true);
    } else
        fallback_->setEnabled(false);
    clear_review();
}
void WeakDeclarationDialog::choose_fallback()
{
    if (!browser_)
        return;
    const QSignalBlocker block(fallback_);
    filling_ = true;
    fallback_->clear();
    const auto* raw = record_model_->record(records_->currentIndex().row());
    if (!raw) {
        fallback_->setEnabled(false);
        filling_ = false;
        return;
    }
    const auto at = browser_->fallbacks.find(raw->record.contract.fallback_name);
    if (at != browser_->fallbacks.end())
        for (const auto& c : at->second.rows) {
            fallback_->addItem(text(c.id), text(c.id));
            fallback_->setItemData(fallback_->count() - 1, "<qt>" + shown(c.label).toHtmlEscaped() + "</qt>",
                                   Qt::ToolTipRole);
        }
    QString chosen;
    const auto index = declaration_->currentIndex();
    if (index > 0 && static_cast<std::size_t>(index) <= browser_->declarations.size()) {
        const auto& old = browser_->declarations[static_cast<std::size_t>(index - 1)];
        if (old.fallback_name == raw->record.contract.fallback_name)
            chosen = text(old.fallback_id);
    }
    if (chosen.isEmpty() && at != browser_->fallbacks.end() && at->second.rows.size() == 1 && !at->second.truncated)
        chosen = text(at->second.rows.front().id);
    fallback_->setCurrentIndex(-1);
    fallback_->setEditText(chosen);
    fallback_->setEnabled(true);
    filling_ = false;
    fallback_->setToolTip(
        at != browser_->fallbacks.end() && at->second.truncated
            ? "Showing the first 256 candidates with the same name. Enter an ID to select another."
            : "Suggestions match the raw fallback name in your object. Enter an ID when more than one symbol has that name.");
}
std::optional<d::WeakDeclarationRepairRequest> WeakDeclarationDialog::request() const
{
    if (!browser_ || filtering_)
        return {};
    const auto* raw = record_model_->record(records_->currentIndex().row());
    if (!raw)
        return {};
    auto fallback = fallback_->currentText().toUtf8().toStdString();
    // Selecting a suggestion uses its exact producer ID, not its decorated label.
    if (fallback_->currentIndex() >= 0 && fallback_->currentText() == fallback_->itemText(fallback_->currentIndex()))
        fallback = fallback_->currentData().toString().toUtf8().toStdString();
    if (fallback.empty())
        return {};
    const auto index = declaration_->currentIndex();
    if (index < 0 || static_cast<std::size_t>(index) > browser_->declarations.size())
        return {};
    return d::WeakDeclarationRepairRequest{
        unit_, index ? browser_->declarations[static_cast<std::size_t>(index - 1)].id : StableId{}, std::move(fallback),
        raw->primary};
}
void WeakDeclarationDialog::prepare()
{
    const auto chosen = request();
    if (!chosen || stale_ || closed_ || filtering_ || !image_)
        return;
    clear_review();
    prepare_->setEnabled(false);
    summary_->setPlainText("Checking the selected record, original fields and verification dependencies…");
    const auto serial = serial_;
    const auto model = revision_;
    const auto image = image_;
    const auto object = object_;
    struct Result {
        std::optional<d::WeakDeclarationRepair> review;
        std::shared_ptr<const WeakContextNames> names;
        QString summary, technical;
    };
    auto result = std::make_shared<Result>();
    QPointer<WeakDeclarationDialog> self(this);
    runner_->submit(
        [model, image, object, chosen, result](std::stop_token stop) {
            NativeTaskControl c;
            c.stop_token = stop;
            result->review = d::prepare_weak_declaration_repair(model, image, object, *chosen, &c);
            result->names = weak_context_names(model, result->review->summary().effects, &c);
            result->summary = describe(result->review->summary());
            result->technical = describe_technical(result->review->summary());
            detail::task_checkpoint(&c);
        },
        [self, result, serial](std::exception_ptr error, auto) {
            if (!self || self->serial_ != serial || self->stale_ || self->closed_)
                return;
            self->prepare_->setEnabled(self->request().has_value());
            if (error) {
                try {
                    std::rethrow_exception(error);
                } catch (const std::exception& e) {
                    self->summary_->setPlainText("Review refused: " + text(e.what()));
                }
                return;
            }
            self->review_ = *result->review;
            self->summary_->setPlainText(result->summary);
            self->technical_->setPlainText(result->technical);
            auto owner = std::make_shared<const d::WeakDeclarationRepair>(*result->review);
            self->field_model_->install(owner);
            self->proof_model_->install(owner);
            self->effects_->install(weak_context_effects(*result->review), result->names);
            self->apply_->setEnabled(self->review_->summary().changed);
        });
}
void WeakDeclarationDialog::field_details()
{
    const auto* f = field_model_->field(fields_->currentIndex().row());
    if (!f) {
        field_details_->clear();
        return;
    }
    const auto& r = f->reference;
    field_details_->setPlainText("Relocation: " + text(r.id) + "\nOwner: " + text(r.contribution_id) +
                                 "\nOriginal source RVA: " + hex(r.source.value) +
                                 " · VA: " + hex(std::uint64_t(revision_.image().image_base) + r.source.value) +
                                 "\nFile offset: " + hex(f->file_offset) + " · raw word: " + hex(f->word) +
                                 "\nRelocation target in the mapping: " + text(r.target_id) + " · addend: " +
                                 QString::number(r.addend) + "\nDestination RVA: " + hex(f->destination) +
                                 "\nObservations and projection addends in the mapping are unchanged.");
}
} // namespace diffzilla::gui
