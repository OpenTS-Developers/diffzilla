#include "weak_removal_dialog.hpp"
#include "theme.hpp"
#include "diff_chrome.hpp"
#include "latest_task_runner.hpp"
#include "ordinary_repair_dialog.hpp"
#include <QAbstractTableModel>
#include <QCheckBox>
#include <QDialogButtonBox>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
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
#include <array>
#include <limits>
#include <map>
#include <set>

namespace diffzilla::gui
{
namespace d = diffzilla::diff;
namespace
{
QString text(std::string_view value) { return QString::fromUtf8(value.data(), static_cast<qsizetype>(value.size())); }
std::string utf8(const QString& value)
{
    const auto bytes = value.toUtf8();
    return {bytes.constData(), static_cast<std::size_t>(bytes.size())};
}
QString bounded(const QString& value, qsizetype limit = 512)
{
    return value.size() <= limit ? value : value.left(limit) + QStringLiteral("…");
}
QString context(FoldSourceContext value)
{
    switch (value) {
    case FoldSourceContext::Canonical:
        return "Mapping field";
    case FoldSourceContext::Member:
        return "Member default";
    case FoldSourceContext::Emission:
        return "Emitted occurrence";
    }
    return "Unknown";
}
void setup_table(QTableView* table)
{
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    configure_result_table(*table);
}
QVariant cell(const QString& value, int role)
{
    if (role == Qt::DisplayRole)
        return bounded(value);
    if (role == Qt::ToolTipRole)
        return "<pre>" + bounded(value, 16384).toHtmlEscaped() + "</pre>";
    return {};
}
struct RecordKey {
    d::WeakRemovalKind kind;
    std::size_t index, declaration;
};
} // namespace
struct WeakDecisionCapture {
    WeakExternalModel weak;
    std::vector<RecordKey> rows;
    std::map<std::string_view, std::size_t> declarations, projections;
    std::vector<std::size_t> dependents;
};
namespace
{
const StableId& record_id(const WeakDecisionCapture& c, const RecordKey& row)
{
    if (row.kind == d::WeakRemovalKind::OrdinaryOverride)
        return c.weak.ordinary_overrides[row.index].id;
    return row.kind == d::WeakRemovalKind::Declaration ? c.weak.declarations[row.index].id
                                                       : c.weak.projections[row.index].id;
}
WeakUnitKind exact_scope(const ProjectReadView& model, std::string_view id, const NativeTaskControl& control)
{
    for (const auto& unit : model.comparison_units()) {
        detail::task_checkpoint(&control);
        if (unit.id == id)
            return WeakUnitKind::Unit;
    }
    bool found = false, explicit_units = false;
    for (const auto& module : model.modules()) {
        detail::task_checkpoint(&control);
        if (module.id == id) {
            found = true;
            break;
        }
    }
    for (const auto& unit : model.comparison_units()) {
        detail::task_checkpoint(&control);
        explicit_units |= unit.module_id == id;
    }
    if (!found || explicit_units)
        throw ValidationError("Choose an object by its ID.");
    return WeakUnitKind::Module;
}
std::shared_ptr<const WeakDecisionCapture> capture_records(const ProjectReadView& model, std::string_view unit,
                                                           const NativeTaskControl& control)
{
    if (!model.valid() || !model.structurally_validated())
        throw ValidationError("Open a validated mapping to review this change");
    const auto scope = exact_scope(model, unit, control);
    auto capture = std::make_shared<WeakDecisionCapture>();
    capture->weak = weak_externals(model, {}, &control);
    capture->dependents.resize(capture->weak.declarations.size());
    for (std::size_t n = 0; n < capture->weak.declarations.size(); ++n) {
        detail::task_checkpoint(&control);
        const auto& decl = capture->weak.declarations[n];
        capture->declarations.emplace(decl.id, n);
        if (decl.unit_kind == scope && decl.unit_id == unit)
            capture->rows.push_back({d::WeakRemovalKind::Declaration, n, n});
    }
    for (std::size_t n = 0; n < capture->weak.projections.size(); ++n) {
        detail::task_checkpoint(&control);
        const auto& p = capture->weak.projections[n];
        capture->projections.emplace(p.id, n);
        const auto index = capture->declarations.at(p.declaration_id);
        ++capture->dependents[index];
        const auto& decl = capture->weak.declarations[index];
        if (decl.unit_kind == scope && decl.unit_id == unit)
            capture->rows.push_back({d::WeakRemovalKind::Projection, n, index});
    }
    for (std::size_t n = 0; n < capture->weak.ordinary_overrides.size(); ++n) {
        detail::task_checkpoint(&control);
        const auto& ordinary = capture->weak.ordinary_overrides[n];
        if (ordinary.unit_kind == scope && ordinary.unit_id == unit)
            capture->rows.push_back({d::WeakRemovalKind::OrdinaryOverride, n, std::numeric_limits<std::size_t>::max()});
    }
    return capture;
}
std::shared_ptr<const std::vector<std::size_t>> filter_rows(const WeakDecisionCapture& c, std::string_view query,
                                                            const NativeTaskControl& control)
{
    auto rows = std::make_shared<std::vector<std::size_t>>();
    rows->reserve(c.rows.size());
    for (std::size_t n = 0; n < c.rows.size(); ++n) {
        detail::task_checkpoint(&control);
        const auto& r = c.rows[n];
        if (r.kind == d::WeakRemovalKind::OrdinaryOverride) {
            const auto& ordinary = c.weak.ordinary_overrides[r.index];
            const std::array<std::string_view, 11> fields{ordinary.id, ordinary.unit_id, ordinary.reference_id,
                                                         ordinary.source_id, "ordinary", "Not weak", "not weak", "Not-weak", "not-weak",
                                                         // The earlier word still finds these rows.
                                                         "Non-weak", "non-weak"};
            if (query.empty() ||
                std::ranges::any_of(fields, [&](auto value) { return value.find(query) != value.npos; }))
                rows->push_back(n);
            continue;
        }
        const auto& decl = c.weak.declarations[r.declaration];
        const auto* p = r.kind == d::WeakRemovalKind::Projection ? &c.weak.projections[r.index] : nullptr;
        const std::array<std::string_view, 7> fields{record_id(c, r),
                                                     decl.name,
                                                     decl.fallback_name,
                                                     decl.unit_id,
                                                     p ? std::string_view(p->reference_id) : std::string_view{},
                                                     p ? std::string_view(p->source_id) : std::string_view{},
                                                     r.kind == d::WeakRemovalKind::Projection ? "projection"
                                                                                              : "declaration"};
        if (query.empty() || std::ranges::any_of(fields, [&](auto s) { return s.find(query) != s.npos; }))
            rows->push_back(n);
    }
    return rows;
}
QString expression(const d::WeakRemovalEffect& effect, const d::WeakRemovalExpression& e,
                   const std::map<StableId, std::string>* names = nullptr)
{
    if (!e.projection.empty())
        return text(e.weak_name) + " → " + text(e.fallback_name) +
               QString(" + (%1); search %2 [%3]").arg(e.addend).arg(e.search).arg(text(e.projection));
    QString name = text(effect.original.target_id);
    if (names)
        if (const auto at = names->find(effect.original.target_id); at != names->end())
            name = text(at->second) + " [" + name + "]";
    auto value = "Mapping target " + name + QString(" + (%1)").arg(effect.original.addend);
    if (effect.ordinary_choice)
        value += "; folded target " + text(effect.ordinary_choice->target_member_id);
    if (!e.ordinary_override.empty())
        value += "; saved not-weak decision [" + text(e.ordinary_override) + "] from " + context(e.decision_context) +
                 (e.decision_source.empty() ? QString{} : " [" + text(e.decision_source) + "]");
    else
        value += "; no scoped override";
    return value;
}
QString effect_state(const d::WeakRemovalEffect& effect)
{
    if (!effect.effective_decision_changes)
        return "Unchanged override";
    if (effect.future_default)
        return "Future default removed";
    if (!effect.after.projection.empty())
        return "Inherited default applies";
    if (!effect.after.ordinary_override.empty())
        return "Inherited not-weak default applies";
    return "Mapping's own target applies";
}
} // namespace
class WeakDecisionModel final : public QAbstractTableModel
{
  public:
    using QAbstractTableModel::QAbstractTableModel;
    void install(std::shared_ptr<const WeakDecisionCapture> data, std::shared_ptr<const std::vector<std::size_t>> rows)
    {
        beginResetModel();
        data_ = std::move(data);
        rows_ = std::move(rows);
        endResetModel();
    }
    const RecordKey* choice(int row) const
    {
        return data_ && rows_ && row >= 0 && static_cast<std::size_t>(row) < rows_->size()
                   ? &data_->rows[(*rows_)[static_cast<std::size_t>(row)]]
                   : nullptr;
    }
    int rowCount(const QModelIndex& parent = {}) const override
    {
        return parent.isValid() || !rows_ ? 0 : static_cast<int>(rows_->size());
    }
    int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : 6; }
    QVariant headerData(int n, Qt::Orientation orientation, int role) const override
    {
        if (orientation != Qt::Horizontal || role != Qt::DisplayRole || n < 0 || n >= 6)
            return {};
        return std::array<const char*, 6>{"Kind",       "Record ID", "Expression / raw name",
                                          "Relocation", "Context",   "Source / object"}[n];
    }
    QVariant data(const QModelIndex& index, int role) const override
    {
        if (role != Qt::DisplayRole && role != Qt::ToolTipRole && role != Qt::UserRole)
            return {};
        const auto* r = choice(index.row());
        if (!index.isValid() || !r || index.column() < 0 || index.column() >= 6)
            return {};
        if (role == Qt::UserRole)
            return text(record_id(*data_, *r));
        if (r->kind == d::WeakRemovalKind::OrdinaryOverride) {
            const auto& ordinary = data_->weak.ordinary_overrides[r->index];
            const std::array<QString, 6> values{
                "Not weak",
                text(ordinary.id),
                "Mapping field / folded",
                text(ordinary.reference_id),
                context(ordinary.context),
                text(ordinary.source_id.empty() ? ordinary.unit_id : ordinary.source_id)};
            return cell(values[static_cast<std::size_t>(index.column())], role);
        }
        const auto& decl = data_->weak.declarations[r->declaration];
        const auto* p = r->kind == d::WeakRemovalKind::Projection ? &data_->weak.projections[r->index] : nullptr;
        const std::array<QString, 6> values{p ? "Projection" : "Declaration",
                                            text(record_id(*data_, *r)),
                                            text(decl.name),
                                            p ? text(p->reference_id) : QString{},
                                            p ? context(p->context) : "Object declaration",
                                            p ? text(p->source_id) : text(decl.unit_id)};
        return cell(values[static_cast<std::size_t>(index.column())], role);
    }

  private:
    std::shared_ptr<const WeakDecisionCapture> data_;
    std::shared_ptr<const std::vector<std::size_t>> rows_;
};
class WeakRemovalEffectModel final : public QAbstractTableModel
{
  public:
    using QAbstractTableModel::QAbstractTableModel;
    void install(std::optional<d::WeakRemoval> review,
                 std::shared_ptr<const std::map<StableId, std::string>> names = {})
    {
        beginResetModel();
        review_ = std::move(review);
        names_ = std::move(names);
        endResetModel();
    }
    const d::WeakRemovalEffect* effect(int row) const
    {
        return review_ && row >= 0 && static_cast<std::size_t>(row) < review_->summary().effects.size()
                   ? &review_->summary().effects[static_cast<std::size_t>(row)]
                   : nullptr;
    }
    int rowCount(const QModelIndex& p = {}) const override
    {
        return p.isValid() || !review_ ? 0 : static_cast<int>(review_->summary().effects.size());
    }
    int columnCount(const QModelIndex& p = {}) const override { return p.isValid() ? 0 : 6; }
    QVariant headerData(int n, Qt::Orientation o, int role) const override
    {
        if (o != Qt::Horizontal || role != Qt::DisplayRole || n < 0 || n >= 6)
            return {};
        return std::array<const char*, 6>{"Relocation", "Context", "Source / object", "Before", "After", "Effect"}[n];
    }
    QVariant data(const QModelIndex& index, int role) const override
    {
        if (role != Qt::DisplayRole && role != Qt::ToolTipRole && role != Qt::UserRole)
            return {};
        const auto* e = effect(index.row());
        if (!index.isValid() || !e || index.column() < 0 || index.column() >= 6)
            return {};
        if (role == Qt::UserRole)
            return text(e->original.id);
        const std::array<QString, 6> values{text(e->original.id),
                                            context(e->context) + (e->future_default ? " (future)"
                                                                   : !e->active      ? " (disabled)"
                                                                                     : ""),
                                            text(e->source.empty() ? e->unit : e->source),
                                            expression(*e, e->before, names_.get()),
                                            expression(*e, e->after, names_.get()),
                                            effect_state(*e)};
        return cell(values[static_cast<std::size_t>(index.column())], role);
    }

  private:
    std::optional<d::WeakRemoval> review_;
    std::shared_ptr<const std::map<StableId, std::string>> names_;
};
class WeakRemovalProofModel final : public QAbstractTableModel
{
  public:
    using QAbstractTableModel::QAbstractTableModel;
    void install(std::optional<d::WeakRemoval> review)
    {
        beginResetModel();
        review_ = std::move(review);
        endResetModel();
    }
    int rowCount(const QModelIndex& p = {}) const override
    {
        return p.isValid() || !review_ ? 0
                                       : static_cast<int>(review_->summary().refreshed_proofs.size() +
                                                          review_->summary().cleared_proofs.size());
    }
    int columnCount(const QModelIndex& p = {}) const override { return p.isValid() ? 0 : 2; }
    QVariant headerData(int n, Qt::Orientation o, int role) const override
    {
        if (o != Qt::Horizontal || role != Qt::DisplayRole || n < 0 || n > 1)
            return {};
        return n == 0 ? "Change" : "Verification ID";
    }
    QVariant data(const QModelIndex& index, int role) const override
    {
        if (role != Qt::DisplayRole && role != Qt::ToolTipRole && role != Qt::UserRole)
            return {};
        if (!index.isValid() || !review_ || index.row() < 0 || index.row() >= rowCount() || index.column() < 0 ||
            index.column() > 1)
            return {};
        const auto& s = review_->summary();
        const auto n = static_cast<std::size_t>(index.row());
        const bool refreshed = n < s.refreshed_proofs.size();
        const auto& id = refreshed ? s.refreshed_proofs[n] : s.cleared_proofs[n - s.refreshed_proofs.size()];
        return cell(index.column() == 0 ? (refreshed ? "Rechecked" : "Out-of-date record cleared") : text(id), role);
    }

  private:
    std::optional<d::WeakRemoval> review_;
};
WeakRemovalDialog::WeakRemovalDialog(ProjectReadView model, std::shared_ptr<const PeImage> image, StableId unit,
                                     QWidget* parent)
    : QDialog(parent), revision_(std::move(model)), image_(std::move(image)), unit_(std::move(unit)),
      runner_(std::make_unique<LatestTaskRunner>("weak-removal-review"))
{
    setObjectName("weakRemovalDialog");
    setWindowTitle("Stored weak decisions · " +
                   (revision_.valid() ? bounded(text(revision_.name()), 100) : QString("No project")) + " · " +
                   bounded(text(unit_), 100));
    setWindowModality(Qt::WindowModal);
    resize(1150, 850);
    auto* layout = new QVBoxLayout(this);
    auto* intro = new QLabel(
        "Review or remove a saved weak or not-weak decision for a mapping field, member default or "
        "individual use. Saved relocation targets, addends and observations are unchanged. File > Save saves it.",
        this);
    intro->setTextFormat(Qt::PlainText);
    intro->setWordWrap(true);
    layout->addWidget(intro);
    status_ = new QLabel("Loading stored decisions…", this);
    status_->setObjectName("weakRemovalStatus");
    status_->setTextFormat(Qt::PlainText);
    status_->setWordWrap(true);
    layout->addWidget(status_);
    filter_ = new QLineEdit(this);
    filter_->setObjectName("weakRemovalFilter");
    filter_->setMaxLength(512);
    filter_->setPlaceholderText("Filter case-sensitive names, record IDs, relocations, sources or objects");
    filter_->setEnabled(false);
    layout->addWidget(filter_);
    auto* split = new QSplitter(Qt::Vertical, this);
    layout->addWidget(split, 1);
    auto* upper = new QWidget(split);
    auto* upper_layout = new QVBoxLayout(upper);
    upper_layout->setContentsMargins(ui::flush_margins);
    records_table_ = new QTableView(upper);
    records_table_->setObjectName("weakRemovalRecords");
    setup_table(records_table_);
    records_model_ = new WeakDecisionModel(records_table_);
    records_table_->setModel(records_model_);
    records_table_->setEnabled(false);
    upper_layout->addWidget(records_table_);
    cascade_ = new QCheckBox("Also remove dependent stored projections", upper);
    cascade_->setObjectName("weakRemovalCascade");
    cascade_->setEnabled(false);
    upper_layout->addWidget(cascade_);
    tabs_ = new QTabWidget(split);
    effects_table_ = new QTableView(tabs_);
    effects_table_->setObjectName("weakRemovalEffects");
    setup_table(effects_table_);
    effects_model_ = new WeakRemovalEffectModel(effects_table_);
    effects_table_->setModel(effects_model_);
    tabs_->addTab(effects_table_, "Effective decisions");
    removed_table_ = new QTableView(tabs_);
    removed_table_->setObjectName("weakRemovalRemoved");
    setup_table(removed_table_);
    removed_model_ = new WeakDecisionModel(removed_table_);
    removed_table_->setModel(removed_model_);
    tabs_->addTab(removed_table_, "Removed records");
    proofs_table_ = new QTableView(tabs_);
    proofs_table_->setObjectName("weakRemovalProofs");
    setup_table(proofs_table_);
    proofs_model_ = new WeakRemovalProofModel(proofs_table_);
    proofs_table_->setModel(proofs_model_);
    tabs_->addTab(proofs_table_, "Verification changes");
    summary_ = new QPlainTextEdit(tabs_);
    summary_->setObjectName("weakRemovalSummary");
    summary_->setReadOnly(true);
    tabs_->addTab(summary_, "Review summary");
    details_ = new QPlainTextEdit(split);
    details_->setObjectName("weakRemovalDetails");
    details_->setReadOnly(true);
    split->setSizes({240, 280, 170});
    split->setStretchFactor(1, 1);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
    prepare_ = buttons->addButton("Prepare removal review", QDialogButtonBox::ActionRole);
    prepare_->setObjectName("weakRemovalPrepare");
    prepare_->setEnabled(false);
    apply_ = buttons->addButton("Apply removal to mapping", QDialogButtonBox::ActionRole);
    ui::set_primary(*apply_);
    apply_->setObjectName("weakRemovalApply");
    apply_->setEnabled(false);
    apply_->setAutoDefault(false);
    ordinary_ = buttons->addButton("Mark relocation as not weak…", QDialogButtonBox::ActionRole);
    ordinary_->setObjectName("weakRemovalOrdinary");
    ordinary_->setAutoDefault(false);
    ordinary_->setEnabled(false);
    connect(ordinary_, &QPushButton::clicked, this, [this] { review_ordinary(); });
    layout->addWidget(buttons);
    debounce_ = new QTimer(this);
    debounce_->setSingleShot(true);
    debounce_->setInterval(120);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(apply_, &QPushButton::clicked, this, [this] {
        if (!stale_ && review_)
            accept();
    });
    connect(prepare_, &QPushButton::clicked, this, [this] { prepare(); });
    connect(filter_, &QLineEdit::textChanged, this, [this] {
        if (stale_ || !records_)
            return;
        filtering_ = true;
        clear_review();
        records_table_->setEnabled(false);
        debounce_->start();
    });
    connect(debounce_, &QTimer::timeout, this, [this] { filter_records(); });
    connect(cascade_, &QCheckBox::toggled, this, [this] {
        if (!filling_)
            clear_review();
    });
    connect(records_table_->selectionModel(), &QItemSelectionModel::currentChanged, this, [this] {
        if (!filling_)
            selection_changed();
    });
    connect(removed_table_->selectionModel(), &QItemSelectionModel::currentChanged, this,
            [this] { record_details(removed_table_, removed_model_); });
    connect(effects_table_->selectionModel(), &QItemSelectionModel::currentChanged, this, [this] { effect_details(); });
    for (auto* table : {records_table_, removed_table_}) {
        table->setColumnWidth(0, 100);
        table->setColumnWidth(1, 210);
        table->setColumnWidth(2, 200);
        table->setColumnWidth(3, 160);
        table->setColumnWidth(4, 150);
        table->setColumnHidden(1, true);
        add_column_menu(*table, 0, 5);
    }
    effects_table_->setColumnWidth(0, 80);
    effects_table_->setColumnWidth(1, 150);
    effects_table_->setColumnWidth(2, 110);
    effects_table_->setColumnWidth(3, 270);
    effects_table_->setColumnWidth(4, 270);
    proofs_table_->setColumnWidth(0, 180);
    QTimer::singleShot(0, this, [this] { capture(); });
}
WeakRemovalDialog::~WeakRemovalDialog() { runner_.reset(); }
void WeakRemovalDialog::capture()
{
    if (stale_)
        return;
    const auto serial = ++serial_;
    const auto model = revision_;
    const auto unit = unit_;
    auto result = std::make_shared<std::shared_ptr<const WeakDecisionCapture>>();
    QPointer<WeakRemovalDialog> self(this);
    runner_->submit(
        [result, model, unit](std::stop_token stop) {
            NativeTaskControl c;
            c.stop_token = stop;
            *result = capture_records(model, unit, c);
        },
        [self, serial, result](std::exception_ptr error, auto) {
            if (!self || self->stale_ || serial != self->serial_)
                return;
            if (error) {
                try {
                    std::rethrow_exception(error);
                } catch (const std::exception& e) {
                    self->invalidate("Stored decisions unavailable: " + text(e.what()));
                }
                return;
            }
            self->records_ = *result;
            self->filter_->setEnabled(true);
            self->filter_records();
        });
}
std::optional<d::WeakRemovalRequest> WeakRemovalDialog::request() const
{
    const auto* row = records_model_->choice(records_table_->currentIndex().row());
    if (!records_ || !row || filtering_ || stale_)
        return {};
    return d::WeakRemovalRequest{row->kind, record_id(*records_, *row),
                                 row->kind == d::WeakRemovalKind::Declaration && cascade_->isChecked()};
}
void WeakRemovalDialog::clear_review()
{
    ++serial_;
    runner_->cancel();
    review_.reset();
    ordinary_review_.reset();
    if (ordinary_dialog_)
        ordinary_dialog_->invalidate("The selected decision or its source changed. Prepare the review again.");
    canonical_names_.reset();
    if (!stale_ && !filtering_ && records_)
        status_->setText("Inputs changed. Prepare a new removal review.");
    apply_->setEnabled(false);
    effects_model_->install({});
    removed_model_->install({}, {});
    proofs_model_->install({});
    summary_->clear();
    record_details(records_table_, records_model_);
    const auto chosen = request();
    prepare_->setEnabled(!stale_ && !filtering_ && image_ && chosen.has_value());
    ordinary_->setEnabled(!stale_ && !filtering_ && image_ && chosen &&
                          chosen->kind != d::WeakRemovalKind::Declaration);
}
void WeakRemovalDialog::filter_records()
{
    if (stale_ || !records_)
        return;
    filtering_ = true;
    clear_review();
    records_table_->setEnabled(false);
    status_->setText("Filtering stored decisions…");
    const auto serial = serial_;
    const auto records = records_;
    const auto query = utf8(filter_->text());
    auto result = std::make_shared<std::shared_ptr<const std::vector<std::size_t>>>();
    QPointer<WeakRemovalDialog> self(this);
    runner_->submit(
        [records, query, result](std::stop_token stop) {
            NativeTaskControl c;
            c.stop_token = stop;
            *result = filter_rows(*records, query, c);
        },
        [self, serial, records, result](std::exception_ptr error, auto) {
            if (!self || self->stale_ || serial != self->serial_)
                return;
            if (error) {
                try {
                    std::rethrow_exception(error);
                } catch (const std::exception& e) {
                    self->invalidate("Filtering refused: " + text(e.what()));
                }
                return;
            }
            self->filtering_ = false;
            self->filling_ = true;
            self->records_model_->install(records, *result);
            self->filling_ = false;
            self->records_table_->setEnabled(true);
            if (self->records_model_->rowCount())
                self->records_table_->setCurrentIndex(self->records_model_->index(0, 0));
            self->selection_changed();
            self->status_->setText(QString("Object %1 · %2 of %3 stored decisions. %4")
                                       .arg(bounded(text(self->unit_)))
                                       .arg((*result)->size())
                                       .arg(records->rows.size())
                                       .arg(self->image_ ? "Select a record and prepare its removal."
                                                         : "Attach the verified original image to prepare a removal."));
        });
}
void WeakRemovalDialog::selection_changed()
{
    if (stale_ || filtering_)
        return;
    filling_ = true;
    {
        const QSignalBlocker blocker(cascade_);
        cascade_->setChecked(false);
    }
    const auto* row = records_model_->choice(records_table_->currentIndex().row());
    const bool declaration = row && row->kind == d::WeakRemovalKind::Declaration;
    const auto count = declaration && records_ ? records_->dependents[row->declaration] : 0;
    cascade_->setVisible(declaration);
    cascade_->setEnabled(declaration && count);
    cascade_->setText(QString("Also remove %1 dependent projections").arg(count));
    filling_ = false;
    clear_review();
    record_details(records_table_, records_model_);
}
void WeakRemovalDialog::record_details(QTableView* table, WeakDecisionModel* model)
{
    const auto* row = model->choice(table->currentIndex().row());
    if (!row || !records_)
        return;
    if (row->kind == d::WeakRemovalKind::OrdinaryOverride) {
        const auto& ordinary = records_->weak.ordinary_overrides[row->index];
        const QStringList lines{
            "Record: " + text(ordinary.id),
            "Expression: saved not-weak decision",
            "Relocation: " + text(ordinary.reference_id),
            "Object ID: " + text(ordinary.unit_id),
            QString("Owner kind: ") + (ordinary.unit_kind == WeakUnitKind::Module ? "module" : "object"),
            "Scope: " + context(ordinary.context),
            "Scope ID: " + text(ordinary.source_id),
            "Source of the not-weak decision: " + text(ordinary.provenance),
            "The relocation uses the mapping's target and addend, with any applicable folded choice.",
            "Removal can make the inherited weak or not-weak member default apply again. Prepare the review to see both states."};
        details_->setPlainText(lines.join('\n'));
        return;
    }
    const auto& decl = records_->weak.declarations[row->declaration];
    QStringList lines{
        "Record: " + text(record_id(*records_, *row)),
        "Object ID: " + text(decl.unit_id),
        "Raw weak name: " + text(decl.name),
        QString("Owner kind: ") + (decl.unit_kind == WeakUnitKind::Module ? "module" : "object"),
        QString("Fallback kind: ") + (decl.fallback_kind == WeakFallbackKind::Member ? "fold member" : "symbol"),
        "Fallback raw name: " + text(decl.fallback_name),
        "Fallback ID: " + text(decl.fallback_id),
        QString("Search characteristic: %1").arg(decl.search),
        "Declaration ID: " + text(decl.id),
        "Source of the declaration: " + text(decl.provenance),
        QString("Stored projections using this declaration: %1").arg(records_->dependents[row->declaration])};
    if (row->kind == d::WeakRemovalKind::Projection) {
        const auto& p = records_->weak.projections[row->index];
        lines << "Relocation: " + text(p.reference_id) << "Scope: " + context(p.context)
              << "Scope ID: " + text(p.source_id) << QString("Projected addend: %1").arg(p.addend)
              << "Source of the projection: " + text(p.provenance);
    } else
        lines << "An unused declaration still affects linking. Apply removes it only if you select it.";
    details_->setPlainText(lines.join('\n'));
}
void WeakRemovalDialog::effect_details()
{
    const auto* e = effects_model_->effect(effects_table_->currentIndex().row());
    if (!e)
        return;
    QStringList lines{
        "Relocation: " + text(e->original.id),
        "Object ID: " + text(e->unit),
        "Context: " + context(e->context),
        "Context ID: " + text(e->source),
        e->future_default ? "Applies to future member occurrences in this object."
        : e->active       ? "Existing active occurrence."
                          : "Existing disabled occurrence.",
        "Before: " + expression(*e, e->before, canonical_names_.get()),
        "After: " + expression(*e, e->after, canonical_names_.get()),
        "Effect: " + effect_state(*e),
        "Relocation target ID (unchanged): " + text(e->original.target_id),
        QString("Addend (unchanged): %1").arg(e->original.addend),
        QString("Original field RVA: 0x%1").arg(e->original.source.value, 0, 16),
        "Source (unchanged): " + text(e->original.provenance),
        "Folded choices still apply to not-weak decisions. The final link is unresolved."};
    if (e->original.observed_target)
        lines << QString("Observed relocation target RVA (unchanged): 0x%1").arg(e->original.observed_target->value, 0, 16);
    if (e->ordinary_choice)
        lines << "Folded choice (unchanged): " + text(e->ordinary_choice->id) + " → " +
                     text(e->ordinary_choice->target_member_id);
    details_->setPlainText(lines.join('\n'));
}
void WeakRemovalDialog::invalidate(const QString& reason)
{
    stale_ = true;
    filtering_ = false;
    debounce_->stop();
    clear_review();
    filter_->setEnabled(false);
    records_table_->setEnabled(false);
    cascade_->setEnabled(false);
    status_->setText(reason);
    details_->setPlainText(reason);
}
void WeakRemovalDialog::prepare()
{
    if (stale_ || !image_ || !records_)
        return;
    const auto selected = request();
    if (!selected)
        return;
    clear_review();
    prepare_->setEnabled(false);
    status_->setText("Checking removal and related verification records against the image…");
    const auto serial = serial_;
    const auto records = records_;
    const auto model = revision_;
    const auto image = image_;
    struct Result {
        std::optional<d::WeakRemoval> review;
        std::shared_ptr<const std::vector<std::size_t>> removed;
        std::shared_ptr<const std::map<StableId, std::string>> names;
        std::size_t changed = 0, disabled = 0, future = 0;
    };
    auto result = std::make_shared<Result>();
    QPointer<WeakRemovalDialog> self(this);
    runner_->submit(
        [model, image, selected, records, result](std::stop_token stop) {
            NativeTaskControl control;
            control.stop_token = stop;
            result->review = d::prepare_weak_removal(model, image, *selected, &control);
            const auto& summary = result->review->summary();
            std::set<std::string_view> removed_ids;
            for (const auto& id : summary.removed_projections) {
                detail::task_checkpoint(&control);
                removed_ids.insert(id);
            }
            for (const auto& id : summary.removed_declarations) {
                detail::task_checkpoint(&control);
                removed_ids.insert(id);
            }
            for (const auto& id : summary.removed_ordinary_overrides) {
                detail::task_checkpoint(&control);
                removed_ids.insert(id);
            }
            auto indices = std::make_shared<std::vector<std::size_t>>();
            indices->reserve(removed_ids.size());
            for (std::size_t n = 0; n < records->rows.size(); ++n) {
                detail::task_checkpoint(&control);
                if (removed_ids.contains(record_id(*records, records->rows[n])))
                    indices->push_back(n);
            }
            if (indices->size() != removed_ids.size())
                throw ValidationError("The selected records belong to a different object.");
            result->removed = std::move(indices);
            std::set<std::string_view> targets;
            for (const auto& effect : summary.effects) {
                detail::task_checkpoint(&control);
                targets.insert(effect.original.target_id);
            }
            auto names = std::make_shared<std::map<StableId, std::string>>();
            for (const auto& symbol : model.symbols()) {
                detail::task_checkpoint(&control);
                if (targets.contains(symbol.id))
                    names->emplace(symbol.id, symbol.name);
            }
            result->names = std::move(names);
            for (const auto& effect : summary.effects) {
                detail::task_checkpoint(&control);
                result->changed += effect.effective_decision_changes;
                result->disabled += !effect.active;
                result->future += effect.future_default;
            }
        },
        [self, serial, records, result](std::exception_ptr error, auto) {
            if (!self || self->stale_ || serial != self->serial_)
                return;
            self->prepare_->setEnabled(true);
            if (error) {
                try {
                    std::rethrow_exception(error);
                } catch (const std::exception& e) {
                    self->status_->setText("Review refused: " + text(e.what()));
                    self->summary_->setPlainText(self->status_->text());
                    self->tabs_->setCurrentWidget(self->summary_);
                }
                return;
            }
            if (!result->review) {
                self->invalidate("Review did not produce a sealed candidate.");
                return;
            }
            self->review_ = *result->review;
            const auto& summary = self->review_->summary();
            self->canonical_names_ = result->names;
            self->effects_model_->install(self->review_, self->canonical_names_);
            self->proofs_model_->install(self->review_);
            self->removed_model_->install(records, result->removed);
            self->summary_->setPlainText(
                QString("Selected record: %1\nRemove %2 "
                        "projection(s), %3 declaration(s) and %10 not-weak override(s).\nAffected "
                        "uses: %4. Changed decisions: %5. Future defaults: %6. Disabled uses: %7.\nVerification "
                        "records rechecked: %8. Out-of-date verification "
                        "records cleared: %9.\n\nMapping relocation "
                        "targets, addends, observations and folded choices are unchanged.\nThe source and "
                        "feature setting are unchanged. Apply removes an unused declaration only if you select it.\nRemoving an "
                        "individual override can make a weak or "
                        "not-weak member default apply again. A saved not-weak decision overrides an "
                        "inherited one. This review only removes decisions.\nReview all tabs before Apply. "
                        "File > Save saves it. The review reads "
                        "no compiler output and does not resolve the final link.")
                    .arg(text(summary.request.id))
                    .arg(summary.removed_projections.size())
                    .arg(summary.removed_declarations.size())
                    .arg(summary.effects.size())
                    .arg(result->changed)
                    .arg(result->future)
                    .arg(result->disabled)
                    .arg(summary.refreshed_proofs.size())
                    .arg(summary.cleared_proofs.size())
                    .arg(summary.removed_ordinary_overrides.size()));
            self->status_->setText("Ready. Check the records to remove, the decisions that will apply and the verification changes.");
            self->tabs_->setCurrentWidget(summary.effects.empty() ? static_cast<QWidget*>(self->removed_table_)
                                                                  : self->effects_table_);
            if (!summary.effects.empty())
                self->effects_table_->setCurrentIndex(self->effects_model_->index(0, 0));
            self->apply_->setEnabled(true);
        });
}
void WeakRemovalDialog::review_ordinary()
{
    const auto* row = records_model_->choice(records_table_->currentIndex().row());
    if (stale_ || filtering_ || !image_ || !row || !records_ || row->kind == d::WeakRemovalKind::Declaration)
        return;
    d::OrdinaryRepairRequest chosen;
    chosen.unit = unit_;
    if (row->kind == d::WeakRemovalKind::OrdinaryOverride) {
        const auto& ordinary = records_->weak.ordinary_overrides[row->index];
        chosen.reference = ordinary.reference_id;
        chosen.context = ordinary.context;
        chosen.source = ordinary.source_id;
    } else {
        const auto& projection = records_->weak.projections[row->index];
        chosen.reference = projection.reference_id;
        chosen.context = projection.context;
        chosen.source = projection.source_id;
    }
    clear_review();
    const auto serial = serial_;
    QPointer<WeakRemovalDialog> self(this);
    QPointer<OrdinaryRepairDialog> child = new OrdinaryRepairDialog(revision_, image_, std::move(chosen), this);
    ordinary_dialog_ = child;
    const auto outcome = child->exec();
    const auto reviewed = child ? child->review() : std::optional<d::OrdinaryRepair>{};
    if (child)
        child->deleteLater();
    if (!self)
        return;
    if (ordinary_dialog_ == child)
        ordinary_dialog_.clear();
    if (stale_ || serial_ != serial || outcome != QDialog::Accepted || !reviewed)
        return;
    ordinary_review_ = reviewed;
    accept();
}
} // namespace diffzilla::gui
