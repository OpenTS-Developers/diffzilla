#include "project_data_problem.hpp"
#include "ordinary_repair_dialog.hpp"
#include "theme.hpp"
#include "diff_chrome.hpp"
#include "latest_task_runner.hpp"
#include "weak_context_view.hpp"
#include <QAbstractTableModel>
#include <QDialogButtonBox>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSplitter>
#include <QStringList>
#include <QTabWidget>
#include <QTableView>
#include <QTimer>
#include <QVBoxLayout>
#include <algorithm>
namespace diffzilla::gui
{
namespace d = diffzilla::diff;
namespace
{
QString text(std::string_view v) { return QString::fromUtf8(v.data(), static_cast<qsizetype>(v.size())); }
std::string utf8(const QString& v)
{
    const auto b = v.toUtf8();
    return {b.constData(), static_cast<std::size_t>(b.size())};
}
QString scope(FoldSourceContext c)
{
    switch (c) {
    case FoldSourceContext::Canonical:
        return "Mapping field";
    case FoldSourceContext::Member:
        return "Member default (future)";
    case FoldSourceContext::Emission:
        return "This occurrence";
    }
    return "Unknown";
}
QVariant cell(const QString& s, int role)
{
    if (role == Qt::DisplayRole)
        return s.size() <= 512 ? s : s.left(512) + QStringLiteral("…");
    if (role == Qt::ToolTipRole)
        return "<pre>" + s.left(16384).toHtmlEscaped() + "</pre>";
    return {};
}
void table_setup(QTableView* table)
{
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    configure_result_table(*table);
}
QString describe(const d::OrdinaryRepairSummary& s, const ProjectReadView& revision, const NativeTaskControl& control)
{
    std::string name;
    if (!s.original.target_id.starts_with("anchor:")) {
        const auto symbols = revision.symbols();
        if (symbols.has_id_index()) {
            if (const auto* symbol = symbols.find_id(s.original.target_id))
                name = symbol->name;
        } else {
            std::size_t visits = 0;
            for (const auto& symbol : symbols) {
                detail::task_checkpoint(&control);
                if (++visits > 4000000)
                    throw ValidationError("This relocation review needs more name lookups than the limit allows.");
                if (symbol.id == s.original.target_id) {
                    name = symbol.name;
                    break;
                }
            }
        }
    }
    QStringList lines{
        s.changed ? "Review this mapping change. File > Save saves it."
                  : "The mapping already has this not-weak decision for the selected use. No change is needed.",
        "Object ID: " + text(s.request.unit),
        "Relocation: " + text(s.request.reference),
        "Owner ID (unchanged): " + text(s.original.contribution_id),
        "Scope: " + scope(s.request.context) +
            (s.request.source.empty() ? QString{} : " [" + text(s.request.source) + "]"),
        QString("Original field RVA: 0x%1 · PE file offset: 0x%2")
            .arg(s.original.source.value, 0, 16)
            .arg(s.file_offset, 0, 16),
        QString("Original field VA: 0x%1")
            .arg(std::uint64_t(revision.image().image_base) + s.original.source.value, 0, 16),
        QString("Original 32-bit word: 0x%1").arg(s.original_word, 8, 16, QChar('0')),
        "Relocation target ID (unchanged): " + text(s.original.target_id),
        "Raw name (unchanged): " + (s.original.target_id.starts_with("anchor:")
                                                  ? QString("(allocation address without a symbol name)")
                                                  : text(name)),
        QString("Addend (unchanged): %1").arg(s.original.addend),
        QString(s.absolute ? "Intended fixed ABS value: 0x%1" : "Intended original RVA: 0x%1")
            .arg(s.intended_value, 0, 16),
        "Source (unchanged): " + text(s.original.provenance),
        "Verified original image SHA-256: " + text(s.image_sha256),
        "Not-weak decision: " + text(s.ordinary),
        QString("Affected uses: %1. Check the decisions before and after on the Contextual effects tab.").arg(s.effects.size()),
        "The original bytes agree with the address this relocation gives. Applying it changes the mapping only.",
        "The saved relocation targets, addends, observations and folded choices are unchanged."};
    if (s.original.observed_target)
        lines << QString("Observed relocation target RVA (unchanged): 0x%1").arg(s.original.observed_target->value, 0, 16);
    if (s.original.observed_absolute_value)
        lines << QString("Observed fixed ABS (unchanged): 0x%1").arg(*s.original.observed_absolute_value, 0, 16);
    if (!s.original.file.empty())
        lines << "Saved in: " + text(s.original.file) + ":" + QString::number(s.original.line);
    if (s.existing_ordinary)
        lines << "Source of the current not-weak decision: " + text(s.existing_ordinary->provenance);
    if (!s.evidence_source.empty())
        lines << "Original byte-record Source: " + text(s.evidence_source)
              << QString("Source record: %1 (one-based original PE byte)").arg(std::uint64_t(s.file_offset) + 1);
    if (s.replaced_projection)
        lines << "Weak projection replaced: " + text(s.replaced_projection->id)
              << "Source of the previous projection: " + text(s.replaced_projection->provenance)
              << "Undo reverses the removal and the replacement together.";
    if (s.retained_declaration)
        lines << "Weak declaration still stored: " + text(s.retained_declaration->id) + " · " +
                     text(s.retained_declaration->name)
              << "Source of the weak declaration: " + text(s.retained_declaration->provenance)
              << "The object still contains its COFF weak declaration, even if unused. Declaration removal requires a separate "
                 "review.";
    if (s.request.context == FoldSourceContext::Member)
        lines << "This default applies to future uses of the copy in this object. Existing overrides still apply.";
    else if (s.request.context == FoldSourceContext::Emission)
        lines << "This changes one use. Its inherited default is still stored.";
    else
        lines << "Editing the mapping field leaves the decisions for copied bodies unchanged.";
    if (s.adds_project_feature)
        lines << "Adds weak-mapping metadata to this project. Tools without this feature will refuse it.";
    lines << QString("Verification records rechecked: %1. Out-of-date verification records cleared: %2. The table lists only "
                     "changes.")
                 .arg(s.refreshed_proofs.size())
                 .arg(s.cleared_proofs.size());
    return lines.join('\n');
}
} // namespace
class OrdinaryScopeModel final : public QAbstractTableModel
{
  public:
    using QAbstractTableModel::QAbstractTableModel;
    void install(std::shared_ptr<const d::OrdinaryScopeChoices> c, std::shared_ptr<const std::vector<std::size_t>> rows)
    {
        beginResetModel();
        choices_ = std::move(c);
        rows_ = std::move(rows);
        endResetModel();
    }
    const d::OrdinaryScopeChoice* choice(int row) const
    {
        return choices_ && rows_ && row >= 0 && static_cast<std::size_t>(row) < rows_->size()
                   ? &choices_->choices[(*rows_)[static_cast<std::size_t>(row)]]
                   : nullptr;
    }
    int rowCount(const QModelIndex& p = {}) const override
    {
        return p.isValid() || !rows_ ? 0 : static_cast<int>(rows_->size());
    }
    int columnCount(const QModelIndex& p = {}) const override { return p.isValid() ? 0 : 4; }
    QVariant headerData(int n, Qt::Orientation o, int r) const override
    {
        if (o != Qt::Horizontal || r != Qt::DisplayRole || n < 0 || n >= 4)
            return {};
        static constexpr const char* headers[]{"Scope", "Source ID", "Name / description", "Existing occurrence"};
        return headers[n];
    }
    QVariant data(const QModelIndex& i, int role) const override
    {
        const auto* c = choice(i.row());
        if (!i.isValid() || !c || i.column() < 0 || i.column() >= 4)
            return {};
        if (role == Qt::UserRole)
            return text(c->source);
        if (role == Qt::UserRole + 1)
            return static_cast<int>(c->context);
        if (role != Qt::DisplayRole && role != Qt::ToolTipRole)
            return {};
        const QString values[]{scope(c->context), c->source.empty() ? "(mapping field)" : text(c->source), text(c->name),
                               c->context == FoldSourceContext::Canonical ? "Mapping field"
                               : c->enabled                               ? "Active"
                                                                          : "Disabled"};
        return cell(values[i.column()], role);
    }

  private:
    std::shared_ptr<const d::OrdinaryScopeChoices> choices_;
    std::shared_ptr<const std::vector<std::size_t>> rows_;
};
class OrdinaryProofModel final : public QAbstractTableModel
{
  public:
    using QAbstractTableModel::QAbstractTableModel;
    void install(std::optional<d::OrdinaryRepair> review)
    {
        beginResetModel();
        review_ = std::move(review);
        endResetModel();
    }
    std::pair<QString, QString> fact(int row) const
    {
        if (!review_ || row < 0)
            return {};
        const auto& s = review_->summary();
        const auto n = static_cast<std::size_t>(row);
        if (n < s.refreshed_proofs.size())
            return {"Rechecked", text(s.refreshed_proofs[n])};
        const auto after = n - s.refreshed_proofs.size();
        return after < s.cleared_proofs.size() ? std::pair{QString("Out-of-date record cleared"), text(s.cleared_proofs[after])}
                                               : std::pair<QString, QString>{};
    }
    int rowCount(const QModelIndex& p = {}) const override
    {
        return p.isValid() || !review_ ? 0
                                       : static_cast<int>(review_->summary().refreshed_proofs.size() +
                                                          review_->summary().cleared_proofs.size());
    }
    int columnCount(const QModelIndex& p = {}) const override { return p.isValid() ? 0 : 2; }
    QVariant headerData(int n, Qt::Orientation o, int r) const override
    {
        if (o != Qt::Horizontal || r != Qt::DisplayRole || n < 0 || n > 1)
            return {};
        return n ? QString("Verification ID") : QString("Change");
    }
    QVariant data(const QModelIndex& i, int r) const override
    {
        if (!i.isValid() || i.row() < 0 || i.row() >= rowCount() || i.column() < 0 || i.column() > 1)
            return {};
        const auto f = fact(i.row());
        if (r == Qt::UserRole)
            return f.second;
        return cell(i.column() ? f.second : f.first, r);
    }

  private:
    std::optional<d::OrdinaryRepair> review_;
};
OrdinaryRepairDialog::OrdinaryRepairDialog(ProjectReadView revision, std::shared_ptr<const PeImage> image,
                                           d::OrdinaryRepairRequest initial, QWidget* parent)
    : QDialog(parent), revision_(std::move(revision)), image_(std::move(image)), preferred_(std::move(initial)),
      runner_(std::make_unique<LatestTaskRunner>("ordinary-reference-review"))
{
    setObjectName("ordinaryRepairDialog");
    setWindowTitle("Mark relocation as not weak");
    resize(1100, 800);
    setWindowModality(Qt::WindowModal);
    auto* layout = new QVBoxLayout(this);
    auto* intro = new QLabel("Record that this relocation is not weak, so no weak decision applies to it. The target "
                             "and addend do not change. Choose where the decision applies: the mapping field, the "
                             "default for a copy, or one copy. Prepare the review and check the Contextual effects "
                             "tab before Apply. File > Save saves it.",
                             this);
    intro->setTextFormat(Qt::PlainText);
    intro->setWordWrap(true);
    layout->addWidget(intro);
    status_ = new QLabel("Loading relocation uses…", this);
    status_->setObjectName("ordinaryRepairStatus");
    status_->setTextFormat(Qt::PlainText);
    status_->setWordWrap(true);
    layout->addWidget(status_);
    filter_ = new QLineEdit(this);
    filter_->setObjectName("ordinaryRepairFilter");
    filter_->setMaxLength(512);
    filter_->setPlaceholderText("Filter (case-sensitive): source or member ID, raw name, Mapping field, member or emission");
    filter_->setEnabled(false);
    layout->addWidget(filter_);
    auto* split = new QSplitter(Qt::Vertical, this);
    layout->addWidget(split, 1);
    scopes_ = new QTableView(split);
    scopes_->setObjectName("ordinaryRepairScopes");
    table_setup(scopes_);
    scopes_model_ = new OrdinaryScopeModel(scopes_);
    scopes_->setModel(scopes_model_);
    scopes_->setEnabled(false);
    scopes_->setColumnWidth(0, 185);
    scopes_->setColumnWidth(1, 210);
    scopes_->setColumnWidth(2, 400);
    scopes_->setColumnHidden(1, true);
    add_column_menu(*scopes_, 0, 3);
    tabs_ = new QTabWidget(split);
    tabs_->setObjectName("ordinaryRepairTabs");
    summary_ = new QPlainTextEdit(tabs_);
    summary_->setObjectName("ordinaryRepairSummary");
    summary_->setReadOnly(true);
    tabs_->addTab(summary_, "Review summary");
    effects_ = new WeakContextView("ordinaryRepair", tabs_);
    tabs_->addTab(effects_, "Contextual effects");
    auto* proof_page = new QWidget(tabs_);
    auto* proof_layout = new QVBoxLayout(proof_page);
    proof_layout->setContentsMargins(ui::flush_margins);
    proofs_ = new QTableView(proof_page);
    proofs_->setObjectName("ordinaryRepairProofs");
    table_setup(proofs_);
    proofs_model_ = new OrdinaryProofModel(proofs_);
    proofs_->setModel(proofs_model_);
    proofs_->setColumnWidth(0, 220);
    proof_layout->addWidget(proofs_, 1);
    proof_details_ = new QPlainTextEdit(proof_page);
    proof_details_->setObjectName("ordinaryRepairProofDetails");
    proof_details_->setReadOnly(true);
    proof_layout->addWidget(proof_details_, 1);
    tabs_->addTab(proof_page, "Verification changes");
    split->setSizes({190, 420});
    split->setStretchFactor(1, 1);
    connect(proofs_->selectionModel(), &QItemSelectionModel::currentChanged, this, [this] {
        const auto f = proofs_model_->fact(proofs_->currentIndex().row());
        proof_details_->setPlainText(f.first + "\nVerification ID: " + f.second);
    });
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
    prepare_ = buttons->addButton("Prepare review", QDialogButtonBox::ActionRole);
    prepare_->setObjectName("ordinaryRepairPrepare");
    prepare_->setEnabled(false);
    prepare_->setAutoDefault(false);
    apply_ = buttons->addButton("Apply to mapping", QDialogButtonBox::ActionRole);
    ui::set_primary(*apply_);
    apply_->setObjectName("ordinaryRepairApply");
    apply_->setEnabled(false);
    apply_->setAutoDefault(false);
    layout->addWidget(buttons);
    debounce_ = new QTimer(this);
    debounce_->setSingleShot(true);
    debounce_->setInterval(120);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(apply_, &QPushButton::clicked, this, [this] {
        if (review_ && review_->summary().changed && !stale_ && !closed_)
            accept();
    });
    connect(prepare_, &QPushButton::clicked, this, [this] { prepare(); });
    connect(filter_, &QLineEdit::textChanged, this, [this] {
        if (stale_ || closed_ || !choices_)
            return;
        filtering_ = true;
        clear_review();
        scopes_->setEnabled(false);
        debounce_->start();
    });
    connect(debounce_, &QTimer::timeout, this, [this] { filter_scopes(); });
    connect(scopes_->selectionModel(), &QItemSelectionModel::currentChanged, this, [this] {
        if (!filling_)
            selected();
    });
    QTimer::singleShot(0, this, [this] { capture(); });
}
OrdinaryRepairDialog::~OrdinaryRepairDialog() { runner_.reset(); }
void OrdinaryRepairDialog::done(int outcome)
{
    closed_ = true;
    ++serial_;
    debounce_->stop();
    runner_->cancel();
    if (outcome != QDialog::Accepted)
        review_.reset();
    QDialog::done(outcome);
}
void OrdinaryRepairDialog::clear_review()
{
    ++serial_;
    runner_->cancel();
    review_.reset();
    effects_->install({});
    proofs_model_->install({});
    proof_details_->clear();
    apply_->setEnabled(false);
    prepare_->setEnabled(!stale_ && !closed_ && !filtering_ && image_ && request().has_value());
    summary_->clear();
}
void OrdinaryRepairDialog::invalidate(const QString& reason)
{
    stale_ = true;
    filtering_ = false;
    debounce_->stop();
    clear_review();
    filter_->setEnabled(false);
    scopes_->setEnabled(false);
    status_->setText(reason);
    summary_->setPlainText(reason);
}
std::optional<d::OrdinaryRepairRequest> OrdinaryRepairDialog::request() const
{
    const auto* c = scopes_model_->choice(scopes_->currentIndex().row());
    if (!c || stale_ || closed_ || filtering_)
        return {};
    return d::OrdinaryRepairRequest{preferred_.unit, preferred_.reference, c->context, c->source};
}
void OrdinaryRepairDialog::capture()
{
    if (stale_ || closed_)
        return;
    const auto serial = ++serial_;
    const auto model = revision_;
    const auto unit = preferred_.unit, ref = preferred_.reference;
    auto result = std::make_shared<std::shared_ptr<const d::OrdinaryScopeChoices>>();
    QPointer<OrdinaryRepairDialog> self(this);
    runner_->submit(
        [model, unit, ref, result](std::stop_token stop) {
            NativeTaskControl control;
            control.stop_token = stop;
            *result = std::make_shared<const d::OrdinaryScopeChoices>(
                d::ordinary_reference_scopes(model, unit, ref, &control));
        },
        [self, serial, result](std::exception_ptr error, auto) {
            if (!self || self->stale_ || self->closed_ || self->serial_ != serial)
                return;
            if (error) {
                try {
                    std::rethrow_exception(error);
                } catch (const std::exception& e) {
                    self->invalidate("Scopes unavailable: " + text(e.what()));
                }
                return;
            }
            self->choices_ = *result;
            self->filter_->setEnabled(true);
            self->filter_scopes();
        });
}
void OrdinaryRepairDialog::filter_scopes()
{
    if (stale_ || closed_ || !choices_)
        return;
    filtering_ = true;
    clear_review();
    scopes_->setEnabled(false);
    status_->setText("Filtering relocation uses…");
    const auto serial = serial_;
    const auto choices = choices_;
    const auto query = utf8(filter_->text());
    auto result = std::make_shared<std::shared_ptr<const std::vector<std::size_t>>>();
    QPointer<OrdinaryRepairDialog> self(this);
    runner_->submit(
        [choices, query, result](std::stop_token stop) {
            auto rows = std::make_shared<std::vector<std::size_t>>();
            rows->reserve(choices->choices.size());
            NativeTaskControl control;
            control.stop_token = stop;
            for (std::size_t n = 0; n < choices->choices.size(); ++n) {
                detail::task_checkpoint(&control);
                const auto& c = choices->choices[n];
                const std::string_view kind = c.context == FoldSourceContext::Canonical ? "canonical"
                                              : c.context == FoldSourceContext::Member  ? "member"
                                                                                        : "emission";
                if (query.empty() || c.source.find(query) != c.source.npos || c.name.find(query) != c.name.npos ||
                    kind.find(query) != kind.npos ||
                    (c.context == FoldSourceContext::Canonical && std::string_view("Mapping field").find(query) != std::string_view::npos))
                    rows->push_back(n);
            }
            *result = std::move(rows);
        },
        [self, serial, choices, result](std::exception_ptr error, auto) {
            if (!self || self->stale_ || self->closed_ || self->serial_ != serial)
                return;
            if (error) {
                try {
                    std::rethrow_exception(error);
                } catch (const std::exception& e) {
                    self->invalidate("Scope filter refused: " + text(e.what()));
                }
                return;
            }
            self->filtering_ = false;
            self->filling_ = true;
            self->scopes_model_->install(choices, *result);
            QModelIndex selected;
            for (int row = 0; row < self->scopes_model_->rowCount(); ++row) {
                const auto* c = self->scopes_model_->choice(row);
                if (c->context == self->preferred_.context && c->source == self->preferred_.source) {
                    selected = self->scopes_model_->index(row, 0);
                    break;
                }
            }
            self->scopes_->setCurrentIndex(selected);
            self->filling_ = false;
            self->scopes_->setEnabled(true);
            self->selected();
        });
}
void OrdinaryRepairDialog::selected()
{
    if (stale_ || closed_ || filtering_)
        return;
    const auto r = request();
    if (r) {
        preferred_.context = r->context;
        preferred_.source = r->source;
    }
    clear_review();
    const auto count = scopes_model_->rowCount();
    status_->setText(QString("Object %1 · relocation %2 · %3 of %4 scopes. ")
                         .arg(text(preferred_.unit).left(200), text(preferred_.reference).left(200))
                         .arg(count)
                         .arg(choices_ ? choices_->choices.size() : 0) +
                     (image_ ? "Select the scope, then prepare its review."
                             : "Attach the verified original image to prepare a review."));
    if (r)
        // The mapping field has no source: it is the field itself, so there is nothing to name in brackets.
        summary_->setPlainText("Selected scope: " + scope(r->context) + (r->source.empty() ? QString{} : " [" + text(r->source) + "]") +
                               "\nThe mapping field does not affect copied bodies. A member default applies to "
                               "future uses in this object, and saved overrides still apply. You can review "
                               "disabled uses without your object.");
}
void OrdinaryRepairDialog::prepare()
{
    const auto chosen = request();
    if (!chosen || !image_)
        return;
    clear_review();
    prepare_->setEnabled(false);
    status_->setText("Checking original bytes, affected uses and verification dependencies…");
    const auto serial = serial_;
    const auto model = revision_;
    const auto image = image_;
    struct Result {
        std::optional<d::OrdinaryRepair> review;
        QString summary;
        std::shared_ptr<const WeakContextNames> names;
    };
    auto result = std::make_shared<Result>();
    QPointer<OrdinaryRepairDialog> self(this);
    runner_->submit(
        [model, image, chosen, result](std::stop_token stop) {
            NativeTaskControl control;
            control.stop_token = stop;
            result->review = d::prepare_ordinary_repair(model, image, *chosen, &control);
            result->summary = describe(result->review->summary(), model, control);
            result->names = weak_context_names(model, result->review->summary().effects, &control);
            detail::task_checkpoint(&control);
        },
        [self, serial, result](std::exception_ptr error, auto) {
            if (!self || self->stale_ || self->closed_ || self->serial_ != serial)
                return;
            self->prepare_->setEnabled(true);
            if (error) {
                try {
                    std::rethrow_exception(error);
                } catch (const std::exception& e) {
                    self->summary_->setPlainText("Review refused: " + text(e.what()));
                    self->status_->setText("Review refused. No mapping changed.");
                }
                return;
            }
            self->review_ = *result->review;
            self->summary_->setPlainText(result->summary);
            self->effects_->install(weak_context_effects(*self->review_), result->names);
            self->proofs_model_->install(self->review_);
            if (self->proofs_model_->rowCount())
                self->proofs_->setCurrentIndex(self->proofs_model_->index(0, 0));
            const bool changed = self->review_->summary().changed;
            self->apply_->setEnabled(changed);
            self->status_->setText(changed ? "Ready. Check the selected use and the Contextual effects tab before Apply."
                                           : "This not-weak decision is already stored for the selected use. No change to apply.");
            self->tabs_->setCurrentIndex(0);
        });
}
} // namespace diffzilla::gui
