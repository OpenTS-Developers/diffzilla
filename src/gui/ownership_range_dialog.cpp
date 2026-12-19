#include "ownership_range_dialog.hpp"
#include "diff_chrome.hpp"
#include "disclosure.hpp"
#include "latest_task_runner.hpp"
#include "../diff_ownership_range.hpp"
#include <QHBoxLayout>
#include <QHash>
#include <QAbstractTableModel>
#include <QAction>
#include <QGuiApplication>
#include <QClipboard>
#include <QCheckBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTabWidget>
#include <QTableView>
#include <QVBoxLayout>
#include <array>
namespace diffzilla::gui
{
namespace
{
using Review = diff::OwnershipRangeReview;
class ReviewRows final : public QAbstractTableModel
{
  public:
    ReviewRows(int kind, std::uint32_t base, QObject* parent) : QAbstractTableModel(parent), kind_(kind), base_(base) {}
    void set(std::shared_ptr<const Review> review)
    {
        beginResetModel();
        review_ = std::move(review);
        endResetModel();
    }
    int rowCount(const QModelIndex& parent = {}) const override
    {
        if (parent.isValid() || !review_)
            return 0;
        const auto& s = review_->summary();
        return static_cast<int>(kind_ == 0   ? s.moved_symbols.size()
                                : kind_ == 1 ? s.moved_fields.size()
                                             : s.expressions.size() + s.preserved_one_past.size());
    }
    int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : kind_ == 2 ? 5 : 3; }
    QVariant headerData(int section, Qt::Orientation orientation, int role) const override
    {
        if (role != Qt::DisplayRole || orientation != Qt::Horizontal)
            return {};
        const QStringList titles = kind_ == 0   ? QStringList{"Symbol ID", "Name", "Original VA"}
                                   : kind_ == 1 ? QStringList{"Saved field ID", "Original VA", "Decision"}
                                                : QStringList{"Saved field ID", "Decision", "Before target + addend",
                                                              "After target + addend", "Intended original VA"};
        return section >= 0 && section < titles.size() ? titles[section] : QVariant{};
    }
    QVariant data(const QModelIndex& index, int role) const override
    {
        if (!review_ || !index.isValid() || index.row() < 0 || index.row() >= rowCount() || index.column() < 0 ||
            index.column() >= columnCount())
            return {};
        const auto& s = review_->summary();
        QStringList values;
        std::optional<Rva> address;
        if (kind_ == 0) {
            const auto& row = s.moved_symbols[index.row()];
            address = row.rva;
            values = {text(row.id), text(row.name), address ? va_text(address->value, base_) : "unknown"};
        } else if (kind_ == 1) {
            const auto& row = s.moved_fields[index.row()];
            address = row.source;
            values = {text(row.id), va_text(row.source.value, base_),
                      row.state == ReferenceState::Accepted   ? "Relocation"
                      : row.state == ReferenceState::Rejected ? "Struck out"
                                                              : "Undecided (older project)"};
        } else {
            const bool preserved = std::size_t(index.row()) >= s.expressions.size();
            const auto& row = preserved ? s.preserved_one_past[std::size_t(index.row()) - s.expressions.size()]
                                        : s.expressions[index.row()];
            address = row.intended;
            values = {text(row.reference), preserved ? "Use the saved one-past target"
                                           : row.after_target.starts_with("anchor:") ? "Rebase to allocation anchor"
                                                                                     : "Rebase to symbol",
                      text(row.before_target) + " + " + QString::number(row.before_addend),
                      text(row.after_target) + " + " + QString::number(row.after_addend),
                      va_text(row.intended.value, base_)};
        }
        if (role == Qt::UserRole)
            return address ? QVariant::fromValue(address->value) : QVariant{};
        if (role == Qt::UserRole + 1)
            return values.join('\t');
        if (role == Qt::ToolTipRole)
            return values[index.column()].left(8192).toHtmlEscaped();
        if (role == Qt::DisplayRole)
            return values[index.column()].left(4096);
        return {};
    }

  private:
    int kind_;
    std::uint32_t base_;
    std::shared_ptr<const Review> review_;
};
QString describe(const diff::OwnershipRangeSummary& s, std::uint32_t base, const QHash<QString, QString>& modules)
{
    const auto module = [&](const auto& id) {
        const auto key = text(id);
        return modules.value(key, key);
    };
    QStringList lines;
    lines << "Move a range you checked in the original. Sizes from comparisons or PDBs do not set the range."
          << "From module " + module(s.original.module_id) + " to module " + module(s.request.module) + "." << ""
          << "Allocation parts (end is exclusive):";
    for (const auto& part : s.parts)
        lines << va_text(part.rva.value, base) + ".." + va_text(std::uint64_t(part.rva.value) + part.size, base) +
                     " -> " + module(part.module_id) +
                     (part.alignment ? "; original alignment unchanged" : "; no recorded alignment");
    lines << ""
          << QString("Affected symbols: %1; source fields: %2; target/addend changes: %3")
                 .arg(s.moved_symbols.size())
                 .arg(s.moved_fields.size())
                 .arg(s.expressions.size());
    if (!s.preserved_one_past.empty())
        lines << QString("Saved one-past expressions unchanged: %1").arg(s.preserved_one_past.size());
    if (s.outside_expressions)
        lines << QString("Existing expressions outside the original allocation: %1 (unchanged).")
                     .arg(s.outside_expressions);
    if (!s.expressions.empty() || !s.preserved_one_past.empty())
        lines << "The table lists each relocation target and addend that would change across the new boundaries. "
                 "The original destinations and decisions are unchanged. Struck-out and older undecided fields still "
                 "use their saved targets. A saved one-past expression still points to the named object, even when the next "
                 "object begins at the same address.";
    lines << "";
    if (s.diagnostic_count)
        lines << QString("Post-edit mapping diagnostics: %1, including %2 errors. First %3 shown below.")
                     .arg(s.diagnostic_count)
                     .arg(s.error_count)
                     .arg(s.diagnostic_sample.size());
    else
        lines << "Post-edit mapping diagnostics: none.";
    for (const auto& diag : s.diagnostic_sample)
        lines << (diag.severity == Severity::Error ? "Error: " : "Warning: ") + text(diag.message).left(8192);
    if (!s.cleared_fold_seals.empty())
        lines << QString("Applying this clears %1 fold verification records. Reverify them before export.")
                     .arg(s.cleared_fold_seals.size());
    lines << ""
          << "Undo reverses these changes together. Bytes, symbol names and sizes are unchanged. File > Save saves it.";
    return lines.join('\n');
}
// Identities behind the review, for debugging it rather than reading it.
QString describe_technical(const diff::OwnershipRangeSummary& s, std::uint32_t base)
{
    QStringList lines{"Original allocation ID: " + text(s.original.id), "Original module ID: " + text(s.original.module_id),
                      "Destination module ID: " + text(s.request.module),
                      "Selected symbol ID: " + text(s.request.symbol), "", "Allocation part IDs:"};
    for (const auto& part : s.parts)
        lines << text(part.id) + " : " + va_text(part.rva.value, base);
    if (!s.diagnostic_sample.empty())
        lines << "" << "Diagnostic codes and entities:";
    for (const auto& diag : s.diagnostic_sample)
        lines << text(diag.code) + " : " + text(diag.entity_id);
    return lines.join('\n');
}
} // namespace
struct OwnershipRangeDialog::State {
    LatestTaskRunner runner{"ownership-range-worker"};
    std::shared_ptr<const Review> plan;
    std::uint64_t request = 0;
    bool closing = false, pending = false;
    std::array<ReviewRows*, 3> models{};
    std::array<QTableView*, 3> tables{};
};
OwnershipRangeDialog::OwnershipRangeDialog(std::shared_ptr<ProjectContext> context, ProjectSymbol symbol,
                                           StableId module, ImageReviewScope* scope, std::function<void(Rva)> navigate,
                                           QWidget* parent)
    : QDialog(parent), context_(std::move(context)), session_(context_->session()), symbol_(std::move(symbol)),
      module_(std::move(module)), scope_(scope), state_(std::make_unique<State>())
{
    setObjectName("ownershipRangeDialog");
    setWindowTitle("Review partial allocation ownership");
    setAttribute(Qt::WA_DeleteOnClose);
    resize(1000, 760);
    auto* layout = new QVBoxLayout(this);
    auto* hint =
        new QLabel("Enter a VA range from the original that contains the selected symbol. The review checks known "
                   "sizes and saved relocation fields.",
                   this);
    hint->setWordWrap(true);
    hint->setTextFormat(Qt::PlainText);
    layout->addWidget(hint);
    auto* range = new QHBoxLayout;
    begin_ = new QLineEdit(this);
    begin_->setObjectName("ownershipRangeBegin");
    begin_->setMaxLength(32);
    end_ = new QLineEdit(this);
    end_->setObjectName("ownershipRangeEnd");
    end_->setMaxLength(32);
    if (symbol_.rva) {
        begin_->setText(va_text(symbol_.extent_start().value, session_.info().image_base));
        if (symbol_.size && *symbol_.size <= session_.info().image_size &&
            symbol_.rva->value <= session_.info().image_size - *symbol_.size)
            end_->setText(va_text(std::uint64_t(symbol_.rva->value) + *symbol_.size, session_.info().image_base));
    }
    end_->setPlaceholderText("Enter the end address when the original size is unknown");
    range->addWidget(new QLabel("Start VA", this));
    range->addWidget(begin_, 1);
    range->addWidget(new QLabel("End VA (exclusive)", this));
    range->addWidget(end_, 1);
    review_ = new QPushButton("Review range", this);
    review_->setObjectName("ownershipRangePrepare");
    range->addWidget(review_);
    layout->addLayout(range);
    status_ = new QLabel("Enter boundaries and review the proposed changes.", this);
    status_->setObjectName("ownershipRangeStatus");
    status_->setTextFormat(Qt::PlainText);
    status_->setWordWrap(true);
    layout->addWidget(status_);
    caution_ = new QLabel(this);
    caution_->setObjectName("ownershipRangeCaution");
    caution_->setTextFormat(Qt::PlainText);
    caution_->setWordWrap(true);
    ui::set_text_tone(*caution_, ui::TextTone::Warning);
    caution_->hide();
    layout->addWidget(caution_);
    detail_ = new QPlainTextEdit(this);
    detail_->setObjectName("ownershipRangeDescription");
    detail_->setReadOnly(true);
    layout->addWidget(detail_, 2);
    technical_ = new QPlainTextEdit(this);
    technical_->setObjectName("ownershipRangeTechnical");
    technical_->setReadOnly(true);
    technical_->setMaximumHeight(ui::text_panel_height);
    layout->addWidget(make_disclosure("Technical details", "ownershipRangeTechnicalToggle", *technical_, this));
    layout->addWidget(technical_);
    tabs_ = new QTabWidget(this);
    tabs_->setObjectName("ownershipRangeTables");
    layout->addWidget(tabs_, 3);
    const std::array<const char*, 3> names{"Symbols", "Source fields", "Target/addend changes"};
    for (int n = 0; n < 3; ++n) {
        auto* table = new QTableView(tabs_);
        table->setObjectName(n == 0   ? "ownershipRangeSymbols"
                             : n == 1 ? "ownershipRangeFields"
                                      : "ownershipRangeExpressions");
        auto* model = new ReviewRows(n, session_.info().image_base, table);
        table->setModel(model);
        configure_result_table(*table);
        table->setColumnWidth(0, 200);
        table->setColumnWidth(1, n == 2 ? 190 : 320);
        if (n == 2) {
            table->setColumnWidth(2, 230);
            table->setColumnWidth(3, 300);
        }
        auto* copy = new QAction("Copy full reviewed row", table);
        copy->setObjectName("ownershipRangeCopyRow");
        copy->setShortcut(QKeySequence::Copy);
        copy->setShortcutContext(Qt::WidgetWithChildrenShortcut);
        table->addAction(copy);
        table->setContextMenuPolicy(Qt::ActionsContextMenu);
        connect(copy, &QAction::triggered, table, [table] {
            if (table->currentIndex().isValid())
                QGuiApplication::clipboard()->setText(table->currentIndex().data(Qt::UserRole + 1).toString());
        });
        table->setColumnHidden(0, true);
        add_column_menu(*table, 0, model->columnCount() - 1);
        state_->models[n] = model;
        state_->tables[n] = table;
        tabs_->addTab(table, names[n]);
        connect(table->selectionModel(), &QItemSelectionModel::currentChanged, this, [this] { actions(); });
    }
    show_ = new QPushButton("Show selected original address in mapper", this);
    show_->setObjectName("ownershipRangeShowOriginal");
    layout->addWidget(show_, 0, Qt::AlignLeft);
    connect(show_, &QPushButton::clicked, this, [this, navigate = std::move(navigate)] {
        if (!current() || !state_->plan || !navigate)
            return;
        const auto address = state_->tables[tabs_->currentIndex()]->currentIndex().data(Qt::UserRole);
        if (address.isValid())
            navigate(Rva{address.toUInt()});
    });
    acknowledge_ =
        new QCheckBox("I checked this range, all affected records and the validation findings", this);
    acknowledge_->setObjectName("ownershipRangeAcknowledge");
    layout->addWidget(acknowledge_);
    rebases_ = new QCheckBox("Apply all relocation changes without moving their destination addresses", this);
    rebases_->setObjectName("ownershipRangeRebases");
    rebases_->hide();
    layout->addWidget(rebases_);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
    apply_ = buttons->button(QDialogButtonBox::Ok);
    ui::set_primary(*apply_);
    apply_->setObjectName("ownershipRangeApply");
    apply_->setText("Apply reviewed range to draft");
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, this, [this] {
        if (!current() || !state_->plan || !acknowledge_->isChecked() ||
            (!state_->plan->summary().expressions.empty() && !rebases_->isChecked()))
            return;
        if (!scope_->consume()) {
            reject();
            return;
        }
        session_.apply_ownership_range(*state_->plan, scope_->source(), rebases_->isChecked());
        accept();
    });
    connect(scope, &ImageReviewScope::invalidated, this, &QDialog::reject);
    connect(this, &QDialog::finished, this, [this] {
        state_->closing = true;
        ++state_->request;
        state_->runner.cancel();
        if (scope_)
            scope_->deleteLater();
    });
    connect(&session_, &Session::busyChanged, this, [this] { actions(); });
    connect(&session_, &Session::infoChanged, this, [this] {
        if (!current() && !session_.busy())
            reject();
        else
            actions();
    });
    connect(begin_, &QLineEdit::textChanged, this, &OwnershipRangeDialog::changed);
    connect(end_, &QLineEdit::textChanged, this, &OwnershipRangeDialog::changed);
    connect(review_, &QPushButton::clicked, this, &OwnershipRangeDialog::prepare);
    connect(acknowledge_, &QCheckBox::toggled, this, [this] { actions(); });
    connect(rebases_, &QCheckBox::toggled, this, [this] { actions(); });
    connect(tabs_, &QTabWidget::currentChanged, this, [this] { actions(); });
    actions();
}
OwnershipRangeDialog::~OwnershipRangeDialog()
{
    state_->closing = true;
    state_->runner.cancel();
    disconnect(&session_, nullptr, this, nullptr);
    for (auto* child : findChildren<QObject*>())
        disconnect(child, nullptr, this, nullptr);
    state_.reset();
}
bool OwnershipRangeDialog::current() const
{
    if (state_->closing || !scope_ || !scope_->valid() || session_.busy() || !session_.info().loaded ||
        !session_.info().has_image)
        return false;
    const auto& source = scope_->source();
    return source.source == DiffTargetSource::Applied && source.epoch == session_.revision_epoch() &&
           source.generation == session_.info().generation;
}
void OwnershipRangeDialog::changed()
{
    ++state_->request;
    state_->runner.cancel();
    state_->pending = false;
    state_->plan.reset();
    for (auto* model : state_->models)
        model->set({});
    acknowledge_->setChecked(false);
    rebases_->setChecked(false);
    rebases_->hide();
    caution_->hide();
    detail_->clear();
    technical_->clear();
    status_->setText("Range changed; review it again before Apply.");
    actions();
}
void OwnershipRangeDialog::actions()
{
    const bool valid = current(), ready = valid && !state_->pending && state_->plan;
    review_->setEnabled(valid && !state_->pending);
    begin_->setEnabled(valid);
    end_->setEnabled(valid);
    acknowledge_->setEnabled(ready);
    rebases_->setEnabled(ready);
    apply_->setEnabled(ready && acknowledge_->isChecked() &&
                       (state_->plan->summary().expressions.empty() || rebases_->isChecked()));
    show_->setEnabled(ready && state_->tables[tabs_->currentIndex()]->currentIndex().data(Qt::UserRole).isValid());
}
void OwnershipRangeDialog::prepare()
{
    if (!current())
        return;
    const auto first = rva_from_va(begin_->text(), session_.info().image_base),
               last = rva_from_va(end_->text(), session_.info().image_base);
    if (!first || !last || *first > UINT32_MAX || *last <= *first) {
        status_->setText("Enter a nonempty original VA range.");
        return;
    }
    changed();
    state_->pending = true;
    status_->setText("Checking the split, the modules involved and the affected relocations…");
    actions();
    const auto source = scope_->source();
    const auto request = state_->request;
    const diff::OwnershipRangeRequest selection{symbol_.id, module_, Rva{static_cast<std::uint32_t>(*first)}, *last};
    auto result = std::make_shared<std::shared_ptr<const Review>>();
    auto description = std::make_shared<QString>(), technical = std::make_shared<QString>();
    QHash<QString, QString> modules;
    for (const auto& module : session_.info().modules)
        modules.insert(text(module.id), module.name);
    QPointer<OwnershipRangeDialog> self(this);
    state_->runner.submit(
        [source, selection, result, description, technical, modules](std::stop_token stop) {
            NativeTaskControl control;
            control.stop_token = stop;
            auto review = std::make_shared<const Review>(
                diff::prepare_ownership_range(source.revision, source.image, selection, &control));
            *description = describe(review->summary(), source.image->image_base(), modules);
            *technical = describe_technical(review->summary(), source.image->image_base());
            *result = std::move(review);
        },
        [self, request, result, description, technical](std::exception_ptr error, auto) {
            if (!self || self->state_->closing || request != self->state_->request)
                return;
            self->state_->pending = false;
            if (!self->current()) {
                self->reject();
                return;
            }
            if (error) {
                try {
                    std::rethrow_exception(error);
                } catch (const std::exception& e) {
                    self->status_->setText(text(e.what()));
                }
                self->actions();
                return;
            }
            self->state_->plan = *result;
            const auto unknown_extents = (*result)->summary().unknown_symbol_extents;
            self->caution_->setText(QString("Symbols with unknown sizes: %1. The entered range does not confirm their sizes.").arg(unknown_extents));
            self->caution_->setVisible(unknown_extents != 0);
            self->detail_->setPlainText(*description);
            self->technical_->setPlainText(*technical);
            for (auto* model : self->state_->models)
                model->set(*result);
            self->rebases_->setVisible(!(*result)->summary().expressions.empty());
            self->status_->setText("Check every affected record, then confirm that you reviewed the range.");
            self->actions();
        });
}
} // namespace diffzilla::gui
