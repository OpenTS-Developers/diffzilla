#include "weak_repair_dialog.hpp"
#include "latest_task_runner.hpp"
#include "theme.hpp"
#include "weak_context_view.hpp"
#include <QAbstractTableModel>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QStringList>
#include <QTabWidget>
#include <QTableView>
#include <QTimer>
#include <QVBoxLayout>
namespace diffzilla::gui
{
namespace
{
QString display(std::string_view s) { return QString::fromUtf8(s.data(), static_cast<qsizetype>(s.size())); }
QString scope_name(FoldSourceContext c)
{
    switch (c) {
    case FoldSourceContext::Canonical:
        return "Mapping field";
    case FoldSourceContext::Member:
        return "Default for this copy in the object";
    case FoldSourceContext::Emission:
        return "This emitted occurrence";
    }
    return "Unknown";
}
QString describe(const diff::WeakRepairSummary& s)
{
    QStringList lines{
        s.changed ? "Review this mapping change. File > Save saves it."
                  : "This weak expression already matches the record in your object.",
        "Object ID: " + display(s.unit),
        "Source context: " + scope_name(s.context) + (s.context_id.empty() ? QString{} : " · " + display(s.context_id)),
        "Relocation: " + display(s.reference),
        "Current comparison expression: " + display(s.before_expression),
        "Relocation target ID in the mapping: " + display(s.original_target),
        QString("Original field RVA: 0x%1 · intended destination RVA: 0x%2")
            .arg(s.original_source, 0, 16)
            .arg(s.original_destination, 0, 16),
        QString("Addend in the mapping (unchanged): %1").arg(s.original_addend),
        "Weak primary: " + display(s.weak_name) + " · raw symbol index " + QString::number(s.weak_raw_index),
        "Fallback: " + display(s.fallback_name) + " · mapped identity " + display(s.fallback),
        QString("Fallback raw symbol index: %1 · search characteristic: %2").arg(s.fallback_raw_index).arg(s.search),
        QString("Field offset in your object: +0x%1 · projected addend: %2").arg(s.base_offset, 0, 16).arg(s.projected_addend),
        "Object SHA-256: " + display(s.object_sha256),
        "Declaration: " + display(s.declaration) + (s.creates_declaration ? " (new)" : " (existing)"),
        "Projection: " + display(s.projection) + (s.creates_projection ? " (new)" : " (existing)"),
        QString("Saved projections using this object's declaration: %1").arg(s.affected_projections),
        "The weak destination depends on which inputs the linker uses."};
    lines.push_back(
        QString("Affected uses: %1. Check the Contextual effects tab before Apply.").arg(s.effects.size()));
    if (s.replaced_ordinary) {
        const auto& ordinary = *s.replaced_ordinary;
        lines.push_back("Replaced saved not-weak decision: " + display(ordinary.id));
        lines.push_back("Where the not-weak decision applied: " + scope_name(ordinary.context) +
                        (ordinary.source_id.empty() ? QString{} : " [" + display(ordinary.source_id) + "]"));
        lines.push_back("Source of the previous not-weak decision: " + display(ordinary.provenance));
        lines.push_back("Undo reverses the removal and the new weak expression together.");
    }
    if (s.changes_declaration && s.affected_projections > 1)
        lines.push_back("This updates the object's shared declaration. Other projected addends and shared references "
                        "are unchanged.");
    if (s.adds_project_feature)
        lines.push_back("Adds weak-mapping metadata to this project. Tools without this feature will refuse it.");
    if (!s.cleared_proofs.empty()) {
        lines.push_back("Out-of-date verification records cleared by the edit:");
        for (const auto& id : s.cleared_proofs)
            lines.push_back("  " + display(id));
    }
    if (!s.source.empty())
        lines.push_back("COFF record source field: " + display(s.source));
    if (!s.refreshed_proofs.empty()) {
        lines.push_back("Existing verification records rechecked against the image:");
        for (const auto& id : s.refreshed_proofs)
            lines.push_back("  " + display(id));
    }
    return lines.join('\n');
}
} // namespace
WeakRepairDialog::WeakRepairDialog(ProjectReadView revision, std::shared_ptr<const PeImage> image, diff::Object object,
                                   std::size_t symbol, StableId selector, StableId unit, bool copied,
                                   std::vector<WeakSourceChoice> sources, std::vector<WeakBaseChoice> bases,
                                   QWidget* parent)
    : QDialog(parent), revision_(std::move(revision)), image_(std::move(image)), object_(std::move(object)),
      symbol_(symbol), selector_(std::move(selector)), unit_(std::move(unit)), sources_(std::move(sources)),
      bases_(std::move(bases)), runner_(std::make_unique<LatestTaskRunner>("weak-repair-preflight"))
{
    setObjectName("weakRepairDialog");
    setWindowTitle("Mark relocation as weak");
    resize(1100, 760);
    setWindowModality(Qt::WindowModal);
    auto* layout = new QVBoxLayout(this);
    auto* intro = new QLabel("Record that this relocation is weak, with the expression from the COFF weak record in "
                             "your object. The relocation's target and addend in the mapping and the executable bytes "
                             "do not change.",
                             this);
    intro->setTextFormat(Qt::PlainText);
    intro->setWordWrap(true);
    layout->addWidget(intro);
    auto* form = new QFormLayout;
    source_ = new QComboBox(this);
    source_->setObjectName("weakRepairSourceField");
    for (const auto& choice : sources_)
        source_->addItem(choice.label);
    base_ = new QComboBox(this);
    base_->setObjectName("weakRepairRebuiltField");
    for (const auto& choice : bases_)
        base_->addItem(choice.label);
    fallback_ = new QLineEdit(this);
    fallback_->setObjectName("weakRepairFallback");
    fallback_->setPlaceholderText("Mapped symbol or member ID. Leave blank to use the current weak fallback.");
    if (!sources_.empty())
        fallback_->setText(display(sources_.front().fallback));
    scope_ = new QComboBox(this);
    scope_->setObjectName("weakRepairScope");
    if (copied) {
        scope_->addItem("This emitted occurrence", static_cast<int>(FoldSourceContext::Emission));
        scope_->addItem("Default for this copy in the object", static_cast<int>(FoldSourceContext::Member));
    } else {
        scope_->addItem("Shared field in this object", static_cast<int>(FoldSourceContext::Canonical));
        scope_->setEnabled(false);
    }
    form->addRow("Mapped field", source_);
    form->addRow("Weak field in your object", base_);
    form->addRow("Mapped fallback ID", fallback_);
    form->addRow("Scope", scope_);
    layout->addLayout(form);
    details_ = new QPlainTextEdit(this);
    details_->setObjectName("weakRepairDetails");
    details_->setReadOnly(true);
    tabs_ = new QTabWidget(this);
    tabs_->setObjectName("weakRepairTabs");
    tabs_->addTab(details_, "Review summary");
    effects_view_ = new WeakContextView("weakRepair", tabs_);
    tabs_->addTab(effects_view_, "Contextual effects");
    layout->addWidget(tabs_, 1);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
    prepare_ = buttons->addButton("Prepare review", QDialogButtonBox::ActionRole);
    prepare_->setObjectName("weakRepairPrepare");
    apply_ = buttons->addButton("Apply to mapping", QDialogButtonBox::ActionRole);
    ui::set_primary(*apply_);
    apply_->setObjectName("weakRepairApply");
    apply_->setEnabled(false);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(apply_, &QPushButton::clicked, this, [this] {
        if (review_ && review_->summary().changed && !stale_)
            accept();
    });
    connect(prepare_, &QPushButton::clicked, this, [this] { prepare(); });
    connect(fallback_, &QLineEdit::textChanged, this, [this] { changed(); });
    connect(base_, &QComboBox::currentIndexChanged, this, [this] { changed(); });
    connect(scope_, &QComboBox::currentIndexChanged, this, [this] { changed(); });
    connect(source_, &QComboBox::currentIndexChanged, this, [this](int row) {
        if (row >= 0 && static_cast<std::size_t>(row) < sources_.size())
            fallback_->setText(display(sources_[static_cast<std::size_t>(row)].fallback));
        changed();
    });
    QTimer::singleShot(0, this, [this] { prepare(); });
}
WeakRepairDialog::~WeakRepairDialog() { runner_.reset(); }
void WeakRepairDialog::changed()
{
    ++serial_;
    runner_->cancel();
    review_.reset();
    effects_view_->install({});
    apply_->setEnabled(false);
    prepare_->setEnabled(!stale_);
    if (!stale_)
        details_->setPlainText("Inputs changed. Prepare and check the candidate again before applying it.");
}
void WeakRepairDialog::invalidate(const QString& reason)
{
    stale_ = true;
    changed();
    source_->setEnabled(false);
    base_->setEnabled(false);
    scope_->setEnabled(false);
    fallback_->setEnabled(false);
    details_->setPlainText(reason);
}
void WeakRepairDialog::prepare()
{
    if (stale_ || source_->currentIndex() < 0 || base_->currentIndex() < 0)
        return;
    changed();
    prepare_->setEnabled(false);
    details_->setPlainText("Preparing the mapping change and checking related verification records…");
    const auto serial = serial_;
    diff::WeakRepairRequest request;
    request.selector = selector_;
    request.unit = unit_;
    request.reference = sources_.at(static_cast<std::size_t>(source_->currentIndex())).reference;
    const auto text = fallback_->text().toUtf8();
    request.fallback.assign(text.constData(), static_cast<std::size_t>(text.size()));
    request.base_symbol = symbol_;
    request.base_offset = bases_.at(static_cast<std::size_t>(base_->currentIndex())).offset;
    request.context = static_cast<FoldSourceContext>(scope_->currentData().toInt());
    struct Result {
        std::optional<diff::WeakRepair> review;
        std::shared_ptr<const WeakContextNames> names;
    };
    auto result = std::make_shared<Result>();
    const auto model = revision_;
    const auto image = image_;
    const auto object = object_;
    QPointer<WeakRepairDialog> self(this);
    runner_->submit(
        [model, image, object, request, result](std::stop_token stop) {
            NativeTaskControl control;
            control.stop_token = stop;
            result->review = diff::prepare_weak_repair(model, image, object, request, &control);
            result->names = weak_context_names(model, result->review->summary().effects, &control);
        },
        [self, serial, result](std::exception_ptr error, auto) {
            if (!self || serial != self->serial_ || self->stale_)
                return;
            self->prepare_->setEnabled(true);
            if (error) {
                try {
                    std::rethrow_exception(error);
                } catch (const std::exception& e) {
                    self->details_->setPlainText("Review refused: " + display(e.what()));
                }
                return;
            }
            self->review_ = *result->review;
            self->details_->setPlainText(describe(self->review_->summary()));
            self->effects_view_->install(weak_context_effects(*self->review_), result->names);
            self->apply_->setEnabled(self->review_->summary().changed);
        });
}
} // namespace diffzilla::gui
