#include "unit_weak_dialog.hpp"
#include "theme.hpp"
#include "diff_chrome.hpp"
#include "../diff_project_weak.hpp"
#include "diffzilla/diff_package.hpp"
#include "latest_task_runner.hpp"
#include <QBrush>
#include <QCheckBox>
#include <QColor>
#include <QDialogButtonBox>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSplitter>
#include <QStringList>
#include <QTableWidget>
#include <QVBoxLayout>
#include <algorithm>
#include <map>

namespace diffzilla::gui
{
namespace
{
namespace d = diffzilla::diff;
QString text(std::string_view s) { return QString::fromUtf8(s.data(), static_cast<qsizetype>(s.size())); }
QString shown(std::string_view s)
{
    const auto prefix = s.substr(0, 4096);
    return text(prefix) + (prefix.size() < s.size() ? QStringLiteral("…") : QString{});
}
QString storage(const d::WeakReferenceContract& c)
{
    if (c.fallback_location == d::Location::Undefined)
        return "extern";
    if (c.fallback_location == d::Location::Absolute)
        return "absolute (unsupported)";
    if (c.fallback_location == d::Location::Common)
        return "common (unsupported)";
    if (!c.fallback_storage)
        return "unknown";
    switch (*c.fallback_storage) {
    case d::Storage::Code:
        return "code";
    case d::Storage::ReadOnlyData:
        return "read-only data";
    case d::Storage::Data:
        return "data";
    case d::Storage::Bss:
        return "BSS";
    case d::Storage::Metadata:
        return "metadata (unsupported)";
    }
    return "unknown";
}
QString resolver(const d::WeakDeclaration& r)
{
    return shown(r.contract.fallback_name) + QString(" · search %1 · ").arg(r.contract.search) + storage(r.contract);
}
QString state(d::WeakDeclarationState s)
{
    switch (s) {
    case d::WeakDeclarationState::Equal:
        return "Equal";
    case d::WeakDeclarationState::Different:
        return "Different";
    case d::WeakDeclarationState::TargetOnly:
        return "Original only";
    case d::WeakDeclarationState::BaseOnly:
        return "Your object only";
    case d::WeakDeclarationState::Ambiguous:
        return "Ambiguous";
    case d::WeakDeclarationState::Incomplete:
        return "Incomplete";
    }
    return "Unknown";
}
QString hex(std::string_view s)
{
    return QString::fromLatin1(
               QByteArray(s.data(), static_cast<qsizetype>(std::min<std::size_t>(s.size(), 1024))).toHex()) +
           (s.size() > 1024 ? QStringLiteral("… (first 1024 bytes)") : QString{});
}
} // namespace
struct UnitWeakDialog::Capture {
    std::vector<d::WeakDeclaration> target, base;
    std::optional<std::size_t> expected;
    bool target_available = false, base_available = false;
    std::optional<d::WeakDeclarationDiff> compared;
    QStringList problems;
    const std::vector<d::WeakDeclaration>& original() const { return compared ? compared->target : target; }
    const std::vector<d::WeakDeclaration>& rebuilt() const { return compared ? compared->base : base; }
};
UnitWeakDialog::UnitWeakDialog(std::function<void()> refresh, QWidget* parent)
    : QDialog(parent), runner_(std::make_unique<LatestTaskRunner>("diff-unit-weak-worker"))
{
    setObjectName("diffUnitWeakDialog");
    setWindowTitle("Object weak declarations");
    resize(1100, 650);
    setAttribute(Qt::WA_DeleteOnClose);
    auto* layout = new QVBoxLayout(this);
    auto* caption = new QLabel(
        "Raw declarations show fallback and search rules. Link selection requires more link inputs.", this);
    caption->setWordWrap(true);
    caption->setTextFormat(Qt::PlainText);
    layout->addWidget(caption);
    status_ = new QLabel(this);
    status_->setObjectName("unitWeakStatus");
    status_->setWordWrap(true);
    status_->setTextFormat(Qt::PlainText);
    layout->addWidget(status_);
    auto* controls = new QHBoxLayout;
    filter_ = new QLineEdit(this);
    filter_->setObjectName("unitWeakFilter");
    filter_->setPlaceholderText("Filter raw primary or fallback names (case-sensitive)");
    equal_ = new QCheckBox("Show equal", this);
    equal_->setObjectName("unitWeakShowEqual");
    equal_->setToolTip("Also lists names whose declarations match on both sides.");
    storage_ = new QCheckBox("Storage", this);
    storage_->setObjectName("unitWeakStorage");
    storage_->setToolTip(storage_criterion_tip);
    externs_ = new QCheckBox("Relax externals", this);
    externs_->setObjectName("unitWeakExterns");
    externs_->setToolTip(relax_externals_tip);
    controls->addWidget(filter_, 1);
    controls->addWidget(equal_);
    controls->addWidget(storage_);
    controls->addWidget(externs_);
    layout->addLayout(controls);
    auto* body = new QSplitter(Qt::Vertical, this);
    table_ = new QTableWidget(0, 4, body);
    table_->setObjectName("unitWeakRows");
    table_->setHorizontalHeaderLabels({"State", "Raw primary", "Original resolver", "Resolver in your object"});
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    configure_result_table(*table_);
    set_empty_text(*table_, "No declarations to show");
    table_->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    table_->setColumnWidth(0, 100);
    table_->setColumnWidth(1, 220);
    table_->setColumnWidth(2, 335);
    body->addWidget(table_);
    details_ = new QPlainTextEdit(body);
    details_->setObjectName("unitWeakDetails");
    details_->setReadOnly(true);
    details_->setPlaceholderText("Select a row to see its details.");
    details_->setMinimumHeight(ui::compact_text_height);
    body->addWidget(details_);
    body->setSizes({330, 180});
    body->setStretchFactor(0, 3);
    body->setStretchFactor(1, 1);
    layout->addWidget(body, 1);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
    auto* reload = buttons->addButton("Refresh inputs", QDialogButtonBox::ActionRole);
    reload->setObjectName("unitWeakRefresh");
    reload->setToolTip("Reads your object again. The checkboxes filter the results already shown.");
    author_button_ = buttons->addButton("Review declaration…", QDialogButtonBox::ActionRole);
    author_button_->setObjectName("unitWeakAuthor");
    author_button_->setToolTip("Reviews the selected declaration. Nothing changes until you confirm the review.");
    author_button_->setEnabled(false);
    connect(author_button_, &QPushButton::clicked, this, &UnitWeakDialog::review_selected);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::close);
    connect(reload, &QPushButton::clicked, this, [refresh = std::move(refresh)] {
        if (refresh)
            refresh();
    });
    connect(filter_, &QLineEdit::textChanged, this, [this] { fill(); });
    connect(equal_, &QCheckBox::toggled, this, [this] { fill(); });
    for (auto* box : {storage_, externs_})
        connect(box, &QCheckBox::toggled, this, [this] {
            if (valid_inputs_) {
                inputs_.policy = {storage_->isChecked(), externs_->isChecked()};
                prepare(false);
            }
        });
    connect(table_, &QTableWidget::currentCellChanged, this, [this] { details(); });
}
UnitWeakDialog::~UnitWeakDialog() { runner_.reset(); }
void UnitWeakDialog::loading()
{
    valid_inputs_ = false;
    ++serial_;
    runner_->cancel();
    table_->setEnabled(false);
    author_button_->setEnabled(false);
    status_->setText("Reading the selected object…");
    set_warning_text(*status_, false);
    storage_->setEnabled(false);
    externs_->setEnabled(false);
}
void UnitWeakDialog::invalidate(const QString& why)
{
    valid_inputs_ = false;
    ++serial_;
    runner_->cancel();
    table_->setEnabled(false);
    author_button_->setEnabled(false);
    status_->setText("Declarations out of date. " + why);
    set_warning_text(*status_, true);
    storage_->setEnabled(false);
    externs_->setEnabled(false);
}
void UnitWeakDialog::set_inputs(UnitWeakInputs inputs)
{
    inputs_ = std::move(inputs);
    capture_.reset();
    valid_inputs_ = true;
    {
        const QSignalBlocker a(storage_), b(externs_);
        storage_->setChecked(inputs_.policy.storage);
        externs_->setChecked(inputs_.policy.relax_externals);
    }
    prepare();
}
void UnitWeakDialog::prepare(bool recapture)
{
    const auto previous = !recapture ? capture_ : nullptr;
    loading();
    valid_inputs_ = true;
    const auto request = serial_;
    const auto inputs = inputs_;
    auto captured = std::make_shared<Capture>();
    runner_->submit(
        [captured, inputs, previous](std::stop_token stop) {
            NativeTaskControl control;
            control.stop_token = stop;
            detail::task_checkpoint(&control);
            if (!inputs.problem.isEmpty())
                captured->problems.push_back(inputs.problem);
            if (previous) {
                captured->target = previous->original();
                captured->base = previous->rebuilt();
                captured->expected = previous->expected;
                captured->target_available = previous->target_available;
                captured->base_available = previous->base_available;
                captured->problems = previous->problems;
            } else if (inputs.target) {
                try {
                    captured->target = d::checked_object_weak_declarations(*inputs.target, &control);
                    std::map<std::uint32_t, StableId> ids(inputs.canonical_ids.begin(), inputs.canonical_ids.end());
                    if (inputs.package) {
                        if (inputs.package->object(inputs.unit).sha256() != inputs.target->sha256())
                            throw ValidationError("The package declarations describe a different object");
                        for (const auto& symbol : inputs.package->symbols()) {
                            detail::task_checkpoint(&control);
                            if (symbol.unit == inputs.unit && !symbol.weak_declaration.empty())
                                ids.emplace(inputs.target->symbols()[symbol.object_index].raw_index,
                                            symbol.weak_declaration);
                        }
                    }
                    for (auto& r : captured->target)
                        if (r.raw_symbol_index)
                            if (const auto i = ids.find(*r.raw_symbol_index); i != ids.end())
                                r.id = i->second;
                    captured->target_available = true;
                    captured->expected = captured->target.size();
                } catch (const ValidationError& e) {
                    captured->problems.push_back("Original: " + text(e.what()));
                }
            } else if (inputs.revision.valid() && !inputs.unit.empty()) {
                try {
                    const auto context = d::ProjectWeakDeclarations::prepare(inputs.revision, &control);
                    captured->expected = context.recorded_count(inputs.unit, &control);
                    if (!*captured->expected)
                        captured->target_available = true;
                    else if (!inputs.image)
                        captured->problems.push_back(
                            "Attach the verified original image to validate recorded fallbacks.");
                    else {
                        Listing listing(inputs.revision, inputs.image.get());
                        captured->target = context.unit(inputs.unit, *inputs.image, listing, &control);
                        captured->target_available = true;
                    }
                } catch (const ValidationError& e) {
                    captured->problems.push_back("Original: " + text(e.what()));
                }
            }
            if (!previous && inputs.base) {
                try {
                    captured->base = d::checked_object_weak_declarations(*inputs.base, &control);
                    captured->base_available = true;
                } catch (const ValidationError& e) {
                    captured->problems.push_back("Your object: " + text(e.what()));
                }
            } else if (!previous)
                captured->problems.push_back("Open your object or press Refresh to compare how weak names resolve.");
            if (captured->target_available && captured->base_available) {
                captured->compared =
                    d::compare_weak_declarations(captured->target, captured->base, inputs.policy, {}, &control);
                captured->target.clear();
                captured->base.clear();
            }
            detail::task_checkpoint(&control);
        },
        [this, captured, request](std::exception_ptr error, auto) {
            if (request != serial_)
                return;
            if (error) {
                try {
                    std::rethrow_exception(error);
                } catch (const std::exception& e) {
                    invalidate(text(e.what()));
                } catch (...) {
                    invalidate("Could not read the object's declarations");
                }
                return;
            }
            capture_ = captured;
            table_->setEnabled(true);
            storage_->setEnabled(true);
            externs_->setEnabled(true);
            QString result = inputs_.source + " · object " + shown(inputs_.unit) + "\n";
            if (captured->compared) {
                const auto& c = *captured->compared;
                result +=
                    QString(
                        "%1 matched · %2 different · %3 original-only · %4 in your object only · %5 ambiguous · %6 incomplete")
                        .arg(c.matched)
                        .arg(c.different)
                        .arg(c.target_only)
                        .arg(c.base_only)
                        .arg(c.ambiguous)
                        .arg(c.incomplete);
            } else
                result += QString("Original: %1 · Your object: %2 · comparison unavailable")
                              .arg(captured->expected ? QString::number(*captured->expected) +
                                                            (captured->target_available
                                                                 ? QString{}
                                                                 : QStringLiteral(" expected (inputs unavailable)"))
                                                      : "unknown")
                              .arg(captured->base_available ? QString::number(captured->base.size()) : "unknown");
            status_->setText(result + (captured->problems.empty() ? QString{} : "\n" + captured->problems.join('\n')));
            set_warning_text(*status_, false);
            fill();
        });
}
void UnitWeakDialog::fill()
{
    if (!capture_)
        return;
    const QSignalBlocker blocker(table_);
    table_->setRowCount(0);
    rows_.clear();
    details_->clear();
    const auto& a = capture_->original();
    const auto& b = capture_->rebuilt();
    std::vector<d::WeakDeclarationRow> raw;
    if (capture_->compared)
        raw = capture_->compared->rows;
    else {
        for (std::size_t n = 0; n < a.size(); ++n)
            raw.push_back({d::WeakDeclarationState::Incomplete, {n}, {}, 0});
        for (std::size_t n = 0; n < b.size(); ++n)
            raw.push_back({d::WeakDeclarationState::Incomplete, {}, {n}, 0});
    }
    for (const auto& r : raw) {
        if (r.state == d::WeakDeclarationState::Equal && !equal_->isChecked())
            continue;
        const auto names = [&](const auto& indices, const auto& records, bool fallback) {
            QStringList values;
            for (std::size_t n = 0; n < std::min<std::size_t>(indices.size(), 8); ++n)
                values.push_back(fallback ? resolver(records[indices[n]]) : shown(records[indices[n]].name));
            if (indices.size() > 8)
                values.push_back(QString("… %1 more records").arg(indices.size() - 8));
            return values.join(" | ");
        };
        auto primary = !r.target.empty() ? shown(a[r.target.front()].name) : shown(b[r.base.front()].name);
        if (r.target.size() > 1 || r.base.size() > 1)
            primary += QString(" (%1 original / %2 declarations in your object)").arg(r.target.size()).arg(r.base.size());
        const auto left = names(r.target, a, true), right = names(r.base, b, true);
        const auto query = filter_->text();
        const auto raw_query = query.toUtf8();
        const std::string_view needle(raw_query.constData(), static_cast<std::size_t>(raw_query.size()));
        const auto includes = [&](const auto& indices, const auto& records) {
            return std::ranges::any_of(indices, [&](auto i) {
                return records[i].name.find(needle) != std::string::npos ||
                       records[i].contract.fallback_name.find(needle) != std::string::npos;
            });
        };
        if (!includes(r.target, a) && !includes(r.base, b))
            continue;
        const auto n = table_->rowCount();
        table_->insertRow(n);
        rows_.push_back(r);
        int column = 0;
        for (const auto& value : {state(r.state), primary, left, right}) {
            // Only the state says something; the rest of the row stays neutral.
            const auto tone = column != 0 ? ui::TextTone::Default
                              : r.state == d::WeakDeclarationState::Equal ? ui::TextTone::Match
                              : r.state == d::WeakDeclarationState::Incomplete || r.state == d::WeakDeclarationState::Ambiguous
                                  ? ui::TextTone::Warning
                                  : ui::TextTone::Differs;
            table_->setItem(n, column++, new ToneItem(value, tone));
        }
    }
    update_authoring();
    if (!rows_.empty()) {
        table_->setCurrentCell(0, 0);
        details();
    }
}
void UnitWeakDialog::details()
{
    const auto n = table_->currentRow();
    if (!capture_ || n < 0 || static_cast<std::size_t>(n) >= rows_.size())
        return;
    const auto& r = rows_[static_cast<std::size_t>(n)];
    QStringList lines;
    QStringList changed;
    const auto difference = [&](d::WeakContractDifference bit, const char* label) {
        if (r.differences & static_cast<std::uint32_t>(bit))
            changed << QString::fromLatin1(label);
    };
    difference(d::WeakContractDifference::FallbackName, "fallback name");
    difference(d::WeakContractDifference::Search, "search characteristic");
    difference(d::WeakContractDifference::Binding, "fallback binding");
    difference(d::WeakContractDifference::NestedFallback, "nested fallback");
    difference(d::WeakContractDifference::Domain, "fallback domain");
    difference(d::WeakContractDifference::Value, "fallback domain value");
    difference(d::WeakContractDifference::Storage, "fallback storage");
    if (!changed.empty())
        lines << "Differences: " + changed.join(", ");
    if (r.state == d::WeakDeclarationState::Incomplete)
        lines << "Comparison unfinished. Check the inputs and diagnostics.";
    const auto append = [&](const auto& indices, const auto& records, const QString& side) {
        if (indices.size() > 16)
            lines << QString("Showing the first 16 of %1 records for this ambiguous raw name.").arg(indices.size());
        for (std::size_t n = 0; n < std::min<std::size_t>(indices.size(), 16); ++n) {
            const auto& value = records[indices[n]];
            lines << side + ": " + shown(value.name) << "  ID: " + shown(value.id)
                  << "  Primary raw bytes: " + hex(value.name) << "  Resolver: " + resolver(value)
                  << "  Fallback raw bytes: " + hex(value.contract.fallback_name)
                  << QString("  Fallback storage class: %1 · type hint: 0x%2 · nested weak: %3")
                         .arg(value.contract.fallback_storage_class)
                         .arg(value.contract.fallback_type, 0, 16)
                         .arg(value.contract.fallback_weak ? "yes" : "no")
                  << ("  Fallback domain value (ABS/common only): " +
                      (value.contract.fallback_value ? QString::number(*value.contract.fallback_value) : "unavailable"))
                  << QString("  Raw primary slot: %1 · raw fallback slot: %2")
                         .arg(value.raw_symbol_index ? QString::number(*value.raw_symbol_index) : "unavailable")
                         .arg(value.raw_fallback_index ? QString::number(*value.raw_fallback_index) : "unavailable");
            for (const auto& problem : value.diagnostics)
                lines << "  " + shown(problem);
        }
    };
    append(r.target, capture_->original(), "Original");
    append(r.base, capture_->rebuilt(), "Your object");
    details_->setPlainText(lines.join('\n'));
}

void UnitWeakDialog::set_authoring(std::function<void(StableId, std::optional<std::uint32_t>)> action)
{
    author_ = std::move(action);
    update_authoring();
}
void UnitWeakDialog::update_authoring()
{
    author_button_->setEnabled(valid_inputs_ && inputs_.allow_authoring && bool(author_) && capture_ &&
                               capture_->base_available && !capture_->rebuilt().empty() && inputs_.revision.valid() &&
                               inputs_.image && inputs_.base);
}
void UnitWeakDialog::review_selected()
{
    if (!author_button_->isEnabled() || !author_)
        return;
    StableId declaration;
    std::optional<std::uint32_t> raw;
    const auto selected = table_->currentRow();
    if (selected >= 0 && static_cast<std::size_t>(selected) < rows_.size()) {
        const auto& row = rows_[static_cast<std::size_t>(selected)];
        if (row.target.size() == 1)
            declaration = capture_->original()[row.target.front()].id;
        if (row.base.size() == 1)
            raw = capture_->rebuilt()[row.base.front()].raw_symbol_index;
    }
    author_(std::move(declaration), raw);
}

} // namespace diffzilla::gui
