#include "pair_picker_dialog.hpp"
#include "diff_chrome.hpp"
#include "latest_task_runner.hpp"
#include "named_index.hpp"
#include "settings_path_choice.hpp"
#include "symbol_names.hpp"
#include "theme.hpp"
#include <QApplication>
#include <QDialogButtonBox>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPointer>
#include <QProgressBar>
#include <QPushButton>
#include <QVBoxLayout>
#include <algorithm>
#include <set>

namespace diffzilla::gui
{
namespace
{
constexpr std::size_t page_size = 16;
auto candidate_sort_key(const PairPickerDialog::Candidate &candidate)
{
    return std::pair{-candidate.similarity.value_or(0), candidate.address ? candidate.address->value : UINT32_MAX};
}
}
struct PairPickerDialog::RankedSearch
{
    std::shared_ptr<const diff::LocateIndex> index;
    diff::LocateIndex::Ranking ranking;
};
PairPickerDialog::PairPickerDialog(Session &session, QString name, SymbolKind kind, std::optional<Search> search,
                                   QWidget *parent, bool can_define, std::function<void(Rva)> show)
    : QDialog(parent), session_(session), rebuilt_name_(std::move(name)), kind_(kind), search_(std::move(search)),
      can_define_(can_define)
{
    setObjectName("diffPairDialog");
    setWindowTitle("Pair with");
    setMinimumWidth(ui::wide_review_width);
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(ui::panel_margins);
    layout->setSpacing(ui::spacing_row);
    auto *heading = new QLabel(QString("Choose the original symbol for %1.").arg(rebuilt_name_), this);
    heading->setObjectName("pairRebuiltName");
    heading->setTextFormat(Qt::PlainText);
    heading->setWordWrap(true);
    layout->addWidget(heading);
    auto *search_controls = new QHBoxLayout;
    search_controls->setSpacing(ui::spacing_row);
    find_ = new QPushButton("Find similar code", this);
    find_->setObjectName("pairSearchSimilar");
    find_->setToolTip("Searches the original using the code in your object.");
    cancel_ = new QPushButton("Cancel search", this);
    cancel_->setObjectName("pairCancelSearch");
    cancel_->setAutoDefault(false);
    search_controls->addWidget(find_);
    search_controls->addWidget(cancel_);
    search_controls->addStretch();
    layout->addLayout(search_controls);
    status_ = new QLabel(this);
    status_->setObjectName("pairSearchStatus");
    status_->setTextFormat(Qt::PlainText);
    status_->setWordWrap(true);
    status_->hide();
    layout->addWidget(status_);
    progress_ = new QProgressBar(this);
    progress_->setObjectName("pairSearchProgress");
    progress_->setAccessibleName("Similar code search progress");
    progress_->setRange(0, 0);
    layout->addWidget(progress_);
    auto *filter = new QLineEdit(this);
    filter->setObjectName("diffPairFilter");
    filter->setPlaceholderText("Filter by name");
    layout->addWidget(filter);
    auto *address_controls = new QHBoxLayout;
    address_ = new QLineEdit(this);
    address_->setObjectName("pairOriginalAddress");
    address_->setPlaceholderText("Address in the original (hex)");
    address_->setAccessibleName("Address in the original");
    auto *address_button = new QPushButton("Choose address", this);
    address_button->setObjectName("pairChooseAddress");
    address_button->setAutoDefault(false);
    address_controls->addWidget(address_);
    address_controls->addWidget(address_button);
    layout->addLayout(address_controls);
    address_problem_ = new QLabel(this);
    address_problem_->setWordWrap(true);
    address_problem_->hide();
    layout->addWidget(address_problem_);
    connect(address_, &QLineEdit::textChanged, this, [this] {
        set_input_problem(*address_, *address_problem_, {});
        address_problem_->hide();
        update_controls();
    });
    connect(address_button, &QPushButton::clicked, this, &PairPickerDialog::choose_address);
    connect(address_, &QLineEdit::returnPressed, this, &PairPickerDialog::choose_address);
    list_ = new QListWidget(this);
    list_->setObjectName("diffPairList");
    layout->addWidget(list_, 1);
    count_ = new QLabel(this);
    count_->setObjectName("diffPairMatches");
    count_->setTextFormat(Qt::PlainText);
    count_->setWordWrap(true);
    count_->hide();
    layout->addWidget(count_);
    more_ = new QPushButton("Show more", this);
    more_->setObjectName("pairShowMore");
    more_->setAutoDefault(false);
    more_->hide();
    layout->addWidget(more_, 0, Qt::AlignLeft);
    connect(more_, &QPushButton::clicked, this, [this] {
        if (ranked_)
            begin_search(true);
        else {
            similar_shown_ += page_size;
            fill(candidate());
        }
    });
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
    pair_ = buttons->button(QDialogButtonBox::Ok);
    pair_->setObjectName("pairWithOriginal");
    pair_->setText("Pair with this one");
    apply_ = buttons->addButton("Apply name", QDialogButtonBox::ActionRole);
    apply_->setToolTip("Changes the selected row's symbol name in the mapping.");
    apply_->setObjectName("pairApplyName");
    name_ = buttons->addButton("Add symbol at address", QDialogButtonBox::ActionRole);
    name_->setObjectName("pairNameAddress");
    name_->setToolTip("Adds a symbol at this address in the mapping.");
    define_ = buttons->addButton("Define function…", QDialogButtonBox::ActionRole);
    define_->setObjectName("pairDefineHere");
    show_ = buttons->addButton("Show in mapper", QDialogButtonBox::ActionRole);
    show_->setObjectName("pairShowInMapper");
    show_->setToolTip("Goes to the selected row's address in the mapper.");
    show_->setVisible(bool(show));
    show_->setAutoDefault(false);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::accepted, this, [this] { choose(Pair); });
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(apply_, &QPushButton::clicked, this, [this] { choose(ApplyName); });
    connect(name_, &QPushButton::clicked, this, [this] { choose(NameAddress); });
    connect(define_, &QPushButton::clicked, this, [this] { choose(DefineHere); });
    connect(show_, &QPushButton::clicked, this, [this, show = std::move(show)] {
        if (const auto selected = candidate(); selected && selected->address && show)
            show(*selected->address);
    });
    connect(list_, &QListWidget::currentRowChanged, this, &PairPickerDialog::update_controls);
    connect(list_, &QListWidget::itemDoubleClicked, this, [this] { if (pair_->isEnabled()) choose(Pair); });
    connect(filter, &QLineEdit::textChanged, this, &PairPickerDialog::load_names);
    connect(find_, &QPushButton::clicked, this, [this] { begin_search(); });
    connect(cancel_, &QPushButton::clicked, this, [this] {
        ++search_id_;
        runner_->cancel();
        running_ = false;
        status_->setText("Search cancelled.");
        update_controls();
    });
    connect(qApp, &QGuiApplication::applicationStateChanged, this, [this](Qt::ApplicationState state) {
        app_active_ = state == Qt::ApplicationActive;
        update_controls();
    });
    find_->setVisible(kind_ == SymbolKind::Function);
    update_controls();
    load_names(readable_symbol_name(rebuilt_name_).section(u'(', 0, 0));
    filter->setFocus();
}
PairPickerDialog::~PairPickerDialog() = default;

void PairPickerDialog::load_names(const QString &query)
{
    const auto request = ++query_;
    session_.read_symbol_page(query, [self = QPointer<PairPickerDialog>(this), request, query](SymbolCatalogPage page) {
        if (!self || self->query_ != request)
            return;
        self->named_.clear();
        for (const auto &entry : page.rows)
            self->named_.push_back({entry.id, entry.name, entry.owner, entry.rva, {}});
        std::ranges::stable_sort(self->named_, {}, candidate_sort_key);
        self->count_->setText(QString("Showing %1 of %2 matches. Type more of the name to narrow them.")
                                  .arg(page.rows.size()).arg(page.total));
        self->count_->setVisible(page.total > page.rows.size());
        self->fill(self->candidate());
        set_empty_text(*self->list_, query.isEmpty() ? QString("No original symbol to pair. Enter an address.")
            : QString("No original symbol matches %1. Clear the filter or enter an address.").arg(query));
    });
}
void PairPickerDialog::show_candidates(std::vector<Candidate> results, std::optional<Candidate> selected)
{
    similar_ = std::move(results);
    similar_shown_ = 16;
    std::ranges::stable_sort(similar_, {}, candidate_sort_key);
    fill(selected);
}
void PairPickerDialog::fill(std::optional<Candidate> selected)
{
    list_->clear();
    displayed_ = direct_;
    for (const auto &item : std::span(similar_).first(std::min(similar_.size(), std::size_t(similar_shown_))))
        if (std::ranges::none_of(direct_, [&](const Candidate &value) {
                return value.symbol == item.symbol && value.address == item.address;
            }))
            displayed_.push_back(item);
    more_->setVisible(ranked_ ? scored_ < ranked_->ranking.order.size() : std::size_t(similar_shown_) < similar_.size());
    std::set<StableId> names;
    for (const auto &item : displayed_)
        if (!item.symbol.empty())
            names.insert(item.symbol);
    for (const auto &item : named_)
        if (!names.contains(item.symbol))
            displayed_.push_back(item);
    for (const auto &item : displayed_)
    {
        const auto address = item.address ? va_text(item.address->value, session_.info().image_base)
                                          : QString("No address in the original");
        auto label = item.symbol.empty() ? (kind_ == SymbolKind::Function ? QString("Unnamed code at %1").arg(address)
                                                                        : QString("Unnamed address %1").arg(address))
                                         : item.name + " \u00b7 " + address;
        if (item.similarity)
            label += QString(" \u00b7 %1% similar").arg(*item.similarity, 0, 'f', 2);
        if (!item.symbol.empty()) {
            const auto module = item.module.isEmpty() || item.module == "Unassigned" ? QStringLiteral("no module") : item.module;
            label += " \u00b7 " + module;
        }
        auto *row = new QListWidgetItem(label, list_);
        row->setData(Qt::UserRole, text(item.symbol));
        if (selected && selected->symbol == item.symbol && selected->address == item.address && list_->currentRow() < 0)
            list_->setCurrentItem(row);
    }
    if (list_->count() == 1)
        list_->setCurrentRow(0);
    update_controls();
}
std::optional<PairPickerDialog::Candidate> PairPickerDialog::candidate() const
{
    const auto row = list_->currentRow();
    return row >= 0 && static_cast<std::size_t>(row) < displayed_.size() ? std::optional(displayed_[row]) : std::nullopt;
}
void PairPickerDialog::update_controls()
{
    const auto selected = candidate();
    const bool named = selected && !selected->symbol.empty();
    const auto typed = address_->text().trimmed();
    const auto parsed = typed.isEmpty() ? std::optional<std::uint64_t>{} : rva_from_va(typed, session_.info().image_base);
    pair_->setEnabled(named);
    const bool confirming = named && rename_confirmation_ && rename_confirmation_->symbol == selected->symbol &&
                            rename_confirmation_->address == selected->address;
    apply_->setText(confirming ? "Apply name anyway" : "Apply name");
    apply_->setEnabled(!checking_rename_ && named && selected->address && selected->name != rebuilt_name_);
    name_->setEnabled(selected && selected->address && !named);
    define_->setEnabled(selected && selected->address && !named && can_define_ && kind_ == SymbolKind::Function);
    show_->setEnabled(selected && selected->address);
    find_->setEnabled(may_search());
    cancel_->setVisible(running_);
    progress_->setVisible(running_);
    more_->setEnabled(!ranked_ || may_search());
}
bool PairPickerDialog::may_search() const
{
    return !running_ && app_active_ && isActiveWindow() && search_ && search_->object && search_->focused();
}
void PairPickerDialog::changeEvent(QEvent *event)
{
    QDialog::changeEvent(event);
    if (event->type() == QEvent::ActivationChange && find_)
        update_controls();
}
void PairPickerDialog::begin_search(bool more)
{
    if (!may_search())
        return;
    running_ = true;
    progress_->setRange(0, 0);
    status_->setText(more ? "Comparing more similar code\u2026" : "Finding similar code\u2026");
    status_->show();
    update_controls();
    if (!runner_)
        runner_ = std::make_unique<LatestTaskRunner>("pair-picker");
    struct Result { std::shared_ptr<const RankedSearch> search; std::vector<Candidate> page; };
    auto result = std::make_shared<Result>();
    const auto offset = more ? scored_ : 0;
    const auto id = ++search_id_;
    const auto mapping = search_mapping_;
    const QPointer<PairPickerDialog> self(this);
    runner_->submit([self, id, source = *search_, result, retained = more ? ranked_ : nullptr, offset](std::stop_token stop) mutable {
        NativeTaskControl control;
        control.stop_token = stop;
        if (!retained)
        {
            const auto names = detail::shared_named_index(source.revision, *source.image, &control);
            const auto index = diff::shared_locate_index(names, *source.image, &control);
            const auto object = diff::read_rebuilt_symbol(diff::object_for(*source.object, source.revision.toolchain(), &control),
                                                          source.definition, &control);
            retained = std::make_shared<RankedSearch>(RankedSearch{index, index->rank_for_picker(std::span(object.bytes).subspan(object.lead), &control)});
        }
        result->search = retained;
        const auto count = std::min(page_size, retained->ranking.order.size() - offset);
        const auto show_progress = [self, id, count](std::size_t completed) {
            QMetaObject::invokeMethod(self.data(), [self, id, count, completed] {
                if (!self || id != self->search_id_ || !self->running_) return;
                self->progress_->setRange(0, static_cast<int>(count));
                self->progress_->setValue(static_cast<int>(completed));
            }, Qt::QueuedConnection);
        };
        show_progress(0);
        for (std::size_t n = 0; n < count; ++n) {
            for (const auto &found : retained->index->rank_page(retained->ranking, offset + n, 1, &control))
                result->page.push_back({found.symbol, text(found.name), {}, Rva{found.rva}, found.similarity});
            show_progress(n + 1);
        }
    }, [this, result, id, mapping, more, offset](std::exception_ptr error, auto) {
        if (id != search_id_)
            return;
        running_ = false;
        if (mapping != search_mapping_)
        {
            update_controls();
            return;
        }
        if (!error)
        {
            const auto selected = candidate();
            auto candidates = more ? std::move(similar_) : std::vector<Candidate>{};
            candidates.insert(candidates.end(), std::make_move_iterator(result->page.begin()),
                              std::make_move_iterator(result->page.end()));
            ranked_ = std::move(result->search);
            const auto total = ranked_->ranking.order.size();
            scored_ = std::min(total, offset + page_size);
            const auto shown = candidates.size();
            similar_ = std::move(candidates);
            similar_shown_ = shown;
            std::ranges::stable_sort(similar_, {}, candidate_sort_key);
            fill(selected);
            status_->setText(total ? QString("Compared %1 of %2 functions for similar code.").arg(scored_).arg(total)
                                  : QString("No similar code found. Search by name or choose an address."));
        }
        else
        {
            try { std::rethrow_exception(error); }
            catch (const std::exception &failure) { status_->setText(text(failure.what())); }
        }
        update_controls();
    });
}
void PairPickerDialog::choose(Outcome outcome)
{
    const auto selected = candidate();
    if (!selected)
        return;
    if (validate)
        if (auto problem = validate(outcome, *selected); !problem.isEmpty())
        {
            status_->setText(problem);
            status_->show();
            return;
        }
    if (outcome == ApplyName && review_rename)
    {
        if (rename_confirmation_ && rename_confirmation_->symbol == selected->symbol &&
            rename_confirmation_->address == selected->address)
            unchecked_rename_ = true;
        else
        {
            checking_rename_ = true;
            update_controls();
            review_rename(*selected, [self = QPointer<PairPickerDialog>(this), selected](QString note, bool unchecked) {
                if (!self)
                    return;
                self->checking_rename_ = false;
                const auto current = self->candidate();
                if (current && current->symbol == selected->symbol && current->address == selected->address)
                {
                    if (note.isEmpty())
                    {
                        const auto changed = self->validate ? self->validate(ApplyName, *selected) : QString{};
                        if (changed.isEmpty())
                        {
                            self->outcome_ = ApplyName;
                            self->accept();
                            return;
                        }
                        note = changed;
                    }
                    if (unchecked)
                        self->rename_confirmation_ = selected;
                    self->status_->setText(note.replace("tick this name to apply it.", "choose Apply name anyway."));
                    self->status_->show();
                }
                self->update_controls();
            });
            return;
        }
    }
    outcome_ = outcome;
    accept();
}
void PairPickerDialog::update_search(std::optional<Search> search)
{
    ++search_mapping_;
    search_ = std::move(search);
    ranked_.reset();
    scored_ = 0;
    direct_.clear();
    named_.clear();
    rename_confirmation_.reset();
    show_candidates({});
    load_names(findChild<QLineEdit *>("diffPairFilter")->text());
}
void PairPickerDialog::choose_address()
{
    const auto value = rva_from_va(address_->text().trimmed(), session_.info().image_base);
    if (!value || *value > std::numeric_limits<std::uint32_t>::max())
    {
        set_input_problem(*address_, *address_problem_, "Enter a hex address in the original, such as 0x00401000. The row actions still use the selected row.");
        address_problem_->show();
        update_controls();
        return;
    }
    const auto rva = Rva{static_cast<std::uint32_t>(*value)};
    session_.read_image_context([self = QPointer<PairPickerDialog>(this), rva](const auto &mapping) {
        if (!self)
            return;
        if (!mapping.problem.isEmpty())
        {
            self->status_->setText(mapping.problem);
            self->status_->show();
            return;
        }
        if (!mapping.image || !mapping.revision.valid() ||
            std::ranges::none_of(mapping.image->sections(), [rva](const auto &section) {
                return rva.value >= section.rva && rva.value - section.rva < loaded_section_size(section);
            }))
        {
            set_input_problem(*self->address_, *self->address_problem_, "That address is outside the original's sections. The row actions still use the selected row.");
            self->address_problem_->show();
            self->update_controls();
            return;
        }
        self->direct_.clear();
        set_input_problem(*self->address_, *self->address_problem_, {});
        self->address_problem_->hide();
        const auto& revision = mapping.revision;
        for (const auto &symbol : revision.symbols()) {
            if (symbol.rva != rva) continue;
            const auto* allocation = find_by_id(nullptr, revision.contributions(), symbol.contribution_id);
            const auto* module = allocation ? find_by_id(nullptr, revision.modules(), allocation->module_id) : nullptr;
            self->direct_.push_back({symbol.id, text(symbol.name), module ? text(module->name) : QString{}, rva, {}});
        }
        if (self->direct_.empty())
            self->direct_.push_back({{}, {}, {}, rva, {}});
        self->status_->hide();
        self->fill(self->direct_.front());
    });
}
}
