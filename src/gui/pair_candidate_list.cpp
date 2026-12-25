#include "pair_candidate_list.hpp"
#include "diff_unnamed_data.hpp"
#include "diff_repeated_bases.hpp"
#include "diff_chrome.hpp"
#include "diff_project.hpp"
#include "diff_numbered_links.hpp"
#include "diff_rebuilt_input.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/listing.hpp"
#include "latest_task_runner.hpp"
#include "project_scores.hpp"
#include "symbol_names.hpp"
#include "theme.hpp"
#include <QApplication>
#include <QCheckBox>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPointer>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>
#include <algorithm>

namespace diffzilla::gui
{
namespace
{
QString kind_of(const QJsonObject &row)
{
    return row["kind"].toString() == "code" ? QStringLiteral("code") : QStringLiteral("data");
}
QString original_name(const QJsonObject &row)
{
    return row["original_name"].toString(row["name"].toString());
}
// One original symbol against one definition of your object, scored as the Pair with… ranking scores it.
std::optional<double> pair_score(const ProjectReadView &model, const PeImage &image, const Listing &listing,
                                 const diff::Object &object, std::size_t definition, const std::string &symbol,
                                 bool function, const diff::CompareOptions &options, const NativeTaskControl &control)
{
    auto target = diff::project_symbol_input(model, image, listing, symbol, {}, &control, true);
    auto rebuilt = diff::read_rebuilt_symbol(object, definition, &control);
    diff::resolve_reference_addresses(rebuilt, model, &control, diff::reference_unit(model, target));
    diff::trim_fill(target, rebuilt, function, model.toolchain(), &control);
    diff::match_unnamed_data(target, rebuilt, object, image, model.toolchain(), &control);
    diff::match_repeated_bases(target, rebuilt, object, definition, &image, model.toolchain(), &control);
    return diff::strict_score(diff::compare(target, rebuilt, options, &control), false);
}
} // namespace

PairCandidateList::PairCandidateList(QWidget *parent) : QWidget(parent)
{
    setObjectName("pairCandidates");
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(ui::flush_margins);
    layout->setSpacing(ui::spacing_row);
    heading_ = new QLabel(this);
    heading_->setObjectName("pairCandidateHeading");
    heading_->setTextFormat(Qt::PlainText);
    heading_->setWordWrap(true);
    layout->addWidget(heading_);
    auto *controls = new QHBoxLayout;
    controls->setSpacing(ui::spacing_row);
    filter_ = new QLineEdit(this);
    filter_->setObjectName("pairCandidateFilter");
    filter_->setPlaceholderText("Filter by name");
    filter_->setAccessibleName("Filter the symbols to pair with");
    controls->addWidget(filter_, 1);
    paired_ = new QCheckBox("Show paired symbols", this);
    paired_->setObjectName("pairCandidateShowPaired");
    paired_->setToolTip("Also lists symbols that have a pair now. Pairing with one of them replaces its pair.");
    controls->addWidget(paired_);
    layout->addLayout(controls);
    list_ = new QListWidget(this);
    list_->setObjectName("pairCandidateList");
    list_->setAccessibleName("Symbols to pair with");
    layout->addWidget(list_, 1);
    status_ = new QLabel(this);
    status_->setObjectName("pairCandidateStatus");
    status_->setTextFormat(Qt::PlainText);
    status_->setWordWrap(true);
    ui::set_text_tone(*status_, ui::TextTone::Secondary);
    layout->addWidget(status_);
    auto *buttons = new QHBoxLayout;
    buttons->setSpacing(ui::spacing_row);
    pair_ = new QPushButton("Pair", this);
    pair_->setObjectName("pairCandidatePair");
    pair_->setToolTip("Records the pair in the mapping. Undo reverses it.");
    rename_ = new QPushButton("Pair and &rename original", this);
    rename_->setObjectName("pairCandidatePairRename");
    cancel_ = new QPushButton("Cancel", this);
    cancel_->setObjectName("pairCandidateCancel");
    cancel_->setToolTip("Goes back without changing the mapping.");
    search_ = new QPushButton("Search the whole original…", this);
    search_->setObjectName("pairCandidateSearchOriginal");
    search_->setToolTip("Pairs by any name in the mapping, by an address, or by similar code in the original.");
    buttons->addWidget(pair_);
    buttons->addWidget(rename_);
    buttons->addWidget(cancel_);
    buttons->addStretch();
    buttons->addWidget(search_);
    layout->addLayout(buttons);
    batch_ = new QTimer(this);
    batch_->setSingleShot(true);
    batch_->setInterval(50);
    connect(batch_, &QTimer::timeout, this, &PairCandidateList::show_scores);
    connect(filter_, &QLineEdit::textChanged, this, [this] {
        // A filter the user types is their choice: the selection stays on their row from now on.
        touched_ = true;
        fill();
    });
    connect(paired_, &QCheckBox::toggled, this, [this] {
        fill();
        // Paired symbols are compared only once they are listed.
        if (!scoring_)
            start_scoring();
    });
    connect(pair_, &QPushButton::clicked, this, [this] { choose(); });
    connect(rename_, &QPushButton::clicked, this, &PairCandidateList::choose_rename);
    connect(cancel_, &QPushButton::clicked, this, [this] {
        if (cancel)
            cancel();
    });
    connect(search_, &QPushButton::clicked, this, [this] {
        if (search_original && subject_.side == Side::Rebuilt)
            search_original(subject_.row);
    });
    connect(list_, &QListWidget::currentRowChanged, this, &PairCandidateList::update_controls);
    connect(list_, &QListWidget::itemClicked, this, [this](QListWidgetItem *item) {
        // The first click chooses the row; a second click on the same row pairs. When the user opened the list with
        // a click, that was the first click.
        // A click that comes within a double-click time of the list opening belongs to the click that opened it, so
        // it only chooses the row.
        const auto index = item->data(Qt::UserRole).toLongLong();
        const bool opened_by_this = shown_at_.isValid() && shown_at_.elapsed() < QApplication::doubleClickInterval();
        if ((one_click_ && !opened_by_this) || armed_ == index)
            choose(item);
        else
            armed_ = index;
    });
    // A quick double-click sends one click and then the double-click, which is the second click.
    connect(list_, &QListWidget::itemDoubleClicked, this, [this](QListWidgetItem *item) {
        if (armed_ == item->data(Qt::UserRole).toLongLong())
            choose(item);
    });
    filter_->installEventFilter(this);
    list_->installEventFilter(this);
    list_->viewport()->installEventFilter(this);
    setFocusProxy(filter_);
    update_controls();
}
PairCandidateList::~PairCandidateList() = default;

bool PairCandidateList::shows(const ImageDiffFrame *frame, const QJsonObject &row, Side side) const
{
    return subject_.frame.get() == frame && subject_.row == row && subject_.side == side;
}
void PairCandidateList::clear()
{
    ++request_;
    if (runner_)
        runner_->cancel();
    batch_->stop();
    scoring_ = false;
    subject_ = {};
    candidates_.clear();
    displayed_.clear();
    armed_ = rename_checked_ = shown_choice_ = -1;
    problem_.clear();
    one_click_ = touched_ = sort_pending_ = busy_ = false;
    for (QWidget *control : std::initializer_list<QWidget *>{filter_, paired_, list_, cancel_, search_})
        control->setEnabled(true);
    list_->clear();
    status_->clear();
    update_controls();
}
void PairCandidateList::set_problem(const QString &problem)
{
    // A problem stays on screen until the user chooses another row or the list changes; score progress waits.
    problem_ = problem;
    status_->setText(problem);
    ui::set_text_tone(*status_, problem.isEmpty() ? ui::TextTone::Secondary : ui::TextTone::Warning);
}
void PairCandidateList::show_subject(Subject subject, const QString &heading, bool one_click)
{
    clear();
    subject_ = std::move(subject);
    one_click_ = one_click;
    shown_at_.start();
    hovered_ = list_->viewport()->underMouse();
    heading_->setText(heading);
    search_->setVisible(subject_.side == Side::Rebuilt);
    const auto &frame = *subject_.frame;
    const auto kind = kind_of(subject_.row);
    const auto subject_id = subject_.row["symbol_id"].toString();
    const auto indices = frame.object_rows.constFind({subject_.path, subject_.member});
    std::vector<Candidate> unpaired, paired;
    if (indices != frame.object_rows.cend())
        for (const auto index : *indices)
        {
            const auto row = frame.symbols[index].toObject();
            if (kind_of(row) != kind || row["own"].toBool() || row == subject_.row)
                continue;
            const bool definition = row["base_symbol_index"].isDouble();
            const bool original = row["symbol_id"].isString() && !row["symbol_id"].toString().isEmpty();
            if (subject_.side == Side::Original)
            {
                // Your definitions: those with no pair, and those paired with another original symbol.
                if (!definition || (original && row["symbol_id"].toString() == subject_id))
                    continue;
                Candidate entry{row, row["name"].toString(), original ? original_name(row) : QString{}};
                (original ? paired : unpaired).push_back(std::move(entry));
            }
            else
            {
                // Original symbols of this object's module: those with no definition here, and those paired.
                if (!original)
                    continue;
                Candidate entry{row, original_name(row), definition ? row["name"].toString() : QString{}};
                (definition ? paired : unpaired).push_back(std::move(entry));
            }
        }
    candidates_ = std::move(unpaired);
    candidates_.insert(candidates_.end(), std::make_move_iterator(paired.begin()), std::make_move_iterator(paired.end()));
    for (std::size_t n = 0; n < candidates_.size(); ++n)
        candidates_[n].order = static_cast<qsizetype>(n);
    {
        const QSignalBlocker quiet(filter_);
        filter_->clear();
    }
    fill();
    start_scoring();
    filter_->setFocus(Qt::OtherFocusReason);
}
void PairCandidateList::set_waiting(const QString &message)
{
    ++request_;
    if (runner_)
        runner_->cancel();
    batch_->stop();
    scoring_ = false;
    for (QWidget *control : std::initializer_list<QWidget *>{filter_, paired_, list_, pair_, rename_, cancel_, search_})
        control->setEnabled(false);
    set_problem({});
    status_->setText(message);
}
void PairCandidateList::set_busy(bool busy, const QString &message)
{
    busy_ = busy;
    for (QWidget *control : std::initializer_list<QWidget *>{filter_, paired_, list_, cancel_, search_})
        control->setEnabled(!busy);
    if (busy)
    {
        pair_->setEnabled(false);
        rename_->setEnabled(false);
        set_problem({});
        status_->setText(message);
    }
    else
        update_controls();
}
void PairCandidateList::set_one_click()
{
    if (one_click_)
        return;
    one_click_ = true;
    armed_ = -1;
    shown_at_.start();
}
std::vector<PairCandidateList::Candidate> PairCandidateList::shown() const
{
    std::vector<Candidate> out;
    for (const auto index : displayed_)
        out.push_back(candidates_[index]);
    return out;
}
qsizetype PairCandidateList::current_candidate() const
{
    return list_->currentItem() ? list_->currentItem()->data(Qt::UserRole).toLongLong() : -1;
}
QString PairCandidateList::label(const Candidate &candidate) const
{
    const auto [name, paired_with] = readable_symbol_names(candidate.name, candidate.paired_with);
    // The heading shows the name of the symbol to pair.
    const auto subject = subject_.side == Side::Original ? original_name(subject_.row) : subject_.row["name"].toString();
    auto out = name == candidate.name ? name : readable_symbol_names(candidate.name, subject).first;
    out += candidate.score ? QString(" · %1%").arg(text(diff::format_percent(*candidate.score)))
           : candidate.scored ? QString(" · no score")
                              : QString(" · comparing…");
    if (!candidate.paired_with.isEmpty())
        out += " · paired with " + paired_with;
    return out;
}
void PairCandidateList::sort_displayed()
{
    // Best score first; a row still being compared goes after the scored ones, in object order.
    std::ranges::stable_sort(displayed_, [&](qsizetype a, qsizetype b) {
        const auto &left = candidates_[a], &right = candidates_[b];
        const auto first = left.score.value_or(-1), second = right.score.value_or(-1);
        if (first != second)
            return first > second;
        return left.order < right.order;
    });
    ++sorts_;
    sort_pending_ = false;
}
void PairCandidateList::fill()
{
    const auto current = current_candidate();
    const auto query = filter_->text().trimmed();
    displayed_.clear();
    for (const auto &candidate : candidates_)
    {
        if (!paired_->isChecked() && !candidate.paired_with.isEmpty())
            continue;
        if (!query.isEmpty() && !candidate.name.contains(query, Qt::CaseInsensitive) &&
            !readable_symbol_name(candidate.name).contains(query, Qt::CaseInsensitive))
            continue;
        displayed_.push_back(candidate.order);
    }
    sort_displayed();
    list_displayed(current);
    set_empty_text(*list_, !query.isEmpty() ? QString("No symbol matches %1. Clear the filter.").arg(query)
        : subject_.side == Side::Original
            ? QString("No definition of this kind in your object is without a pair. Choose Show paired symbols to list the others.")
            : QString("No original symbol of this object's module is without a pair. Choose Search the whole original to pair by name, address or similar code."));
}
void PairCandidateList::list_displayed(qsizetype current)
{
    // The items are changed in place, not made again, so the list does not blink and its scroll position stays.
    const QSignalBlocker quiet(list_);
    list_->setUpdatesEnabled(false);
    while (list_->count() > static_cast<int>(displayed_.size()))
        delete list_->takeItem(list_->count() - 1);
    QListWidgetItem *selected = nullptr;
    for (std::size_t n = 0; n < displayed_.size(); ++n)
    {
        const auto index = displayed_[n];
        const auto &candidate = candidates_[index];
        auto *item = static_cast<int>(n) < list_->count() ? list_->item(static_cast<int>(n)) : new QListWidgetItem(list_);
        if (const auto words = label(candidate); item->text() != words)
            item->setText(words);
        if (item->data(Qt::UserRole).toLongLong() != index || item->toolTip() != candidate.name)
        {
            item->setData(Qt::UserRole, static_cast<qlonglong>(index));
            item->setToolTip(candidate.name);
        }
        if (index == current)
            selected = item;
    }
    // Until the user chooses, the selection is the top row, so Enter and Pair take the row shown as the best.
    if (!touched_ || !selected)
        selected = list_->count() ? list_->item(0) : nullptr;
    if (selected != list_->currentItem())
        list_->setCurrentItem(selected);
    if (selected && touched_)
        list_->scrollToItem(selected);
    list_->setUpdatesEnabled(true);
    if (current_candidate() != armed_)
        armed_ = -1;
    update_controls();
}
void PairCandidateList::show_scores()
{
    batch_->stop();
    if (scoring_ && problem_.isEmpty())
        status_->setText(QString("Compared %1 of %2 symbols.").arg(scored_count_).arg(scoring_total_));
    // The order changes only while the user has not chosen and the pointer is not over the list.
    if (!touched_ && !hovered_)
        sort_displayed();
    else if (!touched_)
        sort_pending_ = true;
    list_displayed(current_candidate());
}
void PairCandidateList::finish_scores()
{
    show_scores();
    if (!problem_.isEmpty())
        return;
    status_->setText(scoring_total_ == 1 ? QString("Compared 1 symbol.")
                     : touched_ ? QString("Compared %1 symbols. The order is as it was when you chose a row. "
                                          "Change the filter to sort by score.").arg(scoring_total_)
                                : QString("Compared %1 symbols. The best match is first.").arg(scoring_total_));
}
std::pair<bool, QString> PairCandidateList::rename_state(const Candidate &candidate) const
{
    const auto &rebuilt = subject_.side == Side::Original ? candidate.row : subject_.row;
    const auto &original = subject_.side == Side::Original ? subject_.row : candidate.row;
    const auto name = rebuilt["name"].toString();
    const auto symbol = original["symbol_id"].toString();
    if (!editable_name(rebuilt) || symbol.isEmpty() || !rebuilt["base_symbol_index"].isDouble())
        return {false, "The mapping cannot record the name of this symbol of your object. Choose Pair to record a pair."};
    // The comparison's own rule: a numbered data name such as $SG123 says nothing about which data it is, so the same
    // name alone does not pair them.
    if (kind_of(rebuilt) != "code" && diff::bare_numbered_name(utf8(name)))
        return {false, QString("The comparison does not pair numbered data such as %1 by its name alone. "
                               "Choose Pair to record a pair.").arg(name)};
    const auto readable = readable_symbol_name(name);
    // The mapping the list was made from. The rename checks the current mapping again before it changes it.
    if (subject_.frame && subject_.frame->capture.revision.valid())
    {
        const auto wanted = utf8(name);
        const auto id = utf8(symbol);
        for (const auto &existing : subject_.frame->capture.revision.symbols())
        {
            if (existing.name != wanted)
                continue;
            if (existing.id == id)
                return {false, QString("The original symbol is already named %1 in the mapping.").arg(readable)};
            return {false, QString("Another symbol in the mapping already uses the name %1. "
                                   "Choose Pair to record a pair instead.").arg(readable)};
        }
    }
    const auto [old_shown, new_shown] = readable_symbol_names(original_name(original), name);
    auto tip = QString("Renames %1 to %2 in the mapping, so the names match and no pair is saved. Undo reverses it.")
                   .arg(old_shown, new_shown);
    if (new_shown != name)
        tip += QString("\nNew linkage name: %1").arg(name);
    return {true, tip};
}
void PairCandidateList::update_controls()
{
    const auto *item = list_->currentItem();
    // Another row: a problem about the last one no longer applies, and a check still running for it is stale.
    if (const auto choice = item ? item->data(Qt::UserRole).toLongLong() : -1; choice != shown_choice_)
    {
        shown_choice_ = choice;
        if (!problem_.isEmpty())
            set_problem({});
        if (choice_changed)
            choice_changed();
    }
    pair_->setEnabled(item != nullptr);
    std::pair<bool, QString> state{false, "Choose a symbol in the list first."};
    if (item)
    {
        const auto index = item->data(Qt::UserRole).toLongLong();
        if (index != rename_checked_)
        {
            rename_checked_ = index;
            rename_checked_state_ = rename_state(candidates_[index]);
        }
        state = rename_checked_state_;
    }
    rename_->setEnabled(state.first && pair_and_rename && !busy_);
    rename_->setToolTip(state.second);
    if (busy_)
        pair_->setEnabled(false);
}
void PairCandidateList::choose_rename()
{
    const auto *item = list_->currentItem();
    if (!item || !pair_and_rename || !rename_->isEnabled())
        return;
    const auto &candidate = candidates_[item->data(Qt::UserRole).toLongLong()];
    armed_ = -1;
    if (subject_.side == Side::Original)
        pair_and_rename(candidate.row, subject_.row);
    else
        pair_and_rename(subject_.row, candidate.row);
}
void PairCandidateList::choose()
{
    choose(list_->currentItem());
}
void PairCandidateList::choose(const QListWidgetItem *item)
{
    if (!item || !pair)
        return;
    const auto &candidate = candidates_[item->data(Qt::UserRole).toLongLong()];
    armed_ = -1;
    if (subject_.side == Side::Original)
        pair(candidate.row, subject_.row);
    else
        pair(subject_.row, candidate.row);
}
bool PairCandidateList::eventFilter(QObject *watched, QEvent *event)
{
    if (watched == list_->viewport())
    {
        switch (event->type())
        {
        case QEvent::MouseButtonPress:
        case QEvent::MouseButtonDblClick:
            touched_ = true;
            break;
        case QEvent::Enter:
            hovered_ = true;
            break;
        case QEvent::Leave:
            hovered_ = false;
            if (sort_pending_ && !touched_)
                show_scores();
            break;
        default:
            break;
        }
        return QWidget::eventFilter(watched, event);
    }
    if (event->type() != QEvent::KeyPress)
        return QWidget::eventFilter(watched, event);
    const auto *key = static_cast<QKeyEvent *>(event);
    switch (key->key())
    {
    case Qt::Key_Escape:
        if (cancel)
            cancel();
        return true;
    case Qt::Key_Return:
    case Qt::Key_Enter:
        choose();
        return true;
    case Qt::Key_Up:
    case Qt::Key_Down:
    case Qt::Key_PageUp:
    case Qt::Key_PageDown:
    case Qt::Key_Home:
    case Qt::Key_End:
        // Typing goes to the filter; the arrows move through the list. Moving is a choice of the user's.
        if (watched == filter_ && (key->key() == Qt::Key_Home || key->key() == Qt::Key_End))
            break;
        touched_ = true;
        if (watched == filter_)
        {
            QKeyEvent copy(key->type(), key->key(), key->modifiers(), key->text());
            QCoreApplication::sendEvent(list_, &copy);
            return true;
        }
        break;
    default:
        break;
    }
    return QWidget::eventFilter(watched, event);
}
void PairCandidateList::start_scoring()
{
    if (candidates_.empty() || !subject_.frame || !subject_.frame->capture.image)
    {
        if (problem_.isEmpty())
            status_->clear();
        return;
    }
    if (!runner_)
        runner_ = std::make_unique<LatestTaskRunner>("pair-candidates", QThread::LowPriority);
    struct Job
    {
        std::size_t candidate;
        std::string symbol;
        std::size_t definition;
    };
    // The listed symbols only: paired ones wait until Show paired symbols lists them.
    std::vector<Job> jobs;
    for (std::size_t n = 0; n < candidates_.size(); ++n)
    {
        const auto &candidate = candidates_[n];
        if (candidate.scored || (!paired_->isChecked() && !candidate.paired_with.isEmpty()))
            continue;
        const auto &original = subject_.side == Side::Original ? subject_.row : candidate.row;
        const auto &rebuilt = subject_.side == Side::Original ? candidate.row : subject_.row;
        jobs.push_back({n, utf8(original["symbol_id"].toString()),
                        static_cast<std::size_t>(rebuilt["base_symbol_index"].toInteger(-1))});
    }
    if (jobs.empty())
        return;
    const auto total = jobs.size();
    scoring_ = true;
    scored_count_ = 0;
    scoring_total_ = total;
    set_problem({});
    status_->setText(total == 1 ? QString("Comparing 1 symbol…") : QString("Comparing %1 symbols…").arg(total));
    const auto request = ++request_;
    const bool function = kind_of(subject_.row) == "code";
    QPointer<PairCandidateList> self(this);
    runner_->submit(
        [self, request, total, jobs = std::move(jobs), function, frame = subject_.frame, object = subject_.object,
         path = subject_.object_path, member = subject_.member](std::stop_token stop) {
            NativeTaskControl control;
            control.stop_token = stop;
            auto read = object;
            if (!read && member.isEmpty() && !path.empty())
                read = std::make_shared<const diff::Object>(diff::capture_rebuilt_input(path, {}, &control,
                    {.object = diff::object_limits(frame->capture.revision.toolchain())}).object);
            const auto &model = frame->capture.revision;
            const Listing listing(model, frame->capture.image.get());
            auto options = diff::configured_options(model.diff_configuration());
            options.mask_settings_resolved = true;
            options.row_limit = 0;
            for (const auto &job : jobs)
            {
                detail::task_checkpoint(&control);
                std::optional<double> score;
                try
                {
                    if (read && job.definition < read->symbols().size() && !job.symbol.empty())
                        score = pair_score(model, *frame->capture.image, listing, *read, job.definition, job.symbol,
                                           function, options, control);
                }
                catch (const TaskCancelled &)
                {
                    throw;
                }
                catch (const std::exception &)
                {
                }
                QMetaObject::invokeMethod(self.data(), [self, request, n = job.candidate, score] {
                    if (!self || request != self->request_ || n >= self->candidates_.size())
                        return;
                    self->candidates_[n].score = score;
                    self->candidates_[n].scored = true;
                    ++self->scored_count_;
                    // Listed with the other results that come in within the interval.
                    if (!self->batch_->isActive())
                        self->batch_->start();
                }, Qt::QueuedConnection);
            }
        },
        [self, request](std::exception_ptr error, auto) {
            if (!self || request != self->request_)
                return;
            self->scoring_ = false;
            if (error)
                try
                {
                    std::rethrow_exception(error);
                }
                catch (const TaskCancelled &)
                {
                }
                catch (const std::exception &failure)
                {
                    self->show_scores();
                    self->set_problem(text(failure.what()));
                    return;
                }
            self->finish_scores();
            // Show paired symbols, chosen while these were compared, lists more to compare.
            self->start_scoring();
        });
}
} // namespace diffzilla::gui
