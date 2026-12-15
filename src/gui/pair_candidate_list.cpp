#include "pair_candidate_list.hpp"
#include "diff_chrome.hpp"
#include "diff_project.hpp"
#include "diff_rebuilt_input.hpp"
#include "diffzilla/diff.hpp"
#include "diffzilla/listing.hpp"
#include "latest_task_runner.hpp"
#include "project_scores.hpp"
#include "symbol_names.hpp"
#include "theme.hpp"
#include <QCheckBox>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPointer>
#include <QPushButton>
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
                                 bool function, const NativeTaskControl &control)
{
    auto target = diff::project_symbol_input(model, image, listing, symbol, {}, &control, true);
    auto rebuilt = diff::read_rebuilt_symbol(object, definition, &control);
    diff::resolve_reference_addresses(rebuilt, model, &control, target.native_unit);
    diff::trim_fill(target, rebuilt, function, &control);
    auto options = diff::configured_options(model.diff_configuration());
    options.mask_settings_resolved = true;
    options.row_limit = 0;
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
    cancel_ = new QPushButton("Cancel", this);
    cancel_->setObjectName("pairCandidateCancel");
    cancel_->setToolTip("Goes back without changing the mapping.");
    search_ = new QPushButton("Search the whole original…", this);
    search_->setObjectName("pairCandidateSearchOriginal");
    search_->setToolTip("Pairs by any name in the mapping, by an address, or by similar code in the original.");
    buttons->addWidget(pair_);
    buttons->addWidget(cancel_);
    buttons->addStretch();
    buttons->addWidget(search_);
    layout->addLayout(buttons);
    connect(filter_, &QLineEdit::textChanged, this, &PairCandidateList::fill);
    connect(paired_, &QCheckBox::toggled, this, [this] {
        fill();
        // Paired symbols are compared only once they are listed.
        if (!scoring_)
            start_scoring();
    });
    connect(pair_, &QPushButton::clicked, this, &PairCandidateList::choose);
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
        // The first click chooses the row; a second click on the same row pairs.
        const auto index = item->data(Qt::UserRole).toLongLong();
        if (armed_ == index)
            choose();
        else
            armed_ = index;
    });
    filter_->installEventFilter(this);
    list_->installEventFilter(this);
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
    scoring_ = false;
    subject_ = {};
    candidates_.clear();
    displayed_.clear();
    armed_ = -1;
    list_->clear();
    status_->clear();
    update_controls();
}
void PairCandidateList::set_problem(const QString &problem)
{
    status_->setText(problem);
    ui::set_text_tone(*status_, problem.isEmpty() ? ui::TextTone::Secondary : ui::TextTone::Warning);
}
void PairCandidateList::show_subject(Subject subject, const QString &heading)
{
    clear();
    subject_ = std::move(subject);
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
std::vector<PairCandidateList::Candidate> PairCandidateList::shown() const
{
    std::vector<Candidate> out;
    for (const auto index : displayed_)
        out.push_back(candidates_[index]);
    return out;
}
void PairCandidateList::fill()
{
    const auto current = list_->currentItem() ? list_->currentItem()->data(Qt::UserRole).toLongLong() : -1;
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
    // Best score first; a row still being compared goes after the scored ones, in object order.
    std::ranges::stable_sort(displayed_, [&](qsizetype a, qsizetype b) {
        const auto &left = candidates_[a], &right = candidates_[b];
        const auto first = left.score.value_or(-1), second = right.score.value_or(-1);
        if (first != second)
            return first > second;
        return left.order < right.order;
    });
    const QSignalBlocker quiet(list_);
    list_->clear();
    for (const auto index : displayed_)
    {
        const auto &candidate = candidates_[index];
        auto label = readable_symbol_name(candidate.name);
        label += candidate.score ? QString(" · %1%").arg(text(diff::format_percent(*candidate.score)))
                 : candidate.scored ? QString(" · no score")
                                    : QString(" · comparing…");
        if (!candidate.paired_with.isEmpty())
            label += " · paired with " + readable_symbol_name(candidate.paired_with);
        auto *item = new QListWidgetItem(label, list_);
        item->setData(Qt::UserRole, static_cast<qlonglong>(index));
        item->setToolTip(candidate.name);
        if (index == current)
            list_->setCurrentItem(item);
    }
    if (!list_->currentItem() && list_->count())
        list_->setCurrentRow(0);
    if (!list_->currentItem() || list_->currentItem()->data(Qt::UserRole).toLongLong() != armed_)
        armed_ = -1;
    set_empty_text(*list_, !query.isEmpty() ? QString("No symbol matches %1. Clear the filter.").arg(query)
        : subject_.side == Side::Original
            ? QString("No definition of this kind in your object is without a pair. Choose Show paired symbols to list the others.")
            : QString("No original symbol of this object's module is without a pair. Choose Search the whole original to pair by name, address or similar code."));
    update_controls();
}
void PairCandidateList::update_controls()
{
    pair_->setEnabled(list_->currentItem() != nullptr);
}
void PairCandidateList::choose()
{
    const auto *item = list_->currentItem();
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
        // Typing goes to the filter; the arrows move through the list.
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
                read = std::make_shared<const diff::Object>(diff::capture_rebuilt_input(path, {}, &control).object);
            const auto &model = frame->capture.revision;
            const Listing listing(model, frame->capture.image.get());
            for (const auto &job : jobs)
            {
                detail::task_checkpoint(&control);
                std::optional<double> score;
                try
                {
                    if (read && job.definition < read->symbols().size() && !job.symbol.empty())
                        score = pair_score(model, *frame->capture.image, listing, *read, job.definition, job.symbol,
                                           function, control);
                }
                catch (const TaskCancelled &)
                {
                    throw;
                }
                catch (const std::exception &)
                {
                }
                QMetaObject::invokeMethod(self.data(), [self, request, n = job.candidate, score, total] {
                    if (!self || request != self->request_ || n >= self->candidates_.size())
                        return;
                    self->candidates_[n].score = score;
                    self->candidates_[n].scored = true;
                    ++self->scored_count_;
                    self->status_->setText(QString("Compared %1 of %2 symbols.").arg(self->scored_count_).arg(total));
                    self->fill();
                }, Qt::QueuedConnection);
            }
        },
        [self, request, total](std::exception_ptr error, auto) {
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
                    self->set_problem(text(failure.what()));
                    return;
                }
            self->status_->setText(total == 1 ? QString("Compared 1 symbol.")
                                              : QString("Compared %1 symbols. The best match is first.").arg(total));
            // Show paired symbols, chosen while these were compared, lists more to compare.
            self->start_scoring();
        });
}
} // namespace diffzilla::gui
