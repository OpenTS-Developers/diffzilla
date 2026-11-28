#include "candidate_browser.hpp"
#include "theme.hpp"
#include "combo_box.hpp"
#include "diff_chrome.hpp"

#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QScrollBar>
#include <QTableView>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>

namespace diffzilla::gui {
namespace {
constexpr std::size_t page_size = 256;
}

CandidateBrowser::CandidateBrowser(Session& session, QWidget* parent) : QWidget(parent), session_(session)
{
    setObjectName("candidateBrowser");
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(ui::compact_margins);
    summary_ = new QLabel("Possible pointers are hints. Make relocation stores one in the mapping; Restore relocation undoes a strike out.", this);
    summary_->setObjectName("candidateSummary"); summary_->setWordWrap(true); summary_->setTextFormat(Qt::PlainText);
    layout->addWidget(summary_);
    auto* filters = new QHBoxLayout;
    module_ = new ComboBox(this); module_->setObjectName("candidateModule");
    module_->addItem("Every module", QString{}); filters->addWidget(module_);
    search_ = new QLineEdit(this); search_->setObjectName("candidateSearch");
    search_->setPlaceholderText("Filter names, IDs, or module"); filters->addWidget(search_, 1);
    layout->addLayout(filters);
    view_ = new QTableView(this); view_->setObjectName("candidateResults");
    view_->setEditTriggers(QAbstractItemView::NoEditTriggers); configure_result_table(*view_);
    model_ = new ReferenceTableModel(view_); model_->setObjectName("candidateResultsModel");
    view_->setModel(model_);
    const int widths[]{112, 220, 125, 78, 250, 125, 95};
    for (int i = 0; i < 7; ++i) view_->setColumnWidth(i, widths[i]);
    layout->addWidget(view_);
    auto* buttons = new QHBoxLayout;
    accept_ = new QPushButton("Restore relocation", this); accept_->setObjectName("acceptCandidateButton");
    reject_ = new QPushButton("Strike out relocation", this); reject_->setObjectName("rejectCandidateButton");
    accept_all_ = new QPushButton("Make or restore shown relocations", this); accept_all_->setObjectName("acceptShownButton");
    accept_->setToolTip("Makes a possible pointer a relocation, or restores a struck out relocation, in the mapping.");
    reject_->setToolTip("Marks a stored relocation as not an address.");
    accept_all_->setToolTip("Makes or restores only the relocations shown here.");
    for (auto* action : {accept_, reject_, accept_all_}) action->setStatusTip(action->toolTip());
    buttons->addWidget(accept_); buttons->addWidget(reject_); buttons->addWidget(accept_all_);
    buttons->addStretch(); layout->addLayout(buttons);

    search_timer_ = new QTimer(this); search_timer_->setSingleShot(true); search_timer_->setInterval(120);
    connect(search_timer_, &QTimer::timeout, this, &CandidateBrowser::issue);
    connect(search_, &QLineEdit::textChanged, this, [this] { search_timer_->start(); });
    connect(module_, &QComboBox::currentIndexChanged, this, [this] { issue(); });
    connect(accept_, &QPushButton::clicked, this, [this] { decide(ReferenceState::Accepted, false); });
    connect(reject_, &QPushButton::clicked, this, [this] { decide(ReferenceState::Rejected, false); });
    connect(accept_all_, &QPushButton::clicked, this, [this] { decide(ReferenceState::Accepted, true); });
    connect(view_->selectionModel(), &QItemSelectionModel::currentRowChanged, this, [this](const QModelIndex& index) {
        if (installing_) return;
        if (!session_.busy()) if (const auto* row = model_->entry(index.row())) {
            selected_ = row->reference.id; if (!row->possible_pointer) emit referenceSelected(selected_);
        }
        refresh_buttons();
    });
    connect(view_, &QTableView::doubleClicked, this, [this](const QModelIndex& index) {
        if (pending_issue_ || session_.busy() || generation_ != session_.info().generation) return;
        if (const auto* row = model_->entry(index.row())) emit referenceActivated(row->possible_pointer ? StableId{} : row->reference.id, row->reference.source);
    });
    connect(view_->verticalScrollBar(), &QScrollBar::valueChanged, this,
            [this] { QTimer::singleShot(0, this, &CandidateBrowser::request_visible); });
    connect(view_->verticalScrollBar(), &QScrollBar::rangeChanged, this,
            [this] { QTimer::singleShot(0, this, &CandidateBrowser::request_visible); });
    connect(&session_, &Session::busyChanged, this, [this](bool busy) {
        search_->setEnabled(!busy); module_->setEnabled(!busy); view_->setEnabled(!busy);
        if (busy) pending_issue_ = pending_issue_ || (isVisible() && request_ != 0);
        refresh_buttons();
        if (busy) return;
        QTimer::singleShot(0, this, [this] {
            if (session_.busy() || !isVisible()) return;
            if (pending_issue_) issue(); else request_visible();
        });
    });
    connect(&session_, &Session::candidatePageChanged, this, &CandidateBrowser::receive);
    connect(&session_, &Session::infoChanged, this, [this] {
        const auto& info = session_.info();
        if (info.root != project_root_) {
            project_root_ = info.root; generation_ = info.generation; request_ = 0; selected_.clear();
            pending_issue_ = false; requested_.clear(); failed_.clear();
            model_->clear(0, generation_, info.image_base);
            summary_->setText("Possible pointers are hints. Make relocation stores one in the mapping; Restore relocation undoes a strike out.");
        } else if (generation_ != info.generation) {
            generation_ = info.generation;
            if (isVisible()) issue(); else pending_issue_ = true;
        }
        const QSignalBlocker blocked(module_);
        const auto chosen = module_->currentData().toString();
        module_->clear(); module_->addItem("Every module", QString{});
        for (const auto& module : info.modules) module_->addItem(module.name, text(module.id));
        const auto restored = module_->findData(chosen);
        module_->setCurrentIndex(restored < 0 ? 0 : restored);
        refresh_buttons();
    });
    refresh_buttons();
}

void CandidateBrowser::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);
    refresh_buttons();
    if (pending_issue_ || !request_ || generation_ != session_.info().generation)
        QTimer::singleShot(0, this, &CandidateBrowser::issue);
}

void CandidateBrowser::set_raw_names(bool raw)
{
    raw_ = raw;
    model_->set_raw_names(raw);
}

void CandidateBrowser::show_module(const StableId& module_id)
{
    const auto index = module_->findData(text(module_id));
    const QSignalBlocker blocked(module_);
    module_->setCurrentIndex(index < 0 ? 0 : index);
    issue();
}

CandidateQuery CandidateBrowser::query() const
{
    return {utf8(module_->currentData().toString()), search_->text()};
}

void CandidateBrowser::issue()
{
    if (!session_.info().loaded) return;
    if (!isVisible()) { pending_issue_ = true; refresh_buttons(); return; }
    if (session_.busy()) { pending_issue_ = true; refresh_buttons(); return; }
    pending_issue_ = false;
    search_timer_->stop();
    generation_ = session_.info().generation;
    requested_.clear(); failed_.clear();
    session_.query_candidates(query(), selected_);
}

void CandidateBrowser::receive()
{
    const auto& page = session_.candidate_page();
    if (!page.request_id) {
        request_ = 0; requested_.clear(); failed_.clear();
        model_->clear(0, session_.info().generation, session_.info().image_base);
        refresh_buttons();
        return;
    }
    if (session_.busy() || page.generation != session_.info().generation) return;
    if (page.pending) {
        if (request_ != page.request_id) {
            request_ = page.request_id; requested_.clear(); failed_.clear();
            model_->clear(request_, page.generation, session_.info().image_base);
        }
        summary_->setText("Looking for possible pointers and struck out relocations…");
        return;
    }
    if (page.request_id != request_) return;
    requested_.erase(page.offset);
    if (!page.problem.isEmpty()) { failed_.insert(page.offset); summary_->setText(page.problem); return; }
    installing_ = true;
    if (!model_->install(page)) {
        installing_ = false; failed_.insert(page.offset);
        summary_->setText("Relocation list page does not match the active filter.");
        return;
    }
    summary_->setText(page.total == 0
        ? QStringLiteral("%1: no possible pointers or struck out relocations").arg(page.subject_name)
        : QStringLiteral("%1: %2 possible pointers and struck out relocations").arg(page.subject_name).arg(page.total));
    if (page.selected_index && *page.selected_index < static_cast<std::size_t>(model_->rowCount())) {
        const auto index = model_->index(static_cast<int>(*page.selected_index), 0);
        if (const auto* row = model_->entry(index.row())) selected_ = row->reference.id;
        view_->setCurrentIndex(index); view_->scrollTo(index, QAbstractItemView::PositionAtCenter);
    } else selected_.clear();
    installing_ = false;
    refresh_buttons();
    QTimer::singleShot(0, this, &CandidateBrowser::request_visible);
}

void CandidateBrowser::request_visible()
{
    if (pending_issue_ || !isVisible() || session_.busy() || request_ == 0 || generation_ != session_.info().generation
        || model_->rowCount() == 0) return;
    const int first = std::max(0, view_->rowAt(0));
    const int bottom = view_->rowAt(std::max(0, view_->viewport()->height() - 1));
    const int last = bottom < 0 ? std::min(model_->rowCount() - 1, first + 64) : bottom;
    const auto begin = static_cast<std::size_t>(first) / page_size * page_size;
    const auto end = std::min(static_cast<std::size_t>(model_->rowCount() - 1),
                              static_cast<std::size_t>(last) + 32) / page_size * page_size;
    for (auto offset = begin; offset <= end; offset += page_size) {
        if (!model_->has_page(offset) && !failed_.contains(offset) && requested_.insert(offset).second) {
            if (!session_.request_candidate_page(offset)) requested_.erase(offset);
        }
    }
}

void CandidateBrowser::refresh_buttons()
{
    const auto& info = session_.info();
    const bool editable = !session_.busy() && info.loaded && info.save_problem.isEmpty()
        && !pending_issue_ && generation_ == info.generation;
    const auto* row = model_->entry(view_->currentIndex().row());
    accept_->setText(row && row->possible_pointer ? "Make relocation" : "Restore relocation");
    accept_->setEnabled(editable && row && (row->possible_pointer || row->reference.state == ReferenceState::Rejected));
    reject_->setEnabled(editable && row && !row->possible_pointer && row->reference.state == ReferenceState::Accepted);
    accept_all_->setEnabled(editable && model_->rowCount() > 0);
}

void CandidateBrowser::decide(ReferenceState state, bool everything)
{
    if (pending_issue_ || session_.busy() || generation_ != session_.info().generation) return;
    if (everything) {
        std::vector<StableId> ids;
        for (int i = 0; i < model_->rowCount(); ++i)
            if (const auto* row = model_->entry(i)) ids.push_back(row->reference.id);
        if (!ids.empty()) session_.decide_references(std::move(ids), state);
        return;
    }
    if (const auto* row = model_->entry(view_->currentIndex().row()))
        session_.decide_references({row->reference.id}, state);
}

} // namespace diffzilla::gui
