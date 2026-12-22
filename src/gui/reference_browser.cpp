#include "reference_browser.hpp"
#include "theme.hpp"
#include "combo_box.hpp"
#include "diff_chrome.hpp"

#include <QApplication>
#include <QHeaderView>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QScreen>
#include <QPushButton>
#include <QScrollBar>
#include <QSignalBlocker>
#include <QStandardItemModel>
#include <QTableView>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <limits>

namespace diffzilla::gui {
namespace {
constexpr std::size_t page_size = 256, cache_pages = 8;
QString state_name(ReferenceState state)
{
    return state == ReferenceState::Accepted ? QStringLiteral("Relocation")
        : state == ReferenceState::Rejected ? QStringLiteral("Struck out") : QStringLiteral("Undecided (older project)");
}
QString match_name(ReferenceMatch match)
{
    switch (match) {
    case ReferenceMatch::Bound: return QStringLiteral("Pointing here");
    case ReferenceMatch::Resolved: return QStringLiteral("Resolved destination");
    case ReferenceMatch::Owned: return QStringLiteral("Declared owner");
    case ReferenceMatch::Touching: return QStringLiteral("Fields intersecting range");
    }
    return {};
}
}

int ReferenceTableModel::rowCount(const QModelIndex& parent) const { return parent.isValid() ? 0 : total_; }
int ReferenceTableModel::columnCount(const QModelIndex& parent) const { return parent.isValid() ? 0 : 7; }
const ReferenceRow* ReferenceTableModel::entry(int row) const
{
    if (row < 0 || row >= total_ || request_ == 0) return nullptr;
    const auto position = static_cast<std::size_t>(row);
    auto page = pages_.upper_bound(position);
    if (page == pages_.begin()) return nullptr;
    --page;
    const auto offset = position - page->first;
    return offset < page->second.size() ? &page->second[offset] : nullptr;
}
QVariant ReferenceTableModel::data(const QModelIndex& index, int role) const
{
    if (!index.isValid() || index.row() < 0 || index.row() >= total_ || index.column() < 0 || index.column() >= 7) return {};
    const auto* row = entry(index.row());
    if (!row) return role == Qt::DisplayRole && index.column() == 0 ? QVariant(QStringLiteral("Loading…")) : QVariant{};
    const auto& ref = row->reference;
    if (role == Qt::UserRole) return text(ref.id);
    if (role == Qt::ToolTipRole) {
        QStringList details{QStringLiteral("Relocation ID: ") + text(ref.id),
            QStringLiteral("Source: ") + row->raw_source_name,
            QStringLiteral("Target: ") + row->raw_target_name,
            QStringLiteral("Target ID: ") + text(ref.target_id),
            QStringLiteral("Addend: ") + signed_offset(ref.addend),
            ref.kind == RelocationKind::Dir32 ? QStringLiteral("Encoding: DIR32") : QStringLiteral("Encoding: REL32"),
            QStringLiteral("State: ") + state_name(ref.state)};
        if (!row->alias_name.isEmpty()) details.push_back(QStringLiteral("Library alias: ") + row->alias_name);
        if (row->absolute_anchor) details.push_back("Fixed target: " + address_text(*row->absolute_anchor));
        if (row->anchor) details.push_back(QStringLiteral("Anchor: ") + address_text(std::uint64_t{base_} + row->anchor->value));
        if (row->intended) details.push_back(QStringLiteral("Destination: ") + address_text(std::uint64_t{base_} + row->intended->value));
        if (row->target_overflow) details.push_back(QStringLiteral("Destination arithmetic overflows the image address space"));
        if (row->target_outside_image) details.push_back(QStringLiteral("Destination is outside the image"));
        if (!row->problem.isEmpty()) details.push_back(row->problem);
        if (!ref.provenance.empty()) details.push_back(QStringLiteral("Source: ") + text(ref.provenance));
        return details.join(u'\n');
    }
    if (role != Qt::DisplayRole) return {};
    switch (index.column()) {
    case 0: return address_text(std::uint64_t{base_} + ref.source.value);
    case 1: return (row->source_ownership_problem ? QStringLiteral("Ownership issue: ") : QString{})
        + (raw_ && !row->raw_source_name.isEmpty() ? row->raw_source_name : row->source_name)
        + (row->source_offset ? signed_offset(*row->source_offset) : QString{});
    case 2: return row->module;
    case 3: return ref.kind == RelocationKind::Dir32 ? QStringLiteral("DIR32") : QStringLiteral("REL32");
    case 4: {
        auto name = raw_ && !row->raw_target_name.isEmpty() ? row->raw_target_name : row->target_name;
        if (name.isEmpty()) name = ref.target_id.empty() ? QStringLiteral("(no name)") : text(ref.target_id);
        return name + (ref.addend ? signed_offset(ref.addend) : QString{});
    }
    case 5: if (row->absolute_intended) return "Fixed " + address_text(*row->absolute_intended);
        return row->target_overflow ? QStringLiteral("Overflow")
        : row->intended ? address_text(std::uint64_t{base_} + row->intended->value)
            + (row->target_outside_image ? QStringLiteral(" (outside image)") : QString{}) : QStringLiteral("Unknown");
    case 6: return row->possible_pointer ? QStringLiteral("Possible pointer") : state_name(ref.state);
    default: return {};
    }
}
QVariant ReferenceTableModel::headerData(int section, Qt::Orientation orientation, int role) const
{
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole) return {};
    return QStringList{"Source address", "Source", "Module", "Encoding", "Relocation target", "Destination", "State"}.value(section);
}
Qt::ItemFlags ReferenceTableModel::flags(const QModelIndex& index) const
{
    return index.isValid() && entry(index.row()) ? Qt::ItemIsEnabled | Qt::ItemIsSelectable : Qt::NoItemFlags;
}
void ReferenceTableModel::clear(std::uint64_t request, std::uint64_t generation, std::uint32_t base)
{
    beginResetModel(); pages_.clear(); order_.clear(); total_ = 0; request_ = request; generation_ = generation; base_ = base; endResetModel();
}
bool ReferenceTableModel::install(const ReferenceQueryPage& page)
{
    if (page.pending || page.request_id != request_ || page.generation != generation_
        || page.total > static_cast<std::size_t>(std::numeric_limits<int>::max()) || page.rows.size() > page_size
        || page.offset > page.total || page.rows.size() > page.total - page.offset
        || (total_ != 0 && static_cast<std::size_t>(total_) != page.total)) return false;
    auto records = page.rows;
    if (total_ == 0 && page.total != 0) {
        beginInsertRows({}, 0, static_cast<int>(page.total) - 1); total_ = static_cast<int>(page.total); endInsertRows();
    }
    const auto offset = page.offset;
    pages_[offset] = std::move(records);
    std::erase(order_, offset); order_.push_back(offset);
    while (order_.size() > cache_pages) {
        const auto removed = order_.front(); order_.pop_front();
        const auto count = pages_.at(removed).size(); pages_.erase(removed);
        if (count) emit dataChanged(index(static_cast<int>(removed), 0), index(static_cast<int>(removed + count - 1), 6));
    }
    if (!page.rows.empty()) emit dataChanged(index(static_cast<int>(offset), 0), index(static_cast<int>(offset + page.rows.size() - 1), 6));
    return true;
}
void ReferenceTableModel::set_raw_names(bool raw)
{
    if (raw_ == raw) return;
    raw_ = raw;
    if (total_) emit dataChanged(index(0, 0), index(total_ - 1, 6), {Qt::DisplayRole});
}
std::size_t ReferenceTableModel::cached_rows() const noexcept
{
    std::size_t count = 0;
    for (const auto& [offset, rows] : pages_) { (void)offset; count += rows.size(); }
    return count;
}
bool ReferenceTableModel::has_page(std::size_t offset) const { return pages_.contains(offset); }

ReferenceBrowser::ReferenceBrowser(Session& session, QWidget* parent) : QWidget(parent), session_(session)
{
    setObjectName("referenceBrowser");
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(ui::compact_margins);
    summary_ = new QLabel("Choose a symbol, allocation or address and press X to list its relocations.", this);
    summary_->setObjectName("referenceQuerySummary"); summary_->setWordWrap(true); summary_->setTextFormat(Qt::PlainText);
    auto* heading = new QHBoxLayout; heading->addWidget(summary_, 1);
    return_ = new QPushButton("Back to address", this); return_->setObjectName("referenceReturn"); return_->setEnabled(false); heading->addWidget(return_); layout->addLayout(heading);
    return_->setToolTip("Opens the address used to find these relocations.");
    connect(return_, &QPushButton::clicked, this, [this] {
        if (!session_.busy() && query_ready_ && query_ && subject_address_ && generation_ == session_.info().generation
            && subject_address_->value < session_.info().image_size) emit subjectActivated(query_->subject, *subject_address_);
    });
    auto* filters = new QHBoxLayout;
    direction_ = new ComboBox(this); direction_->setObjectName("referenceDirection"); direction_->addItems({"Incoming", "Outgoing"}); filters->addWidget(direction_);
    direction_->setToolTip("Incoming lists relocations that point here. Outgoing lists relocations from these bytes.");
    relation_ = new ComboBox(this); relation_->setObjectName("referenceRelation"); filters->addWidget(relation_);
    search_ = new QLineEdit(this); search_->setObjectName("referenceSearch"); search_->setPlaceholderText("Filter by name or module"); filters->addWidget(search_, 1);
    state_ = new ComboBox(this); state_->setObjectName("referenceState");
    state_->addItem("All states", -1); state_->addItem("Relocations", static_cast<int>(ReferenceState::Accepted));
    state_->addItem("Undecided (older projects)", static_cast<int>(ReferenceState::Unresolved)); state_->addItem("Struck out", static_cast<int>(ReferenceState::Rejected)); filters->addWidget(state_);
    layout->addLayout(filters);
    view_ = new QTableView(this); view_->setObjectName("referenceResults");
    view_->setEditTriggers(QAbstractItemView::NoEditTriggers); configure_result_table(*view_);
    model_ = new ReferenceTableModel(view_); model_->setObjectName("referenceResultsModel"); view_->setModel(model_);
    const int widths[]{112, 220, 125, 78, 250, 125, 95};
    for (int i = 0; i < 7; ++i) view_->setColumnWidth(i, widths[i]);
    view_->hideColumn(3);
    layout->addWidget(view_);
    search_timer_ = new QTimer(this); search_timer_->setSingleShot(true); search_timer_->setInterval(120);
    connect(search_timer_, &QTimer::timeout, this, &ReferenceBrowser::issue);
    connect(search_, &QLineEdit::textChanged, this, [this] {
        if (!query_) return;
        query_->search = search_->text(); invalidate(); search_timer_->start();
    });
    connect(state_, &QComboBox::currentIndexChanged, this, [this] { if (query_) issue(); });
    connect(direction_, &QComboBox::currentIndexChanged, this, [this] {
        if (!query_) return;
        query_->match = direction_->currentIndex() == 1 ? ReferenceMatch::Owned
            : query_->subject.kind == ReferenceSubjectKind::Address ? ReferenceMatch::Resolved : ReferenceMatch::Bound;
        refresh_modes(); issue();
    });
    connect(relation_, &QComboBox::currentIndexChanged, this, [this] {
        if (!query_ || relation_->currentIndex() < 0) return;
        query_->match = static_cast<ReferenceMatch>(relation_->currentData().toInt()); issue();
    });
    connect(view_->selectionModel(), &QItemSelectionModel::currentRowChanged, this, [this](const QModelIndex& index) {
        if (installing_) return;
        if (!session_.busy()) if (const auto* row = model_->entry(index.row())) {
            selected_ = row->reference.id; emit referenceSelected(selected_);
        }
    });
    connect(view_, &QTableView::doubleClicked, this, [this] { activate_current(); });
    connect(view_, &QTableView::activated, this, [this] { if (QApplication::mouseButtons() == Qt::NoButton) activate_current(); });
    connect(view_->verticalScrollBar(), &QScrollBar::valueChanged, this, [this] { QTimer::singleShot(0, this, &ReferenceBrowser::request_visible); });
    connect(view_->verticalScrollBar(), &QScrollBar::rangeChanged, this, [this] { QTimer::singleShot(0, this, &ReferenceBrowser::request_visible); });
    view_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(view_, &QTableView::customContextMenuRequested, this, [this](const QPoint& point) {
        const auto index = view_->indexAt(point);
        if (!index.isValid() || !model_->entry(index.row()))
            return;
        view_->setCurrentIndex(index);
        const auto row = *model_->entry(index.row());
        const auto request = request_, generation = generation_;
        QMenu menu(this); auto* source = menu.addAction("Go to the relocation"); auto* target = menu.addAction("Go to where it points");
        target->setEnabled(row.intended.has_value() && !row.target_outside_image && !row.target_overflow);
        const auto area = view_->screen()->availableGeometry();
        const auto hint = menu.sizeHint();
        auto where = view_->viewport()->mapToGlobal(point);
        where.setX(std::clamp(where.x(), area.left(), std::max(area.left(), area.right() - hint.width())));
        where.setY(std::clamp(where.y(), area.top(), std::max(area.top(), area.bottom() - hint.height())));
        const auto* action = menu.exec(where);
        if (session_.busy() || request != request_ || generation != generation_) return;
        if (action == source && current_reference() && current_reference()->reference.id == row.reference.id) activate_current();
        else if (action == target && row.intended && current_reference() && current_reference()->reference.id == row.reference.id) emit addressActivated(*row.intended);
    });
    connect(&session_, &Session::busyChanged, this, [this](bool busy) {
        search_->setEnabled(!busy); state_->setEnabled(!busy); view_->setEnabled(!busy); refresh_modes();
        if (busy) { pending_issue_ = pending_issue_ || (query_ && !query_ready_); }
        else QTimer::singleShot(0, this, [this] {
            if (session_.busy()) return;
            if (pending_issue_) issue(); else request_visible();
        });
    });
    connect(&session_, &Session::referencePageChanged, this, &ReferenceBrowser::receive);
    connect(&session_, &Session::infoChanged, this, [this] {
        const auto& info = session_.info();
        if (info.root != project_root_) {
            project_root_ = info.root; generation_ = info.generation; query_.reset(); selected_.clear(); subject_address_.reset(); pending_issue_ = false;
            model_->clear(0, generation_, info.image_base); request_ = 0; requested_.clear(); failed_.clear(); refresh_modes();
            summary_->setText("Choose a symbol, allocation or address and press X to list its relocations.");
        } else if (generation_ != info.generation) {
            generation_ = info.generation; if (query_) issue();
        }
    });
    refresh_modes();
}
void ReferenceBrowser::pin_query(ReferenceSubject subject, ReferenceMatch match)
{
    if (subject.kind == ReferenceSubjectKind::Address) match = ReferenceMatch::Resolved;
    else if (subject.kind == ReferenceSubjectKind::Symbol && match == ReferenceMatch::Touching) match = ReferenceMatch::Owned;
    { const QSignalBlocker search(search_), state(state_); search_->clear(); state_->setCurrentIndex(0); }
    search_timer_->stop();
    query_ = ReferenceQueryRequest{std::move(subject), match, {}, {}};
    selected_.clear(); subject_address_.reset(); subject_name_.clear(); raw_subject_name_.clear(); query_ready_ = false;
    project_root_ = session_.info().root; generation_ = session_.info().generation;
    refresh_modes(); issue();
}
void ReferenceBrowser::refresh_modes()
{
    const QSignalBlocker direction(direction_), relation(relation_);
    return_->setEnabled(!session_.busy() && query_ready_ && query_ && subject_address_
        && generation_ == session_.info().generation && subject_address_->value < session_.info().image_size);
    direction_->setEnabled(!session_.busy() && query_ && query_->subject.kind != ReferenceSubjectKind::Address);
    relation_->clear();
    // Until a query is pinned there is no relation to choose.
    relation_->setVisible(query_.has_value());
    if (!query_) { relation_->setEnabled(false); return; }
    const bool outgoing = query_->match == ReferenceMatch::Owned || query_->match == ReferenceMatch::Touching;
    direction_->setCurrentIndex(outgoing ? 1 : 0);
    if (outgoing) {
        relation_->addItem("Declared owner", static_cast<int>(ReferenceMatch::Owned));
        if (query_->subject.kind == ReferenceSubjectKind::Contribution) relation_->addItem("Fields intersecting range", static_cast<int>(ReferenceMatch::Touching));
    } else {
        if (query_->subject.kind != ReferenceSubjectKind::Address) relation_->addItem("Pointing here", static_cast<int>(ReferenceMatch::Bound));
        relation_->addItem("Resolved destination", static_cast<int>(ReferenceMatch::Resolved));
        if (query_->subject.kind == ReferenceSubjectKind::Symbol && !subject_address_) {
            auto* items = qobject_cast<QStandardItemModel*>(relation_->model());
            if (items) items->item(relation_->findData(static_cast<int>(ReferenceMatch::Resolved)))->setEnabled(false);
        }
    }
    relation_->setCurrentIndex(relation_->findData(static_cast<int>(query_->match)));
    relation_->setEnabled(!session_.busy() && relation_->count() > 1);
    relation_->setToolTip(outgoing ? "Owned shows relocations from this allocation. Touching includes fields that overlap it."
        : "Bound: saved target identity. Resolved: saved destination address, including aliases and interior offsets.");
}
void ReferenceBrowser::invalidate()
{
    requested_.clear(); failed_.clear(); request_ = 0; query_ready_ = false; return_->setEnabled(false);
    model_->clear(0, session_.info().generation, session_.info().image_base);
    session_.clear_reference_query(); summary_->setText("Updating relocations…");
}
void ReferenceBrowser::issue()
{
    if (!query_ || !session_.info().loaded) return;
    if (session_.busy()) { pending_issue_ = true; invalidate(); return; }
    pending_issue_ = false;
    search_timer_->stop(); query_->search = search_->text();
    const int state = state_->currentData().toInt();
    query_->state = state < 0 ? std::nullopt : std::optional{static_cast<ReferenceState>(state)};
    generation_ = session_.info().generation; requested_.clear(); failed_.clear();
    session_.query_references(*query_, selected_);
}
void ReferenceBrowser::receive()
{
    const auto& page = session_.reference_page();
    if (!page.request_id) {
        request_ = 0; requested_.clear(); failed_.clear(); query_ready_ = false; return_->setEnabled(false);
        model_->clear(0, session_.info().generation, session_.info().image_base); return;
    }
    if (session_.busy() || !query_ || page.generation != session_.info().generation) return;
    if (page.pending) {
        if (request_ != page.request_id) {
            request_ = page.request_id; requested_.clear(); failed_.clear(); restore_selection_ = true; query_ready_ = false; return_->setEnabled(false);
            model_->clear(request_, page.generation, session_.info().image_base);
        }
        summary_->setText("Loading relocations…"); return;
    }
    if (page.request_id != request_) return;
    requested_.erase(page.offset);
    if (!page.problem.isEmpty()) { failed_.insert(page.offset); summary_->setText(page.problem); return; }
    installing_ = true;
    if (!model_->install(page)) {
        installing_ = false; summary_->setText("Reference page does not match the active query."); failed_.insert(page.offset); return;
    }
    subject_name_ = page.subject_name; raw_subject_name_ = page.raw_subject_name; subject_address_ = page.subject_address; query_ready_ = true;
    refresh_modes();
    QString label = raw_ && !raw_subject_name_.isEmpty() ? raw_subject_name_ : subject_name_;
    if (label.isEmpty()) label = query_->subject.id.empty() ? address_text(std::uint64_t{session_.info().image_base} + query_->subject.address.value) : text(query_->subject.id);
    return_->setText(QString("Back to %1").arg(return_->fontMetrics().elidedText(label, Qt::ElideRight, ui::filter_width)));
    summary_->setText(QStringLiteral("%1 · %2 · %3").arg(label, match_name(query_->match),
        page.total == 1 ? QString("1 relocation") : QString("%1 relocations").arg(page.total))
        + (page.selection_missing ? QStringLiteral(" — previously selected reference no longer matches") : QString{}));
    if (restore_selection_ && page.selection_missing) { selected_.clear(); view_->clearSelection(); view_->setCurrentIndex({}); }
    bool restored = false;
    if (restore_selection_ && page.selected_index && *page.selected_index < static_cast<std::size_t>(model_->rowCount())) {
        const auto index = model_->index(static_cast<int>(*page.selected_index), 0);
        if (const auto* row = model_->entry(index.row())) {
            if (selected_.empty() || selected_ == row->reference.id) {
                selected_ = row->reference.id; view_->setCurrentIndex(index); view_->scrollTo(index, QAbstractItemView::PositionAtCenter); restored = true;
            }
        }
    }
    installing_ = false; restore_selection_ = false;
    QTimer::singleShot(0, this, &ReferenceBrowser::request_visible);
}
void ReferenceBrowser::request_visible()
{
    if (session_.busy() || !query_ || request_ == 0 || generation_ != session_.info().generation || model_->rowCount() == 0) return;
    const int first = std::max(0, view_->rowAt(0));
    const int bottom = view_->rowAt(std::max(0, view_->viewport()->height() - 1));
    const int last = bottom < 0 ? std::min(model_->rowCount() - 1, first + 64) : bottom;
    const auto begin = static_cast<std::size_t>(first) / page_size * page_size;
    const auto end = std::min(static_cast<std::size_t>(model_->rowCount() - 1), static_cast<std::size_t>(last) + 32) / page_size * page_size;
    for (auto offset = begin; offset <= end; offset += page_size) {
        if (!model_->has_page(offset) && !failed_.contains(offset) && requested_.insert(offset).second) {
            if (!session_.request_reference_page(offset)) requested_.erase(offset);
        }
    }
}
const ReferenceRow* ReferenceBrowser::current_reference() const
{
    return !session_.busy() && generation_ == session_.info().generation ? model_->entry(view_->currentIndex().row()) : nullptr;
}
void ReferenceBrowser::activate_current()
{
    if (const auto* row = current_reference()) { selected_ = row->reference.id; emit referenceActivated(row->reference.id, row->reference.source); }
}
void ReferenceBrowser::clear_query()
{
    search_timer_->stop(); query_.reset(); selected_.clear(); subject_address_.reset(); subject_name_.clear(); raw_subject_name_.clear();
    pending_issue_ = false; restore_selection_ = false; query_ready_ = false;
    invalidate(); refresh_modes(); summary_->setText("Choose a symbol, allocation or address and press X to list its relocations.");
    return_->setText("Back to address");
}

void ReferenceBrowser::set_raw_names(bool raw)
{
    raw_ = raw; model_->set_raw_names(raw);
    if (query_ && request_ && !subject_name_.isEmpty()) {
        const auto name = raw && !raw_subject_name_.isEmpty() ? raw_subject_name_ : subject_name_;
        return_->setText(QString("Back to %1").arg(return_->fontMetrics().elidedText(name, Qt::ElideRight, ui::filter_width)));
        const auto count = model_->rowCount();
        summary_->setText(QStringLiteral("%1 · %2 · %3").arg(name, match_name(query_->match),
            count == 1 ? QString("1 relocation") : QString("%1 relocations").arg(count)));
    }
}

} // namespace diffzilla::gui
