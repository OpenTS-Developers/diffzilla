#include "listing_scroll.hpp"

#include <QApplication>
#include <QEvent>
#include <QKeyEvent>
#include <QScrollBar>
#include <QSignalBlocker>
#include <QTableView>
#include <QTimer>
#include <QWheelEvent>

#include <algorithm>
#include <limits>

namespace diffzilla::gui {

ListingScroll::ListingScroll(Session& session, ListingModel& model, QTableView& view, QObject* parent)
    : QObject(parent), session_(session), model_(model), view_(view)
{
    view_.setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
    view_.installEventFilter(this); view_.viewport()->installEventFilter(this);
    connect(&session_, &Session::chunkChanged, this, &ListingScroll::receive_chunk);
    connect(view_.verticalScrollBar(), &QScrollBar::valueChanged, this, [this](int value) {
        const bool before = value < last_scroll_; last_scroll_ = value;
        if (merging_ || seeking_) return;
        emit stateChanged(); schedule_prefetch(before);
    });
}

void ListingScroll::begin_seek()
{
    ++seek_serial_; seeking_ = true; fetching_ = false; queued_key_ = 0;
    blocked_before_.reset(); blocked_after_.reset(); problem_.clear(); session_.cancel_chunks();
}

void ListingScroll::set_page(const ViewPage& page, std::uint32_t base, const QString& module)
{
    ++seek_serial_; fetching_ = false; queued_key_ = 0; problem_.clear();
    blocked_before_.reset(); blocked_after_.reset();
    merging_ = true; seeking_ = page.pending;
    model_.set_page(page, base, module);
    update_listing_row_geometry(&view_);
    if (const auto row = model_.row_for_address(page.requested); row >= 0) {
        const auto index = model_.index(row, 0);
        view_.setCurrentIndex(index); view_.scrollTo(index, QAbstractItemView::PositionAtTop);
    }
    last_scroll_ = view_.verticalScrollBar()->value(); merging_ = false;
    emit stateChanged();
    // A page can end early at an undecoded contribution, and nothing else asks for more until a scroll.
    if (!page.pending) schedule_prefetch(false);
}

QString ListingScroll::status() const
{
    if (!problem_.isEmpty()) return problem_;
    if (seeking_) return QStringLiteral("Decoding the requested address…");
    if (fetching_) return before_ ? QStringLiteral("Loading earlier addresses…") : QStringLiteral("Loading later addresses…");
    return {};
}

void ListingScroll::schedule_prefetch(bool before)
{
    const auto serial = seek_serial_;
    QTimer::singleShot(0, this, [this, before, serial] {
        if (serial == seek_serial_) prefetch(before);
    });
}

void ListingScroll::prefetch(bool before, bool force)
{
    if (seeking_ || fetching_ || merging_ || session_.busy() || !session_.info().loaded || !model_.rowCount()) return;
    const int top = std::max(0, view_.rowAt(0));
    const int bottom = view_.rowAt(std::max(0, view_.viewport()->height() - 1));
    const int last = bottom < 0 ? model_.rowCount() - 1 : bottom;
    if (!force && (before ? top > 48 : last < model_.rowCount() - 49)) return;
    std::optional<Rva> edge;
    if (before) {
        edge = model_.first_address();
        if (!edge || edge->value == 0 || edge == blocked_before_) return;
    } else {
        const auto end = model_.end_address();
        if (!end || *end >= session_.info().image_size || *end > std::numeric_limits<std::uint32_t>::max()) return;
        edge = Rva{static_cast<std::uint32_t>(*end)};
        if (edge == blocked_after_) return;
    }
    edge_ = *edge; before_ = before; fetching_ = true; problem_.clear();
    session_.request_chunk(edge_, before_); emit stateChanged();
}

void ListingScroll::receive_chunk()
{
    const auto& chunk = session_.chunk();
    if (chunk.request_id == 0) { fetching_ = false; queued_key_ = 0; emit stateChanged(); return; }
    if (!fetching_ || chunk.edge != edge_ || chunk.before != before_ || chunk.generation != session_.info().generation) return;
    if (chunk.page.pending) { emit stateChanged(); return; }
    fetching_ = false;
    auto block_edge = [this] { (before_ ? blocked_before_ : blocked_after_) = edge_; };
    if (!chunk.problem.isEmpty() || chunk.page.rows.empty()) {
        problem_ = chunk.problem; block_edge(); queued_key_ = 0; emit stateChanged(); return;
    }
    const int first_visible = std::max(0, view_.rowAt(0));
    int last_visible = view_.rowAt(std::max(0, view_.viewport()->height() - 1));
    if (last_visible < 0) last_visible = model_.rowCount() - 1;
    const QPersistentModelIndex top(model_.index(first_visible, 0));
    const QPersistentModelIndex current(view_.currentIndex());
    const bool had_current = current.isValid();
    const int body_offset = view_.visualRect(top).top() + listing_heading_height(top, view_.fontMetrics());
    std::vector<Rva> preserve;
    if (const auto* row = model_.row(first_visible)) preserve.push_back(row->start);
    if (const auto* row = model_.row(last_visible)) preserve.push_back(row->start);
    merging_ = true;
    {
        const QSignalBlocker selection(view_.selectionModel());
        const auto result = before_ ? model_.prepend_page(chunk.page, preserve) : model_.append_page(chunk.page, preserve);
        if (!result.accepted) { problem_ = result.problem; queued_key_ = 0; }
        else if (top.isValid()) {
            update_listing_row_geometry(&view_);
            view_.doItemsLayout();
            view_.scrollTo(top, QAbstractItemView::PositionAtTop);
            const int top_offset = body_offset - listing_heading_height(top, view_.fontMetrics());
            view_.verticalScrollBar()->setValue(view_.verticalScrollBar()->value() - top_offset);
            if (!before_) schedule_prefetch(false);
        }
        if (had_current && !current.isValid()) view_.selectionModel()->setCurrentIndex({}, QItemSelectionModel::NoUpdate);
        last_scroll_ = view_.verticalScrollBar()->value();
    }
    merging_ = false;
    if (queued_key_) {
        const int key = queued_key_; const auto modifiers = queued_modifiers_; const auto serial = seek_serial_;
        queued_key_ = 0;
        QTimer::singleShot(0, this, [this, key, modifiers, serial] {
            if (serial != seek_serial_) return;
            QKeyEvent event(QEvent::KeyPress, key, modifiers); QApplication::sendEvent(&view_, &event);
        });
    }
    emit stateChanged();
}

bool ListingScroll::eventFilter(QObject* object, QEvent* event)
{
    if (event->type() == QEvent::Wheel) {
        const auto* wheel = static_cast<QWheelEvent*>(event);
        const int delta = wheel->pixelDelta().isNull() ? wheel->angleDelta().y() : wheel->pixelDelta().y();
        if (delta) schedule_prefetch(delta > 0);
    } else if (object == &view_ && event->type() == QEvent::KeyPress) {
        const auto* key = static_cast<QKeyEvent*>(event);
        const bool up = key->key() == Qt::Key_Up || key->key() == Qt::Key_PageUp;
        const bool down = key->key() == Qt::Key_Down || key->key() == Qt::Key_PageDown;
        if (up || down) {
            const int current = view_.currentIndex().row();
            const bool edge = up ? current == 0 : current == model_.rowCount() - 1;
            if (edge && !seeking_ && !merging_) {
                view_.scrollTo(view_.currentIndex(), QAbstractItemView::EnsureVisible);
                queued_key_ = key->key(); queued_modifiers_ = key->modifiers(); prefetch(up, true);
                if (fetching_) return true;
                queued_key_ = 0;
            } else schedule_prefetch(up);
        }
    }
    return QObject::eventFilter(object, event);
}

} // namespace diffzilla::gui
