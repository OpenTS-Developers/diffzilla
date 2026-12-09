#include "object_treemap.hpp"
#include "theme.hpp"
#include "diffzilla/diff.hpp"
#include <QHelpEvent>
#include <QPainter>
#include <QToolTip>
#include <algorithm>
#include <array>
#include <cmath>

namespace diffzilla::gui
{
std::vector<TreemapTile> squarify(std::span<const double> sizes, QRectF bounds)
{
    std::vector<TreemapTile> tiles;
    if (bounds.isEmpty())
        return tiles;
    tiles.reserve(sizes.size());
    for (std::size_t i = 0; i < sizes.size(); ++i)
        if (sizes[i] > 0 && std::isfinite(sizes[i]))
            tiles.push_back({i, {}});
    std::ranges::stable_sort(tiles, [&](const auto &a, const auto &b) { return sizes[a.index] > sizes[b.index]; });
    if (tiles.empty())
        return tiles;
    const double largest = sizes[tiles.front().index];
    const auto weight = [&](std::size_t i) { return sizes[tiles[i].index] / largest; };
    std::vector<double> suffix(tiles.size() + 1);
    for (auto i = tiles.size(); i > 0; --i)
        suffix[i - 1] = suffix[i] + weight(i - 1);
    for (std::size_t first = 0; first < tiles.size();)
    {
        const bool vertical = bounds.width() >= bounds.height();
        const double short_side = vertical ? bounds.height() : bounds.width();
        const double long_side = vertical ? bounds.width() : bounds.height();
        const double remaining = suffix[first];
        if (short_side <= 0 || remaining == 0)
            break;
        const double scale = long_side / remaining;
        const auto worst = [&](double sum, double smallest)
        {
            const double thickness = sum * scale;
            return std::max(thickness * sum / (smallest * short_side),
                            weight(first) * short_side / (sum * thickness));
        };
        auto end = first + 1;
        double sum = weight(first);
        double ratio = worst(sum, sum);
        for (; end < tiles.size(); ++end)
        {
            const auto next = weight(end);
            const auto candidate = worst(sum + next, next);
            if (candidate > ratio)
                break;
            ratio = candidate;
            sum += next;
        }
        const double thickness = end == tiles.size() ? long_side : std::min(long_side, long_side * sum / remaining);
        double at = vertical ? bounds.top() : bounds.left();
        const double limit = vertical ? bounds.bottom() : bounds.right();
        for (auto i = first; i < end; ++i)
        {
            const double next = i + 1 == end ? limit : std::min(limit, at + short_side * weight(i) / sum);
            tiles[i].bounds = vertical ? QRectF(bounds.left(), at, thickness, next - at)
                                       : QRectF(at, bounds.top(), next - at, thickness);
            at = next;
        }
        if (vertical)
            bounds.setLeft(bounds.left() + thickness);
        else
            bounds.setTop(bounds.top() + thickness);
        first = end;
    }
    return tiles;
}

ObjectTreemap::ObjectTreemap(QWidget *parent) : QWidget(parent)
{
    setObjectName("workspaceObjectTreemap");
    setAccessibleName("Objects treemap");
    setFocusPolicy(Qt::StrongFocus);
    setMinimumHeight(ui::tall_text_height);
    setAccessibleDescription("Use the arrow keys to choose an object. Press Enter to open it.");
}
void ObjectTreemap::set_objects(std::vector<TreemapObject> objects)
{
    const auto path = selected_ < objects_.size() ? objects_[selected_].path : QString{};
    const auto member = selected_ < objects_.size() ? objects_[selected_].member : QString{};
    const bool same_layout = std::ranges::equal(objects_, objects, [](const auto &first, const auto &second) {
        return first.bytes == second.bytes && first.path == second.path && first.member == second.member;
    });
    objects_ = std::move(objects);
    if (same_layout) {
        select(selected_);
        return;
    }
    const auto found = std::ranges::find_if(objects_, [&](const auto &object) {
        return object.path == path && object.member == member;
    });
    layout_tiles();
    select(found == objects_.end() ? objects_.size()
                                   : static_cast<std::size_t>(found - objects_.begin()));
}
void ObjectTreemap::set_module_names(const QHash<QString, QString> &modules)
{
    for (auto &object : objects_)
        object.module = modules.value(object.module_id, object.module);
    select(selected_);
}
void ObjectTreemap::set_changed_paths(QSet<QString> paths)
{
    if (paths == changed_paths_)
        return;
    changed_paths_ = std::move(paths);
    select(selected_);
}
void ObjectTreemap::set_scores_out_of_date(bool out_of_date)
{
    if (scores_out_of_date_ == out_of_date)
        return;
    scores_out_of_date_ = out_of_date;
    select(selected_);
}
void ObjectTreemap::layout_tiles()
{
    std::vector<double> sizes;
    sizes.reserve(objects_.size());
    for (const auto &object : objects_)
        sizes.push_back(static_cast<double>(object.bytes));
    tiles_ = squarify(sizes, QRectF(rect()));
    by_object_.assign(objects_.size(), {});
    for (const auto &tile : tiles_)
        by_object_[tile.index] = tile.bounds;
}
void ObjectTreemap::resizeEvent(QResizeEvent *)
{
    layout_tiles();
}
void ObjectTreemap::paintEvent(QPaintEvent *)
{
    QPainter paint(this);
    const auto &colors = ui::colors();
    paint.fillRect(rect(), QColor(colors.border));
    const QColor low = colors.score_ramp_low, high = colors.score_ramp_high;
    std::array<QColor, 101> ramp;
    for (int n = 0; n <= 100; ++n)
    {
        const auto mix = [n](int a, int b) { return static_cast<std::uint8_t>(a + (b - a) * n / 100); };
        ramp[n] = ui::Rgb{mix(low.red(), high.red()), mix(low.green(), high.green()), mix(low.blue(), high.blue()),
                          colors.score_ramp_low.a};
    }
    const auto metrics = paint.fontMetrics();
    for (const auto &tile : tiles_)
    {
        const auto left = qRound(tile.bounds.left()), top = qRound(tile.bounds.top());
        auto bounds = QRect(left, top, qRound(tile.bounds.right()) - left, qRound(tile.bounds.bottom()) - top);
        if (bounds.width() > ui::border_width)
            bounds.adjust(0, 0, -ui::border_width, 0);
        if (bounds.height() > ui::border_width)
            bounds.adjust(0, 0, 0, -ui::border_width);
        if (bounds.isEmpty())
            continue;
        const auto &object = objects_[tile.index];
        const QColor color = ((scores_out_of_date_ && object.score) || object.out_of_date || changed_paths_.contains(object.path)) ? QColor(colors.score_stale)
                           : !object.score ? QColor(colors.control)
                           : object.exact ? QColor(colors.score_full)
                           : ramp[std::clamp(qRound(*object.score), 0, 100)];
        paint.fillRect(bounds, color);
        if (bounds.height() < metrics.height() + ui::spacing_compact || bounds.width() < ui::short_field_width)
            continue;
        const auto words = bounds.marginsRemoved(ui::bar_margins);
        const auto label = object.module.isEmpty() ? object.label : object.label + " \u00b7 " + object.module;
        paint.setPen(ui::contrast(QColor(colors.window), color) >= ui::contrast(QColor(colors.text), color)
                         ? QColor(colors.window) : QColor(colors.text));
        paint.drawText(words, Qt::AlignCenter, metrics.elidedText(label, Qt::ElideRight, words.width()));
    }
    if (selected_ < by_object_.size() && !by_object_[selected_].isEmpty())
    {
        paint.setPen(QPen(QColor(colors.text), ui::border_width * 2));
        paint.drawRect(by_object_[selected_].adjusted(ui::border_width, ui::border_width,
                                                    -ui::border_width * 2, -ui::border_width * 2));
        paint.setPen(QColor(colors.window));
        paint.drawRect(by_object_[selected_].adjusted(ui::border_width * 2, ui::border_width * 2,
                                                    -ui::border_width * 3, -ui::border_width * 3));
    }
}
QString ObjectTreemap::description(std::size_t index) const
{
    const auto &object = objects_[index];
    const auto percent = [](double value) { return QString::fromStdString(diff::format_percent(std::clamp(value, 0.0, 100.0))) + '%'; };
    // An object with data and no scored code is not one without a score: its data has one.
    const auto unscored = object.defined_no_score ? QString("Defined, no score")
                        : object.no_pair ? QString("No pair")
                        : object.data_score ? QString("No code score · Data %1").arg(percent(*object.data_score))
                                            : QString("No code score");
    const auto score = ((scores_out_of_date_ && object.score) || object.out_of_date || changed_paths_.contains(object.path))
                           ? (object.score ? QString("Out of date. Previous Code fuzzy %1").arg(percent(*object.score))
                                           : QString("Out of date"))
                       : object.score ? QString("Code fuzzy %1").arg(percent(*object.score))
                                      : unscored;
    return (object.module.isEmpty() ? object.label : object.label + " \u00b7 " + object.module) +
           QString(" · %1 · %2 bytes").arg(score).arg(object.bytes);
}
std::optional<std::size_t> ObjectTreemap::hit(QPointF point) const
{
    for (const auto &tile : tiles_)
        if (tile.bounds.contains(point))
            return tile.index;
    return {};
}
void ObjectTreemap::select(std::size_t index)
{
    selected_ = index;
    const auto selected = index < objects_.size() ? description(index) : QString{};
    const auto first = selected.isEmpty() && !tiles_.empty()
        ? QString(" First object: ") + description(tiles_.front().index) : QString{};
    setAccessibleDescription("Use the arrow keys to choose an object. Press Enter to open it. " + selected + first);
    if (selection_changed)
        selection_changed(selected);
    update();
}
void ObjectTreemap::activate()
{
    if (selected_ >= by_object_.size() && !tiles_.empty())
        select(tiles_.front().index);
    if (open_object && selected_ < by_object_.size() && !by_object_[selected_].isEmpty())
        open_object(objects_[selected_].path, objects_[selected_].member);
}
void ObjectTreemap::move_selection(QPointF direction)
{
    if (tiles_.empty())
        return;
    const auto start = selected_ < by_object_.size() ? selected_ : tiles_.front().index;
    const auto center = by_object_[start].center();
    auto best = std::numeric_limits<qreal>::infinity();
    std::size_t next = start;
    for (const auto &tile : tiles_)
    {
        if (tile.bounds.isEmpty())
            continue;
        const auto delta = tile.bounds.center() - center;
        if (QPointF::dotProduct(delta, direction) <= 0)
            continue;
        const auto distance = QPointF::dotProduct(delta, delta);
        if (distance < best)
        {
            best = distance;
            next = tile.index;
        }
    }
    select(next);
}
void ObjectTreemap::keyPressEvent(QKeyEvent *event)
{
    if (objects_.empty())
        return QWidget::keyPressEvent(event);
    switch (event->key())
    {
        case Qt::Key_Up: move_selection({0, -1}); break;
        case Qt::Key_Left: move_selection({-1, 0}); break;
        case Qt::Key_Down: move_selection({0, 1}); break;
        case Qt::Key_Right: move_selection({1, 0}); break;
        case Qt::Key_Home: select(0); break;
        case Qt::Key_End: select(objects_.size() - 1); break;
        case Qt::Key_Space:
        case Qt::Key_Return:
        case Qt::Key_Enter: activate(); break;
        default: QWidget::keyPressEvent(event); return;
    }
    event->accept();
}
void ObjectTreemap::mouseReleaseEvent(QMouseEvent *event)
{
    if (event->button() == Qt::LeftButton)
        if (const auto index = hit(event->position()))
        {
            select(*index);
            activate();
            return;
        }
    QWidget::mouseReleaseEvent(event);
}
bool ObjectTreemap::event(QEvent *event)
{
    if (event->type() == QEvent::ToolTip)
    {
        auto *help = static_cast<QHelpEvent *>(event);
        if (const auto index = hit(help->pos()))
        {
            QToolTip::showText(help->globalPos(), (description(*index) + ". Click to open.").toHtmlEscaped(), this);
            return true;
        }
    }
    return QWidget::event(event);
}
}
