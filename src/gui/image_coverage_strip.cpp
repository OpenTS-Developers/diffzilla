#include "image_coverage_strip.hpp"
#include "theme.hpp"
#include <QAction>
#include <QHelpEvent>
#include <QKeyEvent>
#include <QJsonObject>
#include <QMouseEvent>
#include <QPainter>
#include <QPointer>
#include <QStyle>
#include <QStyleOptionFocusRect>
#include <QToolTip>
#include <QWheelEvent>
#include <algorithm>
#include <array>
#include <cmath>
#include <numeric>
namespace diffzilla::gui
{
namespace
{
constexpr std::uint64_t address_end = std::uint64_t{1} << 32;
// In order of priority: a pixel holding several ranges shows the last of them.
const std::array<QString, 7> states{"matching", "size unconfirmed", "excluded", "mapped", "unmapped", "incomplete", "differing"};
const std::array<QString, 7> legend_labels{"exact", "size unconfirmed", "masked", "not compared",
    "not in any module", "comparison unfinished", "differs"};
QColor color(unsigned state)
{
    const auto& colors = ui::colors();
    const std::array tokens{colors.coverage_matching, colors.coverage_unconfirmed, colors.coverage_excluded, colors.coverage_mapped,
                            colors.coverage_unmapped, colors.coverage_unresolved, colors.coverage_differing};
    return tokens.at(state);
}
QString address(std::uint64_t n) { return "0x" + QString::number(n, 16).toUpper(); }
// Never rounds up to all or down to none, so the legend cannot overstate a state.
QString share(std::uint64_t bytes, std::uint64_t total)
{
    if (bytes == total)
        return "100%";
    const auto percent = bytes * 100 / total;
    return percent == 0 ? QString("<1%") : QString("%1%").arg(std::min<std::uint64_t>(percent, 99));
}
bool integer(const QJsonValue& v, std::uint64_t& out)
{
    const auto n = v.toDouble(-1);
    if (!v.isDouble() || n < 0 || n > address_end || n != std::floor(n))
        return false;
    out = static_cast<std::uint64_t>(n);
    return true;
}
} // namespace
ImageCoverageStrip::ImageCoverageStrip(QWidget* parent) : QWidget(parent)
{
    setObjectName("imageDiffCoverageStrip");
    setFocusPolicy(Qt::StrongFocus);
    setAccessibleName("Original image coverage strip");
    setAccessibleDescription("Use the arrow keys to select a range and Enter to open it in the "
                             "current mapping. Plus and minus zoom. S zooms to the selected "
                             "range and zero shows all ranges. Gaps outside image sections have no coverage state.");
    setContextMenuPolicy(Qt::ActionsContextMenu);
    for (const auto& name : {QString("Zoom to selected range"), QString("Show all ranges")}) {
        auto* action = new QAction(name, this);
        connect(action, &QAction::triggered, this, [this, name] {
            if (name == "Show all ranges")
                show_all();
            else
                zoom_to_selected();
        });
        addAction(action);
    }
}
QSize ImageCoverageStrip::sizeHint() const { return {640, ui::coverage_strip_height}; }
QSize ImageCoverageStrip::minimumSizeHint() const { return {180, ui::coverage_strip_height}; }
QRect ImageCoverageStrip::strip_rect() const { return {0, 1, std::max(0, width()), std::max(0, height() - 2)}; }
int ImageCoverageStrip::state_index(const QString& name)
{
    const auto state = name == "matched" ? QStringLiteral("matching")
                       : name == "unconfirmed" ? QStringLiteral("size unconfirmed")
                       : name == "unresolved" ? QStringLiteral("incomplete")
                                              : name;
    const auto found = std::ranges::find(states, state);
    return found == states.end() ? -1 : static_cast<int>(found - states.begin());
}
bool ImageCoverageStrip::set_ranges(const QJsonArray& source)
{
    if (source_ == source)
        return true;
    std::vector<Range> ranges;
    bool valid = source.size() <= 200000;
    if (valid)
        ranges.reserve(static_cast<std::size_t>(source.size()));
    for (const auto& item : source) {
        if (!valid)
            break;
        const auto entry = item.toObject();
        const auto state = state_index(entry[QLatin1StringView("state")].toString());
        std::uint64_t start = 0, size = 0;
        valid = integer(entry[QLatin1StringView("rva")], start) && integer(entry[QLatin1StringView("size")], size) && size && start < address_end &&
                size <= address_end - start && state >= 0 && (ranges.empty() || start >= ranges.back().end);
        if (valid)
            ranges.push_back({start, start + size, static_cast<unsigned>(state)});
    }
    const bool same_domain = valid && !ranges.empty() && !ranges_.empty() &&
                             ranges.front().start == ranges_.front().start && ranges.back().end == ranges_.back().end;
    ranges_ = valid ? std::move(ranges) : std::vector<Range>{};
    source_ = valid ? source : QJsonArray{};
    state_bytes_.fill(0);
    for (const auto& range : ranges_)
        state_bytes_.at(range.state) += range.end - range.start;
    emit rangesChanged();
    selected_ = -1;
    if (!same_domain || !view_end_)
        show_all();
    else
        rasterize();
    return valid;
}
void ImageCoverageStrip::show_all()
{
    view_start_ = ranges_.empty() ? 0 : ranges_.front().start;
    view_end_ = ranges_.empty() ? 0 : ranges_.back().end;
    rasterize();
}
void ImageCoverageStrip::set_view(std::uint64_t start, std::uint64_t span)
{
    if (ranges_.empty())
        return;
    const auto first = ranges_.front().start, last = ranges_.back().end;
    span = std::clamp<std::uint64_t>(span, 1, last - first);
    view_start_ = std::clamp(start, first, last - span);
    view_end_ = view_start_ + span;
    rasterize();
}
void ImageCoverageStrip::zoom_to_selected()
{
    if (selected_ >= 0 && selected_ < static_cast<int>(ranges_.size())) {
        const auto& range = ranges_[selected_];
        set_view(range.start, range.end - range.start);
    }
}
void ImageCoverageStrip::zoom(bool in, std::uint64_t anchor)
{
    if (ranges_.empty())
        return;
    const auto span = view_end_ - view_start_;
    const auto next =
        in ? std::max<std::uint64_t>(1, span / 2) : std::min(ranges_.back().end - ranges_.front().start, span * 2);
    anchor = std::clamp(anchor, view_start_, view_end_ - 1);
    const auto before = (anchor - view_start_) * next / span;
    set_view(anchor > before ? anchor - before : 0, next);
}
void ImageCoverageStrip::rasterize()
{
    columns_.clear();
    const auto rect = strip_rect();
    if (rect.width() && !ranges_.empty() && view_end_ > view_start_) {
        // Work is O(ranges + logical pixels), never O(image bytes). The fixed
        // raster cap also bounds pathological widget geometry and high DPI use.
        columns_.resize(std::min(16384, rect.width()));
        const auto count = columns_.size();
        const auto span = view_end_ - view_start_;
        for (std::size_t n = 0; n < ranges_.size(); ++n) {
            const auto& range = ranges_[n];
            if (range.end <= view_start_)
                continue;
            if (range.start >= view_end_)
                break;
            const auto first = (std::max(range.start, view_start_) - view_start_) * count / span;
            const auto last = ((std::min(range.end, view_end_) - view_start_) * count - 1) / span;
            for (auto x = first; x <= last; ++x)
                if (range.state + 1 > columns_[x].priority)
                    columns_[x] = {static_cast<int>(n), range.state + 1};
        }
    }
    update();
}
int ImageCoverageStrip::range_at(QPoint point) const
{
    const auto rect = strip_rect();
    if (!rect.contains(point) || columns_.empty())
        return -1;
    return columns_[std::size_t(point.x() - rect.x()) * columns_.size() / rect.width()].row;
}
void ImageCoverageStrip::set_selected(int row)
{
    selected_ = row >= 0 && row < static_cast<int>(ranges_.size()) ? row : -1;
    if (selected_ >= 0) {
        const auto& range = ranges_[selected_];
        if (range.end <= view_start_ || range.start >= view_end_) {
            const auto span = view_end_ - view_start_;
            set_view(range.start > span / 2 ? range.start - span / 2 : 0, span);
        }
    }
    update();
}
void ImageCoverageStrip::select(int row)
{
    if (row < 0 || row >= static_cast<int>(ranges_.size()))
        return;
    set_selected(row);
    emit rangeSelected(row);
}
void ImageCoverageStrip::activate(int row)
{
    QPointer<ImageCoverageStrip> self(this);
    select(row);
    if (self && navigation_enabled_ && row >= 0 && row < static_cast<int>(ranges_.size()))
        emit rangeActivated(row);
}
void ImageCoverageStrip::paintEvent(QPaintEvent*)
{
    QPainter painter(this);
    const auto rect = strip_rect();
    painter.fillRect(rect, QBrush(ui::colors().coverage_gap.color(), Qt::BDiagPattern));
    for (std::size_t x = 0; x < columns_.size(); ++x)
        if (columns_[x].row >= 0) {
            const auto left = rect.left() + static_cast<int>(x * rect.width() / columns_.size());
            const auto right = rect.left() + static_cast<int>((x + 1) * rect.width() / columns_.size());
            painter.fillRect(QRect(left, rect.top(), right - left, rect.height()),
                             color(ranges_[columns_[x].row].state));
        }
    painter.setPen(ui::colors().border);
    painter.drawRect(rect.adjusted(0, 0, -1, -1));
    if (selected_ >= 0 && view_end_ > view_start_) {
        const auto& selected = ranges_[selected_];
        const auto first = std::max(selected.start, view_start_), last = std::min(selected.end, view_end_);
        if (first < last) {
            const auto span = view_end_ - view_start_;
            const auto x = rect.left() + static_cast<int>((first - view_start_) * rect.width() / span);
            const auto end = rect.left() + static_cast<int>(((last - view_start_) * rect.width() + span - 1) / span);
            painter.setPen(QPen(ui::colors().text.color(), 2));
            painter.drawRect(QRect(x, rect.top(), std::max(2, end - x), rect.height()).adjusted(0, 1, -1, -2));
        }
    }
    if (hasFocus()) {
        QStyleOptionFocusRect option;
        option.initFrom(this);
        option.rect = this->rect().adjusted(1, 1, -2, -2);
        style()->drawPrimitive(QStyle::PE_FrameFocusRect, &option, &painter, this);
    }
}
void ImageCoverageStrip::resizeEvent(QResizeEvent*) { rasterize(); }
ImageCoverageLegend::ImageCoverageLegend(const ImageCoverageStrip& strip, QWidget* parent) : QWidget(parent), strip_(strip)
{
    setObjectName("imageDiffCoverageLegend");
    setMouseTracking(true);
    setToolTip("The percentage shows the share of the original's bytes. The number beside it counts symbols. "
               "Click a state to filter the table, and click it again to clear the filter. "
               "Exact means the compared bytes match and the size is known. Differs means at least one part does not match. "
               "Not compared marks bytes in the mapping without a comparison. Masked bytes do not count in the score. "
               "Not in any module means the mapping assigns no module to those bytes. "
               "Size unconfirmed means the bytes match but the symbol's end is unknown. Comparison unfinished means the comparison stopped early.");
    connect(&strip, &ImageCoverageStrip::rangesChanged, this, qOverload<>(&QWidget::update));
}
QSize ImageCoverageLegend::sizeHint() const { return {0, fontMetrics().height()}; }
QSize ImageCoverageLegend::minimumSizeHint() const { return sizeHint(); }
void ImageCoverageLegend::set_definitions(const std::array<qsizetype, 7>& definitions)
{
    definitions_ = definitions;
    update();
}
void ImageCoverageLegend::set_selected(int state)
{
    selected_ = state;
    update();
}
std::vector<ImageCoverageLegend::Entry> ImageCoverageLegend::entries() const
{
    std::vector<Entry> out;
    const auto& bytes = strip_.state_bytes();
    const auto total = std::accumulate(bytes.begin(), bytes.end(), std::uint64_t{0});
    const QFontMetrics metrics(font());
    const int swatch = metrics.ascent() - ui::spacing_tight;
    int x = 0;
    // What needs work first.
    for (const unsigned state : {6u, 5u, 1u, 0u, 3u, 2u, 4u}) {
        if (!bytes.at(state))
            continue;
        auto label = legend_labels.at(state) + ' ' + share(bytes.at(state), total);
        if (const auto count = definitions_.at(state))
            label += QString(" · %1").arg(count);
        const auto width = swatch + ui::spacing_compact + metrics.horizontalAdvance(label);
        out.push_back({state, label, QRect(x, 0, width, height())});
        x += width + ui::spacing_group;
    }
    return out;
}
QRect ImageCoverageLegend::entry_rect(int state) const
{
    for (const auto& entry : entries())
        if (static_cast<int>(entry.state) == state)
            return entry.rect;
    return {};
}
void ImageCoverageLegend::mousePressEvent(QMouseEvent* event)
{
    for (const auto& entry : entries())
        if (event->button() == Qt::LeftButton && entry.rect.contains(event->position().toPoint())) {
            emit stateClicked(static_cast<int>(entry.state));
            return;
        }
    QWidget::mousePressEvent(event);
}
void ImageCoverageLegend::mouseMoveEvent(QMouseEvent* event)
{
    const auto list = entries();
    const bool over = std::ranges::any_of(list, [&](const Entry& entry) { return entry.rect.contains(event->position().toPoint()); });
    setCursor(over ? Qt::PointingHandCursor : Qt::ArrowCursor);
}
void ImageCoverageLegend::paintEvent(QPaintEvent*)
{
    QPainter painter(this);
    const auto& bytes = strip_.state_bytes();
    const auto total = std::accumulate(bytes.begin(), bytes.end(), std::uint64_t{0});
    const QFontMetrics metrics(font());
    const int swatch = metrics.ascent() - ui::spacing_tight;
    int x = 0;
    for (const auto& entry : entries()) {
        x = entry.rect.left();
        painter.fillRect(QRect(x, (height() - swatch) / 2, swatch, swatch), color(entry.state));
        x += swatch + ui::spacing_compact;
        // The state the list is filtered to stands out from the rest.
        const bool selected = selected_ == static_cast<int>(entry.state);
        auto text_font = font();
        text_font.setUnderline(selected);
        painter.setFont(text_font);
        painter.setPen(ui::tone_color(selected ? ui::TextTone::Default : ui::TextTone::Muted));
        painter.drawText(QPoint(x, metrics.ascent()), entry.label);
        painter.setFont(font());
        x = entry.rect.right() + 1 + ui::spacing_group;
    }
    if (total) {
        const QRect bounds(x, (height() - swatch) / 2, swatch, swatch);
        painter.fillRect(bounds, QBrush(ui::colors().coverage_gap.color(), Qt::BDiagPattern));
        painter.setPen(ui::colors().text_muted);
        painter.drawRect(bounds.adjusted(0, 0, -ui::border_width, -ui::border_width));
        x += swatch + ui::spacing_compact;
        painter.setPen(ui::tone_color(ui::TextTone::Muted));
        painter.drawText(QPoint(x, metrics.ascent()), QStringLiteral("no section"));
    }
}
void ImageCoverageStrip::mousePressEvent(QMouseEvent* event)
{
    if (event->button() == Qt::LeftButton) {
        setFocus(Qt::MouseFocusReason);
        activate(range_at(event->position().toPoint()));
        event->accept();
    } else
        QWidget::mousePressEvent(event);
}
void ImageCoverageStrip::keyPressEvent(QKeyEvent* event)
{
    if (event->modifiers() & (Qt::ControlModifier | Qt::AltModifier | Qt::MetaModifier)) {
        QWidget::keyPressEvent(event);
        return;
    }
    if (ranges_.empty()) {
        QWidget::keyPressEvent(event);
        return;
    }
    switch (event->key()) {
    case Qt::Key_Left:
    case Qt::Key_Up:
        select(std::max(0, selected_ - 1));
        break;
    case Qt::Key_Right:
    case Qt::Key_Down:
        select(std::min(static_cast<int>(ranges_.size()) - 1, selected_ + 1));
        break;
    case Qt::Key_Home:
        select(0);
        break;
    case Qt::Key_End:
        select(static_cast<int>(ranges_.size()) - 1);
        break;
    case Qt::Key_Enter:
    case Qt::Key_Return:
    case Qt::Key_Space:
        activate(selected_);
        break;
    case Qt::Key_Plus:
    case Qt::Key_Equal:
    case Qt::Key_Minus: {
        const auto anchor = selected_ < 0 ? view_start_ + (view_end_ - view_start_) / 2 : ranges_[selected_].start;
        zoom(event->key() != Qt::Key_Minus, anchor);
        break;
    }
    case Qt::Key_S:
        zoom_to_selected();
        break;
    case Qt::Key_0:
        show_all();
        break;
    default:
        QWidget::keyPressEvent(event);
        return;
    }
    event->accept();
}
void ImageCoverageStrip::wheelEvent(QWheelEvent* event)
{
    const auto rect = strip_rect();
    if ((event->modifiers() & Qt::ControlModifier) && rect.contains(event->position().toPoint()) && !ranges_.empty() &&
        event->angleDelta().y()) {
        const auto x = event->position().toPoint().x() - rect.left();
        const auto anchor = view_start_ + std::uint64_t(x) * (view_end_ - view_start_) / rect.width();
        zoom(event->angleDelta().y() > 0, anchor);
        event->accept();
    } else
        event->ignore();
}
bool ImageCoverageStrip::event(QEvent* event)
{
    if (event->type() == QEvent::ToolTip) {
        auto* help = static_cast<QHelpEvent*>(event);
        const auto n = range_at(help->pos());
        if (n >= 0) {
            const auto& range = ranges_[n];
            auto tip = QString("%1 – %2 · %3 bytes · %4")
                           .arg(address(range.start + image_base_), address(range.end - 1 + image_base_))
                           .arg(range.end - range.start)
                           .arg(states[range.state]);
            const auto rect = strip_rect();
            const auto at = view_start_ + std::uint64_t(std::max(0, help->pos().x() - rect.left())) * (view_end_ - view_start_) / std::max(1, rect.width());
            if (namer_)
                if (const auto name = namer_(at); !name.isEmpty())
                    tip = name.left(200).toHtmlEscaped() + "<br>" + tip;
            if (!navigation_enabled_)
                tip += "<br>Refresh this comparison to show it in the mapper.";
            QToolTip::showText(help->globalPos(), tip, this);
        } else
            QToolTip::showText(help->globalPos(), "Outside the image's sections, so it has no coverage state.", this);
        return true;
    }
    return QWidget::event(event);
}
} // namespace diffzilla::gui
