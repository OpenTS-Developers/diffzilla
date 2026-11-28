#include "cursor_status.hpp"
#include "theme.hpp"

#include <QPainter>

namespace diffzilla::gui {
namespace {
struct StatusParts { QString coordinates, context; };

StatusParts status_parts(const ViewRow& row, Rva cursor, std::uint32_t image_base, bool raw_names)
{
    if (cursor.value < row.start.value || cursor.value >= row.end) return {};
    const auto delta = cursor.value - row.start.value;
    QString file;
    if (row.file_offset) file = address_text(std::uint64_t{*row.file_offset} + delta);
    else if (row.backing == ListingBacking::NoImage) file = "No executable";
    else if (row.backing == ListingBacking::VirtualZeroFill || row.kind == ListingRowKind::Bss) file = "none (BSS / virtual allocation)";
    else file = "none (unbacked)";
    QStringList owners;
    for (const auto& owner : row.owner_records) {
        if (cursor.value < owner.start.value || std::uint64_t{cursor.value - owner.start.value} >= owner.size) continue;
        const auto name = raw_names && !owner.raw_name.isEmpty() ? owner.raw_name : owner.name;
        owners.push_back(owner.module + " / " + owner.section + " / " + name
            + " +0x" + QString::number(cursor.value - owner.start.value, 16));
    }
    QString context;
    if (row.conflict || row.owner_count > 1 || owners.size() > 1) {
        context = "Overlap: " + owners.join(" ; ");
        if (row.owner_count > static_cast<std::size_t>(owners.size())) context += " ; additional owners in Technical details";
    } else if (!owners.isEmpty()) context = owners.front();
    else if (!row.owners.empty()) context = "Allocation details unavailable";
    else if (const auto explained = explained_gap(row.text); !explained.name.isEmpty()) context = explained.name;
    else context = "Gap";
    return {(row.backing == ListingBacking::NoImage ? file : "File " + file) +
            " · VA " + address_text(std::uint64_t{image_base} + cursor.value), context};
}
} // namespace

QString cursor_status_text(const ViewRow& row, Rva cursor, std::uint32_t image_base, bool raw_names)
{
    const auto parts = status_parts(row, cursor, image_base, raw_names);
    return parts.coordinates.isEmpty() ? QString{} : parts.coordinates + " · " + parts.context;
}

void CursorStatus::set_position(const ViewRow& row, Rva cursor, std::uint32_t image_base, bool raw_names)
{
    const auto parts = status_parts(row, cursor, image_base, raw_names);
    coordinates_ = parts.coordinates; context_ = parts.context;
    setText(coordinates_.isEmpty() ? QString{} : coordinates_ + " · " + context_);
    setToolTip(text());
}

CursorStatus::CursorStatus(QWidget* parent) : QLabel(parent)
{
    setObjectName("cursorStatus"); setTextFormat(Qt::PlainText);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed); setMinimumWidth(0);
    setContentsMargins(ui::status_item_margins);
}

QSize CursorStatus::minimumSizeHint() const { return {0, fontMetrics().height() + ui::row_text_padding}; }
QSize CursorStatus::sizeHint() const { return {520, minimumSizeHint().height()}; }

void CursorStatus::paintEvent(QPaintEvent*)
{
    QPainter painter(this);
    painter.setPen(palette().color(QPalette::WindowText));
    if (text().isEmpty()) return;
    const QString prefix = coordinates_ + " · ";
    const int remaining = contentsRect().width() - fontMetrics().horizontalAdvance(prefix);
    const auto visible = remaining > 0 ? prefix + fontMetrics().elidedText(context_, Qt::ElideMiddle, remaining)
        : fontMetrics().elidedText(coordinates_, Qt::ElideRight, contentsRect().width());
    painter.drawText(contentsRect(), Qt::AlignLeft | Qt::AlignVCenter, visible);
}

} // namespace diffzilla::gui
