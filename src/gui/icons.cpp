#include "icons.hpp"

#include "theme.hpp"

#include <QIconEngine>
#include <QPainter>
#include <QPainterPath>
#include <QResource>

#include <algorithm>
#include <array>

// Q_INIT_RESOURCE declares an extern symbol in its enclosing namespace. Keep
// this helper at global scope, not inside diffzilla::gui or an anonymous namespace.
static void initialize_icon_resources()
{
    Q_INIT_RESOURCE(resources);
}

namespace diffzilla::gui {
namespace {

class EditArrowIconEngine final : public QIconEngine {
public:
    explicit EditArrowIconEngine(bool redo) : redo_(redo) {}

    QIconEngine* clone() const override { return new EditArrowIconEngine(redo_); }
    QString key() const override { return QStringLiteral("DiffzillaEditArrow"); }
    bool isNull() override { return false; }

    QSize actualSize(const QSize& size, QIcon::Mode, QIcon::State) override
    {
        return size;
    }

    void paint(QPainter* painter, const QRect& rect, QIcon::Mode mode, QIcon::State) override
    {
        if (rect.isEmpty()) return;
        const auto& colors = ui::colors();
        const QColor color = mode == QIcon::Disabled ? colors.text_disabled : colors.text;
        const qreal side = std::min(rect.width(), rect.height());

        painter->save();
        painter->setRenderHint(QPainter::Antialiasing);
        painter->translate(rect.x() + (rect.width() - side) / 2,
                           rect.y() + (rect.height() - side) / 2);
        painter->scale(side / 16, side / 16);
        if (redo_) {
            painter->translate(16, 0);
            painter->scale(-1, 1);
        }
        painter->setPen(QPen(color, 1.75, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
        painter->setBrush(Qt::NoBrush);

        QPainterPath arrow;
        arrow.moveTo(3, 5);
        arrow.lineTo(8.4, 5);
        arrow.cubicTo(11, 5, 13, 6.8, 13, 9.5);
        arrow.cubicTo(13, 12.2, 11, 13.5, 8.4, 13.5);
        arrow.lineTo(7, 13.5);
        painter->drawPath(arrow);

        QPainterPath head;
        head.moveTo(6, 2);
        head.lineTo(3, 5);
        head.lineTo(6, 8);
        painter->drawPath(head);
        painter->restore();
    }

    QPixmap pixmap(const QSize& size, QIcon::Mode mode, QIcon::State state) override
    {
        return scaledPixmap(size, mode, state, 1);
    }

    // Qt 6.8+ passes a device-independent size and a separate device scale.
    QPixmap scaledPixmap(const QSize& size, QIcon::Mode mode, QIcon::State state,
                         qreal scale) override
    {
        if (size.isEmpty() || !(scale > 0)) return {};
        QPixmap image(QSize(std::max(1, qRound(size.width() * scale)),
                            std::max(1, qRound(size.height() * scale))));
        image.setDevicePixelRatio(scale);
        image.fill(Qt::transparent);
        QPainter painter(&image);
        paint(&painter, QRect(QPoint(), size), mode, state);
        return image;
    }

private:
    bool redo_;
};

} // namespace

void ensure_icons_initialized()
{
    static const bool initialized = [] {
        initialize_icon_resources();
        return true;
    }();
    (void)initialized;
}

QIcon application_icon()
{
    ensure_icons_initialized();
    QIcon icon;
    for (const int size : std::array{16, 32, 48, 64, 128, 256}) {
        icon.addFile(QStringLiteral(":/diffzilla/icons/app-%1.png").arg(size), QSize(size, size));
    }
    return icon;
}

QIcon undo_icon()
{
    return QIcon(new EditArrowIconEngine(false));
}

QIcon redo_icon()
{
    return QIcon(new EditArrowIconEngine(true));
}

} // namespace diffzilla::gui
