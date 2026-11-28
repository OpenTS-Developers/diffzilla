#pragma once

#include <QAbstractItemView>
#include <QAbstractScrollArea>
#include <QApplication>
#include <QComboBox>
#include <QHelpEvent>
#include <QToolTip>
#include <QWheelEvent>

namespace diffzilla::gui {

class ComboBox : public QComboBox {
public:
    using QComboBox::QComboBox;
    void set_bounded_width(int characters = 12)
    {
        bounded_ = true;
        setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
        setMinimumContentsLength(characters);
        setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        view()->setTextElideMode(Qt::ElideNone);
        view()->setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    }
    // Explains the control in its tooltip, below the current value.
    void set_hint(const QString& hint) { hint_ = hint; }
protected:
    bool event(QEvent* event) override
    {
        if (bounded_ && event->type() == QEvent::ToolTip && currentIndex() >= 0) {
            const auto detail = currentData(Qt::ToolTipRole).toString();
            auto value = detail.isEmpty() || detail == currentText() ? currentText() : currentText() + "\n" + detail;
            if (!hint_.isEmpty()) value += "\n" + hint_;
            QToolTip::showText(static_cast<QHelpEvent*>(event)->globalPos(),
                "<qt>" + value.toHtmlEscaped().replace("\n", "<br>") + "</qt>", this);
            return true;
        }
        return QComboBox::event(event);
    }
    void wheelEvent(QWheelEvent* event) override
    {
        if (view()->isVisible()) { QComboBox::wheelEvent(event); return; }
        for (auto* parent = parentWidget(); parent; parent = parent->parentWidget()) {
            auto* area = qobject_cast<QAbstractScrollArea*>(parent);
            if (!area) continue;
            auto* viewport = area->viewport();
            QWheelEvent forwarded(QPointF(viewport->mapFromGlobal(event->globalPosition().toPoint())),
                event->globalPosition(), event->pixelDelta(), event->angleDelta(), event->buttons(),
                event->modifiers(), event->phase(), event->inverted(), event->source(), event->pointingDevice());
            forwarded.ignore();
            QApplication::sendEvent(viewport, &forwarded);
            if (forwarded.isAccepted()) { event->accept(); return; }
        }
        event->ignore();
    }
private:
    bool bounded_ = false;
    QString hint_;
};

} // namespace diffzilla::gui
