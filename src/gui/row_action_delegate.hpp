#pragma once
#include "theme.hpp"
#include <QApplication>
#include <QFontMetrics>
#include <QJsonObject>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QStyleOptionButton>
#include <QStyledItemDelegate>
#include <algorithm>
#include <functional>

namespace diffzilla::gui
{
inline bool can_mark_own(const QJsonObject &row)
{
    return row["state"] == "unpaired" && !row["scores_out_of_date"].toBool() &&
           row["base_symbol_index"].isDouble();
}
// The two labels of the Not in the original mark's action, in every row action, menu and link.
inline QString mark_own_text()
{
    return QStringLiteral("Mark not in the original");
}
inline QString clear_own_text()
{
    return QStringLiteral("Clear not in the original");
}
// Wide enough for the longer of the two labels the mark's row button draws.
inline int own_column_width(const QFontMetrics &metrics)
{
    return std::max(metrics.horizontalAdvance(mark_own_text()), metrics.horizontalAdvance(clear_own_text())) +
           2 * ui::spacing_group;
}

class RowActionDelegate final : public QStyledItemDelegate
{
  public:
    using RowCheck = std::function<bool(const QJsonObject &)>;
    using RowAction = std::function<void(const QJsonObject &)>;

    RowActionDelegate(QString words, RowCheck enabled, RowAction action, QObject *parent, RowCheck checked = {})
        : QStyledItemDelegate(parent), words_(std::move(words)), enabled_(std::move(enabled)),
          action_(std::move(action)), checked_(std::move(checked))
    {
    }

    void paint(QPainter *painter, const QStyleOptionViewItem &view, const QModelIndex &index) const override
    {
        QStyledItemDelegate::paint(painter, view, index);
        const auto row = facts(index);
        if (!enabled_(row))
            return;
        QStyleOptionButton button;
        button.rect = button_bounds(view.rect);
        button.state = QStyle::State_Enabled | QStyle::State_Raised;
        if (checked_ && checked_(row))
            button.state |= QStyle::State_On;
        button.text = checked_ && checked_(row) ? clear_own_text() : words_;
        button.palette = view.palette;
        QApplication::style()->drawControl(QStyle::CE_PushButton, &button, painter, view.widget);
    }

  protected:
    bool editorEvent(QEvent *event, QAbstractItemModel *, const QStyleOptionViewItem &view,
                     const QModelIndex &index) override
    {
        const auto row = facts(index);
        if (event->type() == QEvent::MouseButtonRelease)
        {
            const auto *mouse = static_cast<QMouseEvent *>(event);
            if (mouse->button() == Qt::LeftButton && button_bounds(view.rect).contains(mouse->position().toPoint()) &&
                enabled_(row))
            {
                action_(row);
                return true;
            }
        }
        if (event->type() == QEvent::KeyPress && static_cast<QKeyEvent *>(event)->key() == Qt::Key_Space && enabled_(row))
        {
            action_(row);
            return true;
        }
        return false;
    }

  private:
    static QJsonObject facts(const QModelIndex &index) { return index.siblingAtColumn(0).data(Qt::UserRole).toJsonObject(); }
    static QRect button_bounds(QRect row)
    {
        return row.adjusted(ui::spacing_compact, ui::spacing_tight, -ui::spacing_compact, -ui::spacing_tight);
    }
    QString words_;
    RowCheck enabled_;
    RowAction action_;
    RowCheck checked_;
};
}
