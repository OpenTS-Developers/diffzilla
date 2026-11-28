#pragma once

#include <QToolButton>
#include <QWidget>

namespace diffzilla::gui {

// A section that stays collapsed until asked for. The toggle shows or hides body,
// and body's widgets stay reachable by name while hidden.
inline QToolButton* make_disclosure(const QString& title, const char* object_name, QWidget& body, QWidget* parent)
{
    auto* toggle = new QToolButton(parent);
    toggle->setObjectName(object_name);
    toggle->setText(title);
    toggle->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    toggle->setArrowType(Qt::RightArrow);
    toggle->setCheckable(true);
    body.hide();
    QObject::connect(toggle, &QToolButton::toggled, &body, [toggle, target = &body](bool open) {
        target->setVisible(open);
        toggle->setArrowType(open ? Qt::DownArrow : Qt::RightArrow);
    });
    return toggle;
}

} // namespace diffzilla::gui
