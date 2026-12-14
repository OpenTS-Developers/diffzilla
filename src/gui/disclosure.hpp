#pragma once

#include "theme.hpp"

#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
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

// The row of a section heading: the title, then a rule to the right edge.
inline QWidget* section_header_row(QWidget* title, QWidget* parent)
{
    auto* row = new QWidget(parent);
    auto* line = new QHBoxLayout(row);
    line->setContentsMargins(ui::section_header_margins);
    line->setSpacing(ui::spacing_row);
    title->setParent(row);
    line->addWidget(title);
    auto* rule = new QFrame(row);
    rule->setFrameShape(QFrame::HLine);
    line->addWidget(rule, 1);
    return row;
}

// A heading that starts a section of a form: its title in bold, then a rule to the right edge.
inline QWidget* make_section_header(const QString& title, QWidget* parent)
{
    auto* label = new QLabel(title);
    label->setTextFormat(Qt::PlainText);
    label->setFont(ui::bold_font(label->font()));
    // Level with the titles of the toggles: a tool button draws its text after its frame, its arrow and a 4-pixel gap.
    label->setIndent(ui::border_width + ui::icon_size + ui::spacing_compact);
    return section_header_row(label, parent);
}

// The same heading for a section that stays collapsed until asked for. Returns the row; toggle gets the button.
inline QWidget* make_section_disclosure(const QString& title, const char* object_name, QWidget& body, QWidget* parent,
                                        QToolButton*& toggle)
{
    toggle = make_disclosure(title, object_name, body, nullptr);
    ui::set_section_toggle(*toggle);
    return section_header_row(toggle, parent);
}

} // namespace diffzilla::gui
