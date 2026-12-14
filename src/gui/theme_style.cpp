#include "theme_style.hpp"

#include <QAbstractButton>
#include <QAbstractItemView>
#include <QAbstractSpinBox>
#include <QDialogButtonBox>
#include <QFontMetrics>
#include <QFrame>
#include <QIconEngine>
#include <QMenu>
#include <QPainter>
#include <QPainterPath>
#include <QPixmap>
#include <QProxyStyle>
#include <QStyleFactory>
#include <QStyleOption>
#include <QTabWidget>
#include <QWidget>

#include <algorithm>

namespace diffzilla::gui {
namespace {
using ui::colors;

const QColor none(Qt::transparent);

bool nested_tab_bar(const QWidget* bar)
{
    const auto* tabs = bar ? bar->parentWidget() : nullptr;
    for (const auto* up = tabs ? tabs->parentWidget() : nullptr; up; up = up->parentWidget())
        if (qobject_cast<const QTabWidget*>(up)) return true;
    return false;
}

QRectF inside_line(const QRect& rect) { return QRectF(rect).adjusted(0.5, 0.5, -0.5, -0.5); }

void rounded(QPainter* painter, const QRect& rect, const QColor& fill, const QColor& line, qreal radius = ui::radius_control)
{
    painter->save();
    painter->setRenderHint(QPainter::Antialiasing);
    painter->setBrush(fill.alpha() ? QBrush(fill) : QBrush(Qt::NoBrush));
    painter->setPen(line.alpha() ? QPen(line, ui::border_width) : QPen(Qt::NoPen));
    painter->drawRoundedRect(inside_line(rect), radius, radius);
    painter->restore();
}

void chevron(QPainter* painter, const QRect& rect, Qt::ArrowType direction, const QColor& color)
{
    painter->save();
    painter->setRenderHint(QPainter::Antialiasing);
    painter->setPen(QPen(QBrush(color), 1.4, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    painter->setBrush(Qt::NoBrush);
    const auto center = QRectF(rect).center();
    const qreal size = std::clamp(std::min(rect.width(), rect.height()) * 0.24, 2.5, 4.0);
    QPolygonF points;
    switch (direction) {
    case Qt::UpArrow: points << center + QPointF(-size, size / 2) << center + QPointF(0, -size / 2) << center + QPointF(size, size / 2); break;
    case Qt::DownArrow: points << center + QPointF(-size, -size / 2) << center + QPointF(0, size / 2) << center + QPointF(size, -size / 2); break;
    case Qt::LeftArrow: points << center + QPointF(size / 2, -size) << center + QPointF(-size / 2, 0) << center + QPointF(size / 2, size); break;
    default: points << center + QPointF(-size / 2, -size) << center + QPointF(size / 2, 0) << center + QPointF(-size / 2, size); break;
    }
    painter->drawPolyline(points);
    painter->restore();
}

// Rounded on one side only: the side that meets the other half of a split button stays square.
void rounded_half(QPainter* painter, const QRect& rect, const QColor& fill, const QColor& line, bool round_left)
{
    painter->save();
    painter->setClipRect(rect);
    const int overlap = 2 * ui::radius_control;
    rounded(painter, round_left ? rect.adjusted(0, 0, overlap, 0) : rect.adjusted(-overlap, 0, 0, 0), fill, line);
    painter->restore();
}

bool flag(const QWidget* widget, const char* name) { return widget && widget->property(name).toBool(); }
// "main" or "menu" for the two halves of a split button, set by ui::set_primary_split.
QString split_part(const QWidget* widget) { return widget ? widget->property("diffzillaSplit").toString() : QString{}; }
// A pressed primary button: the accent fill, a little toward the window.
QColor pressed_accent() { return ui::mix(colors().accent_fill, colors().window, 0.2); }

bool enabled(const QStyleOption* option) { return option->state & QStyle::State_Enabled; }
bool keyboard_focus(const QStyleOption* option)
{
    return (option->state & QStyle::State_HasFocus) && (option->state & QStyle::State_KeyboardFocusChange);
}
bool hovered(const QStyleOption* option) { return enabled(option) && (option->state & QStyle::State_MouseOver); }
// Each step has one blue button: the one set as primary on purpose, else its button box's default.
// A dialog also marks whichever button happens to be first as its default, so no other default counts.
bool is_primary(const QStyleOption* option, const QWidget* widget)
{
    const auto* button = qstyleoption_cast<const QStyleOptionButton*>(option);
    if (!button || !enabled(option) || !widget) return false;
    if (widget->property("diffzillaPrimary").toBool()) return true;
    if (!(button->features & QStyleOptionButton::DefaultButton)) return false;
    const auto* box = qobject_cast<const QDialogButtonBox*>(widget->parentWidget());
    if (!box) return false;
    const auto buttons = box->buttons();
    return std::ranges::none_of(buttons, [](const QAbstractButton* other) { return other->isEnabled() && other->property("diffzillaPrimary").toBool(); });
}

QColor foreground(const QStyleOption* option) { return enabled(option) ? colors().text_secondary : colors().text_disabled; }

// The dock title buttons, drawn so they follow the theme at any scale.
class GlyphIconEngine final : public QIconEngine {
public:
    explicit GlyphIconEngine(bool close) : close_(close) {}
    QIconEngine* clone() const override { return new GlyphIconEngine(close_); }
    QString key() const override { return QStringLiteral("DiffzillaGlyph"); }
    bool isNull() override { return false; }
    QSize actualSize(const QSize& size, QIcon::Mode, QIcon::State) override { return size; }
    void paint(QPainter* painter, const QRect& rect, QIcon::Mode mode, QIcon::State) override
    {
        painter->save();
        painter->setRenderHint(QPainter::Antialiasing);
        const auto color = mode == QIcon::Disabled ? colors().text_disabled.color() : colors().text_secondary.color();
        painter->setPen(QPen(QBrush(color), 1.2));
        painter->setBrush(Qt::NoBrush);
        const auto area = QRectF(rect).adjusted(rect.width() * 0.28, rect.height() * 0.28, -rect.width() * 0.28, -rect.height() * 0.28);
        if (close_) {
            painter->drawLine(area.topLeft(), area.bottomRight());
            painter->drawLine(area.topRight(), area.bottomLeft());
        } else {
            painter->drawRect(area.adjusted(area.width() * 0.25, 0, 0, -area.height() * 0.25));
            painter->drawRect(area.adjusted(0, area.height() * 0.25, -area.width() * 0.25, 0));
        }
        painter->restore();
    }
    QPixmap pixmap(const QSize& size, QIcon::Mode mode, QIcon::State state) override { return scaledPixmap(size, mode, state, 1); }
    QPixmap scaledPixmap(const QSize& size, QIcon::Mode mode, QIcon::State state, qreal scale) override
    {
        if (size.isEmpty() || !(scale > 0)) return {};
        QPixmap image(QSize(std::max(1, qRound(size.width() * scale)), std::max(1, qRound(size.height() * scale))));
        image.setDevicePixelRatio(scale);
        image.fill(Qt::transparent);
        QPainter painter(&image);
        paint(&painter, QRect(QPoint(), size), mode, state);
        return image;
    }
private:
    bool close_;
};

// At a fractional display scale a child can cover a one-pixel pen line, so the edges are filled.
void frame_edges(QPainter* painter, const QRect& rect)
{
    const auto color = colors().border;
    painter->fillRect(QRect(rect.left(), rect.top(), rect.width(), ui::border_width), color);
    painter->fillRect(QRect(rect.left(), rect.bottom() + 1 - ui::border_width, rect.width(), ui::border_width), color);
    painter->fillRect(QRect(rect.left(), rect.top(), ui::border_width, rect.height()), color);
    painter->fillRect(QRect(rect.right() + 1 - ui::border_width, rect.top(), ui::border_width, rect.height()), color);
}

class ThemeStyle final : public QProxyStyle {
public:
    ThemeStyle() : QProxyStyle(QStyleFactory::create(QStringLiteral("Fusion"))) {}

    QPalette standardPalette() const override { return theme_palette(ui::theme()); }

    using QProxyStyle::polish;
    void polish(QWidget* widget) override
    {
        QProxyStyle::polish(widget);
        if (auto* view = qobject_cast<QAbstractItemView*>(widget)) view->viewport()->setAttribute(Qt::WA_Hover);
        if (widget->inherits("QTabBar") || widget->inherits("QHeaderView")) widget->setAttribute(Qt::WA_Hover);
        if (auto* menu = qobject_cast<QMenu*>(widget)) menu->setToolTipsVisible(true);
    }

    int pixelMetric(PixelMetric metric, const QStyleOption* option, const QWidget* widget) const override
    {
        switch (metric) {
        case PM_ScrollBarExtent: return ui::scrollbar_width;
        case PM_ScrollBarSliderMin: return ui::scrollbar_min_handle;
        case PM_ScrollView_ScrollBarSpacing: return 0;
        case PM_ScrollView_ScrollBarOverlap: return 0;
        case PM_DefaultFrameWidth: return ui::border_width;
        case PM_ButtonShiftHorizontal:
        case PM_ButtonShiftVertical:
        case PM_TabBarTabShiftHorizontal:
        case PM_TabBarTabShiftVertical: return 0;
        case PM_ButtonDefaultIndicator:
        case PM_MenuBarPanelWidth: return 0;
        case PM_MenuPanelWidth:
        case PM_ToolTipLabelFrameWidth:
        case PM_DockWidgetFrameWidth: return ui::border_width;
        case PM_IndicatorWidth:
        case PM_IndicatorHeight:
        case PM_ExclusiveIndicatorWidth:
        case PM_ExclusiveIndicatorHeight: return ui::indicator_size;
        case PM_CheckBoxLabelSpacing:
        case PM_RadioButtonLabelSpacing: return ui::spacing_row;
        case PM_SplitterWidth:
        case PM_DockWidgetSeparatorExtent: return ui::splitter_width;
        case PM_DockWidgetTitleMargin: return ui::spacing_compact;
        case PM_DockWidgetTitleBarButtonMargin: return ui::spacing_tight;
        case PM_SmallIconSize:
        case PM_ToolBarIconSize:
        case PM_ButtonIconSize:
        case PM_TabBarIconSize:
        case PM_ListViewIconSize: return ui::icon_size;
        case PM_ToolBarItemSpacing:
        case PM_ToolBarItemMargin: return ui::spacing_tight;
        case PM_ToolBarFrameWidth: return 0;
        case PM_MenuHMargin:
        case PM_MenuVMargin: return ui::spacing_compact;
        case PM_MenuBarHMargin:
        case PM_MenuBarVMargin:
        case PM_MenuBarItemSpacing: return 0;
        case PM_HeaderMargin: return ui::cell_padding_left;
        // Item views add one to this for their text margin.
        case PM_FocusFrameHMargin: return ui::cell_padding_left - 1;
        case PM_TabBarTabHSpace: return 2 * ui::spacing_group;
        case PM_TabBarTabVSpace: return ui::spacing_row;
        case PM_TabBarBaseOverlap: return ui::border_width;
        case PM_TabBarBaseHeight: return ui::border_width;
        case PM_LayoutLeftMargin:
        case PM_LayoutRightMargin:
        case PM_LayoutTopMargin:
        case PM_LayoutBottomMargin: return ui::spacing_group;
        case PM_LayoutHorizontalSpacing:
        case PM_LayoutVerticalSpacing: return ui::spacing_row;
        default: return QProxyStyle::pixelMetric(metric, option, widget);
        }
    }

    int styleHint(StyleHint hint, const QStyleOption* option, const QWidget* widget, QStyleHintReturn* result) const override
    {
        switch (hint) {
        case SH_Widget_Animation_Duration: return 0;
        case SH_ComboBox_Popup: return 0;
        case SH_ComboBox_ListMouseTracking: return 1;
        case SH_DialogButtonBox_ButtonsHaveIcons: return 0;
        case SH_DialogButtonLayout: return 0;  // QDialogButtonBox::WinLayout on every OS.
        case SH_EtchDisabledText: return 0;
        case SH_ItemView_ShowDecorationSelected: return 1;
        case SH_ItemView_PaintAlternatingRowColorsForEmptyArea: return 0;
        case SH_ScrollView_FrameOnlyAroundContents: return 0;
        case SH_ScrollBar_LeftClickAbsolutePosition: return 1;
        case SH_ScrollBar_Transient: return 0;
        case SH_Table_GridLineColor: return static_cast<int>(colors().border.color().rgba());
        case SH_TabBar_Alignment: return Qt::AlignLeft;
        case SH_ToolTipLabel_Opacity: return 255;
        case SH_Menu_Scrollable: return 1;
        case SH_MenuBar_MouseTracking: return 1;
        case SH_Menu_MouseTracking: return 1;
        case SH_Splitter_OpaqueResize: return 1;
        default: return QProxyStyle::styleHint(hint, option, widget, result);
        }
    }

    QIcon standardIcon(StandardPixmap icon, const QStyleOption* option, const QWidget* widget) const override
    {
        switch (icon) {
        case SP_TitleBarCloseButton:
        case SP_DockWidgetCloseButton: return QIcon(new GlyphIconEngine(true));
        case SP_TitleBarNormalButton: return QIcon(new GlyphIconEngine(false));
        default: return QProxyStyle::standardIcon(icon, option, widget);
        }
    }

    QSize sizeFromContents(ContentsType type, const QStyleOption* option, const QSize& contents, const QWidget* widget) const override
    {
        auto size = QProxyStyle::sizeFromContents(type, option, contents, widget);
        switch (type) {
        case CT_PushButton: {
            if (flag(widget, "diffzillaChip")) return {contents.width() + 2 * ui::spacing_row, contents.height() + ui::spacing_compact};
            int width = contents.width() + 2 * ui::spacing_group;
            if (const auto* button = qstyleoption_cast<const QStyleOptionButton*>(option); button && (button->features & QStyleOptionButton::HasMenu))
                width += ui::icon_size;
            return {std::max(width, ui::button_min_width), std::max(contents.height() + ui::row_text_padding, ui::control_height)};
        }
        case CT_ComboBox:
            return {contents.width() + 2 * ui::row_text_padding + ui::combo_arrow_width,
                    std::max(contents.height() + ui::row_text_padding, ui::control_height)};
        case CT_LineEdit:
        case CT_SpinBox:
            size.setHeight(std::max(contents.height() + ui::row_text_padding, ui::control_height));
            return size;
        case CT_HeaderSection:
            size.setWidth(size.width() + ui::spacing_row);
            size.setHeight(std::max(contents.height() + ui::row_text_padding, ui::result_row_height));
            return size;
        case CT_MenuItem:
            if (const auto* item = qstyleoption_cast<const QStyleOptionMenuItem*>(option); item && item->menuItemType == QStyleOptionMenuItem::Separator)
                size.setHeight(2 * ui::spacing_compact + ui::border_width);
            else
                size.setHeight(ui::menu_item_height);
            return size;
        case CT_MenuBarItem:
            return {contents.width() + 2 * ui::spacing_group, ui::menu_item_height};
        case CT_ToolButton:
            if (const auto* button = qstyleoption_cast<const QStyleOptionToolButton*>(option); button && (button->features & QStyleOptionToolButton::Arrow) && button->text.isEmpty())
                return {ui::control_height, ui::control_height};
            return size;
        case CT_ItemViewItem:
            size.setHeight(std::max(size.height(), ui::symbol_row_height));
            return size;
        default: return size;
        }
    }

    QRect subElementRect(SubElement element, const QStyleOption* option, const QWidget* widget) const override
    {
        switch (element) {
        case SE_PushButtonFocusRect: return option->rect;
        // Line up typed text with the text in a combo box.
        case SE_LineEditContents: return QProxyStyle::subElementRect(element, option, widget).adjusted(ui::spacing_compact, 0, -ui::spacing_compact, 0);
        // The base rectangles also take the margin off the top and bottom, which clips descenders at row height.
        case SE_HeaderLabel:
            if (const auto* header = qstyleoption_cast<const QStyleOptionHeader*>(option)) {
                auto area = option->rect.adjusted(ui::cell_padding_left, 0, -ui::cell_padding_right, 0);
                if (header->sortIndicator != QStyleOptionHeader::None) area.setRight(area.right() - ui::icon_size);
                return visualRect(option->direction, option->rect, area);
            }
            break;
        case SE_HeaderArrow:
            return visualRect(option->direction, option->rect,
                QRect(option->rect.right() - ui::cell_padding_right - ui::icon_size + 1, option->rect.top(), ui::icon_size, option->rect.height()));
        default: break;
        }
        return QProxyStyle::subElementRect(element, option, widget);
    }

    QRect subControlRect(ComplexControl control, const QStyleOptionComplex* option, SubControl sub, const QWidget* widget) const override
    {
        if (control == CC_ScrollBar) {
            if (const auto* bar = qstyleoption_cast<const QStyleOptionSlider*>(option)) return scrollbar_rect(*bar, sub);
        }
        // A notice has its title inside the box, right of the accent bar.
        if (control == CC_GroupBox && flag(widget, "diffzillaNotice")) {
            const auto area = option->rect;
            const auto* box = qstyleoption_cast<const QStyleOptionGroupBox*>(option);
            const bool titled = box && !box->text.isEmpty();
            const int title = QFontMetrics(ui::bold_font(widget->font())).height();
            const int left = ui::notice_bar_width + ui::notice_margins.left();
            switch (sub) {
            case SC_GroupBoxFrame: return area;
            case SC_GroupBoxLabel: return {area.left() + left, area.top() + ui::spacing_group, area.width() - left - ui::notice_margins.right(), title};
            case SC_GroupBoxContents: return area.adjusted(ui::notice_bar_width, titled ? ui::spacing_group + title : 0, 0, 0);
            default: return {};
            }
        }
        if (control == CC_ComboBox) {
            const auto area = option->rect;
            switch (sub) {
            case SC_ComboBoxArrow:
                return visualRect(option->direction, area, QRect(area.right() + 1 - ui::combo_arrow_width, area.top(), ui::combo_arrow_width, area.height()));
            case SC_ComboBoxEditField:
                return visualRect(option->direction, area, area.adjusted(ui::row_text_padding, ui::border_width, -ui::combo_arrow_width, -ui::border_width));
            case SC_ComboBoxFrame: return area;
            default: break;
            }
        }
        return QProxyStyle::subControlRect(control, option, sub, widget);
    }

    void drawPrimitive(PrimitiveElement element, const QStyleOption* option, QPainter* painter, const QWidget* widget) const override
    {
        const auto& c = colors();
        switch (element) {
        case PE_FrameFocusRect:
            if (option->state & State_KeyboardFocusChange) rounded(painter, option->rect, none, c.focus);
            return;
        case PE_PanelButtonCommand: {
            const auto* button = qstyleoption_cast<const QStyleOptionButton*>(option);
            const bool flat = button && (button->features & QStyleOptionButton::Flat);
            const bool primary = is_primary(option, widget);
            const bool pressed = option->state & (State_Sunken | State_On);
            if (flag(widget, "diffzillaChip")) {
                const bool unset = flag(widget, "diffzillaChipUnset");
                QColor fill = unset ? none : c.selection.color(), line = unset ? c.border.color() : none;
                if (!enabled(option)) { fill = none; line = c.border; }
                else if (pressed) fill = c.control_pressed;
                else if (hovered(option)) line = c.accent;
                rounded(painter, option->rect, fill, line);
                return;
            }
            QColor fill = c.control, line = c.border;
            if (!enabled(option)) { fill = none; }
            else if (primary) { fill = hovered(option) ? c.accent_fill_hover : c.accent_fill; line = fill; }
            else if (pressed) fill = c.control_pressed;
            else if (hovered(option)) fill = c.control_hover;
            else if (flat) { fill = none; line = none; }
            if (split_part(widget) == QLatin1String("main")) {
                if (primary && pressed) fill = line = pressed_accent();
                rounded_half(painter, option->rect, fill, line, true);
                return;
            }
            rounded(painter, option->rect, fill, line);
            return;
        }
        case PE_PanelButtonTool: {
            // A section toggle reads as a heading: only the pointer over it shows it acts.
            if (flag(widget, "diffzillaSection")) {
                if (hovered(option)) rounded(painter, option->rect, c.hover, none);
                return;
            }
            const bool pressed = option->state & (State_Sunken | State_On);
            const bool flat = option->state & State_AutoRaise;
            if (flat && !pressed && !hovered(option)) return;
            const QColor fill = !enabled(option) ? none : pressed ? c.control_pressed : hovered(option) ? c.control_hover : c.control;
            rounded(painter, option->rect, fill, flat ? none : c.border.color());
            return;
        }
        case PE_FrameDefaultButton:
        case PE_FrameStatusBarItem:
            return;
        case PE_PanelLineEdit:
            if (const auto* frame = qstyleoption_cast<const QStyleOptionFrame*>(option)) {
                if (frame->lineWidth <= 0) return;
                const bool read_only = option->state & State_ReadOnly;
                const auto border = widget && widget->property("invalidInput").toBool() ? c.error_border
                    : (option->state & State_HasFocus) && !read_only ? c.focus : c.border;
                rounded(painter, option->rect, read_only ? c.panel : c.input, border);
                return;
            }
            break;
        case PE_FrameLineEdit:
            rounded(painter, option->rect, none, (option->state & State_HasFocus) ? c.focus : c.border);
            return;
        case PE_Frame:
        case PE_FrameWindow:
        case PE_FrameDockWidget:
        case PE_FrameMenu:
            frame_edges(painter, option->rect);
            return;
        case PE_FrameGroupBox:
            rounded(painter, option->rect, none, c.border);
            return;
        case PE_FrameTabWidget:
            painter->fillRect(option->rect, c.window);
            painter->fillRect(QRect(option->rect.topLeft(), QSize(option->rect.width(), ui::border_width)), c.border);
            return;
        case PE_FrameTabBarBase:
            painter->fillRect(QRect(option->rect.left(), option->rect.bottom(), option->rect.width(), ui::border_width), c.border);
            return;
        case PE_PanelStatusBar:
            painter->fillRect(option->rect, c.panel);
            painter->fillRect(QRect(option->rect.topLeft(), QSize(option->rect.width(), ui::border_width)), c.border);
            return;
        case PE_PanelMenu:
            painter->fillRect(option->rect, c.raised);
            return;
        case PE_PanelMenuBar:
            painter->fillRect(option->rect, c.titlebar);
            return;
        case PE_PanelTipLabel:
            painter->fillRect(option->rect, c.raised);
            painter->setPen(c.border);
            painter->setBrush(Qt::NoBrush);
            painter->drawRect(option->rect.adjusted(0, 0, -1, -1));
            return;
        case PE_PanelScrollAreaCorner:
            painter->fillRect(option->rect, c.window);
            return;
        case PE_IndicatorToolBarSeparator: {
            const auto area = option->rect;
            if (option->state & State_Horizontal) painter->fillRect(QRect(area.center().x(), area.top() + ui::spacing_compact, ui::border_width, area.height() - 2 * ui::spacing_compact), c.border);
            else painter->fillRect(QRect(area.left() + ui::spacing_compact, area.center().y(), area.width() - 2 * ui::spacing_compact, ui::border_width), c.border);
            return;
        }
        case PE_IndicatorDockWidgetResizeHandle:
            // Here the flag describes the line itself.
            draw_handle(painter, option, !(option->state & State_Horizontal));
            return;
        case PE_IndicatorCheckBox:
        case PE_IndicatorItemViewItemCheck:
            draw_check(painter, option);
            return;
        case PE_IndicatorRadioButton:
            draw_radio(painter, option);
            return;
        case PE_IndicatorArrowUp: chevron(painter, option->rect, Qt::UpArrow, foreground(option)); return;
        case PE_IndicatorArrowDown: chevron(painter, option->rect, Qt::DownArrow, foreground(option)); return;
        case PE_IndicatorArrowLeft: chevron(painter, option->rect, Qt::LeftArrow, foreground(option)); return;
        case PE_IndicatorArrowRight: chevron(painter, option->rect, Qt::RightArrow, foreground(option)); return;
        case PE_IndicatorSpinUp:
        case PE_IndicatorSpinPlus: chevron(painter, option->rect, Qt::UpArrow, foreground(option)); return;
        case PE_IndicatorSpinDown:
        case PE_IndicatorSpinMinus: chevron(painter, option->rect, Qt::DownArrow, foreground(option)); return;
        case PE_IndicatorButtonDropDown: chevron(painter, option->rect, Qt::DownArrow, foreground(option)); return;
        case PE_IndicatorBranch:
            if (option->state & State_Children) chevron(painter, option->rect, (option->state & State_Open) ? Qt::DownArrow : Qt::RightArrow, c.text_muted);
            return;
        case PE_IndicatorHeaderArrow:
            if (const auto* header = qstyleoption_cast<const QStyleOptionHeader*>(option))
                chevron(painter, option->rect, header->sortIndicator == QStyleOptionHeader::SortUp ? Qt::UpArrow : Qt::DownArrow, c.text_muted);
            return;
        case PE_PanelItemViewItem:
            if (const auto* item = qstyleoption_cast<const QStyleOptionViewItem*>(option)) {
                if (item->backgroundBrush.style() != Qt::NoBrush) painter->fillRect(option->rect, item->backgroundBrush);
                if (option->state & State_Selected) painter->fillRect(option->rect, (option->state & State_Active) ? c.selection : c.selection_inactive);
                else if (hovered(option)) painter->fillRect(option->rect, c.hover);
                return;
            }
            break;
        default:
            break;
        }
        QProxyStyle::drawPrimitive(element, option, painter, widget);
    }

    void drawControl(ControlElement element, const QStyleOption* option, QPainter* painter, const QWidget* widget) const override
    {
        const auto& c = colors();
        switch (element) {
        case CE_PushButtonLabel:
            if (const auto* button = qstyleoption_cast<const QStyleOptionButton*>(option); button && flag(widget, "diffzillaChip")) {
                auto copy = *button;
                copy.palette.setColor(QPalette::ButtonText, !enabled(option) ? c.text_disabled
                                                            : flag(widget, "diffzillaChipUnset") ? c.text_muted
                                                                                                 : c.link);
                QProxyStyle::drawControl(element, &copy, painter, widget);
                return;
            }
            if (const auto* button = qstyleoption_cast<const QStyleOptionButton*>(option); button && is_primary(option, widget)) {
                auto copy = *button;
                copy.palette.setColor(QPalette::ButtonText, c.accent_text);
                QProxyStyle::drawControl(element, &copy, painter, widget);
                return;
            }
            break;
        case CE_ShapedFrame:
            if (const auto* frame = qstyleoption_cast<const QStyleOptionFrame*>(option)) {
                switch (frame->frameShape) {
                case QFrame::NoFrame: return;
                case QFrame::HLine: painter->fillRect(QRect(option->rect.left(), option->rect.center().y(), option->rect.width(), ui::border_width), c.border); return;
                case QFrame::VLine: painter->fillRect(QRect(option->rect.center().x(), option->rect.top(), ui::border_width, option->rect.height()), c.border); return;
                default:
                    frame_edges(painter, option->rect);
                    return;
                }
            }
            break;
        // Fusion asks itself for these rectangles, not this style, so the parts are laid out here.
        case CE_Header:
            if (const auto* header = qstyleoption_cast<const QStyleOptionHeader*>(option)) {
                painter->save(); painter->setClipRect(option->rect);
                drawControl(CE_HeaderSection, header, painter, widget);
                QStyleOptionHeaderV2 part;
                static_cast<QStyleOptionHeader&>(part) = *header;
                if (const auto* full = qstyleoption_cast<const QStyleOptionHeaderV2*>(option)) part = *full;
                part.rect = subElementRect(SE_HeaderLabel, header, widget);
                if (part.rect.isValid()) drawControl(CE_HeaderLabel, &part, painter, widget);
                if (header->sortIndicator != QStyleOptionHeader::None) {
                    part.rect = subElementRect(SE_HeaderArrow, header, widget);
                    drawPrimitive(PE_IndicatorHeaderArrow, &part, painter, widget);
                }
                painter->restore();
                return;
            }
            break;
        case CE_HeaderSection:
            painter->fillRect(option->rect, (option->state & State_Sunken) ? c.control_hover : hovered(option) && (option->state & State_Raised) ? c.hover : c.panel);
            painter->fillRect(QRect(option->rect.left(), option->rect.bottom(), option->rect.width(), ui::border_width), c.border);
            painter->fillRect(QRect(option->rect.right(), option->rect.top() + ui::spacing_compact, ui::border_width, option->rect.height() - 2 * ui::spacing_compact), c.border);
            return;
        case CE_HeaderEmptyArea:
            painter->fillRect(option->rect, c.panel);
            painter->fillRect(QRect(option->rect.left(), option->rect.bottom(), option->rect.width(), ui::border_width), c.border);
            return;
        case CE_HeaderLabel:
            if (const auto* header = qstyleoption_cast<const QStyleOptionHeader*>(option)) {
                auto copy = *header;
                copy.palette.setColor(QPalette::ButtonText, enabled(option) ? c.text_secondary : c.text_disabled);
                QProxyStyle::drawControl(element, &copy, painter, widget);
                return;
            }
            break;
        case CE_TabBarTabShape:
            if (hovered(option) && !(option->state & State_Selected)) painter->fillRect(option->rect, c.hover);
            if (option->state & State_Selected)
                painter->fillRect(QRect(option->rect.left(), option->rect.bottom() - 1, option->rect.width(), 2), nested_tab_bar(widget) ? c.border_strong : c.accent);
            return;
        case CE_TabBarTabLabel:
            if (const auto* tab = qstyleoption_cast<const QStyleOptionTab*>(option)) {
                auto copy = *tab;
                copy.palette.setColor(QPalette::WindowText, !enabled(option) ? c.text_disabled : (option->state & State_Selected) ? c.text : c.text_muted);
                QProxyStyle::drawControl(element, &copy, painter, widget);
                return;
            }
            break;
        case CE_MenuBarEmptyArea:
            painter->fillRect(option->rect, c.titlebar);
            return;
        case CE_MenuBarItem:
            if (const auto* item = qstyleoption_cast<const QStyleOptionMenuItem*>(option)) {
                const bool active = (option->state & State_Selected) && (option->state & (State_Sunken | State_Enabled));
                painter->fillRect(option->rect, active ? c.control_hover : c.titlebar);
                drawItemText(painter, option->rect, Qt::AlignCenter | Qt::TextShowMnemonic | Qt::TextDontClip | Qt::TextSingleLine,
                             item->palette, enabled(option), item->text, QPalette::WindowText);
                return;
            }
            break;
        case CE_ToolBar:
            painter->fillRect(option->rect, c.window);
            painter->fillRect(QRect(option->rect.left(), option->rect.bottom(), option->rect.width(), ui::border_width), c.border);
            return;
        case CE_Splitter:
            // Here the flag describes the splitter, whose handle runs across it.
            draw_handle(painter, option, option->state & State_Horizontal);
            return;
        case CE_DockWidgetTitle:
            if (const auto* dock = qstyleoption_cast<const QStyleOptionDockWidget*>(option)) {
                painter->fillRect(option->rect, c.panel);
                const auto area = subElementRect(SE_DockWidgetTitleBarText, option, widget).adjusted(ui::spacing_compact, 0, -ui::spacing_compact, 0);
                painter->setPen(c.text_secondary);
                painter->drawText(area, Qt::AlignLeft | Qt::AlignVCenter | Qt::TextSingleLine, option->fontMetrics.elidedText(dock->title, Qt::ElideRight, area.width()));
                return;
            }
            break;
        case CE_ProgressBarContents:
            if (const auto* bar = qstyleoption_cast<const QStyleOptionProgressBar*>(option)) {
                auto copy = *bar;
                copy.palette.setColor(QPalette::Highlight, c.accent);
                QProxyStyle::drawControl(element, &copy, painter, widget);
                return;
            }
            break;
        default:
            break;
        }
        QProxyStyle::drawControl(element, option, painter, widget);
    }

    void drawComplexControl(ComplexControl control, const QStyleOptionComplex* option, QPainter* painter, const QWidget* widget) const override
    {
        const auto& c = colors();
        switch (control) {
        case CC_ToolButton:
            // The menu half of a split button: square on its left, where a divider meets the other half.
            if (split_part(widget) == QLatin1String("menu")) {
                const bool on = enabled(option);
                const bool primary = on && flag(widget, "diffzillaPrimary");
                const bool pressed = option->state & (State_Sunken | State_On);
                QColor fill = c.control, line = c.border;
                if (!on) fill = none;
                else if (primary) { fill = pressed ? pressed_accent() : hovered(option) ? c.accent_fill_hover.color() : c.accent_fill.color(); line = fill; }
                else if (pressed) fill = c.control_pressed;
                else if (hovered(option)) fill = c.control_hover;
                const auto area = option->rect;
                rounded_half(painter, area, fill, line, false);
                if (primary)
                    painter->fillRect(QRect(area.left(), area.top() + ui::spacing_compact, ui::border_width, area.height() - 2 * ui::spacing_compact),
                                      ui::mix(c.accent_fill, c.accent_text, 0.45));
                else
                    painter->fillRect(QRect(area.left(), area.top(), ui::border_width, area.height()), c.border);
                chevron(painter, area, Qt::DownArrow, !on ? c.text_disabled.color() : primary ? c.accent_text.color() : foreground(option));
                if (keyboard_focus(option)) rounded(painter, area, none, c.focus);
                return;
            }
            break;
        case CC_GroupBox:
            if (flag(widget, "diffzillaNotice")) {
                const auto area = option->rect;
                rounded(painter, area, c.raised, c.border);
                painter->save();
                painter->setRenderHint(QPainter::Antialiasing);
                QPainterPath outline;
                outline.addRoundedRect(inside_line(area), ui::radius_control, ui::radius_control);
                painter->setClipPath(outline);
                painter->fillRect(QRect(area.left(), area.top(), ui::notice_bar_width, area.height()), c.accent);
                painter->restore();
                if (const auto* box = qstyleoption_cast<const QStyleOptionGroupBox*>(option); box && !box->text.isEmpty()) {
                    const auto label = subControlRect(CC_GroupBox, option, SC_GroupBoxLabel, widget);
                    painter->save();
                    painter->setFont(ui::bold_font(widget->font()));
                    painter->setPen(enabled(option) ? c.text : c.text_disabled);
                    painter->drawText(label, Qt::AlignLeft | Qt::AlignVCenter | Qt::TextSingleLine,
                                      painter->fontMetrics().elidedText(box->text, Qt::ElideRight, label.width()));
                    painter->restore();
                }
                return;
            }
            break;
        case CC_ScrollBar:
            if (const auto* bar = qstyleoption_cast<const QStyleOptionSlider*>(option)) {
                painter->fillRect(option->rect, c.window);
                const auto slider = subControlRect(CC_ScrollBar, option, SC_ScrollBarSlider, widget);
                const bool active = option->activeSubControls & SC_ScrollBarSlider;
                const QColor fill = (option->state & State_Sunken) && active ? c.text_muted : active && hovered(option) ? c.border_strong : c.control_pressed;
                const bool horizontal = bar->orientation == Qt::Horizontal;
                const auto inset = horizontal ? slider.adjusted(0, 2, 0, -2) : slider.adjusted(2, 0, -2, 0);
                if (bar->maximum > bar->minimum) rounded(painter, inset, fill, none, ui::radius_control);
                return;
            }
            break;
        case CC_ComboBox:
            if (const auto* combo = qstyleoption_cast<const QStyleOptionComboBox*>(option)) {
                const bool open = option->state & (State_On | State_Sunken);
                QColor fill = c.control, line = c.border;
                if (combo->editable) fill = c.input;
                else if (!enabled(option)) fill = none;
                else if (open) fill = c.control_pressed;
                else if (hovered(option)) fill = c.control_hover;
                if (!combo->frame) {
                    line = none;
                    if (!open && !hovered(option)) fill = none;
                }
                if ((combo->editable && (option->state & State_HasFocus)) || keyboard_focus(option)) line = c.focus;
                rounded(painter, option->rect, fill, line);
                chevron(painter, subControlRect(CC_ComboBox, option, SC_ComboBoxArrow, widget), Qt::DownArrow, foreground(option));
                return;
            }
            break;
        case CC_SpinBox:
            if (const auto* spin = qstyleoption_cast<const QStyleOptionSpinBox*>(option)) {
                rounded(painter, option->rect, c.input, (option->state & State_HasFocus) ? c.focus : c.border);
                if (spin->buttonSymbols != QAbstractSpinBox::NoButtons) {
                    const auto up = subControlRect(CC_SpinBox, option, SC_SpinBoxUp, widget);
                    const auto down = subControlRect(CC_SpinBox, option, SC_SpinBoxDown, widget);
                    if (hovered(option) && (option->activeSubControls & SC_SpinBoxUp)) painter->fillRect(up.adjusted(0, 1, -1, 0), c.control_hover);
                    if (hovered(option) && (option->activeSubControls & SC_SpinBoxDown)) painter->fillRect(down.adjusted(0, 0, -1, -1), c.control_hover);
                    chevron(painter, up, Qt::UpArrow, (spin->stepEnabled & QAbstractSpinBox::StepUpEnabled) ? foreground(option) : c.text_disabled);
                    chevron(painter, down, Qt::DownArrow, (spin->stepEnabled & QAbstractSpinBox::StepDownEnabled) ? foreground(option) : c.text_disabled);
                }
                return;
            }
            break;
        default:
            break;
        }
        QProxyStyle::drawComplexControl(control, option, painter, widget);
    }

private:
    QRect scrollbar_rect(const QStyleOptionSlider& bar, SubControl sub) const
    {
        const bool horizontal = bar.orientation == Qt::Horizontal;
        const int length = horizontal ? bar.rect.width() : bar.rect.height();
        const qint64 range = qint64(bar.maximum) - bar.minimum;
        int slider = range > 0 ? static_cast<int>(qint64(bar.pageStep) * length / (range + bar.pageStep)) : length;
        slider = std::clamp(slider, std::min(pixelMetric(PM_ScrollBarSliderMin, &bar, nullptr), length), length);
        const int start = sliderPositionFromValue(bar.minimum, bar.maximum, bar.sliderPosition, length - slider, bar.upsideDown);
        int from = 0, size = 0;
        switch (sub) {
        case SC_ScrollBarGroove: size = length; break;
        case SC_ScrollBarSlider: from = start; size = slider; break;
        case SC_ScrollBarSubPage: size = start; break;
        case SC_ScrollBarAddPage: from = start + slider; size = length - from; break;
        default: return {};
        }
        const QRect result = horizontal ? QRect(from, 0, size, bar.rect.height()) : QRect(0, from, bar.rect.width(), size);
        return visualRect(bar.direction, bar.rect, result);
    }
    static void draw_handle(QPainter* painter, const QStyleOption* option, bool vertical_line)
    {
        const auto& c = colors();
        const QColor line = hovered(option) ? c.accent : c.border;
        const auto area = option->rect;
        painter->fillRect(area, c.window);
        if (vertical_line) painter->fillRect(QRect(area.center().x(), area.top(), ui::border_width, area.height()), line);
        else painter->fillRect(QRect(area.left(), area.center().y(), area.width(), ui::border_width), line);
    }
    static QRect indicator_rect(const QStyleOption* option)
    {
        const int side = std::min({option->rect.width(), option->rect.height(), ui::indicator_size});
        QRect box(0, 0, side, side);
        box.moveCenter(option->rect.center());
        return box;
    }
    static void draw_check(QPainter* painter, const QStyleOption* option)
    {
        const auto& c = colors();
        const auto box = indicator_rect(option);
        const bool on = option->state & State_On, partial = option->state & State_NoChange;
        const QColor fill = !(on || partial) ? c.input.color() : enabled(option) ? c.accent_fill.color() : c.control.color();
        const QColor line = !enabled(option) ? c.border.color() : (on || partial) ? fill : hovered(option) ? c.accent.color() : c.border_strong.color();
        rounded(painter, box, fill, line);
        if (!on && !partial) return;
        painter->save();
        painter->setRenderHint(QPainter::Antialiasing);
        painter->setPen(QPen(QBrush(enabled(option) ? c.accent_text.color() : c.text_disabled.color()), 1.6, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
        const QRectF area = QRectF(box).adjusted(3, 3, -3, -3);
        if (partial) {
            painter->drawLine(QPointF(area.left(), area.center().y()), QPointF(area.right(), area.center().y()));
        } else {
            QPolygonF mark;
            mark << QPointF(area.left(), area.center().y()) << QPointF(area.left() + area.width() * 0.38, area.bottom())
                 << QPointF(area.right(), area.top() + area.height() * 0.1);
            painter->drawPolyline(mark);
        }
        painter->restore();
    }
    static void draw_radio(QPainter* painter, const QStyleOption* option)
    {
        const auto& c = colors();
        const auto box = indicator_rect(option);
        const bool on = option->state & State_On;
        painter->save();
        painter->setRenderHint(QPainter::Antialiasing);
        painter->setBrush(c.input.color());
        painter->setPen(QPen(!enabled(option) ? c.border.color() : on ? c.accent.color() : hovered(option) ? c.accent.color() : c.border_strong.color(), ui::border_width));
        painter->drawEllipse(inside_line(box));
        if (on) {
            painter->setPen(Qt::NoPen);
            painter->setBrush(enabled(option) ? c.accent.color() : c.text_disabled.color());
            painter->drawEllipse(QRectF(box).adjusted(4, 4, -4, -4));
        }
        painter->restore();
    }
};
} // namespace

QStyle* create_theme_style() { return new ThemeStyle; }

QPalette theme_palette(const ui::Theme& theme)
{
    const auto& c = theme.colors;
    QPalette palette;
    const auto set = [&](QPalette::ColorRole role, const QColor& normal, const QColor& disabled) {
        palette.setColor(QPalette::Active, role, normal);
        palette.setColor(QPalette::Inactive, role, normal);
        palette.setColor(QPalette::Disabled, role, disabled);
    };
    set(QPalette::Window, c.window, c.window);
    set(QPalette::WindowText, c.text, c.text_disabled);
    set(QPalette::Base, c.base, c.base);
    set(QPalette::AlternateBase, c.row_alt, c.row_alt);
    set(QPalette::ToolTipBase, c.raised, c.raised);
    set(QPalette::ToolTipText, c.text, c.text);
    set(QPalette::PlaceholderText, c.text_muted, c.text_disabled);
    set(QPalette::Text, c.text, c.text_disabled);
    set(QPalette::Button, c.control, c.control);
    set(QPalette::ButtonText, c.text, c.text_disabled);
    set(QPalette::BrightText, c.accent_text, c.accent_text);
    set(QPalette::Light, c.control_hover, c.control_hover);
    set(QPalette::Midlight, c.control, c.control);
    set(QPalette::Mid, c.border_strong, c.border_strong);
    set(QPalette::Dark, c.border, c.border);
    set(QPalette::Shadow, c.border, c.border);
    set(QPalette::Highlight, c.selection, c.selection_inactive);
    set(QPalette::HighlightedText, c.text, c.text_disabled);
    set(QPalette::Link, c.link, c.text_disabled);
    set(QPalette::LinkVisited, c.link, c.text_disabled);
    set(QPalette::Accent, c.accent, c.accent);
    palette.setColor(QPalette::Inactive, QPalette::Highlight, c.selection_inactive);
    return palette;
}

} // namespace diffzilla::gui
