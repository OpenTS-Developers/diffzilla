#include "theme.hpp"

#include "theme_style.hpp"

#include <QApplication>
#include <QFontDatabase>
#include <QGroupBox>
#include <QHelpEvent>
#include <QMenu>
#include <QPushButton>
#include <QSettings>
#include <QStyleHints>
#include <QTextDocument>
#include <QToolButton>
#include <QToolTip>
#include <QWidget>

#include <algorithm>
#include <cmath>

#ifdef Q_OS_WIN
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dwmapi.h>
#endif

namespace diffzilla::gui::ui {
namespace {
const Theme* active_theme = nullptr;

QStringList with_fallbacks(const QStringList& preferred, const QString& system)
{
    auto families = preferred;
    if (!families.contains(system)) families.push_back(system);
    return families;
}
double linear(double channel)
{
    return channel <= 0.04045 ? channel / 12.92 : std::pow((channel + 0.055) / 1.055, 2.4);
}
double luminance(const QColor& value)
{
    return linear(value.redF()) * 0.2126 + linear(value.greenF()) * 0.7152 + linear(value.blueF()) * 0.0722;
}
} // namespace

const Theme& theme() { return active_theme ? *active_theme : themes().front(); }
void select_theme(const QString& id)
{
    const auto list = themes();
    const auto found = std::ranges::find_if(list, [&](const Theme& theme) { return id == QLatin1String(theme.id); });
    active_theme = found == list.end() ? &list.front() : &*found;
}

QFont ui_font()
{
    QFont font = QFontDatabase::systemFont(QFontDatabase::GeneralFont);
    font.setFamilies(with_fallbacks({"Segoe UI", "Inter", "Noto Sans", "DejaVu Sans"}, font.family()));
    font.setPointSizeF(ui_font_points);
    return font;
}
QFont code_font()
{
    // Diff rows ask for this on every paint.
    static const QFont font = [] {
        QFont value = QFontDatabase::systemFont(QFontDatabase::FixedFont);
        value.setFamilies(with_fallbacks({"Consolas", "DejaVu Sans Mono", "Menlo"}, value.family()));
        value.setStyleHint(QFont::Monospace);
        value.setPointSizeF(code_font_points);
        return value;
    }();
    return font;
}
QFont title_font(const QFont& base)
{
    QFont font = base;
    font.setBold(true);
    font.setPointSizeF(font.pointSizeF() + title_font_step);
    return font;
}
QFont bold_font(const QFont& base)
{
    QFont font = base;
    font.setBold(true);
    return font;
}
void set_primary(QPushButton& button)
{
    button.setProperty("diffzillaPrimary", true);
    button.update();
}
void set_primary_split(QPushButton& button, QToolButton& menu)
{
    set_primary(button);
    button.setProperty("diffzillaSplit", QStringLiteral("main"));
    menu.setProperty("diffzillaPrimary", true);
    menu.setProperty("diffzillaSplit", QStringLiteral("menu"));
    menu.updateGeometry();
    menu.update();
}
void set_chip(QPushButton& button, bool unset)
{
    const bool chip = button.property("diffzillaChip").toBool();
    if (chip && button.property("diffzillaChipUnset").toBool() == unset) return;
    button.setProperty("diffzillaChip", true);
    button.setProperty("diffzillaChipUnset", unset);
    if (!chip) button.updateGeometry();
    button.update();
}
void set_section_toggle(QToolButton& toggle)
{
    toggle.setProperty("diffzillaSection", true);
    toggle.setAutoRaise(true);
    toggle.setFont(bold_font(toggle.font()));
    toggle.update();
}
void set_notice(QGroupBox& box)
{
    box.setProperty("diffzillaNotice", true);
    // The group box measures its title and content area again.
    QEvent changed(QEvent::StyleChange);
    QApplication::sendEvent(&box, &changed);
    box.update();
}
QFont heading_font(const QFont& base)
{
    QFont font = bold_font(base);
    font.setPointSizeF(heading_font_points);
    return font;
}

double contrast(const QColor& first, const QColor& second)
{
    const auto a = luminance(first), b = luminance(second);
    return (std::max(a, b) + 0.05) / (std::min(a, b) + 0.05);
}
QColor mix(const QColor& first, const QColor& second, double amount)
{
    return QColor::fromRgbF(first.redF() * (1 - amount) + second.redF() * amount,
                            first.greenF() * (1 - amount) + second.greenF() * amount,
                            first.blueF() * (1 - amount) + second.blueF() * amount);
}
QColor over(const QColor& top, const QColor& surface) { return mix(surface, top, top.alphaF()); }
QColor tone_color(TextTone tone)
{
    const auto& tokens = colors();
    switch (tone) {
    case TextTone::Default: break;
    case TextTone::Secondary: return tokens.text_secondary;
    case TextTone::Muted: return tokens.text_muted;
    case TextTone::Warning: return tokens.warning;
    case TextTone::Error: return tokens.error;
    case TextTone::Match: return tokens.score_full;
    case TextTone::Partial: return tokens.score_partial;
    case TextTone::Differs: return tokens.score_low;
    }
    return tokens.text;
}

} // namespace diffzilla::gui::ui

namespace diffzilla::gui {
namespace {
constexpr auto settings_key = "appearance/theme";

#ifdef Q_OS_WIN
// Windows 11 draws the title bar in the theme's colours. Earlier versions ignore these
// attributes and keep the frame the colour scheme asks for.
void tint_title_bar(QWidget& window)
{
    if (QGuiApplication::platformName() != QLatin1String("windows")) return;
    const auto colorref = [](const QColor& color) -> COLORREF { return RGB(color.red(), color.green(), color.blue()); };
    const auto handle = reinterpret_cast<HWND>(window.winId());
    const auto& colors = ui::colors();
    constexpr DWORD border_color = 34, caption_color = 35, text_color = 36;
    const auto caption = colorref(colors.titlebar), text = colorref(colors.text), border = colorref(colors.border);
    DwmSetWindowAttribute(handle, caption_color, &caption, sizeof caption);
    DwmSetWindowAttribute(handle, text_color, &text, sizeof text);
    DwmSetWindowAttribute(handle, border_color, &border, sizeof border);
}
#else
void tint_title_bar(QWidget&) {}
#endif

bool has_title_bar(const QWidget& widget)
{
    return widget.isWindow() && (widget.windowType() == Qt::Window || widget.windowType() == Qt::Dialog);
}

// Tints each new window, and shows a long tooltip as rich text, because plain tooltips never wrap.
class ApplicationFilter final : public QObject {
public:
    using QObject::QObject;
    bool eventFilter(QObject* watched, QEvent* event) override
    {
        if (!watched->isWidgetType()) return false;
        auto* widget = static_cast<QWidget*>(watched);
        if (event->type() == QEvent::Show) {
            if (has_title_bar(*widget)) tint_title_bar(*widget);
        } else if (event->type() == QEvent::ToolTip) {
            const auto* help = static_cast<QHelpEvent*>(event);
            auto tip = widget->toolTip();
            if (const auto* menu = qobject_cast<QMenu*>(widget)) {
                const auto* action = menu->actionAt(help->pos());
                tip = action ? action->toolTip() : QString{};
            }
            if (tip.size() > ui::tooltip_wrap_length && !Qt::mightBeRichText(tip)) {
                QToolTip::showText(help->globalPos(), "<p>" + tip.toHtmlEscaped().replace('\n', "<br>") + "</p>", widget);
                return true;
            }
        }
        return false;
    }
};

constexpr auto tone_property = "diffzillaTextTone";

void apply_tone(QWidget& widget, ui::TextTone tone)
{
    QPalette palette;
    if (tone != ui::TextTone::Default) {
        palette.setColor(QPalette::WindowText, ui::tone_color(tone));
        palette.setColor(QPalette::Text, ui::tone_color(tone));
    }
    widget.setPalette(palette);
}
} // namespace

void ui::set_text_tone(QWidget& widget, TextTone tone)
{
    const auto current=widget.property(tone_property);
    if(current.isValid()&&current.toInt()==static_cast<int>(tone))return;
    widget.setProperty(tone_property, static_cast<int>(tone));
    apply_tone(widget, tone);
}

void apply_theme(const QString& id)
{
    ui::select_theme(id);
    static const bool installed = [] {
        QApplication::setStyle(create_theme_style());
        QApplication::setFont(ui::ui_font());
        qApp->installEventFilter(new ApplicationFilter(qApp));
        return true;
    }();
    (void)installed;

    QGuiApplication::styleHints()->setColorScheme(ui::theme().dark ? Qt::ColorScheme::Dark : Qt::ColorScheme::Light);
    const auto palette = theme_palette(ui::theme());
    QApplication::setPalette(palette);
    QToolTip::setPalette(palette);
    for (auto* widget : QApplication::allWidgets()) {
        const auto tone = widget->property(tone_property);
        if (tone.isValid()) apply_tone(*widget, static_cast<ui::TextTone>(tone.toInt()));
        if (has_title_bar(*widget) && widget->testAttribute(Qt::WA_WState_Created)) tint_title_bar(*widget);
    }
}

void apply_saved_theme()
{
    const auto forced = qEnvironmentVariable("DIFFZILLA_THEME");
    apply_theme(forced.isEmpty() ? QSettings().value(settings_key).toString() : forced);
}

void choose_theme(const QString& id)
{
    QSettings().setValue(settings_key, id);
    apply_theme(id);
}

} // namespace diffzilla::gui
