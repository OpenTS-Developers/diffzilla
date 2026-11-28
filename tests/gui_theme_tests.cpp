// The theme system: every shipped theme is complete and readable, and switching needs no restart.
#include "gui/diff_chrome.hpp"
#include "gui/theme.hpp"
#include "gui/theme_style.hpp"

#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFile>
#include <QLabel>
#include <QLineEdit>
#include <QMainWindow>
#include <QMenu>
#include <QPushButton>
#include <QScrollBar>
#include <QSettings>
#include <QStyle>
#include <QTemporaryDir>
#include <QVBoxLayout>
#include <QtTest>

using namespace diffzilla::gui;
using namespace diffzilla::gui::ui;

namespace {
QColor pixel(QWidget& widget, QPoint at)
{
    const auto image = widget.grab().toImage();
    return image.pixelColor(static_cast<int>(at.x() * image.devicePixelRatio()), static_cast<int>(at.y() * image.devicePixelRatio()));
}
struct Pair { const char* what; QColor text, surface; };
constexpr double readable = 4.5, visible = 3.0;
} // namespace

class GuiThemeTests final : public QObject {
    Q_OBJECT
private slots:
    void initTestCase()
    {
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings_.path());
    }
    void init() { QSettings().clear(); apply_theme({}); }

    void shipping_at_least_one_dark_and_one_light_theme()
    {
        const auto list = themes();
        QVERIFY(list.size() >= 2);
        QCOMPARE(QString(list.front().id), QStringLiteral("dark-grey"));
        QVERIFY(std::ranges::any_of(list, &Theme::dark));
        QVERIFY(std::ranges::any_of(list, [](const Theme& theme) { return !theme.dark; }));
        QStringList ids;
        for (const auto& theme : list) {
            QVERIFY(!QString(theme.name).isEmpty());
            QVERIFY(!ids.contains(theme.id));
            ids.push_back(theme.id);
        }
    }

    void text_is_readable_on_every_surface_it_appears_on_data()
    {
        QTest::addColumn<int>("theme");
        for (int n = 0; n < static_cast<int>(themes().size()); ++n) QTest::newRow(themes()[n].id) << n;
    }
    void text_is_readable_on_every_surface_it_appears_on()
    {
        QFETCH(int, theme);
        const auto& c = themes()[theme].colors;
        std::vector<Pair> pairs;
        for (const auto& [name, surface] : {std::pair{"window", c.window}, {"panel", c.panel}, {"titlebar", c.titlebar}, {"raised", c.raised}, {"base", c.base}, {"input", c.input}, {"row_alt", c.row_alt}}) {
            pairs.push_back({name, c.text, surface});
            pairs.push_back({name, c.text_secondary, surface});
            pairs.push_back({name, c.text_muted, surface});
        }
        for (const auto& [name, surface] : {std::pair{"control", c.control}, {"control_hover", c.control_hover}, {"control_pressed", c.control_pressed}, {"hover", c.hover}, {"selection", c.selection}, {"selection_inactive", c.selection_inactive}})
            pairs.push_back({name, c.text, surface});
        pairs.push_back({"accent button", c.accent_text, c.accent_fill});
        pairs.push_back({"accent button hover", c.accent_text, c.accent_fill_hover});
        pairs.push_back({"link", c.link, c.base});
        pairs.push_back({"warning chip", c.warning, over(c.warning_fill, c.window)});
        pairs.push_back({"error chip", c.error, over(c.error_fill, c.window)});
        pairs.push_back({"warning text", c.warning, c.window});
        pairs.push_back({"warning on selection", c.warning, c.selection});
        pairs.push_back({"error", c.error, c.window});
        for (const auto& [name, score] : {std::pair{"score full", c.score_full}, {"score partial", c.score_partial}, {"score low", c.score_low}}) {
            pairs.push_back({name, score, c.window});
            pairs.push_back({name, score, c.panel});
            pairs.push_back({name, score, c.base});
            pairs.push_back({name, score, c.selection});
        }
        // Diff colours on the rows that carry them, and on the selected row, where the tint gives way.
        pairs.push_back({"deleted row", c.diff_delete, over(c.diff_delete_row, c.base)});
        pairs.push_back({"inserted row", c.diff_insert, over(c.diff_insert_row, c.base)});
        pairs.push_back({"replaced row", c.diff_replace, c.diff_changed_row});
        pairs.push_back({"deleted selected", c.diff_delete, c.selection});
        pairs.push_back({"inserted selected", c.diff_insert, c.selection});
        pairs.push_back({"replaced selected", c.diff_replace, c.selection});
        pairs.push_back({"branch", c.diff_branch, c.diff_changed_row});
        pairs.push_back({"muted on changed row", c.text_muted, c.diff_changed_row});
        pairs.push_back({"muted on deleted row", c.text_muted, over(c.diff_delete_row, c.base)});
        pairs.push_back({"muted on inserted row", c.text_muted, over(c.diff_insert_row, c.base)});
        pairs.push_back({"muted on selection", c.text_muted, c.selection});
        pairs.push_back({"text on highlight", c.text, c.diff_highlight});
        pairs.push_back({"masked token", c.text_muted, over(c.mask_fill, c.diff_changed_row)});
        for (const auto& argument : c.diff_args) {
            pairs.push_back({"argument", argument, c.diff_changed_row});
            pairs.push_back({"argument selected", argument, c.selection});
        }
        pairs.push_back({"code kind", c.kind_code, c.base});
        pairs.push_back({"data kind", c.kind_data, c.base});
        pairs.push_back({"bss kind", c.kind_bss, c.base});
        pairs.push_back({"metadata kind", c.kind_metadata, c.base});
        pairs.push_back({"preview kind", c.kind_preview, over(c.kind_preview_row, c.base)});
        pairs.push_back({"gap kind", c.kind_gap, over(c.kind_gap_row, c.base)});
        pairs.push_back({"conflict kind", c.kind_conflict, over(c.kind_conflict_row, c.base)});
        pairs.push_back({"field a", c.field_a_text, c.field_a_fill});
        pairs.push_back({"field b", c.field_b_text, c.field_b_fill});
        for (const auto& [name, color] : {std::pair{"register", c.syntax_register}, {"number", c.syntax_number}, {"keyword", c.syntax_keyword}, {"symbol", c.syntax_symbol}}) {
            pairs.push_back({name, color, c.base});
            pairs.push_back({name, color, c.selection});
        }
        QStringList failures;
        for (const auto& pair : pairs) {
            const auto ratio = contrast(pair.text, pair.surface);
            if (ratio < readable)
                failures << QString("%1: %2 on %3 is %4").arg(pair.what, pair.text.name(), pair.surface.name()).arg(ratio, 0, 'f', 2);
        }
        QVERIFY2(failures.isEmpty(), qPrintable(failures.join("\n")));
    }
    void text_is_readable_on_every_surface_it_appears_on_cleanup() {}

    void treemap_ramp_stays_readable()
    {
        for (const auto &theme : themes())
        {
            const auto &c = theme.colors;
            const QColor low = c.score_ramp_low, high = c.score_ramp_high;
            QVERIFY(high.lightness() > low.lightness());
            for (const auto &color : {low, high})
            {
                QVERIFY2(contrast(color, c.panel) >= visible, theme.id);
                QVERIFY2(std::max(contrast(color, c.text), contrast(color, c.window)) >= readable, theme.id);
            }
            QVERIFY2(contrast(c.score_missing, c.control) >= visible, theme.id);
            QVERIFY2(contrast(c.score_stale, c.control) >= visible, theme.id);
        }
    }

    void controls_and_diff_states_stay_apart_data() { text_is_readable_on_every_surface_it_appears_on_data(); }
    void controls_and_diff_states_stay_apart()
    {
        QFETCH(int, theme);
        const auto& c = themes()[theme].colors;
        const auto rgb = [](const QColor& color) { return color.rgb(); };
        // A control's boundary and the focus ring must be seen, as WCAG asks of non-text.
        QVERIFY(contrast(c.border_strong, c.input) >= visible);
        QVERIFY(contrast(c.focus, c.window) >= visible);
        QVERIFY(contrast(c.focus, c.base) >= visible);
        QVERIFY(contrast(c.accent, c.window) >= visible);
        // Rows tinted for the two sides differ from each other and from equal rows.
        const QColor deleted = over(c.diff_delete_row, c.base), inserted = over(c.diff_insert_row, c.base);
        QVERIFY(rgb(deleted) != rgb(c.base.color()) && rgb(inserted) != rgb(c.base.color()) && rgb(deleted) != rgb(inserted));
        QVERIFY(rgb(c.diff_changed_row.color()) != rgb(c.base.color()));
        // Each diff and score colour is its own.
        QVERIFY(rgb(c.diff_delete.color()) != rgb(c.diff_insert.color()) && rgb(c.diff_insert.color()) != rgb(c.diff_replace.color()));
        QVERIFY(rgb(c.score_full.color()) != rgb(c.score_partial.color()) && rgb(c.score_partial.color()) != rgb(c.score_low.color()));
        QVERIFY(rgb(c.warning.color()) != rgb(c.score_full.color()) && rgb(c.warning.color()) != rgb(c.score_low.color()));
        // Coverage states and the gap hatch can be told apart.
        const QColor coverage[]{c.coverage_matching, c.coverage_unconfirmed, c.coverage_excluded, c.coverage_mapped, c.coverage_unmapped, c.coverage_unresolved, c.coverage_differing};
        for (const auto& first : coverage) {
            QVERIFY(contrast(first, c.window) >= visible / 2);
            for (const auto& second : coverage)
                if (&first != &second) QVERIFY(rgb(first) != rgb(second));
        }
    }

    void where_you_are_is_never_read_as_a_verdict_data() { text_is_readable_on_every_surface_it_appears_on_data(); }
    void where_you_are_is_never_read_as_a_verdict()
    {
        QFETCH(int, theme);
        const auto& c = themes()[theme].colors;
        const auto hue_gap = [](const QColor& first, const QColor& second) {
            const int gap = std::abs(first.hsvHue() - second.hsvHue());
            return std::min(gap, 360 - gap);
        };
        // An accent may be warm, but it stays its own colour beside red and amber.
        for (const QColor accent : {c.accent.color(), c.accent_fill.color(), c.accent_fill_hover.color(), c.focus.color(), c.link.color()})
            for (const QColor verdict : {c.error.color(), c.diff_delete.color(), c.score_low.color(), c.warning.color()})
                QVERIFY2(hue_gap(accent, verdict) >= 20, qPrintable(accent.name() + " is too close to " + verdict.name()));
        // A ring around a field and a link sit next to text, where a warm colour reads as invalid or as a warning.
        for (const QColor beside_text : {c.focus.color(), c.link.color()})
            for (const QColor verdict : {c.error.color(), c.warning.color()})
                QVERIFY2(hue_gap(beside_text, verdict) >= 60, qPrintable(beside_text.name() + " is too close to " + verdict.name()));
        // A selected row must not look like a removed row or a warning.
        QVERIFY(c.selection.color().blue() > c.selection.color().red());
        QVERIFY(c.selection.color().rgb() != over(c.diff_delete_row, c.base).rgb());
    }

    void a_score_colour_says_what_the_score_is_worth()
    {
        QCOMPARE(score_tone(100.0, true), TextTone::Partial);
        QCOMPARE(score_tone(99.99, true), TextTone::Partial);
        QCOMPARE(score_tone(49.99, true), TextTone::Differs);
        QCOMPARE(score_tone(100.0), TextTone::Match);
        QCOMPARE(score_tone(99.99), TextTone::Partial);
        QCOMPARE(score_tone(50.0), TextTone::Partial);
        QCOMPARE(score_tone(49.99), TextTone::Differs);
        QCOMPARE(score_tone(std::nullopt), TextTone::Muted);
    }

    void a_primary_button_reads_on_its_fill_data() { text_is_readable_on_every_surface_it_appears_on_data(); }
    void a_primary_button_reads_on_its_fill()
    {
        QFETCH(int, theme);
        apply_theme(themes()[theme].id);
        const auto& c = themes()[theme].colors;
        QWidget window;
        auto* layout = new QVBoxLayout(&window);
        auto* box = new QDialogButtonBox(&window);
        auto* prepare = box->addButton("Prepare", QDialogButtonBox::ActionRole);
        prepare->setDefault(true);
        auto* apply = box->addButton("Apply", QDialogButtonBox::ActionRole);
        set_primary(*apply);
        layout->addWidget(box);
        window.show();
        QVERIFY(QTest::qWaitForWindowExposed(&window));
        QCoreApplication::processEvents();
        const auto close_to = [](QColor a, QColor b) { return std::abs(a.red() - b.red()) + std::abs(a.green() - b.green()) + std::abs(a.blue() - b.blue()) < 48; };
        const auto has_label = [&](QPushButton& button, QColor label) {
            const auto image = button.grab().toImage();
            for (int y = 0; y < image.height(); ++y)
                for (int x = 0; x < image.width(); ++x)
                    if (close_to(image.pixelColor(x, y), label)) return true;
            return false;
        };
        const auto fill = [&](QPushButton& button) { return pixel(button, QPoint(button.width() / 8, button.height() / 2)); };
        // The label is drawn in the colour meant for the fill, and only one button in the step is filled.
        QVERIFY(close_to(fill(*apply), c.accent_fill.color()));
        QVERIFY(has_label(*apply, c.accent_text.color()));
        QVERIFY(!close_to(fill(*prepare), c.accent_fill.color()));
        // With the primary unavailable, the default is the step's blue button.
        apply->setEnabled(false);
        QCoreApplication::processEvents();
        QVERIFY(close_to(fill(*prepare), c.accent_fill.color()));
        QVERIFY(has_label(*prepare, c.accent_text.color()));
    }

    void switching_needs_no_restart_and_reaches_open_widgets()
    {
        QMainWindow window;
        auto* central = new QWidget(&window);
        auto* layout = new QVBoxLayout(central);
        auto* button = new QPushButton("Button", central);
        auto* tone = new QLabel("Warning", central);
        set_text_tone(*tone, TextTone::Warning);
        auto* combo = new QComboBox(central);
        auto* edit = new QLineEdit(central);
        for (QWidget* child : std::initializer_list<QWidget*>{button, tone, combo, edit}) layout->addWidget(child);
        window.setCentralWidget(central);
        window.resize(320, 200);
        window.show();
        QVERIFY(QTest::qWaitForWindowExposed(&window));
        for (const auto& theme : themes()) {
            apply_theme(theme.id);
            QCOMPARE(QString(ui::theme().id), QString(theme.id));
            QCoreApplication::processEvents();
            QCOMPARE(window.palette().color(QPalette::Window), theme.colors.window.color());
            QCOMPARE(button->palette().color(QPalette::ButtonText), theme.colors.text.color());
            QCOMPARE(tone->palette().color(QPalette::WindowText), theme.colors.warning.color());
            QCOMPARE(pixel(*central, QPoint(1, 1)), theme.colors.window.color());
            QCOMPARE(pixel(*button, button->rect().center() - QPoint(button->width() / 3, 0)), theme.colors.control.color());
        }
    }

    void choice_is_saved_in_user_settings_and_an_unknown_one_falls_back()
    {
        const QString other = themes()[1].id;
        choose_theme(other);
        QCOMPARE(QSettings().value("appearance/theme").toString(), other);
        apply_theme({});
        QCOMPARE(QString(ui::theme().id), QString(themes().front().id));
        apply_saved_theme();
        QCOMPARE(QString(ui::theme().id), other);
        QSettings().setValue("appearance/theme", "no-such-theme");
        apply_saved_theme();
        QCOMPARE(QString(ui::theme().id), QString(themes().front().id));
    }

    void every_view_menu_lists_every_theme()
    {
        QMenu view;
        add_theme_menu(view);
        auto* menu = view.findChild<QMenu*>("themeMenu");
        QVERIFY(menu);
        QCOMPARE(menu->actions().size(), static_cast<qsizetype>(themes().size()));
        for (const auto& theme : themes()) {
            auto* action = menu->findChild<QAction*>(QStringLiteral("theme-") + theme.id);
            QVERIFY(action);
            QCOMPARE(action->text(), QString(theme.name));
            action->trigger();
            QCOMPARE(QString(ui::theme().id), QString(theme.id));
            Q_EMIT menu->aboutToShow();
            QVERIFY(action->isChecked());
        }
    }

    void the_style_keeps_controls_compact_and_flat()
    {
        QPushButton button("OK");
        QCOMPARE(button.sizeHint().height(), control_height);
        QCOMPARE(button.sizeHint().width(), button_min_width);
        QScrollBar bar(Qt::Vertical);
        bar.setRange(0, 100);
        bar.setPageStep(10);
        bar.resize(scrollbar_width, 200);
        QCOMPARE(bar.sizeHint().width(), scrollbar_width);
        QStyleOptionSlider option;
        option.initFrom(&bar);
        option.orientation = Qt::Vertical;
        option.minimum = 0; option.maximum = 100; option.pageStep = 10; option.sliderPosition = 50; option.sliderValue = 50;
        option.rect = bar.rect();
        const auto* style = QApplication::style();
        QVERIFY(style->subControlRect(QStyle::CC_ScrollBar, &option, QStyle::SC_ScrollBarAddLine, &bar).isEmpty());
        QVERIFY(style->subControlRect(QStyle::CC_ScrollBar, &option, QStyle::SC_ScrollBarSubLine, &bar).isEmpty());
        const auto slider = style->subControlRect(QStyle::CC_ScrollBar, &option, QStyle::SC_ScrollBarSlider, &bar);
        QVERIFY(slider.top() > 0 && slider.height() >= scrollbar_min_handle);
    }

private:
    QTemporaryDir settings_;
};

QTEST_MAIN(GuiThemeTests)
#include "gui_theme_tests.moc"
