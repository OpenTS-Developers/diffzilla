#pragma once

#include <QColor>
#include <QFont>
#include <QMargins>
#include <QString>

#include <cstdint>
#include <span>

class QGroupBox;
class QPalette;
class QPushButton;
class QToolButton;
class QWidget;

// The one source of the application's look: colours, spacing, row heights, radii and fonts.
// docs/development/design-guide.md says what each token means and how to add a theme.
namespace diffzilla::gui::ui {

// A colour literal that keeps its alpha. Alpha 0 marks a token a theme forgot to set.
struct Rgb {
    std::uint8_t r = 0, g = 0, b = 0, a = 0;
    operator QColor() const { return QColor(r, g, b, a); }
    QColor color() const { return *this; }
};
constexpr Rgb operator""_rgb(unsigned long long value)
{
    return {static_cast<std::uint8_t>(value >> 16), static_cast<std::uint8_t>(value >> 8), static_cast<std::uint8_t>(value), 255};
}
// 0xRRGGBBAA: a tint that the row or panel underneath shows through.
constexpr Rgb operator""_rgba(unsigned long long value)
{
    return {static_cast<std::uint8_t>(value >> 24), static_cast<std::uint8_t>(value >> 16), static_cast<std::uint8_t>(value >> 8), static_cast<std::uint8_t>(value)};
}

inline constexpr int diff_argument_colors = 9;

struct Colors {
    // Surfaces, from the window back to the controls on top of it.
    Rgb window, panel, titlebar, raised, base, input, row_alt;
    Rgb control, control_hover, control_pressed;
    Rgb border, border_strong;
    // Text, by how much it should draw the eye. text_muted must stay readable on every surface.
    Rgb text, text_secondary, text_muted, text_disabled;
    // Blue: where you are and what acts. Never a statement about the data.
    Rgb accent, accent_fill, accent_fill_hover, accent_text, selection, selection_inactive, hover, focus, link;
    // Amber: something is uncertain or needs action. Red: something failed.
    Rgb warning, warning_fill, warning_border, error, error_fill, error_border;
    // The diff: replaced, deleted (target only) and inserted (base only), as in objdiff.
    Rgb diff_replace, diff_delete, diff_insert;
    Rgb diff_delete_row, diff_insert_row, diff_changed_row;
    Rgb diff_args[diff_argument_colors];
    Rgb diff_highlight, diff_highlight_border, diff_branch, mask_fill;
    // A match score, by its value alone.
    Rgb score_full, score_partial, score_low;
    Rgb score_ramp_low, score_ramp_high;
    Rgb score_missing, score_stale;
    // What a listing row holds.
    Rgb kind_code, kind_preview, kind_data, kind_bss, kind_gap, kind_conflict, kind_metadata;
    Rgb kind_preview_row, kind_gap_row, kind_conflict_row;
    // The field a selected listing row is made of, and the operand it refers to.
    Rgb field_a_fill, field_a_text, field_b_fill, field_b_text;
    // An instruction's parts in the listing. They say what a token is, never anything about the mapping.
    Rgb syntax_register, syntax_number, syntax_keyword, syntax_symbol;
    // The coverage strip. Unmapped stays neutral.
    Rgb coverage_matching, coverage_unconfirmed, coverage_excluded, coverage_mapped, coverage_unmapped, coverage_unresolved, coverage_differing, coverage_gap;
};

struct Theme {
    const char* id;
    const char* name;
    bool dark;
    Colors colors;
};

// Every shipped theme, in menu order. The first is the default.
std::span<const Theme> themes();
// The theme in use, which is the default until a theme is applied.
const Theme& theme();
// Points the tokens at a theme without touching the application's style or palette.
// An unknown id selects the default theme.
void select_theme(const QString& id);
inline const Colors& colors() { return theme().colors; }

// A widget's or cell's text colour by what it says. The colour follows theme changes.
enum class TextTone { Default, Secondary, Muted, Warning, Error, Match, Partial, Differs };
QColor tone_color(TextTone tone);
void set_text_tone(QWidget& widget, TextTone tone);
// The one button that completes what this window or step is for. Everything else stays neutral.
void set_primary(QPushButton& button);
// A primary button and the menu button right of it, drawn as one split button. Put them side by side with no gap.
void set_primary_split(QPushButton& button, QToolButton& menu);
// A small button that puts a token such as {object} into a field. Unset: the token has no value here.
void set_chip(QPushButton& button, bool unset = false);
// A flat toggle that opens or closes a section of a form.
void set_section_toggle(QToolButton& toggle);
// A group box drawn as a notice: an accent bar down its left edge and its title in bold inside the box.
void set_notice(QGroupBox& box);

// How far apart things sit. Prefer the named margins below when one fits.
inline constexpr int no_spacing = 0;
inline constexpr int spacing_tight = 2;
inline constexpr int spacing_compact = 4;
inline constexpr int spacing_row = 6;
inline constexpr int spacing_group = 10;
inline constexpr int spacing_section = 16;
// Shared compatibility names for code that talks about what the gap is for.
inline constexpr int compact_spacing = spacing_compact;
inline constexpr int section_spacing = spacing_group;
inline constexpr int criteria_column_spacing = 14;

inline constexpr QMargins flush_margins{0, 0, 0, 0};
inline constexpr QMargins chip_margins{6, 1, 6, 1};
inline constexpr QMargins banner_margins{10, 5, 10, 5};
// Across a window, under its menu bar.
inline constexpr QMargins header_margins{10, 5, 10, 5};
// A two-sided header. Its right margin is the scrollbar's width, so its columns are the table's.
inline constexpr QMargins compare_header_margins{0, 5, 10, 5};
inline constexpr QMargins header_text_margins{6, 0, 0, 0};
inline constexpr QMargins bar_margins{10, 3, 10, 3};
inline constexpr QMargins panel_margins{10, 4, 10, 4};
// Inside a dock or a small form.
inline constexpr QMargins compact_margins{4, 4, 4, 4};
inline constexpr QMargins picker_margins{0, 8, 0, 8};
// Text above a table, level with the text in its cells.
inline constexpr QMargins cell_margins{6, 4, 6, 4};
inline constexpr QMargins cell_bottom_margins{6, 0, 6, 4};
inline constexpr QMargins filter_margins{0, 0, 10, 2};
inline constexpr QMargins top_gap_margins{0, 4, 0, 0};
inline constexpr QMargins sidebar_margins{6, 6, 0, 0};
inline constexpr QMargins status_item_margins{4, 3, 4, 3};
// Around the content of a dialog that asks one question or edits one setup.
inline constexpr QMargins dialog_margins{16, 14, 16, 12};
// Inside a framed block of code text, such as a command.
inline constexpr QMargins code_block_margins{8, 4, 8, 4};
// Inside a notice, right of its accent bar and under its title.
inline constexpr QMargins notice_margins{10, 6, 10, 10};
// Above a section header in a form, in addition to the row spacing.
inline constexpr QMargins section_header_margins{0, 6, 0, 0};

// Row heights in device-independent pixels.
inline constexpr int diff_row_height = 19;
inline constexpr int diff_call_row_height = 2 * diff_row_height;
inline constexpr int result_row_height = 22;
inline constexpr int symbol_row_height = 20;
// A table row that holds a control such as a combo box.
inline constexpr int control_row_height = 30;
inline constexpr int control_height = 24;
inline constexpr int menu_item_height = 24;
// Space a text row keeps around its font's height.
inline constexpr int row_text_padding = 6;
inline constexpr int cell_padding_left = 6;
inline constexpr int cell_padding_right = 4;
inline constexpr int text_panel_height = 150;
inline constexpr int compact_text_height = 100;
inline constexpr int tall_text_height = 210;
inline constexpr int summary_max_height = 260;
inline constexpr int coverage_strip_height = 16;
inline constexpr int button_min_width = 64;
// Keep saved Build dock layouts stable when Advanced is collapsed.
inline constexpr int build_panel_min_width = 640;
inline constexpr int build_panel_min_height = 348;
// A name that elides still shows this many average characters of its font.
inline constexpr int name_min_characters = 10;
// A symbol name in a menu label is cut in the middle beyond this many characters.
inline constexpr int menu_name_characters = 48;
// A build error on a banner is cut beyond this many characters. The banner's tooltip and the build output have it all.
inline constexpr int banner_error_characters = 180;
// A name column fits its widest name up to this many average characters. A longer name is cut at the end, and
// the column can be dragged wider.
inline constexpr int name_column_max_characters = 60;
inline constexpr int filter_width = 280;
inline constexpr int short_field_width = 160;
inline constexpr int sidebar_min_width = 300;
inline constexpr int listing_min_width = 560;
inline constexpr int listing_min_rows = 4;
inline constexpr int names_review_min_rows = 8;
inline constexpr int welcome_button_width = 200;
inline constexpr int cursor_line_width = 520;
inline constexpr int dialog_min_width = 560;
inline constexpr int wide_review_width = 800;
inline constexpr int path_field_width = 420;
// A longer tooltip is shown wrapped.
inline constexpr int tooltip_wrap_length = 60;
inline constexpr int scrollbar_min_handle = 24;

inline constexpr int radius_control = 3;
inline constexpr int radius_chip = 8;
inline constexpr int border_width = 1;
// The accent bar down the left edge of a notice.
inline constexpr int notice_bar_width = 3;
inline constexpr int scrollbar_width = 10;
inline constexpr int indicator_size = 14;
inline constexpr int splitter_width = 5;
inline constexpr int icon_size = 16;
inline constexpr int combo_arrow_width = 20;
// The dot beside a score that cannot be trusted yet.
inline constexpr int uncertain_mark_width = 8;
inline constexpr double uncertain_mark_radius = 2.5;

// Fonts by what they show. The families are tried in order so every OS gets a close match.
inline constexpr double ui_font_points = 9;
inline constexpr double code_font_points = 10;
inline constexpr double title_font_step = 1;
inline constexpr double heading_font_points = 18;
QFont ui_font();
QFont code_font();
// A name or heading in the given font: heavier and one step larger.
QFont title_font(const QFont& base);
QFont bold_font(const QFont& base);
// The one large heading, on the welcome page.
QFont heading_font(const QFont& base);

// Contrast as WCAG defines it, for the theme tests and for anything computing a fallback.
double contrast(const QColor& first, const QColor& second);
QColor mix(const QColor& first, const QColor& second, double amount);
// The colour a translucent token shows over a surface.
QColor over(const QColor& top, const QColor& surface);

} // namespace diffzilla::gui::ui

namespace diffzilla::gui {

// Installs the style and palette and switches every open window, with no restart.
// An unknown id selects the default theme.
void apply_theme(const QString& id);
// Applies the theme saved in the user's settings. The DIFFZILLA_THEME variable overrides it for tests and captures.
void apply_saved_theme();
// Applies the theme and remembers it in the user's settings, never in a project.
void choose_theme(const QString& id);

} // namespace diffzilla::gui
