#pragma once

#include "theme.hpp"

#include <QPalette>

class QStyle;

namespace diffzilla::gui {

// Fusion underneath, so widgets look the same on every OS, with its controls redrawn from the tokens.
QStyle* create_theme_style();
QPalette theme_palette(const ui::Theme& theme);

} // namespace diffzilla::gui
