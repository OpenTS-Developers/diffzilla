#pragma once

#include <QIcon>

namespace diffzilla::gui {

// Referenced explicitly so the resource object is retained in static-library builds.
void ensure_icons_initialized();
QIcon application_icon();

// Prefer the desktop theme. The painted fallback reads the application palette on
// each render, including disabled/selected modes, and supports high-DPI pixmaps.
QIcon undo_icon();
QIcon redo_icon();

} // namespace diffzilla::gui
