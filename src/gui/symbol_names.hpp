#pragma once

#include <QString>

namespace diffzilla::gui {

// Display text only: callers retain the original symbol for identity, lookup and export.
QString readable_symbol_name(const QString& raw);
// Control characters show as \xNN, because fonts draw them as an empty box. Display only.
QString printable_symbol_name(const QString& raw);
// C decoration supplies a calling convention and byte count, not parameter types.
QString full_symbol_signature(const QString& raw);

} // namespace diffzilla::gui
