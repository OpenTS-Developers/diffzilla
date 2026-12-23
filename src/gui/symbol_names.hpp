#pragma once

#include <QString>

#include <utility>

namespace diffzilla::gui {

// Whether main_ and _count are shown as main and count. Only the compiler of the open project says that the underscore isn't
// part of such a name. One project is open at a time, so this is for the whole program. C++ names need no such setting.
void use_watcom_c_names(bool use);

// Display text only: callers retain the original symbol for identity, lookup and export.
QString readable_symbol_name(const QString& raw);
// For two names shown together. Different names can read the same, such as _foo@8 and @foo@8; then both stay raw.
std::pair<QString, QString> readable_symbol_names(const QString& first, const QString& second);
// Control characters show as \xNN, because fonts draw them as an empty box. Display only.
QString printable_symbol_name(const QString& raw);
// C decoration supplies a calling convention and byte count, not parameter types.
QString full_symbol_signature(const QString& raw);

} // namespace diffzilla::gui
