#pragma once
class QWidget;
class QString;
namespace diffzilla::gui
{
class Session;
void import_names_list(Session &, QWidget &);
void show_names_list_review(Session &, QWidget &, const QString& path);
}
