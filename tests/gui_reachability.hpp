#pragma once
#include <QStringList>
#include <QVector>
#include <QPointer>
#include <functional>
#include "gui/workspace_actions.hpp"
class QWidget;
class QAction;
namespace diffzilla::testing::reachability {
struct Entry {
    QString surface, place, kind, name, text, shortcuts;
    bool enabled = false;
    bool visible = true;
    bool shortcut_active = true;
    QPointer<QObject> control;
    QString unavailable_reason;
    QString key() const { return surface + '\t' + place + '\t' + kind + '\t' + name; }
};
using Inventory = QVector<Entry>;
void observe(Inventory&, QWidget&, const QString& surface, const std::function<void(QAction&)>& visit = {});
void observe_actions(Inventory&, const QList<QAction*>&, const QString& surface, const QString& place);
void observe_provider(Inventory&, QWidget&, const QString& surface, const std::function<void(QAction&)>& visit = {});
QString serialize(const Inventory&);
Inventory parse(const QString&);
QStringList problems(const Inventory& baseline, const Inventory& actual);
QStringList workspace_problems(const Inventory&, std::span<const gui::WorkspaceAction>, const Inventory&);
}
