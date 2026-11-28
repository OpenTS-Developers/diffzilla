#include "gui_reachability.hpp"
#include "gui_reachability_probe.hpp"
#include "gui/symbol_page.hpp"
#include "gui/project_page.hpp"
#include "gui/linked_exe_page.hpp"
#include "gui/object_page.hpp"
#include "gui/diff_workspace.hpp"
#include <QAbstractButton>
#include <QAbstractItemView>
#include <QAction>
#include <QApplication>
#include <QComboBox>
#include <QContextMenuEvent>
#include <QHeaderView>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QMenuBar>
#include <QMainWindow>
#include <QPlainTextEdit>
#include <QTextBrowser>
#include <QLabel>
#include <QDockWidget>
#include <QProgressBar>
#include <QRegularExpression>
#include <QSet>
#include <QTabBar>
#include <QTabWidget>
#include <QTimer>
#include <algorithm>
#include <stdexcept>
namespace diffzilla::testing::reachability {
namespace {
QString clean(QString text) { return text.replace('\t', ' ').replace('\n', ' ').replace('\r', ' '); }
void merge(Inventory& inventory, Entry entry)
{
    entry.text = clean(entry.text);
    for (auto& previous : inventory)
        if (previous.key() == entry.key()) {
            previous.enabled |= entry.enabled;
            previous.visible |= entry.visible;
            previous.shortcut_active |= entry.shortcut_active;
            if(entry.control)previous.control=entry.control;
            if(!entry.unavailable_reason.isEmpty())previous.unavailable_reason=entry.unavailable_reason;
            return;
        }
    inventory.push_back(std::move(entry));
}
void menu(Inventory& result, const QList<QAction*>& actions, const QString& surface, const QString& place)
{
    for (auto* action : actions) {
        if (action->isSeparator()) continue;
        if (auto* child = action->menu()) {
            if(!child->objectName().isEmpty())merge(result,{surface,place,"menu",child->objectName(),child->title(),{},action->isEnabled(),action->isVisible(),false,child});
            menu(result, child->actions(), surface, place + "/" + child->title());
        }
        else observe_actions(result, {action}, surface, place);
    }
}
}
void observe_actions(Inventory& result, const QList<QAction*>& actions, const QString& surface, const QString& place)
{
    for (auto* action : actions) {
        if (action->isSeparator() || action->menu()) continue;
        if (action->objectName().isEmpty()) {
            // The mapper's unrelated File menu predates the compare inventory.
            // Every mapper baseline entry is named; none can resolve here.
            if(surface=="mapper")continue;
            throw std::runtime_error((surface + ": unnamed action: " + action->text()).toStdString());
        }
        QStringList keys;
        for (const auto& key : action->shortcuts()) keys.push_back(key.toString(QKeySequence::PortableText));
        bool active=false;
        for(auto* owner:action->associatedObjects())if(auto* widget=qobject_cast<QWidget*>(owner);widget&&widget->isVisible()) {
            const auto* focus=QApplication::focusWidget();
            active|=action->shortcutContext()==Qt::WidgetShortcut?widget==focus:
                action->shortcutContext()==Qt::WidgetWithChildrenShortcut?(widget==widget->window()||widget==focus||(focus&&widget->isAncestorOf(focus))):true;
        }
        merge(result, {surface, place, "action", action->objectName(), action->text(), keys.join(';'), action->isEnabled(), action->isVisible(),active&&action->isEnabled(),action,action->isEnabled()?QString{}:action->toolTip()});
    }
}
void observe(Inventory& result, QWidget& root, const QString& surface, const std::function<void(QAction&)>& visit)
{
    if (auto* bar = root.findChild<QMenuBar*>()) menu(result, bar->actions(), surface, "menu");
    observe_actions(result, root.actions(), surface, "shortcut");
    for (auto* widget : root.findChildren<QWidget*>()) {
        bool hidden_page=false;
        for(auto* owner=widget;owner&&owner!=&root;owner=owner->parentWidget()){
            if(auto* workspace=dynamic_cast<gui::DiffWorkspace*>(&root)){
                if(dynamic_cast<gui::SymbolPage*>(owner))hidden_page|=workspace->size()!=gui::DiffWorkspace::Symbol||!owner->isVisibleTo(&root);
                if(dynamic_cast<gui::ProjectPage*>(owner))hidden_page|=workspace->size()!=gui::DiffWorkspace::Project;
                if(dynamic_cast<gui::LinkedExePage*>(owner))hidden_page|=workspace->size()!=gui::DiffWorkspace::LinkedExe;
                if(dynamic_cast<gui::ObjectPage*>(owner))hidden_page|=workspace->size()!=gui::DiffWorkspace::Object;
            }else if(dynamic_cast<gui::SymbolPage*>(owner)||dynamic_cast<gui::ProjectPage*>(owner)||dynamic_cast<gui::LinkedExePage*>(owner)||dynamic_cast<gui::ObjectPage*>(owner))hidden_page|=!owner->isVisibleTo(&root);
        }
        if(hidden_page)continue;
        const auto name = widget->objectName();
        if (name.isEmpty() || name.startsWith("qt_") || name.startsWith("Q") || name=="ScrollLeftButton" || name=="ScrollRightButton") continue;
        if(widget->window()!=root.window() && qobject_cast<QMainWindow*>(widget->window()))continue;
        QString kind, label, keys;
        if (auto* button = qobject_cast<QAbstractButton*>(widget)) { kind = "button"; label = button->text(); keys = button->shortcut().toString(QKeySequence::PortableText); }
        else if (auto* combo = qobject_cast<QComboBox*>(widget)) { kind = "combo"; for(int n=0;n<combo->count();++n) label += combo->itemText(n) + ';'; }
        else if (qobject_cast<QLineEdit*>(widget)) kind = "field";
        else if (auto* tabs = qobject_cast<QTabWidget*>(widget)) { kind = "tabs"; for (int n=0;n<tabs->count();++n) label += tabs->tabText(n) + ';'; }
        else if (auto* bar = qobject_cast<QTabBar*>(widget)) { kind = "tabs"; for (int n=0;n<bar->count();++n) label += bar->tabText(n) + ';'; }
        else if (qobject_cast<QAbstractItemView*>(widget) && !qobject_cast<QHeaderView*>(widget)) kind = "rows";
        else if (name.contains("Chip") || name.contains("Score") || name.contains("Status") || name.contains("Indicator")) kind = "status";
        else if(qobject_cast<QLabel*>(widget)) kind="label";
        else if(qobject_cast<QDockWidget*>(widget)) kind="dock";
        else if(qobject_cast<QProgressBar*>(widget)) kind="progress";
        else if(qobject_cast<QPlainTextEdit*>(widget)||qobject_cast<QTextBrowser*>(widget)) kind="text";
        else if(name.endsWith("Panel"))kind="panel";
        else continue;
        merge(result, {surface, "control", kind, name, label, keys, widget->isEnabled(), probe_visible(widget),widget->isEnabled()&&widget->isVisible(),widget,widget->isEnabled()?QString{}:widget->toolTip()});
        if (probe_visible(widget)&&widget->contextMenuPolicy() == Qt::ActionsContextMenu)
            menu(result, widget->actions(), surface, "context/" + name);
    }
    QList<QPointer<QHeaderView>> headers;
    for (auto* header : root.findChildren<QHeaderView*>())
        headers.push_back(header);
    for (const auto& header : headers)
        if (header && (header->window() == root.window() || !qobject_cast<QMainWindow*>(header->window())) &&
            probe_visible(header) && header->contextMenuPolicy() == Qt::CustomContextMenu)
            observe_provider(result, *header, surface, visit);
}
void observe_provider(Inventory& result, QWidget& provider, const QString& surface, const std::function<void(QAction&)>& visit)
{
    const auto place = "context/" + provider.objectName();
    bool opened = false;
    QString failure;
    QTimer closer;
    closer.setInterval(1);
    QObject::connect(&closer, &QTimer::timeout, &closer, [&] {
        auto* popup = qobject_cast<QMenu*>(QApplication::activePopupWidget());
        if (!popup) return;
        try { menu(result, popup->actions(), surface, place); }
        catch(const std::exception& error) {failure=QString::fromUtf8(error.what());}
        opened = true;
        closer.stop();
        const auto guarded_actions = [](const QList<QAction*>& actions) {
            QList<QPointer<QAction>> guarded;
            for (auto* action : actions)
                guarded.push_back(action);
            return guarded;
        };
        const auto entries = guarded_actions(popup->actions());
        // A real menu activation closes the popup before dispatching its command.
        const QPointer<QMenu> live_popup=popup;
        popup->close();
        if (visit) {
            const std::function<void(const QList<QPointer<QAction>>&)> walk = [&](const auto& actions) {
                for (const auto& action : actions) {
                    if (!action || action->isSeparator())
                        continue;
                    visit(*action);
                    if (action && action->menu())
                        walk(guarded_actions(action->menu()->actions()));
                }
            };
            walk(entries);
        }
        if(live_popup)live_popup->close();
    });
    QPoint at(4,4);
    if (auto* view = qobject_cast<QAbstractItemView*>(&provider); view && !qobject_cast<QHeaderView*>(view)) {
        const auto index = view->currentIndex();
        if (!index.isValid()) throw std::runtime_error((place + ": no fixture row").toStdString());
        at = view->visualRect(index).center();
    }
    closer.start();
    if(provider.contextMenuPolicy()==Qt::ActionsContextMenu){
        auto* target=qobject_cast<QAbstractItemView*>(&provider)?qobject_cast<QAbstractItemView*>(&provider)->viewport():&provider;
        QContextMenuEvent event(QContextMenuEvent::Mouse,at,target->mapToGlobal(at));
        QApplication::sendEvent(target,&event);
    }else QMetaObject::invokeMethod(&provider, "customContextMenuRequested", Qt::DirectConnection, Q_ARG(QPoint, at));
    closer.stop();
    if (!failure.isEmpty()) throw std::runtime_error(failure.toStdString());
    if (!opened) throw std::runtime_error((place + ": provider did not open").toStdString());
}
QString serialize(const Inventory& inventory)
{
    auto rows = inventory;
    std::ranges::sort(rows, {}, &Entry::key);
    QString text = "# surface\\tplace\\tkind\\tobject name\\tlabel\\tshortcuts\\tenabled in fixture\tvisible in fixture\n";
    for (const auto& row : rows) text += row.key() + '\t' + row.text + '\t' + row.shortcuts + '\t' + (row.enabled ? "1" : "0") + '\t' + (row.visible?"1":"0") + '\n';
    return text;
}
Inventory parse(const QString& text)
{
    Inventory result;
    for (const auto& line : text.split('\n')) {
        if (line.isEmpty() || line.startsWith('#')) continue;
        const auto fields = line.split('\t');
        if (fields.size()!=7 && fields.size()!=8) throw std::runtime_error("Invalid action baseline row");
        result.push_back({fields[0],fields[1],fields[2],fields[3],fields[4],fields[5],fields[6]=="1",fields.size()==7||fields[7]=="1"});
    }
    return result;
}
QStringList problems(const Inventory& baseline, const Inventory& actual)
{
    QStringList result;
    QSet<QString> seen;
    for (const auto& entry : baseline) {
        const auto found = std::ranges::find(actual, entry.key(), &Entry::key);
        if (found == actual.end()) { result += "missing: " + entry.key(); continue; }
        seen.insert(found->key());
        if (entry.text != found->text) result += "renamed: " + entry.key();
        if (entry.shortcuts != found->shortcuts) result += "shortcut: " + entry.key();
        if (entry.enabled && !found->enabled) result += "disabled: " + entry.key();
        if (entry.visible && !found->visible) result += "hidden: " + entry.key();
    }
    for (const auto& entry : actual) if (!seen.contains(entry.key())) result += "new: " + entry.key();
    return result;
}
QStringList workspace_problems(const Inventory& baseline, std::span<const gui::WorkspaceAction> mappings,const Inventory& actual)
{
    QStringList result;QSet<QString> checked;
    for(const auto& entry:baseline){const auto key=entry.surface+'/'+entry.kind+'/'+entry.name;if(checked.contains(key))continue;checked.insert(key);
        const auto found=std::ranges::find_if(mappings,[&](const auto& map){return entry.surface==QLatin1String(map.surface)&&entry.kind==QLatin1String(map.kind)&&entry.name==QLatin1String(map.name);});
        if(found==mappings.end()){result<<"unmapped: "+key;continue;}
        const auto surface=found->size==gui::WorkspacePlace::Project?"project":found->size==gui::WorkspacePlace::Object?"object":found->size==gui::WorkspacePlace::Symbol?"symbol":found->size==gui::WorkspacePlace::LinkedExe?"linked":found->size==gui::WorkspacePlace::Mapper?"mapper":found->size==gui::WorkspacePlace::OriginalPair?"original-pair":"apply-names-dialog";
        const auto destination_place=QString::fromLatin1(found->place);QString menu_place;
        if(destination_place.contains("/menu"))menu_place=destination_place.section('/',1);
        else if(QStringList{"File","Edit","Mapping","View","Compare","Build"}.contains(destination_place))menu_place="menu/"+destination_place;
        const bool shortcut_only=destination_place.endsWith("/shortcut");
        if(std::ranges::none_of(actual,[&](const auto& row){const bool mapped_menu=menu_place.isEmpty()||row.place==menu_place||row.place.startsWith(menu_place+'/');const bool mapped_shortcut=!shortcut_only||row.place=="shortcut";const bool informational=row.kind=="status"||row.kind=="label"||row.kind=="text"||row.kind=="progress";const auto context=found->size==gui::WorkspacePlace::Mapper?QString("listingView"):QString::fromLatin1(found->place).section("/context/",1);const bool correct_place=!found->on_demand||(!context.isEmpty()&&(row.place=="context/"+context||row.place.startsWith("context/"+context+"/")));return mapped_menu&&mapped_shortcut&&correct_place&&row.name==QLatin1String(found->destination)&&row.surface==QLatin1String(surface)&&(row.visible||informational||(!row.enabled&&!row.unavailable_reason.isEmpty()));}))result<<"unreachable: "+QString::fromLatin1(found->destination);
    }
    QHash<QString,QString> keys;QSet<QString> duplicate;
    for(const auto& entry:actual)if(entry.kind=="action"&&entry.shortcut_active&&!entry.shortcuts.isEmpty())for(const auto& shortcut:entry.shortcuts.split(';')){
        const auto key=entry.surface+'/'+shortcut;if(keys.contains(key)&&keys.value(key)!=entry.name&&!duplicate.contains(key)){result<<"duplicate shortcut: "+key;duplicate.insert(key);}else keys.insert(key,entry.name);
    }
    return result;
}
}
