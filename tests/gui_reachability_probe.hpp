#pragma once
// Observes real functional-test states without changing controls or scheduling work.
#include "gui/window.hpp"
#include "gui/diff_workspace.hpp"
#include "gui/linked_import_view.hpp"
#include "gui/linked_resource_view.hpp"
#include "gui/linked_resource_inputs_view.hpp"
#include <QAction>
#include <QApplication>
#include <QAbstractButton>
#include <QComboBox>
#include <QFile>
#include <QMenu>
#include <QTabBar>
#include <QTabWidget>
#include <QEvent>
#include <utility>
#include <memory>
#include <QSet>
#include <QTimer>
#include <QHash>
#include <QVarLengthArray>
#include <optional>
#include <cstdio>
#ifdef QT_TESTLIB_LIB
#include <QtTest>
#endif
namespace diffzilla::testing::reachability {
// The surface one object decides by itself, or nothing when its parent decides.
inline std::optional<QString> probe_surface_here(QObject* at) {
    const auto name=at->objectName();
    if(name=="diffWindow")return "diff";
    if(name=="imageDiffWindow")return "image";
    if(name=="linkedDiffWindow")return "linked";
    if(auto* workspace=qobject_cast<gui::DiffWorkspace*>(at))
        return workspace->size()==gui::DiffWorkspace::LinkedExe?"linked":
               workspace->size()==gui::DiffWorkspace::Project?"image":"diff";
    if(name=="originalPairWindow")return "original-pair";
    if(dynamic_cast<gui::LinkedImportView*>(at)||dynamic_cast<gui::LinkedResourceView*>(at)||dynamic_cast<gui::LinkedResourceInputsView*>(at))return "linked";
    if(qobject_cast<gui::MainWindow*>(at))return "mapper";
    return std::nullopt;
}
// Whether one object decides it is presented, or nothing when its parent decides.
inline std::optional<bool> probe_presented_here(QObject* at) {
    const auto name=at->objectName();
    if(dynamic_cast<gui::LinkedImportView*>(at)||dynamic_cast<gui::LinkedResourceView*>(at)||dynamic_cast<gui::LinkedResourceInputsView*>(at))return dynamic_cast<QWidget*>(at)->isVisible();
    if(name=="diffWindow"||name=="imageDiffWindow"||name=="linkedDiffWindow"||name=="originalPairWindow"||
       qobject_cast<gui::MainWindow*>(at)||qobject_cast<gui::DiffWorkspace*>(at))
        return qobject_cast<QWidget*>(at)->isVisible();
    return std::nullopt;
}
// The answer of the nearest object that decides. A cache, when given, is shared by the walks of one sample,
// during which nothing changes, so siblings do not walk the same ancestors again.
template<typename T, typename Here>
T probe_nearest(QObject* object, Here here, T otherwise, QHash<QObject*, T>* cache) {
    QVarLengthArray<QObject*, 32> walked;
    T answer=otherwise;
    for(auto* at=object;at;at=at->parent()) {
        if(cache)if(const auto known=cache->constFind(at);known!=cache->cend()){answer=*known;break;}
        walked.push_back(at);
        if(const auto decided=here(at)){answer=*decided;break;}
    }
    if(cache)for(auto* at:walked)cache->insert(at,answer);
    return answer;
}
inline QString probe_surface(QObject* object, QHash<QObject*, QString>* cache=nullptr) {
    return probe_nearest<QString>(object, probe_surface_here, {}, cache);
}
inline bool probe_presented(QObject* object, QHash<QObject*, bool>* cache=nullptr) {
    return probe_nearest<bool>(object, probe_presented_here, false, cache);
}
// Visibility inside an Options window is conditional on opening that window.
// The inventory fixture opens each such window through its real action.
inline bool probe_visible(QWidget* widget) {
    return widget->isVisibleTo(widget->window()) && !widget->isHidden();
}
#ifdef QT_TESTLIB_LIB
class EffectReceipt {
public:
    explicit EffectReceipt(QAction* action) { watch(action, &QAction::triggered, "action"); }
    explicit EffectReceipt(QAbstractButton* button) { watch(button, &QAbstractButton::clicked, "button"); }
    explicit EffectReceipt(QComboBox* combo) { watch(combo, &QComboBox::currentIndexChanged, "combo"); }

    void write(const QString& detail) const
    {
        const auto path = qEnvironmentVariable("DIFFZILLA_ACTION_EFFECT_PROBE");
        if (path.isEmpty())
            return;
        if (!fired_ || surface_.isEmpty() || detail.isEmpty())
            qFatal("Action effect fixture did not trigger an enabled control");
        QFile out(path);
        if (!out.open(QIODevice::WriteOnly | QIODevice::Append))
            qFatal("Cannot write action effect fixture evidence");
        out.write((surface_ + '/' + kind_ + '/' + name_ + "\teffect\t" + detail + '\n').toUtf8());
    }

private:
    template<typename Control, typename Signal>
    void watch(Control* control, Signal signal, QString kind)
    {
        if (!control || !control->isEnabled() || qEnvironmentVariableIsEmpty("DIFFZILLA_ACTION_EFFECT_PROBE"))
            return;
        const auto surface = probe_surface(control);
        if (surface == "diff" || surface == "image" || surface == "linked") {
            bool workspace = false;
            for (auto* at = static_cast<QObject*>(control); at; at = at->parent())
                workspace |= qobject_cast<gui::DiffWorkspace*>(at) != nullptr;
            if (!workspace)
                return;
        }
        surface_ = surface == "diff" ? "symbol" : surface == "image" ? "project" : surface;
        kind_ = std::move(kind);
        name_ = control->objectName();
        QObject::connect(control, signal, &connection_, [this] { fired_ = true; });
    }
    QObject connection_;
    QString surface_, kind_, name_;
    bool fired_ = false;
};
#endif
class StateProbe final : public QObject {
public:
    QString path;QSet<QString> seen;QSet<QObject*> initialized;QStringList fresh;
    // Filled during one sample only; events between samples walk without them.
    QHash<QObject*,QString> surfaces;QHash<QObject*,bool> presented;bool sampling=false;
    struct Inputs {
        QString surface,name,fixture,text;QList<QKeySequence> keys;bool action,enabled,visible;
        bool operator==(const Inputs&) const = default;
    };
    // An address reused by a new object only matters when its inputs differ, and then the line is made.
    QHash<QObject*,Inputs> lines;
    explicit StateProbe(QString file):QObject(qApp),path(std::move(file)) {}
    QString surface_of(QObject* object){return probe_surface(object,sampling?&surfaces:nullptr);}
    bool presented_now(QObject* object){return probe_presented(object,sampling?&presented:nullptr);}
    void append(QObject* object,bool action,bool enabled,bool visible) {
        // The name first: most widgets have none.
        const auto name=object->objectName();if(name.isEmpty())return;
        const auto surface=surface_of(object);if(surface.isEmpty()||!presented_now(object))return;
        QString fixture="functional";
#ifdef QT_TESTLIB_LIB
        fixture=QString::fromUtf8(QTest::currentTestFunction()?QTest::currentTestFunction():"cleanup");
        if(const auto* tag=QTest::currentDataTag();tag&&*tag)fixture+=":"+QString::fromUtf8(tag);
#endif
        QString text;
        QList<QKeySequence> keys;
        if (auto* command = qobject_cast<QAction*>(object)) {
            text = command->text();
            keys = command->shortcuts();
        } else if (auto* button = qobject_cast<QAbstractButton*>(object)) {
            text = button->text();
            keys = {button->shortcut()};
        } else if (auto* menu = qobject_cast<QMenu*>(object)) {
            text = menu->title();
        } else if (auto* combo = qobject_cast<QComboBox*>(object)) {
            for (int n = 0; n < combo->count(); ++n)
                text += combo->itemText(n) + ';';
        } else if (auto* tabs = qobject_cast<QTabWidget*>(object)) {
            for (int n = 0; n < tabs->count(); ++n)
                text += tabs->tabText(n) + ';';
        } else if (auto* bar = qobject_cast<QTabBar*>(object)) {
            for (int n = 0; n < bar->count(); ++n)
                text += bar->tabText(n) + ';';
        }
        // The same inputs as this object's last line make the same line, which seen already has.
        Inputs inputs{surface,name,fixture,text,keys,action,enabled,visible};
        if(auto last=lines.find(object);last!=lines.end()){if(*last==inputs)return;*last=inputs;}
        else lines.insert(object,inputs);
        QString shortcuts;
        if (qobject_cast<QAbstractButton*>(object))
            shortcuts = keys.front().toString(QKeySequence::PortableText);
        else {
            QStringList parts;
            for (const auto& key : keys)
                parts << key.toString(QKeySequence::PortableText);
            shortcuts = parts.join(';');
        }
        text.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ');
        const auto line=surface+'\t'+name+'\t'+(action?"action":"widget")+'\t'+(enabled?"1":"0")+'\t'+(visible?"1":"0")+'\t'+fixture+'\t'+text+'\t'+shortcuts+'\n';
        if(!seen.contains(line)){seen.insert(line);fresh+=line;}
    }
    void record(QObject* object) {
        // An unnamed widget without actions writes no line, and only actions are looked up in initialized.
        if(auto* widget=qobject_cast<QWidget*>(object);widget&&widget->objectName().isEmpty()&&widget->actions().isEmpty())return;
        // An unnamed action already in initialized has nothing left to record.
        if(!qobject_cast<QWidget*>(object)&&object->objectName().isEmpty()&&initialized.contains(object))return;
        if(!presented_now(object))return;
        if(!initialized.contains(object)){initialized.insert(object);QObject::connect(object,&QObject::destroyed,this,[this,object]{initialized.remove(object);});}
        if(auto* widget=qobject_cast<QWidget*>(object)) {
            if(auto* menu=qobject_cast<QMenu*>(widget))append(widget,false,menu->menuAction()->isEnabled(),menu->menuAction()->isVisible());
            else append(widget,false,widget->isEnabled(),probe_visible(widget));
            for(auto* action:widget->actions())append(action,true,action->isEnabled(),action->isVisible());
        } else if(auto* action=qobject_cast<QAction*>(object))append(action,true,action->isEnabled(),action->isVisible());
    }
    void sample() {
        sampling=true;
        for (auto* widget : QApplication::allWidgets())
            record(widget);
        for (auto* window : QApplication::topLevelWidgets())
            if (!window->parentWidget())
                for (auto* action : window->findChildren<QAction*>())
                    record(action);
        sampling=false;surfaces.clear();presented.clear();
        if(!fresh.empty()){QFile out(path);if(!out.open(QIODevice::WriteOnly|QIODevice::Append))qFatal("Cannot write reachability observations");out.write(fresh.join("").toUtf8());fresh.clear();}
    }
    bool eventFilter(QObject* object,QEvent* event) override {
        if(event->type()==QEvent::ActionChanged) {
            if(auto* widget=qobject_cast<QWidget*>(object))for(auto* action:widget->actions())if(initialized.contains(action))record(action);
            if(initialized.contains(object)&&qobject_cast<QAction*>(object))record(object);
        } else if(event->type()==QEvent::EnabledChange||event->type()==QEvent::Show||event->type()==QEvent::Hide)record(object);
        return false;
    }
};
inline void start_probe() {
    const auto path=qEnvironmentVariable("DIFFZILLA_ACTION_PROBE");if(path.isEmpty())return;
    static bool installed=false;if(std::exchange(installed,true))return;
    // A marker that the application object exists, for a fixture that ends before QtTest writes anything.
    std::fprintf(stderr,"Reachability probe started in process %lld\n",static_cast<long long>(QCoreApplication::applicationPid()));std::fflush(stderr);
    auto* probe=new StateProbe(path);qApp->installEventFilter(probe);
    auto* timer=new QTimer(probe);timer->setInterval(5);
    QObject::connect(timer,&QTimer::timeout,probe,[probe]{probe->sample();});timer->start();
    QObject::connect(qApp,&QCoreApplication::aboutToQuit,probe,[probe]{probe->sample();});
}
Q_COREAPP_STARTUP_FUNCTION(start_probe)
}
