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
#ifdef QT_TESTLIB_LIB
#include <QtTest>
#endif
namespace diffzilla::testing::reachability {
inline QString probe_surface(QObject* object) {
    for(auto* at=object;at;at=at->parent()) {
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
    }
    return {};
}
inline bool probe_presented(QObject* object) {
    for(auto* at=object;at;at=at->parent()) {
        const auto name=at->objectName();
        if(dynamic_cast<gui::LinkedImportView*>(at)||dynamic_cast<gui::LinkedResourceView*>(at)||dynamic_cast<gui::LinkedResourceInputsView*>(at))return dynamic_cast<QWidget*>(at)->isVisible();
        if(name=="diffWindow"||name=="imageDiffWindow"||name=="linkedDiffWindow"||name=="originalPairWindow"||
           qobject_cast<gui::MainWindow*>(at)||qobject_cast<gui::DiffWorkspace*>(at))
            return qobject_cast<QWidget*>(at)->isVisible();
    }
    return false;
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
    explicit StateProbe(QString file):QObject(qApp),path(std::move(file)) {}
    void append(QObject* object,bool action,bool enabled,bool visible) {
        const auto surface=probe_surface(object),name=object->objectName();if(surface.isEmpty()||name.isEmpty()||!probe_presented(object))return;
        QString fixture="functional";
#ifdef QT_TESTLIB_LIB
        fixture=QString::fromUtf8(QTest::currentTestFunction()?QTest::currentTestFunction():"cleanup");
        if(const auto* tag=QTest::currentDataTag();tag&&*tag)fixture+=":"+QString::fromUtf8(tag);
#endif
        QString text, shortcuts;
        if (auto* command = qobject_cast<QAction*>(object)) {
            text = command->text();
            QStringList keys;
            for (const auto& key : command->shortcuts())
                keys << key.toString(QKeySequence::PortableText);
            shortcuts = keys.join(';');
        } else if (auto* button = qobject_cast<QAbstractButton*>(object)) {
            text = button->text();
            shortcuts = button->shortcut().toString(QKeySequence::PortableText);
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
        text.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ');
        const auto line=surface+'\t'+name+'\t'+(action?"action":"widget")+'\t'+(enabled?"1":"0")+'\t'+(visible?"1":"0")+'\t'+fixture+'\t'+text+'\t'+shortcuts+'\n';
        if(!seen.contains(line)){seen.insert(line);fresh+=line;}
    }
    void record(QObject* object) {
        if(!probe_presented(object))return;
        if(!initialized.contains(object)){initialized.insert(object);QObject::connect(object,&QObject::destroyed,this,[this,object]{initialized.remove(object);});}
        if(auto* widget=qobject_cast<QWidget*>(object)) {
            if(auto* menu=qobject_cast<QMenu*>(widget))append(widget,false,menu->menuAction()->isEnabled(),menu->menuAction()->isVisible());
            else append(widget,false,widget->isEnabled(),probe_visible(widget));
            for(auto* action:widget->actions())append(action,true,action->isEnabled(),action->isVisible());
        } else if(auto* action=qobject_cast<QAction*>(object))append(action,true,action->isEnabled(),action->isVisible());
    }
    void sample() {
        for (auto* widget : QApplication::allWidgets())
            record(widget);
        for (auto* window : QApplication::topLevelWidgets())
            if (!window->parentWidget())
                for (auto* action : window->findChildren<QAction*>())
                    record(action);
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
    auto* probe=new StateProbe(path);qApp->installEventFilter(probe);
    auto* timer=new QTimer(probe);timer->setInterval(5);
    QObject::connect(timer,&QTimer::timeout,probe,[probe]{probe->sample();});timer->start();
    QObject::connect(qApp,&QCoreApplication::aboutToQuit,probe,[probe]{probe->sample();});
}
Q_COREAPP_STARTUP_FUNCTION(start_probe)
}
