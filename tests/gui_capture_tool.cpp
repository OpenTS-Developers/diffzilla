#include "diff_link_symbol_fixture.hpp"
#include "diff_padding_fixture.hpp"
#include "workspace_figures_fixture.hpp"
// Renders the real windows over the project from tools/make_gui_fixture.py and
// writes PNGs plus a JSON inventory of what is on screen. Used for before/after
// reviews of the presentation. Preferences stay in a temporary directory.
#include "gui/build_panel.hpp"
#include "gui/diff_rows.hpp"
#include "diff_score_deltas.hpp"
#include "gui/listing_models.hpp"
#include "gui/output_read_coordinator.hpp"
#include "gui/theme.hpp"
#include "gui/window.hpp"
#include "diffzilla/image.hpp"
#include "diffzilla/coff.hpp"
#include "diffzilla/metadata.hpp"

#include <QAbstractButton>
#include <QAbstractItemView>
#include <QAction>
#include <QApplication>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QContextMenuEvent>
#include <QCheckBox>
#include <QDockWidget>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QFileDialog>
#include <QHelpEvent>
#include <QGroupBox>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMainWindow>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QRegularExpression>
#include <QPushButton>
#include <QScreen>
#include <QScrollArea>
#include <QScrollBar>
#include <QSet>
#include <QSettings>
#include <QSplitter>
#include <QTabBar>
#include <QTabWidget>
#include <QToolButton>
#include <QTableView>
#include <QTreeView>
#include <QTreeWidget>
#include <QTemporaryDir>
#include <QTextBrowser>
#include <QTimer>
#include <QToolBar>
#include <QToolTip>
#include <QtTest>
#include <iostream>
#include <thread>
#include "gui_compare_access.hpp"
#include "gui_workspace_fixture.hpp"
#include "gui/diff_workspace.hpp"
#include "gui/linked_image_view.hpp"
#include "diff_linked_todo.hpp"
#include "gui/object_tree_model.hpp"
#include "gui/object_treemap.hpp"
#include "gui/reference_browser.hpp"
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
namespace compare = diffzilla::testing::compare;

using namespace diffzilla;
using namespace diffzilla::gui;

namespace {
QString out_dir;
QString root_dir;
QString inventory_dir;

QString clip(QString value, int size = 240)
{
    value.replace('\n', " / ");
    return value.size() > size ? value.left(size) + "…" : value;
}
QJsonObject describe(QWidget& widget, QWidget& top)
{
    const auto at = widget.mapTo(&top, QPoint(0, 0));
    QJsonObject item{{"class", widget.metaObject()->className()},
                     {"name", widget.objectName()},
                     {"x", at.x()},
                     {"y", at.y()},
                     {"w", widget.width()},
                     {"h", widget.height()},
                     {"minw", widget.minimumSizeHint().width()},
                     {"minh", widget.minimumSizeHint().height()},
                     {"enabled", widget.isEnabled()}};
    if (const auto* button = qobject_cast<QAbstractButton*>(&widget)) item["text"] = clip(button->text());
    if (const auto* label = qobject_cast<QLabel*>(&widget)) item["text"] = clip(label->text());
    if (const auto* line = qobject_cast<QLineEdit*>(&widget)) {
        item["text"] = clip(line->text());
        item["placeholder"] = line->placeholderText();
    }
    if (const auto* combo = qobject_cast<QComboBox*>(&widget)) {
        item["text"] = combo->currentText();
        QJsonArray choices;
        for (int n = 0; n < qMin(combo->count(), 16); ++n) choices.push_back(combo->itemText(n));
        item["choices"] = choices;
    }
    if (const auto* box = qobject_cast<QGroupBox*>(&widget)) item["text"] = box->title();
    if (const auto* dock = qobject_cast<QDockWidget*>(&widget)) item["text"] = dock->windowTitle();
    if (const auto* tabs = qobject_cast<QTabBar*>(&widget)) {
        QJsonArray names;
        for (int n = 0; n < tabs->count(); ++n) names.push_back(tabs->tabText(n));
        item["tabs"] = names;
    }
    if (const auto* text = qobject_cast<QPlainTextEdit*>(&widget)) item["text"] = clip(text->toPlainText());
    if (!widget.toolTip().isEmpty()) item["tooltip"] = clip(widget.toolTip());
    return item;
}
void collect_actions(QMenu& menu, const QString& path, QJsonArray& out)
{
    for (auto* action : menu.actions()) {
        if (action->isSeparator()) continue;
        const auto name = path + " > " + action->text();
        if (action->menu()) {
            collect_actions(*action->menu(), name, out);
            continue;
        }
        out.push_back(QJsonObject{{"path", name},
                                  {"object", action->objectName()},
                                  {"shortcut", action->shortcut().toString()},
                                  {"checkable", action->isCheckable()},
                                  {"checked", action->isChecked()},
                                  {"enabled", action->isEnabled()}});
    }
}
void settle(int ms = 200)
{
    QTest::qWait(ms);
    QApplication::processEvents();
}
// Sleeps of qWait would count against a run that is passed between threads thousands of times.
bool wait_for(const std::function<bool()>& condition, int ms = 20000)
{
    QEventLoop loop;
    QTimer poll;
    QObject::connect(&poll, &QTimer::timeout, &loop, [&] { if (condition()) loop.quit(); });
    poll.start(50);
    QTimer::singleShot(ms, &loop, &QEventLoop::quit);
    if (!condition()) loop.exec();
    return condition();
}
void application_state(Qt::ApplicationState state)
{
    QMetaObject::invokeMethod(qApp, "applicationStateChanged", Qt::DirectConnection, Q_ARG(Qt::ApplicationState, state));
}
void activate() { application_state(Qt::ApplicationActive); }
// Saves the picture and the inventory of everything visible inside the window.
void capture(QWidget& top, const QString& name, int delay = 200)
{
    // Monitors can differ in scale, and new windows open on whichever has focus.
    if (auto* screen = QGuiApplication::primaryScreen(); top.screen() != screen) top.move(screen->availableGeometry().topLeft());
    // DIFFZILLA_CAPTURE_SIZE=WxH shows the main windows at that size, to check a small window or 1080p.
    QSize requested;
    if (const auto size = qEnvironmentVariable("DIFFZILLA_CAPTURE_SIZE").split('x'); size.size() == 2 &&
        (qobject_cast<QMainWindow*>(&top) || (!inventory_dir.isEmpty() && top.isWindow() &&
         !qobject_cast<QDialog*>(&top) && !qobject_cast<QMenu*>(&top) && top.windowType() != Qt::ToolTip))) {
        requested = QSize(size[0].toInt(), size[1].toInt());
        top.resize(requested);
    }
    settle(delay);
    top.repaint();
    QApplication::processEvents();
    // The review viewport exposes any window minimum that exceeds the requested size.
    auto picture = !inventory_dir.isEmpty() && requested.isValid() &&
        top.rect().contains(QRect(QPoint{}, requested)) ? top.grab(QRect(QPoint{}, requested)) : top.grab();
    bool frame_shown = false;
    if (qobject_cast<QDialog*>(&top) && top.screen()) {
        const auto frame = top.frameGeometry();
        const int title_height = top.geometry().top() - frame.top();
        if (title_height > top.geometry().left() - frame.left()) {
            const auto decorated = top.screen()->grabWindow(0, frame.x(), frame.y(), frame.width(), frame.height());
            if (!decorated.isNull()) {
                picture = decorated;
                frame_shown = true;
            }
        }
    }
    if (!picture.save(QDir(out_dir).filePath(name + ".png"))) std::cerr << "cannot save " << name.toStdString() << "\n";
    QJsonArray widgets;
    QJsonObject counts;
    for (auto* widget : top.findChildren<QWidget*>()) {
        if (!widget->isVisibleTo(&top) || widget->window() != &top) continue;
        const bool controls = qobject_cast<QAbstractButton*>(widget) || qobject_cast<QLabel*>(widget) ||
                              qobject_cast<QLineEdit*>(widget) || qobject_cast<QComboBox*>(widget) ||
                              qobject_cast<QAbstractItemView*>(widget) || qobject_cast<QPlainTextEdit*>(widget) ||
                              qobject_cast<QTabBar*>(widget) || qobject_cast<QDockWidget*>(widget) ||
                              qobject_cast<QGroupBox*>(widget) || qobject_cast<QToolBar*>(widget) ||
                              qobject_cast<QMenuBar*>(widget);
        if (!controls) continue;
        const auto kind = QString(widget->metaObject()->className());
        counts[kind] = counts[kind].toInt() + 1;
        widgets.push_back(describe(*widget, top));
    }
    QJsonArray tall;
    for (auto* widget : top.findChildren<QWidget*>()) {
        if (widget->window() != &top || widget->isHidden() || widget->minimumSizeHint().height() < 120) continue;
        tall.push_back(QJsonObject{{"class", widget->metaObject()->className()}, {"name", widget->objectName()}, {"minh", widget->minimumSizeHint().height()},
                                   {"minw", widget->minimumSizeHint().width()}, {"parent", widget->parentWidget() ? widget->parentWidget()->metaObject()->className() : ""},
                                   {"parent_name", widget->parentWidget() ? widget->parentWidget()->objectName() : QString{}}});
    }
    QJsonArray menus;
    if (auto* window = qobject_cast<QMainWindow*>(&top); window && window->menuBar()) {
        for (auto* action : window->menuBar()->actions())
            if (action->menu()) collect_actions(*action->menu(), action->text(), menus);
    }
    QJsonArray tab_order;
    for (auto* at = top.nextInFocusChain(); at && at != &top; at = at->nextInFocusChain())
        if (at->isVisibleTo(&top) && at->isEnabled() && at->window() == &top && (at->focusPolicy() & Qt::TabFocus))
            tab_order.push_back(at->objectName().isEmpty() ? QString(at->metaObject()->className()) : at->objectName());
    QJsonObject report{{"name", name},
                       {"title", top.windowTitle()},
                       {"frame_shown", frame_shown},
                       {"width", top.width()},
                       {"height", top.height()},
                       {"counts", counts},
                       {"widgets", widgets},
                       {"tall", tall},
                       {"menu_actions", menus},
                       {"tab_order", tab_order}};
    QFile file(QDir(inventory_dir.isEmpty() ? out_dir : inventory_dir).filePath(name + ".json"));
    if (file.open(QIODevice::WriteOnly)) file.write(QJsonDocument(report).toJson());
    std::cout << name.toStdString() << ": " << widgets.size() << " visible items, " << top.width() << "x" << top.height()
              << "\n";
}
// Runs a trigger that may open a modal or modeless window, captures it, closes it.
void capture_window_from(QWidget& scope, const std::function<void()>& trigger, const QString& name, int settle_ms = 500)
{
    QSet<QWidget*> before;
    for (auto* widget : QApplication::topLevelWidgets())
        if (widget->isVisible()) before.insert(widget);
    bool done = false;
    int ticks = 0;
    QTimer poll;
    QObject::connect(&poll, &QTimer::timeout, &scope, [&] {
        QWidget* found = nullptr;
        for (auto* widget : QApplication::topLevelWidgets())
            if (widget->isVisible() && !before.contains(widget) && !qobject_cast<QMenu*>(widget)) found = widget;
        if (found) {
            poll.stop();
            QTimer::singleShot(settle_ms, found, [&, found] {
                capture(*found, name);
                if (auto* dialog = qobject_cast<QDialog*>(found)) dialog->reject();
                else found->close();
                done = true;
            });
        } else if (++ticks > 120) {
            poll.stop();
            std::cout << name.toStdString() << ": nothing opened\n";
            done = true;
        }
    });
    poll.start(50);
    trigger();
    wait_for([&] { return done; }, 30000);
    settle(100);
}
template <class T> T* child(QObject& scope, const char* name)
{
    auto* value = scope.findChild<T*>(name);
    if (!value) std::cout << "missing control " << name << "\n";
    return value;
}
void click(QObject& scope, const char* name, QWidget& window, const QString& capture_name)
{
    auto* button = child<QAbstractButton>(scope, name);
    if (!button) return;
    if (!button->isEnabled()) {
        std::cout << capture_name.toStdString() << ": " << name << " disabled\n";
        return;
    }
    capture_window_from(window, [button] { button->click(); }, capture_name);
}
void trigger(QObject& scope, const char* name, QWidget& window, const QString& capture_name)
{
    auto* action = child<QAction>(scope, name);
    if (!action) return;
    if (!action->isEnabled()) {
        std::cout << capture_name.toStdString() << ": " << name << " disabled\n";
        return;
    }
    capture_window_from(window, [action] { action->trigger(); }, capture_name);
}
void tabs_of(QWidget& top, const QString& prefix)
{
    for (auto* tabs : top.findChildren<QTabWidget*>()) {
        if (!tabs->isVisibleTo(&top)) continue;
        const auto current = tabs->currentIndex();
        for (int n = 0; n < tabs->count(); ++n) {
            tabs->setCurrentIndex(n);
            auto label = tabs->tabText(n).toLower();
            label.replace(' ', '-');
            label.remove('&');
            label.replace('/', '-');
            capture(top, prefix + "-tab-" + label);
        }
        tabs->setCurrentIndex(current);
    }
}

QString slug(QString name)
{
    return name.toLower().replace(QRegularExpression("[^a-z0-9]+"), "-").remove(QRegularExpression("^-|-$"));
}

struct ReviewCaptures {
    QString theme;
    QFile record;
    QSet<QString> saved;

    void shot(QWidget& widget, const QString& surface, const QString& state, const QString& action, int delay = 200)
    {
        const QString name = surface + "--" + state + "--" + theme;
        if (!widget.isVisible() || saved.contains(name)) return;
        capture(widget, name, delay);
        if (!QFileInfo::exists(QDir(out_dir).filePath(name + ".png"))) return;
        saved.insert(name);
        record.write((QStringList{name + ".png", surface, state, action}.join('\t') + '\n').toUtf8());
        record.flush();
    }

    void open(const std::function<void()>& run, const std::function<bool(QWidget&)>& match,
              const std::function<void(QWidget&)>& inspect, int timeout = 1600)
    {
        QSet<QWidget*> existing;
        for (auto* widget : QApplication::topLevelWidgets())
            if (widget->isVisible()) existing.insert(widget);
        bool found = false;
        QTimer timer;
        QObject::connect(&timer, &QTimer::timeout, [&] {
            for (auto* widget : QApplication::topLevelWidgets()) {
                if (!widget->isVisible() || existing.contains(widget) || !match(*widget)) continue;
                timer.stop();
                found = true;
                inspect(*widget);
                break;
            }
        });
        timer.start(15);
        QTimer::singleShot(timeout, &timer, &QTimer::stop);
        run();
        if (!found) wait_for([&] { return found || !timer.isActive(); }, timeout + 100);
    }

    void dialog(const std::function<void()>& run, const QString& surface, const QString& state,
                const QString& action, const QString& name = {})
    {
        open(run, [&](QWidget& w) { return qobject_cast<QDialog*>(&w) && (name.isEmpty() || w.objectName() == name); },
            [&](QWidget& w) { shot(w, surface, state, action); static_cast<QDialog&>(w).reject(); });
    }

    void context(QWidget& target, QPoint point, const QString& state)
    {
        QTimer close_popups;
        close_popups.setSingleShot(true);
        QObject::connect(&close_popups, &QTimer::timeout, [] {
            for (auto* widget : QApplication::topLevelWidgets())
                if (qobject_cast<QMenu*>(widget) && widget->isVisible())
                    widget->hide();
        });
        close_popups.start(1800);
        open([&] {
            QContextMenuEvent event(QContextMenuEvent::Mouse, point, target.mapToGlobal(point));
            QApplication::sendEvent(&target, &event);
        }, [](QWidget& w) { return qobject_cast<QMenu*>(&w); }, [&](QWidget& w) {
            shot(w, "context-menu", state, "Right-click " + QString(state).replace('-', ' '));
            w.hide();
        }, 500);
    }

    void tooltip(QWidget& target, QPoint point, const QString& state, const QString& action = {},
                 QWidget* absent_view = nullptr)
    {
        QToolTip::hideText();
        settle(50);
        bool shown = false;
        open([&] {
            QHelpEvent event(QEvent::ToolTip, point, target.mapToGlobal(point));
            QApplication::sendEvent(&target, &event);
        }, [](QWidget& w) { return w.windowType() == Qt::ToolTip; }, [&](QWidget& w) {
            shown = true;
            shot(w, "tooltip", state, action.isEmpty() ? "Hover over " + QString(state).replace('-', ' ') : action);
            w.hide();
        }, 350);
        if (!shown && absent_view)
            shot(*absent_view, "tooltip", state, action + " (no tooltip)");
    }

    void table_surfaces(QWidget& host, const QString& prefix)
    {
        for (auto* view : host.findChildren<QAbstractItemView*>()) {
            if (!view->isVisible() || view->window() != &host || view->objectName().isEmpty() || !view->model()) continue;
            const auto state = prefix + '-' + slug(view->objectName());
            const auto row = view->currentIndex().isValid() ? view->currentIndex() : view->model()->index(0, 0);
            const auto cell = view->visualRect(row).intersected(view->viewport()->rect());
            if (row.isValid() && !cell.isEmpty() && (view->contextMenuPolicy() == Qt::CustomContextMenu ||
                view->contextMenuPolicy() == Qt::ActionsContextMenu || !view->actions().isEmpty()))
                context(*view->viewport(), cell.center(), state + "-row");
            QHeaderView* header = nullptr;
            if (auto* table = qobject_cast<QTableView*>(view)) header = table->horizontalHeader();
            if (auto* tree = qobject_cast<QTreeView*>(view)) header = tree->header();
            if (header && !header->isVisible() && state == "linked-resources-linkeddiffresourcepreview") {
                for (int col = 0; col < header->count(); ++col) {
                    const auto label = view->model()->headerData(col, Qt::Horizontal, Qt::DisplayRole).toString();
                    const QPoint where(view->viewport()->width() * (2 * col + 1) / (2 * header->count()), 0);
                    tooltip(*view->viewport(), where, state + "-header-" + QString::number(col),
                            "Hover over the " + label + " pane with its header hidden", &host);
                }
            }
            if (!header || !header->isVisible()) continue;
            if (header->contextMenuPolicy() == Qt::CustomContextMenu || header->contextMenuPolicy() == Qt::ActionsContextMenu)
                context(*header->viewport(), header->viewport()->rect().center(), state + "-header");
            for (int col = 0; col < header->count(); ++col) {
                if (header->isSectionHidden(col)) continue;
                const auto where = QPoint(header->sectionViewportPosition(col) + header->sectionSize(col) / 2, header->height() / 2);
                if (!header->viewport()->rect().contains(where)) continue;
                const auto help = view->model()->headerData(col, Qt::Horizontal, Qt::ToolTipRole).toString();
                if (!help.isEmpty()) tooltip(*header->viewport(), where, state + "-header-" + QString::number(col));
                else if (state == "project-coverage-imagediffranges" && (col == 0 || col == 1 || col == 4)) {
                    const auto label = view->model()->headerData(col, Qt::Horizontal, Qt::DisplayRole).toString();
                    tooltip(*header->viewport(), where, state + "-header-" + QString::number(col),
                            "Hover over the " + label + " header", &host);
                }
                else if (!header->toolTip().isEmpty()) {
                    tooltip(*header, where, state + "-header");
                    break;
                }
            }
        }
    }
};

auto run_action(QObject& scope, const char* name)
{
    return [&scope, name] {
        if (auto* action = child<QAction>(scope, name); action && action->isEnabled()) action->trigger();
    };
}

void press(QObject& scope, const char* name)
{
    if (auto* button = child<QAbstractButton>(scope, name); button && button->isEnabled()) button->click();
}

void enter(QObject& scope, const char* name, const QString& text)
{
    if (auto* edit = child<QLineEdit>(scope, name)) {
        edit->setFocus();
        edit->selectAll();
        if (text.isEmpty()) QTest::keyClick(edit, Qt::Key_Backspace);
        else if (std::ranges::all_of(text, [](QChar c) { return c.unicode() < 128; })) QTest::keyClicks(edit, text);
        else edit->setText(text);
    }
}

bool capture_ready(MainWindow& mapper)
{
    return wait_for([&] { return mapper.session().info().loaded && !mapper.session().busy(); }, 8000);
}

void choose_file(const std::function<void()>& run, const QString& path)
{
    QTimer choose;
    QObject::connect(&choose, &QTimer::timeout, [&] {
        for (auto* widget : QApplication::topLevelWidgets()) {
            auto* dialog = qobject_cast<QFileDialog*>(widget);
            if (!dialog || !dialog->isVisible()) continue;
            dialog->selectFile(path);
            if (auto* name = dialog->findChild<QLineEdit*>("fileNameEdit"))
                name->setText(path);
            const QPointer<QFileDialog> selected(dialog);
            static_cast<QDialog*>(dialog)->accept();
            if (!selected || !selected->isVisible()) choose.stop();
            break;
        }
    });
    QTimer::singleShot(3000, &choose, [&] {
        for (auto* widget : QApplication::topLevelWidgets())
            if (auto* dialog = qobject_cast<QFileDialog*>(widget); dialog && dialog->isVisible()) dialog->reject();
    });
    choose.start(10);
    run();
}

QString fixture_path(const std::filesystem::path& path) { return QString::fromStdU16String(path.u16string()); }

void review_names(ReviewCaptures& out, MainWindow& mapper, const QDir& files)
{
    const QList<std::pair<QString, QByteArray>> cases{
        {"preview", "address,name,kind\n0x403030,ReviewValue,data\n"},
        {"conflicts", "address,name,kind\n0x403000,OtherName,data\n0x403030,ReviewValue,data\n0x403030,Conflict,data\n0x403040,Added,data\n"},
        {"nothing-to-import", "address,name,kind\n0x401000,Entry,function\n"},
        {"file-error", "invalid,header\ninvalid,value\n"}};
    for (const auto& [state, bytes] : cases) {
        const auto path = files.filePath(state + ".csv");
        QFile file(path);
        if (!file.open(QIODevice::WriteOnly) || file.write(bytes) != bytes.size()) continue;
        file.close();
        auto* import = child<QAction>(mapper, "mapperImportNamesList");
        bool recorded = false;
        for (int attempt = 0; attempt < 3 && !recorded; ++attempt) {
            if (!wait_for([&] { return import && import->isEnabled() && !mapper.session().busy(); }, 3500))
                break;
            out.open([&] { choose_file([&] { import->trigger(); }, path); },
                [](QWidget& w) { return w.windowTitle() == "Import names list" && qobject_cast<QDialog*>(&w) &&
                                      !qobject_cast<QFileDialog*>(&w); }, [&](QWidget& w) {
                    if (w.objectName() == "namesListReview" && wait_for([&] {
                        const auto labels = w.findChildren<QLabel*>();
                        return !labels.empty() && !labels.front()->text().startsWith("Reading the names list");
                    }, 2500)) {
                        out.shot(w, "names-list-import", state, "File > Import names list and select " + state + ".csv");
                        recorded = true;
                    }
                    static_cast<QDialog&>(w).reject();
                }, 5000);
            settle(100);
        }
        if (!recorded)
            std::cerr << "Names list capture did not reach the review: " << state.toStdString() << '\n';
    }
}

void review_settings(ReviewCaptures& out, MainWindow& mapper, const QString& state, const QDir& files)
{
    out.open(run_action(mapper, "mapperSettingsAction"), [](QWidget& w) { return w.objectName() == "settingsWindow"; },
        [&](QWidget& w) {
            auto* area = child<QScrollArea>(w, "settingsBody");
            if (!area) return;
            const QHash<QString, QString> invalid_fields{
                {"original", "settings_original"}, {"objects-folder", "settings_objects_folder"},
                {"library-paths", "settingsLibraryPath"}, {"source-folder", "settings_source_folder"},
                {"build", "settingsBuildRunIn"}};
            auto* padding = child<QComboBox>(w, "settingsPadding");
            for (const auto& [title, id] : {std::pair{"Original", "original"}, {"Objects folder", "objects-folder"},
                    {"Library paths", "library-paths"}, {"Source folder", "source-folder"},
                    {"Build", "build"}, {"Comparison defaults", "comparison-defaults"}}) {
                for (auto* box : w.findChildren<QGroupBox*>()) if (box->title() == title) {
                    const auto field_name = invalid_fields.value(id);
                    auto* field = field_name.isEmpty() ? nullptr : w.findChild<QLineEdit*>(field_name);
                    const auto prior = field ? field->text() : QString{};
                    if (state == "invalid-input" && field)
                        enter(w, field->objectName().toUtf8().constData(), "?:/missing<path>");
                    if (QStringView(u"comparison-defaults") == QString::fromLatin1(id) && padding) {
                        if (state == "invalid-input")
                            continue;
                        padding->setCurrentIndex(state == "filled" ? 1 : 0);
                    }
                    area->ensureWidgetVisible(box, 0, 20);
                    area->verticalScrollBar()->setValue(area->verticalScrollBar()->value() + box->mapTo(area->viewport(), QPoint{}).y() - 8);
                    out.shot(w, "settings", QString(id) + '-' + state, "File > Settings, scroll to " + QString(title) +
                        (state == "invalid-input" && field ? " after entering an invalid value in this field" :
                         state == "invalid-input" ? " with an unsaved padding choice" : ""));
                    if (state == "invalid-input" && QStringView(u"build") == QString::fromLatin1(id))
                        if (auto* command = w.findChild<QWidget*>("settingsBuildCommand"))
                            out.tooltip(*command, command->rect().center(), "settings-build-command");
                    if (state == "invalid-input" && field)
                        enter(w, field->objectName().toUtf8().constData(), prior);
                    if (state == "filled" && QStringView(u"objects-folder") == QString::fromLatin1(id) && field) {
                        enter(w, field->objectName().toUtf8().constData(), "../missing-objects-folder");
                        press(w, "settingsApply_objects_folder");
                        if (wait_for([&] {
                            return !mapper.session().busy() &&
                                mapper.session().info().diff_configuration.rebuilt_root() == "../missing-objects-folder";
                        }, 3500)) {
                            press(w, "settingsRefresh");
                            out.shot(w, "settings", "objects-folder-missing", "Apply a well-formed path to a missing objects folder");
                            enter(w, field->objectName().toUtf8().constData(), {});
                            out.shot(w, "settings", "objects-folder-cleared-after-warning",
                                "Clear the Objects folder field after its missing-folder warning");
                            mapper.session().undo();
                            wait_for([&] { return !mapper.session().busy(); }, 3500);
                        }
                        enter(w, field->objectName().toUtf8().constData(), prior);
                    }
                    break;
                }
            }
            if (auto* disclosure = w.findChild<QAbstractButton*>("settingsObjectsDisclosure")) {
                if (!disclosure->isChecked())
                    disclosure->click();
                area->ensureWidgetVisible(disclosure);
                if (state == "invalid-input")
                    for (auto* field : w.findChildren<QLineEdit*>())
                        if (field->objectName().startsWith("settings_") && field->objectName().contains("object_path") &&
                            field->isVisible()) {
                            enter(w, field->objectName().toUtf8().constData(), "?:/missing<path>");
                            area->ensureWidgetVisible(field);
                            break;
                        }
                out.shot(w, "settings", "objects-read-from-elsewhere-" + state,
                    "File > Settings > Objects read from elsewhere");
            }
            press(w, "settingsCancel");
        });
    Q_UNUSED(files);
}

// A change that waits for OK or Cancel, and the question Escape asks before it discards that change.
void review_settings_pending(ReviewCaptures& out, MainWindow& mapper)
{
    out.open(run_action(mapper, "mapperSettingsAction"), [](QWidget& w) { return w.objectName() == "settingsWindow"; },
        [&](QWidget& w) {
            auto* area = child<QScrollArea>(w, "settingsBody");
            if (!area || !child<QAbstractButton>(w, "settingsBuildShared")) return press(w, "settingsCancel");
            for (auto* box : w.findChildren<QGroupBox*>())
                if (box->title() == "Build") {
                    area->ensureWidgetVisible(box, 0, 20);
                    area->verticalScrollBar()->setValue(area->verticalScrollBar()->value() +
                        box->mapTo(area->viewport(), QPoint{}).y() - 8);
                }
            press(w, "settingsBuildShared");
            out.shot(w, "settings", "pending-change",
                "File > Settings, press Use the Shared value under Build: the change waits for OK or Cancel");
            out.open([&] { QTest::keyClick(&w, Qt::Key_Escape); },
                [](QWidget& question) { return question.objectName() == "settingsDiscardQuestion"; },
                [&](QWidget& question) {
                    out.shot(question, "settings", "discard-question",
                        "Press Escape with the Build change waiting: Settings asks before it discards it");
                    press(question, "settingsKeepEditing");
                });
            press(w, "settingsCancel");
        });
}

void review_start(ReviewCaptures& out, MainWindow& mapper, const QDir& files, const QString& original)
{
    QObject::connect(&mapper.session(), &Session::errorOccurred, &mapper, [](const QString& error) {
        std::cerr << "New project: " << error.toStdString() << '\n';
    });
    out.shot(mapper, "mapper", "empty", "Start the mapper with fresh settings");
    out.open([&] { press(mapper, "welcomeNewProjectButton"); },
        [](QWidget& w) { return w.objectName() == "newProjectDialog"; }, [&](QWidget& w) {
            out.shot(w, "new-project", "empty", "Welcome > New project");
            enter(w, "newProjectImage", files.filePath("missing.exe"));
            out.shot(w, "new-project", "invalid-executable", "Enter a missing executable");
            enter(w, "newProjectImage", original);
            enter(w, "newProjectDestination", files.path());
            auto* buttons = w.findChild<QDialogButtonBox*>();
            buttons->button(QDialogButtonBox::Ok)->click();
            out.shot(w, "new-project", "destination-exists", "Enter a valid synthetic executable and an existing project directory, then press OK");
            enter(w, "newProjectDestination", files.filePath("new-mapping"));
            enter(w, "newProjectImage", QDir::fromNativeSeparators(original));
            press(w, "seedImportsCheck");
            out.shot(w, "new-project", "executable-inspected", "Enter a valid executable and an unused project directory");
            buttons->button(QDialogButtonBox::Ok)->click();
        });
    if (capture_ready(mapper)) {
        out.shot(mapper, "new-project", "created", "Press OK to create and open the mapping");
        review_settings(out, mapper, "empty", files);
        run_action(mapper, "showImageDiffAction")();
        if (auto* workspace = mapper.comparison_workspace()) {
            auto* tabs = child<QTabBar>(*workspace, "workspaceProjectTabs");
            tabs->setCurrentIndex(DiffWorkspace::SummaryTab);
            out.shot(*workspace, "summary", "empty", "Open Project for the new mapping with no objects folder");
            tabs->setCurrentIndex(DiffWorkspace::ObjectsTab);
            out.shot(*workspace, "project", "objects-empty", "Open Objects before an objects folder is configured");
            tabs->setCurrentIndex(DiffWorkspace::AllSymbolsTab);
            out.shot(*workspace, "project", "all-symbols-empty", "Open All symbols before a comparison");
            workspace->close();
        }
    }
}

bool select_row(QAbstractItemView& view, QModelIndex index)
{
    if (!index.isValid()) return false;
    view.scrollTo(index);
    view.setCurrentIndex(index);
    view.setFocus();
    return true;
}

QModelIndex find_row(QAbstractItemModel& model, const QString& name, const QModelIndex& parent = {}, int column = 0)
{
    for (int n = 0; n < model.rowCount(parent); ++n) {
        const auto row = model.index(n, 0, parent);
        if (row.siblingAtColumn(column).data().toString() == name) return row;
        if (const auto child = find_row(model, name, row, column); child.isValid()) return child;
    }
    return {};
}

bool select_workspace_object(DiffWorkspace& workspace, const QString& path, const QString& member = {})
{
    auto* tree = child<QTreeView>(workspace, "workspaceTree");
    if (!tree) return false;
    tree->expandAll();
    std::function<QModelIndex(QModelIndex)> find = [&](QModelIndex parent) -> QModelIndex {
        for (int n = 0; n < tree->model()->rowCount(parent); ++n) {
            const auto row = tree->model()->index(n, 0, parent);
            if (row.data(ObjectTreeModel::KindRole).toInt() == 2 &&
                (row.data(ObjectTreeModel::PathRole).toString() == path || row.data().toString() == path ||
                 (!member.isEmpty() && row.data(ObjectTreeModel::MemberRole).toString() == member))) return row;
            if (const auto nested = find(row); nested.isValid()) return nested;
        }
        return {};
    };
    if (!select_row(*tree, find({}))) return false;
    run_action(workspace, "workspaceOpenObject")();
    settle(80);
    return workspace.findChild<QWidget*>("workspaceObjectPage")->isVisible();
}

void review_mapper(ReviewCaptures& out, MainWindow& mapper, const QDir& files)
{
    out.shot(mapper, "mapper", "project-open", "Open the synthetic mapping and attach its executable");
    for (auto* action : mapper.menuBar()->actions()) {
        if (!action->menu()) continue;
        const auto label = action->text();
        if (label != "File" && label != "Edit" && label != "Navigate" && label != "View") continue;
        auto* menu = action->menu();
        menu->popup(mapper.menuBar()->mapToGlobal(mapper.menuBar()->actionGeometry(action).bottomLeft()));
        out.shot(*menu, "mapper-menu", label.toLower(), "Open " + label + " in the mapper");
        menu->hide();
    }
    out.dialog(run_action(mapper, "openAction"), "mapper-dialog", "open-project", "File > Open project");
    auto* symbols = child<QTableView>(mapper, "symbolResults");
    auto* modules = child<QTreeView>(mapper, "modulesView");
    auto* tabs = child<QTabWidget>(mapper, "inspectorTabs");
    auto* module_dock = child<QDockWidget>(mapper, "modulesDock");
    auto* browser_dock = child<QDockWidget>(mapper, "browserDock");
    module_dock->show();
    module_dock->raise();
    modules->expandAll();
    if (select_row(*modules, find_row(*modules->model(), "Unit"))) {
        QTest::mouseClick(modules->viewport(), Qt::LeftButton, {}, modules->visualRect(modules->currentIndex()).center());
        out.shot(mapper, "mapper", "modules-selection", "View > Panels > Modules, click Unit");
        const auto exact = modules->currentIndex().siblingAtColumn(3);
        if (exact.isValid() && !modules->isColumnHidden(3))
            out.tooltip(*modules->viewport(), modules->visualRect(exact).center(), "mapper-module-exact");
        out.table_surfaces(mapper, "mapper");
        out.dialog([&] { press(mapper, "renameModuleButton"); }, "mapper-dialog", "rename-module", "Modules > Rename");
        out.dialog([&] { press(mapper, "deleteModuleButton"); }, "warning", "delete-module", "Modules > Delete");
        out.dialog(run_action(mapper, "exportAction"), "mapper-dialog", "export-module", "File > Export module");
    }
    out.dialog([&] { press(mapper, "createModuleButton"); }, "mapper-dialog", "new-module", "Modules > New");
    browser_dock->show();
    browser_dock->raise();
    enter(mapper, "symbolSearch", "Entry");
    if (wait_for([&] { return find_row(*symbols->model(), "Entry").isValid(); }, 1500)) {
        const auto row = find_row(*symbols->model(), "Entry");
        select_row(*symbols, row);
        mapper.activate_symbol("entry", Rva{0x1000});
        tabs->setCurrentIndex(2);
        out.shot(mapper, "mapper", "symbols-selection", "Find Entry under Symbols and go to its address");
        for (const auto* name : {"symbolBindingEdit", "symbolAbsoluteValueEdit"})
            if (auto* field = mapper.findChild<QWidget*>(name))
                out.tooltip(*field, field->rect().center(), "mapper-" + slug(name));
        out.table_surfaces(mapper, "mapper");
    }
    mapper.activate_contribution("entry-code", Rva{0x1000});
    tabs->setCurrentIndex(0);
    out.shot(mapper, "mapper", "allocations-selection", "Select the allocation at Entry and open Contribution");
    out.table_surfaces(mapper, "mapper");
    mapper.activate_reference("pointer", Rva{0x1001});
    tabs->setCurrentIndex(1);
    out.shot(mapper, "mapper", "relocations-selection", "Select the pointer relocation and open Reference");
    out.open(run_action(mapper, "gotoAction"), [](QWidget& w) { return w.objectName() == "gotoDialog"; }, [&](QWidget& w) {
        out.shot(w, "mapper-dialog", "go-to-address", "Navigate > Go to address");
        enter(w, "addressInput", "not a hexadecimal address");
        w.findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Ok)->click();
        out.shot(w, "mapper-dialog", "invalid-address", "Navigate > Go to address and enter invalid text");
        static_cast<QDialog&>(w).reject();
    });
    out.open(run_action(mapper, "createContributionAction"), [](QWidget& w) { return w.objectName() == "createContributionDialog"; },
        [&](QWidget& w) {
            out.shot(w, "mapper-dialog", "create-allocation", "Edit > Create allocation");
            for (auto* check : w.findChildren<QCheckBox*>())
                if (check->text().startsWith("Allow overlaps"))
                    out.tooltip(*check, check->rect().center(), "mapper-allow-overlaps");
            static_cast<QDialog&>(w).reject();
        });
    out.dialog(run_action(mapper, "exportProjectAction"), "mapper-dialog", "export-project", "File > Export project");
    out.dialog(run_action(mapper, "foldsAction"), "mapper-dialog", "reviewed-folded-functions", "Edit > Reviewed folded functions");
    out.dialog(run_action(mapper, "replicatedGroupsAction"), "mapper-dialog", "replicated-groups", "Edit > Replicated groups");
    enter(mapper, "symbolSearch", "NoSuchSyntheticSymbol");
    wait_for([&] { return symbols->model()->rowCount() == 0; }, 1500);
    out.shot(mapper, "mapper", "search-no-hits", "Type NoSuchSyntheticSymbol in Filter symbols");
    enter(mapper, "symbolSearch", {});
    mapper.navigate(Rva{0x3100});
    out.shot(mapper, "mapper", "data-section", "Navigate to a selected address in the .data section");
    mapper.activate_reference("pointer", Rva{0x1001});
    mapper.show_references({ReferenceSubjectKind::Symbol, "data", Rva{0x3100}});
    if (auto* browser = mapper.findChild<ReferenceBrowser*>()) {
        auto* results = browser->view();
        wait_for([&] {
            if (!results->model()->rowCount()) return false;
            results->setCurrentIndex(results->model()->index(0, 0));
            return browser->current_reference() != nullptr;
        }, 5000);
        out.shot(mapper, "mapper", "relocations-dock", "Open incoming relocations to Data");
        out.table_surfaces(mapper, "mapper-references");
    }
    run_action(mapper, "checkAction")();
    wait_for([&] { return !mapper.session().busy(); }, 3000);
    out.shot(mapper, "mapper", "check-results", "Run Check mapping and read the result");
    if (auto* dock = mapper.findChild<QDockWidget*>("diagnosticsDock")) dock->hide();
    mapper.compare_original_pair("entry", "Callee");
    wait_for([&] {
        auto* pair = mapper.findChild<QWidget*>("originalPairWindow");
        auto* score = pair ? pair->findChild<QLabel*>("originalPairScore") : nullptr;
        return pair && pair->isVisible() && score && score->text().contains("Code only");
    }, 3000);
    if (auto* pair = mapper.findChild<QWidget*>("originalPairWindow")) {
        out.shot(*pair, "original-pair", "code", "Listing context menu > Compare with another original definition > Callee");
        out.table_surfaces(*pair, "original-pair");
        if (auto* show_second = pair->findChild<QAbstractButton*>("originalPairShowBase")) {
            if (!show_second->isEnabled())
                out.tooltip(*show_second, show_second->rect().center(), "original-pair-show-second");
        }
        pair->close();
    }
    mapper.session().rename_module("unit", "Example unit");
    if (wait_for([&] { return mapper.session().info().dirty && !mapper.session().busy(); }, 3000)) {
        out.shot(mapper, "mapper", "unsaved", "Rename Unit without saving");
        out.dialog(run_action(mapper, "reloadProjectAction"), "warning", "reload-saved-project", "File > Reload saved project with an unsaved rename");
        out.dialog([&] { mapper.close(); }, "warning", "unsaved-mapping", "Close the mapper with an unsaved rename");
        run_action(mapper, "undoAction")();
        wait_for([&] { return !mapper.session().busy(); }, 3000);
    }
}

bool review_busy_relocation_menu(ReviewCaptures& out, MainWindow& mapper)
{
    mapper.show_references({ReferenceSubjectKind::Symbol, "data", Rva{0x3100}});
    auto* browser = mapper.findChild<ReferenceBrowser*>();
    if (!browser)
        return false;
    auto* results = browser->view();
    if (!wait_for([&] {
            if (!results->model()->rowCount())
                return false;
            results->setCurrentIndex(results->model()->index(0, 0));
            return browser->current_reference() != nullptr;
        }, 5000))
        return false;
    const auto point = results->visualRect(results->currentIndex()).center();
    auto& session = mapper.session();
    const auto state = QStringLiteral("mapper-relocation-during-mapping-operation");
    QTimer dismiss;
    dismiss.setSingleShot(true);
    QObject::connect(&dismiss, &QTimer::timeout, [] { QCoreApplication::exit(); });
    dismiss.start(1500);
    out.open([&] {
        session.update_diff_configuration(session.info().diff_configuration, session.info().generation);
        if (session.busy())
            QMetaObject::invokeMethod(results, "customContextMenuRequested", Qt::DirectConnection, Q_ARG(QPoint, point));
    }, [](QWidget& w) { return qobject_cast<QMenu*>(&w); }, [&](QWidget& w) {
        out.shot(w, "context-menu", state, "Open a relocation result menu while the mapping operation is in progress", 0);
        // The offscreen platform may leave the popup's event loop running when it loses its keyboard grab.
        QCoreApplication::exit();
    });
    return out.saved.contains("context-menu--" + state + "--" + out.theme);
}

void review_create(ReviewCaptures& out, DiffWorkspace& workspace, MainWindow& mapper, const char* surface,
                   const std::function<void()>& edit = {})
{
    out.open([&] { press(workspace, "workspaceObjectCreateModule"); },
        [](QWidget& w) { return w.objectName() == "workspaceCreateModuleReview"; }, [&](QWidget& w) {
            const auto* confirm = w.findChild<QPushButton*>("workspaceCreateModuleConfirm");
            if (!confirm) return;
            const auto state = edit ? QString{} : QString("review");
            if (!state.isEmpty()) out.shot(w, surface, state, "Object > " + confirm->text());
            if (edit) edit();
            else static_cast<QDialog&>(w).reject();
        }, 6500);
    if (edit) {
        auto* banner = workspace.findChild<QWidget*>("workspaceReviewNotice");
        auto* notice = banner ? banner->findChild<QLabel*>() : nullptr;
        if (wait_for([&] { return !mapper.session().busy() && notice && notice->isVisible() &&
                            notice->text().contains("changed while the review was open"); }, 2500)) {
            const auto module = notice->text().contains("module changed");
            out.shot(workspace, surface, module ? "module-changed" : "mapping-changed",
                module ? "Rename the selected module from the mapper while the review is open"
                       : "Edit a different module from the mapper while the review is open");
        }
    }
}

void review_picker(ReviewCaptures& out, DiffWorkspace& workspace)
{
    auto* table = child<QTableView>(workspace, "workspaceProjectTable2");
    if (!table || !select_row(*table, table->model()->index(0, 0))) return;
    out.open(run_action(workspace, "workspaceNoPairPair"),
        [](QWidget& w) { return w.objectName() == "diffPairDialog"; }, [&](QWidget& w) {
            auto* list = child<QListWidget>(w, "diffPairList");
            if (!list) return;
            enter(w, "diffPairFilter", "NoSuchSyntheticCandidate");
            if (wait_for([&] { return !list->count(); }, 1500))
                out.shot(w, "pair-picker", "no-suggestions", "Filter the suggestions by an absent name");
            enter(w, "diffPairFilter", {});
            if (wait_for([&] { return list->count() > 0; }, 1500))
                out.shot(w, "pair-picker", "suggestions", "Project > No pair > Pair with, then clear the name filter");
            if (auto* more = w.findChild<QAbstractButton*>("pairShowMore"); more && more->isVisible() && more->isEnabled()) {
                more->click();
                out.shot(w, "pair-picker", "show-more", "Click Show more in the suggestions list");
            }
            enter(w, "pairOriginalAddress", "0x00401000");
            press(w, "pairChooseAddress");
            out.shot(w, "pair-picker", "valid-address", "Type original address 0x00401000 and press Choose address");
            enter(w, "pairOriginalAddress", "invalid address");
            press(w, "pairChooseAddress");
            out.shot(w, "pair-picker", "invalid-address", "Type an invalid address and press Choose address if available");
            static_cast<QDialog&>(w).reject();
        }, 4000);
}

void review_workspace(ReviewCaptures& out, MainWindow& mapper, workspace_figures_testing::RichFixture& f)
{
    run_action(mapper, "showImageDiffAction")();
    auto* workspace = mapper.comparison_workspace();
    if (!workspace) return;
    workspace->resize(1440, 900);
    activate();
    auto* tabs = child<QTabBar>(*workspace, "workspaceProjectTabs");
    auto* map = dynamic_cast<ObjectTreemap*>(child<QWidget>(*workspace, "workspaceObjectTreemap"));
    auto* project = workspace->project_page();
    auto* status = child<QLabel>(*workspace, "imageDiffStatus");
    const auto compare_now = run_action(*workspace, "imageDiffRefreshAction");
    tabs->setCurrentIndex(DiffWorkspace::ObjectsTab);
    compare_now();
    if (wait_for([&] { return project->run_in_flight(); }, 1600)) {
        out.shot(*workspace, "project", "objects-running", "Objects > Compare everything while the comparison is running", 0);
        tabs->setCurrentIndex(DiffWorkspace::AllSymbolsTab);
        if (project->run_in_flight()) out.shot(*workspace, "project", "all-symbols-running", "Open All symbols during Compare everything", 0);
        tabs->setCurrentIndex(DiffWorkspace::ObjectsTab);
    }
    if (!wait_for([&] { return workspace->frame() && compare::WorkerProbe::idle(*project); }, 12000)) return;
    out.shot(*workspace, "project", "objects-finished", "Open Objects after Compare everything finishes");
    out.table_surfaces(*workspace, "project-objects");
    const auto frame = workspace->frame();
    tabs->setCurrentIndex(DiffWorkspace::AllSymbolsTab);
    out.shot(*workspace, "project", "all-symbols-finished", "Switch to All symbols after Compare everything");
    out.table_surfaces(*workspace, "project-all-symbols");
    tabs->setCurrentIndex(DiffWorkspace::CoverageTab);
    out.shot(*workspace, "project", "coverage", "Switch to Coverage after Compare everything");
    out.table_surfaces(*workspace, "project-coverage");
    tabs->setCurrentIndex(DiffWorkspace::MissingTab);
    out.shot(*workspace, "project", "not-in-any-object", "Switch to Not in any object after Compare everything");
    out.table_surfaces(*workspace, "project-not-in-any-object");
    tabs->setCurrentIndex(DiffWorkspace::SummaryTab);
    out.shot(*workspace, "summary", "counted", "Open Summary after comparing all fixture objects");
    if (map && map->isVisible() && !map->objects().empty()) {
        out.shot(*map, "treemap", "normal", "Open the treemap without selecting a box");
        map->setFocus();
        QTest::keyClick(map, Qt::Key_Home);
        for (const auto key : {Qt::Key_Down, Qt::Key_Right, Qt::Key_Up, Qt::Key_Left}) {
            if (map->accessibleDescription().contains("Code fuzzy") &&
                !map->accessibleDescription().contains("Code fuzzy 100.00%"))
                break;
            QTest::keyClick(map, key);
        }
        out.shot(*workspace, "treemap", "selected-cell", "Use the arrow keys to focus a treemap box");
        out.tooltip(*map, QPoint(map->width() / 8, map->height() / 2), "treemap-cell", "Hover over a comparable object in Summary");
    }
    tabs->setCurrentIndex(DiffWorkspace::ObjectsTab);
    run_action(*workspace, "workspaceFind")();
    enter(*workspace, "workspaceFilter", "first.obj");
    out.shot(*workspace, "project", "find", "Press Ctrl+F on Objects and find first.obj in the tree");
    tabs->setCurrentIndex(DiffWorkspace::SummaryTab);
    enter(*workspace, "workspaceFilter", "first.obj");
    auto* filtered = child<QLabel>(*workspace, "summaryFilterCount");
    if (wait_for([&] { return filtered && filtered->isVisible() && filtered->text().contains("Filter shows"); }, 3300))
        out.shot(*workspace, "summary", "filter-active", "Filter the object tree to first.obj and read the Summary filter count");
    enter(*workspace, "workspaceFilter", {});
    tabs->setCurrentIndex(DiffWorkspace::NoPairTab);
    if (auto* unpaired = child<QTableView>(*workspace, "workspaceProjectTable2"))
        select_row(*unpaired, unpaired->model()->index(0, 0));
    out.shot(*workspace, "project", "no-pair", "Select a symbol in No pair to show pairing and marking actions");
    out.table_surfaces(*workspace, "project-no-pair");
    review_picker(out, *workspace);

    const auto open_symbol = [&](const QString& name) {
        for (const auto& value : frame->symbols) {
            const auto facts = value.toObject();
            if (facts["name"].toString() != name) continue;
            workspace->open_row(mapper.project_context()->project_scores()->row(frame, facts));
            return wait_for([&] { return compare::WorkerProbe::idle(*workspace->findChild<SymbolPage*>()); }, 3500);
        }
        return false;
    };
    const auto size = [&](int n) { press(*workspace, qPrintable(QString("workspaceSize%1").arg(n))); };
    const auto symbol_shot = [&](const char* name, const char* state) {
        if (!open_symbol(name)) return false;
        size(DiffWorkspace::Symbol);
        out.shot(*workspace, "symbol", state, QString("Open %1 from the project results and switch to Symbol").arg(name));
        return true;
    };
    if (symbol_shot("B", "code-differences")) {
        out.table_surfaces(*workspace, "symbol-code");
        if (auto* bytes = workspace->findChild<QAction*>("diffShowBytes")) {
            bytes->setChecked(true);
            out.shot(*workspace, "symbol", "bytes-shown", "Symbol > View > Show bytes on B");
            bytes->setChecked(false);
        }
        out.dialog(run_action(*workspace, "diffOptionsAction"), "symbol-options", "code", "Symbol > Compare > Options");
    }
    symbol_shot("A", "identical");
    symbol_shot("R", "data-differences");
    for (const auto& [file, state] : {std::pair{"first.obj", "partly-matched"}, {"exact.obj", "matched"},
                                    {"second.obj", "second-object"}, {"engine.lib", "library-member"},
                                    {"third.obj", "not-in-original"}}) {
        if (!select_workspace_object(*workspace, file, QString(file) == "engine.lib" ? "name:library.obj" : "")) continue;
        out.shot(*workspace, "object", state, QString("Open %1 from the workspace tree").arg(file));
        out.table_surfaces(*workspace, QString("object-") + state);
        if (QString(file) == "third.obj") {
            review_create(out, *workspace, mapper, "create-module");
            review_create(out, *workspace, mapper, "create-module", [&] { mapper.session().rename_module("first", "Fixture first"); });
        }
    }
    size(DiffWorkspace::Project);
    tabs->setCurrentIndex(DiffWorkspace::SummaryTab);
    activate();
    const auto file = f.objects / "first.obj";
    const auto original = read_binary(file);
    auto changed = original;
    changed.back() ^= std::byte{1};
    application_state(Qt::ApplicationInactive);
    testing::PdbDiffFixture::write(file, changed);
    std::filesystem::last_write_time(file, std::filesystem::file_time_type::clock::now() - std::chrono::seconds(5));
    auto* stale = child<QLabel>(*workspace, "summaryOutOfDate");
    if (wait_for([&] { return stale && stale->isVisible(); }, 4500))
        out.shot(*workspace, "summary", "not-current", "Rename module first, then change first.obj on disk before comparing again", 0);
    const auto has_stale_row = [](const QTableView* view, int state_column) {
        if (!view || !view->model())
            return false;
        for (int row = 0; row < view->model()->rowCount(); ++row)
            if (view->model()->index(row, state_column).data().toString() == "out of date")
                return true;
        return false;
    };
    tabs->setCurrentIndex(DiffWorkspace::ObjectsTab);
    if (has_stale_row(child<QTableView>(*workspace, "workspaceProjectTable0"), 2))
        out.shot(*workspace, "project", "objects-not-current", "Open Objects after first.obj changes on disk", 0);
    tabs->setCurrentIndex(DiffWorkspace::AllSymbolsTab);
    if (has_stale_row(child<QTableView>(*workspace, "imageDiffSymbols"), 1))
        out.shot(*workspace, "project", "all-symbols-not-current", "Open All symbols after first.obj changes on disk", 0);
    tabs->setCurrentIndex(DiffWorkspace::ObjectsTab);
    activate();
#ifdef _WIN32
    const auto lock = CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (lock != INVALID_HANDLE_VALUE) {
        compare_now();
        if (wait_for([&] { return status && status->text().contains("open for writing"); }, 4500)) {
            out.shot(*workspace, "project", "object-being-written", "Hold first.obj open for writing and run Compare everything");
            tabs->setCurrentIndex(DiffWorkspace::AllSymbolsTab);
            out.shot(*workspace, "project", "all-symbols-being-written", "Switch to All symbols while first.obj is still open for writing");
            tabs->setCurrentIndex(DiffWorkspace::ObjectsTab);
        }
        CloseHandle(lock);
    }
#endif
    testing::PdbDiffFixture::write(file, std::vector<std::byte>(512, std::byte{0x7f}));
    compare_now();
    if (wait_for([&] { return workspace->frame() && workspace->frame()->native_report &&
                            workspace->frame()->native_report->unreadable > 0; }, 6000))
        out.shot(*workspace, "project", "object-unreadable", "Replace first.obj with invalid COFF bytes and run Compare everything");
    testing::PdbDiffFixture::write(file, original);
    workspace->close();
}

void review_mapping_warnings(ReviewCaptures& out, const std::filesystem::path& root)
{
    MainWindow mapper;
    mapper.show();
    std::filesystem::create_directories(root / "project/.local");
    std::ofstream(root / "project/.local/diff.toml") << "[criteria\n";
    mapper.open_project(fixture_path(root / "project"), fixture_path(root / "original.exe"));
    if (!capture_ready(mapper)) return;
    auto* notice = mapper.findChild<QWidget*>("externalChangeNotice");
    if (notice && notice->isVisible()) {
        out.shot(mapper, "mapper", "settings-error-banner", "Open a mapping with malformed This machine settings");
        out.dialog([&] { press(mapper, "settingsProblemsButton"); }, "settings", "project-problems", "Click Show all problems in the settings banner");
    }
    std::filesystem::remove(root / "project/.local/diff.toml");
    mapper.open_project(fixture_path(root / "project"), fixture_path(root / "missing.exe"));
    if (wait_for([&] { return !mapper.session().busy() && !mapper.session().info().has_image; }, 3500))
        out.shot(mapper, "mapper", "missing-executable", "Open a mapping without an executable at its recorded location");
}

void review_lower_score(ReviewCaptures& out, const QDir& files)
{
    using namespace create_module_testing;
    const auto directory = native_path(files.filePath("lower-score"));
    std::filesystem::create_directories(directory / "objects");
    Original original(directory);
    original.symbol("after").binding = SymbolBinding::Local;
    original.symbol("t").size = 4;
    original.put_word(0x3000, original.base() + 0x3048);
    original.put_word(0x3004, original.base() + 0x3020);
    original.project.image.sha256 = parse_pe(original.bytes).sha256();
    const auto section = std::ranges::find(original.project.sections, Rva{0x3000}, &LogicalSection::start);
    if (section == original.project.sections.end())
        return;
    original.project.modules.push_back({"reserved", "Reserved", "reserved.obj"});
    original.project.contributions.push_back({"reserved-data", "reserved", section->id, Rva{0x3020}, 4, SectionKind::Data});
    DiffPreferences preferences;
    preferences.relax_externals = false;
    auto& config = original.project.diff_configuration;
    config = with_diff_preferences(config, preferences);
    config = with_diff_setting(config, {"rebuilt_root"}, std::string("../objects"), DiffSettingsFile::Shared);
    const auto root = original.save("review");
    const auto objects = root / "objects";
    std::filesystem::create_directories(objects);
    Bytes data;
    for (const auto value : {0, 0, 0x30, 0x40, 1, 0x77})
        data.u(value, 4);
    testing::PdbDiffFixture::write(objects / "values.obj", coff({{".data", data, data_flags, {{0,3,dir32},{4,1,dir32}}}},
        {{"_gArr",0,1,external},{"_t",16,1,external},{"_after",20,1,static_symbol},{"_after",0,0,external}}));
    MainWindow mapper;
    mapper.show();
    mapper.open_project(fixture_path(root / "project"), fixture_path(root / "original.exe"));
    if (!capture_ready(mapper))
        return;
    run_action(mapper, "showImageDiffAction")();
    auto* workspace = mapper.comparison_workspace();
    if (!workspace)
        return;
    activate();
    if (!wait_for([&] { return workspace->frame() && compare::WorkerProbe::idle(*workspace->project_page()); }, 8000) ||
        !select_workspace_object(*workspace, "values.obj"))
        return;
    out.open([&] { press(*workspace, "workspaceObjectCreateModule"); },
        [](QWidget& widget) { return widget.objectName() == "workspaceCreateModuleReview"; },
        [&](QWidget& widget) {
            auto* rows = widget.findChild<QTreeWidget*>("workspaceCreateModuleRows");
            for (QTreeWidgetItemIterator entry(rows); *entry; ++entry) {
                const auto* row = *entry;
                bool before_ok = false, after_ok = false;
                const auto before = row->text(2).chopped(1).toDouble(&before_ok);
                const auto after = row->text(3).chopped(1).toDouble(&after_ok);
                if (before_ok && after_ok && before > after && row->checkState(0) == Qt::Unchecked &&
                    (row->flags() & Qt::ItemIsUserCheckable) && !row->text(4).isEmpty()) {
                    out.shot(widget, "create-module", "would-score-lower",
                             "Review values.obj with one data symbol left out because including it would lower its score");
                    break;
                }
            }
            static_cast<QDialog&>(widget).reject();
        }, 6500);
}

// Add to module for data: a pointer left as a number, relocations your object proves, a static that is not ticked,
// and the Symbol page's Mapping menu.
void review_add_to_module(ReviewCaptures& out, const QDir& files)
{
    using namespace create_module_testing;
    // Two tables of two pointers, _tableA at 0x3080 and _tableB at 0x3090; tables.obj points both at _f and _g.
    const auto tables = [&](const char* name, bool owned, bool agree, const std::function<void(Project&)>& adjust) {
        Original original(native_path(files.filePath(name)));
        const auto base = original.base();
        original.put_word(0x3080, base + 0x1000);
        original.put_word(0x3084, base + 0x1010);
        original.put_word(0x3090, base + 0x1000);
        original.put_word(0x3094, base + (agree ? 0x1010 : 0x1020));
        original.data("ta", "_tableA", 0x3080, 8);
        original.data("tb", "_tableB", 0x3090, 8);
        auto& p = original.project;
        if (owned) {
            const auto section = p.sections.back().id;
            p.modules.push_back({"tables", "tables", "tables.obj"});
            p.contributions.push_back({"ta-bytes", "tables", section, Rva{0x3080}, 8, SectionKind::Data, 1});
            p.contributions.push_back({"tb-bytes", "tables", section, Rva{0x3090}, 8, SectionKind::Data, 1});
            original.symbol("ta").contribution_id = "ta-bytes";
            original.symbol("tb").contribution_id = "tb-bytes";
        }
        if (adjust) adjust(p);
        p.image.sha256 = parse_pe(original.bytes).sha256();
        p.diff_configuration = with_diff_setting(p.diff_configuration, {"rebuilt_root"}, std::string("../objects"), DiffSettingsFile::Shared);
        const auto root = original.save("review");
        std::filesystem::create_directories(root / "objects");
        testing::PdbDiffFixture::write(root / "objects" / "tables.obj",
            coff({{".data", body({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}), data_flags,
                   {{0, 2, dir32}, {4, 3, dir32}, {8, 2, dir32}, {12, 3, dir32}}}},
                 {{"_tableA", 0, 1, external}, {"_tableB", 8, 1, external}, {"_f", 0, 0, external}, {"_g", 0, 0, external}}));
        return root;
    };
    const auto with_workspace = [&](const std::filesystem::path& root, const std::function<void(MainWindow&, DiffWorkspace&)>& run) {
        MainWindow mapper;
        mapper.show();
        mapper.open_project(fixture_path(root / "project"), fixture_path(root / "original.exe"));
        if (!capture_ready(mapper)) return;
        run_action(mapper, "showImageDiffAction")();
        auto* workspace = mapper.comparison_workspace();
        if (!workspace) return;
        activate();
        if (!wait_for([&] { return workspace->frame() && compare::WorkerProbe::idle(*workspace->project_page()); }, 8000)) return;
        run(mapper, *workspace);
    };
    const auto open_symbol = [](MainWindow& mapper, DiffWorkspace& workspace, const QString& name) {
        const auto frame = workspace.frame();
        for (const auto& value : frame->symbols) {
            const auto row = value.toObject();
            if (row["name"] != name) continue;
            workspace.open_row(mapper.project_context()->project_scores()->row(frame, row));
            auto* symbol = workspace.findChild<SymbolPage*>();
            return wait_for([&] {
                return symbol && compare::WorkerProbe::idle(*symbol) && symbol->property("projectRowFacts").toJsonObject()["name"] == name;
            }, 6500);
        }
        return false;
    };
    const auto is_review = [](QWidget& widget) { return widget.objectName() == "workspaceCreateModuleReview"; };
    with_workspace(tables("tables-unowned", false, false, {}), [&](MainWindow&, DiffWorkspace& workspace) {
        if (!select_workspace_object(workspace, "tables.obj")) return;
        out.open([&] { press(workspace, "workspaceObjectCreateModule"); }, is_review, [&](QWidget& widget) {
            out.shot(widget, "create-module", "pointer-left-as-number",
                     "Open tables.obj > Create module, where _tableB+4 points to _h in the original and to _g in your object");
            static_cast<QDialog&>(widget).reject();
        }, 6500);
    });
    // The mapping has a relocation to another target at _tableA+4 and one with no target at _tableB+4.
    with_workspace(tables("tables-owned", true, true, [](Project& p) {
        p.references.push_back({"other", "ta-bytes", Rva{0x3084}, RelocationKind::Dir32, "h", -0x10, Rva{0x1010}, diffzilla::ReferenceState::Accepted});
        p.references.push_back({"open", "tb-bytes", Rva{0x3094}, RelocationKind::Dir32, "", 0, Rva{0x1010}, diffzilla::ReferenceState::Accepted});
    }), [&](MainWindow& mapper, DiffWorkspace& workspace) {
        if (select_workspace_object(workspace, "tables.obj")) {
            wait_for([&] { auto* b = workspace.findChild<QPushButton*>("workspaceObjectCreateModule"); return b && b->isEnabled(); }, 3500);
            out.open([&] { press(workspace, "workspaceObjectCreateModule"); }, is_review, [&](QWidget& widget) {
                if (auto* rows = widget.findChild<QTreeWidget*>("workspaceCreateModuleRows"))
                    for (QTreeWidgetItemIterator entry(rows); *entry; ++entry)
                        if ((*entry)->childCount()) rows->expandItem(*entry);
                out.shot(widget, "create-module", "relocations-your-object-proves",
                         "Open tables.obj > Add to module, where the module owns both tables, and open both tables");
                static_cast<QDialog&>(widget).reject();
            }, 6500);
        }
        auto* action = workspace.findChild<QAction*>("diffAddToModule");
        auto* menu = workspace.findChild<QMenu*>("diffMappingMenu");
        if (!open_symbol(mapper, workspace, "_tableA") || !action || !menu ||
            !wait_for([&] { return action->isEnabled(); }, 6500)) return;
        menu->popup(workspace.mapToGlobal(QPoint(40, 40)));
        out.shot(*menu, "symbol", "add-to-module-menu", "Compare _tableA on the Symbol page and open Mapping");
        menu->hide();
    });
    // _tableB belongs to another module.
    with_workspace(tables("tables-other", true, true, [](Project& p) {
        p.modules.push_back({"other", "other", "other.obj"});
        std::ranges::find(p.contributions, std::string("tb-bytes"), &Contribution::id)->module_id = "other";
    }), [&](MainWindow& mapper, DiffWorkspace& workspace) {
        auto* action = workspace.findChild<QAction*>("diffAddToModule");
        auto* menu = workspace.findChild<QMenu*>("diffMappingMenu");
        if (!open_symbol(mapper, workspace, "_tableB") || !action || !menu ||
            !wait_for([&] { return !action->isEnabled() && action->toolTip().startsWith("Module other"); }, 6500)) return;
        menu->popup(workspace.mapToGlobal(QPoint(40, 40)));
        settle(80);
        out.tooltip(*menu, menu->actionGeometry(action).center(), "symbol-add-to-module-disabled",
                    "Compare _tableB, which another module owns, open Mapping and hover over Add to module");
        menu->hide();
    });
    // _gArr+0 points to _after, a static values.obj defines; only _gArr is reviewed, so _after is not ticked.
    {
        Original original(native_path(files.filePath("static-elsewhere")));
        original.symbol("after").binding = SymbolBinding::Local;
        original.put_word(0x3000, original.base() + 0x3048);
        auto& p = original.project;
        p.image.sha256 = parse_pe(original.bytes).sha256();
        p.diff_configuration = with_diff_setting(p.diff_configuration, {"rebuilt_root"}, std::string("../objects"), DiffSettingsFile::Shared);
        const auto root = original.save("review");
        std::filesystem::create_directories(root / "objects");
        Bytes data;
        for (const unsigned value : {0u, 0x20u, 0x30u, 0x40u, 0x77u}) data.u(value, 4);
        testing::PdbDiffFixture::write(root / "objects" / "values.obj",
            coff({{".data", data, data_flags, {{0, 1, dir32}}}}, {{"_gArr", 0, 1, external}, {"_after", 16, 1, static_symbol}}));
        with_workspace(root, [&](MainWindow& mapper, DiffWorkspace& workspace) {
            auto* action = workspace.findChild<QAction*>("diffAddToModule");
            if (!open_symbol(mapper, workspace, "_gArr") || !action || !wait_for([&] { return action->isEnabled(); }, 6500)) return;
            out.open([&] { action->trigger(); }, is_review, [&](QWidget& widget) {
                out.shot(widget, "create-module", "static-elsewhere-is-a-number",
                         "Compare _gArr on the Symbol page and choose Mapping > Add to module, with _after not ticked");
                static_cast<QDialog&>(widget).reject();
            }, 6500);
        });
    }
}

void review_symbol_details(ReviewCaptures& out, const QDir& files)
{
    const auto path = native_path(files.filePath("padding"));
    std::filesystem::create_directories(path);
    testing::DiffPaddingFixture padded(path);
    MainWindow mapper;
    mapper.show();
    mapper.open_project(fixture_path(padded.root), fixture_path(padded.image_path));
    if (!capture_ready(mapper)) return;
    run_action(mapper, "showDiffAction")();
    auto* workspace = mapper.comparison_workspace();
    auto page = compare::object(mapper);
    if (!workspace || !page) return;
    activate();
    page.follow_symbol("chars", "unit");
    page.open_object(fixture_path(padded.object_path));
    auto* explain = workspace->findChild<QPlainTextEdit*>("diffExplain");
    if (wait_for([&] { return explain && explain->toPlainText().contains("probable zero tail"); }, 6500)) {
        run_action(*workspace, "diffDetailsAction")();
        out.shot(*workspace, "symbol", "padding-tail-explained", "Compare chars and open View > Details to see its padding explanation");
        out.table_surfaces(*workspace, "symbol-data");
    }
}

void review_masks_and_archive(ReviewCaptures& out, const QDir& files)
{
    const auto path = native_path(files.filePath("mask-options"));
    std::filesystem::create_directories(path);
    testing::DiffFixture fixture(path);
    auto project = fixture.project;
    DiffMask mask;
    mask.id = "review";
    mask.symbol = "entry";
    mask.unit = "unit";
    mask.image_sha256 = load_pe(fixture.image_path).sha256();
    mask.offset = 1;
    mask.size = 1;
    mask.note = "Synthetic comparison note";
    project.diff_configuration = with_diff_mask({}, mask);
    const auto mapping = path / "mapping";
    save_project_new(project, mapping);
    const auto archive_path = path / "fixture.lib";
    std::vector<std::byte> archive;
    for (char c : std::string_view("!<arch>\n")) archive.push_back(std::byte(c));
    testing::archive_append(archive, "first.obj/", read_binary(fixture.object_path));
    testing::archive_append(archive, "second.obj/", read_binary(fixture.object_path));
    testing::PdbDiffFixture::write(archive_path, archive);
    MainWindow mapper;
    mapper.show();
    mapper.open_project(fixture_path(mapping), fixture_path(fixture.image_path));
    if (!capture_ready(mapper)) return;
    run_action(mapper, "showDiffAction")();
    auto* workspace = mapper.comparison_workspace();
    auto page = compare::object(mapper);
    if (!workspace || !page) return;
    activate();
    page.follow_symbol("entry", "unit");
    page.open_object(fixture_path(fixture.object_path));
    auto* rows = workspace->findChild<QTableView*>("diffRows");
    if (!wait_for([&] { return rows && rows->model() && rows->model()->rowCount() > 0; }, 5500)) return;
    if (auto* source = workspace->findChild<QComboBox*>("diffTargetSource")) {
        source->setCurrentIndex(1);
        auto* status = workspace->findChild<QLabel*>("diffStatus");
        if (wait_for([&] { return status && status->text().contains("saved snapshot"); }, 4500))
            out.shot(*workspace, "symbol", "saved-mapping-read-only", "Select Saved mapping (read-only) as the Original source");
        source->setCurrentIndex(0);
    }
    out.open(run_action(*workspace, "diffOptionsAction"), [](QWidget& w) { return qobject_cast<QDialog*>(&w); },
        [&](QWidget& options) {
            auto* masks = options.findChild<QAbstractButton*>("diffManageMasks");
            if (masks && masks->isEnabled()) {
                bool listed = false;
                QTimer watch;
                QObject::connect(&watch, &QTimer::timeout, [&] {
                    for (auto* widget : QApplication::topLevelWidgets()) {
                        if (!widget->isVisible()) continue;
                        if (widget->objectName() == "diffMaskEditor") {
                            watch.stop();
                            out.shot(*widget, "symbol-dialog", "edit-listed-mask", "Masks > Edit selected for a stored mask");
                            enter(*widget, "diffMaskSize", "0");
                            out.shot(*widget, "symbol-dialog", "invalid-mask", "Set the stored mask length to zero");
                            static_cast<QDialog*>(widget)->reject();
                            break;
                        }
                        if (!listed && widget->objectName() == "diffMaskPicker") {
                            listed = true;
                            out.shot(*widget, "symbol-dialog", "listed-masks", "Options > Masks");
                            out.table_surfaces(*widget, "masks");
                            press(*widget, "diffMaskEditSelected");
                            break;
                        }
                    }
                });
                watch.start(30);
                masks->click();
            }
            out.open([&] { choose_file([&] { press(options, "chooseDiffArchive"); }, fixture_path(archive_path)); },
                [](QWidget& w) { return w.objectName() == "archiveMemberDialog"; }, [&](QWidget& w) {
                    out.shot(w, "symbol-dialog", "archive-member-picker", "Options > Library and choose the synthetic two-member archive");
                    out.table_surfaces(w, "archive-picker");
                    static_cast<QDialog&>(w).reject();
                });
            static_cast<QDialog&>(options).reject();
        });
}

void review_special_projects(ReviewCaptures& out, const QDir& files)
{
    using namespace create_module_testing;
    const auto root = native_path(files.filePath("review-cases"));
    Original original(root);
    const auto objects = root / "objects";
    std::filesystem::create_directory(objects);
    auto& project = original.project;
    project.name = "Confirmation fixture";
    std::erase_if(project.symbols, [](const auto& row) { return row.name == "_dup"; });
    project.modules = {{"reservation", "chain", "reserved.obj"}, {"values", "Values", "values.obj"}};
    project.diff_configuration = with_diff_build_paths({}, {{}, "../objects"});
    Bytes chain;
    chain.resize(49, std::byte{0x40});
    chain[32] = std::byte{0xeb};
    chain[33] = std::byte{0x0e};
    chain[48] = std::byte{0xc3};
    for (unsigned n = 0; n < 32; ++n) original.put(0x1000 + n, {0x40});
    original.put(0x1020, {0xeb, 0x0e});
    original.put(0x1030, {0xc3});
    original.symbol("f").size = 16;
    original.symbol("g").size = 16;
    original.symbol("h").size = 2;
    original.function("i", "_i", 0x1030, 1);
    testing::PdbDiffFixture::write(objects / "chain.obj", coff({{".text", chain, text_flags, {}}},
        {{"_f",0,1,external,function_type},{"_g",16,1,external,function_type},
         {"_h",32,1,external,function_type},{"_i",48,1,external,function_type}}));
    testing::PdbDiffFixture::write(objects / "values.obj", coff({{".data",
        body({0x10,0,0,0,0x20,0,0,0,0x30,0,0,0,0x40,0,0,0,0x77,0,0,0}),data_flags,{}}},
        {{"_gArr",0,1,external},{"_after",16,1,external}}));
    for (unsigned n = 0; n < 16; ++n) original.put(0x1040 + n, {0x40});
    original.put(0x1050, {0x33,0xc0,0xc3});
    original.function("j", "_j", 0x1040, 16);
    original.function("k", "_k", 0x1050, 3);
    Bytes pair;
    pair.resize(16, std::byte{0x40});
    for (const auto byte : body({0x33,0xc0,0xc3})) pair.push_back(byte);
    testing::PdbDiffFixture::write(objects / "pairchain.obj", coff({{".text",pair,text_flags,{}}},
        {{"_j",0,1,external,function_type},{"_k",16,1,external,function_type}}));
    testing::PdbDiffFixture::write(objects / "unpaired.obj", coff({{".text",body({0x33,0xc0,0xc3}),text_flags,{}}},
        {{"MissingCode",0,1,external,function_type}}));
    testing::PdbDiffFixture::write(objects / "unreadable.obj", std::vector<std::byte>(512, std::byte{0x7f}));
    for (unsigned n = 0; n < 45; ++n) {
        const auto name = "Sample" + std::to_string(n);
        const auto rva = 0x1100 + 4 * n;
        original.put(rva, {0x33,0xc0,0xc3});
        original.function(name.c_str(), name.c_str(), rva, 3);
        testing::PdbDiffFixture::write(objects / (name + ".obj"), coff({{".text",body({0x33,0xc0,0xc3}),text_flags,{}}},
            {{name,0,1,external,function_type}}));
    }
    project.image.sha256 = parse_pe(original.bytes).sha256();
    save_project_new(project, root / "mapping");
    testing::PdbDiffFixture::write(root / "original.exe", original.bytes);
    MainWindow mapper;
    mapper.show();
    mapper.open_project(fixture_path(root / "mapping"), fixture_path(root / "original.exe"));
    if (!capture_ready(mapper)) return;
    run_action(mapper, "showImageDiffAction")();
    auto* workspace = mapper.comparison_workspace();
    if (!workspace) return;
    activate();
    auto* tabs = child<QTabBar>(*workspace, "workspaceProjectTabs");
    auto* project_page = workspace->project_page();
    if (!wait_for([&] { return workspace->frame() && compare::WorkerProbe::idle(*project_page); }, 8000)) return;
    tabs->setCurrentIndex(DiffWorkspace::SummaryTab);
    auto* map = workspace->findChild<QWidget*>("workspaceObjectTreemap");
    if (map && !map->isVisible()) press(*workspace, "workspaceTreemapToggle");
    out.shot(*workspace, "treemap", "tiny-cells", "Compare the chain and forty-five three-byte symbols in separate objects, then open Summary");
    tabs->setCurrentIndex(DiffWorkspace::ObjectsTab);
    if (workspace->frame()->native_report && workspace->frame()->native_report->unreadable > 0)
        out.shot(*workspace, "project", "object-unreadable", "Compare an objects folder containing an invalid unreadable.obj");
    tabs->setCurrentIndex(DiffWorkspace::AllSymbolsTab);
    if (workspace->frame()->native_report && workspace->frame()->native_report->unreadable > 0)
        out.shot(*workspace, "project", "all-symbols-unreadable", "Open All symbols after the invalid object is reported");
    if (select_workspace_object(*workspace, "chain.obj")) {
        out.open([&] { press(*workspace, "workspaceObjectCreateModule"); },
            [](QWidget& w) { return w.objectName() == "workspaceCreateModuleReview"; }, [&](QWidget& w) {
                out.shot(w, "create-module", "fallthrough-unavailable-and-collision",
                    "Open chain.obj > Create module with chain already reserved and a jump crossing the last allocation");
                static_cast<QDialog&>(w).reject();
            }, 6500);
    }
    if (select_workspace_object(*workspace, "pairchain.obj")) {
        out.dialog([&] { press(*workspace, "workspaceObjectCreateModule"); }, "create-module", "fallthrough-pair",
            "Open pairchain.obj > Create module for the two adjacent functions", "workspaceCreateModuleReview");
    }
    if (select_workspace_object(*workspace, "unpaired.obj"))
    {
        out.shot(*workspace, "object", "unpaired-definition", "Open unpaired.obj, which defines a symbol with no original pair");
        out.dialog([&] { press(*workspace, "workspaceObjectCreateModule"); }, "create-module", "no-paired-symbols",
            "Open Create module for an object with no paired symbols", "workspaceCreateModuleReview");
        if (auto* rows = workspace->findChild<QTreeView*>("workspaceObjectRows")) {
            const auto symbol = find_row(*rows->model(), "MissingCode", {}, 1);
            if (symbol.parent().isValid() && select_row(*rows, symbol))
                out.shot(*workspace, "object", "defined-no-score",
                    "Select MissingCode in unpaired.obj and read its Defined, no score label");
        }
    }
    if (select_workspace_object(*workspace, "values.obj")) {
        out.shot(*workspace, "object", "data-only", "Open values.obj and read its data score on the Object page");
        wait_for([&] { auto* b = workspace->findChild<QPushButton*>("workspaceObjectCreateModule"); return b && b->isEnabled(); }, 3500);
        review_create(out, *workspace, mapper, "add-to-module");
    }
    press(*workspace, "workspaceSize0");
    tabs->setCurrentIndex(DiffWorkspace::NoPairTab);
    auto* rows = child<QTableView>(*workspace, "workspaceProjectTable2");
    if (rows && select_row(*rows, rows->model()->index(0, 0))) {
        out.open(run_action(*workspace, "workspaceNoPairPair"), [](QWidget& w) { return w.objectName() == "diffPairDialog"; },
                [&](QWidget& w) {
                    w.activateWindow();
                    activate();
                    settle(80);
                    press(w, "pairSearchSimilar");
                    auto* more = w.findChild<QPushButton*>("pairShowMore");
                    if (wait_for([&] { return more && more->isVisible() && more->isEnabled(); }, 6500)) {
                        more->click();
                        auto* list = w.findChild<QListWidget*>("diffPairList");
                        wait_for([&] { return list && list->count() > 16; }, 4500);
                        out.shot(w, "pair-picker", "show-more", "Find similar code in the original, then click Show more to score the next page");
                    }
                    static_cast<QDialog&>(w).reject();
                }, 6500);
    }
    if (select_workspace_object(*workspace, "values.obj"))
        review_create(out, *workspace, mapper, "add-to-module", [&] { mapper.session().rename_module("values", "Changed values"); });
}

void review_relocation_symbols(ReviewCaptures& out, const QDir& files, bool numbered)
{
    using namespace create_module_testing;
    const auto directory = native_path(files.filePath(numbered ? "numbered" : "renamed"));
    std::filesystem::create_directories(directory);
    testing::DiffFixture fixture(directory, !numbered);
    Project project = fixture.project;
    auto bytes = read_binary(fixture.image_path);
    if (numbered) {
        const auto entry = body({0x68,0x10,0x10,0x40,0,0xc3});
        const auto cleanup = body({0x33,0xc0,0xc3});
        std::ranges::copy(entry, bytes.begin() + 0x200);
        std::ranges::copy(cleanup, bytes.begin() + 0x210);
        project.contributions.front().size = 0x20;
        project.symbols = {{"entry", "Entry", {}, "code", Rva{0x1000}, SymbolBinding::External, SymbolKind::Function, 6},
                           {"later", "$L70", {}, "code", Rva{0x1010}, SymbolBinding::Local, SymbolKind::Function, 3}};
        project.references = {{"field", "code", Rva{0x1001}, RelocationKind::Dir32, "later", 0, Rva{0x1010}}};
        testing::PdbDiffFixture::write(fixture.object_path, coff(
            {{".text", body({0x68,0,0,0,0,0xc3}), text_flags, {{1,1,dir32}}},
             {".text$x", body({0x33,0xc0,0xc3,0x33,0xc9,0xc3}), text_flags, {}}},
            {{"Entry",0,1,external,function_type},{"$L8",0,2,6},{"$L70",3,2,6}}));
    } else {
        const auto code = body({0x55,0xa1,0,0x20,0x40,0,0xa1,4,0x20,0x40,0,0x5d,0xc3});
        const auto offset = parse_pe(bytes).file_offset(Rva{0x1000}, code.size()).value();
        std::ranges::copy(code, bytes.begin() + offset);
        project.contributions[0].size = 13;
        project.symbols[0].size = 13;
        project.symbols.push_back({"second", "_Second", {}, {}, Rva{0x2004}, SymbolBinding::External, SymbolKind::Data});
        project.references[0].source = Rva{0x1002};
        project.references.push_back({"field2", "code", Rva{0x1007}, RelocationKind::Dir32, "second", 0, Rva{0x2004}});
        auto text = code;
        std::fill_n(text.begin() + 2, 4, std::byte{});
        std::fill_n(text.begin() + 7, 4, std::byte{});
        testing::PdbDiffFixture::write(fixture.object_path, coff(
            {{".text", text, text_flags, {{2,1,dir32},{7,2,dir32}}}},
            {{"Entry",0,1,external,function_type},{"_ChangedX",0,0,external},{"_ChangedY",0,0,external}}));
    }
    const auto root = directory / "mapping";
    project.image.sha256 = parse_pe(bytes).sha256();
    save_project_new(project, root);
    testing::PdbDiffFixture::write(fixture.image_path, bytes);
    MainWindow mapper;
    mapper.show();
    mapper.open_project(fixture_path(root), fixture_path(fixture.image_path));
    if (!capture_ready(mapper)) return;
    run_action(mapper, "showDiffAction")();
    auto* workspace = mapper.comparison_workspace();
    auto page = compare::object(mapper);
    if (!workspace || !page) return;
    activate();
    page.follow_symbol("entry", "unit");
    page.open_object(fixture_path(fixture.object_path));
    auto* rows = workspace->findChild<QTableView*>("diffRows");
    if (!wait_for([&] { return rows && rows->model()->rowCount() > 1 && compare::WorkerProbe::idle(*workspace->findChild<SymbolPage*>()); }, 6500)) return;
    if (numbered) {
        out.shot(*workspace, "symbol", "numbered-reference-row", "Compare Entry, where corresponding relocations name $L70 and $L8");
        if (auto* chip = workspace->findChild<QWidget*>("diffMayChange"))
            out.tooltip(*chip, chip->rect().center(), "symbol-numbered-names");
        page.follow_symbol("later", "unit");
        auto* name = workspace->findChild<QLabel*>("diffBaseName");
        if (wait_for([&] { return name && name->text() == "$L8"; }, 5500))
            out.shot(*workspace, "symbol", "numbered-symbols-paired", "Follow the original $L70 to its paired definition $L8");
    } else {
        select_row(*rows, rows->model()->index(1, 0));
        auto* fix = workspace->findChild<QLabel*>("diffNameFixText");
        if (fix && fix->isVisible()) {
            out.shot(*workspace, "symbol", "names-differ-fix", "Select the differing relocation in Entry to show the name fix");
            out.dialog(run_action(*workspace, "diffApplyNames"), "symbol-dialog", "apply-names", "Mapping > Apply names in the mapping");
        }
        select_row(*rows, rows->model()->index(std::min(2, rows->model()->rowCount() - 1), 0));
        out.shot(*workspace, "symbol", "relocation-rows", "Select the next relocation operand in Entry");
        if (auto* next = workspace->findChild<QWidget*>("diffNextDifference"))
            out.tooltip(*next, next->rect().center(), "symbol-next-difference");
        if (auto* previous = workspace->findChild<QWidget*>("diffPreviousDifference"))
            out.tooltip(*previous, previous->rect().center(), "symbol-previous-difference");
        if (auto* side = workspace->findChild<QWidget*>("diffBaseSideLabel"))
            out.tooltip(*side, side->rect().center(), "symbol-row-legend");
        out.table_surfaces(*workspace, "symbol-relocations");
        // The Object page header offers Apply names; the row menu has only the one-row entry.
        workspace->set_size(DiffWorkspace::Object);
        auto* apply = workspace->findChild<QPushButton*>("workspaceObjectApplyNames");
        if (apply && wait_for([&] { return apply->isVisible(); }, 6500)) {
            out.shot(*workspace, "object", "apply-names-header", "Open the Object page of an object with names to apply");
            out.tooltip(*apply, apply->rect().center(), "object-apply-names-header");
            if (auto* rows = workspace->findChild<QTreeView*>("workspaceObjectRows"); rows && rows->model()) {
                const auto group = rows->model()->index(0, 0);
                if (rows->model()->rowCount(group) > 0) {
                    select_row(*rows, rows->model()->index(0, 0, group));
                    out.context(*rows->viewport(), rows->visualRect(rows->currentIndex()).center(), "object-apply-names-workspaceobjectrows-row");
                }
            }
        } else {
            std::cout << "object apply-names-header: header button not shown\n";
        }
    }
}

// The object gets a weak external, _WeakData with the fallback _External, on the relocation in Entry.
void write_weak_object(testing::DiffFixture& fixture)
{
    const auto image = load_pe(fixture.image_path);
    Section section{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{image.read(Rva{0x1000}, 6)}};
    std::vector<Symbol> symbols{
        {"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 6},
        {"fallback", "_External", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{Rva{0x2000}}, {}},
        {"weak", "_WeakData", SymbolBinding::External, SymbolKind::Data, WeakUndefinedSymbol{"fallback", 2}, {}}};
    const auto artifact = emit_coff(ExportPlan({section}, std::move(symbols), {{"field", "code", 1, RelocationKind::Dir32, "weak", 0}}));
    testing::PdbDiffFixture::write(fixture.object_path, artifact.bytes);
}

// The two weak marks in the Symbol page menus, the dialogs they open and the below 100% steps in the header.
void review_weak_marks(ReviewCaptures& out, const QDir& files)
{
    struct Case {
        const char* folder;
        const char* state;
        const char* description;
        bool weak_object;
        bool stored;
    };
    const Case cases[] = {
        {"plain-relocation", "no-weak-decision", "a relocation with no weak decision", false, false},
        {"weak-relocation", "weak-in-object", "a weak relocation in your object and no stored decision", true, false},
        {"stored-not-weak", "stored-not-weak-decision", "a weak relocation in your object and a stored not weak decision", true, true}};
    for (const auto& item : cases) {
        const auto directory = native_path(files.filePath(item.folder));
        std::filesystem::create_directories(directory);
        testing::DiffFixture fixture(directory, true);
        if (item.weak_object) write_weak_object(fixture);
        auto root = fixture.root;
        if (item.stored) {
            auto project = load_project_snapshot(fixture.root).project();
            project.schema_version = 3;
            project.required_features["weak-externals"] = 1;
            project.extra_tables = {
                {"sources.csv", metadata_schema(MetadataKind::Source).header,
                 {{"manual-source", "Synthetic not weak decision", sha256("not weak capture"), "1"}}},
                {"evidence/ordinary.csv", metadata_schema(MetadataKind::Evidence).header,
                 {{"ordinary", "weak-reference-v2", "field", "manual-source", "1",
                   R"({"version":2,"expression":"ordinary","unit_kind":"module","unit":"unit","context":"canonical","source":""})"}}}};
            root = directory / "stored-mapping";
            save_project_new(project, root);
        }
        MainWindow mapper;
        mapper.show();
        mapper.open_project(fixture_path(root), fixture_path(fixture.image_path));
        if (!capture_ready(mapper)) continue;
        run_action(mapper, "showDiffAction")();
        auto* workspace = mapper.comparison_workspace();
        auto page = compare::object(mapper);
        if (!workspace || !page) continue;
        activate();
        page.follow_symbol("entry", "unit");
        page.open_object(fixture_path(fixture.object_path));
        auto* rows = workspace->findChild<QTableView*>("diffRows");
        auto* not_weak = workspace->findChild<QAction*>("diffOrdinaryRepair");
        auto* symbol = workspace->findChild<SymbolPage*>();
        if (!wait_for([&] { return rows && symbol && rows->model()->rowCount() > 0 && compare::WorkerProbe::idle(*symbol); }, 6500))
            continue;
        select_row(*rows, rows->model()->index(0, 0));
        if (!wait_for([&] { return not_weak && not_weak->isEnabled(); }, 6500)) continue;
        const QString state = item.state;
        out.shot(*workspace, "symbol", state, "Compare Entry with " + QString(item.description));
        out.context(*rows->viewport(), rows->visualRect(rows->currentIndex()).center(), "symbol-" + state + "-diffrows-row");
        if (auto* menu = workspace->findChild<QMenu*>("diffMappingMenu")) {
            menu->popup(workspace->mapToGlobal(QPoint(40, 40)));
            out.shot(*menu, "symbol-menu", "mapping-" + state, "Open Mapping on the Symbol page with " + QString(item.description));
            menu->hide();
        }
        if (!item.weak_object) {
            for (const auto* name : {"diffNextSymbol", "diffPreviousSymbol"})
                if (auto* step = workspace->findChild<QWidget*>(name); step && step->isVisible())
                    out.tooltip(*step, step->rect().center(), QString("symbol-header-") + (name == std::string_view("diffNextSymbol") ? "next" : "previous") + "-below-100");
            out.dialog(run_action(*workspace, "diffOrdinaryRepair"), "symbol-dialog", "mark-not-weak",
                       "Mapping > Mark relocation as not weak…", "ordinaryRepairDialog");
        }
        if (item.weak_object)
            out.dialog(run_action(*workspace, "diffWeakRepair"), "symbol-dialog", "mark-weak-" + state,
                       "Mapping > Mark relocation as weak…", "weakRepairDialog");
    }
}

void review_linked(ReviewCaptures& out, MainWindow& mapper, const std::filesystem::path& root)
{
    run_action(mapper, "showLinkedDiffAction")();
    auto* workspace = mapper.comparison_workspace();
    if (!workspace) return;
    auto* linked = workspace->linked_page();
    auto* tabs = child<QTabWidget>(*linked, "linkedDiffTabs");
    auto* status = child<QLabel>(*workspace, "linkedDiffStatus");
    if (!tabs || !status) return;
    auto path = [&](const char* file) { return fixture_path(root / file); };
    out.shot(*workspace, "linked-exe", "empty", "Open Linked exe before choosing files");
    out.dialog(run_action(*workspace, "linkedDiffInputsAction"), "linked-dialog", "inputs-empty", "Linked exe > File > Inputs");
    linked->open_inputs(path("linked.exe"), path("linked.map"), path("inputs.json"));
    activate();
    if (!wait_for([&] { return status->text().startsWith("Ready:") && compare::WorkerProbe::idle(*linked); }, 10000)) return;
    out.dialog(run_action(*workspace, "linkedDiffInputsAction"), "linked-dialog", "inputs-filled", "Linked exe > File > Inputs after choosing the linked files");
    out.dialog(run_action(*workspace, "linkedDiffOptionsAction"), "linked-dialog", "options", "Linked exe > Compare > Options");
    if (wait_for([&] { return linked->to_do_report() != nullptr; }, 8000)) {
        tabs->setCurrentIndex(0);
        out.shot(*workspace, "linked-exe", "to-do-list", "Compare linked.exe, linker map and inputs list, then open To do");
        out.table_surfaces(*workspace, "linked-to-do");
    }
    tabs->setCurrentIndex(1);
    out.shot(*workspace, "linked-exe", "objects", "Open Objects after the linked comparison");
    out.table_surfaces(*workspace, "linked-objects");
    tabs->setCurrentIndex(2);
    auto* target = child<QLineEdit>(*linked, "linkedDiffTarget");
    auto* symbol_status = child<QLabel>(*linked, "linkedDiffSymbolStatus");
    if (!target || !symbol_status) return;
    for (const auto& [name, id, state] : {std::tuple{"Entry", "entry", "code"}, {"Data", "data", "data"}}) {
        target->setText(id);
        press(*linked, "linkedDiffCompareSymbol");
        const auto* result = workspace->findChild<QTableView*>("linkedDiffRows");
        if (wait_for([&] { return result && result->model() && result->model()->rowCount() > 0 &&
                                 symbol_status->text().contains(name) && compare::WorkerProbe::idle(*linked); }, 5500)) {
            out.shot(*workspace, "linked-exe", state, QString("Select %1 and compare it in Code / data").arg(name));
            out.table_surfaces(*workspace, QString("linked-") + state);
        }
    }
    tabs->setCurrentIndex(3);
    if (auto* whole = dynamic_cast<LinkedImageView*>(linked->findChild<QWidget*>("linkedImagePage"))) {
        whole->show_unexplained();
        out.shot(*workspace, "linked-exe", "unowned-stretches", "Open Whole image and navigate to unexplained stretches");
        out.table_surfaces(*workspace, "linked-whole-image");
    }
    for (int tab = 4; tab < tabs->count(); ++tab) {
        tabs->setCurrentIndex(tab);
        out.shot(*workspace, "linked-exe", slug(tabs->tabText(tab)), "Open " + tabs->tabText(tab) + " in Linked exe");
        out.table_surfaces(*workspace, "linked-" + slug(tabs->tabText(tab)));
    }
    workspace->close();
}

void review_build(ReviewCaptures& out, MainWindow& mapper)
{
    run_action(mapper, "showDiffAction")();
    auto* workspace = mapper.comparison_workspace();
    if (!workspace) return;
    auto* panel = workspace->findChild<BuildPanel*>();
    if (!panel) return;
    auto* dock = workspace->findChild<QDockWidget*>("diffBuildDock");
    workspace->addDockWidget(Qt::BottomDockWidgetArea, dock);
    dock->show();
    out.shot(*workspace, "build-panel", "idle", "Show the Build panel before entering a command");
    if (auto* enable = panel->findChild<QCheckBox*>("buildOnSourceChange"); enable && enable->isEnabled()) {
        enable->click();
        if (enable->isChecked()) {
            out.shot(*workspace, "build-panel", "source-change-on", "Enable Build when a source file changes");
            enable->click();
        }
    }
    if (auto* advanced = panel->findChild<QAbstractButton*>("buildAdvanced")) advanced->click();
    out.shot(*workspace, "build-panel", "advanced", "Expand Advanced in the Build panel");
    for (const auto& [name, state] : {std::pair{"reviewProjectBuildAll", "build-review-project"},
                                     std::pair{"reviewProjectBuildUnit", "build-review-object"}})
        if (auto* control = panel->findChild<QWidget*>(name); control && !control->isEnabled())
            out.tooltip(*control, control->rect().center(), state);
    out.open([&] { press(*panel, "editProjectBuild"); }, [](QWidget& w) { return w.objectName() == "buildProjectEditor"; }, [&](QWidget& w) {
        auto* tabs = w.findChild<QTabWidget*>();
        for (int n = 0; n < 2; ++n) {
            tabs->setCurrentIndex(n);
            const auto scope = n == 0 ? QStringLiteral("all") : QStringLiteral("unit");
            const auto key = [&](const char* prefix) { return QByteArray(prefix) + scope.toLatin1(); };
            const auto action = "Build > Advanced > Shared commands > " + tabs->tabText(n);
            out.shot(w, "build-command", scope + "-empty", action);
            press(w, key("sharedBuildEnabled_").constData());
            enter(w, key("sharedBuildProgram_").constData(), "./synthetic-builder.exe");
            enter(w, key("sharedBuildDirectory_").constData(), ".");
            out.shot(w, "build-command", scope + "-filled", action + " and enter a program and Run in");
            enter(w, key("sharedBuildProgram_").constData(), "?:/invalid<path>");
            press(w, "applySharedBuildSettings");
            out.shot(w, "build-command", scope + "-invalid-input", action + " and try to apply an invalid program path");
            enter(w, key("sharedBuildProgram_").constData(), "./synthetic-builder.exe");
        }
        static_cast<QDialog&>(w).reject();
    });
    build::CommandSpecification command;
    command.project_root = native_path(mapper.session().info().root);
    command.process.working_directory = command.project_root;
    command.process.executable = native_path(QCoreApplication::applicationFilePath());
    command.process.arguments = {"--batch27-fail-build"};
    command.process.output_policy = detail::ProcessOutputPolicy::RetainTail;
    panel->set_proposal(build::propose_command(command));
    out.open([&] { press(*panel, "configureDiffBuild"); }, [](QWidget& w) { return w.objectName() == "buildReviewDialog"; },
        [&](QWidget& w) {
            out.shot(w, "build-panel", "command-approval", "Build > Advanced > Configure a synthetic command and review its approval prompt");
            press(w, "buildApproveRun");
            if (w.isVisible()) static_cast<QDialog&>(w).reject();
        });
    if (wait_for([&] { return panel->running(); }, 2500)) {
        out.shot(*workspace, "build-panel", "running", "Run a synthetic command that emits output and exits with status 7");
        press(*workspace, "workspaceSize0");
        if (auto* tabs = workspace->findChild<QTabBar*>("workspaceProjectTabs"))
            for (const auto& [tab, name] : {std::pair{DiffWorkspace::ObjectsTab, "objects"}, {DiffWorkspace::AllSymbolsTab, "all-symbols"}}) {
                tabs->setCurrentIndex(tab);
                auto* stale = workspace->findChild<QWidget*>("workspaceGlobalScoresOutOfDate");
                if (panel->running() && stale && stale->isVisible())
                    out.shot(*workspace, "project", QString("scores-out-of-date-") + name,
                        "Read the out-of-date scores while the build is running", 25);
            }
    }
    auto* output = panel->findChild<QPlainTextEdit*>("diffBuildOutput");
    if (wait_for([&] { return !panel->running() && output && output->toPlainText().contains("Synthetic failure"); }, 6000))
        out.shot(*workspace, "build-panel", "failed-with-output", "Wait for the synthetic command to finish with status 7");
    if (auto* notice = static_cast<SetupBanner*>(workspace->findChild<QWidget*>("workspaceBuildNotice"));
        notice && wait_for([&] { return notice->message().contains("The comparison after the build"); }, 6000))
        out.shot(*workspace, "build-panel", "failed-comparison-complete", "Wait for the comparison following the failed build");
    if (auto* watch = panel->findChild<QCheckBox*>("buildOnSourceChange"); watch && watch->isEnabled() && !watch->isChecked()) {
        watch->click();
        if (watch->isChecked()) {
            out.shot(*workspace, "build-panel", "source-change-on", "Turn on Build when a source file changes after command approval");
            watch->click();
        }
    }
    workspace->close();
}

int batch27_capture(const QString& directory, const QString& theme)
{
    if (QGuiApplication::platformName() != "offscreen" || (theme != "light" && theme != "dark")) return 2;
    const QDir batch(directory);
    out_dir = batch.filePath("captures");
    inventory_dir = batch.filePath("inventory");
    QDir().mkpath(out_dir);
    QDir().mkpath(inventory_dir);
    QTemporaryDir scratch(batch.filePath("fixture-XXXXXX"));
    if (!scratch.isValid()) return 2;
    const QDir files(scratch.path());
    QCoreApplication::setOrganizationName("diffzilla-capture");
    QCoreApplication::setApplicationName("batch27");
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, files.filePath("preferences"));
    QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, files.filePath("preferences"));
    apply_theme(theme == "light" ? "white" : "dark-grey");
    qputenv("DIFFZILLA_CAPTURE_SIZE", "1440x900");
    ReviewCaptures out{theme, QFile(batch.filePath("captured-" + theme + ".tsv")), {}};
    const auto groups = qEnvironmentVariable("DIFFZILLA_REVIEW_GROUPS").split(',', Qt::SkipEmptyParts);
    const auto enabled = [&](const char* group) { return groups.isEmpty() || groups.contains(QLatin1String(group)); };
    if (!out.record.open(QIODevice::WriteOnly | (groups.isEmpty() ? QIODevice::Truncate : QIODevice::Append))) return 2;
    std::cout << std::unitbuf;
    const auto root = native_path(files.filePath("linked"));
    testing::emit_link_symbol_fixture(root);
    std::ofstream(root / "inputs.json", std::ios::binary)
        << R"({"schema":"diffzilla.link-inputs","schema_version":1,"inputs":[{"id":"actual","unit":"unit","map_object":"unit.obj","path":"unit.obj"}]})";
    auto linked = read_binary(root / "linked.exe");
    linked[0x200] = std::byte{0xa3};
    testing::PdbDiffFixture::write(root / "linked.exe", linked);
    const auto busy_relocation = [&] {
        MainWindow mapper;
        mapper.show();
        mapper.open_project(fixture_path(root / "project"), fixture_path(root / "original.exe"));
        return capture_ready(mapper) && review_busy_relocation_menu(out, mapper) ? 0 : 3;
    };
    if (groups == QStringList{QStringLiteral("mapper-busy-relocation")})
        return busy_relocation();
    if (enabled("start")) {
        MainWindow start;
        start.show();
        review_start(out, start, files, fixture_path(root / "original.exe"));
    }
    if (enabled("mapper")) {
        MainWindow mapper;
        mapper.show();
        mapper.open_project(fixture_path(root / "project"), fixture_path(root / "original.exe"));
        if (!capture_ready(mapper)) return 3;
        review_mapper(out, mapper, files);
        review_mapping_warnings(out, root);
    }
    if (enabled("external-settings")) {
        MainWindow mapper;
        mapper.show();
        mapper.open_project(fixture_path(root / "project"), fixture_path(root / "original.exe"));
        if (!capture_ready(mapper)) return 3;
        run_action(mapper, "showImageDiffAction")();
        auto* workspace = child<DiffWorkspace>(mapper, "diffWorkspace");
        if (!workspace) return 3;
        press(*workspace, "workspaceSettings");
        auto* settings = mapper.findChild<QDialog*>("settingsWindow");
        if (!settings || !settings->isVisible()) return 3;
        std::filesystem::create_directories(root / "project/.local");
        std::ofstream(root / "project/.local/diff.toml") << "source_folder='.'\n[criteria\n";
        mapper.session().check_external_changes(true);
        auto* banner = static_cast<SetupBanner*>(settings->findChild<QWidget*>("settingsMalformedFile"));
        if (!wait_for([&] { return mapper.session().info().local_stale && banner && banner->isVisible(); }, 6000))
            return 3;
        out.shot(*settings, "settings", "externally-malformed-local",
            "Open Settings, change This machine settings outside the app, and check for changes without reloading");
        press(*settings, "settingsCancel");
        std::filesystem::remove(root / "project/.local/diff.toml");
        if (!enabled("mapper"))
            review_mapping_warnings(out, root);
    }
    if (enabled("names")) {
        MainWindow mapper;
        mapper.show();
        mapper.open_project(fixture_path(root / "project"), fixture_path(root / "original.exe"));
        if (!capture_ready(mapper)) return 3;
        review_names(out, mapper, files);
        mapper.session().rename_module("unit", "Renamed module");
        if (capture_ready(mapper))
            out.shot(mapper, "mapper", "after-names-error", "Rename the module after closing the names list error");
    }
    if (enabled("treemap-empty")) {
        std::filesystem::create_directory(root / "empty-objects");
        auto project = load_project_snapshot(root / "project").project();
        project.diff_configuration = with_diff_setting(project.diff_configuration, {"rebuilt_root"},
                                                       std::string("../empty-objects"), DiffSettingsFile::Shared);
        const auto mapping = root / "empty-objects-project";
        save_project_new(project, mapping);
        MainWindow mapper;
        mapper.show();
        mapper.open_project(fixture_path(mapping), fixture_path(root / "original.exe"));
        if (!capture_ready(mapper)) return 3;
        run_action(mapper, "showImageDiffAction")();
        auto* workspace = child<DiffWorkspace>(mapper, "diffWorkspace");
        if (!workspace) return 3;
        child<QTabBar>(*workspace, "workspaceProjectTabs")->setCurrentIndex(DiffWorkspace::SummaryTab);
        auto* summary = child<QLabel>(*workspace, "workspaceSummaryEmpty");
        if (!wait_for([&] { return summary && summary->text().startsWith("The objects folder has no objects."); }, 8000))
            return 3;
        out.shot(*workspace, "treemap", "empty", "Compare an empty objects folder and see why there are no objects to draw");
    }
    if (enabled("missing-folder")) {
        auto project = load_project_snapshot(root / "project").project();
        project.diff_configuration = with_diff_setting(project.diff_configuration, {"rebuilt_root"},
                                                       std::string("../missing-objects"), DiffSettingsFile::Shared);
        const auto mapping = root / "missing-objects-project";
        save_project_new(project, mapping);
        MainWindow mapper;
        mapper.show();
        mapper.open_project(fixture_path(mapping), fixture_path(root / "original.exe"));
        if (!capture_ready(mapper)) return 3;
        run_action(mapper, "showDiffAction")();
        auto* workspace = child<DiffWorkspace>(mapper, "diffWorkspace");
        if (!workspace) return 3;
        auto* banner = static_cast<SetupBanner*>(workspace->findChild<QWidget*>("imageDiffBanner"));
        if (!wait_for([&] { return banner && banner->isVisible() && banner->message().contains("does not exist"); }, 6000))
            return 3;
        out.shot(*workspace, "object", "objects-folder-missing", "Open the Object page with a configured folder that does not exist");
        press(*workspace, "workspaceSize0");
        child<QTabBar>(*workspace, "workspaceProjectTabs")->setCurrentIndex(DiffWorkspace::SummaryTab);
        auto* summary = child<QWidget>(*workspace, "workspaceSummary");
        auto* toolbar_settings = child<QToolButton>(*workspace, "workspaceSettings");
        if (!summary || !toolbar_settings) return 3;
        const auto buttons = summary->findChildren<QPushButton*>();
        const auto found = std::ranges::find(buttons, toolbar_settings->text(), &QPushButton::text);
        if (found == buttons.end() || !wait_for([&] { return (*found)->isVisible(); }, 6000)) return 3;
        out.shot(*workspace, "project", "objects-folder-missing",
            "Open Summary before the first comparison, with a configured folder that does not exist");
        (*found)->click();
        auto* settings = mapper.findChild<QDialog*>("settingsWindow");
        if (!settings || !settings->isVisible()) return 3;
        std::filesystem::create_directory(root / "missing-objects");
        settings->reject();
        if (!wait_for([&] { return !banner->isVisible(); }, 6000)) return 3;
        out.shot(*workspace, "project", "summary-after-folder-created",
            "Create the objects folder while Settings is open, then close Settings to clear the warning");
    }
    if (enabled("symbol-missing-folder")) {
        testing::workspace::Fixture fixture(false, false, true);
        auto& workspace = *fixture.window;
        fixture.open();
        auto* symbol = workspace.findChild<SymbolPage*>();
        if (!wait_for([&] { return symbol && compare::WorkerProbe::idle(*symbol); }, 6500)) return 3;
        workspace.project_page()->open_root(testing::workspace::path(fixture.objects.parent_path() / "missing-objects"));
        auto* banner = static_cast<SetupBanner*>(workspace.findChild<QWidget*>("imageDiffBanner"));
        if (!wait_for([&] { return banner && banner->isVisible() && banner->message().contains("does not exist"); }, 6000))
            return 3;
        out.shot(workspace, "symbol", "objects-folder-missing", "Open a compared symbol and select an objects folder that does not exist");
    }
    if (enabled("linked")) {
        MainWindow mapper;
        mapper.show();
        mapper.open_project(fixture_path(root / "project"), fixture_path(root / "original.exe"));
        if (!capture_ready(mapper)) return 3;
        review_linked(out, mapper, root);
    }
    if (enabled("symbols")) {
        review_symbol_details(out, files);
        review_relocation_symbols(out, files, false);
        review_relocation_symbols(out, files, true);
    }
    if (enabled("special")) {
        review_special_projects(out, files);
        review_lower_score(out, files);
        review_add_to_module(out, files);
    }
    if (enabled("extra")) review_masks_and_archive(out, files);
    if (enabled("weak-marks")) review_weak_marks(out, files);
    if (!enabled("settings") && !enabled("workspace") && !enabled("build")) return 0;
    workspace_figures_testing::RichFixture rich;
    rich.root = rich.temp.path() / "capture-mapping";
    std::filesystem::create_directories(rich.temp.path() / "source");
    auto& config = rich.original.project.diff_configuration;
    config = with_diff_build_paths(config, {"../source", "../objects", "first", {}, "first.cpp"});
    config = with_diff_setting(config, {"original"}, std::string("../original.exe"), DiffSettingsFile::Shared);
    config = with_diff_setting(config, {"library_paths"}, std::vector<std::string>{"../objects/engine.lib"}, DiffSettingsFile::Shared);
    save_project_new(rich.original.project, rich.root);
    using namespace create_module_testing;
    testing::PdbDiffFixture::write(rich.objects / "exact.obj", coff({{".text",body({0xb8,6,0,0,0,0xc3}),text_flags,{}}},
        {{"E",0,1,external,function_type}}));
    std::ofstream(rich.temp.path() / "source/first.cpp") << "int first() { return 1; }\n";
    std::filesystem::create_directory(rich.root / ".local");
    std::ofstream(rich.root / ".local/diff.toml") << "[build]\ncommand = 'echo Synthetic build'\nrun_in = '.'\n";
    MainWindow mapper;
    mapper.show();
    mapper.open_project(fixture_path(rich.root), fixture_path(rich.image_path));
    if (!capture_ready(mapper)) return 3;
    if (enabled("settings")) {
        review_settings(out, mapper, "filled", files);
        review_settings(out, mapper, "invalid-input", files);
        review_settings_pending(out, mapper);
        const auto invalid = rich.temp.path() / "invalid-padding-mapping";
        save_project_new(rich.original.project, invalid);
        std::filesystem::create_directory(invalid / ".local");
        std::ofstream(invalid / ".local/diff.toml") << "padding='synthetic-invalid'\n";
        MainWindow invalid_mapper;
        invalid_mapper.show();
        invalid_mapper.open_project(fixture_path(invalid), fixture_path(rich.image_path));
        if (!capture_ready(invalid_mapper)) return 3;
        out.open(run_action(invalid_mapper, "mapperSettingsAction"),
            [](QWidget& window) { return window.objectName() == "settingsWindow"; },
            [&](QWidget& window) {
                auto* area = child<QScrollArea>(window, "settingsBody");
                if (area)
                    for (auto* box : window.findChildren<QGroupBox*>())
                        if (box->title() == "Comparison defaults") {
                            area->ensureWidgetVisible(box, 0, 20);
                            area->verticalScrollBar()->setValue(area->verticalScrollBar()->value() +
                                box->mapTo(area->viewport(), QPoint{}).y() - 8);
                            out.shot(window, "settings", "comparison-defaults-invalid-input",
                                "Open Settings with an invalid saved Padding value");
                            break;
                        }
                press(window, "settingsCancel");
            });
    }
    if (enabled("workspace")) review_workspace(out, mapper, rich);
    if (enabled("build")) review_build(out, mapper);
    return groups.isEmpty() ? busy_relocation() : 0;
}
}

int main(int argc, char** argv)
{
    if (argc == 2 && std::string_view(argv[1]) == "--batch27-fail-build") {
        std::cout << "Synthetic build started\n" << std::flush;
        std::this_thread::sleep_for(std::chrono::seconds(2));
        std::cout << "Synthetic failure\n";
        return 7;
    }
    const bool batch27 = argc == 4 && std::string_view(argv[1]) == "--batch27";
    if (batch27) {
        if (qEnvironmentVariable("QT_QPA_PLATFORM") != "offscreen") return 2;
#ifdef _WIN32
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#endif
        QApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    }
    QApplication app(argc, argv);
    if (batch27) return batch27_capture(QString::fromLocal8Bit(argv[2]), QString::fromLocal8Bit(argv[3]));
    if(argc>=3&&QString::fromLocal8Bit(argv[1])=="--workspace-synthetic"){
        out_dir=QString::fromLocal8Bit(argv[2]);QDir().mkpath(out_dir);
        QTemporaryDir preferences;QCoreApplication::setOrganizationName("diffzilla-capture");QCoreApplication::setApplicationName("workspace-capture");
        QSettings::setDefaultFormat(QSettings::IniFormat);QSettings::setPath(QSettings::IniFormat,QSettings::UserScope,preferences.path());QSettings::setPath(QSettings::IniFormat,QSettings::SystemScope,preferences.path());
        apply_theme(argc>3?QString::fromLocal8Bit(argv[3]):QString("white"));
        QTemporaryDir fixture(QDir(out_dir).filePath("synthetic-XXXXXX"));fixture.setAutoRemove(false);
        if(!fixture.isValid())return 2;
        workspace_figures_testing::RichFixture rich;
        rich.root=rich.temp.path()/"capture-mapping";
        rich.original.project.diff_configuration=with_diff_own(rich.original.project.diff_configuration,"object:removed.obj","RemovedHelper","Review after a synthetic rename");
        save_project_new(rich.original.project,rich.root);
        if (qEnvironmentVariableIsSet("DIFFZILLA_BATCH26A_EVIDENCE"))
        {
            const auto destination = native_path(QDir(out_dir).filePath("summary-fixture"));
            const auto project = destination / "project";
            const auto copy = std::filesystem::copy_options::recursive | std::filesystem::copy_options::overwrite_existing;
            std::filesystem::create_directories(project);
            std::filesystem::copy(rich.objects, destination / "objects", copy);
            std::filesystem::copy_file(rich.image_path, destination / "original.exe", copy);
            for (const auto &entry : std::filesystem::directory_iterator(rich.root))
                if (entry.path().filename() != ".local")
                    std::filesystem::copy(entry.path(), project / entry.path().filename(), copy);
        }
        const auto rich_path=[](const std::filesystem::path& path){return QString::fromStdU16String(path.u16string());};
        MainWindow mapper;
        mapper.show();
        auto context=mapper.project_context();
        mapper.open_project(rich_path(rich.root),rich_path(rich.image_path));
        if(!wait_for([&]{return context->session().info().loaded&&!context->session().busy();}))return 3;
        mapper.findChild<QAction*>("showImageDiffAction")->trigger();
        auto* opened_workspace=mapper.comparison_workspace();
        if(!opened_workspace)return 4;
        auto& workspace=*opened_workspace;
        activate();
        if(!wait_for([&]{return workspace.frame()&&compare::WorkerProbe::idle(*workspace.project_page());}))return 4;
        workspace.resize(1280,840);capture(workspace,"workspace-project");
        const auto* decision_warning = workspace.findChild<QLabel*>("workspaceDecisionWarnings");
        const bool project_warning_visible = decision_warning->isVisible();
        if (auto *map = workspace.findChild<QWidget *>("workspaceObjectTreemap"))
            capture(*map, "workspace-treemap");
        const auto frame=workspace.frame();QJsonObject selected;
        for(const auto& value:frame->symbols){const auto row=value.toObject();if(row["name"]=="B"){selected=row;break;}}
        if(selected.isEmpty())return 5;workspace.open_row(context->project_scores()->row(frame,selected));
        if(!wait_for([&]{return compare::WorkerProbe::idle(*workspace.findChild<SymbolPage*>());}))return 6;
        workspace.set_size(DiffWorkspace::Object);auto* object_rows=workspace.findChild<QTreeView*>("workspaceObjectRows");object_rows->setCurrentIndex(object_rows->model()->index(1,0,object_rows->model()->index(0,0)));capture(workspace,"workspace-object");
        workspace.set_size(DiffWorkspace::Symbol);capture(workspace,"workspace-symbol");
        const auto warning_text = decision_warning->text();
        if (decision_warning->isVisible() &&
            (warning_text.contains("the original does not use") ||
             warning_text.contains("more than one possible object") || warning_text.contains("RemovedHelper"))) {
            std::cerr << "A Project warning is visible on the Symbol page.\n";
            return 17;
        }
        const auto summary=frame->document["summary"].toObject();QJsonObject evidence{{"objects",summary["objects"].toObject()["total"]},{"missing",summary["not_in_any_object"].toObject()["count"]},{"no_pair",summary["no_pair"].toObject()["count"]},{"unused_library_members",summary["unused_library_members"]},{"code_exact",summary["measured"].toObject()["exact_code_percent"]},{"warning_visible",project_warning_visible}};
        workspace.set_size(DiffWorkspace::Project);workspace.findChild<QTabBar*>("workspaceProjectTabs")->setCurrentIndex(DiffWorkspace::NoPairTab);
        auto* no_pair_table=workspace.findChild<QTableView*>("workspaceProjectTable2");
        no_pair_table->setCurrentIndex(no_pair_table->model()->index(0,0));
        if(!workspace.findChild<QPushButton*>("workspaceNoPairPairButton")->isVisible())return 16;
        capture(workspace,"workspace-no-pair");
        const auto no_pair=frame->document["workspace"].toObject()["no_pair"].toObject()["rows"].toArray();if(no_pair.size()!=1)return 14;
        workspace.open_row(context->project_scores()->row(frame,frame->symbols[no_pair.first().toInteger()].toObject()));if(!wait_for([&]{return compare::WorkerProbe::idle(*workspace.findChild<SymbolPage*>());}))return 15;
        workspace.set_size(DiffWorkspace::Object);object_rows->setCurrentIndex(object_rows->model()->index(0,0,object_rows->model()->index(2,0)));
        evidence["quiet_line_visible"]=workspace.findChild<QLabel*>("workspaceNoModule")->isVisible();evidence["no_pair_rows"]=qint64(no_pair.size());capture(workspace,"workspace-object-no-module");
        const auto root=native_path(fixture.path())/"inputs";testing::emit_link_symbol_fixture(root);
        auto linked_bytes=read_binary(root/"linked.exe");linked_bytes[0x200]=std::byte{0xa3};testing::PdbDiffFixture::write(root/"linked.exe",linked_bytes);
        const auto path=[&](const char* name){return QString::fromStdU16String((root/name).u16string());};
        MainWindow linked_mapper;
        linked_mapper.show();
        linked_mapper.open_project(path("project"),path("original.exe"));
        if(!wait_for([&]{return linked_mapper.session().info().loaded&&!linked_mapper.session().busy();}))return 10;
        linked_mapper.findChild<QAction*>("showLinkedDiffAction")->trigger();
        auto* linked_host=linked_mapper.comparison_workspace();
        if(!linked_host)return 8;
        auto& linked_workspace=*linked_host;
        linked_workspace.resize(1280,840);
        activate();
        auto* linked=linked_workspace.linked_page();
        linked->open_inputs(path("linked.exe"),path("linked.map"),path("inputs.json"));
        auto* status=linked_workspace.findChild<QLabel*>("linkedDiffStatus");if(!status)return 8;
        if(!wait_for([&]{return status->text().startsWith("Ready:")&&compare::WorkerProbe::idle(*linked);}))return 7;
        if(!wait_for([&]{return linked->to_do_report()&&compare::WorkerProbe::idle(*linked);}))return 12;
        auto* tree=linked_workspace.findChild<QTreeView*>("workspaceTree");
        const auto expected=QString("Linked exe: %1 to do").arg(linked->to_do_report()->to_fix());
        if(!wait_for([&]{return tree->model()->index(tree->model()->rowCount()-1,0).data(Qt::ToolTipRole).toString()==expected;},1000))return 9;
        evidence["linked_findings"]=qint64(linked->to_do_report()->to_fix()+linked->to_do_report()->unexplained());
        linked->findChild<QTabWidget*>("linkedDiffTabs")->setCurrentIndex(3);auto* whole=dynamic_cast<LinkedImageView*>(linked->findChild<QWidget*>("linkedImagePage"));if(!whole||!whole->show_place(0x1000,0x1000))return 13;
        QFile facts(QDir(out_dir).filePath("workspace-facts.json"));if(!facts.open(QIODevice::WriteOnly))return 11;facts.write(QJsonDocument(evidence).toJson(QJsonDocument::Indented));facts.close();
        capture(linked_workspace,"workspace-linked");return 0;
    }
    if (argc < 3) {
        std::cerr << "Use diffzilla_gui_capture FIXTURE_ROOT NEW_OUTPUT_DIRECTORY [stages]\n";
        return 2;
    }
    root_dir = QString::fromLocal8Bit(argv[1]);
    out_dir = QString::fromLocal8Bit(argv[2]);
    const auto stages = argc > 3 ? QString::fromLocal8Bit(argv[3]) : QString("main,diff,image,linked");
    QDir().mkpath(out_dir);
    QTemporaryDir preferences;
    QCoreApplication::setOrganizationName("diffzilla-capture");
    QCoreApplication::setApplicationName("capture");
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, preferences.path());
    apply_saved_theme();
    const auto path = [](const QString& name) { return QDir(root_dir).filePath(name); };

    auto mapper = std::make_unique<MainWindow>();
    mapper->show();
    settle(300);
    capture(*mapper, "main-no-project");
    mapper->open_project(path("project"), path("original/harbor.exe"));
    if (!wait_for([&] { return mapper->session().info().loaded && !mapper->session().busy(); })) {
        std::cerr << "project did not load\n";
        return 1;
    }
    settle(800);
    activate();

    if (stages.contains("main")) {
        capture(*mapper, "main-first-run");
        mapper->activate_symbol("symbol-pathfind-52", Rva{0x1400});
        settle(600);
        capture(*mapper, "main-function");
        // Bytes the file explains: the headers at its very start, and its import table.
        mapper->navigate(Rva{0});
        settle(600);
        capture(*mapper, "main-file-start");
        QFile image_file(path("original/harbor.exe"));
        if (image_file.open(QIODevice::ReadOnly)) {
            const auto contents = image_file.readAll();
            const auto* first = reinterpret_cast<const std::byte*>(contents.constData());
            const auto image = parse_pe(std::vector<std::byte>(first, first + contents.size()));
            mapper->navigate(Rva{image.directory(ImageDirectory::Import).rva});
            settle(600);
            capture(*mapper, "main-import-table");
        }
        mapper->activate_symbol("symbol-pathfind-52", Rva{0x1400});
        settle(300);
        tabs_of(*mapper, "main");
        if (auto* tabs = mapper->findChild<QTabWidget*>("inspectorTabs")) tabs->setCurrentIndex(0);
        if (auto* allocation = mapper->findChild<QToolButton*>("contributionEditToggle")) {
            allocation->click();
            settle(200);
            capture(*mapper, "main-allocation");
            allocation->click();
        }
        for (auto* dock : mapper->findChildren<QDockWidget*>()) {
            if (dock->objectName() == "browserDock" || dock->objectName() == "inspectorDock") continue;
            dock->show();
            dock->raise();
            capture(*mapper, "main-dock-" + dock->objectName());
        }
    }
    if (stages.contains("diff")) {
        mapper->findChild<QAction*>("showDiffAction")->trigger();
        activate();
        auto window = compare::object(*mapper);
        auto* status = window->findChild<QLabel*>("diffStatus");
        window->show();
        capture(*window, "diff-empty");
        window->findChild<QLineEdit*>("diffTargetSelector")->setText("_find_path");
        window.open_object(path("rebuilt/pathfind.obj"));
        QTest::keyClick(window->findChild<QLineEdit*>("diffTargetSelector"), Qt::Key_Return);
        wait_for([&] { return status->text().contains("strict") || status->property("outOfDate").toBool(); });
        settle(500);
        std::cout << "status: " << status->text().toStdString() << "\n";
        auto* list = window->findChild<QListWidget*>("diffSymbols");
        // Comparing a definition scores the whole object for the list, as it does for anyone.
        const auto score_listed = [&](const QString& shown) {
            for (int n = 0; n < list->count(); ++n) {
                const auto symbol = list->item(n)->data(Qt::UserRole);
                if (!symbol.isValid() || list->item(n)->toolTip().section("<br>", 0, 0) != shown) continue;
                list->setCurrentRow(n);
                wait_for([&] { return status->text().contains(u'\u2194') && status->text().contains(" " + shown + " "); }, 5000);
                break;
            }
            settle(800);
        };
        score_listed("_find_path");
        auto* rows = window->findChild<QTableView*>("diffRows");
        const auto count = rows->model()->rowCount();
        int differing = -1;
        for (int n = 0; n < count && differing < 0; ++n)
            if (rows->model()->index(n, 0).data(Qt::DisplayRole).toString() !=
                rows->model()->index(n, 1).data(Qt::DisplayRole).toString()) differing = n;
        if (differing >= 0) rows->setCurrentIndex(rows->model()->index(differing, 0));
        capture(*window, "diff-function");
        {
            // A fixture has one object, so these units are made up to fill the list.
            auto units = std::make_shared<std::vector<diff::UnitOverview>>();
            const auto add = [&](const char* name, double match, std::size_t full, std::size_t functions, std::size_t not_settled, const char* state) {
                diff::UnitOverview unit;
                unit.id = name; unit.name = name; unit.state = state;
                unit.measured.code_bytes = 1000; unit.measured.matched_bytes = match * 10;
                unit.measured.functions = functions; unit.measured.functions_full = full; unit.measured.not_settled = not_settled;
                unit.first_rva = static_cast<std::uint32_t>(0x1000 * (units->size() + 1));
                units->push_back(std::move(unit));
            };
            add("game/pathfind", 96.4, 7, 9, 2, "differs");
            add("game/tables", 100, 4, 4, 0, "matched");
            add("game/weapons", 100, 3, 3, 1, "incomplete");
            add("game/ai/scoring", 41.2, 1, 12, 3, "differs");
            add("game/ai/orders", 88.8, 5, 11, 0, "differs");
            add("support/runtime", 0, 0, 0, 0, "not-built");
            units->back().measured.code_bytes = 0;
            window.set_unit_scores(units);
            auto* tabs = window->findChild<QTabBar*>("diffSidebarTabs");
            tabs->setCurrentIndex(1);
            settle(200);
            capture(*window, "diff-units");
            tabs->setCurrentIndex(0);
            window.set_unit_scores(nullptr);
            settle(100);
        }
        window->findChild<QAction*>("diffDetailsAction")->trigger();
        capture(*window, "diff-function-details");
        window->findChild<QAction*>("diffDetailsAction")->trigger();
        click(*window, "diffOptionsButton", *window, "diff-options");
        click(*window, "diffManageMasks", *window, "dialog-diff-masks");
        trigger(*window, "diffUnitWeak", *window, "dialog-unit-weak");
        trigger(*window, "diffWeakDecisions", *window, "dialog-weak-decisions");
        trigger(*window, "diffWeakDeclaration", *window, "dialog-weak-declaration");
        trigger(*window, "diffOrdinaryRepair", *window, "dialog-ordinary-reference");
        click(*window, "diffBuild", *window, "diff-build-dock");
        if (auto* details = window->findChild<QAction*>("diffDetailsAction"); details->isChecked()) details->trigger();
        activate();
        window->findChild<QLineEdit*>("diffTargetSelector")->setText("_g_weapon_range");
        window.open_object(path("rebuilt/tables.obj"));
        QTest::keyClick(window->findChild<QLineEdit*>("diffTargetSelector"), Qt::Key_Return);
        settle(1500);
        std::cout << "status: " << status->text().toStdString() << "\n";
        score_listed("_g_weapon_range");
        capture(*window, "diff-data");
        // Data with relocated fields opens one line per field, each with its target.
        window->findChild<QLineEdit*>("diffTargetSelector")->setText("_g_order_table");
        QTest::keyClick(window->findChild<QLineEdit*>("diffTargetSelector"), Qt::Key_Return);
        settle(1500);
        score_listed("_g_order_table");
        capture(*window, "diff-data-fields");
        window->close();
        settle(300);
    }
    if (stages.contains("image")) {
        mapper->findChild<QAction*>("showImageDiffAction")->trigger();
        activate();
        auto window = compare::project(*mapper);
        auto* status = window->findChild<QLabel*>("imageDiffStatus");
        window->show();
        capture(*window, "image-empty");
        QElapsedTimer run, gap;
        run.start();
        gap.start();
        qint64 longest = 0, blocked = 0;
        QTimer ticks;
        QObject::connect(&ticks, &QTimer::timeout, [&] {
            const auto waited = gap.restart();
            longest = std::max(longest, waited);
            if (waited > 100) blocked += waited;
        });
        ticks.start(20);
        window.open_root(path("rebuilt"));
        wait_for([&] { return status && status->text().startsWith("Ready:"); }, 600000);
        ticks.stop();
        std::cout << "image comparison took " << run.elapsed() << " ms; window blocked for " << blocked << " ms, longest " << longest << " ms\n";
        if (qEnvironmentVariableIsSet("DIFFZILLA_CAPTURE_TIMING_ONLY")) return 0;
        settle(500);
        std::cout << "status: " << (status ? status->text().toStdString() : "") << "\n";
        if (auto* rows = window->findChild<QTableView*>("imageDiffSymbols"); rows && rows->model()->rowCount()) {
            rows->setCurrentIndex(rows->model()->index(0, 0));
            settle(400);
        }
        capture(*window, "image-overview");
        tabs_of(*window, "image");
        window->findChild<QAction*>("imageDiffDetailsAction")->setChecked(true);
        capture(*window, "image-details");
        window->findChild<QAction*>("imageDiffDetailsAction")->setChecked(false);
        if (auto* rows = window->findChild<QTableView*>("imageDiffSymbols")) {
            for (int row = 0; row < rows->model()->rowCount(); ++row)
                if (rows->model()->index(row, 1).data().toString() == "differing") {
                    rows->setCurrentIndex(rows->model()->index(row, 0));
                    settle(200);
                    break;
                }
            trigger(*window, "imageDiffOpenInDiff", *mapper, "image-symbol");
        }
        for (const char* name : {"imageDiffInputs", "imageDiffOptions"}) {
            auto* dialog = window->findChild<QDialog*>(name);
            dialog->show();
            capture(*dialog, name);
            dialog->hide();
        }
        window->close();
        settle(300);
    }
    if (stages.contains("linked")) {
        mapper->findChild<QAction*>("showLinkedDiffAction")->trigger();
        activate();
        auto window = compare::linked(*mapper);
        window->show();
        capture(*window, "linked-empty");
        window.open_inputs(path("rebuilt/harbor.exe"), path("rebuilt/harbor.map"));
        settle(3000);
        capture(*window, "linked-needs-input-list");
        window.open_inputs(path("rebuilt/harbor.exe"), path("rebuilt/harbor.map"), path("inputs.json"));
        settle(6000);
        capture(*window, "linked-overview");
        tabs_of(*window, "linked");
        auto* tabs = window->findChild<QTabWidget*>("linkedDiffTabs");
        auto* details = window->findChild<QAction*>("linkedDiffDetailsAction");
        tabs->setCurrentIndex(0);
        details->setChecked(true);
        capture(*window, "linked-details");
        details->setChecked(false);
        tabs->setCurrentIndex(2);
        if (auto* rows = window->findChild<QTableView*>("linkedSymbols")) {
            bool found = false;
            for (int row = 0; !found && row < rows->model()->rowCount(); ++row)
                for (int column = 0; !found && column < rows->model()->columnCount(); ++column)
                    if (rows->model()->index(row, column).data().toString() == "size differs") {
                        rows->setCurrentIndex(rows->model()->index(row, 0));
                        settle(2000);
                        found = true;
                    }
            capture(*window, "linked-symbol");
        }
        for (const char* name : {"linkedInputsWindow", "linkedOptions"}) {
            auto* dialog = window->findChild<QDialog*>(name);
            dialog->show();
            capture(*dialog, name);
            dialog->hide();
        }
        window->close();
        settle(300);
    }
    // What the normal path never shows: running and failed builds, stale rows, unsaved edits, loading, errors,
    // the window for two original definitions, and rows with line numbers and branches.
    if (stages.contains("states")) {
        const auto wait_status = [](QLabel* label, const QString& start) { wait_for([=] { return label->text().startsWith(start); }, 60000); settle(300); };
        {
            // Otherwise it finds the executable the first window remembered.
            QSettings().clear();
            MainWindow bare;
            bare.show();
            bare.open_project(path("project"));
            wait_for([&] { return bare.session().info().loaded && !bare.session().busy(); });
            settle(500);
            capture(bare, "state-main-no-image");
            bare.close();
            settle(200);
        }
        mapper->findChild<QAction*>("checkAction")->trigger();
        wait_for([&] { return !mapper->session().busy(); });
        if (auto* dock = mapper->findChild<QDockWidget*>("diagnosticsDock")) { dock->show(); dock->raise(); }
        capture(*mapper, "state-main-diagnostics");
        if (auto* dock = mapper->findChild<QDockWidget*>("diagnosticsDock")) dock->hide();

        mapper->findChild<QAction*>("showDiffAction")->trigger();
        activate();
        auto diff = compare::object(*mapper);
        auto* status = diff->findChild<QLabel*>("diffStatus");
        diff->show();
        diff.open_object(path("missing.obj"));
        settle(600);
        capture(*diff, "state-diff-error");
        diff.compare_with(path("rebuilt/pathfind.obj"), "symbol-pathfind-52");
        capture(*diff, "state-diff-loading");
        wait_for([&] { return status->text().contains("strict"); });
        settle(1500);
        capture(*diff, "state-diff-object-scores");
        QObject builder;
        output_reads().set_build_active(&builder, true);
        settle(300);
        capture(*diff, "state-diff-build-running");
        output_reads().set_build_active(&builder, false);
        wait_for([&] { return status->text().contains("strict"); });
        settle(300);
        auto* panel = diff->findChild<BuildPanel*>();
        QMetaObject::invokeMethod(panel, "finished", Qt::DirectConnection, Q_ARG(bool, false));
        settle(400);
        capture(*diff, "state-diff-build-failed");
        if (auto* dock = diff->findChild<QDockWidget*>("diffBuildDock")) {
            capture(*dock, "state-diff-build-panel");
            dock->hide();
        }
        QMetaObject::invokeMethod(panel, "finished", Qt::DirectConnection, Q_ARG(bool, true));
        diff->findChild<QPushButton*>("diffRefresh")->click();
        wait_for([&] { return status->text().contains("strict"); });
        settle(600);
        capture(*diff, "state-diff-object-unchanged");
        mapper->session().rename_module(mapper->session().info().module_summaries.front().id, "Renamed for the capture");
        wait_for([&] { return !mapper->session().busy() && mapper->session().info().dirty; });
        wait_for([&] { return status->text().contains("strict"); });
        settle(400);
        capture(*diff, "state-diff-unsaved");
        capture(*mapper, "state-main-unsaved");
        application_state(Qt::ApplicationInactive);
        mapper->session().undo();
        wait_for([&] { return !mapper->session().busy(); });
        settle(300);
        capture(*diff, "state-diff-stale");
        activate();
        wait_for([&] { return status->text().contains("strict"); });
        settle(300);
        if (auto* list = diff->findChild<QListWidget*>("diffSymbols"))
            for (int row = 0; row < list->count(); ++row)
                if (list->item(row)->data(Qt::UserRole).isValid()) {
                    list->setCurrentRow(row);
                    break;
                }
        settle(300);
        trigger(*diff, "diffPairDefinition", *diff, "state-diff-pair-dialog");
        diff->close();
        settle(300);

        mapper->findChild<QAction*>("showImageDiffAction")->trigger();
        activate();
        auto image = compare::project(*mapper);
        auto* image_status = image->findChild<QLabel*>("imageDiffStatus");
        image->show();
        image.open_root(path("missing-folder"));
        settle(800);
        capture(*image, "state-image-error");
        image.open_root(path("rebuilt"));
        QTest::qWait(20);
        capture(*image, "state-image-loading");
        wait_status(image_status, "Ready:");
        capture(*image, "state-image-ready");
        // With automatic refresh off, a mapping edit leaves the report behind.
        auto* automatic = image->findChild<QCheckBox*>("imageDiffAutomatic");
        automatic->setChecked(false);
        mapper->session().rename_module(mapper->session().info().module_summaries.front().id, "Renamed for the capture");
        wait_for([&] { return !mapper->session().busy() && mapper->session().info().dirty; });
        settle(400);
        capture(*image, "state-image-stale");
        mapper->session().undo();
        wait_for([&] { return !mapper->session().busy(); });
        automatic->setChecked(true);
        wait_status(image_status, "Ready:");
        image->close();
        settle(300);

        mapper->findChild<QAction*>("showLinkedDiffAction")->trigger();
        activate();
        auto linked = compare::linked(*mapper);
        linked->show();
        linked.open_inputs(path("missing.exe"), {}, {});
        settle(800);
        capture(*linked, "state-linked-error");
        linked.open_inputs(path("rebuilt/harbor.exe"), path("rebuilt/harbor.map"), path("inputs.json"));
        QTest::qWait(20);
        capture(*linked, "state-linked-loading");
        settle(5000);
        output_reads().set_build_active(&builder, true);
        settle(400);
        capture(*linked, "state-linked-stale");
        output_reads().set_build_active(&builder, false);
        settle(3000);
        linked->close();
        settle(300);

        mapper->compare_original_pair("symbol-pathfind-52", "symbol-entry-21");
        settle(1500);
        for (auto* top : QApplication::topLevelWidgets())
            if (auto pair = compare::original_pair(*top)) {
                capture(*pair, "state-original-pair");
                pair->close();
            }

        // Rows no fixture object produces: line numbers, branches at both ends and trailing padding.
        auto rows = std::make_shared<diff::Result>();
        const auto line = [](std::uint32_t offset, std::uint8_t length, std::vector<diff::Token> tokens, std::optional<std::uint32_t> source = {}, std::optional<unsigned> branch = {}) {
            diff::Line value{offset, length, std::move(tokens)};
            value.source_line = source;
            value.branch_row = branch;
            return value;
        };
        const auto text_token = [](const char* value, diff::TokenKind kind = diff::TokenKind::Text) { return diff::Token{value, kind}; };
        const auto add = [&](diff::Change change, std::optional<diff::Line> target, std::optional<diff::Line> base) {
            diff::Row row;
            row.change = change;
            row.target = std::move(target);
            row.base = std::move(base);
            rows->rows.push_back(std::move(row));
        };
        add(diff::Change::Equal, line(0x0, 1, {text_token("push ", diff::TokenKind::Mnemonic), text_token("ebp")}), line(0x0, 1, {text_token("push ", diff::TokenKind::Mnemonic), text_token("ebp")}, 876));
        add(diff::Change::Equal, line(0x1, 2, {text_token("test ", diff::TokenKind::Mnemonic), text_token("eax, eax")}), line(0x1, 2, {text_token("test ", diff::TokenKind::Mnemonic), text_token("eax, eax")}, 877));
        add(diff::Change::Equal, line(0x3, 2, {text_token("jz ", diff::TokenKind::Mnemonic), text_token("0x9")}, {}, 5), line(0x3, 2, {text_token("jz ", diff::TokenKind::Mnemonic), text_token("0x9")}, 877, 5));
        add(diff::Change::Arguments, line(0x5, 6, {text_token("fmul ", diff::TokenKind::Mnemonic), text_token("dword ptr ["), diff::Token{"$T43391", diff::TokenKind::Text, true}, text_token("]")}),
            line(0x5, 6, {text_token("fmul ", diff::TokenKind::Mnemonic), text_token("dword ptr ["), diff::Token{"$T43398", diff::TokenKind::Text, true}, text_token("]")}, 934));
        add(diff::Change::Replace, line(0x7, 1, {text_token("inc ", diff::TokenKind::Mnemonic), text_token("ecx")}), line(0x7, 1, {text_token("dec ", diff::TokenKind::Mnemonic), text_token("ecx")}, 934));
        add(diff::Change::Equal, line(0x9, 1, {text_token("ret", diff::TokenKind::Mnemonic)}), line(0x9, 1, {text_token("ret", diff::TokenKind::Mnemonic)}, 1937));
        for (std::uint32_t offset = 0xa; offset < 0x10; ++offset)
            add(diff::Change::TargetOnly, line(offset, 1, {text_token("nop", diff::TokenKind::Mnemonic)}), std::nullopt);
        rows->row_count = rows->rows.size();
        QTableView sample;
        DiffModel model(&sample);
        sample.setModel(&model);
        sample.setItemDelegate(new DiffDelegate(model, sample));
        configure_diff_rows(sample);
        model.install(rows);
        sample.resize(1100, 320);
        sample.show();
        capture(sample, "state-diff-rows-sample");
    }
    mapper->close();
    return 0;
}
