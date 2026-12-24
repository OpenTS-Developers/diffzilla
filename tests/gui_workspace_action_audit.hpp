#pragma once
#include "gui/diff_rows.hpp"
#include "gui_compare_access.hpp"
#include "gui_reachability.hpp"
#include <QAbstractButton>
#include <QAbstractItemView>
#include <QAction>
#include <QActionGroup>
#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QDialog>
#include <QDockWidget>
#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QLabel>
#include <QJsonDocument>
#include <QJsonArray>
#include <QMap>
#include <QSettings>
#include <QLineEdit>
#include <QMenu>
#include <QPlainTextEdit>
#include <QRegularExpression>
#include <QStatusBar>
#include <QStackedWidget>
#include <QTabBar>
#include <QTabWidget>
#include <QTableView>
#include <QTableWidget>
#include <QPushButton>
#include <QTimer>
#include <QTreeView>
#include <QTreeWidget>
#include <QTreeWidgetItemIterator>
#include <QtTest>
namespace diffzilla::testing::reachability
{
// Observe consequences independently of QAction::triggered. A disconnected
// command cannot pass merely because Qt emitted its activation signal.
class WorkspaceActionAudit final : public QObject
{
    QSet<QString> done_;
    QSet<QString> required_effects_;
    QSet<QString> requested_receipts_;
    QPointer<QObject> subject_;
    QPointer<QWidget> scope_;
    std::function<QString()> navigation_;
    std::function<QMap<QString,QString>()> mapping_;
    QStringList errors_, receipts_;
    QMap<QString, QStringList> menu_actions_;
    QSet<QString> verified_menus_;
    bool requested(const QString& surface, const QString& name) const
    {
        return requested_receipts_.isEmpty() || requested_receipts_.contains(surface + '/' + name);
    }
    void verify_menu_effects()
    {
        for (auto menu = menu_actions_.cbegin(); menu != menu_actions_.cend(); ++menu)
        {
            if (verified_menus_.contains(menu.key()))
                continue;
            QString receipt;
            for (const auto &child : menu.value())
                for (const auto &effect : receipts_)
                    if (effect.startsWith(child + "\teffect\t"))
                    {
                        receipt = effect;
                        break;
                    }
            if (receipt.isEmpty())
                errors_ << "No triggered child effect: " + menu.key();
            else
                receipts_ << menu.key() + "\teffect\tTriggered " + receipt.section('\t', 0, 0) + "; " +
                                 receipt.section('\t', 2);
            verified_menus_.insert(menu.key());
        }
    }
    QStringList dialogs_;
    QStringList rejected_dialogs_;
    bool allow_dialogs_ = false;
    std::function<QString()> external_state_;
    std::function<void(QDialog&)> dialog_observer_;
    std::function<void(QAction&)> action_prepare_;
    QMap<QString,std::pair<QString,std::function<bool()>>> custom_effects_;
    static bool belongs(const QObject* child,const QObject* root) {for(auto* at=child;at;at=at->parent())if(at==root)return true;return false;}
    using Observations=QMap<QString,QString>;
    Observations observations() const {
        Observations out;
        QWidget* scope=nullptr;QWidget* outer=nullptr;
        for(auto* at=subject_.data();at;at=at->parent())if(auto* window=qobject_cast<QMainWindow*>(at)){if(!scope)scope=window;outer=window;}
        if(scope_)scope=outer=scope_;

        for(auto* widget:QApplication::allWidgets()) {
            if(outer && widget!=outer && !belongs(widget,outer))continue;
            if(widget->objectName().isEmpty() || qobject_cast<QMenu*>(widget))continue;
            QString key=widget->objectName();
            for(auto* parent=widget->parentWidget();parent;parent=parent->parentWidget())
                if(!parent->objectName().isEmpty())key=parent->objectName()+"/"+key;
            out[key+"/visible"]=widget->isVisible()?"true":"false";
            out[key+"/enabled"]=widget->isEnabled()?"true":"false";
            if(auto* label=qobject_cast<QLabel*>(widget))out[key+"/text"]=label->text();
            if(auto* rows=qobject_cast<QAbstractItemView*>(widget);rows && rows->model()) {
                out[key+"/rows"]=QString::number(rows->model()->rowCount());
                out[key+"/first cell"]=rows->model()->index(0,0).data().toString();
                std::size_t visible=0;
                const std::function<void(QModelIndex,bool)> count_visible=[&](QModelIndex parent,bool shown){for(int n=0;n<rows->model()->rowCount(parent);++n){bool hidden=false;if(auto* tree=qobject_cast<QTreeView*>(rows))hidden=tree->isRowHidden(n,parent);else if(auto* table=qobject_cast<QTableView*>(rows))hidden=table->isRowHidden(n);const bool child=shown&&!hidden;if(child)++visible;if(qobject_cast<QTreeView*>(rows))count_visible(rows->model()->index(n,0,parent),child);}};
                count_visible({},true);out[key+"/visible rows"]=QString::number(visible);
                if(auto* diff=dynamic_cast<gui::DiffModel*>(rows->model());diff && !diff->rows().empty()) {
                    const auto& row=diff->rows().front();
                    if(row.target && !row.target->tokens.empty())out[key+"/first original token"]=QString::fromStdString(row.target->tokens.front().text);
                    if(row.base && !row.base->tokens.empty())out[key+"/first rebuilt token"]=QString::fromStdString(row.base->tokens.front().text);
                }
                std::size_t descendants=0;
                const std::function<void(QModelIndex)> count=[&](QModelIndex parent){for(int n=0;n<rows->model()->rowCount(parent);++n){++descendants;if(qobject_cast<QTreeView*>(rows))count(rows->model()->index(n,0,parent));}};
                count({});out[key+"/descendants"]=QString::number(descendants);
                out[key+"/selection"]=QString::number(rows->currentIndex().row())+":"+QString::number(rows->currentIndex().column())+":"+rows->currentIndex().data().toString();
            }
            if(auto* edit=qobject_cast<QLineEdit*>(widget))out[key+"/text"]=edit->text();
            if(auto* edit=qobject_cast<QPlainTextEdit*>(widget))out[key+"/text"]=edit->toPlainText();
            if(auto* status=qobject_cast<QStatusBar*>(widget))out[key+"/text"]=status->currentMessage();
            if(auto* dialog=qobject_cast<QDialog*>(widget))out[key+"/result"]=QString::number(dialog->result());
            if(auto* combo=qobject_cast<QComboBox*>(widget))out[key+"/choice"]=QString::number(combo->currentIndex());
            if(auto* tabs=qobject_cast<QStackedWidget*>(widget))out[key+"/page"]=QString::number(tabs->currentIndex());
        }
        for(auto* widget:QApplication::allWidgets()) {
            if(scope && widget!=scope && !belongs(widget,scope))continue;
            if(auto* page=dynamic_cast<gui::SymbolPage*>(widget))out.insert(diffzilla::testing::compare::WorkerProbe::audit_effects(*page));
            if(auto* page=dynamic_cast<gui::ProjectPage*>(widget))out.insert(diffzilla::testing::compare::WorkerProbe::audit_effects(*page));
            if(auto* page=dynamic_cast<gui::LinkedExePage*>(widget))out.insert(diffzilla::testing::compare::WorkerProbe::audit_effects(*page));
        }
        if(outer)for(auto* action:outer->findChildren<QAction*>())if(!action->objectName().isEmpty()) {
            out["action/"+action->objectName()+"/enabled"]=action->isEnabled()?"true":"false";
        }
        if(auto* mapper=qobject_cast<gui::MainWindow*>(outer))out["navigation/address"]=QString::number(mapper->session().page().requested.value);
        if (auto* workspace = qobject_cast<gui::DiffWorkspace*>(outer))
            out["workspace/compared scope"] = QString::number(workspace->size());
        out["clipboard/text"]=QApplication::clipboard()->text();
        QSettings settings;for(const auto& key:settings.allKeys())if(key.startsWith("diff/") || key.contains("theme",Qt::CaseInsensitive))out["setting/"+key]=settings.value(key).toString();
        out["application/palette"]=QApplication::palette().color(QPalette::Window).name();
        if(auto* focus=QApplication::focusWidget())out["application/focus"]=focus->objectName();
        if(mapping_)out.insert(mapping_());
        if(navigation_)out["navigation/address"]=navigation_();
        if(external_state_) {
            const auto value=external_state_();out["external/navigation"]=value;
            if(!navigation_ && !qobject_cast<gui::MainWindow*>(outer))out["navigation/address"]=value.split(',',Qt::SkipEmptyParts).value(value.split(',',Qt::SkipEmptyParts).size()-1);
        }
        return out;
    }
    void record_observations(const QString& key,const Observations& before) const {
        const auto output=qEnvironmentVariable("DIFFZILLA_WORKSPACE_ACTION_EVIDENCE");if(output.isEmpty())return;
        const auto after=observations();QJsonArray changed;
        for(auto it=after.cbegin();it!=after.cend();++it)if(before.value(it.key())!=it.value())
            changed.append(QJsonObject{{"target",it.key()},{"before",before.value(it.key())},{"after",it.value()}});
        QFile file(output+".observed.jsonl");if(file.open(QIODevice::Append))file.write(QJsonDocument(QJsonObject{{"key",key},{"changed",changed},{"subject",subject_?subject_->objectName():QString{}},{"scope",scope_?scope_->objectName():QString{}},{"in_scope",!scope_ || subject_==scope_ || belongs(subject_,scope_)},{"dialogs",QJsonArray::fromStringList(dialogs_)}}).toJson(QJsonDocument::Compact)+'\n');
    }
    static const QJsonObject& effect_contracts() {
        static const auto contracts=[] {
            QFile file(QFileInfo(QString::fromUtf8(__FILE__)).dir().filePath("data/workspace-action-effects.json"));
            if(!file.open(QIODevice::ReadOnly))return QJsonObject{};
            return QJsonDocument::fromJson(file.readAll()).object();
        }();return contracts;
    }
    static QJsonObject contract(const QString& key) {
        auto value=effect_contracts()[key].toObject();
        if(value.isEmpty())value=effect_contracts()["*/"+key.section('/',1)].toObject();
        return value;
    }
    static QString observation(const Observations& values,const QString& target) {
        if(values.contains(target))return values.value(target);
        for(auto at=values.cbegin();at!=values.cend();++at)if(at.key().endsWith('/'+target))return at.value();
        return {};
    }
    bool matches(const QJsonObject& specification, const Observations& before, const Observations& triggered) const {
        const auto after=observations();
        if(specification.isEmpty())return false;
        for(const auto& item:specification["checks"].toArray()) {
            const auto check=item.toObject();
            if(check.contains("dialog_prefix")) {
                const auto prefix = check["dialog_prefix"].toString();
                if (!std::ranges::any_of(rejected_dialogs_, [&](const QString& name) { return name.startsWith(prefix); }))
                    return false;
                continue;
            }
            const auto target=check["target"].toString();
            const auto previous=observation(before,target);
            const auto current=observation(check.value("when").toString()=="trigger" ? triggered : after,target);
            if(check.contains("advance")) {
                bool a=false,b=false;const auto old=previous.toULongLong(&a),next=current.toULongLong(&b);
                if(!a || !b || next!=old+check["advance"].toInteger())return false;
            } else {
                if(check.contains("value") && current!=check["value"].toString())return false;
                if(check.contains("prefix") && !current.startsWith(check["prefix"].toString()))return false;
                if(check.contains("contains") && !current.contains(check["contains"].toString()))return false;
                if(check.value("change").toBool(true) && current==previous)return false;
            }
        }
        return !specification["checks"].toArray().empty();
    }
    // An expected effect can need a read on a worker, which takes more than a second on a busy machine.
    bool verify_effect(const QString& key,const Observations& before) {
        const auto specification=contract(key);
        const auto triggered = observations();
        auto custom=custom_effects_.find(key);if(custom==custom_effects_.end())custom=custom_effects_.find("*/"+key.section('/',1));
        const bool observed=custom!=custom_effects_.end()?QTest::qWaitFor(custom->second,15000):!specification.isEmpty() && QTest::qWaitFor([&]{return matches(specification,before,triggered);},1000);
        record_observations(key,before);
        if(!observed) {
            errors_ << (specification.isEmpty()?"No observable effect: ":"No expected effect: ")+key;return false;
        }
        QString description=custom!=custom_effects_.end()?custom->first:specification["description"].toString();
        if(description.isEmpty()) {
            QStringList effects;
            for(const auto& item:specification["checks"].toArray()) {
                const auto check=item.toObject();
                if(check.contains("dialog_prefix"))effects << "cancelled "+check["dialog_prefix"].toString();
                else effects << check["target"].toString()+(check.contains("advance")?" advanced":check.contains("value")?" = "+check["value"].toString():" changed");
            }
            description=effects.join("; ");
        }
        accept_fixture_effect(key, description);
        return true;
    }
    bool eventFilter(QObject *object, QEvent *event) override
    {
        if (event->type() == QEvent::Show && !allow_dialogs_)
            if (auto *dialog = qobject_cast<QDialog *>(object))
            {
                const auto identity = dialog->objectName() + ':' + dialog->windowTitle();
                dialogs_ << identity;
                connect(dialog, &QDialog::finished, this, [this, identity](int result) {
                    if (result == QDialog::Rejected)
                        rejected_dialogs_ << identity;
                });
                if(dialog_observer_)dialog_observer_(*dialog);
                QTimer::singleShot(0, dialog, &QDialog::reject);
            }
        return false;
    }
    static QString reason(QWidget *widget)
    {
        if (!widget->toolTip().isEmpty())
            return widget->toolTip();
        for (auto *owner = widget->parentWidget(); owner; owner = owner->parentWidget())
        {
            for (auto *label : owner->findChildren<QLabel *>(QString{}, Qt::FindDirectChildrenOnly))
            {
                const auto text = label->text();
                if (label->isVisible() && (text.contains("Choose ") || text.contains("cannot ") ||
                                           text.contains("No ") || text.contains("not ") || text.contains("needs ")))
                    return text;
            }
            if (owner->isWindow())
                break;
        }
        return {};
    }

  public:
    static void trace(const QString &message)
    {
        const auto path = qEnvironmentVariable("DIFFZILLA_AUDIT_TRACE");
        if (path.isEmpty())
            return;
        QFile file(path);
        if (file.open(QIODevice::Append))
            file.write((message + '\n').toUtf8());
    }
    WorkspaceActionAudit()
    {
        qApp->installEventFilter(this);
    }
    ~WorkspaceActionAudit() override
    {
        qApp->removeEventFilter(this);
    }
    void observe_external(std::function<QString()> value)
    {
        external_state_ = std::move(value);
    }
    void set_scope(QWidget* scope) {scope_=scope;}
    QWidget* scope() const {return scope_;}
    void observe_navigation(std::function<QString()> value) {navigation_=std::move(value);}
    void observe_mapping(std::function<QMap<QString,QString>()> value) {mapping_=std::move(value);}
    void expect_effect(QString key,QString description,std::function<bool()> check) {custom_effects_.insert(std::move(key),{std::move(description),std::move(check)});}
    void prepare_actions(std::function<void(QAction&)> prepare) {action_prepare_=std::move(prepare);}
    void request_receipt(const QString& surface, const QString& name)
    {
        requested_receipts_.insert(surface + '/' + name);
    }
    void require_effect(const QString& surface, const QString& name)
    {
        required_effects_.insert(surface + '/' + name);
    }
    void accept_fixture_effect(const QString& key, const QString& detail)
    {
        done_.insert(key);
        const auto line = key + "\teffect\t" + detail;
        receipts_ << line;
        const auto output = qEnvironmentVariable("DIFFZILLA_WORKSPACE_ACTION_EVIDENCE");
        if (!output.isEmpty()) {
            QFile journal(output + "." + QTest::currentTestFunction() + ".progress.effects");
            if (journal.open(QIODevice::Append))
                journal.write((line + '\n').toUtf8());
        }
    }
    bool has_effect(const QString& surface, const QString& name)
    {
        verify_menu_effects();
        return std::ranges::any_of(receipts_, [&](const QString& receipt) {
            const auto key = receipt.section('\t', 0, 0);
            return key.startsWith(surface + '/') && key.endsWith('/' + name) &&
                   receipt.section('\t', 1, 1) == "effect";
        });
    }
    void observe_dialog(std::function<void(QDialog&)> observer) {dialog_observer_=std::move(observer);}
    void allow_dialogs(bool value)
    {
        allow_dialogs_ = value;
    }
    void action(QAction &action, const QString &surface)
    {
        subject_=&action;
        const auto key = surface + "/action/" + action.objectName();
        if (done_.contains(key))
            return;
        if (action.isSeparator() || !requested(surface, action.menu() ? action.menu()->objectName() : action.objectName()))
            return;
        trace(key);
        if (auto *menu = action.menu())
        {
            const auto menu_key = surface + "/menu/" + menu->objectName();
            if (menu->objectName().isEmpty() || done_.contains(menu_key))
                return;
            menu->popup(QPoint(0, 0));
            QApplication::processEvents();
            if (!menu->isVisible())
            {
                errors_ << "Menu did not open: " + menu_key;
                return;
            }
            done_.insert(menu_key);
            receipts_ << menu_key + "\tmenu opened";
            const std::function<void(QMenu *)> collect = [&](QMenu *parent) {
                for (auto *child : parent->actions())
                    if (child->menu())
                        collect(child->menu());
                    else if (!child->isSeparator() && !child->objectName().isEmpty())
                        menu_actions_[menu_key] << surface + "/action/" + child->objectName();
            };
            collect(menu);
            menu->hide();
            return;
        }
        if (action.objectName().isEmpty())
            return;
        if(scope_){scope_->window()->activateWindow();QApplication::processEvents();}
        if(action_prepare_)action_prepare_(action);
        const auto column = QRegularExpression("^(.*)Column([0-9]+)$").match(action.objectName());
        if (column.hasMatch())
        {
            QAbstractItemView *rows = nullptr;
            for (auto *owner = action.parent(); owner && !rows; owner = owner->parent())
            {
                if (auto *widget = qobject_cast<QWidget *>(owner))
                {
                    if (widget->objectName() == column.captured(1))
                        rows = qobject_cast<QAbstractItemView *>(widget);
                    if (!rows)
                        rows = widget->findChild<QAbstractItemView *>(column.captured(1));
                }
            }
            const auto number = column.captured(2).toInt();
            const auto hidden = [&]
            {
                if (auto *table = qobject_cast<QTableView *>(rows))
                    return table->isColumnHidden(number);
                if (auto *tree = qobject_cast<QTreeView *>(rows))
                    return tree->isColumnHidden(number);
                return false;
            };
            const auto before = hidden();
            action.trigger();
            if (!rows || hidden() == before || hidden() == action.isChecked())
            {
                errors_ << "Column visibility did not change: " + key;
                return;
            }
            action.trigger();
            done_.insert(key);
            receipts_ << key + "\teffect\tcolumn visibility changed";
            return;
        }
        if (action.objectName() == "linkedDiffClearHighlight" || action.objectName()=="diffShortcut_Esc" || action.objectName()=="originalPairShortcut_Esc")
        {
            QAbstractItemView *rows = nullptr;
            for (auto *owner = action.parent(); owner && !rows; owner = owner->parent())
                if (auto *widget = qobject_cast<QWidget *>(owner))
                    rows = widget->findChild<QAbstractItemView *>(action.objectName()=="linkedDiffClearHighlight"?"linkedDiffRows":action.objectName()=="diffShortcut_Esc"?"diffRows":"originalPairRows");
            auto *delegate = rows ? dynamic_cast<gui::DiffDelegate *>(rows->itemDelegate()) : nullptr;
            if (!delegate || !diffzilla::testing::compare::WorkerProbe::highlighted(*delegate))
            {
                errors_ << "No highlight to clear: " + key;
                return;
            }
            action.trigger();
            if (diffzilla::testing::compare::WorkerProbe::highlighted(*delegate))
            {
                errors_ << "Highlight was not cleared: " + key;
                return;
            }
            done_.insert(key);
            receipts_ << key + "\teffect\thighlight cleared";
            return;
        }
        if (!action.isEnabled())
        {
            if (required_effects_.contains(surface + '/' + action.objectName()))
                return;
            const auto why = action.toolTip();
            auto label = action.text();
            label.remove('&');
            label.remove(QChar(0x2026));
            label.remove("...");
            if (why.isEmpty() || why == action.text() || why == label)
            {
                errors_ << "No disabled reason: " + key;
                return;
            }
            QSignalSpy fired(&action, &QAction::triggered);
            action.trigger();
            if (fired.count() != 0)
            {
                errors_ << "Disabled action fired: " + key;
                return;
            }
            done_.insert(key);
            receipts_ << key + "\tdisabled\t" + why;
            return;
        }
        if (action.objectName().startsWith("theme-") && action.isChecked() && action.actionGroup())
            for (auto *peer : action.actionGroup()->actions())
                if (peer != &action)
                {
                    peer->trigger();
                    break;
                }
        for (auto *widget : QApplication::allWidgets())
            if (auto *status = qobject_cast<QStatusBar *>(widget))
                status->clearMessage();
        QApplication::clipboard()->setText("workspace audit clipboard sentinel");
        dialogs_.clear();
        rejected_dialogs_.clear();
        const QPointer<QAction> live(&action);
        const auto observed_before=observations();
        const bool checked = action.isChecked();
        action.trigger();
        verify_effect(key,observed_before);
        if (live && live->isCheckable() && live->isChecked() != checked && !live->actionGroup())
            live->trigger();
    }
    void control(const Entry &entry)
    {
        subject_=entry.control;
        const auto key = entry.surface + '/' + entry.kind + '/' + entry.name;
        if (done_.contains(key) || !entry.control || !requested(entry.surface, entry.name))
            return;
        trace(key);
        if (auto *menu = qobject_cast<QMenu *>(entry.control))
        {
            action(*menu->menuAction(), entry.surface);
            return;
        }
        if (auto *command = qobject_cast<QAction *>(entry.control))
        {
            action(*command, entry.surface);
            return;
        }
        auto *widget = qobject_cast<QWidget *>(entry.control);
        if (!widget)
            return;
        const bool interactive = qobject_cast<QAbstractButton *>(widget) || qobject_cast<QAbstractItemView *>(widget) ||
                                 qobject_cast<QComboBox *>(widget) || qobject_cast<QLineEdit *>(widget) ||
                                 qobject_cast<QTabWidget *>(widget) || qobject_cast<QTabBar *>(widget);
        if (interactive && !widget->isEnabled())
        {
            if (required_effects_.contains(entry.surface + '/' + entry.name))
                return;
            const auto why = reason(widget);
            auto label = widget->windowTitle();
            if (auto *button = qobject_cast<QAbstractButton *>(widget))
                label = button->text();
            label.remove('&');
            label.remove(QChar(0x2026));
            label.remove("...");
            if (why.isEmpty() || why == label)
            {
                errors_ << "No disabled reason: " + key;
                return;
            }
            done_.insert(key);
            receipts_ << key + "\tdisabled\t" + why;
            return;
        }
        if (interactive && !widget->isVisible())
        {
            errors_ << "Control is hidden: " + key;
            return;
        }
        if(entry.name=="applyNamesRows") {
            auto* rows=qobject_cast<QTableWidget*>(widget);auto* apply=widget->window()->findChild<QPushButton*>("applyNamesApply");
            int chosen=-1;
            if(rows && apply)for(int n=0;n<rows->rowCount();++n)if(auto* item=rows->item(n,0);item && (item->flags()&Qt::ItemIsEnabled) && (item->flags()&Qt::ItemIsUserCheckable)){item->setCheckState(Qt::Unchecked);chosen=n;}
            if(!rows || !apply || chosen<0 || apply->isEnabled()){errors_<<"Apply must be disabled with zero checked names: "+key;return;}
            rows->setCurrentCell(chosen,0);rows->item(chosen,0)->setCheckState(Qt::Checked);
            if(!apply->isEnabled()){errors_<<"Apply must be enabled with one checked name: "+key;return;}
            done_.insert(key);receipts_<<key+"\teffect\tApply disabled for zero checked names and enabled for one";return;
        }
        widget->window()->activateWindow();QApplication::processEvents();
        const auto observed_before=observations();
        dialogs_.clear();
        rejected_dialogs_.clear();
        if(auto* button=qobject_cast<QAbstractButton*>(widget)) {
            const bool checked=button->isChecked();button->click();
            verify_effect(key,observed_before);
            if(button->isCheckable() && button->isChecked()!=checked)button->click();
            return;
        }
        if(auto* edit=qobject_cast<QLineEdit*>(widget)) {
            if (edit->isReadOnly()) {
                const auto value = edit->text();
                QApplication::clipboard()->setText("workspace audit clipboard sentinel");
                edit->setFocus();
                QTest::keyClick(edit, Qt::Key_A, Qt::ControlModifier);
                QTest::keyClick(edit, Qt::Key_C, Qt::ControlModifier);
                if (!value.isEmpty() && edit->text() == value && QApplication::clipboard()->text() == value)
                    accept_fixture_effect(key, "Copied the displayed read-only path");
                else
                    errors_ << "Read-only value could not be copied: " + key;
                return;
            }
            const auto old=edit->text();edit->setText("synthetic audit");
            if(edit->text()!="synthetic audit"){errors_<<"Field did not change: "+key;return;}
            if(entry.name=="diffTargetSelector" || entry.name=="diffComparisonUnit" || entry.name=="linkedDiffTarget" || entry.name=="linkedDiffBase" || entry.name=="linkedDiffUnit")
                QTest::keyClick(edit,Qt::Key_Return);
            verify_effect(key,observed_before);edit->setText(old);return;
        }
        if(auto* combo=qobject_cast<QComboBox*>(widget)) {
            if(combo->count()<2){errors_<<"A positive choice fixture is missing: "+key;return;}
            const auto old=combo->currentIndex();const auto specification=contract(key);const auto next=specification.contains("choose_data")?combo->findData(specification["choose_data"].toString()):specification.contains("choose_text")?combo->findText(specification["choose_text"].toString()):(old+1)%combo->count();
            if(next<0 || next==old){errors_<<"A positive choice fixture is missing: "+key;return;}
            const auto activate=[combo](int value){combo->setCurrentIndex(value);combo->showPopup();auto* choices=combo->view();choices->scrollTo(choices->model()->index(value,0));QApplication::processEvents();QTest::mouseClick(choices->viewport(),Qt::LeftButton,Qt::NoModifier,choices->visualRect(choices->model()->index(value,0)).center());};
            activate(next);
            if(combo->currentIndex()!=next){errors_<<"Choice did not change: "+key;return;}
            verify_effect(key,observed_before);activate(old);return;
        }
        if(auto* rows=qobject_cast<QAbstractItemView*>(widget)) {
            const auto specification=contract(key);
            QModelIndex choice;
            if(auto* tree=qobject_cast<QTreeWidget*>(rows);tree && specification.contains("select_text")) {
                for(QTreeWidgetItemIterator it(tree);*it;++it) {
                    bool found=false;for(int n=0;n<(*it)->columnCount();++n)found |= specification["exact"].toBool()?(*it)->text(n)==specification["select_text"].toString():(*it)->text(n).contains(specification["select_text"].toString());
                    if(found && (*it)->childCount()==0){tree->setCurrentItem(*it);choice=tree->currentIndex();break;}
                }
            } else if(rows->model() && rows->model()->rowCount()) {
                if(entry.name=="workspaceObjectRows")choice=rows->model()->index(0,0,rows->model()->index(0,0));
                else if(specification.contains("select_text")) {
                    for(int n=0;n<rows->model()->rowCount();++n)if(rows->model()->index(n,0).data().toString().contains(specification["select_text"].toString())){choice=rows->model()->index(n,0);break;}
                    if(!choice.isValid() && qobject_cast<QTreeView*>(rows)) {
                        const std::function<bool(QModelIndex)> find=[&](QModelIndex parent){for(int n=0;n<rows->model()->rowCount(parent);++n){const auto at=rows->model()->index(n,0,parent);if(at.data().toString().contains(specification["select_text"].toString())){choice=at;return true;}if(find(at))return true;}return false;};find({});
                    }
                } else if(specification.contains("select_user_role")) {
                    for(int n=0;n<rows->model()->rowCount();++n){const auto at=rows->model()->index(n,0);if(at.data(Qt::UserRole).toString()==specification["select_user_role"].toString()){choice=at;break;}}
                } else choice=rows->model()->index(0,0);
                rows->setCurrentIndex(choice);
            }
            if(rows->model() && rows->model()->rowCount() && !rows->currentIndex().isValid()) {errors_<<"Row cannot be selected: "+key;return;}
            if (specification.contains("observation")) {
                if (!choice.isValid()) {
                    errors_ << "No selectable row fixture: " + key;
                    return;
                }
                const QPersistentModelIndex expected(choice);
                rows->setCurrentIndex({});
                rows->scrollTo(expected);
                const auto rect = rows->visualRect(expected);
                QTest::mouseClick(rows->viewport(), Qt::LeftButton, Qt::NoModifier, rect.center());
                if (rect.isValid() && rows->currentIndex() == expected)
                    accept_fixture_effect(key, QString("Selected row %1 (%2) in the read-only results")
                                               .arg(expected.row()).arg(expected.data().toString()));
                else
                    errors_ << "Read-only row selection did not change: " + key;
                return;
            }
            if(specification["double_click"].toBool()) {rows->scrollTo(rows->currentIndex());QApplication::processEvents();QTest::mouseClick(rows->viewport(),Qt::LeftButton,Qt::NoModifier,rows->visualRect(rows->currentIndex()).center());QTest::mouseDClick(rows->viewport(),Qt::LeftButton,Qt::NoModifier,rows->visualRect(rows->currentIndex()).center());}
            if(specification["activate"].toBool()) {
                rows->setFocus();QTest::keyClick(rows,Qt::Key_Return);
            }
            if(specification.isEmpty()){errors_<<"A row effect fixture is missing: "+key;return;}
            verify_effect(key,observed_before);return;
        }
        if(auto* tabs=qobject_cast<QTabWidget*>(widget)) {
            const auto old=tabs->currentIndex();
            if(contract(key).contains("choose_index")){tabs->setCurrentIndex(contract(key)["choose_index"].toInt());if(tabs->currentIndex()!=contract(key)["choose_index"].toInt()){errors_<<"Tab did not change: "+key;return;}verify_effect(key,observed_before);tabs->setCurrentIndex(old);return;}
            for(int n=0;n<tabs->count();++n)if(n!=old && tabs->isTabEnabled(n)){tabs->setCurrentIndex(n);if(tabs->currentIndex()!=n){errors_<<"Tab did not change: "+key;return;}verify_effect(key,observed_before);tabs->setCurrentIndex(old);return;}
        }
        if(auto* tabs=qobject_cast<QTabBar*>(widget)) {
            const auto old=tabs->currentIndex();
            if(contract(key).contains("choose_index")){tabs->setCurrentIndex(contract(key)["choose_index"].toInt());if(tabs->currentIndex()!=contract(key)["choose_index"].toInt()){errors_<<"Tab did not change: "+key;return;}verify_effect(key,observed_before);tabs->setCurrentIndex(old);return;}
            for(int n=0;n<tabs->count();++n)if(n!=old && tabs->isTabEnabled(n)){tabs->setCurrentIndex(n);if(tabs->currentIndex()!=n){errors_<<"Tab did not change: "+key;return;}verify_effect(key,observed_before);tabs->setCurrentIndex(old);return;}
        }
        done_.insert(key);receipts_<<key+"\tobservation\t"+entry.kind;
    }

    bool contains(const QString &surface, const QString &kind, const QString &name) const
    {
        return done_.contains(surface + '/' + kind + '/' + name);
    }
    bool contains(const QString &surface, const QString &name) const
    {
        for (const auto &key : done_)
            if (key.startsWith(surface + '/') && key.endsWith('/' + name))
                return true;
        return false;
    }
    const QStringList &dialogs() const
    {
        return dialogs_;
    }
    const QStringList &errors()
    {
        verify_menu_effects();
        return errors_;
    }
    QString receipts()
    {
        verify_menu_effects();
        return receipts_.join('\n') + '\n';
    }
};
} // namespace diffzilla::testing::reachability
