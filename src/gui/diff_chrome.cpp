#include "diff_chrome.hpp"
#include "theme.hpp"

#include <QAbstractItemView>
#include <QAbstractTextDocumentLayout>
#include <QAction>
#include <QActionGroup>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QEvent>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QHelpEvent>
#include <QMenu>
#include <QMenuBar>
#include <QMainWindow>
#include <QDockWidget>
#include <QStatusBar>
#include <QMouseEvent>
#include <QPainter>
#include <QPushButton>
#include <QSet>
#include <QStyle>
#include <QStylePainter>
#include <QTableView>
#include <QTreeView>
#include <QTextDocument>
#include <QToolButton>
#include <QToolTip>
#include <QVBoxLayout>
#include <QtMath>

#include <algorithm>

namespace diffzilla::gui {
namespace {
class PillButton final : public QToolButton {
public:
    explicit PillButton(QWidget* parent) : QToolButton(parent)
    {
        setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
    }
    QSize minimumSizeHint() const override
    {
        const auto keep = property("keepEnd").toString();
        // Short status captions get their full width before a file name gets any extra room.
        if (keep.isEmpty()) {
            const auto size = sizeHint();
            return {std::min(size.width(), ui::short_field_width), size.height()};
        }
        return {fontMetrics().horizontalAdvance(keep) + text_padding(), QToolButton::minimumSizeHint().height()};
    }
    QString drawn_text(int button_width) const
    {
        const auto room = std::max(0, button_width - text_padding());
        const auto metrics = fontMetrics();
        if (metrics.horizontalAdvance(text()) <= room)
            return text();
        const auto keep = property("keepEnd").toString();
        if (keep.isEmpty() || !text().endsWith(keep))
            return metrics.elidedText(text(), Qt::ElideRight, room);
        const auto start = text().chopped(keep.size());
        return metrics.elidedText(start, Qt::ElideRight, std::max(room - metrics.horizontalAdvance(keep), 0)) + keep;
    }
protected:
    void paintEvent(QPaintEvent*) override
    {
        QStyleOptionToolButton option;
        initStyleOption(&option);
        if (property("errorPill").toBool()) {
            option.palette.setColor(QPalette::Button, ui::colors().error_fill.color());
            option.palette.setColor(QPalette::ButtonText, ui::colors().error.color());
        } else if (property("warningPill").toBool()) {
            option.palette.setColor(QPalette::Button, ui::colors().warning_fill.color());
            option.palette.setColor(QPalette::ButtonText, ui::colors().warning.color());
        }
        option.text = drawn_text(width());
        QStylePainter painter(this);
        painter.drawComplexControl(QStyle::CC_ToolButton, option);
    }
private:
    int text_padding() const
    {
        // Match the font and style allowance built into the normal tool-button size hint.
        return std::max(0, QToolButton::sizeHint().width() - fontMetrics().size(Qt::TextShowMnemonic, text()).width());
    }
};
}
QString pill_text_drawn(const QToolButton& pill, int button_width)
{
    if (const auto* button = dynamic_cast<const PillButton*>(&pill))
        return button->drawn_text(button_width);
    return pill.fontMetrics().elidedText(pill.text(), Qt::ElideRight, button_width);
}

Breadcrumb::Breadcrumb(QWidget* parent) : QLabel(parent)
{
    setObjectName("workspaceBreadcrumb"); setTextFormat(Qt::RichText); setTextInteractionFlags(Qt::LinksAccessibleByKeyboard | Qt::LinksAccessibleByMouse);
    connect(this, &QLabel::linkActivated, this, [this](const QString& value) { if (navigate) navigate(value.toInt()); });
    set_path();
}
void Breadcrumb::set_path(const QString& object, const QString& symbol, int position, int total)
{
    QString words = "<a href='0'>Project</a>";
    if (!object.isEmpty()) words += " › <a href='1'>" + object.toHtmlEscaped() + "</a>";
    if (!symbol.isEmpty()) words += " › " + symbol.toHtmlEscaped();
    if (total) words += QString(" · %1 of %2 in %3").arg(position).arg(total).arg(object.toHtmlEscaped());
    setText(words); setToolTip(object);
}
PillRow::PillRow(QWidget* parent) : QWidget(parent), row_(new QHBoxLayout(this))
{ setObjectName("workspacePills"); row_->setContentsMargins(ui::bar_margins); row_->setSpacing(ui::spacing_row); row_->addStretch(); hide(); }
QToolButton* PillRow::set_pill(const QString& key, const QString& words, const QString& why, std::function<void()> fix,
                               const QString& keep_end)
{
    auto*& button = pills_[key];
    if (!button) { button = new PillButton(this); button->setObjectName(key); row_->insertWidget(row_->count() - 1, button);
        ui::set_text_tone(*button, ui::TextTone::Warning);
        connect(button,&QToolButton::clicked,this,[this,key]{if(const auto action=fixes_.value(key))action();}); }
    fixes_[key]=std::move(fix);
    if (button->property("keepEnd").toString() != keep_end) {
        button->setProperty("keepEnd", keep_end);
        button->updateGeometry();
    }
    if(button->text()!=words)button->setText(words);
    if(button->toolTip()!=why)button->setToolTip(why);
    if(button->isHidden()==!words.isEmpty())button->setVisible(!words.isEmpty());
    const bool shown=std::ranges::any_of(pills_, [](auto* item) { return !item->isHidden(); });
    if(isHidden()==shown)setVisible(shown);
    return button;
}
CompareActionMenu::CompareActionMenu(const QString& title,QWidget* parent,CompareActionList& owner) : menu_(new QMenu(title,parent)),owner_(owner) {}
CompareActionMenu::~CompareActionMenu() { delete menu_.data(); }
QAction* CompareActionMenu::addAction(QAction* action) { owner_.adopt(action);entries_.append(action);return action; }
QAction* CompareActionMenu::addSeparator()
{
    auto* action=new QAction(menu_);action->setSeparator(true);return addAction(action);
}
CompareActionList::~CompareActionList()
{
    uninstall();
    for(const auto& dock:docks_)delete dock.widget.data();
    for(const auto& status:status_)delete status.widget.data();
    for(const auto& context:contexts_)delete context.popup.data();
}
CompareActionMenu* CompareActionList::menu(const QString& title)
{
    menus_.push_back(std::make_unique<CompareActionMenu>(title,host_.menuBar(),*this));return menus_.back().get();
}
QList<QMenu*> CompareActionList::menus() const
{
    QList<QMenu*> result;for(const auto& menu:menus_)result.append(menu->widget());return result;
}
void CompareActionList::workspace_menu_order(bool add_mapping_placeholder)
{
    Q_ASSERT(!installed_);
    CompareActionMenu* mapping=nullptr;
    for(const auto& entry:menus_)if(entry->widget()->title()=="Mapping")mapping=entry.get();
    if(!mapping)for(const auto& entry:menus_)if(entry->widget()->title()=="Review"){mapping=entry.get();mapping->widget()->setTitle("Mapping");break;}
    if(!mapping && !add_mapping_placeholder)return;
    if(!mapping)mapping=menu("Mapping");
    const auto at=std::ranges::find_if(menus_,[mapping](const auto& entry){return entry.get()==mapping;});
    const auto view=std::ranges::find_if(menus_,[](const auto& entry){return entry->widget()->title()=="View";});
    if(view!=menus_.end()&&at>view)std::rotate(view,at,at+1);
}
void CompareActionList::dock(Qt::DockWidgetArea area,QDockWidget* dock) { docks_.push_back({area,dock}); }
void CompareActionList::status(QWidget* widget,int stretch,bool permanent) { status_.push_back({widget,stretch,permanent}); }
void CompareActionList::adopt(QAction* action)
{
    for(auto* owner=action->parent();owner;owner=owner->parent()) {
        const bool owned=owner==&page_ || owner==this || std::ranges::any_of(menus_,[owner](const auto& menu){return menu->widget()==owner;});
        if(owned){action->setParent(this);break;}
    }
}
void CompareActionList::scope(QAction* action)
{
    adopt(action);action->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    (shortcut_scope_?shortcut_scope_.data():&page_)->addAction(action);
    if(!scoped_.contains(action))scoped_.append(action);
    for(const auto& dock:docks_)dock.widget->addAction(action);
    if(auto* menu=action->menu())for(auto* child:menu->actions())scope(child);
}
void CompareActionList::set_shortcut_scope(QWidget* widget)
{
    for(auto* action:scoped_){page_.removeAction(action);if(shortcut_scope_)shortcut_scope_->removeAction(action);}
    scoped_.clear();shortcut_scope_=widget;
}
void CompareActionList::shortcut(QAction* action) { adopt(action);shortcuts_.append(action); }
QAction* CompareActionList::action(QAction* value) { value->setParent(this);return value; }
QAction* CompareActionList::separator() { auto* value=new QAction(this);value->setSeparator(true);return value; }
QList<QAction*> CompareActionList::entries(const QMenu* widget) const
{
    for(const auto& menu:menus_)if(menu->widget()==widget)return menu->entries();
    return {};
}
void CompareActionList::context(QWidget& provider,const QList<QAction*>& entries)
{
    contexts_.push_back({provider.objectName(),entries,&provider,{}});
    for(auto* action:entries)scope(action);
    provider.setContextMenuPolicy(Qt::ActionsContextMenu);provider.addActions(entries);
}
void CompareActionList::popup(const QString& name,const QList<QAction*>& entries,const QPoint& global,bool tooltips)
{
    auto found=std::ranges::find(contexts_,name,&Context::name);
    if(found==contexts_.end()) {
        contexts_.push_back({name,{}, {},new QMenu(&page_)});found=std::prev(contexts_.end());
    }
    found->entries=entries;
    for(auto* action:entries)scope(action);
    const QPointer<QMenu> menu=found->popup;
    menu->clear();menu->setToolTipsVisible(tooltips);menu->addActions(entries);menu->exec(global);
}
void CompareActionList::install_menu(CompareActionMenu& menu)
{
    menu.widget()->clear();
    for(auto* action:menu.entries_) { scope(action);menu.widget()->addAction(action); }
}
void CompareActionList::replace(QAction* previous,QAction* replacement)
{
    for(auto& menu:menus_) {
        const auto index=menu->entries_.indexOf(previous);if(index<0)continue;
        // Retire the old entry before rebuilding, because QMenu::clear owns it.
        menu->widget()->removeAction(previous);menu->entries_[index]=replacement;
        page_.removeAction(previous);
        if(installed_)install_menu(*menu);
    }
}
void CompareActionList::insert_before(const QString& name,QAction* before,QAction* action)
{
    for(auto& menu:menus_)if(menu->widget()->objectName()==name) {
        const auto index=menu->entries_.indexOf(before);
        menu->entries_.insert(index<0?menu->entries_.size():index,action);
        if(installed_)install_menu(*menu);
    }
}
void CompareActionList::install()
{
    if(installed_)return;installed_=true;
    for(auto& menu:menus_){install_menu(*menu);host_.menuBar()->addMenu(menu->widget());}
    for(auto& dock:docks_) {
        const bool shown=state_.isEmpty()?!dock.widget->isHidden():dock.shown;
        host_.addDockWidget(dock.area,dock.widget);dock.widget->setVisible(shown);
    }
    if(!state_.isEmpty())host_.restoreState(state_);
    for(const auto& item:status_) {
        if(item.permanent)host_.statusBar()->addPermanentWidget(item.widget,item.stretch);
        else host_.statusBar()->addWidget(item.widget,item.stretch);
    }
    for(auto* action:shortcuts_){scope(action);host_.addAction(action);}
    if(activated)activated();
}
void CompareActionList::uninstall()
{
    if(!installed_)return;installed_=false;state_=host_.saveState();
    for(const auto& menu:menus_)host_.menuBar()->removeAction(menu->widget()->menuAction());
    for(auto& dock:docks_) {
        dock.area=host_.dockWidgetArea(dock.widget);dock.shown=!dock.widget->isHidden();
        host_.removeDockWidget(dock.widget);dock.widget->setParent(&page_);dock.widget->hide();
    }
    for(const auto& item:status_) {
        const bool shown=!item.widget->isHidden();host_.statusBar()->removeWidget(item.widget);
        item.widget->setParent(&page_);item.widget->setVisible(shown);
    }
    for(auto* action:shortcuts_)host_.removeAction(action);
    if(shortcut_scope_)for(auto* action:scoped_)shortcut_scope_->removeAction(action);
    scoped_.clear();
}
namespace {
// Keeps a mirroring action in step with its button, which may be in a hidden window.
class EnabledMirror final : public QObject {
public:
    EnabledMirror(QAbstractButton& button, QAction& action) : QObject(&button), action_(&action)
    {
        button.installEventFilter(this);
    }
    bool eventFilter(QObject* watched, QEvent* event) override
    {
        if (event->type() == QEvent::EnabledChange && action_) action_->setEnabled(static_cast<QWidget*>(watched)->isEnabled());
        if (event->type() == QEvent::ToolTipChange && action_) action_->setToolTip(static_cast<QWidget*>(watched)->toolTip());
        return false;
    }
private:
    QPointer<QAction> action_;
};
// The Windows 11 style marks each cell of the selected row on its own; this draws one row highlight.
class ResultRowDelegate final : public QStyledItemDelegate {
public:
    using QStyledItemDelegate::QStyledItemDelegate;
    void paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const override
    {
        QStyleOptionViewItem item = option;
        initStyleOption(&item, index);
        if (item.features & (QStyleOptionViewItem::HasCheckIndicator | QStyleOptionViewItem::HasDecoration)) {
            QStyledItemDelegate::paint(painter, option, index);
            return;
        }
        painter->save();
        const auto& colors = ui::colors();
        // Opaque first: the table paints the style's selected-cell mark before the delegate runs.
        painter->fillRect(option.rect, colors.base);
        if (item.backgroundBrush.style() != Qt::NoBrush) painter->fillRect(option.rect, item.backgroundBrush);
        if (item.state.testFlag(QStyle::State_Selected))
            painter->fillRect(option.rect, item.state.testFlag(QStyle::State_Active) ? colors.selection : colors.selection_inactive);
        else if (item.state.testFlag(QStyle::State_MouseOver))
            painter->fillRect(option.rect, colors.hover);
        const auto group = item.state.testFlag(QStyle::State_Enabled) ? QPalette::Normal : QPalette::Disabled;
        painter->setPen(item.palette.color(group, QPalette::Text));
        painter->setFont(item.font);
        const auto area = option.rect.adjusted(ui::cell_padding_left, 0, -ui::cell_padding_right, 0);
        painter->drawText(area, (item.displayAlignment & Qt::AlignHorizontal_Mask) | Qt::AlignVCenter | Qt::TextSingleLine,
                          item.fontMetrics.elidedText(item.text, Qt::ElideRight, area.width()));
        painter->restore();
    }
    // Room for the padding paint adds, so resizing a column to its contents does not elide them.
    QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override
    {
        auto size = QStyledItemDelegate::sizeHint(option, index);
        size.rwidth() += ui::cell_padding_left + ui::cell_padding_right;
        return size;
    }
};
}

ui::TextTone score_tone(std::optional<double> percent, bool incomplete)
{
    if (!percent) return ui::TextTone::Muted;
    if (*percent >= 100) return incomplete ? ui::TextTone::Partial : ui::TextTone::Match;
    return *percent >= 50 ? ui::TextTone::Partial : ui::TextTone::Differs;
}
void configure_diff_rows(QTableView& view)
{
    view.setShowGrid(false);
    view.setFrameShape(QFrame::NoFrame);
    view.setWordWrap(false);
    view.setCornerButtonEnabled(false);
    view.verticalHeader()->hide();
    view.verticalHeader()->setSectionResizeMode(QHeaderView::Fixed);
    // The default minimum follows the header font and would keep rows tall.
    view.verticalHeader()->setMinimumSectionSize(diff_row_height);
    view.verticalHeader()->setDefaultSectionSize(diff_row_height);
    view.horizontalHeader()->hide();
    view.horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    view.horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    view.horizontalHeader()->setHighlightSections(false);
    view.setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    view.setSelectionBehavior(QAbstractItemView::SelectRows);
}

void configure_result_table(QTableView& view)
{
    view.setShowGrid(false);
    view.setFrameShape(QFrame::NoFrame);
    view.setWordWrap(false);
    view.setCornerButtonEnabled(false);
    view.setAlternatingRowColors(false);
    view.setSelectionBehavior(QAbstractItemView::SelectRows);
    view.setSelectionMode(QAbstractItemView::SingleSelection);
    view.verticalHeader()->hide();
    view.verticalHeader()->setSectionResizeMode(QHeaderView::Fixed);
    view.verticalHeader()->setMinimumSectionSize(result_row_height);
    view.verticalHeader()->setDefaultSectionSize(result_row_height);
    // Until its first show a child counts as hidden, and a table then fits columns without their titles.
    view.horizontalHeader()->show();
    view.horizontalHeader()->setStretchLastSection(true);
    view.horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    view.horizontalHeader()->setHighlightSections(false);
    view.setItemDelegate(new ResultRowDelegate(&view));
    set_empty_text(view, "Nothing to show");
}

namespace {
constexpr auto empty_text_property = "diffzillaEmptyText";
class EmptyTextFilter final : public QObject {
public:
    EmptyTextFilter(QAbstractItemView& view) : QObject(&view), view_(view) {}
    bool eventFilter(QObject* watched, QEvent* event) override
    {
        if (event->type() != QEvent::Paint || !view_.model() || view_.model()->rowCount(view_.rootIndex())) return false;
        auto* viewport = static_cast<QWidget*>(watched);
        QPainter painter(viewport);
        painter.setPen(ui::colors().text_muted);
        painter.drawText(viewport->rect().adjusted(ui::spacing_group, 0, -ui::spacing_group, 0), Qt::AlignCenter | Qt::TextWordWrap,
                         viewport->property(empty_text_property).toString());
        return false;
    }
private:
    QAbstractItemView& view_;
};
}
void set_empty_text(QAbstractItemView& view, const QString& text)
{
    auto* viewport = view.viewport();
    if (!viewport->property(empty_text_property).isValid()) viewport->installEventFilter(new EmptyTextFilter(view));
    viewport->setProperty(empty_text_property, text);
    viewport->update();
}
void set_flat_text_panel(QAbstractScrollArea& view)
{
    view.setFrameShape(QFrame::NoFrame);
    view.viewport()->setAutoFillBackground(false);
}
void add_theme_menu(QMenu& menu)
{
    auto* themes = menu.addMenu("Theme");
    themes->setObjectName("themeMenu");
    auto* group = new QActionGroup(themes);
    for (const auto& theme : ui::themes()) {
        auto* action = themes->addAction(theme.name);
        action->setObjectName(QStringLiteral("theme-") + theme.id);
        action->setCheckable(true);
        action->setActionGroup(group);
        QObject::connect(action, &QAction::triggered, themes, [id = QString::fromLatin1(theme.id)] { choose_theme(id); });
    }
    // Another window may have changed the theme since this menu last opened.
    const auto mark_current = [themes] {
        for (auto* action : themes->actions())
            action->setChecked(action->objectName() == QStringLiteral("theme-") + ui::theme().id);
    };
    QObject::connect(themes, &QMenu::aboutToShow, themes, mark_current);
    mark_current();
}
QString state_label(const QString& state, StateSides sides)
{
    if (state == QLatin1String("extent-unconfirmed") || state == QLatin1String("unconfirmed")) return QStringLiteral("size unconfirmed");
    if (state == QLatin1String("unresolved") || state == QLatin1String("incomplete")) return QStringLiteral("comparison unfinished");
    if (state == QLatin1String("placement-only")) return QStringLiteral("section differs");
    if (state == QLatin1String("unpaired")) return QStringLiteral("no pair");
    if (state == QLatin1String("base-only")) return sides == StateSides::LinkedExe ? QStringLiteral("linked only") : QStringLiteral("no pair");
    if (state == QLatin1String("target-only"))
        return sides == StateSides::LinkedExe ? QStringLiteral("not in the linked exe") : QStringLiteral("not in your object");
    if (state == QLatin1String("matched")) return QStringLiteral("exact");
    if (state == QLatin1String("bytes-match")) return QStringLiteral("bytes match (size unknown)");
    if (state == QLatin1String("several-objects")) return QStringLiteral("in several objects");
    if (state == QLatin1String("masked-match")) return QStringLiteral("matches with masks");
    if (state == QLatin1String("rejected")) return QStringLiteral("unreadable");
    if (state == QLatin1String("size-diff")) return QStringLiteral("size differs");
    if (state == QLatin1String("value-diff")) return QStringLiteral("value differs");
    if (state == QLatin1String("reloc-diff")) return QStringLiteral("relocation differs");
    if (state == QLatin1String("input-unavailable")) return QStringLiteral("no input");
    if (state == QLatin1String("discarded-duplicate")) return QStringLiteral("discarded COMDAT copy");
    if (state == QLatin1String("not-in-original")) return QStringLiteral("not in the original");
    return state;
}
ui::TextTone state_tone(const QString& state, ui::TextTone unknown)
{
    static const QSet<QString> neutral{"exact", "matched", "bytes-match", "matching", "identical", "ready", "mapped"};
    static const QSet<QString> differing{"differing", "different", "rejected", "value-diff", "size-diff", "target-only"};
    static const QSet<QString> uncertain{"incomplete", "extent-unconfirmed", "unavailable", "input-unavailable", "pending", "unresolved", "unconfirmed", "placement-only", "unpaired",
                                         // Words some tables show in place of a stored state.
                                         "may change", "unfinished"};
    static const QSet<QString> quiet{"excluded", "unmapped", "padding-only", "discarded-duplicate", "not-in-original"};
    if (neutral.contains(state)) return ui::TextTone::Default;
    if (differing.contains(state)) return ui::TextTone::Differs;
    if (uncertain.contains(state)) return ui::TextTone::Warning;
    if (quiet.contains(state)) return ui::TextTone::Muted;
    if (state == "base-only") return ui::TextTone::Match;
    return unknown;
}
void fit_text_panel(QTextBrowser& panel)
{
    panel.setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    QObject::connect(panel.document()->documentLayout(), &QAbstractTextDocumentLayout::documentSizeChanged, &panel, [target = &panel](const QSizeF& size) {
        target->setFixedHeight(qCeil(size.height()) + 2 * target->frameWidth());
    });
}
void configure_result_tree(QTreeView& view)
{
    view.setFrameShape(QFrame::NoFrame);
    view.setWordWrap(false);
    view.setAlternatingRowColors(false);
    view.setSelectionBehavior(QAbstractItemView::SelectRows);
    view.setSelectionMode(QAbstractItemView::SingleSelection);
    view.setUniformRowHeights(true);
    view.setAllColumnsShowFocus(true);
    view.setExpandsOnDoubleClick(true);
}
namespace
{
QByteArray dragged_width_property(int column)
{
    return "diffzillaDraggedWidth" + QByteArray::number(column);
}
void fit_name(QAbstractItemView& view, QHeaderView& header, int column)
{
    if (!header.property("diffzillaDragWatch").toBool()) {
        header.setProperty("diffzillaDragWatch", true);
        // Model resets and this helper resize sections too; only a drag with the mouse is the user's width.
        QObject::connect(&header, &QHeaderView::sectionResized, &header, [header = &header](int section, int, int size) {
            if (QGuiApplication::mouseButtons() & Qt::LeftButton)
                header->setProperty(dragged_width_property(section), size);
        });
    }
    header.setSectionResizeMode(column, QHeaderView::Interactive);
    if (const auto dragged = header.property(dragged_width_property(column)).toInt(); dragged > 0) {
        header.resizeSection(column, dragged);
        return;
    }
    const int limit = view.fontMetrics().averageCharWidth() * ui::name_column_max_characters + 2 * ui::spacing_group;
    header.resizeSection(column, std::min(limit, std::max(view.sizeHintForColumn(column), header.sectionSizeHint(column))));
}
} // namespace
void fit_name_column(QTableView& view, int column)
{
    fit_name(view, *view.horizontalHeader(), column);
}
void fit_name_column(QTreeView& view, int column)
{
    fit_name(view, *view.header(), column);
}
void fit_columns_once(QTreeView& view, std::initializer_list<int> columns)
{
    for (const int column : columns) {
        view.header()->setSectionResizeMode(column, QHeaderView::Interactive);
        view.resizeColumnToContents(column);
    }
}
QString name_tooltip(const QString& name)
{
    return Qt::mightBeRichText(name) ? "<p>" + name.toHtmlEscaped() + "</p>" : name;
}
namespace
{
template <typename View>
void column_menu(View& view, QHeaderView* header, int first, int last)
{
    header->setObjectName(view.objectName() + "Columns");
    header->setContextMenuPolicy(Qt::CustomContextMenu);
    QObject::connect(header, &QWidget::customContextMenuRequested, &view, [target = &view, header, first, last](QPoint at) {
        // A view with no model yet has no columns to list.
        if (!target->model()) return;
        const QPointer<QMenu> menu=new QMenu(target);
        for (int column = first; column <= last; ++column) {
            auto* action = menu->addAction(target->model()->headerData(column, Qt::Horizontal).toString());
            action->setCheckable(true);
            action->setObjectName(target->objectName() + "Column" + QString::number(column));
            action->setChecked(!target->isColumnHidden(column));
            QObject::connect(action, &QAction::toggled, target, [target, column](bool on) { target->setColumnHidden(column, !on); });
        }
        menu->exec(header->mapToGlobal(at));
        delete menu.data();
    });
}
}
void add_column_menu(QTableView& view, int first, int last) { column_menu(view, view.horizontalHeader(), first, last); }
void add_column_menu(QTreeView& view, int first, int last) { column_menu(view, view.header(), first, last); }

namespace {
// A plain tooltip stays on one line however long it is; rich text wraps.
QString wrapped_tip(const QString& text) { return "<p>" + text.toHtmlEscaped() + "</p>"; }
} // namespace

QSize ElidedLabel::minimumSizeHint() const { return {0, QLabel::minimumSizeHint().height()}; }
QSize ElidedLabel::sizeHint() const { return QLabel::sizeHint(); }
void ElidedLabel::paintEvent(QPaintEvent*)
{
    QPainter painter(this);
    const auto area = contentsRect();
    painter.setPen(palette().color(foregroundRole()));
    painter.drawText(area, static_cast<int>(alignment()) | Qt::TextSingleLine,
                     fontMetrics().elidedText(text(), mode_, area.width()));
}

CodeBlock::CodeBlock(QWidget* parent, const char* object_name) : QLabel(parent)
{
    if (object_name) setObjectName(object_name);
    setTextFormat(Qt::PlainText);
    setWordWrap(true);
    setTextInteractionFlags(Qt::TextSelectableByMouse);
    setFont(ui::code_font());
    setContentsMargins(ui::code_block_margins);
}
void CodeBlock::set_superseded(bool superseded)
{
    auto value = ui::code_font();
    value.setStrikeOut(superseded);
    setFont(value);
    ui::set_text_tone(*this, superseded ? ui::TextTone::Muted : ui::TextTone::Default);
}
void paint_code_block(QPainter& painter, const QRect& rect)
{
    const auto& colors = ui::colors();
    painter.save();
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setBrush(colors.panel.color());
    painter.setPen(QPen(colors.border.color(), ui::border_width));
    painter.drawRoundedRect(QRectF(rect).adjusted(0.5, 0.5, -0.5, -0.5), ui::radius_control, ui::radius_control);
    painter.restore();
}
void CodeBlock::paintEvent(QPaintEvent* event)
{
    {
        QPainter painter(this);
        paint_code_block(painter, rect());
    }
    QLabel::paintEvent(event);
}
void match_widths(std::initializer_list<QWidget*> widgets)
{
    int widest = 0;
    for (const auto* widget : widgets) widest = std::max(widest, widget->sizeHint().width());
    for (auto* widget : widgets) widget->setMinimumWidth(widest);
}
bool ElidedLabel::event(QEvent* event)
{
    if (event->type() != QEvent::ToolTip || !toolTip().isEmpty() ||
        fontMetrics().horizontalAdvance(text()) <= contentsRect().width())
        return QLabel::event(event);
    QToolTip::showText(static_cast<QHelpEvent*>(event)->globalPos(), wrapped_tip(text()), this);
    return true;
}
void set_warning_text(QLabel& label, bool warning)
{
    ui::set_text_tone(label, warning ? ui::TextTone::Warning : ui::TextTone::Default);
}

QString StatusLine::segment() const
{
    const auto whole = text();
    if (const auto line = whole.indexOf('\n'); line >= 0) return whole.left(line);
    const auto dot = whole.indexOf(QStringLiteral(" · ")), semicolon = whole.indexOf(QStringLiteral("; "));
    const auto end = dot < 0 ? semicolon : semicolon < 0 ? dot : std::min(dot, semicolon);
    return end < 0 ? whole : whole.left(end);
}
QSize StatusLine::minimumSizeHint() const { return QSize(0, fontMetrics().height()).grownBy(contentsMargins()); }
QSize StatusLine::sizeHint() const { return QSize(fontMetrics().horizontalAdvance(segment()), fontMetrics().height()).grownBy(contentsMargins()); }
void StatusLine::paintEvent(QPaintEvent*)
{
    QPainter painter(this);
    const auto area = contentsRect();
    painter.setPen(palette().color(foregroundRole()));
    painter.drawText(area, Qt::AlignVCenter | Qt::AlignLeft | Qt::TextSingleLine,
                     fontMetrics().elidedText(segment(), Qt::ElideRight, area.width()));
}
bool StatusLine::event(QEvent* event)
{
    if (event->type() != QEvent::ToolTip) return QLabel::event(event);
    QToolTip::showText(static_cast<QHelpEvent*>(event)->globalPos(), wrapped_tip(text()), this);
    return true;
}

StatusChip::StatusChip(const QString& text, const char* object_name, QWidget* parent, ChipLevel level) : QLabel(text, parent), level_(level)
{
    setObjectName(object_name);
    setTextFormat(Qt::PlainText);
    setContentsMargins(ui::chip_margins);
    setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    hide();
}
void StatusChip::set_level(ChipLevel level)
{
    if(level_==level)return;
    level_ = level;
    update();
    emit changed();
}
void StatusChip::setText(const QString& value){if(text()==value)return;QLabel::setText(value);emit changed();}
void StatusChip::setToolTip(const QString& value){if(toolTip()==value)return;QLabel::setToolTip(value);emit changed();}
void StatusChip::setVisible(bool value){if(isHidden()==!value)return;QLabel::setVisible(value);emit changed();}
void StatusChip::paintEvent(QPaintEvent*)
{
    const auto& colors = ui::colors();
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    const bool failed = level_ == ChipLevel::Error;
    painter.setBrush(failed ? QBrush(colors.error_fill.color()) : level_ == ChipLevel::Warning ? QBrush(colors.warning_fill.color()) : QBrush(Qt::NoBrush));
    painter.setPen(QPen(failed ? colors.error_border.color() : level_ == ChipLevel::Info ? colors.border.color() : colors.warning_border.color(), ui::border_width));
    painter.drawRoundedRect(QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5), ui::radius_chip, ui::radius_chip);
    painter.setPen(failed ? colors.error : level_ == ChipLevel::Info ? colors.text_secondary : colors.warning);
    painter.drawText(contentsRect(), Qt::AlignCenter | Qt::TextSingleLine, text());
}

QString may_change_word(MayChange reason)
{
    switch (reason) {
    case MayChange::SizeUnconfirmed: return QStringLiteral("size unconfirmed");
    case MayChange::ComparisonUnfinished: return QStringLiteral("comparison unfinished");
    case MayChange::TrailingPadding: return QStringLiteral("trailing padding");
    case MayChange::NumberedNames: return QStringLiteral("only numbered names differ");
    }
    return {};
}
MayChangeIndicator::MayChangeIndicator(const char* object_name, QWidget* parent) : StatusChip({}, object_name, parent, ChipLevel::Caution) {}
void MayChangeIndicator::set_reasons(const std::vector<MayChangeReason>& reasons)
{
    words_.clear();
    QString tip = QStringLiteral("<p>This score is based on what could be compared. It can change if the following issues are resolved.</p>");
    bool unfinished = false;
    for (const auto& value : reasons) {
        auto word = may_change_word(value.reason);
        words_.push_back(word);
        unfinished = unfinished || value.reason == MayChange::ComparisonUnfinished;
        word[0] = word[0].toUpper();
        tip += "<p>" + (word + ": " + value.why).toHtmlEscaped().replace('\n', QStringLiteral("<br>")) + "</p>";
    }
    setText(words_.isEmpty() ? QString{} : "may change: " + words_.front() +
        (words_.size() == 1 ? QString{} : QString(" +%1").arg(words_.size() - 1)));
    setToolTip(words_.isEmpty() ? QString{} : tip);
    set_level(unfinished ? ChipLevel::Warning : ChipLevel::Caution);
    setVisible(!words_.isEmpty());
}
void MayChangeIndicator::mouseReleaseEvent(QMouseEvent* event)
{
    if (event->button() == Qt::LeftButton && !toolTip().isEmpty()) QToolTip::showText(mapToGlobal(rect().bottomLeft()), toolTip(), this);
    StatusChip::mouseReleaseEvent(event);
}

void HeaderBar::paintEvent(QPaintEvent*)
{
    const auto& colors = ui::colors();
    QPainter painter(this);
    painter.fillRect(rect(), colors.panel);
    painter.fillRect(QRect(0, height() - ui::border_width, width(), ui::border_width), colors.border);
}

ScoreLabel::ScoreLabel(const char* object_name, QWidget* parent) : QLabel(parent)
{
    setObjectName(object_name);
    setTextFormat(Qt::PlainText);
    setFont(ui::title_font(ui::title_font(font())));
}
void ScoreLabel::set_score(std::optional<double> percent, const QString& shown, bool current, bool incomplete)
{
    setText(shown);
    ui::set_text_tone(*this, current ? score_tone(percent, incomplete) : ui::TextTone::Muted);
}

StepButtons add_step_buttons(QBoxLayout& row, QWidget* parent, const std::function<void(bool)>& step, const char* previous_name, const char* next_name)
{
    const auto make = [&](Qt::ArrowType type, const char* tip, const char* name, bool forward) {
        auto* button = new QToolButton(parent);
        button->setArrowType(type);
        button->setToolTip(tip);
        if (name) button->setObjectName(name);
        QObject::connect(button, &QToolButton::clicked, parent, [step, forward] { step(forward); });
        row.addWidget(button);
        return button;
    };
    auto* previous = make(Qt::UpArrow, "Previous difference (Ctrl+Up)", previous_name, false);
    auto* next = make(Qt::DownArrow, "Next difference (Ctrl+Down)", next_name, true);
    return {previous, next};
}

SetupBanner::SetupBanner(const char* object_name, QWidget* parent) : SetupBanner(object_name, parent, nullptr) {}

SetupBanner::SetupBanner(const char* object_name, QWidget* parent, const char* message_name) : QFrame(parent)
{
    setObjectName(object_name);
    auto* row = new QHBoxLayout(this);
    row->setContentsMargins(ui::banner_margins);
    message_ = new QLabel(this);
    if (message_name) message_->setObjectName(message_name);
    message_->setTextFormat(Qt::PlainText);
    message_->setWordWrap(true);
    message_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    row->addWidget(message_, 1);
    buttons_ = new QHBoxLayout;
    row->addLayout(buttons_);
    hide();
}
void SetupBanner::set_message(const QString& message)
{
    message_->setText(message.isEmpty() || message.back().isPunct() ? message : message + u'.');
}
QString SetupBanner::message() const { return message_->text(); }
void SetupBanner::add_button(QPushButton* button) { buttons_->addWidget(button); }
QSize SetupBanner::minimumSizeHint() const
{
    const auto margins = layout()->contentsMargins();
    return {buttons_->minimumSize().width() + margins.left() + margins.right(), QFrame::minimumSizeHint().height()};
}
void SetupBanner::place_buttons()
{
    // A narrow banner has its buttons under the message, so that they neither squeeze it nor widen the window.
    const auto below = 2 * buttons_->minimumSize().width() > contentsRect().width();
    static_cast<QBoxLayout*>(layout())->setDirection(below ? QBoxLayout::TopToBottom : QBoxLayout::LeftToRight);
    buttons_->setAlignment(below ? Qt::AlignLeft : Qt::Alignment{});
}
void SetupBanner::resizeEvent(QResizeEvent* event)
{
    QFrame::resizeEvent(event);
    place_buttons();
}
bool SetupBanner::event(QEvent* event)
{
    if (event->type() == QEvent::LayoutRequest) place_buttons();
    return QFrame::event(event);
}
void SetupBanner::set_error(bool error)
{
    if (error_ == error) return;
    error_ = error;
    update();
}
void SetupBanner::paintEvent(QPaintEvent*)
{
    const auto& colors = ui::colors();
    QPainter painter(this);
    painter.fillRect(rect(), error_ ? colors.error_fill : colors.warning_fill);
    painter.fillRect(QRect(0, height() - ui::border_width, width(), ui::border_width), error_ ? colors.error_border : colors.warning_border);
}

OptionsWindow::OptionsWindow(const QString& title, const char* object_name, QWidget* parent) : QDialog(parent)
{
    setObjectName(object_name);
    setWindowTitle(title);
    setModal(false);
    sections_ = new QVBoxLayout(this);
    sections_->setSpacing(ui::compact_spacing);
}
QVBoxLayout* OptionsWindow::section(const QString& title)
{
    auto* heading = new QLabel(title, this);
    heading->setFont(ui::bold_font(heading->font()));
    if (sections_->count()) sections_->addSpacing(ui::section_spacing);
    sections_->addWidget(heading);
    auto* content = new QVBoxLayout;
    content->setSpacing(ui::compact_spacing);
    sections_->addLayout(content);
    return content;
}
void OptionsWindow::present()
{
    show();
    raise();
    activateWindow();
}
void OptionsWindow::setVisible(bool visible)
{
    // Enter in a field here must not press the first button.
    if (visible) for (auto* button : findChildren<QPushButton*>()) button->setAutoDefault(false);
    QDialog::setVisible(visible);
}

const char* const storage_criterion_tip = "Requires both targets to have the same kind of storage, such as data or BSS.";
const char* const relax_externals_tip = "Skips the storage check when one side has only an undefined reference and the other "
                                        "defines the relocation target. Use this for object files, whose external references are undefined.";

CriteriaBoxes add_criteria(QVBoxLayout& section, QWidget* parent, const CriteriaNames& names)
{
    auto* grid = new QGridLayout;
    grid->setHorizontalSpacing(ui::criteria_column_spacing);
    grid->setVerticalSpacing(ui::spacing_compact);
    section.addLayout(grid);
    const auto heading = [&](const char* text, int row) {
        auto* label = new QLabel(text, parent);
        label->setForegroundRole(QPalette::PlaceholderText);
        grid->addWidget(label, row, 0);
    };
    const auto box = [&](const char* label, const char* object_name, const char* tip, int row, int column) {
        auto* value = new QCheckBox(label, parent);
        if (object_name) value->setObjectName(object_name);
        value->setToolTip(tip);
        grid->addWidget(value, row, column);
        return value;
    };
    CriteriaBoxes boxes{};
    heading("Relocations match by", 0);
    boxes.name = box("Relocation target name", names.name, "Counts two relocations as the same target when both use the same raw linkage name.", 0, 1);
    boxes.mapped_address = box("Mapped address", names.mapped_address,
                               "Counts two relocations as the same target when both resolve to the same original-image address "
                               "or the same fixed absolute value. Use it when names differ but the mapping knows the target. "
                               "COFF section offsets are not image addresses.", 0, 2);
    boxes.data_value = box("Data value", names.data_value,
                           "Counts two relocations as the same target when both targets have the same value. You can "
                           "turn this on once both values have been read. If it is already on, a missing value leaves the "
                           "comparison unfinished.", 0, 3);
    heading("And must also match in", 1);
    boxes.addend = box("Addend", names.addend, "Requires both relocations to use the same addend, and the same value when both are absolute.", 1, 1);
    boxes.storage = box("Section", names.storage, storage_criterion_tip, 1, 2);
    boxes.type = box("Relocation type", names.type, "Requires both relocations to use the same COFF relocation type, such as DIR32 or REL32.", 1, 3);
    boxes.relax_externals = box("Relax externals", names.relax_externals, relax_externals_tip, 2, 2);
    grid->setColumnStretch(4, 1);
    return boxes;
}

QComboBox* add_padding_choice(QBoxLayout& row, QWidget* parent, const char* object_name)
{
    auto* box = new QComboBox(parent);
    if (object_name) box->setObjectName(object_name);
    box->addItem("Ignore", "ignore");
    box->addItem("Report layout findings", "report");
    box->addItem("Include padding", "objdiff");
    box->setToolTip("Ignore and Report layout findings score content that can be compared. Report also lists padding findings. Include "
                    "padding scores padding read from the inputs without assuming any more padding.");
    row.addWidget(new QLabel("Padding", parent));
    row.addWidget(box);
    return box;
}

QAction* mirror_button(QAbstractButton& button, QObject* parent, const QString& text)
{
    auto* action = new QAction(text.isEmpty() ? button.text() : text, parent);
    action->setObjectName(button.objectName() + "Action");
    action->setToolTip(button.toolTip());
    action->setEnabled(button.isEnabled());
    QObject::connect(action, &QAction::triggered, &button, [target = &button] { target->click(); });
    new EnabledMirror(button, *action);
    return action;
}
QAction* mirror_checkbox(QCheckBox& box, QObject* parent)
{
    auto* action = new QAction(box.text(), parent);
    action->setObjectName(box.objectName() + "Action");
    action->setCheckable(true);
    action->setChecked(box.isChecked());
    action->setToolTip(box.toolTip());
    QObject::connect(action, &QAction::toggled, &box, &QCheckBox::setChecked);
    QObject::connect(&box, &QCheckBox::toggled, action, &QAction::setChecked);
    return action;
}

QVariant ToneStandardItem::data(int role) const
{
    if (role == Qt::ForegroundRole && tone_ != ui::TextTone::Default) return QBrush(ui::tone_color(tone_));
    return QStandardItem::data(role);
}

QVariant ToneItem::data(int role) const
{
    if (role == Qt::ForegroundRole && tone_ != ui::TextTone::Default) return QBrush(ui::tone_color(tone_));
    return QTableWidgetItem::data(role);
}

void SymbolListDelegate::paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const
{
    QStyleOptionViewItem item = option;
    initStyleOption(&item, index);
    const auto name = item.text;
    item.text.clear();
    if (index.data(displayed_role).toBool()) item.state |= QStyle::State_Selected;
    const auto* widget = item.widget;
    (widget ? widget->style() : QApplication::style())->drawControl(QStyle::CE_ItemViewItem, &item, painter, widget);
    painter->save();
    const auto foreground = index.data(Qt::ForegroundRole);
    const auto normal = foreground.canConvert<QBrush>() ? qvariant_cast<QBrush>(foreground).color() : ui::colors().text.color();
    const auto area = item.rect.adjusted(ui::cell_padding_left + index.data(depth_role).toInt() * ui::spacing_group, 0, -ui::cell_padding_right, 0);
    // The name gives way to the note, which says what the row is.
    const auto note = index.data(note_role).toString();
    const auto note_width = note.isEmpty() ? 0 : item.fontMetrics.horizontalAdvance(note) + ui::spacing_row;
    if (!note.isEmpty()) {
        painter->setPen(ui::colors().text_muted);
        painter->drawText(area, Qt::AlignVCenter | Qt::AlignRight, note);
    }
    if (index.data(section_role).toBool()) {
        painter->setPen(ui::colors().text_muted);
        const auto heading = area.adjusted(0, 0, -note_width, 0);
        painter->drawText(heading, Qt::AlignVCenter | Qt::AlignLeft, item.fontMetrics.elidedText(name, Qt::ElideRight, heading.width()));
        painter->restore();
        return;
    }
    const auto score = index.data(score_role);
    const auto score_width = show_scores_ ? ui::uncertain_mark_width + item.fontMetrics.horizontalAdvance("100%") + ui::spacing_row : 0;
    if (score.isValid() && show_scores_) {
        painter->setPen(ui::tone_color(score_tone(score.toDouble(), index.data(incomplete_role).toBool())));
        painter->drawText(QRect(area.left() + ui::uncertain_mark_width, area.top(), score_width - ui::uncertain_mark_width - ui::spacing_row, area.height()),
                          Qt::AlignVCenter | Qt::AlignRight, QString::number(static_cast<int>(score.toDouble())) + '%');
        // Whether the score can be trusted is separate from what it says, so it has its own mark.
        if (index.data(uncertain_role).toBool()) {
            painter->setRenderHint(QPainter::Antialiasing);
            painter->setPen(Qt::NoPen);
            painter->setBrush(ui::colors().warning.color());
            const auto center = QPointF(area.left() + ui::uncertain_mark_width / 2.0 - 1, QRectF(area).center().y());
            painter->drawEllipse(center, ui::uncertain_mark_radius, ui::uncertain_mark_radius);
        }
    }
    painter->setPen(normal);
    const auto text_area = area.adjusted(score_width, 0, -note_width, 0);
    painter->drawText(text_area, Qt::AlignVCenter | Qt::AlignLeft, item.fontMetrics.elidedText(name, Qt::ElideRight, text_area.width()));
    painter->restore();
}
QSize SymbolListDelegate::sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const
{
    return {QStyledItemDelegate::sizeHint(option, index).width(), ui::symbol_row_height};
}

} // namespace diffzilla::gui
