#pragma once

#include "gui/diff_chrome.hpp"

#include <QDockWidget>
#include <QStackedWidget>

#include <algorithm>

namespace diffzilla::testing::compare {
using gui::CompareActionList;

// A host selects pages and installs only the current page's chrome.
class CompareHost : public QMainWindow {
public:
    using QMainWindow::QMainWindow;
    ~CompareHost() override;
    void add_page(QWidget&, CompareActionList&);
    void set_current_page(QWidget*);
    void close_page(QWidget*);
    QWidget* current_page() const { return current_; }
    const CompareActionList* current_actions() const { return current_chrome_; }
private:
    struct Page { QPointer<QWidget> widget; CompareActionList* chrome; QPointer<QWidget> focus; };
    std::vector<Page> pages_;
    QPointer<QWidget> current_;
    CompareActionList* current_chrome_ = nullptr;
    QStackedWidget* stack_ = nullptr;
    bool destroying_ = false;
};

inline CompareHost::~CompareHost()
{
    destroying_=true;set_current_page(nullptr);
    current_chrome_=nullptr;
    while(!pages_.empty()) {
        const auto page=pages_.back().widget;pages_.pop_back();delete page.data();
    }
}
inline void CompareHost::add_page(QWidget& page, CompareActionList& chrome)
{
    const QPointer<QWidget> focus=page.focusWidget();
    if(!stack_){stack_=new QStackedWidget(this);setCentralWidget(stack_);}
    stack_->addWidget(&page);page.hide();pages_.push_back({&page,&chrome,focus});
    connect(&page,&QObject::destroyed,this,[this,widget=&page] {
        const bool was_current=!current_ || current_==widget;
        std::erase_if(pages_,[widget](const auto& item){return !item.widget || item.widget==widget;});
        if(was_current) { current_=nullptr;current_chrome_=nullptr;
            if(!destroying_&&!pages_.empty())set_current_page(pages_.front().widget);
        }
    });
    if(!current_)set_current_page(&page);
    if(current_==&page && focus)focus->setFocus(Qt::OtherFocusReason);
}
inline void CompareHost::set_current_page(QWidget* page)
{
    if(page==current_)return;
    const auto found=std::ranges::find_if(pages_,[page](const auto& item){return item.widget==page;});
    if(page&&found==pages_.end())return;
    if(current_) {
        const auto old = std::ranges::find_if(pages_, [this](const auto& item) { return item.widget == current_; });
        if(old != pages_.end()) {
            auto* focus = focusWidget();
            const bool owned = focus && (current_->isAncestorOf(focus) || std::ranges::any_of(current_chrome_->docks(),
                [focus](const auto& dock) { return dock.widget && dock.widget->isAncestorOf(focus); }));
            if(owned) old->focus = focus;
        }
    }
    if(current_chrome_)current_chrome_->uninstall();
    if(current_)current_->hide();
    current_=page;current_chrome_=page?found->chrome:nullptr;
    if(page){
        stack_->setCurrentWidget(page);current_chrome_->install();page->show();
        const auto focus = found->focus ? found->focus.data() : page->focusWidget();
        if(focus && focus->isVisibleTo(this) && focus->isEnabled()) focus->setFocus(Qt::OtherFocusReason);
    }
}
inline void CompareHost::close_page(QWidget* page) { delete page; }

} // namespace diffzilla::testing::compare
