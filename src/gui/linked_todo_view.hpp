#pragma once
#include "diff_linked_todo.hpp"
#include <QHash>
#include <QWidget>
#include <functional>
#include <memory>
class QLabel;
class QPushButton;
class QTreeWidget;
namespace diffzilla::gui
{
class ElidedLabel;
class SetupBanner;
// What stands between the rebuilt executable and a byte-identical one.
class LinkedTodoView final : public QWidget
{
  public:
    explicit LinkedTodoView(QWidget* parent = nullptr);
    // `note` says why the list may still change or what it can't see.
    void install(std::shared_ptr<const diff::LinkedTodoReport>, const QString& note, const QHash<QString, QString>& object_names = {});
    void set_current(bool);
    bool copy_if_focused();
    SetupBanner* setup() const { return setup_; }
    std::function<void(const diff::LinkedTodoItem&)> on_open;
    std::function<void()> on_unexplained;

  private:
    void fill(const QHash<QString, QString>& object_names);
    void open_current();
    void status();
    std::shared_ptr<const diff::LinkedTodoReport> report_;
    SetupBanner* setup_;
    QLabel* status_;
    QTreeWidget* rows_;
    ElidedLabel* accounted_;
    QWidget* unexplained_row_;
    QLabel* unexplained_;
    QPushButton* open_unexplained_;
    QLabel *raw_, *image_, *masked_;
    QString note_;
    bool current_ = true;
};
} // namespace diffzilla::gui
