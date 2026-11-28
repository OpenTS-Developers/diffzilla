#pragma once
#include "diff_linked_workbench.hpp"
#include <QWidget>
#include <functional>
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QTableView;
class QTableWidget;
class QTreeWidget;
class QTreeWidgetItem;
class QTabWidget;
namespace diffzilla::gui
{
class DiffModel;
class DiffDelegate;
class LinkedResourceInputsView final : public QWidget
{
  public:
    explicit LinkedResourceInputsView(std::function<void(Rva)>, QWidget* parent = nullptr);
    void install(std::shared_ptr<const diff::LinkedWorkbenchSource>);
    void set_current(bool);
    bool copy_if_focused();
    bool difference_if_focused(bool);

  private:
    void selection(bool record);
    void preview(std::optional<diff::ResourceInputLocation>, const diff::ResourceInputMatch*, bool explicit_record);
    void filter();
    void status();
    std::function<void(Rva)> navigate_;
    std::shared_ptr<const diff::LinkedWorkbenchSource> source_;
    QLabel *status_, *preview_status_;
    QLineEdit* query_;
    QTreeWidget* records_;
    QTableWidget *matches_, *findings_;
    QTabWidget* tabs_;
    QPlainTextEdit* details_;
    QTableView* preview_;
    DiffModel* model_;
    DiffDelegate* delegate_;
    QPushButton* show_;
    std::optional<Rva> original_;
    QString counts_;
    bool current_ = false, selecting_record_ = false;
};
} // namespace diffzilla::gui
