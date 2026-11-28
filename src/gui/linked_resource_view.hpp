#pragma once
#include "diff_linked_workbench.hpp"
#include <QWidget>
#include <QPointer>
#include <functional>
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QToolButton;
class QSplitter;
class QTableView;
class QTableWidget;
class QTreeWidget;
class QTabWidget;
namespace diffzilla::gui
{
class DiffModel;
class DiffDelegate;
class LinkedResourceInputsView;
class ResourceExportDialog;
class LinkedResourceView final : public QWidget
{
  public:
    explicit LinkedResourceView(std::function<void(Rva)> navigate, QWidget* parent = nullptr);
    ~LinkedResourceView() override;
    void install(std::shared_ptr<const diff::LinkedWorkbenchSource>);
    void set_current(bool);
    void set_details_open(bool);
    bool copy_if_focused();
    bool difference_if_focused(bool forward);

  private:
    void selection();
    void filter();
    void status();
    void open_export();
    std::function<void(Rva)> navigate_;
    std::shared_ptr<const diff::LinkedWorkbenchSource> source_;
    QLineEdit* query_;
    QLabel *status_, *preview_status_;
    QSplitter* split_;
    QTableWidget *rows_, *comparisons_, *statistics_;
    QTreeWidget* structure_;
    QTabWidget* tabs_;
    LinkedResourceInputsView* inputs_;
    QPointer<ResourceExportDialog> exporter_;
    QPlainTextEdit* details_;
    QTableView* preview_;
    DiffModel* model_;
    DiffDelegate* delegate_;
    QToolButton* previous_;
    QToolButton* next_;
    QPushButton* show_;
    QPushButton* export_;
    std::optional<Rva> original_rva_;
    QString counts_;
    bool no_resources_ = false;
    bool current_ = false, details_open_ = false;
};
} // namespace diffzilla::gui
