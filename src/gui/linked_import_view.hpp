#pragma once
#include "diffzilla/diff_pe_imports.hpp"
#include <QWidget>
#include <functional>
class QCheckBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QSplitter;
class QStackedWidget;
class QTableWidget;
class QTreeWidget;
class QTreeWidgetItem;
namespace diffzilla::gui
{
class LinkedImportView final : public QWidget
{
  public:
    explicit LinkedImportView(std::function<void(Rva)> navigate, QWidget* parent = nullptr);
    void install(const diff::PeImportEvidence&, std::string_view target, std::string_view base);
    void set_current(bool);
    void set_details_open(bool);
    bool copy_if_focused();

  private:
    void status();
    void checks();
    void selection();
    QTreeWidget* active() const;
    void filter();
    void copy_row();
    std::function<void(Rva)> navigate_;
    QLabel *status_, *checks_;
    QLineEdit* query_;
    QCheckBox* all_records_;
    QSplitter* split_;
    QStackedWidget* views_;
    // Both files side by side, or each file's records as read.
    QTreeWidget *pairs_, *rows_;
    QTableWidget* order_;
    QPlainTextEdit* details_;
    QPushButton* show_;
    std::string target_, base_;
    QString problem_, counts_, summary_;
    bool current_ = false, captured_ = false, complete_ = true, reordered_ = false, details_open_ = false;
};
} // namespace diffzilla::gui
