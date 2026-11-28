#pragma once
#include "diffzilla/diff_linked.hpp"
#include <QWidget>
class QLabel;
class QTableWidget;
namespace diffzilla::gui
{
class LinkedSectionLayoutView final : public QWidget
{
  public:
    explicit LinkedSectionLayoutView(QWidget* parent = nullptr);
    void install(const PeImage&, const PeImage&, const diff::LinkedImageReport*, const QString& problem = {});
    void set_current(bool);
    bool copy_if_focused();

  private:
    void status();
    void copy_row();
    QLabel* status_;
    QTableWidget* rows_;
    QString problem_;
    std::string target_, base_;
    std::size_t total_ = 0, shown_ = 0, native_rows_ = 0;
    bool has_context_ = false, current_ = false, pending_ = true;
};
} // namespace diffzilla::gui
