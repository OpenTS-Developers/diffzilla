#pragma once
#include "diffzilla/diff_archive.hpp"
#include "latest_task_runner.hpp"
#include <QDialog>
#include <memory>
class QCheckBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableView;
class QTimer;
namespace diffzilla::gui
{
QString archive_member_label(std::string_view);
class ArchiveMemberModel;
class ArchiveMemberDialog final : public QDialog
{
    Q_OBJECT
  public:
    // symbol, when known, chooses among members whose names match the typed selector.
    ArchiveMemberDialog(diff::Archive, QString initial = {}, QWidget* parent = nullptr, std::string symbol = {});
    ~ArchiveMemberDialog() override;
    std::optional<std::size_t> selected() const noexcept { return selected_; }
    void reject() override;

  private:
    void schedule(bool reset = true);
    void read_page();
    void choose();
    void selection_changed();
    void controls();
    diff::Archive archive_;
    std::string symbol_;
    std::unique_ptr<LatestTaskRunner> runner_;
    ArchiveMemberModel* model_;
    QTableView* table_;
    QLineEdit *filter_, *selector_;
    QCheckBox* others_;
    QLabel *summary_, *message_;
    QPushButton *open_, *previous_, *next_;
    QTimer* delay_;
    std::size_t offset_ = 0, total_ = 0;
    std::uint64_t request_ = 0;
    bool filtering_ = false, choosing_ = false, assigning_ = false;
    std::optional<std::size_t> selected_;
};
} // namespace diffzilla::gui
