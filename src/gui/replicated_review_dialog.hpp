#pragma once
#include "session.hpp"
#include <QDialog>
#include <memory>
#include <optional>
#include <string>
#include <vector>
class QCheckBox;
class QLabel;
class QPlainTextEdit;
class QPushButton;
class QTableWidget;
namespace diffzilla::diff
{
struct ReplicatedGroupRow;
class ReplicatedReadoption;
}
namespace diffzilla::gui
{
class LatestTaskRunner;
class SetupBanner;
// Reviews the mapping's recorded replicated groups one at a time: adopting a group's policy, or withdrawing it, is
// one mapping edit through Session, so Undo, Redo and Save work as for any other edit. Non-modal, so they stay
// reachable while it is open.
class ReplicatedReviewDialog final : public QDialog
{
  public:
    ReplicatedReviewDialog(Session&, StableId group, QWidget* parent);
    ~ReplicatedReviewDialog() override;
    // Selects this group, by ID or linkage name, once the list is read.
    void select_group(const StableId& group);

  private:
    struct Groups;
    struct Reviewed;
    void reload();
    void review();
    void actions();
    void adopt();
    void withdraw();
    void refresh();
    void readopt();
    void confirm_readoption(std::shared_ptr<const diff::ReplicatedReadoption> plan);
    Session& session_;
    StableId wanted_;
    std::unique_ptr<LatestTaskRunner> runner_, readopt_runner_;
    ImageContextCapture context_;
    std::shared_ptr<const Groups> groups_;
    std::shared_ptr<const Reviewed> reviewed_;
    std::uint64_t serial_ = 0;
    bool reading_ = false, editing_ = false;
    QTableWidget* table_ = nullptr;
    SetupBanner* banner_ = nullptr;
    QLabel *state_ = nullptr, *acknowledge_ = nullptr;
    QPlainTextEdit* details_ = nullptr;
    QCheckBox *address_ = nullptr, *scope_ = nullptr, *initialization_ = nullptr, *destruction_ = nullptr;
    QPushButton *adopt_ = nullptr, *withdraw_ = nullptr, *refresh_ = nullptr, *readopt_ = nullptr;
    std::uint64_t readopt_serial_ = 0;
    bool planning_ = false;
};
} // namespace diffzilla::gui
