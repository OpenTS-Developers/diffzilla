#pragma once
#include "diff_weak_repair.hpp"
#include <QDialog>
class QComboBox;
class QLineEdit;
class QPushButton;
class QPlainTextEdit;
class QTableView;
class QTabWidget;
namespace diffzilla::gui
{
class LatestTaskRunner;
class WeakContextView;
struct WeakSourceChoice {
    StableId reference, fallback;
    QString label;
};
struct WeakBaseChoice {
    std::uint32_t offset = 0;
    QString label;
};
class WeakRepairDialog final : public QDialog
{
  public:
    WeakRepairDialog(ProjectReadView, std::shared_ptr<const PeImage>, diff::Object, std::size_t, StableId selector,
                     StableId unit, bool copied, std::vector<WeakSourceChoice>, std::vector<WeakBaseChoice>,
                     QWidget* parent);
    ~WeakRepairDialog() override;
    std::optional<diff::WeakRepair> review() const { return review_; }
    void invalidate(const QString& reason);

  private:
    void changed();
    void prepare();
    ProjectReadView revision_;
    std::shared_ptr<const PeImage> image_;
    diff::Object object_;
    std::size_t symbol_;
    StableId selector_, unit_;
    std::vector<WeakSourceChoice> sources_;
    std::vector<WeakBaseChoice> bases_;
    std::unique_ptr<LatestTaskRunner> runner_;
    std::optional<diff::WeakRepair> review_;
    std::uint64_t serial_ = 0;
    bool stale_ = false;
    QComboBox *source_ = nullptr, *base_ = nullptr, *scope_ = nullptr;
    QLineEdit* fallback_ = nullptr;
    QPushButton *prepare_ = nullptr, *apply_ = nullptr;
    QPlainTextEdit* details_ = nullptr;
    QTabWidget* tabs_ = nullptr;
    WeakContextView* effects_view_ = nullptr;
};
} // namespace diffzilla::gui
