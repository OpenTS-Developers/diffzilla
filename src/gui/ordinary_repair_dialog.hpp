#pragma once
#include "diff_ordinary_repair.hpp"
#include <QDialog>
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QTableView;
class QTabWidget;
class QTimer;
namespace diffzilla::gui
{
class LatestTaskRunner;
class OrdinaryScopeModel;
class OrdinaryProofModel;
class WeakContextView;
class OrdinaryRepairDialog final : public QDialog
{
    Q_OBJECT
  public:
    OrdinaryRepairDialog(ProjectReadView, std::shared_ptr<const PeImage>, diff::OrdinaryRepairRequest,
                         QWidget* parent = nullptr);
    ~OrdinaryRepairDialog() override;
    std::optional<diff::OrdinaryRepair> review() const { return review_; }
    void invalidate(const QString&);

  protected:
    void done(int) override;

  private:
    void capture();
    void filter_scopes();
    void selected();
    void clear_review();
    void prepare();
    std::optional<diff::OrdinaryRepairRequest> request() const;
    ProjectReadView revision_;
    std::shared_ptr<const PeImage> image_;
    diff::OrdinaryRepairRequest preferred_;
    std::shared_ptr<const diff::OrdinaryScopeChoices> choices_;
    std::unique_ptr<LatestTaskRunner> runner_;
    std::optional<diff::OrdinaryRepair> review_;
    std::uint64_t serial_ = 0;
    bool stale_ = false, filtering_ = true, filling_ = false, closed_ = false;
    QTimer* debounce_ = nullptr;
    QLabel* status_ = nullptr;
    QLineEdit* filter_ = nullptr;
    QTableView *scopes_ = nullptr, *proofs_ = nullptr;
    OrdinaryScopeModel* scopes_model_ = nullptr;
    OrdinaryProofModel* proofs_model_ = nullptr;
    WeakContextView* effects_ = nullptr;
    QPlainTextEdit *summary_ = nullptr, *proof_details_ = nullptr;
    QTabWidget* tabs_ = nullptr;
    QPushButton *prepare_ = nullptr, *apply_ = nullptr;
};
} // namespace diffzilla::gui
