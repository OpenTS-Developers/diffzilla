#pragma once
#include "diff_ordinary_repair.hpp"
#include "diff_weak_removal.hpp"
#include <QDialog>
#include <QPointer>
#include <map>
class QCheckBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QTabWidget;
class QTableView;
class QTimer;
namespace diffzilla::gui
{
class LatestTaskRunner;
class WeakDecisionModel;
class OrdinaryRepairDialog;
class WeakRemovalEffectModel;
class WeakRemovalProofModel;
struct WeakDecisionCapture;
class WeakRemovalDialog final : public QDialog
{
    Q_OBJECT
  public:
    WeakRemovalDialog(ProjectReadView, std::shared_ptr<const PeImage>, StableId unit, QWidget* parent = nullptr);
    ~WeakRemovalDialog() override;
    std::optional<diff::WeakRemoval> review() const { return review_; }
    std::optional<diff::OrdinaryRepair> ordinary_review() const { return ordinary_review_; }
    void invalidate(const QString&);

  private:
    void capture();
    void filter_records();
    void selection_changed();
    void clear_review();
    void prepare();
    void review_ordinary();
    void record_details(QTableView*, WeakDecisionModel*);
    void effect_details();
    std::optional<diff::WeakRemovalRequest> request() const;
    ProjectReadView revision_;
    std::shared_ptr<const PeImage> image_;
    StableId unit_;
    std::shared_ptr<const WeakDecisionCapture> records_;
    std::unique_ptr<LatestTaskRunner> runner_;
    std::optional<diff::WeakRemoval> review_;
    std::optional<diff::OrdinaryRepair> ordinary_review_;
    QPointer<OrdinaryRepairDialog> ordinary_dialog_;
    std::shared_ptr<const std::map<StableId, std::string>> canonical_names_;
    std::uint64_t serial_ = 0;
    bool stale_ = false, filtering_ = true, filling_ = false;
    QTimer* debounce_ = nullptr;
    QLineEdit* filter_ = nullptr;
    QLabel* status_ = nullptr;
    QCheckBox* cascade_ = nullptr;
    QTableView *records_table_ = nullptr, *effects_table_ = nullptr, *removed_table_ = nullptr,
               *proofs_table_ = nullptr;
    WeakDecisionModel *records_model_ = nullptr, *removed_model_ = nullptr;
    WeakRemovalEffectModel* effects_model_ = nullptr;
    WeakRemovalProofModel* proofs_model_ = nullptr;
    QPlainTextEdit *details_ = nullptr, *summary_ = nullptr;
    QTabWidget* tabs_ = nullptr;
    QPushButton *prepare_ = nullptr, *apply_ = nullptr, *ordinary_ = nullptr;
};
} // namespace diffzilla::gui
