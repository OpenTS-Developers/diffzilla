#pragma once
#include "diff_weak_declaration_repair.hpp"
#include <QDialog>
class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QTableView;
class QTimer;
namespace diffzilla::gui
{
class LatestTaskRunner;
class WeakContextView;
class DeclarationRecordModel;
class DeclarationChoiceModel;
class DeclarationProofModel;
class DeclarationFieldModel;
struct DeclarationBrowser;
class WeakDeclarationDialog final : public QDialog
{
    Q_OBJECT
  public:
    WeakDeclarationDialog(ProjectReadView, std::shared_ptr<const PeImage>, diff::Object, StableId unit,
                          StableId declaration = {}, std::optional<std::uint32_t> raw_primary = {},
                          QWidget* parent = nullptr);
    ~WeakDeclarationDialog() override;
    std::optional<diff::WeakDeclarationRepair> review() const { return review_; }
    void invalidate(const QString&);

  protected:
    void done(int) override;

  private:
    void capture();
    void filter_records();
    void selected();
    void choose_fallback();
    void clear_review();
    void prepare();
    void field_details();
    std::optional<diff::WeakDeclarationRepairRequest> request() const;
    ProjectReadView revision_;
    std::shared_ptr<const PeImage> image_;
    diff::Object object_;
    StableId unit_, preferred_declaration_;
    std::optional<std::uint32_t> selected_raw_;
    std::shared_ptr<const DeclarationBrowser> browser_;
    std::unique_ptr<LatestTaskRunner> runner_;
    std::optional<diff::WeakDeclarationRepair> review_;
    std::uint64_t serial_ = 0;
    bool stale_ = false, closed_ = false, filling_ = false, filtering_ = true;
    QLabel* status_ = nullptr;
    QLineEdit* filter_ = nullptr;
    QComboBox *declaration_ = nullptr, *fallback_ = nullptr;
    QTableView *records_ = nullptr, *proofs_ = nullptr, *fields_ = nullptr;
    DeclarationRecordModel* record_model_ = nullptr;
    DeclarationChoiceModel* choice_model_ = nullptr;
    DeclarationProofModel* proof_model_ = nullptr;
    DeclarationFieldModel* field_model_ = nullptr;
    WeakContextView* effects_ = nullptr;
    QPlainTextEdit *summary_ = nullptr, *field_details_ = nullptr, *technical_ = nullptr;
    QPushButton *prepare_ = nullptr, *apply_ = nullptr;
    QTimer* debounce_ = nullptr;
};
} // namespace diffzilla::gui
