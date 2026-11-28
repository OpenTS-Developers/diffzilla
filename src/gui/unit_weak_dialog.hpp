#pragma once
#include "diffzilla/diff_weak_declarations.hpp"
#include "diffzilla/project_read.hpp"
#include <QDialog>
#include <functional>
class QLabel;
class QLineEdit;
class QCheckBox;
class QTableWidget;
class QPlainTextEdit;
class QPushButton;
namespace diffzilla::diff
{
class Package;
}
namespace diffzilla::gui
{
class LatestTaskRunner;
struct UnitWeakInputs {
    ProjectReadView revision;
    std::shared_ptr<const PeImage> image;
    std::optional<diff::Object> target;
    std::shared_ptr<const diff::Package> package;
    std::shared_ptr<const diff::Object> base;
    StableId unit;
    std::vector<std::pair<std::uint32_t, StableId>> canonical_ids;
    diff::WeakContractPolicy policy;
    QString source, problem;
    bool allow_authoring = false;
};
class UnitWeakDialog final : public QDialog
{
  public:
    explicit UnitWeakDialog(std::function<void()> refresh, QWidget* parent = nullptr);
    ~UnitWeakDialog() override;
    void loading();
    void set_inputs(UnitWeakInputs);
    void invalidate(const QString&);
    void set_authoring(std::function<void(StableId, std::optional<std::uint32_t>)>);

  private:
    struct Capture;
    void prepare(bool recapture = true);
    void fill();
    void details();
    void update_authoring();
    void review_selected();
    UnitWeakInputs inputs_;
    std::shared_ptr<const Capture> capture_;
    std::unique_ptr<LatestTaskRunner> runner_;
    std::uint64_t serial_ = 0;
    bool valid_inputs_ = false;
    QLabel* status_ = nullptr;
    QLineEdit* filter_ = nullptr;
    QCheckBox *equal_ = nullptr, *storage_ = nullptr, *externs_ = nullptr;
    QTableWidget* table_ = nullptr;
    QPlainTextEdit* details_ = nullptr;
    std::vector<diff::WeakDeclarationRow> rows_;
    std::function<void(StableId, std::optional<std::uint32_t>)> author_;
    QPushButton* author_button_ = nullptr;
};
} // namespace diffzilla::gui
