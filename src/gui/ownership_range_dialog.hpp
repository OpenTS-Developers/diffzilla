#pragma once
#include "project_context.hpp"
#include "image_review_scope.hpp"
#include <QDialog>
#include <QPointer>
#include <memory>
class QCheckBox;
class QLineEdit;
class QLabel;
class QPlainTextEdit;
class QPushButton;
class QTabWidget;
namespace diffzilla::gui
{
class OwnershipRangeDialog final : public QDialog
{
    Q_OBJECT
  public:
    OwnershipRangeDialog(std::shared_ptr<ProjectContext>, ProjectSymbol, StableId module, ImageReviewScope*,
                         std::function<void(Rva)> navigate, QWidget* parent = nullptr);
    ~OwnershipRangeDialog() override;

  private:
    struct State;
    bool current() const;
    void changed();
    void prepare();
    void actions();
    std::shared_ptr<ProjectContext> context_;
    Session& session_;
    ProjectSymbol symbol_;
    StableId module_;
    QPointer<ImageReviewScope> scope_;
    std::unique_ptr<State> state_;
    QLineEdit *begin_, *end_;
    QLabel* status_;
    QLabel* caution_;
    QPlainTextEdit* detail_;
    QPlainTextEdit* technical_;
    QTabWidget* tabs_;
    QPushButton *review_, *apply_, *show_;
    QCheckBox *acknowledge_, *rebases_;
};
} // namespace diffzilla::gui
