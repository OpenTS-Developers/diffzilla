#pragma once
#include "project_context.hpp"
#include "diff_project.hpp"
#include "latest_task_runner.hpp"
#include <QMainWindow>
#include <functional>
#include <memory>
class QLabel;
class QPlainTextEdit;
class QPushButton;
namespace diffzilla::gui
{
class FunctionDiffView;
struct OriginalPairFrame;
// Two definitions of the original image side by side, such as repeated inline
// code or two template instantiations, or address ranges without a symbol. Frozen to the mapping revision it was
// opened on; nothing is rebuilt, masked or edited here.
class OriginalPairWindow final : public QMainWindow
{
    Q_OBJECT
  public:
    OriginalPairWindow(std::shared_ptr<ProjectContext>, ImageContextCapture, diff::OriginalSelection target,
                       diff::OriginalSelection base, std::function<void(Rva)>, QWidget* parent = nullptr);
    ~OriginalPairWindow() override;

  private:
    void render();
    void update_status();
    void show_side(bool base);
    void explain();
    void difference(bool forward);
    void copy_unified_diff();
    bool current() const;
    std::shared_ptr<ProjectContext> context_;
    Session& session_;
    ImageContextCapture source_;
    diff::OriginalSelection target_, base_;
    std::function<void(Rva)> navigate_;
    std::unique_ptr<LatestTaskRunner> runner_;
    std::shared_ptr<const OriginalPairFrame> frame_;
    QLabel *status_, *score_;
    QPushButton *show_target_, *show_base_, *copy_;
    FunctionDiffView* view_;
    QPlainTextEdit* explain_;
    std::uint64_t request_ = 0, displayed_ = 0;
    bool closing_ = false;
};
} // namespace diffzilla::gui
