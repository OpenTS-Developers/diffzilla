#pragma once
#include "build_settings.hpp"
#include <QDialog>
#include <array>
#include <optional>
class QCheckBox;
class QLineEdit;
class QPlainTextEdit;
class QLabel;
namespace diffzilla::gui
{
class BuildProjectEditor final : public QDialog
{
  public:
    // Paths are edited on the Settings page.
    BuildProjectEditor(DiffConfiguration, std::optional<build::SharedBuildUnit>, QString project_root, QWidget*);
    std::optional<DiffConfiguration> result;

  private:
    void prepare();
    struct Form {
        QCheckBox* enabled;
        QLineEdit *program, *directory;
        QPlainTextEdit* arguments;
        QLabel *program_problem, *directory_problem;
    };
    std::array<Form, 2> forms_;
    DiffConfiguration original_;
    QLabel* problem_;
};
} // namespace diffzilla::gui
