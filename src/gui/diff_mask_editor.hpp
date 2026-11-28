#pragma once

#include "diffzilla/diff_settings.hpp"
#include "diffzilla/project_read.hpp"
#include <QDialog>
#include <optional>

class QCheckBox;
class QComboBox;
class QFormLayout;
class QLabel;
class QLineEdit;
class QTableView;

namespace diffzilla::gui
{
// Edits one captured decision. Acceptance prepares a sealed configuration;
// adoption remains the caller's generation-checked Session operation.
class DiffMaskEditor final : public QDialog
{
  public:
    DiffMaskEditor(DiffConfiguration configuration, DiffMask initial, QWidget* parent = nullptr, ProjectReadView revision = {});
    const std::optional<DiffConfiguration>& configuration() const noexcept { return result_; }

  protected:
    void accept() override;

  private:
    void range_changed();
    void update_range();
    DiffConfiguration original_;
    DiffMask initial_;
    std::optional<DiffConfiguration> result_;
    QLineEdit *unit_, *symbol_, *offset_, *size_, *note_, *patch_;
    QComboBox *location_, *side_, *kind_;
    QCheckBox* confirmed_;
    QFormLayout* form_;
    QLabel *range_, *error_;
};
// Selects exactly one existing decision; mutation remains outside the modal loop.
class DiffMaskPicker final : public QDialog
{
  public:
    explicit DiffMaskPicker(DiffConfiguration, QWidget* parent = nullptr, ProjectReadView revision = {});
    const StableId& selected() const noexcept { return selected_; }
    bool removal() const noexcept { return removal_; }

  private:
    void choose(bool remove);
    QTableView* table_;
    StableId selected_;
    bool removal_ = false;
};
} // namespace diffzilla::gui
