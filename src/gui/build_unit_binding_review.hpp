#pragma once
#include "build_compile_picker.hpp"
#include "unit_command_binding.hpp"
class QWidget;
namespace diffzilla::gui
{
// Worker-side capture of paths for the surrounding command review. No approval.
std::optional<build::UnitCommandBinding> capture_unit_command_binding(const build::CommandProposal&, CompilePickerUnit,
                                                                      QWidget*);
} // namespace diffzilla::gui
