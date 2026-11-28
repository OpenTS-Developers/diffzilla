#pragma once
#include "compile_record_match.hpp"
class QWidget;
namespace diffzilla::gui
{
struct CompilePickerUnit {
    DiffConfiguration configuration;
    build::SharedBuildUnit unit;
};
struct CompilePickerResult {
    build::CompileRecord record;
    std::string database_sha256;
    std::optional<build::ResolvedBuildUnit> unit;
    build::CompileMatchKind match = build::CompileMatchKind::Unrelated;
};
// Explicit import: worker IO and path matching followed by a modal data picker.
// No approval, execution, environment capture or persisted unit binding.
std::optional<CompilePickerResult> choose_compile_record(std::filesystem::path database,
                                                         std::filesystem::path project_root,
                                                         std::optional<CompilePickerUnit>, QWidget*);
} // namespace diffzilla::gui
