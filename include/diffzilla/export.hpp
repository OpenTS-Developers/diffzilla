#pragma once

#include "diffzilla/project.hpp"

namespace diffzilla {

enum class ExportStatus { Exported, Blocked, Empty };

struct ExportUnit {
    StableId module_id;
    std::string name;
    std::string object_path;
    std::string sha256;
    std::string rebuilt_path;
    std::string rebuilt_sha256;
    ExportStatus status = ExportStatus::Exported;
    std::size_t errors = 0;
    std::size_t warnings = 0;
    std::vector<Diagnostic> diagnostics;
    StableId unit_id;
    std::string translation_unit, source_view;
};

struct ExportSummary {
    std::string export_id;
    std::vector<ExportUnit> units;
    std::size_t exported = 0;
    std::size_t blocked = 0;
    std::size_t empty = 0;
    // What the package leaves out or can't carry, such as a replicated policy that is not applied.
    std::vector<std::string> notes;
};

using ExportAdmission = std::function<void(const ExportSummary&, const std::filesystem::path&)>;
// Admission observes private staging before publication; throwing leaves no package.
ExportSummary export_module(const ProjectSnapshot& snapshot, const PeImage& image, std::string_view module_id,
                            const std::filesystem::path& directory,
                            const std::optional<std::filesystem::path>& rebuilt_object = std::nullopt,
                            const NativeTaskControl* control = nullptr, const ExportOptions& options = {}, const ExportAdmission& admission = {});

/// <summary>
/// Publishes every module of the snapshot into one package and returns what each
/// one produced. A module whose own gate fails is recorded with its diagnostics
/// and no object; the remaining modules still export.
/// </summary>
ExportSummary export_project(const ProjectSnapshot& snapshot, const PeImage& image,
                             const std::filesystem::path& directory,
                             const std::optional<std::filesystem::path>& rebuilt_root = std::nullopt,
                             const NativeTaskControl* control = nullptr, const ExportOptions& options = {}, const ExportAdmission& admission = {});

} // namespace diffzilla
