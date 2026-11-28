#pragma once
#include "diffzilla/diff_linked.hpp"
#include "diff_link_project.hpp"
#include "diff_unit_types.hpp"
#include "diff_unit_type_snapshot.hpp"
namespace diffzilla::diff
{
struct LinkedFileSymbolMaskOptions {
    DiffConfiguration configuration;
    std::optional<LinkedProjectSource> source;
    std::optional<UnitTypeServers> type_servers;
    std::optional<UnitTypeSnapshot> type_snapshot;
    ProjectCaptureLimits original_limits = ProjectCaptureLimits::batch();
};
struct LinkedFileSymbolMasksData;
class LinkedFileSymbolMasks
{
  public:
    LinkedFileSymbolMasks(const LinkedFileSymbolMasks&) = default;
    LinkedFileSymbolMasks& operator=(const LinkedFileSymbolMasks&) = default;
    const LinkedSymbolMasks& locations(const ProjectReadView&) const;
    const std::string& provenance_json() const noexcept;
    std::size_t retained_bytes() const noexcept;

  private:
    explicit LinkedFileSymbolMasks(std::shared_ptr<const LinkedFileSymbolMasksData> data) : data_(std::move(data)) {}
    std::shared_ptr<const LinkedFileSymbolMasksData> data_;
    friend LinkedFileSymbolMasks capture_linked_file_symbol_masks(const ProjectReadView&, const PeImage&,
                                                                  const PeImage&, LinkedFileSymbolMaskOptions,
                                                                  const NativeTaskControl*);
};
// Whole-file anchors require one physical geometry per side. Unit-qualified
// symbols select that emission context. No current-row or explicit local base
// choice becomes a project-wide identity; missing relevant inputs stay unknown.
LinkedFileSymbolMasks capture_linked_file_symbol_masks(const ProjectReadView&, const PeImage&, const PeImage&,
                                                       LinkedFileSymbolMaskOptions, const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
