#pragma once
#include <cstdint>
#include "diffzilla/diff_linked.hpp"
#include "diffzilla/diff_pe_imports.hpp"
#include "diffzilla/diff_pe_resources.hpp"
#include "diffzilla/diff_resource_inputs.hpp"
#include "diff_link_project.hpp"
namespace diffzilla::diff
{
struct LinkedWorkbenchPaths {
    std::filesystem::path image, map, inputs, resource_inputs{};
    // Optional variant link that wrote the MAP, and the PE rules under which it
    // must equal image. Not a saved default.
    std::filesystem::path variant{};
    DiffMaskRules variant_rules{};
    bool operator==(const LinkedWorkbenchPaths&) const = default;
};
// Join relative defaults against project/rebuilt_root without IO or collapsing
// parent components. Input workers resolve links before a following parent.
LinkedWorkbenchPaths configured_linked_paths(const ProjectReadView&);
// Worker-only metadata IO; proves stored relative selections round-trip.
DiffLinkedSettings linked_path_defaults(const ProjectReadView&, const LinkedWorkbenchPaths&,
                                        const NativeTaskControl* = nullptr);
struct LinkedWorkbenchLimits {
    LinkedLimits image;
    std::size_t retained_bytes = SIZE_MAX; // Grows with the project; a caller may set less.
    PeImportLimits imports;
    PeImportCompareLimits import_order;
    PeResourceLimits resources;
    PeResourceCompareLimits resource_comparison;
    ResourceFileLimits resource_files;
    ResourceInputCompareLimits resource_input_comparison;
};
enum class LinkedOptionalPolicy { RequireValid, PreserveRaw };
enum class LinkedArtifactState { NotSelected, Captured, Refused, Blocked };
std::string_view linked_artifact_state_name(LinkedArtifactState) noexcept;
struct LinkedArtifactCapture {
    LinkedArtifactState state = LinkedArtifactState::NotSelected;
    bool limited = false;
    std::string problem;
    bool operator==(const LinkedArtifactCapture&) const = default;
};
struct LinkedResourcePreview {
    std::string image_sha256;
    std::size_t data_index = 0;
    std::uint32_t rva = 0, declared_size = 0;
    // Unknown backing is absent, never synthesized as zero.
    std::vector<std::optional<std::byte>> bytes;
    bool truncated = false;
};
struct LinkedWorkbenchData;
// One owned build capture. Mapping edits and view options need no output IO.
// Readable immutable handles remain valid after their callers are replaced.
class LinkedWorkbenchSource
{
  public:
    LinkedWorkbenchSource(const LinkedWorkbenchSource&) = default;
    LinkedWorkbenchSource& operator=(const LinkedWorkbenchSource&) = default;
    const PeImage& original() const noexcept;
    const PeImage& image() const noexcept;
    const LinkedWorkbenchPaths& paths() const noexcept;
    const LinkMapEvidence* map() const noexcept;
    const PeImportEvidence& imports() const noexcept;
    const PeResourceEvidence& resources() const noexcept;
    const ResourceInputEvidence& resource_inputs() const noexcept;
    // Reads a bounded prefix from held images, with no artifact IO or image copy.
    LinkedResourcePreview read_resource_preview(DiffMaskSide, std::size_t data_index, std::size_t maximum_bytes = 4096,
                                                const NativeTaskControl* = nullptr) const;
    const LinkedArtifactCapture& map_capture() const noexcept;
    const LinkedArtifactCapture& inputs_capture() const noexcept;
    const LinkedProjectSource* project_source() const noexcept;
    const LinkObjectEvidence* objects() const noexcept;
    const std::string& manifest_sha256() const noexcept;
    // Reads actual linked bytes from this retained owner, with no output IO or
    // implied project ownership. An enriched prototype must match the raw hash.
    LinkedSymbolCapture read_symbol(std::size_t input, std::size_t symbol, const Object* prototype = nullptr,
                                    const NativeTaskControl* = nullptr) const;
    std::size_t retained_bytes() const noexcept;
    // Additional held sources beyond the two PE values charged by the raw engine.
    std::size_t comparison_overhead() const noexcept;

  private:
    explicit LinkedWorkbenchSource(std::shared_ptr<const LinkedWorkbenchData> data) : data_(std::move(data)) {}
    std::shared_ptr<const LinkedWorkbenchData> data_;
    friend LinkedWorkbenchSource capture_linked_workbench(const PeImage&, const LinkedWorkbenchPaths&,
                                                          LinkedWorkbenchLimits, const NativeTaskControl*, bool,
                                                          LinkedOptionalPolicy);
};
// Copies original bytes and all path arguments before callbacks; optional MAP
// and explicit manifests use their existing strict readers. PreserveRaw retains
// bounded optional refusals, not cancellation, bad_alloc or callback failures.
// Invalid source arguments and mandatory image failures remain fatal. No project flatten,
// external tool, build, archive search, watcher or source-file write occurs.
LinkedWorkbenchSource capture_linked_workbench(const PeImage&, const LinkedWorkbenchPaths&, LinkedWorkbenchLimits = {},
                                               const NativeTaskControl* = nullptr, bool bind_units = true,
                                               LinkedOptionalPolicy = LinkedOptionalPolicy::RequireValid);
} // namespace diffzilla::diff
