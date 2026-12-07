#pragma once
#include <cstdint>
#include "diffzilla/diff_link_symbol.hpp"
#include "diff_project.hpp"
namespace diffzilla::diff
{
struct LinkedProjectSourceData;
class LinkedProjectSource
{
  public:
    LinkedProjectSource(const LinkedProjectSource&) = default;
    LinkedProjectSource& operator=(const LinkedProjectSource&) = default;
    const PeImage& image() const noexcept;
    const LinkObjectEvidence& evidence() const noexcept;
    std::optional<std::size_t> input(std::string_view unit) const;
    std::size_t unbound_inputs() const noexcept;
    std::size_t retained_bytes() const noexcept;
    LinkedSymbolCapture read_symbol(std::size_t input, std::size_t symbol, const Object* type_prototype = nullptr,
                                    const NativeTaskControl* = nullptr, std::uint32_t lead = 0) const;

  private:
    explicit LinkedProjectSource(std::shared_ptr<const LinkedProjectSourceData> data) : data_(std::move(data)) {}
    std::shared_ptr<const LinkedProjectSourceData> data_;
    friend LinkedProjectSource capture_linked_project_source(const LinkObjectEvidence&, const PeImage&, std::size_t,
                                                             const NativeTaskControl*);
};
// No filesystem IO. Seals all caller-owned placement metadata before callbacks.
// Missing bindings remain absent; duplicate exact unit bindings are refused.
LinkedProjectSource capture_linked_project_source(const LinkObjectEvidence&, const PeImage&,
                                                  std::size_t retained_limit = SIZE_MAX,
                                                  const NativeTaskControl* = nullptr);
struct LinkedMaskContextData;
// Immutable anchors captured from this unit's accepted project pairing policy.
// Context capture never grants ownership, infers an extent, or changes a pair.
class LinkedMaskContext
{
  public:
    LinkedMaskContext(const LinkedMaskContext&) = default;
    LinkedMaskContext& operator=(const LinkedMaskContext&) = default;
    std::size_t retained_bytes() const noexcept;

  private:
    explicit LinkedMaskContext(std::shared_ptr<const LinkedMaskContextData> data) : data_(std::move(data)) {}
    std::shared_ptr<const LinkedMaskContextData> data_;
    friend struct LinkedMaskContextAccess;
    friend LinkedMaskContext capture_linked_mask_context(const ProjectReadView&, const PeImage&,
                                                         const LinkedProjectSource&, std::optional<std::size_t>,
                                                         std::string_view, const DiffConfiguration&, const Object*,
                                                         ProjectCaptureLimits, const NativeTaskControl*);
    friend ProjectMaskBinding bind_linked_project_masks(CompareOptions&, const DiffConfiguration&, const PeImage&,
                                                        const PeImage&, const SymbolInput*, const SymbolInput*,
                                                        std::optional<std::uint32_t>, std::optional<std::uint32_t>,
                                                        std::string_view, std::optional<bool>, const NativeTaskControl*,
                                                        const LinkedMaskContext*, const ProjectReadView*);
};
// A missing input still admits global original anchors; rebuilt findings remain
// unavailable. Only independently known extents constrain an anchor's size.
LinkedMaskContext capture_linked_mask_context(const ProjectReadView&, const PeImage& original,
                                              const LinkedProjectSource&, std::optional<std::size_t> input,
                                              std::string_view unit, const DiffConfiguration& masks,
                                              const Object* type_prototype = nullptr,
                                              ProjectCaptureLimits = ProjectCaptureLimits::batch(),
                                              const NativeTaskControl* = nullptr);
// Coordinates belong to the actual two PE images. The optional base location
// comes from read_linked_symbol, never an object offset or a target-side size.
ProjectMaskBinding bind_linked_project_masks(CompareOptions&, const DiffConfiguration&, const PeImage& original,
                                             const PeImage& linked, const SymbolInput* target, const SymbolInput* base,
                                             std::optional<std::uint32_t> base_rva,
                                             std::optional<std::uint32_t> base_file, std::string_view unit,
                                             std::optional<bool> enabled = {}, const NativeTaskControl* = nullptr,
                                             const LinkedMaskContext* = nullptr, const ProjectReadView* = nullptr);
} // namespace diffzilla::diff
