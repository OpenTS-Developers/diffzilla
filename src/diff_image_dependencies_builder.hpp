#pragma once
#include "diff_image_dependencies.hpp"
#include "diff_image_capture.hpp"
#include <span>
#include "diff_decision_index.hpp"
#include <map>
#include <vector>
namespace diffzilla::diff
{
struct ImageAnalysisContext;
struct ImageModeReport;
struct ImageDependencyBuilder {
    // Only the native producer calls this after pairing/normalization. The
    // paired count must equal the retained capture count or proof is unavailable.
    // An input with no unit gives the key its own saved pairs and masks are kept under.
    static ImageInputDependencies capture(const ProjectReadView&, const PeImage&, const Object&,
                                          const ImageDetailCollection&, std::size_t paired, std::size_t rows,
                                          std::size_t input_index, std::string_view unit, std::size_t limit,
                                          const NativeTaskControl* = nullptr, std::string_view object_key = {},
                                          const ImageDecisionIndex* = nullptr);
    // Exactly one paired row at local index zero, tied to one raw COFF symbol.
    // Proves normalization dependencies only; not a completed-input/report proof.
    // The image, object and details are borrowed for the call, not copied: keep them unchanged until it returns.
    static ImageInputDependencies capture_definition(const ProjectReadView&, const PeImage&, const Object&,
                                                     std::size_t definition_index, const ImageDetailCollection&,
                                                     std::string_view unit, std::size_t limit,
                                                     const NativeTaskControl* = nullptr, const ImageDecisionIndex* = nullptr,
                                                     std::string_view object_key = {});
    // Canonical input order, exactly one producer-captured proof per input.
    static ImageReportDependencies complete(const ProjectReadView&, const ImageModeReport&, const ImageAnalysisContext&,
                                            std::span<const ImageInputDependencies>, std::size_t limit,
                                            const NativeTaskControl* = nullptr);

  private:
    static ImageInputDependencies capture_impl(const ProjectReadView&, const PeImage&, const Object&,
                                               const ImageDetailCollection&, std::size_t paired, std::size_t rows,
                                               std::size_t input_index, std::optional<std::size_t> definition_index,
                                               std::string_view unit, std::size_t limit, const NativeTaskControl*,
                                               std::string_view object_key, const ImageDecisionIndex*);
};
} // namespace diffzilla::diff
