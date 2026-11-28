#pragma once
#include "diff_image_run.hpp"
namespace diffzilla::diff
{
// Both contexts must come from actual captured runs. This verifies mapping
// dependencies and binds owned rows/details to a new partial manifest. The
// caller must still fence input epoch, source selection and delivery request.
std::optional<ImageInputUpdate> replay_image_input(const ImageInputUpdate&, const ImageAnalysisContext& original,
                                                   const ImageAnalysisContext& current, const ImageRevisionChanges&,
                                                   std::size_t completed_inputs, const NativeTaskControl* = nullptr);
// Complete native reports carry a sealed canonical proof set. All global
// observations and input dependencies must survive the mapping change. No
// report rows are reparsed or recomputed; input/request delivery fences remain
// the caller's responsibility. Unsupported changes return no report.
std::optional<ImageModeReport> replay_image_report(const ImageModeReport&, const ImageAnalysisContext& current,
                                                   const ImageRevisionChanges&, const NativeTaskControl* = nullptr);
} // namespace diffzilla::diff
