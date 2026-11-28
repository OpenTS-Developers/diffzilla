#pragma once
#include "diff_image_run.hpp"
namespace diffzilla::diff
{
// Private coroutine producer. The public factory rejects observer callbacks;
// the synchronous report wrapper owns and invokes them outside the producer.
struct ImageAnalysisProducer {
    static ImageAnalysisRun run(ProjectReadView, PeImage, ImageModeOptions, NativeTaskControl, bool input_updates,
                                std::size_t definitions_per_step);
};
} // namespace diffzilla::diff
