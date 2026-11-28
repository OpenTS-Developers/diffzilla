#pragma once
#include "diff_image_mode.hpp"
#include "diffzilla/task.hpp"
#include <coroutine>
#include <exception>
#include <memory>
#include <map>
#include <optional>
#include <set>
namespace diffzilla::diff
{
struct ImageAnalysisContext {
    std::string capture_sha256, build_sha256, settings_sha256;
    ImageInputSnapshot inputs;
    std::shared_ptr<const std::vector<DiffSettingsProblem>> settings_problems;
    using CompetitionGroups = std::map<std::string, std::string, std::less<>>;
    std::shared_ptr<const CompetitionGroups> competitions;
    using CompetitionInputs = std::map<std::pair<std::string, std::string>, std::set<std::string>, std::less<>>;
    std::shared_ptr<const CompetitionInputs> competition_inputs;
    std::size_t input_count = 0, rejected_inputs = 0;
    bool locate = false, inputs_reused = false;
};
enum class ImageAnalysisBoundary { Input, Captured, Definitions };
struct ImageAnalysisStep {
    std::size_t input_index = 0, input_count = 0, completed_inputs = 0;
    // Missing when presentation was disabled or its budget was exhausted.
    std::optional<ImageInputUpdate> input;
    ImageAnalysisBoundary boundary = ImageAnalysisBoundary::Input;
    std::size_t definitions_completed = 0;
    std::shared_ptr<const ImageAnalysisContext> context;
    std::optional<ImageDefinitionUpdate> definition;
};
struct ImageAnalysisRunState;
// Owns a suspended native report, including its immutable source, image,
// captured inputs, controls and partial aggregate. No work/IO occurs at creation.
// Resume/take operations are serialized; callbacks run without the admission
// lock. Dropping or moving the facade during a callback cannot free the active
// frame. A scheduler must separately bound all retained source/input contexts.
class ImageAnalysisRun
{
  public:
    struct promise_type {
        std::optional<ImageAnalysisStep> step;
        std::optional<ImageModeReport> report;
        std::exception_ptr failure;
        ImageAnalysisRun get_return_object();
        std::suspend_always initial_suspend() const noexcept { return {}; }
        std::suspend_always final_suspend() const noexcept { return {}; }
        std::suspend_always yield_value(ImageAnalysisStep);
        void return_value(ImageModeReport);
        void unhandled_exception() noexcept;
    };
    ImageAnalysisRun() noexcept = default;
    ImageAnalysisRun(ImageAnalysisRun&&) noexcept = default;
    ImageAnalysisRun& operator=(ImageAnalysisRun&&) noexcept = default;
    ImageAnalysisRun(const ImageAnalysisRun&) = delete;
    ImageAnalysisRun& operator=(const ImageAnalysisRun&) = delete;
    bool valid() const noexcept { return bool(state_); }
    // Runs to the next selected boundary or final aggregate. A yielded step must
    // be taken before resuming. Exceptions are retained and rethrown.
    bool next();
    bool done() const;
    ImageAnalysisStep take_step();
    ImageModeReport take_report();

  private:
    std::shared_ptr<ImageAnalysisRunState> state_;
    explicit ImageAnalysisRun(std::shared_ptr<ImageAnalysisRunState> state) : state_(std::move(state)) {}
};
// Explicit progress delivery replaces options.input_ready, which must be empty.
// The control's owned callbacks must own their captures or outlive the run.
// Cancellation tokens remain live while the run is suspended.
// A nonzero quantum (1..4096 definitions) also yields captured-context and
// definition boundaries. Those boundaries never claim a completed input.
ImageAnalysisRun start_image_analysis(ProjectReadView, PeImage, ImageModeOptions, NativeTaskControl = {},
                                      bool input_updates = true, std::size_t definitions_per_step = 0);
} // namespace diffzilla::diff
