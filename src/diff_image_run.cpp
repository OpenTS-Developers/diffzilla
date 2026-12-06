#include "diff_image_run_builder.hpp"
#include "diff_workspace_projection.hpp"
#include "json.hpp"
#include <mutex>
#include <utility>
namespace diffzilla::diff
{
namespace
{
struct NativeWorkspaceJson
{
    using Value = nlohmann::json;
    template <class Key> static Value get(const Value &v, const Key &key)
    {
        return v.is_object() && v.contains(key) ? v.at(key) : Value();
    }
    static Value at(const Value &v, std::size_t n)
    {
        return v.at(n);
    }
    static Value pointer(const Value &v, const std::string &path)
    {
        return v.at(Value::json_pointer(path));
    }
    static std::string text(const Value &v)
    {
        return v.get<std::string>();
    }
    static std::size_t index(const Value &v)
    {
        return v.get<std::size_t>();
    }
    static Value array(const Value &v)
    {
        return v.is_array() ? v : Value::array();
    }
    template <class Fn> static void fields(const Value &v, Fn fn)
    {
        if (v.is_object())
            for (const auto &[key, value] : v.items())
                fn(key, value);
    }
    template <class Key> static void set(Value &v, const Key &key, const Value &value)
    {
        v[key] = value;
    }
    static void remove(Value &v, const std::string &key)
    {
        v.erase(key);
    }
    static bool contains(const Value &v, const char *key)
    {
        return v.contains(key);
    }
};
} // namespace
std::string image_workspace_rows_json(const ProjectReadView &model, const ImageModeReport &report,
                                      const NativeTaskControl *control)
{
    const auto document = nlohmann::json::parse(report.json_bytes());
    if (document.at("project").at("id") != model.id() ||
        document.at("project").at("mapping_digest") != model.mapping_digest())
        throw ValidationError("The workspace rows are from a different mapping revision");
    auto rows = nlohmann::json::array();
    for (auto &row : workspace_transport::workspace_projection<NativeWorkspaceJson>(document, control))
        rows.push_back(std::move(row));
    return rows.dump();
}
struct ImageAnalysisRunState
{
    using Handle = std::coroutine_handle<ImageAnalysisRun::promise_type>;
    Handle handle;
    std::mutex mutex;
    bool running = false;
    explicit ImageAnalysisRunState(Handle value) : handle(value)
    {
    }
    ~ImageAnalysisRunState()
    {
        handle.destroy();
    }
};
ImageAnalysisRun ImageAnalysisRun::promise_type::get_return_object()
{
    return ImageAnalysisRun{
        std::make_shared<ImageAnalysisRunState>(std::coroutine_handle<promise_type>::from_promise(*this))};
}
std::suspend_always ImageAnalysisRun::promise_type::yield_value(ImageAnalysisStep value)
{
    step.emplace(std::move(value));
    return {};
}
void ImageAnalysisRun::promise_type::return_value(ImageModeReport value)
{
    report.emplace(std::move(value));
}
void ImageAnalysisRun::promise_type::unhandled_exception() noexcept
{
    failure = std::current_exception();
}
bool ImageAnalysisRun::next()
{
    const auto state = state_;
    if (!state)
        throw ValidationError("Image analysis run is empty");
    {
        std::lock_guard lock(state->mutex);
        if (state->running)
            throw ValidationError("Image analysis run is already executing");
        if (state->handle.promise().failure)
            std::rethrow_exception(state->handle.promise().failure);
        if (state->handle.promise().step)
            throw ValidationError("Take the completed image input before resuming");
        if (state->handle.done())
            return false;
        state->running = true;
    }
    // No callbacks execute under the admission lock. This local owner survives
    // reentrant destruction/replacement of the public facade.
    state->handle.resume();
    std::lock_guard lock(state->mutex);
    state->running = false;
    if (state->handle.promise().failure)
        std::rethrow_exception(state->handle.promise().failure);
    return bool(state->handle.promise().step);
}
bool ImageAnalysisRun::done() const
{
    const auto state = state_;
    if (!state)
        return false;
    std::lock_guard lock(state->mutex);
    return !state->running && state->handle.done();
}
ImageAnalysisStep ImageAnalysisRun::take_step()
{
    const auto state = state_;
    if (!state)
        throw ValidationError("Image analysis run is empty");
    std::lock_guard lock(state->mutex);
    if (state->running)
        throw ValidationError("Image analysis run is already executing");
    auto &promise = state->handle.promise();
    if (promise.failure)
        std::rethrow_exception(promise.failure);
    if (!promise.step)
        throw ValidationError("Image analysis has no completed input");
    auto result = std::move(*promise.step);
    promise.step.reset();
    return result;
}
ImageModeReport ImageAnalysisRun::take_report()
{
    const auto state = state_;
    if (!state)
        throw ValidationError("Image analysis run is empty");
    std::lock_guard lock(state->mutex);
    if (state->running)
        throw ValidationError("Image analysis run is already executing");
    auto &promise = state->handle.promise();
    if (promise.failure)
        std::rethrow_exception(promise.failure);
    if (!state->handle.done() || !promise.report)
        throw ValidationError("Image analysis has no complete report");
    auto result = std::move(*promise.report);
    promise.report.reset();
    return result;
}
ImageAnalysisRun start_image_analysis(ProjectReadView model, PeImage image, ImageModeOptions options,
                                      NativeTaskControl control, bool input_updates, std::size_t definitions_per_step)
{
    if (definitions_per_step > 4096)
        throw ValidationError("Image scheduling quantum must be 0..4096 definitions");
    if (options.definition_updates && (!input_updates || !definitions_per_step))
        throw ValidationError("Definition presentation requires input updates and a nonzero scheduling quantum");
    if (options.input_ready)
        throw ValidationError("Resuming image analysis requires the caller to supply the inputs");
    return ImageAnalysisProducer::run(std::move(model), std::move(image), std::move(options), std::move(control),
                                      input_updates, definitions_per_step);
}
ImageModeReport image_mode_report(const ProjectReadView &model, const PeImage &image, ImageModeOptions options,
                                  const NativeTaskControl *control)
{
    auto observer = std::move(options.input_ready);
    // A moved-from std::function is valid but not required to be empty.
    options.input_ready = {};
    NativeTaskControl borrowed;
    if (control)
    {
        borrowed.stop_token = control->stop_token;
        // Keep the synchronous API's mutable callback identity. These borrowed
        // captures outlive this local run, which is drained/destroyed below.
        borrowed.progress = [control](const NativeTaskProgress &progress) {
            detail::task_progress(control, progress.phase, progress.completed, progress.total);
        };
        borrowed.publishing = [control] {
            if (control->publishing)
                control->publishing();
        };
    }
    auto run = start_image_analysis(model, image, std::move(options), std::move(borrowed), bool(observer));
    while (run.next())
    {
        auto step = run.take_step();
        if (observer && step.input)
            observer(std::move(*step.input));
    }
    return run.take_report();
}
} // namespace diffzilla::diff
