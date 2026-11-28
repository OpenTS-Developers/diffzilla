#pragma once

#include <cstddef>
#include <functional>
#include <optional>
#include <stdexcept>
#include <stop_token>
#include <string_view>

namespace diffzilla {

struct NativeTaskProgress {
    // Valid only during the callback; retain an owned copy when needed.
    std::string_view phase;
    std::size_t completed = 0;
    std::optional<std::size_t> total;
};

struct NativeTaskControl {
    std::stop_token stop_token;
    std::function<void(const NativeTaskProgress&)> progress;
    // Atomically refuse cancellation or enter publication. Called immediately
    // before the final move; no cancellation or progress callbacks follow it.
    std::function<void()> publishing;
};

class TaskCancelled : public std::runtime_error {
public:
    TaskCancelled() : std::runtime_error("Task cancelled") {}
};

namespace detail {

inline void task_checkpoint(const NativeTaskControl* control)
{
    if (control && control->stop_token.stop_requested()) throw TaskCancelled{};
}

inline void task_progress(const NativeTaskControl* control, std::string_view phase,
                          std::size_t completed, std::optional<std::size_t> total = std::nullopt)
{
    task_checkpoint(control);
    if (control && control->progress) control->progress({phase, completed, total});
    task_checkpoint(control);
}

inline void task_publishing(const NativeTaskControl* control)
{
    task_progress(control, "publishing", 0, 1);
    if (control && control->publishing) control->publishing();
}

} // namespace detail
} // namespace diffzilla
