#pragma once
#include "diff_image_mode.hpp"
#include <condition_variable>
#include <mutex>
namespace diffzilla::diff
{
inline bool image_input_progress_fits(std::size_t bytes, std::size_t rows, std::size_t retained_bytes,
                                      std::size_t retained_rows, std::size_t byte_limit = 32 * 1024 * 1024,
                                      std::size_t row_limit = 200000) noexcept
{
    return retained_bytes <= byte_limit && retained_rows <= row_limit && bytes <= byte_limit - retained_bytes &&
           rows <= row_limit - retained_rows;
}
// One owned message and acknowledgement. Cancellation never waits for the GUI
// to process its queued event, including during window destruction.
class ImageInputDelivery
{
  public:
    explicit ImageInputDelivery(ImageInputUpdate update) : update_(std::move(update)) {}
    std::optional<ImageInputUpdate> take()
    {
        std::lock_guard lock(mutex_);
        if (!update_)
            return {};
        auto result = std::move(update_);
        update_.reset();
        return result;
    }
    void acknowledge(std::exception_ptr error = {})
    {
        {
            std::lock_guard lock(mutex_);
            if (!done_)
                error_ = std::move(error);
            done_ = true;
            update_.reset();
        }
        condition_.notify_all();
    }
    void wait(const NativeTaskControl* control)
    {
        const auto stop = control ? control->stop_token : std::stop_token{};
        std::unique_lock lock(mutex_);
        condition_.wait(lock, stop, [&] { return done_; });
        detail::task_checkpoint(control);
        auto error = error_;
        lock.unlock();
        if (error)
            std::rethrow_exception(error);
    }

  private:
    std::mutex mutex_;
    std::condition_variable_any condition_;
    std::optional<ImageInputUpdate> update_;
    bool done_ = false;
    std::exception_ptr error_;
};
} // namespace diffzilla::diff
