#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <stdexcept>
#include <utility>

namespace diffzilla::detail
{
struct OutputStillWriting : std::runtime_error {
    bool locked;
    OutputStillWriting(std::string message, bool locked)
        : std::runtime_error(std::move(message)), locked(locked) {}
};
// An interactive capture may defer its existing open if another process is
// writing the output. Native reports without a workspace keep their own errors.
struct OutputReadWait
{
    inline static thread_local const OutputReadWait* current = nullptr;
    std::function<bool(std::filesystem::file_time_type)> recently_written;
    std::function<void(const std::filesystem::path&, bool locked)> retry;
    std::function<void(std::filesystem::file_time_type, std::uintmax_t)> captured_stamp;
    std::function<void(const std::filesystem::path&)> before_open;
    std::function<void(const std::filesystem::path&)> read_cleanly;
    std::function<bool(const std::filesystem::path&)> was_blocked;
    // True for a write time recent enough that a file which does not parse may be one a compiler has closed
    // and not finished. Such a file is retried as one still being written instead of being refused.
    std::function<bool(std::filesystem::file_time_type)> may_be_unfinished;
    // True for a file, with this write time and size, that a build run by diffzilla wrote and that build has
    // exited. It is read without waiting for its settle time.
    std::function<bool(const std::filesystem::path&, std::filesystem::file_time_type, std::uintmax_t)> final;
};

class ScopedOutputReadWait
{
public:
    explicit ScopedOutputReadWait(const OutputReadWait& wait) : previous_(std::exchange(OutputReadWait::current, &wait)) {}
    ~ScopedOutputReadWait() { OutputReadWait::current = previous_; }
    ScopedOutputReadWait(const ScopedOutputReadWait&) = delete;
    ScopedOutputReadWait& operator=(const ScopedOutputReadWait&) = delete;

private:
    const OutputReadWait* previous_;
};
} // namespace diffzilla::detail
