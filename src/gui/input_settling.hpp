#pragma once
#include <set>
#include "input_read_wait.hpp"
#include <QByteArray>
#include <atomic>
#include <chrono>
#include <exception>
#include <filesystem>
#include <functional>
#include <optional>
#include <span>

namespace diffzilla
{
struct NativeTaskControl;
}
namespace diffzilla::gui
{
// Whether cl.exe or link.exe is running, for OutputReadCoordinator's probe.
bool compiler_running();
// Probes the sharing mode used by an interactive read without reading bytes.
bool output_readable_without_writer(const std::filesystem::path&);
struct InputWaitInterrupted : std::exception {
    enum Reason { Unfocused, Locked, Changing } reason;
    std::filesystem::path path;
    explicit InputWaitInterrupted(Reason reason = Unfocused, std::filesystem::path path = {})
        : reason(reason), path(std::move(path)) {}
    QString message() const;
};
// How long a file must be unchanged before it is read. A writer that still has the file open is caught by the
// read itself, which refuses to share the file with a writer, and reads wait while cl.exe or link.exe runs. This
// interval only covers a program that closes the file and opens it again to finish it. A file that a build run by
// diffzilla wrote is read without this wait once the build exits (final_outputs.hpp).
constexpr std::chrono::milliseconds output_settle_time{75};
// How often a file in its settle time is checked again.
constexpr std::chrono::milliseconds output_settle_poll{25};
// How long after its last write a file that does not parse is taken as one still being written, and read again
// later instead of being refused. cl.exe, lib.exe and link.exe of Visual C++ 5, 6 and current versions have their
// output open without read sharing from creation until it is complete, so a read of an unfinished file fails with a
// sharing violation and waits. This interval only covers a writer that shares reads and pauses between writes.
constexpr std::chrono::seconds output_unfinished_time{3};
// Collects an input stamp without opening the files. After the initial scan,
// only entries with a recent change are checked again.
std::optional<QByteArray> wait_for_settled_inputs(std::span<const std::filesystem::path> files,
    const std::filesystem::path& tree, const NativeTaskControl* control, const std::function<void()>& waiting,
    const std::atomic_bool* focused = nullptr, std::filesystem::file_time_type* single_write_time = nullptr,
    std::chrono::milliseconds limit = std::chrono::seconds(30),
    const std::function<void(const std::filesystem::path&)>& still_writing = {});
detail::OutputReadWait output_read_wait(const NativeTaskControl& control, const std::atomic_bool& focused,
                                        std::function<void()> waiting, std::set<std::filesystem::path> blocked = {},
                                        std::chrono::milliseconds limit = std::chrono::seconds(30),
                                        bool skip_writers = false);
} // namespace diffzilla::gui
