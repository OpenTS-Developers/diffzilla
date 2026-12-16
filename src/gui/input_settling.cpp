#include "input_settling.hpp"
#include "diffzilla/task.hpp"
#include "final_outputs.hpp"
#include "input_stamp.hpp"
#include "portable_path.hpp"
#include <algorithm>
#include <chrono>
#include <thread>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <tlhelp32.h>
#endif

namespace diffzilla::gui
{
bool compiler_running()
{
#ifdef _WIN32
    const auto snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return false;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    bool found = false;
    for (bool more = Process32FirstW(snapshot, &entry); more && !found; more = Process32NextW(snapshot, &entry))
        found = _wcsicmp(entry.szExeFile, L"cl.exe") == 0 || _wcsicmp(entry.szExeFile, L"link.exe") == 0;
    CloseHandle(snapshot);
    return found;
#else
    return false;
#endif
}
bool output_readable_without_writer(const std::filesystem::path& path)
{
#ifdef _WIN32
    const auto file = CreateFileW(detail::physical_path(path).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE)
        return false;
    CloseHandle(file);
#else
    (void)path;
#endif
    return true;
}
namespace
{
using Clock = std::chrono::steady_clock;
using FileTime = std::filesystem::file_time_type;
constexpr auto still_for = output_settle_time;
constexpr std::chrono::milliseconds still_writing_cap{500};
struct Observation
{
    std::filesystem::path path;
    FileTime changed{};
    std::uintmax_t bytes = 0;
    Clock::time_point changed_at{};
    bool present = false;
};

bool recently_written(FileTime changed)
{
    const auto age = FileTime::clock::now() - changed;
    return age >= FileTime::duration::zero() && age < still_for;
}

void stamp(Observation& input)
{
    detail::note_path_probe(input.path);
    std::error_code error;
    const auto changed = std::filesystem::last_write_time(input.path, error);
    const auto bytes = error ? 0 : std::filesystem::file_size(input.path, error);
    const bool present = !error;
    if (input.present && present && (input.changed != changed || input.bytes != bytes))
        input.changed_at = Clock::now();
    input.present = present;
    input.changed = changed;
    input.bytes = bytes;
}

// A file that a build run by diffzilla finished writing is read at once.
bool settling(const Observation& input)
{
    return input.present && (recently_written(input.changed) || Clock::now() - input.changed_at < still_for) &&
           !is_final_output(input.path, input.changed, input.bytes);
}
} // namespace

std::optional<QByteArray> wait_for_settled_inputs(std::span<const std::filesystem::path> files,
    const std::filesystem::path& tree, const NativeTaskControl* control, const std::function<void()>& waiting,
    const std::atomic_bool* focused, FileTime* single_write_time, std::chrono::milliseconds limit,
    const std::function<void(const std::filesystem::path&)>& still_writing)
{
    std::vector<Observation> inputs;
    std::vector<std::size_t> unsettled;
    const auto add = [&](const std::filesystem::path& path) {
        detail::task_checkpoint(control);
        auto& observation = inputs.emplace_back(path);
        stamp(observation);
        if (settling(observation))
            unsettled.push_back(inputs.size() - 1);
    };
    for (const auto& file : files)
        if (!file.empty())
            add(file);
    if (!tree.empty()) {
        detail::note_path_probe(tree);
        std::error_code error;
        std::filesystem::recursive_directory_iterator at(tree, std::filesystem::directory_options::skip_permission_denied, error), end;
        for (; !error && at != end; at.increment(error)) {
            detail::task_checkpoint(control);
            const auto extension = QString::fromStdU16String(at->path().extension().u16string()).toLower();
            if ((extension == ".obj" || extension == ".lib" || extension == ".a" || extension == ".pdb") &&
                at->is_regular_file(error))
                add(at->path());
        }
        if (error)
            return {};
    }
    if (!unsettled.empty() && waiting)
        waiting();
    // A recent completed write gets its settle interval. If there are other inputs to compare, a writer that goes on
    // writing cannot delay them for longer than still_writing_cap.
    const auto wait = still_writing && unsettled.size() < inputs.size()
        ? std::min(limit, still_writing_cap) : limit;
    const auto deadline = Clock::now() + wait;
    while (!unsettled.empty()) {
        std::this_thread::sleep_for(output_settle_poll);
        detail::task_checkpoint(control);
        if (focused && !focused->load())
            throw InputWaitInterrupted{};
        std::erase_if(unsettled, [&](std::size_t n) {
            stamp(inputs[n]);
            return !settling(inputs[n]);
        });
        if (!unsettled.empty() && Clock::now() >= deadline) {
            if (!still_writing)
                throw InputWaitInterrupted(InputWaitInterrupted::Changing, inputs[unsettled.front()].path);
            for (const auto n : unsettled)
                still_writing(inputs[n].path);
            break;
        }
    }
    std::vector<QByteArray> lines;
    lines.reserve(inputs.size());
    for (const auto& item : inputs) {
        if (!item.present)
            return {};
        lines.push_back(input_stamp_line(item.path, item.bytes, item.changed.time_since_epoch().count()));
    }
    if (single_write_time && inputs.size() == 1)
        *single_write_time = inputs.front().changed;
    std::ranges::sort(lines);
    QCryptographicHash hash(QCryptographicHash::Sha256);
    for (const auto& line : lines)
        hash.addData(line);
    return hash.result();
}

QString InputWaitInterrupted::message() const
{
    const auto file = QString::fromStdU16String(path.filename().u16string());
    return reason == Locked ? QString("%1 is still open for writing by another program.").arg(file)
                            : QString("%1 is still being written.").arg(file);
}

detail::OutputReadWait output_read_wait(const NativeTaskControl& control, const std::atomic_bool& focused,
                                        std::function<void()> waiting, std::set<std::filesystem::path> blocked,
                                        std::chrono::milliseconds limit, bool skip_writers)
{
    const auto known = std::make_shared<const std::set<std::filesystem::path>>(std::move(blocked));
    const auto was_blocked = [known](const auto &path) { return known->contains(path.lexically_normal()); };
    detail::OutputReadWait wait{recently_written, [&control, &focused, waiting = std::move(waiting), was_blocked, limit,
                               skip_writers,
                               deadline = std::optional<Clock::time_point>{}](const auto& path, bool locked) mutable {
        if (!focused.load())
            throw InputWaitInterrupted{};
        const auto interrupt = [&] {
            const InputWaitInterrupted wait(locked ? InputWaitInterrupted::Locked : InputWaitInterrupted::Changing, path);
            if (skip_writers)
                throw detail::OutputStillWriting(wait.message().toUtf8().toStdString(), locked);
            throw wait;
        };
        if (skip_writers || (locked && was_blocked(path)))
            interrupt();
        if (!deadline) {
            deadline = Clock::now() + limit;
            // Callers with nothing to show while they wait pass no callback.
            if (waiting) waiting();
        }
        if (Clock::now() >= *deadline)
            interrupt();
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        detail::task_checkpoint(&control);
        if (!focused.load())
            throw InputWaitInterrupted{};
    }, {}, {}, {}, known->empty() ? std::function<bool(const std::filesystem::path &)>{} : was_blocked};
    wait.may_be_unfinished = [](FileTime changed) {
        const auto age = FileTime::clock::now() - changed;
        return age >= FileTime::duration::zero() && age < output_unfinished_time;
    };
    wait.final = is_final_output;
    return wait;
}
} // namespace diffzilla::gui
