#pragma once
#include "diffzilla/task.hpp"
#include "input_read_wait.hpp"
#include "output_reads.hpp"
#include "diffzilla/model.hpp"
#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace diffzilla::detail
{
// What a whole-file read says at each way it can fail. Each reader keeps its own words.
struct InputReadText {
    const char* open;       // the file does not open
    const char* size;       // its size cannot be measured
    const char* incomplete; // a read came up short
    const char* changed;    // the file grew while it was read
};

struct CompilerOutputRead {
    OutputRead kind;
    const std::filesystem::path& logical;
};

#ifdef _WIN32
struct CapturedOutputStamp {
    std::filesystem::file_time_type modified;
    std::uintmax_t size;
    bool operator==(const CapturedOutputStamp&) const = default;
};

inline CapturedOutputStamp output_stamp(FILETIME time, DWORD low, DWORD high)
{
    ULARGE_INTEGER ticks{}, size{};
    ticks.LowPart = time.dwLowDateTime;
    ticks.HighPart = time.dwHighDateTime;
    size.LowPart = low;
    size.HighPart = high;
    using FileTime = std::filesystem::file_time_type;
    return {FileTime{FileTime::duration(ticks.QuadPart)}, size.QuadPart};
}

// This checks the name after a capture that shared deletion. It opens no
// second capture handle and also detects an atomic replacement of the path.
inline std::optional<CapturedOutputStamp> output_stamp(const std::filesystem::path& path)
{
    WIN32_FILE_ATTRIBUTE_DATA attributes{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &attributes))
        return {};
    return output_stamp(attributes.ftLastWriteTime, attributes.nFileSizeLow, attributes.nFileSizeHigh);
}

template<class Buffer, class Fail, class Admit>
Buffer read_interactive_output(const std::filesystem::path& physical, const InputReadText& text, const Fail& fail,
                               const Admit& admit, const NativeTaskControl* control, CompilerOutputRead output,
                               const OutputReadWait& wait, CapturedOutputStamp* captured)
{
    struct File {
        HANDLE handle;
        ~File() { if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle); }
    };
    constexpr DWORD step = 65536;
    if (wait.before_open)
        wait.before_open(output.logical);
    for (;;) {
        task_checkpoint(control);
        bool locked = false;
        {
            const File file{CreateFileW(physical.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                                        nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr)};
            if (file.handle == INVALID_HANDLE_VALUE) {
                const auto reason = GetLastError();
                locked = reason == ERROR_SHARING_VIOLATION || reason == ERROR_LOCK_VIOLATION;
                if (!locked) {
                    note_output_read(output.kind, output.logical);
                    fail(text.open);
                }
            } else {
                BY_HANDLE_FILE_INFORMATION initial{};
                FILE_BASIC_INFO basic{};
                if (!GetFileInformationByHandle(file.handle, &initial) ||
                    !GetFileInformationByHandleEx(file.handle, FileBasicInfo, &basic, sizeof(basic))) {
                    note_output_read(output.kind, output.logical);
                    fail(text.size);
                }
                const auto before = output_stamp(initial.ftLastWriteTime, initial.nFileSizeLow, initial.nFileSizeHigh);
                if (!wait.recently_written(before.modified) ||
                    (wait.final && wait.final(output.logical, before.modified, before.size))) {
                    note_output_read(output.kind, output.logical);
                    admit(before.size);
                    Buffer bytes(static_cast<std::size_t>(before.size), typename Buffer::value_type{});
                    bool complete = true;
                    for (std::size_t at = 0; at < bytes.size(); at += step) {
                        task_checkpoint(control);
                        const auto count = static_cast<DWORD>(std::min<std::size_t>(step, bytes.size() - at));
                        DWORD received = 0;
                        if (!ReadFile(file.handle, bytes.data() + at, count, &received, nullptr) || received != count) {
                            complete = false;
                            break;
                        }
                    }
                    char extra;
                    DWORD received = 0;
                    FILE_BASIC_INFO final_basic{};
                    FILE_STANDARD_INFO final_info{};
                    const bool stable = complete && ReadFile(file.handle, &extra, 1, &received, nullptr) && !received &&
                        GetFileInformationByHandleEx(file.handle, FileBasicInfo, &final_basic, sizeof(final_basic)) &&
                        GetFileInformationByHandleEx(file.handle, FileStandardInfo, &final_info, sizeof(final_info)) &&
                        final_basic.ChangeTime.QuadPart == basic.ChangeTime.QuadPart &&
                        final_basic.LastWriteTime.QuadPart == basic.LastWriteTime.QuadPart &&
                        before.size == static_cast<std::uintmax_t>(final_info.EndOfFile.QuadPart) &&
                        !final_info.DeletePending && final_info.NumberOfLinks && output_stamp(physical) == before;
                    if (stable) {
                        if (captured)
                            *captured = before;
                        if (wait.captured_stamp)
                            wait.captured_stamp(before.modified, before.size);
                        if (wait.read_cleanly)
                            wait.read_cleanly(output.logical);
                        return bytes;
                    }
                }
            }
        }
        // Let the writer acquire the file before retrying the capture.
        wait.retry(output.logical, locked);
    }
}
#endif
// Reads a whole input file in 64 KiB steps with a checkpoint between them. admit(size) sees the size before
// anything is allocated and refuses by throwing; fail(text) throws with the reader's own error type.
template<class Buffer, class Fail, class Admit>
Buffer read_whole_input(const std::filesystem::path& physical, const InputReadText& text, const Fail& fail,
                        const Admit& admit, const NativeTaskControl* control,
                        std::optional<CompilerOutputRead> output = {})
{
#ifdef _WIN32
    if (output && OutputReadWait::current)
        return read_interactive_output<Buffer>(physical, text, fail, admit, control, *output, *OutputReadWait::current, nullptr);
#endif
    if (output)
        note_output_read(output->kind, output->logical);
    std::ifstream file(physical, std::ios::binary | std::ios::ate);
    if (!file) fail(text.open);
    const auto end = file.tellg();
    if (end < std::streampos{}) fail(text.size);
    admit(static_cast<std::uint64_t>(end));
    Buffer bytes(static_cast<std::size_t>(end), typename Buffer::value_type{});
    file.seekg(0);
    constexpr std::size_t step = 65536;
    for (std::size_t at = 0; at < bytes.size(); at += step) {
        task_checkpoint(control);
        const auto count = std::min(step, bytes.size() - at);
        if (!file.read(reinterpret_cast<char*>(bytes.data() + at), static_cast<std::streamsize>(count)))
            fail(text.incomplete);
    }
    if (file.peek() != std::char_traits<char>::eof()) fail(text.changed);
    return bytes;
}

template<class Buffer, class Fail, class Admit, class Parse>
auto parse_compiler_output(const std::filesystem::path& physical, const InputReadText& text, const Fail& fail,
                           const Admit& admit, const NativeTaskControl* control, CompilerOutputRead output,
                           const Parse& parse)
{
#ifdef _WIN32
    if (const auto* wait = OutputReadWait::current) {
        for (;;) {
            CapturedOutputStamp captured{};
            const auto bytes = read_interactive_output<Buffer>(physical, text, fail, admit, control, output, *wait, &captured);
            try {
                auto result = parse(bytes);
                if (output_stamp(physical) == captured)
                    return result;
            } catch (const ValidationError&) {
                // A file written again since the read is read again. One that is unchanged is refused unless it
                // may still be unfinished; a file that a finished build of diffzilla wrote is complete.
                if (output_stamp(physical) == captured &&
                    (!wait->may_be_unfinished || !wait->may_be_unfinished(captured.modified) ||
                     (wait->final && wait->final(output.logical, captured.modified, captured.size))))
                    throw;
            }
            wait->retry(output.logical, false);
        }
    }
#endif
    return parse(read_whole_input<Buffer>(physical, text, fail, admit, control, output));
}
} // namespace diffzilla::detail
