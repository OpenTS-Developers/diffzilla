#include "diff_shared_input_limit.hpp"
#include "diffzilla/diff_pdb.hpp"
#include "input_path.hpp"
#include "output_reads.hpp"
#include <algorithm>
#ifdef _WIN32
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace diffzilla::diff
{
namespace
{
void need(bool value, const char* message)
{
    if (!value)
        throw ValidationError(std::string("Reading the PDB: ") + message);
}
#ifdef _WIN32
struct File {
    HANDLE handle = INVALID_HANDLE_VALUE;
    ~File()
    {
        if (handle != INVALID_HANDLE_VALUE)
            CloseHandle(handle);
    }
};
#else
struct File {
    int handle = -1;
    ~File()
    {
        if (handle >= 0)
            close(handle);
    }
};
#endif
} // namespace
PdbTypeServer load_pdb_types(const std::filesystem::path& public_path, PdbTypeLimits limits,
                             const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto cap = std::min(limits.retained_bytes, std::size_t{128 * 1024 * 1024});
    need(public_path.native().size() <= 65536, "path limit exceeded");
    const auto overhead = public_path.native().size() * 8 + 1024;
    need(overhead <= cap, "path memory limit exceeded" DIFFZILLA_SHARED_INPUT_LIMIT);
    const auto path = detail::ordered_input_path(public_path, control ? control->stop_token : std::stop_token{});
    detail::note_output_read(detail::OutputRead::Pdb, path);
    File file;
    std::uint64_t size = 0;
#ifdef _WIN32
    file.handle = CreateFileW(detail::physical_path(path).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                              OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    need(file.handle != INVALID_HANDLE_VALUE, "cannot open file while excluding writers");
    need(GetFileType(file.handle) == FILE_TYPE_DISK, "input is not a disk file");
    BY_HANDLE_FILE_INFORMATION before{};
    need(GetFileInformationByHandle(file.handle, &before) != 0, "cannot read the input attributes");
    need(!(before.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)),
         "input is not a regular file");
    size = (std::uint64_t(before.nFileSizeHigh) << 32) | before.nFileSizeLow;
#else
    file.handle = open(detail::physical_path(path).c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
    need(file.handle >= 0, "cannot open input");
    struct stat before{};
    need(fstat(file.handle, &before) == 0 && S_ISREG(before.st_mode) && before.st_size >= 0,
         "input is not a regular file");
    need(flock(file.handle, LOCK_SH | LOCK_NB) == 0, "input has a conflicting advisory lock");
    size = static_cast<std::uint64_t>(before.st_size);
#endif
    need(size <= std::min(limits.input_bytes, std::size_t{64 * 1024 * 1024}), "input-byte limit exceeded");
    // The loader buffer coexists with parse_pdb_types' owned span capture.
    need(size <= (cap - overhead) / 2, "reading the input exceeded the memory limit" DIFFZILLA_SHARED_INPUT_LIMIT);
    std::vector<std::byte> bytes(static_cast<std::size_t>(size));
    for (std::size_t at = 0; at < bytes.size();) {
        detail::task_checkpoint(control);
        const auto count = std::min<std::size_t>(65536, bytes.size() - at);
#ifdef _WIN32
        DWORD got = 0;
        need(ReadFile(file.handle, bytes.data() + at, static_cast<DWORD>(count), &got, nullptr) != 0 && got == count,
             "incomplete file read");
#else
        ssize_t got;
        do {
            detail::task_checkpoint(control);
            got = read(file.handle, bytes.data() + at, count);
        } while (got < 0 && errno == EINTR);
        need(got > 0, "incomplete file read");
#endif
        at += static_cast<std::size_t>(got);
        detail::task_progress(control, "pdb-read", at, bytes.size());
    }
    const auto unchanged = [&] {
#ifdef _WIN32
        BY_HANDLE_FILE_INFORMATION after{};
        return GetFileInformationByHandle(file.handle, &after) != 0 &&
               before.dwVolumeSerialNumber == after.dwVolumeSerialNumber &&
               before.nFileIndexHigh == after.nFileIndexHigh && before.nFileIndexLow == after.nFileIndexLow &&
               before.nFileSizeHigh == after.nFileSizeHigh && before.nFileSizeLow == after.nFileSizeLow &&
               CompareFileTime(&before.ftLastWriteTime, &after.ftLastWriteTime) == 0 &&
               !(after.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT));
#else
        struct stat after{};
        if (fstat(file.handle, &after) != 0)
            return false;
#if defined(__APPLE__)
        const auto modified = before.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec &&
                              before.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec;
        const auto changed = before.st_ctimespec.tv_sec == after.st_ctimespec.tv_sec &&
                             before.st_ctimespec.tv_nsec == after.st_ctimespec.tv_nsec;
#else
        const auto modified =
            before.st_mtim.tv_sec == after.st_mtim.tv_sec && before.st_mtim.tv_nsec == after.st_mtim.tv_nsec;
        const auto changed =
            before.st_ctim.tv_sec == after.st_ctim.tv_sec && before.st_ctim.tv_nsec == after.st_ctim.tv_nsec;
#endif
        return before.st_dev == after.st_dev && before.st_ino == after.st_ino && before.st_size == after.st_size &&
               S_ISREG(after.st_mode) && modified && changed;
#endif
    };
    need(unchanged(), "file changed while being read");
    limits.retained_bytes = cap - overhead - bytes.size();
    const auto captured = parse_pdb_types(bytes, limits, control);
    need(unchanged(), "file changed during parsing");
    detail::task_checkpoint(control);
    return captured;
}
} // namespace diffzilla::diff
