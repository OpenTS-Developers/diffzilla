#include "import_io.hpp"
#include "portable_path.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstring>
#include <cstdint>
#include <iterator>
#include <limits>
#include <memory>
#include <vector>

#ifndef _WIN32
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace diffzilla::detail {
namespace {
namespace fs = std::filesystem;
[[noreturn]] void fail(std::string_view message) { throw ValidationError("import file: " + std::string(message)); }

void no_link(const fs::path& path, bool leaf)
{
    std::error_code error;
    const auto status = fs::symlink_status(path, error);
    if (leaf && error == std::errc::no_such_file_or_directory) return;
    if (error) fail("Could not check the path: " + error.message());
    if (fs::is_symlink(status)) fail("symlinks are not allowed");
#ifdef _WIN32
    if (fs::exists(status)) {
        const auto attributes = GetFileAttributesW(path.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT))
            fail("reparse points are not allowed");
    }
#endif
    if (!leaf && !fs::is_directory(status)) fail("parent must be an existing directory");
}
#ifdef _WIN32
struct Handle {
    HANDLE value = INVALID_HANDLE_VALUE;
    ~Handle() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};
// Keep every parent directory open without delete sharing. This prevents a
// rename/junction substitution between path validation and the leaf open.
std::vector<std::unique_ptr<Handle>> hold_parents(const fs::path& path)
{
    std::vector<std::unique_ptr<Handle>> handles;
    auto hold = [&](const fs::path& directory) {
        auto handle = std::make_unique<Handle>();
        handle->value = CreateFileW(directory.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        BY_HANDLE_FILE_INFORMATION info{};
        if (handle->value == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(handle->value, &info)
            || !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
            fail("cannot open the regular parent directory without following reparse points");
        handles.push_back(std::move(handle));
    };
    auto current = path.root_path();
    hold(current);
    const auto relative = path.relative_path();
    for (auto it = relative.begin(); it != relative.end() && std::next(it) != relative.end(); ++it) {
        current /= *it;
        hold(current);
    }
    return handles;
}
bool unchanged(const BY_HANDLE_FILE_INFORMATION& a, const BY_HANDLE_FILE_INFORMATION& b)
{
    return a.dwVolumeSerialNumber == b.dwVolumeSerialNumber && a.nFileIndexHigh == b.nFileIndexHigh
        && a.nFileIndexLow == b.nFileIndexLow && a.nFileSizeHigh == b.nFileSizeHigh && a.nFileSizeLow == b.nFileSizeLow
        && a.ftLastWriteTime.dwHighDateTime == b.ftLastWriteTime.dwHighDateTime
        && a.ftLastWriteTime.dwLowDateTime == b.ftLastWriteTime.dwLowDateTime;
}
#else
struct Handle {
    int value = -1;
    ~Handle() { if (value >= 0) ::close(value); }
};
// Resolve each directory through a held descriptor; a concurrent parent link
// substitution cannot redirect the actual open. O_NONBLOCK also avoids a FIFO
// substitution hanging before the regular-file check.
int open_checked(const fs::path& path, int flags)
{
    Handle parent{::open(path.root_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (parent.value < 0) fail("cannot open root directory");
    const auto relative = path.relative_path();
    for (auto it = relative.begin(); it != relative.end(); ++it) {
        const auto component = it->native();
        if (std::next(it) == relative.end())
            return ::openat(parent.value, component.c_str(), flags | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
        const auto next = ::openat(parent.value, component.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (next < 0) fail("cannot open parent directory without following links");
        ::close(parent.value); parent.value = next;
    }
    fail("expected a file path");
}
bool unchanged(const struct stat& a, const struct stat& b)
{
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_size == b.st_size
        && a.st_mtime == b.st_mtime && a.st_ctime == b.st_ctime
#ifdef __APPLE__
        && a.st_mtimespec.tv_nsec == b.st_mtimespec.tv_nsec && a.st_ctimespec.tv_nsec == b.st_ctimespec.tv_nsec
#else
        && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec && a.st_ctim.tv_nsec == b.st_ctim.tv_nsec
#endif
        ;
}
#endif
} // namespace

fs::path checked_import_path(const fs::path& requested)
{
    if (requested.empty()) fail("empty path");
    for (const auto& part : requested.relative_path()) {
        if (part == ".") continue;
        const auto text = part.generic_u8string();
        if (!portable_path_error({reinterpret_cast<const char*>(text.data()), text.size()}).empty())
            fail("device, traversal or nonportable path component");
    }
    const auto path = fs::absolute(requested).lexically_normal();
#ifdef _WIN32
    // Reject UNC and Win32/NT device namespaces, including \\?\ and \\.\.
    const auto root = path.root_name().native();
    if (root.size() != 2 || root[1] != L':' || !((root[0] >= L'A' && root[0] <= L'Z')
        || (root[0] >= L'a' && root[0] <= L'z'))) fail("expected a local drive path");
#endif
    fs::path current;
    for (auto it = path.begin(); it != path.end(); ++it) {
        current /= *it;
        no_link(current, std::next(it) == path.end());
    }
    if (path.filename().empty()) fail("expected a file path");
    return path;
}

std::string read_import_file(const fs::path& requested, std::size_t byte_limit)
{
    if (!byte_limit || byte_limit > static_cast<std::size_t>(std::numeric_limits<std::ptrdiff_t>::max()))
        fail("invalid byte limit");
    const auto path = checked_import_path(requested);
#ifdef _WIN32
    const auto parents = hold_parents(path);
    Handle input{CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    BY_HANDLE_FILE_INFORMATION before{}, after{};
    if (input.value == INVALID_HANDLE_VALUE || GetFileType(input.value) != FILE_TYPE_DISK
        || !GetFileInformationByHandle(input.value, &before)
        || (before.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)))
        fail("expected a regular input file");
    const auto size = (std::uint64_t{before.nFileSizeHigh} << 32) | before.nFileSizeLow;
#else
    Handle input{open_checked(path, O_RDONLY)};
    struct stat before{}, after{}, named{};
    if (input.value < 0 || ::fstat(input.value, &before) != 0 || !S_ISREG(before.st_mode) || before.st_size < 0)
        fail("expected a regular input file");
    const auto size = static_cast<std::uint64_t>(before.st_size);
#endif
    if (size > byte_limit) fail("input exceeds byte limit");
    std::string bytes(static_cast<std::size_t>(size), '\0');
    std::size_t position = 0;
    while (position < bytes.size()) {
#ifdef _WIN32
        DWORD count = 0;
        const auto amount = static_cast<DWORD>(std::min(bytes.size() - position, std::size_t{MAXDWORD}));
        if (!ReadFile(input.value, bytes.data() + position, amount, &count, nullptr) || count == 0)
            fail("input changed while reading");
#else
        const auto count = ::read(input.value, bytes.data() + position, bytes.size() - position);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) fail("input changed while reading");
#endif
        position += static_cast<std::size_t>(count);
    }
    char extra;
#ifdef _WIN32
    DWORD count = 0;
    if (!ReadFile(input.value, &extra, 1, &count, nullptr) || count != 0
        || !GetFileInformationByHandle(input.value, &after) || !unchanged(before, after))
        fail("input changed while reading");
#else
    ssize_t count;
    do { count = ::read(input.value, &extra, 1); } while (count < 0 && errno == EINTR);
    if (count != 0 || ::fstat(input.value, &after) != 0 || !unchanged(before, after)
        || ::lstat(path.c_str(), &named) != 0 || !unchanged(before, named)) fail("input changed while reading");
#endif
    checked_import_path(path);
    return bytes;
}

#ifdef _WIN32
struct NewReport::State {
    std::vector<std::unique_ptr<Handle>> parents;
    std::unique_ptr<std::byte[]> rename_bytes;
    std::size_t rename_size = 0;
    fs::path path;
    HANDLE file = INVALID_HANDLE_VALUE;
    bool published = false;
    ~State()
    {
        if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
        if (!published && !path.empty()) DeleteFileW(path.c_str());
    }
};
#else
struct NewReport::State {
    Handle parent{-1};
    std::string final_name;
    int file = -1;
    std::string name;
    ~State()
    {
        if (file >= 0) ::close(file);
        if (!name.empty()) ::unlinkat(parent.value, name.c_str(), 0);
    }
};
#endif
namespace {
[[noreturn]] void report_fail(const char* message) { throw ValidationError(std::string("report file: ") + message); }
std::atomic<std::uint64_t> report_serial{0};
} // namespace

NewReport::NewReport(const fs::path& requested) : state_(std::make_unique<State>())
{
    const auto path = checked_import_path(requested);
    auto& stage = *state_;
#ifdef _WIN32
    stage.parents = hold_parents(path);
    const auto& final_name = path.native();
    if (final_name.size() > 32760) report_fail("destination path is too long");
    stage.rename_size = sizeof(FILE_RENAME_INFO) + (final_name.size() + 1) * sizeof(wchar_t);
    stage.rename_bytes = std::make_unique<std::byte[]>(stage.rename_size);
    auto* rename = reinterpret_cast<FILE_RENAME_INFO*>(stage.rename_bytes.get());
    rename->ReplaceIfExists = FALSE;
    rename->RootDirectory = nullptr;
    rename->FileNameLength = static_cast<DWORD>(final_name.size() * sizeof(wchar_t));
    std::memcpy(rename->FileName, final_name.c_str(), rename->FileNameLength);
    for (unsigned attempt = 0; attempt < 128; ++attempt) {
        stage.path = path.parent_path() / (".diffzilla-report-" + std::to_string(GetCurrentProcessId()) + "-"
                                           + std::to_string(report_serial.fetch_add(1)) + ".tmp");
        stage.file = CreateFileW(stage.path.c_str(), GENERIC_WRITE | DELETE, 0, nullptr, CREATE_NEW,
                                 FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (stage.file != INVALID_HANDLE_VALUE) break;
        const auto error = GetLastError();
        stage.path.clear();
        if (error != ERROR_FILE_EXISTS && error != ERROR_ALREADY_EXISTS) report_fail("cannot create staging file");
    }
    if (stage.file == INVALID_HANDLE_VALUE) report_fail("cannot reserve a staging file");
    // Publishing refuses an existing name anyway; saying so now spares the work of writing it.
    if (GetFileAttributesW(final_name.c_str()) != INVALID_FILE_ATTRIBUTES)
        report_fail("cannot publish new report (destination must not exist)");
#else
    const auto parent_path = path.parent_path();
    stage.parent.value = parent_path == path.root_path()
        ? ::open(parent_path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
        : open_checked(parent_path, O_RDONLY | O_DIRECTORY);
    if (stage.parent.value < 0) report_fail("cannot open the report directory");
    stage.final_name = path.filename().native();
    for (unsigned attempt = 0; attempt < 128; ++attempt) {
        stage.name = ".diffzilla-report-" + std::to_string(::getpid()) + "-" + std::to_string(report_serial.fetch_add(1)) + ".tmp";
        stage.file = ::openat(stage.parent.value, stage.name.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (stage.file >= 0) break;
        const auto error = errno;
        stage.name.clear();
        if (error != EEXIST) report_fail("cannot create staging file");
    }
    if (stage.file < 0) report_fail("cannot reserve a staging file");
    struct stat existing{};
    if (::fstatat(stage.parent.value, stage.final_name.c_str(), &existing, AT_SYMLINK_NOFOLLOW) == 0)
        report_fail("cannot publish new report (destination must not exist)");
#endif
}
NewReport::~NewReport() = default;

void NewReport::write(std::string_view bytes)
{
    auto& stage = *state_;
    while (!bytes.empty()) {
#ifdef _WIN32
        DWORD count = 0;
        if (!WriteFile(stage.file, bytes.data(), static_cast<DWORD>(std::min(bytes.size(), std::size_t{MAXDWORD})), &count, nullptr) || !count)
            report_fail("cannot write staging file");
#else
        const auto count = ::write(stage.file, bytes.data(), bytes.size());
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) report_fail("cannot write staging file");
#endif
        bytes.remove_prefix(static_cast<std::size_t>(count));
    }
}

void NewReport::publish()
{
    auto& stage = *state_;
#ifdef _WIN32
    if (!FlushFileBuffers(stage.file)) report_fail("cannot flush staging file");
    // Rename the held file, not a re-opened path. ReplaceIfExists is false, so
    // a competing publisher or an input file can never be overwritten.
    if (!SetFileInformationByHandle(stage.file, FileRenameInfo, stage.rename_bytes.get(), static_cast<DWORD>(stage.rename_size)))
        report_fail("cannot publish new report (destination must not exist)");
    stage.published = true;
    // A published report is closed, so it can be read at once.
    CloseHandle(stage.file);
    stage.file = INVALID_HANDLE_VALUE;
#else
    if (::fsync(stage.file) != 0) report_fail("cannot flush staging file");
    // linkat publishes a complete inode and fails if the destination exists.
    // Both names use the held directory even if an ancestor is later renamed.
    if (::linkat(stage.parent.value, stage.name.c_str(), stage.parent.value, stage.final_name.c_str(), 0) != 0)
        report_fail("cannot publish new report (destination must not exist)");
    ::close(stage.file);
    stage.file = -1;
    ::unlinkat(stage.parent.value, stage.name.c_str(), 0);
    stage.name.clear();
#endif
}

void write_report_new(const fs::path& requested, std::string_view bytes)
{
    NewReport report(requested);
    report.write(bytes);
    report.publish();
}

void write_import_report_new(const fs::path& requested, std::string_view bytes)
{
    const auto path = checked_import_path(requested);
#ifdef _WIN32
    const auto parents = hold_parents(path);
    Handle output{CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW,
                             FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    if (output.value == INVALID_HANDLE_VALUE) fail("cannot create new report (destination must not exist)");
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileType(output.value) != FILE_TYPE_DISK || !GetFileInformationByHandle(output.value, &info)
        || (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)))
        fail("report destination is not a regular file");
#else
    Handle output{open_checked(path, O_WRONLY | O_CREAT | O_EXCL)};
    if (output.value < 0) fail("cannot create new report (destination must not exist)");
#endif
    while (!bytes.empty()) {
#ifdef _WIN32
        DWORD count = 0;
        const auto amount = static_cast<DWORD>(std::min(bytes.size(), std::size_t{MAXDWORD}));
        if (!WriteFile(output.value, bytes.data(), amount, &count, nullptr) || count == 0) fail("cannot write report");
#else
        const auto count = ::write(output.value, bytes.data(), bytes.size());
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) fail("cannot write report");
#endif
        bytes.remove_prefix(static_cast<std::size_t>(count));
    }
#ifdef _WIN32
    if (!FlushFileBuffers(output.value)) fail("cannot flush report");
#else
    if (::fsync(output.value) != 0) fail("cannot flush report");
#endif
}

} // namespace diffzilla::detail
