#include "service_lease.hpp"
#include "diffzilla/service.hpp"

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <limits>
#include <system_error>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#endif

namespace diffzilla::detail {
namespace {
namespace fs = std::filesystem;

[[noreturn]] void fail(std::string_view message)
{
    throw ServiceError(ServiceErrorCode::InvalidPath, "service storage: " + std::string(message));
}

#ifdef _WIN32
struct Handle {
    HANDLE value = INVALID_HANDLE_VALUE;
    ~Handle() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};
#else
struct Handle {
    int value = -1;
    ~Handle() { if (value >= 0) ::close(value); }
};
#endif

void directory(const fs::path& path)
{
    service_no_link(path);
    if (!fs::exists(path)) fs::create_directory(path);
    service_no_link(path);
    if (!fs::is_directory(path)) fail("expected a directory");
}

void flush_directory(const fs::path& path)
{
#ifndef _WIN32
    Handle handle{::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
    if (handle.value < 0 || ::fsync(handle.value) != 0) fail("cannot flush directory");
#else
    (void)path;
#endif
}

void no_link(const fs::path& path)
{
    std::error_code error;
    const auto status = fs::symlink_status(path, error);
    if (error == std::errc::no_such_file_or_directory) return;
    if (error) fail("Could not check the path: " + error.message());
    if (fs::is_symlink(status)) fail("symlinks are not allowed");
#ifdef _WIN32
    if (!fs::exists(status)) return;
    const auto attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT))
        fail("reparse points are not allowed");
#endif
}

} // namespace

void service_no_link(const fs::path& path)
{
    if (!path.is_absolute()) { no_link(path); return; }
    fs::path current;
    for (const auto& component : path) { current /= component; no_link(current); }
}

std::string service_read_file(const fs::path& path, std::size_t limit)
{
    service_no_link(path);
    if (!fs::is_regular_file(path)) fail("expected a regular journal file");
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    if (!input) fail("cannot open journal file");
    const auto length = input.tellg();
    if (length < 0 || static_cast<std::uint64_t>(length) > limit
        || static_cast<std::uint64_t>(length) > static_cast<std::uint64_t>(std::numeric_limits<std::streamsize>::max()))
        fail("journal exceeds its byte limit");
    std::string bytes(static_cast<std::size_t>(length), '\0');
    input.seekg(0);
    if (!bytes.empty()) input.read(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    if (!input || input.peek() != std::char_traits<char>::eof()) fail("journal changed while reading");
    return bytes;
}

void service_write_new_file(const fs::path& path, std::string_view bytes)
{
    service_no_link(path);
#ifdef _WIN32
    {
        Handle handle{CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW,
                                 FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
        if (handle.value == INVALID_HANDLE_VALUE) fail("cannot create new service file");
        while (!bytes.empty()) {
            const auto count = static_cast<DWORD>(std::min(bytes.size(), static_cast<std::size_t>(MAXDWORD)));
            DWORD written = 0;
            if (!WriteFile(handle.value, bytes.data(), count, &written, nullptr) || written != count)
                fail("cannot write new service file");
            bytes.remove_prefix(written);
        }
        if (!FlushFileBuffers(handle.value)) fail("cannot flush new service file");
    }
#else
    {
        Handle handle{::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600)};
        if (handle.value < 0) fail("cannot create new service file");
        while (!bytes.empty()) {
            const auto written = ::write(handle.value, bytes.data(), bytes.size());
            if (written < 0 && errno == EINTR) continue;
            if (written <= 0) fail("cannot write new service file");
            bytes.remove_prefix(static_cast<std::size_t>(written));
        }
        if (::fsync(handle.value) != 0) fail("cannot flush new service file");
    }
#endif
    flush_directory(path.parent_path());
}

void service_write_file(const fs::path& path, std::string_view bytes)
{
    service_no_link(path.parent_path());
    service_no_link(path);
    const auto temporary = fs::path(path.native() + fs::path(".next").native());
    service_no_link(temporary);
    if (fs::exists(temporary)) {
        if (!fs::is_regular_file(temporary)) fail("journal staging path is not a regular file");
        fs::remove(temporary);
    }
#ifdef _WIN32
    {
        Handle handle{CreateFileW(temporary.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW,
                                 FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
        if (handle.value == INVALID_HANDLE_VALUE) fail("cannot create journal staging file");
        while (!bytes.empty()) {
            const auto count = static_cast<DWORD>(std::min(bytes.size(), static_cast<std::size_t>(MAXDWORD)));
            DWORD written = 0;
            if (!WriteFile(handle.value, bytes.data(), count, &written, nullptr) || written != count)
                fail("cannot write journal");
            bytes.remove_prefix(written);
        }
        if (!FlushFileBuffers(handle.value)) fail("cannot flush journal");
    }
    if (!MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        fail("cannot publish journal");
#else
    {
        Handle handle{::open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600)};
        if (handle.value < 0) fail("cannot create journal staging file");
        while (!bytes.empty()) {
            const auto written = ::write(handle.value, bytes.data(), bytes.size());
            if (written < 0 && errno == EINTR) continue;
            if (written <= 0) fail("cannot write journal");
            bytes.remove_prefix(static_cast<std::size_t>(written));
        }
        if (::fsync(handle.value) != 0) fail("cannot flush journal");
    }
    if (::rename(temporary.c_str(), path.c_str()) != 0) fail("cannot publish journal");
#endif
    flush_directory(path.parent_path());
}

struct ServiceLease::State {
    fs::path directory;
    Handle lock;
    explicit State(const fs::path& project) : directory(project / ".local" / "diffzilla" / "service")
    {
        detail::directory(project / ".local");
        detail::directory(project / ".local" / "diffzilla");
        detail::directory(directory);
        detail::directory(directory / "operations");
        const auto path = directory / "lease";
        service_no_link(path);
#ifdef _WIN32
        lock.value = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (lock.value == INVALID_HANDLE_VALUE) fail("cannot open service lease");
        OVERLAPPED overlap{};
        if (!LockFileEx(lock.value, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &overlap))
            throw ServiceError(ServiceErrorCode::ProjectBusy, "another service host owns this project");
#else
        lock.value = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (lock.value < 0) fail("cannot open service lease");
        if (::flock(lock.value, LOCK_EX | LOCK_NB) != 0)
            throw ServiceError(ServiceErrorCode::ProjectBusy, "another service host owns this project");
#endif
    }
};

ServiceLease::ServiceLease(const fs::path& project) : state_(std::make_unique<State>(project)) {}
ServiceLease::~ServiceLease() = default;
const fs::path& ServiceLease::directory() const noexcept { return state_->directory; }

} // namespace diffzilla::detail
