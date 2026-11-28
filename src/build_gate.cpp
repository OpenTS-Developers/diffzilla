#include "build_gate.hpp"
#include <algorithm>
#include <stdexcept>
#include <utility>
#include <vector>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shlobj.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
namespace diffzilla::build
{
std::filesystem::path default_coordination_directory()
{
#ifdef _WIN32
    wchar_t *directory = nullptr;
    const auto result = SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_DONT_VERIFY, nullptr, &directory);
    const std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> local(directory, CoTaskMemFree);
    if (SUCCEEDED(result) && local && *local.get())
        return std::filesystem::path(local.get()) / "diffzilla" / "gui" / "build-locks";
#endif
    return {};
}
namespace
{
void need(bool value, const char* why)
{
    if (!value)
        throw std::invalid_argument(why);
}
#ifdef _WIN32
struct Handle {
    HANDLE value = INVALID_HANDLE_VALUE;
    explicit Handle(HANDLE v = INVALID_HANDLE_VALUE) noexcept : value(v) {}
    ~Handle()
    {
        if (value != INVALID_HANDLE_VALUE)
            CloseHandle(value);
    }
    Handle(Handle&& h) noexcept : value(std::exchange(h.value, INVALID_HANDLE_VALUE)) {}
    Handle& operator=(const Handle&) = delete;
    Handle(const Handle&) = delete;
};
bool ordinary(HANDLE h, bool directory) noexcept
{
    BY_HANDLE_FILE_INFORMATION info{};
    return h != INVALID_HANDLE_VALUE && GetFileType(h) == FILE_TYPE_DISK && GetFileInformationByHandle(h, &info) &&
           !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
           bool(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == directory;
}
#else
struct Handle {
    int value = -1;
    explicit Handle(int v = -1) noexcept : value(v) {}
    ~Handle()
    {
        if (value >= 0)
            close(value);
    }
    Handle(Handle&& h) noexcept : value(std::exchange(h.value, -1)) {}
    Handle& operator=(const Handle&) = delete;
    Handle(const Handle&) = delete;
};
#endif
void path(const std::filesystem::path& root)
{
    const auto& text = root.native();
    need(root.is_absolute() && text.size() <= 16384 &&
             std::ranges::none_of(text, [](auto c) { return static_cast<unsigned long>(c) < 32UL; }),
         "The build gate requires an absolute path on a local drive within the length limit");
#ifdef _WIN32
    const auto drive = root.root_name().native();
    need(drive.size() == 2 && drive[1] == L':' &&
             ((drive[0] >= L'A' && drive[0] <= L'Z') || (drive[0] >= L'a' && drive[0] <= L'z')) &&
             text.find_first_of(L"\"<>|?*") == text.npos && text.find(L':', 2) == text.npos,
         "The build gate requires a regular path on a local drive");
#endif
    for (const auto& part : root.relative_path()) {
        auto name = part.native();
        need(!name.empty() && part != "." && part != "..", "Ambiguous build-gate directory component");
#ifdef _WIN32
        need(name.back() != L'.' && name.back() != L' ', "Ambiguous build-gate directory suffix");
        for (auto& c : name)
            if (c >= L'a' && c <= L'z')
                c -= L'a' - L'A';
        name.resize(name.find(L'.') == name.npos ? name.size() : name.find(L'.'));
        need(name != L"CON" && name != L"PRN" && name != L"AUX" && name != L"NUL" && name != L"CONIN$" &&
                 name != L"CONOUT$" &&
                 !(name.size() == 4 && (name.starts_with(L"COM") || name.starts_with(L"LPT")) && name[3] >= L'0' &&
                   name[3] <= L'9'),
             "Build-gate directory uses a device name");
#endif
    }
}
} // namespace
struct BuildGateData {
    BuildGateMode mode;
    std::vector<Handle> directories;
    Handle file;
    bool locked = false;
    explicit BuildGateData(BuildGateMode m) : mode(m) {}
    ~BuildGateData()
    {
        if (locked) {
#ifdef _WIN32
            OVERLAPPED offset{};
            UnlockFileEx(file.value, 0, 1, 0, &offset);
#else
            flock(file.value, LOCK_UN);
#endif
        }
    }
};
BuildGateLease::BuildGateLease(std::unique_ptr<BuildGateData> d) noexcept : data_(std::move(d)) {}
BuildGateLease::~BuildGateLease() = default;
BuildGateLease::BuildGateLease(BuildGateLease&&) noexcept = default;
BuildGateLease& BuildGateLease::operator=(BuildGateLease&&) noexcept = default;
bool BuildGateLease::owns_lock() const noexcept { return data_ && data_->locked; }
BuildGateMode BuildGateLease::mode() const noexcept { return data_->mode; }

std::optional<BuildGateLease> try_acquire_build_gate(std::filesystem::path root, BuildGateMode mode,
                                                     const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(mode == BuildGateMode::RealBuild || mode == BuildGateMode::TypeBuild, "Unknown build-gate mode");
    path(root);
    auto data = std::make_unique<BuildGateData>(mode);
#ifdef _WIN32
    auto current = root.root_path();
    const auto pin = [&](const std::filesystem::path& item) {
        detail::task_checkpoint(control);
        need(data->directories.size() < 4096, "Build-gate directory-count limit exceeded");
        Handle h(CreateFileW(item.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                             FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        need(ordinary(h.value, true), "Build-gate parent is missing, nonordinary or reparsed");
        data->directories.push_back(std::move(h));
        detail::task_progress(control, "build-gate-path", data->directories.size());
    };
    pin(current);
    for (const auto& part : root.relative_path()) {
        current /= part;
        pin(current);
    }
    const auto file = root / "all-builds-v1.gate";
    const auto h = CreateFileW(file.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                               OPEN_ALWAYS, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    // Attach before any fallible inspection, so failures release this handle.
    data->file.value = h;
    LARGE_INTEGER size{};
    need(ordinary(h, false) && GetFileSizeEx(h, &size) && size.QuadPart == 0,
         "Build gate is unavailable, reparsed, nonregular or nonempty");
    OVERLAPPED offset{};
    const DWORD flags = LOCKFILE_FAIL_IMMEDIATELY | (mode == BuildGateMode::TypeBuild ? LOCKFILE_EXCLUSIVE_LOCK : 0);
    if (!LockFileEx(h, flags, 0, 1, 0, &offset)) {
        const auto error = GetLastError();
        if (error == ERROR_LOCK_VIOLATION) {
            detail::task_checkpoint(control);
            return {};
        }
        throw std::invalid_argument("Cannot acquire build-gate file lock");
    }
#else
    Handle directory(open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    need(directory.value >= 0, "Cannot open build-gate root");
    for (const auto& part : root.relative_path()) {
        detail::task_checkpoint(control);
        need(data->directories.size() < 4096, "Build-gate directory-count limit exceeded");
        Handle next(openat(directory.value, part.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
        need(next.value >= 0, "Build-gate parent is missing, nonordinary or linked");
        data->directories.push_back(std::move(directory));
        directory.value = std::exchange(next.value, -1);
        detail::task_progress(control, "build-gate-path", data->directories.size());
    }
    data->file.value = openat(directory.value, "all-builds-v1.gate", O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    struct stat info{};
    need(data->file.value >= 0 && fstat(data->file.value, &info) == 0 && S_ISREG(info.st_mode) && info.st_size == 0,
         "Build gate is unavailable, linked, nonregular or nonempty");
    data->directories.push_back(std::move(directory));
    int result;
    do {
        detail::task_checkpoint(control);
        result = flock(data->file.value, LOCK_NB | (mode == BuildGateMode::TypeBuild ? LOCK_EX : LOCK_SH));
    } while (result && errno == EINTR);
    if (result) {
        if (errno == EWOULDBLOCK || errno == EAGAIN) {
            detail::task_checkpoint(control);
            return {};
        }
        throw std::invalid_argument("Cannot acquire build-gate file lock");
    }
#endif
    data->locked = true;
    detail::task_progress(control, "build-gate-acquired", 1, 1);
    return BuildGateLease(std::move(data));
}
} // namespace diffzilla::build
