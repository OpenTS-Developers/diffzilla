#include "type_input_capture.hpp"
#include "legacy_compiler_path.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <array>
#include <map>
#include <stdexcept>
#include <tuple>
#include <utility>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace diffzilla::build
{
struct TypeInputSnapshotData {
    std::string plan, fingerprint;
    std::vector<TypeInputFile> files;
    std::size_t retained = 0;
};
TypeInputSnapshot::TypeInputSnapshot(std::shared_ptr<const TypeInputSnapshotData> data) : data_(std::move(data)) {}
const std::string& TypeInputSnapshot::plan_fingerprint() const noexcept { return data_->plan; }
const std::string& TypeInputSnapshot::fingerprint() const noexcept { return data_->fingerprint; }
std::span<const TypeInputFile> TypeInputSnapshot::files() const noexcept { return data_->files; }
std::size_t TypeInputSnapshot::retained_bytes() const noexcept { return data_->retained; }
namespace
{
void need(bool value, const char* why)
{
    if (!value)
        throw std::invalid_argument(why);
}
#ifdef _WIN32
namespace fs = std::filesystem;
struct Handle {
    HANDLE value = INVALID_HANDLE_VALUE;
    explicit Handle(HANDLE v = INVALID_HANDLE_VALUE) : value(v) {}
    ~Handle()
    {
        if (value != INVALID_HANDLE_VALUE)
            CloseHandle(value);
    }
    Handle(Handle&& other) noexcept : value(std::exchange(other.value, INVALID_HANDLE_VALUE)) {}
    Handle& operator=(Handle&& other) noexcept
    {
        if (this != &other) {
            if (value != INVALID_HANDLE_VALUE)
                CloseHandle(value);
            value = std::exchange(other.value, INVALID_HANDLE_VALUE);
        }
        return *this;
    }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
};
void native_path(const fs::path& path)
{
    need(path.native().size() <= 32767 && legacy_msvc_drive_absolute(path) &&
             path.native().find_first_of(L"\0\"<>|?*", 0, 7) == std::wstring::npos &&
             path.native().find(L':', 2) == std::wstring::npos,
         "Use a full path on a local drive with valid Windows path characters and at most 32,767 characters");
    for (const auto& part : path.relative_path()) {
        auto name = part.native();
        need(!name.empty() && name != L"." && name != L".." && name.back() != L'.' && name.back() != L' ' &&
                 std::ranges::none_of(name, [](wchar_t c) { return c < 32; }),
             "Ambiguous type-input path component");
        const auto dot = name.find(L'.');
        name.resize(dot == name.npos ? name.size() : dot);
        for (auto& c : name)
            if (c >= L'a' && c <= L'z')
                c -= L'a' - L'A';
        need(name != L"CON" && name != L"PRN" && name != L"AUX" && name != L"NUL" &&
                 !(name.size() == 4 && (name.starts_with(L"COM") || name.starts_with(L"LPT")) && name[3] >= L'1' &&
                   name[3] <= L'9'),
             "Type input is a DOS device name");
    }
}
// Prefer the complete Win32 file ID; classic 64-bit IDs may be sentinels on ReFS.
std::string identity(HANDLE file, const BY_HANDLE_FILE_INFORMATION& basic)
{
    FILE_ID_INFO id{};
    if (GetFileInformationByHandleEx(file, FileIdInfo, &id, sizeof(id))) {
        need(std::ranges::any_of(id.FileId.Identifier, [](auto b) { return b != 0; }),
             "Filesystem has no usable file identity");
        static constexpr char hex[] = "0123456789abcdef";
        auto out = "128:" + std::to_string(id.VolumeSerialNumber) + ":";
        for (const auto byte : id.FileId.Identifier) {
            out += hex[byte >> 4];
            out += hex[byte & 15];
        }
        return out;
    }
    const auto error = GetLastError();
    need(error == ERROR_INVALID_PARAMETER || error == ERROR_NOT_SUPPORTED || error == ERROR_INVALID_FUNCTION ||
             error == ERROR_INVALID_LEVEL,
         "Cannot query type-input file identity");
    const auto legacy = (std::uint64_t(basic.nFileIndexHigh) << 32) | basic.nFileIndexLow;
    need(legacy && legacy != ~std::uint64_t{}, "Filesystem has no unique classic file identity");
    return "64:" + std::to_string(basic.dwVolumeSerialNumber) + ":" + std::to_string(legacy);
}
void number(detail::Sha256& hash, std::uint64_t n)
{
    char bytes[8];
    for (unsigned i = 0; i < 8; ++i)
        bytes[i] = static_cast<char>((n >> (8 * i)) & 255);
    hash.update(std::string_view(bytes, 8));
}
void frame(detail::Sha256& hash, std::string_view value)
{
    number(hash, value.size());
    hash.update(value);
}
void frame_path(detail::Sha256& hash, const fs::path& path)
{
    number(hash, path.native().size());
    for (const auto c : path.native()) {
        const char bytes[] = {static_cast<char>(unsigned(c) & 255), static_cast<char>((unsigned(c) >> 8) & 255)};
        hash.update(std::string_view(bytes, 2));
    }
}
bool below(const fs::path& path, const fs::path& directory)
{
    auto p = path.begin();
    for (const auto& part : directory) {
        if (p == path.end())
            return false;
        const auto& left = p->native();
        const auto& right = part.native();
        if (CompareStringOrdinal(left.data(), static_cast<int>(left.size()), right.data(),
                                 static_cast<int>(right.size()), TRUE) != CSTR_EQUAL)
            return false;
        ++p;
    }
    return true;
}
#endif
} // namespace
struct TypeInputLeaseData {
    TypeInputSnapshot snapshot;
#ifdef _WIN32
    std::vector<Handle> directories, files;
#endif
    explicit TypeInputLeaseData(TypeInputSnapshot s) : snapshot(std::move(s)) {}
};
TypeInputLease::TypeInputLease(std::unique_ptr<TypeInputLeaseData> data) : data_(std::move(data)) {}
TypeInputLease::~TypeInputLease() = default;
TypeInputLease::TypeInputLease(TypeInputLease&&) noexcept = default;
TypeInputLease& TypeInputLease::operator=(TypeInputLease&&) noexcept = default;
const TypeInputSnapshot& TypeInputLease::snapshot() const noexcept { return data_->snapshot; }
bool same_listed_type_inputs(const TypeInputSnapshot& a, const TypeInputSnapshot& b) noexcept
{
    return a.plan_fingerprint() == b.plan_fingerprint() && a.fingerprint() == b.fingerprint();
}

TypeInputLease capture_listed_type_inputs(const TypeCompilePlan& public_plan, std::span<const TypeDependencyFile> extra,
                                          TypeInputCaptureLimits limits, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto plan = public_plan;
    const TypeInputCaptureLimits maximum;
    need(limits.files <= maximum.files && limits.directories <= maximum.directories &&
             limits.file_bytes <= maximum.file_bytes && limits.input_bytes <= maximum.input_bytes &&
             limits.retained_bytes <= maximum.retained_bytes,
         "Type-input limits can only be lowered");
#ifdef _WIN32
    std::size_t retained = sizeof(TypeInputSnapshotData) + sizeof(TypeInputLeaseData) + 65536 + 1024;
    const auto charge = [&](std::size_t amount) {
        need(retained <= limits.retained_bytes && amount <= limits.retained_bytes - retained,
             "Type-input memory limit exceeded");
        retained += amount;
    };
    charge(0);
    auto state = std::make_shared<TypeInputSnapshotData>();
    state->plan = plan.fingerprint();
    std::vector<TypeDependencyFile> requests;
    const auto add = [&](TypeInputRole role, const fs::path& path) {
        detail::task_checkpoint(control);
        need(path.native().size() <= 32767, "Type-input path length exceeded");
        need(requests.size() < limits.files, "Type-input file-count limit exceeded");
        charge(sizeof(TypeDependencyFile) * 4 + path.native().size() * 8 + 256);
        native_path(path);
        need(!below(path, plan.directory()), "A type input cannot be one of its own private outputs");
        requests.push_back({role, path});
    };
    // Copy all declarations before any progress callbacks.
    need(extra.size() <= limits.files, "Type-input declaration limit exceeded");
    for (const auto& file : extra) {
        need(file.role == TypeInputRole::Header || file.role == TypeInputRole::CompilerSupport,
             "Only header/support extras may be declared");
        add(file.role, file.path);
    }
    const auto& command = plan.command().specification().process;
    add(TypeInputRole::Compiler, command.executable);
    for (const auto& resource : plan.inventory().resources())
        if (resource.kind == CompileResourceKind::Source || resource.kind == CompileResourceKind::ForcedInclude) {
            charge((resource.path.size() + command.working_directory->native().size()) * 8 + 256);
            add(resource.kind == CompileResourceKind::Source ? TypeInputRole::Source : TypeInputRole::ForcedInclude,
                legacy_msvc_compiler_path(resource.path, *command.working_directory, 1251,
                                          control ? control->stop_token : std::stop_token{}));
        }
    std::ranges::sort(requests,
                      [](const auto& a, const auto& b) { return std::tie(a.role, a.path) < std::tie(b.role, b.path); });
    for (std::size_t i = 1; i < requests.size(); ++i)
        need(requests[i - 1].role != requests[i].role || requests[i - 1].path != requests[i].path,
             "Duplicate type-input role/path declaration");
    auto lease = std::make_unique<TypeInputLeaseData>(TypeInputSnapshot(state));
    std::map<fs::path, std::size_t> directories;
    struct Content {
        std::string sha;
        std::uint64_t size, time;
    };
    std::map<std::string, Content> contents;
    std::uint64_t bytes = 0;
    std::vector<char> buffer(65536);
    for (const auto& request : requests) {
        detail::task_checkpoint(control);
        fs::path current = request.path.root_path();
        const auto pin = [&](const fs::path& path) {
            if (directories.contains(path))
                return;
            need(directories.size() < limits.directories, "Type-input directory limit exceeded");
            charge(sizeof(Handle) * 4 + path.native().size() * 4 + 256);
            // Attribute-only handles do not enforce share restrictions.
            Handle handle(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                      OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                                      nullptr));
            BY_HANDLE_FILE_INFORMATION info{};
            need(handle.value != INVALID_HANDLE_VALUE && GetFileType(handle.value) == FILE_TYPE_DISK &&
                     GetFileInformationByHandle(handle.value, &info) &&
                     (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
                     !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT),
                 "Could not open and lock the type input folder. The folder cannot be a link");
            directories.emplace(path, lease->directories.size());
            lease->directories.push_back(std::move(handle));
            detail::task_progress(control, "type-input-path", lease->directories.size());
        };
        pin(current);
        for (const auto& part : request.path.parent_path().relative_path()) {
            detail::task_checkpoint(control);
            current /= part;
            pin(current);
        }
        Handle file(CreateFileW(request.path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
        if (file.value == INVALID_HANDLE_VALUE && request.role == TypeInputRole::Compiler) {
            const auto error = GetLastError();
            need(error != ERROR_SHARING_VIOLATION && error != ERROR_LOCK_VIOLATION,
                 "The program is in use by another process. Close it and build again.");
        }
        BY_HANDLE_FILE_INFORMATION info{};
        need(file.value != INVALID_HANDLE_VALUE && GetFileType(file.value) == FILE_TYPE_DISK &&
                 GetFileInformationByHandle(file.value, &info) &&
                 !(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)),
             "Could not open and lock the type input file. The file cannot be a link");
        const auto size = (std::uint64_t(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
        const auto time =
            (std::uint64_t(info.ftLastWriteTime.dwHighDateTime) << 32) | info.ftLastWriteTime.dwLowDateTime;
        need(size <= limits.file_bytes, "Type-input file-byte limit exceeded");
        const auto id = identity(file.value, info);
        std::string digest;
        if (const auto known = contents.find(id); known != contents.end()) {
            need(known->second.size == size && known->second.time == time, "Aliased type input changed while being read");
            digest = known->second.sha;
        } else {
            need(size <= limits.input_bytes - bytes, "Type-input aggregate byte limit exceeded");
            detail::Sha256 hash;
            for (std::uint64_t at = 0; at < size;) {
                detail::task_checkpoint(control);
                const auto amount = static_cast<DWORD>((std::min)(std::uint64_t(buffer.size()), size - at));
                DWORD got = 0;
                need(ReadFile(file.value, buffer.data(), amount, &got, nullptr) && got == amount,
                     "Cannot read complete type input");
                hash.update(std::string_view(buffer.data(), got));
                at += got;
            }
            DWORD got = 0;
            char last{};
            need(ReadFile(file.value, &last, 1, &got, nullptr) && got == 0, "Type input grew while being read");
            BY_HANDLE_FILE_INFORMATION after{};
            need(GetFileInformationByHandle(file.value, &after) && after.nFileSizeHigh == info.nFileSizeHigh &&
                     after.nFileSizeLow == info.nFileSizeLow &&
                     after.ftLastWriteTime.dwHighDateTime == info.ftLastWriteTime.dwHighDateTime &&
                     after.ftLastWriteTime.dwLowDateTime == info.ftLastWriteTime.dwLowDateTime,
                 "Type input changed while being read");
            digest = hash.finish();
            bytes += size;
            charge(256 + id.size() * 4);
            contents.emplace(id, Content{digest, size, time});
        }
        charge(sizeof(TypeInputFile) * 4 + sizeof(Handle) * 2 + request.path.native().size() * 4 + id.size() * 2 + 256);
        state->files.push_back({request.role, request.path, std::move(digest), id, size, time});
        lease->files.push_back(std::move(file));
        detail::task_progress(control, "type-input-capture", state->files.size(), requests.size());
    }
    detail::Sha256 hash;
    frame(hash, "listed-type-inputs/v1");
    frame(hash, state->plan);
    for (const auto& file : state->files) {
        number(hash, static_cast<unsigned>(file.role));
        frame_path(hash, file.path);
        frame(hash, file.physical_identity);
        number(hash, file.size);
        number(hash, file.last_write);
        frame(hash, file.sha256);
    }
    state->fingerprint = hash.finish();
    state->retained = retained;
    detail::task_checkpoint(control);
    return TypeInputLease(std::move(lease));
#else
    (void)plan;
    (void)extra;
    throw std::invalid_argument("Type-input read leases require Windows");
#endif
}
} // namespace diffzilla::build
