#include "legacy_compiler_path.hpp"
#include "output_reads.hpp"
#include "sha256.hpp"
#include "type_output_capture.hpp"
#include <algorithm>
#include <array>
#include <bit>
#include <stdexcept>
#include <utility>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winternl.h>
#endif

namespace diffzilla::build
{
namespace
{
void need(bool value, const char* why)
{
    if (!value)
        throw std::invalid_argument(why);
}
#ifdef _WIN32
namespace fs = std::filesystem;
constexpr DWORD write_sharing = FILE_SHARE_READ | FILE_SHARE_WRITE;
constexpr DWORD all_sharing = write_sharing | FILE_SHARE_DELETE;
struct Handle {
    HANDLE value = INVALID_HANDLE_VALUE;
    explicit Handle(HANDLE v = INVALID_HANDLE_VALUE) noexcept : value(v) {}
    ~Handle() { reset(); }
    Handle(Handle&& other) noexcept : value(std::exchange(other.value, INVALID_HANDLE_VALUE)) {}
    Handle& operator=(Handle&& other) noexcept
    {
        if (this != &other) {
            reset();
            value = std::exchange(other.value, INVALID_HANDLE_VALUE);
        }
        return *this;
    }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    explicit operator bool() const noexcept { return value && value != INVALID_HANDLE_VALUE; }
    void reset() noexcept
    {
        if (*this)
            CloseHandle(value);
        value = INVALID_HANDLE_VALUE;
    }
};
bool ordinary(HANDLE h, bool directory) noexcept
{
    BY_HANDLE_FILE_INFORMATION info{};
    return GetFileType(h) == FILE_TYPE_DISK && GetFileInformationByHandle(h, &info) &&
           !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
           bool(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == directory;
}
bool same_object(HANDLE a, HANDLE b) noexcept
{
    FILE_ID_INFO left{}, right{};
    return GetFileInformationByHandleEx(a, FileIdInfo, &left, sizeof(left)) &&
           GetFileInformationByHandleEx(b, FileIdInfo, &right, sizeof(right)) &&
           left.VolumeSerialNumber == right.VolumeSerialNumber &&
           std::ranges::any_of(left.FileId.Identifier, [](auto c) { return c != 0; }) &&
           std::ranges::equal(left.FileId.Identifier, right.FileId.Identifier);
}
std::string identity(HANDLE h)
{
    FILE_ID_INFO info{};
    need(GetFileInformationByHandleEx(h, FileIdInfo, &info, sizeof(info)) &&
             std::ranges::any_of(info.FileId.Identifier, [](auto c) { return c != 0; }),
         "Private type outputs require a complete file identity");
    static constexpr char hex[] = "0123456789abcdef";
    auto result = "128:" + std::to_string(info.VolumeSerialNumber) + ":";
    for (const auto c : info.FileId.Identifier) {
        result += hex[c >> 4];
        result += hex[c & 15];
    }
    return result;
}
std::wstring final_path(HANDLE h)
{
    const auto count = GetFinalPathNameByHandleW(h, nullptr, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_GUID);
    need(count && count <= 32768, "Cannot identify private type-output parent");
    std::wstring result(count, L'\0');
    const auto used = GetFinalPathNameByHandleW(h, result.data(), count, FILE_NAME_NORMALIZED | VOLUME_NAME_GUID);
    need(used && used < count, "Cannot identify private type-output parent");
    result.resize(used);
    return result;
}
bool at_path(HANDLE h, std::wstring_view expected) noexcept
{
    std::array<wchar_t, 32768> buffer{};
    const auto used = GetFinalPathNameByHandleW(h, buffer.data(), static_cast<DWORD>(buffer.size()),
                                                FILE_NAME_NORMALIZED | VOLUME_NAME_GUID);
    return used && used < buffer.size() && used == expected.size() &&
           CompareStringOrdinal(buffer.data(), static_cast<int>(used), expected.data(),
                                static_cast<int>(expected.size()), TRUE) == CSTR_EQUAL;
}
struct Owned {
    fs::path path;
    std::wstring expected, name;
    Handle guard, reference;
    bool created = false, marked = false;
};
bool delete_owned(Owned& owned, bool directory, DWORD& error) noexcept
{
    if (!owned.created || owned.marked)
        return true;
    if (!owned.reference && owned.guard) {
        // The creator guard still denies namespace replacement. A fallback
        // reference must identify the same object before it can be used.
        Handle candidate(CreateFileW(owned.path.c_str(), FILE_READ_ATTRIBUTES, all_sharing, nullptr, OPEN_EXISTING,
                                     FILE_FLAG_OPEN_REPARSE_POINT | (directory ? FILE_FLAG_BACKUP_SEMANTICS : 0),
                                     nullptr));
        if (candidate && same_object(candidate.value, owned.guard.value))
            owned.reference = std::move(candidate);
    }
    if (!owned.reference) {
        error = ERROR_INVALID_HANDLE;
        return false;
    }
    owned.guard.reset();
    // ReOpenFile refuses directories on the observed Windows host. A directory
    // pathname locates a candidate only: the live original reference prevents
    // ID reuse, and the candidate must match it before deletion is authorized.
    Handle deletion(directory
                        ? CreateFileW(owned.path.c_str(), DELETE | FILE_READ_ATTRIBUTES, FILE_SHARE_READ, nullptr,
                                      OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)
                        : ReOpenFile(owned.reference.value, DELETE | FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
                                     FILE_FLAG_OPEN_REPARSE_POINT));
    // Delete access without delete/write sharing pins the candidate throughout
    // the identity and location checks and the deletion operation.
    if (!deletion) {
        error = GetLastError();
        return false;
    }
    if (!same_object(deletion.value, owned.reference.value) || !ordinary(deletion.value, directory)) {
        error = ERROR_FILE_INVALID;
        return false;
    }
    if (!at_path(deletion.value, owned.expected)) {
        error = ERROR_BAD_PATHNAME;
        return false;
    }
    FILE_DISPOSITION_INFO info{TRUE};
    if (!SetFileInformationByHandle(deletion.value, FileDispositionInfo, &info, sizeof(info))) {
        error = GetLastError();
        return false;
    }
    owned.marked = true;
    owned.reference.reset();
    return true;
}
void reference(Owned& owned, bool directory)
{
    owned.reference =
        Handle(CreateFileW(owned.path.c_str(), FILE_READ_ATTRIBUTES, all_sharing, nullptr, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT | (directory ? FILE_FLAG_BACKUP_SEMANTICS : 0), nullptr));
    need(owned.reference && ordinary(owned.reference.value, directory) &&
             same_object(owned.guard.value, owned.reference.value) && at_path(owned.reference.value, owned.expected),
         "Could not verify and lock the temporary type output at the path where it was created");
}
void path(const fs::path& p)
{
    need(legacy_msvc_drive_absolute(p) && p.native().size() <= 16384 &&
             std::ranges::all_of(p.native(), [](wchar_t c) { return c >= 32 && c < 127; }) &&
             p.native().find_first_of(L"\"<>|?*") == std::wstring::npos &&
             p.native().find(L':', 2) == std::wstring::npos,
         "Use a full Windows path on a local drive with valid ASCII path characters and at most 16,384 characters");
    for (const auto& part : p.relative_path()) {
        auto name = part.native();
        need(!name.empty() && name != L"." && name != L".." && name.back() != L'.' && name.back() != L' ',
             "Ambiguous private type-output directory component");
        name.resize(name.find(L'.') == name.npos ? name.size() : name.find(L'.'));
        for (auto& c : name)
            if (c >= L'a' && c <= L'z')
                c -= L'a' - L'A';
        need(name != L"CON" && name != L"PRN" && name != L"AUX" && name != L"NUL" &&
                 !(name.size() == 4 && (name.starts_with(L"COM") || name.starts_with(L"LPT")) && name[3] >= L'0' &&
                   name[3] <= L'9'),
             "Private type-output path contains a DOS device name");
    }
}
void fresh_directory(Owned& owned, HANDLE parent)
{
    const auto module = GetModuleHandleW(L"ntdll.dll");
    const auto address = module ? GetProcAddress(module, "NtCreateFile") : nullptr;
    need(address != nullptr, "Atomic private-directory creation is unavailable");
    const auto create = std::bit_cast<decltype(&NtCreateFile)>(address);
    UNICODE_STRING name{};
    name.Buffer = owned.name.data();
    name.Length = static_cast<USHORT>(owned.name.size() * sizeof(wchar_t));
    name.MaximumLength = name.Length;
    OBJECT_ATTRIBUTES attributes{};
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = parent;
    attributes.ObjectName = &name;
    attributes.Attributes = 0x40 | 0x1000; // OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE
    IO_STATUS_BLOCK status{};
    HANDLE raw = nullptr;
    constexpr ULONG create_only = 2, directory_file = 1, synchronous_nonalert = 0x20;
    const auto result = create(&raw, FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                               &attributes, &status, nullptr, FILE_ATTRIBUTE_NORMAL, write_sharing, create_only,
                               directory_file | synchronous_nonalert, nullptr, 0);
    Handle handle(raw);
    need(result >= 0 && handle, "Cannot create a new private type directory without replacing an existing directory");
    owned.guard = std::move(handle);
    owned.created = true;
    need(status.Information == 2 && ordinary(owned.guard.value, true), "A private type directory already exists at this path");
    reference(owned, true);
}
struct Find {
    HANDLE value = INVALID_HANDLE_VALUE;
    ~Find()
    {
        if (value != INVALID_HANDLE_VALUE)
            FindClose(value);
    }
};
void exact_entries(const Owned& directory, std::span<const Owned> files, const NativeTaskControl* control)
{
    WIN32_FIND_DATAW entry{};
    const auto pattern = directory.path / L"*";
    Find find;
    find.value = FindFirstFileW(pattern.c_str(), &entry);
    need(find.value != INVALID_HANDLE_VALUE, "Cannot enumerate private type outputs");
    std::size_t count = 0;
    do {
        detail::task_checkpoint(control);
        const std::wstring_view name(entry.cFileName);
        if (name == L"." || name == L"..")
            continue;
        need(++count <= files.size() &&
                 !(entry.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) &&
                 std::ranges::any_of(files, [&](const auto& file) { return file.name == name; }),
             "Private type-output directory contains a foreign entry");
    } while (FindNextFileW(find.value, &entry));
    need(GetLastError() == ERROR_NO_MORE_FILES && count == files.size(), "Private type-output set is incomplete");
}
#endif
} // namespace
struct TypeOutputWorkspaceData {
    TypeCompilePlan plan;
    std::vector<TypeOutputFile> files;
    std::size_t retained = 0;
    bool active = false;
#ifdef _WIN32
    std::vector<Handle> parents;
    Owned directory;
    std::vector<Owned> owned;
    TypeOutputCleanup cleanup() noexcept
    {
        active = false;
        TypeOutputCleanup result;
        for (auto& file : owned) {
            if (!file.created)
                continue;
            DWORD error = 0;
            if (delete_owned(file, false, error))
                ++result.files_marked_for_deletion;
            else {
                ++result.files_retained;
                if (!result.first_system_error)
                    result.first_system_error = error;
            }
        }
        // Retain the directory guard until all live file references are done.
        if (!result.files_retained) {
            DWORD error = 0;
            result.directory_marked_for_deletion = delete_owned(directory, true, error);
            if (!result.directory_marked_for_deletion && !result.first_system_error)
                result.first_system_error = error;
        }
        if (result.directory_marked_for_deletion)
            parents.clear();
        return result;
    }
    ~TypeOutputWorkspaceData() { (void)cleanup(); }
#else
    TypeOutputCleanup cleanup() noexcept { return {0, 0, true}; }
#endif
    explicit TypeOutputWorkspaceData(TypeCompilePlan p) : plan(std::move(p)) {}
};
TypeOutputWorkspace::TypeOutputWorkspace(std::unique_ptr<TypeOutputWorkspaceData> data) noexcept
    : data_(std::move(data))
{
}
TypeOutputWorkspace::~TypeOutputWorkspace() = default;
TypeOutputWorkspace::TypeOutputWorkspace(TypeOutputWorkspace&&) noexcept = default;
TypeOutputWorkspace& TypeOutputWorkspace::operator=(TypeOutputWorkspace&&) noexcept = default;
const TypeCompilePlan& TypeOutputWorkspace::plan() const noexcept { return data_->plan; }
std::span<const TypeOutputFile> TypeOutputWorkspace::files() const noexcept
{
    return data_ ? std::span<const TypeOutputFile>(data_->files) : std::span<const TypeOutputFile>{};
}
std::size_t TypeOutputWorkspace::retained_bytes() const noexcept { return data_ ? data_->retained : 0; }
bool TypeOutputWorkspace::active() const noexcept { return data_ && data_->active; }
TypeOutputCleanup TypeOutputWorkspace::cleanup() noexcept
{
    return data_ ? data_->cleanup() : TypeOutputCleanup{0, 0, true};
}

TypeOutputWorkspace create_type_output_workspace(const TypeCompilePlan& public_plan, TypeOutputWorkspaceLimits limits,
                                                 const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    const auto plan = public_plan;
    const TypeOutputWorkspaceLimits maximum;
    need(limits.files <= maximum.files && limits.directories <= maximum.directories &&
             limits.retained_bytes <= maximum.retained_bytes,
         "Private type-workspace limits can only be lowered");
#ifdef _WIN32
    need(plan.capture().codepage() == 1251 && GetACP() == 1251,
         "Private type workspace requires its Windows ACP1251 adapter");
    path(plan.directory());
    auto data = std::make_unique<TypeOutputWorkspaceData>(plan);
    std::size_t used = sizeof(TypeOutputWorkspaceData) + plan.retained_bytes() + 65536;
    const auto charge = [&](std::size_t amount) {
        need(used <= limits.retained_bytes && amount <= limits.retained_bytes - used,
             "Private type-workspace memory budget exceeded");
        used += amount;
    };
    charge(0);
    data->directory.path = plan.directory();
    data->directory.name = plan.directory().filename().native();
    charge(plan.directory().native().size() * 12 + 1024);
    for (const auto& resource : plan.inventory().resources()) {
        detail::task_checkpoint(control);
        if (resource.access == CompileResourceAccess::Read)
            continue;
        need(data->files.size() < limits.files, "Private type-workspace file-count budget exceeded");
        const wchar_t* name = resource.kind == CompileResourceKind::Object    ? L"types.obj"
                              : resource.kind == CompileResourceKind::Browse  ? L"types.sbr"
                              : resource.kind == CompileResourceKind::Listing ? L"types.asm"
                              : resource.kind == CompileResourceKind::Pch     ? L"types.pch"
                                                                              : nullptr;
        need(name && resource.access == CompileResourceAccess::Write, "Unsupported private type-output resource");
        auto expected = plan.directory() / name;
        const auto spelled =
            legacy_msvc_compiler_path(resource.path, *plan.command().specification().process.working_directory, 1251,
                                      control ? control->stop_token : std::stop_token{});
        need(spelled == expected, "Private type-output layout differs from its supported adapter");
        need(std::ranges::none_of(data->files, [&](const auto& f) { return f.path == expected; }),
             "Duplicate private type-output path");
        charge(4 * (sizeof(TypeOutputFile) + sizeof(Owned)) + expected.native().size() * 12 + 1024);
        data->files.push_back({resource.kind, expected, {}});
        Owned owned;
        owned.path = std::move(expected);
        owned.name = name;
        data->owned.push_back(std::move(owned));
    }
    need(!data->files.empty(), "Private type workspace has no recognized outputs");
    const auto parent = plan.directory().parent_path();
    fs::path current = parent.root_path();
    const auto pin = [&](const fs::path& p) {
        detail::task_checkpoint(control);
        need(data->parents.size() < limits.directories, "Private type-workspace directory-count budget exceeded");
        charge(p.native().size() * 4 + sizeof(Handle) * 4 + 256);
        Handle handle(CreateFileW(p.c_str(), GENERIC_READ | FILE_TRAVERSE, write_sharing, nullptr, OPEN_EXISTING,
                                  FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        need(handle && ordinary(handle.value, true), "Private type-output parent is missing, nonordinary or reparsed");
        data->parents.push_back(std::move(handle));
        detail::task_progress(control, "type-output-path", data->parents.size());
    };
    pin(current);
    for (const auto& part : parent.relative_path()) {
        current /= part;
        pin(current);
    }
    auto base = final_path(data->parents.back().value);
    charge(base.size() * 4 + 1024);
    if (!base.ends_with(L'\\'))
        base += L'\\';
    data->directory.expected = base + data->directory.name;
    for (auto& file : data->owned) {
        file.expected = data->directory.expected + L"\\" + file.name;
        charge(file.expected.size() * 4 + 512);
    }
    detail::task_checkpoint(control);
    fresh_directory(data->directory, data->parents.back().value);
    detail::task_progress(control, "type-output-directory", 1, 1);
    for (std::size_t i = 0; i < data->owned.size(); ++i) {
        detail::task_checkpoint(control);
        auto& file = data->owned[i];
        file.guard = Handle(CreateFileW(file.path.c_str(), GENERIC_READ, write_sharing, nullptr, CREATE_NEW,
                                        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        need(bool(file.guard), "Cannot create private type output without replacement");
        file.created = true;
        need(ordinary(file.guard.value, false), "Created private type output is not a regular file");
        reference(file, false);
        data->files[i].physical_identity = identity(file.reference.value);
        detail::task_progress(control, "type-output-file", i + 1, data->owned.size());
    }
    detail::task_progress(control, "type-output-ready", data->files.size(), data->files.size());
    exact_entries(data->directory, data->owned, control);
    data->retained = used;
    data->active = true;
    return TypeOutputWorkspace(std::move(data));
#else
    (void)plan;
    throw std::invalid_argument("Private type-output workspaces require the Windows adapter");
#endif
}

struct FrozenTypeOutputsData {
    std::string plan, command, fingerprint;
    TypeInputSnapshot inputs;
    std::vector<CapturedTypeOutput> files;
    TypeOutputCleanup cleanup;
    std::size_t retained = 0;
    explicit FrozenTypeOutputsData(TypeInputSnapshot s) : inputs(std::move(s)) {}
};
FrozenTypeOutputs::FrozenTypeOutputs(std::shared_ptr<const FrozenTypeOutputsData> d) : data_(std::move(d)) {}
const std::string& FrozenTypeOutputs::plan_fingerprint() const noexcept { return data_->plan; }
const std::string& FrozenTypeOutputs::command_fingerprint() const noexcept { return data_->command; }
const std::string& FrozenTypeOutputs::fingerprint() const noexcept { return data_->fingerprint; }
const TypeInputSnapshot& FrozenTypeOutputs::listed_inputs() const noexcept { return data_->inputs; }
std::span<const CapturedTypeOutput> FrozenTypeOutputs::files() const noexcept { return data_->files; }
const TypeOutputCleanup& FrozenTypeOutputs::cleanup() const noexcept { return data_->cleanup; }
std::size_t FrozenTypeOutputs::retained_bytes() const noexcept { return data_->retained; }

FrozenTypeOutputs freeze_type_outputs(TypeOutputWorkspace owner, TypeInputSnapshot inputs,
                                      TypeOutputCaptureLimits limits, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(owner.active(), "Type-output workspace is inactive");
    need(inputs.plan_fingerprint() == owner.plan().fingerprint(), "Listed inputs bind a different type plan");
    const TypeOutputCaptureLimits maximum;
    need(limits.file_bytes <= maximum.file_bytes && limits.output_bytes <= maximum.output_bytes &&
             limits.retained_bytes <= maximum.retained_bytes,
         "Type-output input limits can only be lowered");
#ifdef _WIN32
    auto state = std::make_shared<FrozenTypeOutputsData>(std::move(inputs));
    std::size_t used = sizeof(FrozenTypeOutputsData) + owner.retained_bytes() + state->inputs.retained_bytes() + 65536;
    const auto charge = [&](std::size_t n) {
        need(used <= limits.retained_bytes && n <= limits.retained_bytes - used,
             "The type output exceeded the memory limit");
        used += n;
    };
    charge(0);
    state->plan = owner.plan().fingerprint();
    state->command = owner.plan().command().fingerprint();
    auto& workspace = *owner.data_;
    need(workspace.owned.size() <= 3 && workspace.owned.size() == workspace.files.size(),
         "Private type-output set is invalid");
    state->files.reserve(workspace.owned.size());
    {
        std::array<Handle, 3> readers;
        std::array<BY_HANDLE_FILE_INFORMATION, 3> metadata{};
        std::uint64_t total = 0;
        // Seal every output before any callback or byte read. A writer holding
        // any alias makes this read-only admission fail, never a mixed snapshot.
        for (std::size_t i = 0; i < workspace.owned.size(); ++i) {
            detail::task_checkpoint(control);
            const auto& file = workspace.owned[i];
            readers[i] = Handle(ReOpenFile(file.reference.value, GENERIC_READ, FILE_SHARE_READ,
                                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN));
            auto& info = metadata[i];
            need(readers[i] && ordinary(readers[i].value, false) &&
                     same_object(readers[i].value, file.reference.value) && at_path(readers[i].value, file.expected) &&
                     GetFileInformationByHandle(readers[i].value, &info) && info.nNumberOfLinks == 1,
                 "Cannot freeze original private output: backing changed, aliased or still being written");
            const auto size = (std::uint64_t(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
            need(size <= limits.file_bytes && size <= limits.output_bytes - total,
                 "Type outputs exceeded the byte limit");
            total += size;
            charge(static_cast<std::size_t>(size) + sizeof(CapturedTypeOutput) * 4 + file.path.native().size() * 8 +
                   1024);
            state->files.push_back(
                {workspace.files[i].kind,
                 file.path,
                 identity(readers[i].value),
                 {},
                 (std::uint64_t(info.ftLastWriteTime.dwHighDateTime) << 32) | info.ftLastWriteTime.dwLowDateTime,
                 {}});
        }
        exact_entries(workspace.directory, workspace.owned, control);
        detail::task_progress(control, "type-output-sealed", workspace.owned.size(), workspace.owned.size());
        for (std::size_t i = 0; i < state->files.size(); ++i) {
            auto& file = state->files[i];
            const auto& info = metadata[i];
            const auto size = (std::uint64_t(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
            file.bytes.resize(static_cast<std::size_t>(size));
            // The compiled object is counted once, however many chunks it takes.
            if (file.kind == CompileResourceKind::Object)
                diffzilla::detail::note_output_read(diffzilla::detail::OutputRead::Object, file.path);
            detail::Sha256 digest;
            for (std::size_t at = 0; at < file.bytes.size();) {
                detail::task_checkpoint(control);
                const auto amount = static_cast<DWORD>((std::min)(std::size_t(65536), file.bytes.size() - at));
                DWORD got = 0;
                need(ReadFile(readers[i].value, file.bytes.data() + at, amount, &got, nullptr) && got == amount,
                     "Cannot read complete frozen type output");
                digest.update(std::span<const std::byte>(file.bytes).subspan(at, got));
                at += got;
                detail::task_progress(control, "type-output-read", at, file.bytes.size());
            }
            char extra{};
            DWORD got = 0;
            BY_HANDLE_FILE_INFORMATION after{};
            need(ReadFile(readers[i].value, &extra, 1, &got, nullptr) && !got &&
                     GetFileInformationByHandle(readers[i].value, &after) && after.nNumberOfLinks == 1 &&
                     after.nFileSizeHigh == info.nFileSizeHigh && after.nFileSizeLow == info.nFileSizeLow &&
                     after.ftLastWriteTime.dwHighDateTime == info.ftLastWriteTime.dwHighDateTime &&
                     after.ftLastWriteTime.dwLowDateTime == info.ftLastWriteTime.dwLowDateTime &&
                     at_path(readers[i].value, workspace.owned[i].expected),
                 "Frozen type output changed while being read");
            file.sha256 = digest.finish();
        }
        detail::task_progress(control, "type-output-captured", state->files.size(), state->files.size());
        exact_entries(workspace.directory, workspace.owned, control);
        for (std::size_t i = 0; i < state->files.size(); ++i) {
            BY_HANDLE_FILE_INFORMATION after{};
            const auto& info = metadata[i];
            need(GetFileInformationByHandle(readers[i].value, &after) && after.nNumberOfLinks == 1 &&
                     after.nFileSizeHigh == info.nFileSizeHigh && after.nFileSizeLow == info.nFileSizeLow &&
                     after.ftLastWriteTime.dwHighDateTime == info.ftLastWriteTime.dwHighDateTime &&
                     after.ftLastWriteTime.dwLowDateTime == info.ftLastWriteTime.dwLowDateTime &&
                     at_path(readers[i].value, workspace.owned[i].expected),
                 "Frozen output backing changed before publication");
        }
        // Readers close before deletion so the cleanup report reflects its own
        // resources, not these temporary capture handles.
    }
    detail::Sha256 digest;
    const auto number = [&](std::uint64_t n) {
        char bytes[8];
        for (unsigned i = 0; i < 8; ++i)
            bytes[i] = static_cast<char>((n >> (i * 8)) & 255);
        digest.update(std::string_view(bytes, 8));
    };
    const auto frame = [&](std::string_view s) {
        number(s.size());
        digest.update(s);
    };
    frame("frozen-listed-type-outputs/v1");
    frame(state->plan);
    frame(state->command);
    frame(state->inputs.fingerprint());
    for (const auto& file : state->files) {
        number(static_cast<unsigned>(file.kind));
        number(file.path.native().size());
        for (const auto c : file.path.native()) {
            const char pair[] = {static_cast<char>(unsigned(c) & 255), static_cast<char>((unsigned(c) >> 8) & 255)};
            digest.update(std::string_view(pair, 2));
        }
        frame(file.physical_identity);
        number(file.last_write);
        number(file.bytes.size());
        frame(file.sha256);
    }
    state->fingerprint = digest.finish();
    state->retained = used;
    detail::task_checkpoint(control);
    state->cleanup = owner.cleanup();
    return FrozenTypeOutputs(std::move(state));
#else
    (void)inputs;
    throw std::invalid_argument("Frozen private type outputs require the Windows adapter");
#endif
}

} // namespace diffzilla::build
