#include "legacy_compiler_path.hpp"
#include <stdexcept>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace diffzilla::build
{
namespace
{
void need(bool value, const char* message)
{
    if (!value)
        throw std::invalid_argument(message);
}
void checkpoint(std::stop_token stop)
{
    if (stop.stop_requested())
        throw TaskCancelled{};
}
} // namespace
bool legacy_msvc_drive_absolute(const std::filesystem::path& path)
{
#ifdef _WIN32
    const auto root = path.root_name().native();
    return path.is_absolute() && root.size() == 2 && root[1] == L':' &&
           ((root[0] >= L'A' && root[0] <= L'Z') || (root[0] >= L'a' && root[0] <= L'z'));
#else
    (void)path;
    return false;
#endif
}
std::filesystem::path legacy_msvc_compiler_path(std::string_view bytes, const std::filesystem::path& cwd,
                                                unsigned codepage, std::stop_token stop)
{
    checkpoint(stop);
#ifdef _WIN32
    namespace fs = std::filesystem;
    need(codepage == 1251, "This compiler path adapter requires the observed code page 1251");
    need(legacy_msvc_drive_absolute(cwd) && cwd.native().size() <= 32767 &&
             cwd.native().find(L'\0') == cwd.native().npos,
         "Compiler path interpretation requires an absolute local-drive cwd without NUL");
    need(!bytes.empty() && bytes.size() <= 32767 && bytes.find('\0') == bytes.npos,
         "Response filename is empty, oversized or contains NUL");
    const auto size =
        MultiByteToWideChar(codepage, MB_ERR_INVALID_CHARS, bytes.data(), static_cast<int>(bytes.size()), nullptr, 0);
    need(size > 0, "Response name is invalid in the recorded compiler code page");
    std::wstring name(static_cast<std::size_t>(size), L'\0');
    need(MultiByteToWideChar(codepage, MB_ERR_INVALID_CHARS, bytes.data(), static_cast<int>(bytes.size()), name.data(),
                             size) == size,
         "Cannot decode response name in the recorded compiler code page");
    need(name.find_first_of(L"\"<>|?*") == name.npos, "Response filename contains unsupported path syntax");
    fs::path path(name);
    if (path.has_root_name())
        need(legacy_msvc_drive_absolute(path),
             "Drive-relative or UNC response filenames need a supported path adapter");
    else if (path.has_root_directory())
        path = cwd.root_name() / path;
    else
        path = cwd / path;
    name = path.native();
    need(name.size() <= 32767 && name.find(L':', 2) == name.npos, "Response filename uses an unsupported namespace");
    // Already absolute: this cannot consult the app's cwd/drive state.
    // DOS normalization precedes any subsequent filesystem link traversal.
    const auto count = GetFullPathNameW(name.c_str(), 0, nullptr, nullptr);
    need(count > 0 && count <= 32768, "Cannot normalize compiler response filename");
    std::wstring normalized(count, L'\0');
    const auto used = GetFullPathNameW(name.c_str(), count, normalized.data(), nullptr);
    need(used > 0 && used < count, "Cannot normalize compiler response filename");
    normalized.resize(used);
    path = fs::path(normalized);
    need(legacy_msvc_drive_absolute(path), "Response filename did not normalize to a local drive path");
    checkpoint(stop);
    return path;
#else
    (void)bytes;
    (void)cwd;
    (void)codepage;
    throw std::invalid_argument("Legacy compiler path interpretation requires Windows");
#endif
}
} // namespace diffzilla::build
