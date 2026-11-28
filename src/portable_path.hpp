#pragma once

#include "diffzilla/model.hpp"
#include "path_probe.hpp"

#include <filesystem>
#include <limits>
#include <string>
#include <string_view>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace diffzilla::detail {

inline std::string_view portable_path_error(std::string_view path)
{
    if (path.empty() || path.front() == '/' || path.back() == '/'
        || path.find_first_of("\\:<>\"|?*") != path.npos) return "invalid portable relative path";
    std::size_t start = 0;
    while (start < path.size()) {
        const auto slash = path.find('/', start);
        const auto part = path.substr(start, slash == path.npos ? path.size() - start : slash - start);
        if (part.empty() || part == "." || part == ".." || part.back() == '.' || part.back() == ' ')
            return "invalid relative path component";
        for (unsigned char character : part) if (character < 32) return "control character in path";
        auto stem = std::string(part.substr(0, part.find('.')));
        for (auto& character : stem) if (character >= 'a' && character <= 'z') character -= 'a' - 'A';
        if (stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL"
            || stem == "CONIN$" || stem == "CONOUT$"
            || (stem.size() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem.back() >= '0' && stem.back() <= '9')) return "reserved Windows path component";
        if (slash == path.npos) break;
        start = slash + 1;
    }
    return {};
}

inline bool portable_relative_path(std::string_view path)
{
    return portable_path_error(path).empty();
}

#ifdef _WIN32
inline std::wstring path_utf16(std::string_view path)
{
    if (path.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()))
        throw ValidationError("portable path exceeds Windows conversion limits");
    if (path.empty()) return {};
    const auto size = static_cast<int>(path.size());
    const auto count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.data(), size, nullptr, 0);
    if (count == 0) throw ValidationError("portable path is not valid UTF-8");
    std::wstring result(static_cast<std::size_t>(count), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.data(), size, result.data(), count) != count)
        throw ValidationError("portable path UTF-8 conversion failed");
    return result;
}
#endif

struct PortablePathLess {
    using is_transparent = void;
    bool operator()(std::string_view left, std::string_view right) const
    {
#ifdef _WIN32
        const auto a = path_utf16(left), b = path_utf16(right);
        const auto comparison = CompareStringOrdinal(a.data(), static_cast<int>(a.size()),
                                                      b.data(), static_cast<int>(b.size()), TRUE);
        if (comparison == 0) throw ValidationError("Windows ordinal path comparison failed");
        return comparison == CSTR_LESS_THAN;
#else
        // Other hosts apply ASCII case folding to Windows-oriented metadata.
        const auto fold = [](unsigned char value) { return value >= 'A' && value <= 'Z' ? value + 'a' - 'A' : value; };
        const auto count = left.size() < right.size() ? left.size() : right.size();
        for (std::size_t index = 0; index < count; ++index) {
            const auto a = fold(static_cast<unsigned char>(left[index]));
            const auto b = fold(static_cast<unsigned char>(right[index]));
            if (a != b) return a < b;
        }
        return left.size() < right.size();
#endif
    }
};

// The form used for physical file I/O under a project or output root. On
// Windows this is the extended-length form (\\?\ or \\?\UNC\), so paths
// below a deep root are not limited to MAX_PATH; joined components must use
// preferred separators. Logical roots and relative metadata paths are unchanged.
inline std::filesystem::path physical_path(const std::filesystem::path& path)
{
    note_path_probe(path);
    auto absolute = std::filesystem::absolute(path).lexically_normal();
    absolute.make_preferred();
#ifdef _WIN32
    const auto& text = absolute.native();
    if (text.starts_with(L"\\\\?\\") || text.starts_with(L"\\\\.\\")) return absolute;
    if (text.starts_with(L"\\\\")) return std::filesystem::path(L"\\\\?\\UNC\\" + text.substr(2));
    return std::filesystem::path(L"\\\\?\\" + text);
#else
    return absolute;
#endif
}

// The ordinary form of a path that may be extended-length, for walking its
// ancestors: \\?\D:\x becomes D:\x and \\?\UNC\s\x becomes \\s\x.
inline std::filesystem::path logical_path(const std::filesystem::path& path)
{
#ifdef _WIN32
    const auto& text = path.native();
    if (text.starts_with(L"\\\\?\\UNC\\")) return std::filesystem::path(L"\\\\" + text.substr(8));
    if (text.starts_with(L"\\\\?\\")) return std::filesystem::path(text.substr(4));
#endif
    return path;
}

} // namespace diffzilla::detail
