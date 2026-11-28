#pragma once

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <filesystem>

namespace diffzilla::detail {

// Fresh positive evidence for an ordinary Windows entry, not an access or
// identity check. No attributes are retained. False requires the caller's
// existing missing/error/reparse handling; it does not mean the path is a link.
inline bool has_non_reparse_attributes(const std::filesystem::path& path)
{
    const auto attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && !(attributes & FILE_ATTRIBUTE_REPARSE_POINT);
}

} // namespace diffzilla::detail
#endif
