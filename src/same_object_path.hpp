#pragma once
#include <algorithm>
#include <string_view>

namespace diffzilla::detail
{
// Whether `path`, a file, is the object that a module has as `mapped`: a path from a folder that the mapping doesn't give.
constexpr bool same_object_path(std::string_view mapped, std::string_view path) noexcept
{
    const auto plain = [](char c) { return c == '\\' ? '/' : c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; };
    while (mapped.starts_with("./") || mapped.starts_with(".\\")) mapped.remove_prefix(2);
    if (mapped.empty() || mapped.size() > path.size()) return false;
    const auto before = path.size() - mapped.size();
    return std::ranges::equal(mapped, path.substr(before), {}, plain, plain) && (!before || plain(path[before - 1]) == '/' || plain(mapped.front()) == '/');
}
} // namespace diffzilla::detail
