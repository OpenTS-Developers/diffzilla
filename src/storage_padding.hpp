#pragma once
#include <cstddef>
#include <span>

namespace diffzilla::detail {
bool comparison_padding(std::span<const std::byte> bytes);
// The existing strict v1/v2 grammar. Comparison-only storage deliberately has
// a separate, broader recognizer; neither grammar discovers function bounds.
inline bool strict_storage_padding(std::span<const std::byte> bytes)
{
    for (std::size_t at = 0; at < bytes.size();) {
        if (bytes[at] == std::byte{0x90}) ++at;
        else if (at + 1 < bytes.size() && bytes[at] == std::byte{0x8b} && bytes[at + 1] == std::byte{0xff}) at += 2;
        else return false;
    }
    return true;
}
} // namespace diffzilla::detail
