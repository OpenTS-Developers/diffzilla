#pragma once
#include "diffzilla/diff.hpp"

namespace diffzilla::diff
{
// Little-endian raw value interpretation only. Unsupported kinds/geometry return
// no value. Never reads through pointers, handles relocations or changes scores.
std::optional<std::string> format_debug_value(DebugValueKind, std::span<const std::byte>,
                                              std::optional<std::uint8_t> bit_offset = {},
                                              std::optional<std::uint8_t> bit_size = {});
} // namespace diffzilla::diff
