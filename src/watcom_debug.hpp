#pragma once
#include "diffzilla/task.hpp"
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>
namespace diffzilla::watcom
{
// The names that Watcom's linker leaves in an executable when it links with debug information. They come after
// the last section, and the end of the file describes them, so this reads any kind of executable and gives
// the linker's segment numbers. Turning those into addresses is up to the caller, who knows the file format.
struct DebugSymbol {
    std::uint16_t segment = 0; // from 1, in the order of the executable's segments; 0 when offsets are flat
    std::uint32_t offset = 0;
    std::uint16_t module = 0; // index into modules
    bool code = false, data = false; // neither when the linker did not know
    bool is_static = false;          // no other module can use it
    std::string name;                // the linkage name
};
struct DebugInfo {
    bool flat = false; // offsets count from the start of the first section, across all sections
    std::vector<std::string> modules; // the source file's path, or the name of an assembled or library module
    std::vector<DebugSymbol> symbols;
};
// Two forms are read: version 3 of Watcom's own format, which linkers 10.x write, and the DWARF 2 that linker 11
// writes for objects without DWARF of their own.
// True when the file ends in the trailer of the information. It can still be damaged.
bool has_debug_info(std::span<const std::byte> file) noexcept;
// Refuses information that is damaged, of another version, for overlays, or DWARF that a compiler wrote.
DebugInfo read_debug_info(std::span<const std::byte> file, std::size_t symbol_limit, const NativeTaskControl* = nullptr);
} // namespace diffzilla::watcom
