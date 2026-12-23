#pragma once
#include "diffzilla/toolchain_profile.hpp"
#include <cstddef>
#include <cstdint>
#include <span>

namespace diffzilla::detail
{
// A byte that Microsoft's compilers and linkers pad code with: int3, nop or zero.
constexpr bool fill_byte(std::byte value) noexcept
{
    return value == std::byte{0} || value == std::byte{0x90} || value == std::byte{0xcc};
}
// Whether these bytes, from `begin` to an aligned end, are only the instructions that the project's compiler fills code
// with. The bytes alone are no proof: the caller knows that no code runs into them. In an image, fewer than
// `module_alignment` zeros of the linker can follow, or be all of it. Always false for a compiler whose fill the profile doesn't give.
bool compiler_fill(std::span<const std::byte> bytes, std::uint64_t begin, const ToolchainProfile& profile, bool image);
// How many bytes of such fill start at `begin`, up to an aligned end. 0: none, or bytes that are something else.
std::size_t compiler_fill_size(std::span<const std::byte> bytes, std::uint64_t begin, const ToolchainProfile& profile, bool image);
// Whether one instruction is one of the forms that the compiler fills with.
bool compiler_fill_form(std::span<const std::byte> instruction, const ToolchainProfile& profile);
} // namespace diffzilla::detail
