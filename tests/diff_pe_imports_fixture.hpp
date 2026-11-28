#pragma once
#include "synthetic_pe.hpp"
#include <algorithm>
namespace diffzilla::testing
{
// Synthetic PE data only. Legacy delay descriptors and name-table pointers use
// VAs; current descriptors use RVAs. No generated image is executed.
inline std::vector<std::byte> pe_imports_fixture(bool legacy_delay = false)
{
    auto bytes = SyntheticPe{}.build();
    constexpr auto base = 0x400000u;
    const auto pointer = [&](std::uint32_t rva) { return legacy_delay && rva ? rva + base : rva; };
    put32(bytes, SyntheticPe::directories + 13 * 8, 0x2200);
    put32(bytes, SyntheticPe::directories + 13 * 8 + 4, 64);
    const auto descriptor = synthetic_at(0x2200);
    std::fill_n(bytes.begin() + descriptor, 64, std::byte{});
    const std::uint32_t fields[]{legacy_delay ? 0u : 1u, pointer(0x2280), pointer(0x3020), pointer(0x3040),
                                 pointer(0x22a0),        pointer(0x3060), pointer(0x3080), 0x12345678};
    for (unsigned index = 0; index != 8; ++index)
        put32(bytes, descriptor + index * 4, fields[index]);
    put_text(bytes, synthetic_at(0x2280), "DELAY.dll");
    put32(bytes, synthetic_at(0x22a0), pointer(0x22c0));
    put32(bytes, synthetic_at(0x22a4), 0x80000013);
    put16(bytes, synthetic_at(0x22c0), 7);
    put_text(bytes, synthetic_at(0x22c2), "DelayedFunction");
    put32(bytes, 0x820, 0);
    put32(bytes, 0x840, 0x401040);
    put32(bytes, 0x844, 0x401060);
    put32(bytes, 0x848, 0);
    put32(bytes, 0x860, 0x71001000);
    put32(bytes, 0x864, 0x71001010);
    put32(bytes, 0x880, 0x401040);
    put32(bytes, 0x884, 0x401060);
    // Nonzero bytes after optional BIAT/UIAT observed slots intentionally do
    // not prove an extra record or require a guessed array terminator.
    return bytes;
}
// Normal and delay lookup tables remain backed; address slots use only the
// explicitly allocated virtual tail of .data. File bytes are never synthesized.
inline std::vector<std::byte> pe_reserved_iat_fixture(bool legacy_delay = false)
{
    auto bytes = pe_imports_fixture(legacy_delay);
    put32(bytes, SyntheticPe::section_table + 80 + 8, 0x400);
    put32(bytes, SyntheticPe::kernel_descriptor + 16, 0x3200);
    put32(bytes, SyntheticPe::socket_descriptor + 16, 0x3210);
    put32(bytes, SyntheticPe::table_directory, 0x3200);
    put32(bytes, synthetic_at(0x2200) + 12, (legacy_delay ? 0x400000 : 0) + 0x3240);
    return bytes;
}
inline std::vector<std::byte> pe_bound_imports_fixture()
{
    auto bytes = pe_imports_fixture();
    constexpr std::uint32_t root = 0x2300;
    const auto raw = synthetic_at(root);
    std::fill_n(bytes.begin() + raw, 0x90, std::byte{});
    put32(bytes, SyntheticPe::directories + 11 * 8, root);
    put32(bytes, SyntheticPe::directories + 11 * 8 + 4, 0x90);
    put32(bytes, raw, 0x11111111);
    put16(bytes, raw + 4, 0x40);
    put16(bytes, raw + 6, 2);
    put32(bytes, raw + 8, 0x22222222);
    put16(bytes, raw + 12, 0x60);
    put32(bytes, raw + 16, 0x33333333);
    put16(bytes, raw + 20, 0x70);
    put32(bytes, raw + 24, 0x44444444);
    put16(bytes, raw + 28, 0x50);
    put_text(bytes, raw + 0x40, "KERNEL32.dll");
    put_text(bytes, raw + 0x50, "WSOCK32.dll");
    put_text(bytes, raw + 0x60, "NTDLL.dll");
    put_text(bytes, raw + 0x70, "ALT.dll");
    return bytes;
}
inline std::vector<std::byte> pe_bound_alias_fixture()
{
    auto bytes = pe_bound_imports_fixture();
    const auto raw = synthetic_at(0x2300);
    // The first DLL is "D.dll": its string shares the second descriptor's
    // timestamp and name-offset bytes. That descriptor names "Other.dll".
    put16(bytes, raw + 4, 24);
    put32(bytes, raw + 24, 0x6c642e44);
    put16(bytes, raw + 28, 0x6c);
    put_text(bytes, raw + 0x6c, "Other.dll");
    bytes.at(raw + 0x6c + 9) = std::byte{};
    return bytes;
}
} // namespace diffzilla::testing
