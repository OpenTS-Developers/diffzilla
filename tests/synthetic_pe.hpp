#pragma once

// A generated PE32 image with an entry point and an import directory, shared by
// the tests that need one. Nothing here is executed; the bytes are data.

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

namespace diffzilla::testing {

// Read-only data lives in one raw section, so an RVA there has a fixed file offset.
constexpr std::size_t synthetic_at(std::uint32_t rva) { return rva - 0x2000 + 0x400; }

struct SyntheticPe {
    static constexpr std::size_t pe = 0x80;
    static constexpr std::size_t optional = pe + 24;
    static constexpr std::size_t section_table = optional + 224;
    static constexpr std::size_t directories = optional + 96;

    static constexpr std::uint32_t entry_point = 0x1000;
    static constexpr std::uint32_t image_size = 0x4000;
    static constexpr std::uint32_t text_rva = 0x1000;
    static constexpr std::uint32_t rdata_rva = 0x2000;
    static constexpr std::uint32_t data_rva = 0x3000;

    static constexpr std::uint32_t descriptors_rva = 0x2000;
    static constexpr std::uint32_t descriptors_size = 0x3c;
    static constexpr std::uint32_t kernel_lookup_rva = 0x2040;
    static constexpr std::uint32_t socket_lookup_rva = 0x2050;
    static constexpr std::uint32_t kernel_slots_rva = 0x2060;
    static constexpr std::uint32_t socket_slots_rva = 0x2070;
    static constexpr std::uint32_t table_rva = kernel_slots_rva;
    static constexpr std::uint32_t table_size = 0x18;
    static constexpr std::uint32_t handle_name_rva = 0x2080;
    static constexpr std::uint32_t exit_name_rva = 0x2090;
    static constexpr std::uint32_t kernel_library_rva = 0x20a0;
    static constexpr std::uint32_t socket_library_rva = 0x20b0;
    static constexpr std::uint16_t socket_ordinal = 23;

    // File offsets, for the malformed-input cases that overwrite one field.
    static constexpr std::size_t at(std::uint32_t rva) { return synthetic_at(rva); }
    static constexpr std::size_t import_directory = directories + 8;
    static constexpr std::size_t table_directory = directories + 12 * 8;
    static constexpr std::size_t kernel_descriptor = synthetic_at(descriptors_rva);
    static constexpr std::size_t socket_descriptor = synthetic_at(descriptors_rva + 20);
    static constexpr std::size_t kernel_lookup = synthetic_at(kernel_lookup_rva);
    static constexpr std::size_t socket_lookup = synthetic_at(socket_lookup_rva);
    static constexpr std::size_t kernel_slots = synthetic_at(kernel_slots_rva);
    static constexpr std::size_t socket_slots = synthetic_at(socket_slots_rva);
    static constexpr std::size_t handle_name = synthetic_at(handle_name_rva);
    static constexpr std::size_t exit_name = synthetic_at(exit_name_rva);
    static constexpr std::size_t kernel_library = synthetic_at(kernel_library_rva);
    static constexpr std::size_t socket_library = synthetic_at(socket_library_rva);

    bool imports = true;
    bool declare_table = true;
    bool lookup_table = true;

    std::vector<std::byte> build() const;
};

inline void put16(std::vector<std::byte>& bytes, std::size_t offset, std::uint16_t value)
{
    for (unsigned index = 0; index < 2; ++index) {
        bytes.at(offset + index) = static_cast<std::byte>((value >> (index * 8)) & 0xff);
    }
}

inline void put32(std::vector<std::byte>& bytes, std::size_t offset, std::uint32_t value)
{
    for (unsigned index = 0; index < 4; ++index) {
        bytes.at(offset + index) = static_cast<std::byte>((value >> (index * 8)) & 0xff);
    }
}

inline void put_text(std::vector<std::byte>& bytes, std::size_t offset, std::string_view text)
{
    for (std::size_t index = 0; index < text.size(); ++index) {
        bytes.at(offset + index) = static_cast<std::byte>(text[index]);
    }
}

inline void put_section(std::vector<std::byte>& bytes, unsigned index, std::string_view name,
                        std::uint32_t rva, std::uint32_t virtual_size, std::uint32_t raw,
                        std::uint32_t raw_size, std::uint32_t flags)
{
    const auto record = SyntheticPe::section_table + index * 40;
    put_text(bytes, record, name);
    put32(bytes, record + 8, virtual_size);
    put32(bytes, record + 12, rva);
    put32(bytes, record + 16, raw_size);
    put32(bytes, record + 20, raw);
    put32(bytes, record + 36, flags);
}

inline std::vector<std::byte> SyntheticPe::build() const
{
    std::vector<std::byte> bytes(0xa00);
    put16(bytes, 0, 0x5a4d);
    put32(bytes, 0x3c, pe);
    put32(bytes, pe, 0x00004550);
    put16(bytes, pe + 4, 0x014c);
    put16(bytes, pe + 6, 3);
    put16(bytes, pe + 20, 224);
    put16(bytes, pe + 22, 0x0102);
    put16(bytes, optional, 0x010b);
    put32(bytes, optional + 16, entry_point);
    put32(bytes, optional + 28, 0x00400000);
    put32(bytes, optional + 32, 0x1000);
    put32(bytes, optional + 36, 0x200);
    put32(bytes, optional + 56, image_size);
    put32(bytes, optional + 60, 0x200);
    put32(bytes, optional + 92, 16);
    put_section(bytes, 0, ".text", text_rva, 0x200, 0x200, 0x200, 0x60000020);
    put_section(bytes, 1, ".rdata", rdata_rva, 0x400, 0x400, 0x400, 0x40000040);
    put_section(bytes, 2, ".data", data_rva, 0x200, 0x800, 0x200, 0xc0000040);

    // Two indirect calls through the address table, then a return.
    put_text(bytes, 0x200, "\xff\x15");
    put32(bytes, 0x202, 0x400000 + kernel_slots_rva);
    put_text(bytes, 0x206, "\xff\x15");
    put32(bytes, 0x208, 0x400000 + socket_slots_rva);
    bytes.at(0x20c) = std::byte{0xc3};
    for (std::size_t index = 0x20d; index < 0x400; ++index) bytes[index] = std::byte{0xcc};
    for (std::size_t index = 0x800; index < 0xa00; ++index) bytes[index] = std::byte{0x5a};
    if (!imports) return bytes;

    put32(bytes, import_directory, descriptors_rva);
    put32(bytes, import_directory + 4, descriptors_size);
    if (declare_table) {
        put32(bytes, table_directory, table_rva);
        put32(bytes, table_directory + 4, table_size);
    }
    put32(bytes, kernel_descriptor, lookup_table ? kernel_lookup_rva : 0);
    put32(bytes, kernel_descriptor + 12, kernel_library_rva);
    put32(bytes, kernel_descriptor + 16, kernel_slots_rva);
    put32(bytes, socket_descriptor, lookup_table ? socket_lookup_rva : 0);
    put32(bytes, socket_descriptor + 12, socket_library_rva);
    put32(bytes, socket_descriptor + 16, socket_slots_rva);
    for (const auto table : {kernel_lookup, kernel_slots}) {
        put32(bytes, table, handle_name_rva);
        put32(bytes, table + 4, exit_name_rva);
    }
    for (const auto table : {socket_lookup, socket_slots}) {
        put32(bytes, table, 0x80000000u | socket_ordinal);
    }
    put16(bytes, handle_name, 0);
    put_text(bytes, handle_name + 2, "GetStdHandle");
    put16(bytes, exit_name, 1);
    put_text(bytes, exit_name + 2, "ExitProcess");
    put_text(bytes, kernel_library, "KERNEL32.dll");
    put_text(bytes, socket_library, "WSOCK32.dll");
    return bytes;
}

} // namespace diffzilla::testing
