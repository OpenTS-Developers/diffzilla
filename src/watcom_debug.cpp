#include "watcom_debug.hpp"
#include "diffzilla/model.hpp"
#include <map>
#include <optional>
#include <string_view>
namespace diffzilla::watcom
{
namespace
{
void need(bool condition, const char* message)
{
    if (!condition)
        throw ValidationError(std::string("Watcom debug information: ") + message);
}
struct Cursor {
    std::span<const std::byte> bytes;
    std::size_t at = 0;
    bool done() const noexcept { return at == bytes.size(); }
    std::uint32_t integer(unsigned width)
    {
        need(width <= bytes.size() - at, "a record ends too early");
        std::uint32_t value = 0;
        for (unsigned n = 0; n < width; ++n)
            value |= std::to_integer<std::uint32_t>(bytes[at + n]) << (n * 8);
        at += width;
        return value;
    }
    void skip(std::size_t size)
    {
        need(size <= bytes.size() - at, "a record ends too early");
        at += size;
    }
    // A length byte and the text.
    std::string name()
    {
        const auto size = integer(1);
        const auto first = at;
        skip(size);
        return {reinterpret_cast<const char*>(bytes.data() + first), size};
    }
    std::string terminated_name()
    {
        std::string out;
        while (const auto c = integer(1)) {
            need(out.size() < 4096, "a name is too long");
            out += static_cast<char>(c);
        }
        return out;
    }
    // DWARF's variable-length number.
    std::uint32_t number()
    {
        std::uint32_t value = 0;
        for (unsigned shift = 0; shift < 28; shift += 7) {
            const auto next = integer(1);
            value |= (next & 127) << shift;
            if (next < 128)
                return value;
        }
        need(false, "a number is too long");
        return 0;
    }
};
// The trailer: signature, version of the executable part, version of the types, the sizes of two tables, and the
// size of everything up to the end of the file.
constexpr std::size_t trailer_size = 14;
constexpr std::uint32_t trailer_signature = 0x8386;
// Offsets of the modules, global symbols and address ranges in the section, its size, and its overlay number.
constexpr std::size_t section_header_size = 18;
// The trailer of an ELF file with DWARF: "TIS", a vendor and a type, both 0, and the size as above.
constexpr std::size_t elf_trailer_size = 16;
bool has_elf(std::span<const std::byte> file) noexcept
{
    constexpr std::string_view signature("TIS\0\0\0\0\0\0\0\0\0", 12);
    return file.size() >= elf_trailer_size &&
           std::string_view(reinterpret_cast<const char*>(file.data() + file.size() - elf_trailer_size), 12) == signature;
}
std::span<const std::byte> elf_section(std::span<const std::byte> elf, std::string_view wanted)
{
    constexpr std::size_t row = 40;
    const auto part = [&](std::uint32_t at, std::uint32_t size) {
        need(at <= elf.size() && size <= elf.size() - at, "its ELF file has a section outside it");
        return elf.subspan(at, size);
    };
    need(elf.size() >= 52 && Cursor{elf}.integer(4) == 0x464c457f && Cursor{elf, 4}.integer(2) == 0x0101, "its ELF file is damaged");
    const auto table = Cursor{elf, 32}.integer(4), count = Cursor{elf, 48}.integer(2), names = Cursor{elf, 50}.integer(2);
    need(names < count, "its ELF file is damaged");
    const auto rows = part(table, static_cast<std::uint32_t>(count * row));
    const auto contents = [&](std::size_t n) {
        const auto at = Cursor{rows, n * row + 16}.integer(4);
        return part(at, Cursor{rows, n * row + 20}.integer(4));
    };
    const auto text = contents(names);
    for (std::size_t n = 0; n < count; ++n) {
        const auto name = Cursor{rows, n * row}.integer(4);
        need(name < text.size(), "its ELF file is damaged");
        if (Cursor{text, name}.terminated_name() == wanted)
            return contents(n);
    }
    need(false, "its ELF file has no DWARF information");
    return {};
}
// The kinds of entry that the linker writes. Each has a fixed list of attributes, so nothing else has to be read.
enum class Entry { Module, ModuleWithLines, Code, Data };
std::map<std::uint32_t, Entry> entry_kinds(Cursor table)
{
    struct Known { Entry entry; std::string_view shape; };
    // Tag, children, then attribute and form pairs, up to the two zeros.
    constexpr Known known[]{{Entry::Module, {"\x11\x01\x03\x08\0\0", 6}},
                            {Entry::ModuleWithLines, {"\x11\x01\x10\x10\x03\x08\0\0", 8}},
                            {Entry::Code, {"\x0a\0\x11\x01\x3f\x0c\x03\x08\0\0", 10}},
                            {Entry::Data, {"\x34\0\x11\x01\x3f\x0c\x03\x08\0\0", 10}}};
    std::map<std::uint32_t, Entry> out;
    // The linker leaves out the zero that should end the table.
    while (!table.done()) {
        const auto code = table.number();
        if (!code)
            break;
        const std::string_view rest(reinterpret_cast<const char*>(table.bytes.data() + table.at), table.bytes.size() - table.at);
        std::optional<Entry> found;
        for (const auto& [entry, shape] : known)
            if (rest.starts_with(shape)) {
                found = entry;
                table.skip(shape.size());
                break;
            }
        need(found.has_value(), "it is DWARF that the compiler wrote, which is not supported");
        need(out.size() < 4 && out.emplace(code, *found).second, "its DWARF information is damaged");
    }
    return out;
}
DebugInfo read_dwarf(std::span<const std::byte> file, std::size_t symbol_limit, const NativeTaskControl* control)
{
    const auto size = Cursor{file, file.size() - 4}.integer(4);
    need(size <= file.size() && size >= elf_trailer_size, "the size in its trailer is wrong");
    const auto elf = file.last(size).first(size - elf_trailer_size);
    const auto entries = elf_section(elf, ".debug_info"), kinds = elf_section(elf, ".debug_abbrev");
    DebugInfo out;
    out.flat = true;
    // The linker writes one table for all its modules.
    std::optional<std::uint32_t> table;
    std::map<std::uint32_t, Entry> known;
    for (Cursor units{entries}; !units.done();) {
        detail::task_checkpoint(control);
        const auto length = units.integer(4);
        const auto first = units.at;
        units.skip(length);
        Cursor at{entries.subspan(first, length)};
        need(at.integer(2) == 2, "only DWARF version 2 is supported");
        const auto table_offset = at.integer(4);
        need(at.integer(1) == 4 && table_offset < kinds.size() && table.value_or(table_offset) == table_offset, "its DWARF information is damaged");
        if (!table) {
            table = table_offset;
            known = entry_kinds(Cursor{kinds.subspan(table_offset)});
        }
        std::optional<std::uint16_t> module;
        while (!at.done()) {
            const auto code = at.number();
            if (!code)
                continue; // the end of a module's entries, or padding
            const auto kind = known.find(code);
            need(kind != known.end(), "its DWARF information is damaged");
            if (kind->second == Entry::Module || kind->second == Entry::ModuleWithLines) {
                need(!module && out.modules.size() < 65536, "its DWARF information is damaged");
                if (kind->second == Entry::ModuleWithLines)
                    at.skip(4);
                module = static_cast<std::uint16_t>(out.modules.size());
                out.modules.push_back(at.terminated_name());
                continue;
            }
            if (!(out.symbols.size() & 4095))
                detail::task_checkpoint(control);
            need(module.has_value(), "its DWARF information is damaged");
            need(out.symbols.size() < symbol_limit, "it has too many symbols");
            DebugSymbol symbol;
            symbol.offset = at.integer(4);
            symbol.is_static = !at.integer(1);
            symbol.module = *module;
            symbol.code = kind->second == Entry::Code;
            symbol.data = kind->second == Entry::Data;
            symbol.name = at.terminated_name();
            out.symbols.push_back(std::move(symbol));
        }
    }
    return out;
}
} // namespace
bool has_debug_info(std::span<const std::byte> file) noexcept
{
    if (has_elf(file))
        return true;
    return file.size() >= trailer_size && std::to_integer<unsigned>(file[file.size() - trailer_size]) == (trailer_signature & 255) &&
           std::to_integer<unsigned>(file[file.size() - trailer_size + 1]) == trailer_signature >> 8;
}
DebugInfo read_debug_info(std::span<const std::byte> file, std::size_t symbol_limit, const NativeTaskControl* control)
{
    detail::task_checkpoint(control);
    need(has_debug_info(file), "the file has none");
    if (has_elf(file))
        return read_dwarf(file, symbol_limit, control);
    Cursor trailer{file.last(trailer_size), 2};
    const auto major = trailer.integer(1), minor = trailer.integer(1);
    need(major == 3 && minor == 0, "only version 3.0 is supported");
    trailer.skip(2);
    const auto tables = trailer.integer(2) + trailer.integer(2);
    const auto size = trailer.integer(4);
    need(size <= file.size() && size >= trailer_size + tables + section_header_size, "the size in its trailer is wrong");
    // The tables of languages and segment numbers come first. Then one section, or more with overlays.
    const auto section = file.last(size).subspan(tables, size - tables - trailer_size);
    Cursor header{section};
    const auto modules = header.integer(4), symbols = header.integer(4), ranges = header.integer(4), end = header.integer(4);
    const auto overlay = header.integer(2);
    need(section_header_size <= modules && modules <= symbols && symbols <= ranges && ranges <= end && end <= section.size(),
         "a section has tables outside it");
    need(!overlay && end == section.size(), "overlays are not supported");
    DebugInfo out;
    for (Cursor at{section.subspan(modules, symbols - modules)}; !at.done();) {
        detail::task_checkpoint(control);
        need(out.modules.size() < 65536, "it has too many modules");
        // The language, and where the module's local symbols, types and line numbers are.
        at.skip(2 + 3 * 6);
        out.modules.push_back(at.name());
    }
    for (Cursor at{section.subspan(symbols, ranges - symbols)}; !at.done();) {
        if (!(out.symbols.size() & 4095))
            detail::task_checkpoint(control);
        need(out.symbols.size() < symbol_limit, "it has too many symbols");
        DebugSymbol symbol;
        symbol.offset = at.integer(4);
        symbol.segment = static_cast<std::uint16_t>(at.integer(2));
        symbol.module = static_cast<std::uint16_t>(at.integer(2));
        const auto kind = at.integer(1);
        symbol.is_static = kind & 1;
        symbol.data = kind & 2;
        symbol.code = kind & 4;
        symbol.name = at.name();
        need(symbol.module < out.modules.size(), "a symbol is in a module that it does not list");
        need(!(symbol.code && symbol.data), "a symbol is both code and data");
        out.symbols.push_back(std::move(symbol));
    }
    // The address ranges are not read. In real files a few have sizes from uninitialized memory.
    return out;
}
} // namespace diffzilla::watcom
