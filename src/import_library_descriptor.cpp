#include "import_library_descriptor.hpp"
#include "diffzilla/model.hpp"
#include <algorithm>
#include <charconv>
#include <cstdint>
#include <limits>
#include <vector>
namespace diffzilla::detail
{
namespace
{
void need(bool value, const char* reason)
{
    if (!value)
        throw ValidationError(std::string("Import DLL descriptor: ") + reason);
}
struct Reader {
    std::span<const std::byte> bytes;
    void range(std::uint64_t at, std::uint64_t size) const
    {
        need(at <= bytes.size() && size <= bytes.size() - at, "missing record backing");
    }
    std::uint32_t number(std::uint64_t at, unsigned width) const
    {
        range(at, width);
        std::uint32_t value = 0;
        for (unsigned n = 0; n < width; ++n)
            value |= std::to_integer<std::uint32_t>(bytes[at + n]) << (8 * n);
        return value;
    }
    std::string string(std::uint64_t at, std::uint64_t end) const
    {
        need(at < end && end <= bytes.size(), "invalid name offset");
        std::string out;
        for (; at < end; ++at) {
            const auto c = std::to_integer<char>(bytes[at]);
            if (!c)
                return out;
            need(out.size() < 512, "name exceeds the supported descriptor limit");
            out += c;
        }
        throw ValidationError("Import DLL descriptor: unterminated name");
    }
};
struct Section {
    std::string name;
    std::uint32_t size, raw, reloc, count, flags;
};
struct Symbol {
    std::string name;
    std::uint32_t value;
    std::int16_t section;
    std::uint16_t type;
    std::uint8_t storage;
};
unsigned width(std::uint32_t type)
{
    switch (type) {
    case 1:
    case 2:
    case 10:
        return 2;
    case 6:
    case 7:
    case 11:
    case 20:
        return 4;
    default:
        return 0;
    }
}
} // namespace
std::optional<ImportDllDescriptor> inspect_import_descriptor(std::span<const std::byte> incoming,
                                                             const NativeTaskControl* control)
{
    task_checkpoint(control);
    Reader initial{incoming};
    if (incoming.size() < 20 || initial.number(0, 2) != 0x14c)
        return std::nullopt;
    const auto count = initial.number(2, 2), optional = initial.number(16, 2);
    if (optional && optional != 224)
        return std::nullopt;
    initial.range(20, optional + std::uint64_t(count) * 40);
    if (optional && initial.number(20, 2) != 0x10b)
        return std::nullopt;
    bool possible = optional == 224;
    for (std::size_t n = 0; n < count; ++n) {
        const auto at = 20 + optional + n * 40;
        const auto raw = std::string_view(reinterpret_cast<const char*>(incoming.data() + at), 8);
        possible |= raw == ".idata$2" || raw.starts_with('/');
    }
    if (!possible)
        return std::nullopt;
    std::string scope;
    try {
        need(incoming.size() <= 1024 * 1024, "metadata member exceeds 1 MiB");
        need(count <= 64, "too many descriptor sections");
        std::vector<std::byte> owned(incoming.begin(), incoming.end());
        task_progress(control, "import-descriptor-owned", 0, count);
        Reader r{owned};
        const auto symbols_at = r.number(8, 4), symbols_count = r.number(12, 4);
        need(symbols_count <= 4096, "too many descriptor symbols");
        const auto table = 20 + optional;
        const auto header_end = table + std::uint64_t(count) * 40;
        need(symbols_at >= header_end, "symbol table overlaps headers");
        r.range(symbols_at, std::uint64_t(symbols_count) * 18 + 4);
        const auto strings = std::uint64_t(symbols_at) + std::uint64_t(symbols_count) * 18;
        const auto string_size = r.number(strings, 4);
        need(string_size >= 4, "invalid string table");
        r.range(strings, string_size);
        const auto name = [&](std::uint64_t at, bool section) {
            if (!r.number(at, 4)) {
                const auto offset = r.number(at + 4, 4);
                need(offset >= 4 && offset < string_size, "invalid long symbol name");
                return r.string(strings + offset, strings + string_size);
            }
            r.range(at, 8);
            if (section && owned[at] == std::byte{'/'}) {
                const auto raw = std::string_view(reinterpret_cast<const char*>(owned.data() + at + 1), 7);
                const auto end = raw.find('\0');
                std::uint32_t offset = 0;
                const auto result =
                    std::from_chars(raw.data(), raw.data() + (end == raw.npos ? raw.size() : end), offset);
                need(result.ec == std::errc{} && result.ptr == raw.data() + (end == raw.npos ? raw.size() : end) &&
                         offset >= 4 && offset < string_size,
                     "invalid long section name");
                return r.string(strings + offset, strings + string_size);
            }
            std::string out;
            for (unsigned n = 0; n < 8 && owned[at + n] != std::byte{}; ++n)
                out += std::to_integer<char>(owned[at + n]);
            return out;
        };
        std::vector<Section> sections;
        for (std::size_t n = 0; n < count; ++n) {
            task_checkpoint(control);
            const auto at = table + n * 40;
            Section s{name(at, true),       r.number(at + 16, 4), r.number(at + 20, 4),
                      r.number(at + 24, 4), r.number(at + 32, 2), r.number(at + 36, 4)};
            need(s.count <= 4096, "too many descriptor relocations");
            if (s.size && !(s.flags & 0x80)) {
                need(s.raw >= header_end, "section backing overlaps headers");
                r.range(s.raw, s.size);
            }
            r.range(s.reloc, std::uint64_t(s.count) * 10);
            sections.push_back(std::move(s));
        }
        constexpr auto absent = std::numeric_limits<std::size_t>::max();
        std::vector<Symbol> symbols;
        std::vector<std::size_t> primary(symbols_count, absent);
        for (std::size_t n = 0; n < symbols_count;) {
            task_checkpoint(control);
            const auto at = symbols_at + n * 18;
            const auto aux = r.number(at + 17, 1);
            need(aux < symbols_count - n, "auxiliaries cross the symbol table");
            Symbol s{name(at, false), r.number(at + 8, 4), static_cast<std::int16_t>(r.number(at + 12, 2)),
                     static_cast<std::uint16_t>(r.number(at + 14, 2)), static_cast<std::uint8_t>(r.number(at + 16, 1))};
            need(s.section >= -2 && s.section <= static_cast<int>(count), "invalid symbol section");
            primary[n] = symbols.size();
            symbols.push_back(std::move(s));
            n += 1 + aux;
        }
        const Symbol* descriptor = nullptr;
        for (const auto& s : symbols)
            if (s.storage == 2 && (s.section > 0 || s.section == -1 || (s.section == 0 && s.value)) &&
                s.name.starts_with("__IMPORT_DESCRIPTOR_")) {
                need(!descriptor, "multiple descriptor definitions in one member");
                descriptor = &s;
            }
        if (!descriptor)
            return std::nullopt;
        scope = descriptor->name;
        need(descriptor->section > 0 && descriptor->type == 0, "descriptor definition is not initialized data");
        const auto& section = sections[descriptor->section - 1];
        need(section.name == ".idata$2" && (section.flags & 0x40) && !(section.flags & (0x80 | 0x200 | 0x800)),
             "invalid descriptor storage");
        need(descriptor->value <= section.size && section.size - descriptor->value >= 20,
             "descriptor has no full backing");
        const auto field = std::uint64_t(descriptor->value) + 12;
        std::optional<std::uint32_t> target;
        for (std::size_t n = 0; n < section.count; ++n) {
            task_checkpoint(control);
            const auto at = section.reloc + n * 10;
            const auto offset = r.number(at, 4), index = r.number(at + 4, 4), type = r.number(at + 8, 2);
            if (!type)
                continue;
            const auto length = width(type);
            need(length && offset <= section.size && length <= section.size - offset, "unsupported descriptor field");
            need(index < primary.size() && primary[index] != absent, "relocation target is not primary");
            if (offset < field + 4 && std::uint64_t(offset) + length > field) {
                need(!target && offset == field && type == 7 && length == 4,
                     "ambiguous or unsupported DLL name expression");
                target = static_cast<std::uint32_t>(primary[index]);
            }
        }
        need(target.has_value(), "DLL name has no supported RVA expression");
        const auto& symbol = symbols[*target];
        need(symbol.section > 0 && (symbol.storage == 2 || symbol.storage == 3) && (symbol.type & 0x30) != 0x20,
             "DLL name target is not initialized data");
        const auto& names = sections[symbol.section - 1];
        need((names.flags & 0x40) && !(names.flags & (0x80 | 0x200 | 0x800)), "DLL name storage is unavailable");
        const auto addend = static_cast<std::int32_t>(r.number(section.raw + field, 4));
        const auto offset = std::int64_t(symbol.value) + addend;
        need(offset >= 0 && std::uint64_t(offset) < names.size, "DLL name expression exceeds backing");
        auto library = r.string(std::uint64_t(names.raw) + offset, std::uint64_t(names.raw) + names.size);
        need(!library.empty(), "empty DLL name");
        return ImportDllDescriptor{descriptor->name, std::move(library)};
    } catch (const ValidationError& error) {
        throw ImportDescriptorRefusal(std::move(scope), error.what());
    }
}
} // namespace diffzilla::detail
