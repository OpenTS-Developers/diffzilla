#include "listing_previews.hpp"
#include "diffzilla/pe_imports.hpp"
#include "diffzilla/pe_resources.hpp"
#include "text_format.hpp"
#include <algorithm>
#include <array>
#include <cstring>
#include <format>
namespace diffzilla
{
namespace
{
std::string hex_text(std::uint64_t value) { return std::format("{:#x}", value); }
std::uint32_t read_u32(std::span<const std::byte> bytes, std::size_t at)
{
    std::uint32_t value = 0;
    if (at + 4 <= bytes.size()) std::memcpy(&value, bytes.data() + at, 4);
    return value;
}
std::uint16_t read_u16(std::span<const std::byte> bytes, std::size_t at)
{
    std::uint16_t value = 0;
    if (at + 2 <= bytes.size()) std::memcpy(&value, bytes.data() + at, 2);
    return value;
}
struct Builder {
    std::vector<ListingPreview>& out;
    void add(std::uint64_t start, std::uint64_t end, std::string text, bool chunked = false)
    {
        if (end > start) out.push_back({start, end, std::move(text), chunked});
    }
};
// The fields the Headers tab compares, read in the file's own order.
void header_previews(const PeImage& image, Builder& builder)
{
    const auto bytes = image.bytes();
    const std::size_t pe = read_u32(bytes, 0x3c);
    if (bytes.size() < 0x40 || pe + 24 > bytes.size() || pe + 24 > image.header_size()) return;
    builder.add(0, 0x40, "DOS header · PE header at " + hex_text(pe));
    builder.add(0x40, pe, "DOS stub");
    builder.add(pe, pe + 4, "PE signature");
    const auto sections = read_u16(bytes, pe + 6);
    const auto optional_size = read_u16(bytes, pe + 20);
    builder.add(pe + 4, pe + 24, std::format("COFF header · machine {:#x} · {} sections · time stamp {:#x}", read_u16(bytes, pe + 4), sections, read_u32(bytes, pe + 8)));
    const auto optional = pe + 24;
    constexpr std::size_t standard = 28, windows = 68, directory_entry = 8;
    if (optional_size >= standard + windows) {
        builder.add(optional, optional + standard,
                    std::format("Optional header · linker {}.{} · code {:#x} · entry point {:#x}", std::to_integer<unsigned>(bytes[optional + 2]),
                                std::to_integer<unsigned>(bytes[optional + 3]), read_u32(bytes, optional + 4), read_u32(bytes, optional + 16)));
        builder.add(optional + standard, optional + standard + windows,
                    std::format("Image base {:#x} · section alignment {:#x} · file alignment {:#x} · image size {:#x} · headers {:#x}", read_u32(bytes, optional + 28),
                                read_u32(bytes, optional + 32), read_u32(bytes, optional + 36), read_u32(bytes, optional + 56), read_u32(bytes, optional + 60)));
        static constexpr std::array names{"Export",    "Import",       "Resource", "Exception", "Security",  "Base relocation", "Debug",        "Architecture",
                                          "Global pointer", "TLS",     "Load config", "Bound import", "IAT", "Delay import",    "CLR runtime",  "Reserved"};
        const auto count = std::min<std::size_t>({read_u32(bytes, optional + 92), names.size(), (optional_size - standard - windows) / directory_entry});
        for (std::size_t n = 0; n != count; ++n) {
            const auto at = optional + standard + windows + n * directory_entry;
            const auto rva = read_u32(bytes, at), size = read_u32(bytes, at + 4);
            builder.add(at, at + directory_entry, rva || size ? std::format("{} directory · {:#x}, {:#x} B", names[n], rva, size) : std::format("{} directory · none", names[n]));
        }
    }
    auto table = optional + optional_size;
    for (const auto& section : image.sections()) {
        builder.add(table, table + 40,
                    std::format("Section {} · address {:#x} · virtual {:#x} · raw {:#x} at {:#x} · flags {:#x}", section.name, section.rva, section.virtual_size, section.raw_size,
                                section.raw_offset, section.characteristics));
        table += 40;
    }
    builder.add(table, image.header_size(), "Zeros up to the first section's file offset");
}
void import_previews(const PeImage& image, Builder& builder, const NativeTaskControl* control)
{
    const auto layout = inspect_pe_imports(image, {}, control);
    for (const auto* table : {&layout.normal(), &layout.delay()}) {
        const bool delay = table->kind == PeImportKind::Delay;
        const auto record = std::uint64_t{delay ? 32u : 20u};
        for (const auto& descriptor : table->descriptors) {
            builder.add(descriptor.rva, descriptor.rva + record,
                        std::format("{} {} · lookup {:#x} · IAT {:#x}", delay ? "Delay import" : "Import", descriptor.library, descriptor.lookup_rva, descriptor.iat_rva));
            if (descriptor.name_rva) builder.add(descriptor.name_rva, descriptor.name_rva + descriptor.library.size() + 1, descriptor.library);
            for (const auto& symbol : descriptor.symbols) {
                const auto shown = symbol.kind == PeImportedSymbolKind::Name      ? descriptor.library + "!" + symbol.name
                                   : symbol.kind == PeImportedSymbolKind::Ordinal ? std::format("{}!#{}", descriptor.library, symbol.ordinal.value_or(0))
                                                                                  : descriptor.library + "!<unknown>";
                builder.add(symbol.iat_rva, symbol.iat_rva + std::uint64_t{4}, shown);
                if (symbol.lookup_entry_rva != symbol.iat_rva) builder.add(symbol.lookup_entry_rva, symbol.lookup_entry_rva + std::uint64_t{4}, "lookup " + shown);
                if (symbol.hint_name_rva) {
                    // Names start on an even address, so a name of even length ends with a pad byte.
                    const auto end = *symbol.hint_name_rva + std::uint64_t{2} + symbol.name.size() + 1;
                    builder.add(*symbol.hint_name_rva, end + (end & 1), std::format("hint {:#x} {}", symbol.hint.value_or(0), symbol.name));
                }
            }
            if (descriptor.iat_terminator_rva) builder.add(descriptor.iat_terminator_rva, descriptor.iat_terminator_rva + std::uint64_t{4}, "End of " + descriptor.library + " IAT");
            if (descriptor.lookup_terminator_rva && descriptor.lookup_terminator_rva != descriptor.iat_terminator_rva)
                builder.add(descriptor.lookup_terminator_rva, descriptor.lookup_terminator_rva + std::uint64_t{4}, "End of " + descriptor.library + " lookup table");
        }
        if (table->terminator_rva) builder.add(*table->terminator_rva, *table->terminator_rva + record, delay ? "End of delay import descriptors" : "End of import descriptors");
    }
}
std::string resource_name(const PeResourceName& name, bool type)
{
    if (name.named) {
        std::string text;
        for (const auto unit : name.text) text += unit >= 0x20 && unit < 0x7f ? static_cast<char>(unit) : '?';
        return text;
    }
    static constexpr std::array types{"", "cursor", "bitmap", "icon", "menu", "dialog", "string", "font directory", "font", "accelerator", "RC data", "message table", "group cursor", "", "group icon", "", "version", "dialog include"};
    if (type && name.id < types.size() && types[name.id][0]) return types[name.id];
    return std::to_string(name.id);
}
void resource_previews(const PeImage& image, Builder& builder, const NativeTaskControl* control)
{
    const auto layout = inspect_pe_resources(image, {}, control);
    if (layout.state() != PeResourceState::Complete) return;
    const auto base = std::uint64_t{layout.directory().rva};
    const auto directories = layout.directories();
    const auto data = layout.data_entries();
    constexpr std::uint64_t header = 16, entry = 8, data_entry = 16;
    const auto walk = [&](const auto& self, std::size_t index, const std::string& path, unsigned depth) -> void {
        if (index >= directories.size() || depth > 16) return;
        const auto& directory = directories[index];
        builder.add(base + directory.offset, base + directory.offset + header, std::format("Resource directory {} · {} entries", path.empty() ? "root" : path, directory.entries.size()));
        for (const auto& item : directory.entries) {
            const auto name = path.empty() ? resource_name(item.name, true) : path + " / " + resource_name(item.name, false);
            builder.add(base + item.offset, base + item.offset + entry, "Resource entry " + name);
            if (item.subdirectory) {
                self(self, item.target, name, depth + 1);
            } else if (item.target < data.size()) {
                const auto& payload = data[item.target];
                builder.add(base + payload.offset, base + payload.offset + data_entry, std::format("Resource data {} · {:#x}, {:#x} B", name, payload.data_rva, payload.size));
                if (payload.payload_state == PeResourceState::Complete) builder.add(payload.data_rva, std::uint64_t{payload.data_rva} + payload.size, name, true);
            }
        }
    };
    if (!directories.empty()) walk(walk, 0, {}, 0);
}
// One row per block header and up to four same-typed entries per row, as addresses the listing shows.
void relocation_previews(const PeImage& image, Builder& builder)
{
    const auto directory = image.directory(ImageDirectory::BaseRelocation);
    if (!directory.rva || !directory.size) return;
    const auto offset = image.file_offset(Rva{directory.rva}, directory.size);
    if (!offset) return;
    const auto table = image.bytes().subspan(*offset, directory.size);
    const std::uint64_t base = image.image_base(), start = directory.rva;
    constexpr std::size_t header = 8, entry_size = 2, entries_per_row = 4;
    constexpr unsigned padding = 0, high_adjust = 4;
    const auto type_name = [](unsigned type) -> std::string {
        switch (type) {
        case 1: return "HIGH";
        case 2: return "LOW";
        case 3: return "HIGHLOW";
        case high_adjust: return "HIGHADJ";
        case 10: return "DIR64";
        default: return std::format("Type {}", type);
        }
    };
    std::size_t at = 0;
    while (at + header <= table.size()) {
        const auto page = read_u32(table, at), size = read_u32(table, at + 4);
        if (!page && !size) break;
        // A malformed block leaves its bytes, and what follows, as they are.
        if (size < header || size % entry_size || size > table.size() - at) return;
        builder.add(start + at, start + at + header, std::format("Relocation block · page {:#x} · {} entries", base + page, (size - header) / entry_size));
        const auto end = at + size;
        for (auto entry = at + header; entry < end;) {
            const auto type = unsigned{read_u16(table, entry)} >> 12;
            auto next = entry;
            std::string text;
            if (type == padding) {
                text = "Padding";
                next += entry_size;
            } else if (type == high_adjust) {
                text = std::format("{} {:#x}", type_name(type), base + page + (read_u16(table, entry) & 0xfffu));
                next += entry_size;
                // Its second entry is the low half of the adjustment, not an address.
                if (next < end) {
                    text += std::format(" · adjust {:#x}", read_u16(table, next));
                    next += entry_size;
                }
            } else {
                text = type_name(type);
                for (std::size_t n = 0; n != entries_per_row && next < end && unsigned{read_u16(table, next)} >> 12 == type; ++n, next += entry_size)
                    text += std::format("{}{:#x}", n ? ", " : " ", base + page + (read_u16(table, next) & 0xfffu));
            }
            builder.add(start + entry, start + next, std::move(text));
            entry = next;
        }
        at = end;
    }
    builder.add(start + at, start + table.size(), "End of relocation table");
}
void crt_initializer_previews(const PeImage& image, std::span<const LogicalSection> sections, Builder& builder)
{
    constexpr std::size_t slot = 4;
    for (const auto& section : sections) {
        if (!crt_initializer_section(section.name)) continue;
        const std::string_view table = section.name.starts_with(".CRT$XI") ? "C" : "C++";
        const auto group = std::string_view(section.name).substr(std::string_view(".CRT$XI").size());
        const bool first = group == "A", last = group == "Z";
        const auto label = first ? std::format("Start of {} initializers · {}", table, section.name)
            : last ? std::format("End of {} initializers · {}", table, section.name)
                   : std::format("{} initializer · {}", table, section.name);
        for (std::uint64_t at = section.start.value; at + slot <= section.end; at += slot) {
            const auto file = image.file_offset(Rva{static_cast<std::uint32_t>(at)}, slot);
            if (!file) break;
            const auto value = read_u32(image.bytes(), *file);
            if (value) builder.out.push_back({at, at + slot, label, false, value});
            else builder.add(at, at + slot, first || last ? label : label + " · empty");
        }
    }
}
} // namespace
bool crt_initializer_section(std::string_view name) noexcept
{
    return name.starts_with(".CRT$XI") || name.starts_with(".CRT$XC");
}
std::vector<ListingPreview> image_previews(const PeImage& image, const NativeTaskControl* control, std::span<const LogicalSection> crt_sections)
{
    std::vector<ListingPreview> out;
    Builder builder{out};
    header_previews(image, builder);
    // A malformed table leaves its bytes as they are. The other previews still stand.
    try {
        import_previews(image, builder, control);
    } catch (const ValidationError&) {
    }
    try {
        resource_previews(image, builder, control);
    } catch (const ValidationError&) {
    }
    relocation_previews(image, builder);
    crt_initializer_previews(image, crt_sections, builder);
    std::ranges::stable_sort(out, {}, &ListingPreview::start);
    // Where two records claim a byte, as aliased resources can, the first stands.
    std::uint64_t end = 0;
    std::erase_if(out, [&](const ListingPreview& preview) {
        if (preview.start < end) return true;
        end = preview.end;
        return false;
    });
    return out;
}
std::string text_preview(std::span<const std::byte> bytes)
{
    const auto printable = [](unsigned value) { return value >= 0x20 && value < 0x7f; };
    constexpr std::size_t enough = 4;
    std::string ascii;
    bool plain = true;
    for (std::size_t n = 0; n != bytes.size() && plain; ++n) {
        const auto value = std::to_integer<unsigned>(bytes[n]);
        if (printable(value)) {
            ascii += static_cast<char>(value);
        } else if (value == 0) {
            // Trailing zeros end a string and pad to what follows. A zero inside means something else.
            plain = std::all_of(bytes.begin() + static_cast<std::ptrdiff_t>(n), bytes.end(), [](std::byte b) { return b == std::byte{0}; });
            break;
        } else {
            plain = false;
        }
    }
    if (plain && ascii.size() >= enough) return "\"" + ascii + "\"";
    // UTF-16 text, as resources keep it.
    std::string wide;
    for (std::size_t n = 0; n + 1 < bytes.size(); n += 2) {
        const auto low = std::to_integer<unsigned>(bytes[n]), high = std::to_integer<unsigned>(bytes[n + 1]);
        if (high || !printable(low)) {
            if (low || high) wide.clear();
            break;
        }
        wide += static_cast<char>(low);
    }
    return wide.size() >= enough ? "L\"" + wide + "\"" : std::string{};
}
} // namespace diffzilla
