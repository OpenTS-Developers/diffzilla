// Synthetic bytes for the spec tests: a COFF object writer and a PE32 image writer. Nothing here is executed.
#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace diffzilla::spec {

using Bytes = std::vector<std::uint8_t>;

inline void put8(Bytes& b, std::uint8_t v) { b.push_back(v); }
inline void put16(Bytes& b, std::uint16_t v) { for (int i = 0; i < 2; ++i) b.push_back(std::uint8_t(v >> (8 * i))); }
inline void put32(Bytes& b, std::uint32_t v) { for (int i = 0; i < 4; ++i) b.push_back(std::uint8_t(v >> (8 * i))); }
inline void set32(Bytes& b, std::size_t at, std::uint32_t v)
{
    if (b.size() < at + 4) b.resize(at + 4);
    for (int i = 0; i < 4; ++i) b[at + i] = std::uint8_t(v >> (8 * i));
}
inline void append(Bytes& b, const Bytes& more) { b.insert(b.end(), more.begin(), more.end()); }
inline Bytes hex(std::string_view text)
{
    Bytes out;
    int high = -1;
    for (const char c : text) {
        int v;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else continue;
        if (high < 0) high = v;
        else { out.push_back(std::uint8_t(high * 16 + v)); high = -1; }
    }
    return out;
}
inline Bytes le32(std::uint32_t v) { Bytes b; put32(b, v); return b; }
inline Bytes text_bytes(std::string_view s, bool nul = true)
{
    Bytes b(s.begin(), s.end());
    if (nul) b.push_back(0);
    return b;
}

// i386 COFF relocation types.
inline constexpr std::uint16_t reloc_dir32 = 6, reloc_dir32nb = 7, reloc_rel32 = 20;
// Section flags.
inline constexpr std::uint32_t flag_code = 0x60000020, flag_rdata = 0x40000040, flag_data = 0xC0000040,
                               flag_bss = 0xC0000080, flag_comdat = 0x1000;
inline constexpr std::uint32_t flag_align1 = 0x100000, flag_align4 = 0x300000, flag_align16 = 0x500000;

struct CoffReloc {
    std::uint32_t offset = 0;
    std::string symbol;
    std::uint16_t type = reloc_dir32;
};
struct CoffSection {
    std::string name;
    Bytes data;
    std::uint32_t flags = flag_code | flag_align16;
    std::vector<CoffReloc> relocs;
    std::uint32_t bss_size = 0;
    // COMDAT: selection 1..5, associated section number (1-based) for selection 5.
    int comdat_selection = 0;
    int comdat_associated = 0;
    std::string comdat_symbol;   // symbol naming the COMDAT, defined at offset 0
};
struct CoffSymbol {
    std::string name;
    int section = 0;             // 1-based; 0 undefined; -1 absolute
    std::uint32_t value = 0;     // offset, or size for a common symbol (section 0 with value > 0)
    std::uint16_t type = 0;      // 0x20 for a function
    std::uint8_t storage = 2;    // 2 external, 3 static, 105 weak external
    std::string weak_default;    // for storage 105: the name of the default symbol
    std::uint32_t weak_search = 2;
};
struct CoffObject {
    std::vector<CoffSection> sections;
    std::vector<CoffSymbol> symbols;   // user symbols; a section symbol is added for each section automatically
};

inline Bytes write_coff(const CoffObject& object)
{
    // One record is 18 bytes. A record with aux set owns the following slot.
    struct Slot { std::string name; std::int16_t section = 0; std::uint32_t value = 0; std::uint16_t type = 0; std::uint8_t storage = 0; Bytes aux; };
    std::vector<Slot> slots;
    std::vector<std::pair<std::string, std::size_t>> index;
    for (std::size_t s = 0; s < object.sections.size(); ++s) {
        const auto& sec = object.sections[s];
        Bytes aux(18, 0);
        const auto len = sec.bss_size ? sec.bss_size : std::uint32_t(sec.data.size());
        set32(aux, 0, len);
        aux[4] = std::uint8_t(sec.relocs.size());
        aux[5] = std::uint8_t(sec.relocs.size() >> 8);
        if (sec.comdat_selection) {
            aux[14] = std::uint8_t(sec.comdat_selection);
            aux[12] = std::uint8_t(sec.comdat_associated);
            aux[13] = std::uint8_t(sec.comdat_associated >> 8);
        }
        index.emplace_back(sec.name, 2 * s);
        slots.push_back({sec.name, std::int16_t(s + 1), 0, 0, 3, aux});
    }
    std::size_t raw_next = 2 * object.sections.size();
    for (const auto& sym : object.symbols) {
        index.emplace_back(sym.name, raw_next);
        raw_next += sym.storage == 105 ? 2 : 1;
    }
    const auto find = [&](const std::string& name) -> std::size_t {
        for (const auto& [n, i] : index) if (n == name) return i;
        return SIZE_MAX;
    };
    for (const auto& sym : object.symbols) {
        Slot slot{sym.name, std::int16_t(sym.section), sym.value, sym.type, sym.storage, {}};
        if (sym.storage == 105) {
            Bytes aux(18, 0);
            const auto target = find(sym.weak_default);
            set32(aux, 0, std::uint32_t(target == SIZE_MAX ? 0 : target));
            set32(aux, 4, sym.weak_search);
            slot.aux = aux;
        }
        slots.push_back(slot);
    }

    Bytes strings{0, 0, 0, 0};
    const auto name_field = [&](const std::string& name) {
        Bytes f(8, 0);
        if (name.size() <= 8) {
            for (std::size_t i = 0; i < name.size(); ++i) f[i] = std::uint8_t(name[i]);
        } else {
            set32(f, 4, std::uint32_t(strings.size()));
            for (const char c : name) strings.push_back(std::uint8_t(c));
            strings.push_back(0);
        }
        return f;
    };
    // Section names are written first so a long one lands in the string table before the symbols' names.
    std::vector<Bytes> section_names;
    for (const auto& sec : object.sections) section_names.push_back(name_field(sec.name));
    std::vector<Bytes> symbol_names;
    for (const auto& slot : slots) symbol_names.push_back(name_field(slot.name));

    const auto sections = object.sections.size();
    Bytes out;
    put16(out, 0x014c);
    put16(out, std::uint16_t(sections));
    put32(out, 0);
    put32(out, 0);
    put32(out, std::uint32_t(raw_next));
    put16(out, 0);
    put16(out, 0);
    const std::size_t table = out.size();
    out.resize(table + 40 * sections);
    std::vector<std::size_t> raw_at(sections), reloc_at(sections);
    for (std::size_t s = 0; s < sections; ++s) {
        const auto& sec = object.sections[s];
        raw_at[s] = out.size();
        if (!sec.bss_size) append(out, sec.data);
        reloc_at[s] = out.size();
        for (const auto& r : sec.relocs) {
            const auto at = find(r.symbol);
            put32(out, r.offset);
            put32(out, std::uint32_t(at == SIZE_MAX ? 0 : at));
            put16(out, r.type);
        }
    }
    set32(out, 8, std::uint32_t(out.size()));
    for (std::size_t i = 0; i < slots.size(); ++i) {
        const auto& slot = slots[i];
        append(out, symbol_names[i]);
        put32(out, slot.value);
        put16(out, std::uint16_t(slot.section));
        put16(out, slot.type);
        put8(out, slot.storage);
        put8(out, slot.aux.empty() ? 0 : 1);
        if (!slot.aux.empty()) append(out, slot.aux);
    }
    set32(strings, 0, std::uint32_t(strings.size()));
    append(out, strings);
    for (std::size_t s = 0; s < sections; ++s) {
        const auto& sec = object.sections[s];
        Bytes h = section_names[s];
        put32(h, 0);
        put32(h, 0);
        put32(h, sec.bss_size ? sec.bss_size : std::uint32_t(sec.data.size()));
        put32(h, sec.bss_size ? 0 : std::uint32_t(raw_at[s]));
        put32(h, sec.relocs.empty() ? 0 : std::uint32_t(reloc_at[s]));
        put32(h, 0);
        put16(h, std::uint16_t(sec.relocs.size()));
        put16(h, 0);
        put32(h, sec.flags | (sec.comdat_selection ? flag_comdat : 0));
        for (std::size_t i = 0; i < 40; ++i) out[table + 40 * s + i] = h[i];
    }
    return out;
}

struct PeSection {
    std::string name;
    std::uint32_t rva = 0;
    std::uint32_t virtual_size = 0;   // 0 means the size of data
    Bytes data;
    std::uint32_t flags = flag_code;
};

// A PE32 image: headers in 0x400 bytes, then the sections' raw data on 0x200 boundaries in the given order.
inline Bytes write_pe(const std::vector<PeSection>& sections, std::uint32_t entry, std::uint32_t image_size)
{
    Bytes b(0x400, 0);
    b[0] = 'M'; b[1] = 'Z';
    // A fixed note in the unused space after the DOS header, so a file scanner can tell this
    // is a test image. Nothing reads these bytes: the PE header starts at 0x80.
    constexpr std::string_view note = "diffzilla synthetic test image, not a program";
    for (std::size_t k = 0; k < note.size(); ++k) b[0x40 + k] = std::uint8_t(note[k]);
    set32(b, 0x3c, 0x80);
    set32(b, 0x80, 0x00004550);
    const auto pe = std::size_t{0x80};
    auto set16 = [&](std::size_t at, std::uint16_t v) { b[at] = std::uint8_t(v); b[at + 1] = std::uint8_t(v >> 8); };
    set16(pe + 4, 0x014c);
    set16(pe + 6, std::uint16_t(sections.size()));
    set16(pe + 20, 224);
    set16(pe + 22, 0x0102);
    const auto opt = pe + 24;
    set16(opt, 0x010b);
    set32(b, opt + 16, entry);
    set32(b, opt + 28, 0x00400000);
    set32(b, opt + 32, 0x1000);
    set32(b, opt + 36, 0x200);
    set16(opt + 40, 4);
    set16(opt + 48, 4);
    set32(b, opt + 56, image_size);
    set32(b, opt + 60, 0x400);
    set16(opt + 68, 2);
    set32(b, opt + 92, 16);
    const auto table = opt + 224;
    std::size_t raw = 0x400;
    for (std::size_t i = 0; i < sections.size(); ++i) {
        const auto& s = sections[i];
        const auto rec = table + 40 * i;
        for (std::size_t k = 0; k < s.name.size() && k < 8; ++k) b[rec + k] = std::uint8_t(s.name[k]);
        const auto padded = (s.data.size() + 0x1ff) & ~std::size_t{0x1ff};
        set32(b, rec + 8, s.virtual_size ? s.virtual_size : std::uint32_t(s.data.size()));
        set32(b, rec + 12, s.rva);
        set32(b, rec + 16, std::uint32_t(padded));
        set32(b, rec + 20, padded ? std::uint32_t(raw) : 0);
        set32(b, rec + 36, s.flags);
        b.resize(raw + padded, 0);
        for (std::size_t k = 0; k < s.data.size(); ++k) b[raw + k] = s.data[k];
        raw += padded;
    }
    return b;
}

} // namespace diffzilla::spec
