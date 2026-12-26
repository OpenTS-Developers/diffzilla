#pragma once
// Small code as Watcom arranges it: the jump tables of a function are directly in front of it, and nothing names them.
// The same code can be read as an original image and as a rebuilt OMF object.
#include "diffzilla/project.hpp"
#include "diffzilla/seed.hpp"
#include "diffzilla/toolchain_profile.hpp"
#include "synthetic_pe.hpp"

#include <algorithm>
#include <initializer_list>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace diffzilla::testing
{
struct LeadCodeFixture {
    static constexpr std::uint32_t base = 0x400000, text = 0x1000, constants = 0x2080, data = 0x3000, unset = 0x3080; // `unset` is segment _BSS.
    std::vector<std::byte> bytes;                    // From RVA 0x1000.
    std::map<std::uint32_t, std::uint32_t> fields;   // Offsets of address fields, and the RVAs they lead to.
    std::map<std::string, std::uint32_t> functions;  // Names and offsets.
    std::set<std::string> statics;                   // The functions that only this object knows.
    std::vector<std::byte> constant_bytes;           // From RVA 0x2080, at most 0x80. Segment CONST of the object.
    std::map<std::uint32_t, std::string> numbers;    // Address fields that lead to a name for a number in the object.
    std::map<std::uint32_t, std::uint32_t> constant_fields; // As `fields`, from the start of the constants.
    std::map<std::string, std::uint32_t> constant_names;    // Names in the segment of the constants, from its start.

    std::uint32_t size() const { return static_cast<std::uint32_t>(bytes.size()); }
    void name(const std::string& text_name) { functions[text_name] = size(); }
    void code(std::initializer_list<unsigned> values)
    {
        for (const auto value : values) bytes.push_back(static_cast<std::byte>(value));
    }
    void address(std::uint32_t rva)
    {
        fields[size()] = rva;
        code({0, 0, 0, 0});
        put32(bytes, size() - 4, base + rva);
    }
    void address_of(std::uint32_t offset) { address(text + offset); }
    void point(std::uint32_t field, std::uint32_t offset)
    {
        fields[field] = text + offset;
        put32(bytes, field, base + text + offset);
    }

    // Table 0x0C, one slot for each number in `cases`; then `select_`, whose last case jumps into `before_`, and
    // `after_`. With three offsets `select_` is at 0x18 and `after_` at 0x3C. `gap` is what separates the table from `select_`.
    static LeadCodeFixture usual(const std::vector<unsigned>& cases = {0, 1, 2}, const std::vector<unsigned>& gap = {})
    {
        const auto entry = static_cast<std::uint32_t>(0x0c + 4 * cases.size() + gap.size());
        LeadCodeFixture f;
        f.name("before_");
        f.code({0xa1}); f.address(data); f.code({0x40, 0x40, 0x40, 0x40, 0xc3, 0x8b, 0xc0});
        for (const auto slot : cases) f.address_of(entry + 13 + 6 * slot);
        for (const auto value : gap) f.code({value});
        f.name("select_");
        f.code({0x83, 0xf8, 0x02, 0x77, 0x19, 0x2e, 0xff, 0x24, 0x85}); f.address_of(0x0c);
        f.code({0xb8, 5, 0, 0, 0, 0xc3, 0xb8, 7, 0, 0, 0, 0xc3});
        f.code({0xe9, 0u - (entry + 0x1e) & 0xff, 0xff, 0xff, 0xff, 0x33, 0xc0, 0xc3, 0x8d, 0x40, 0x00});
        f.name("after_");
        f.code({0xb8, 1, 0, 0, 0, 0xc3});
        return f;
    }
    // `select_` at 0 as a build without optimization has it, with the table 0x08 between its code, and `after_` at 0x30.
    // `offsets` are the offsets that the table leads to.
    static LeadCodeFixture inside(const std::vector<std::uint32_t>& offsets = {0x1e, 0x24, 0x2a})
    {
        LeadCodeFixture f;
        f.name("select_");
        f.code({0x83, 0xf8, 0x02, 0x77, 0x25, 0xeb, 0x0d, 0x90});
        for (const auto slot : offsets) f.address_of(slot);
        f.code({0xc1, 0xe0, 0x02, 0x2e, 0xff, 0xa0}); f.address_of(0x08);
        f.code({0xb8, 5, 0, 0, 0, 0xc3, 0xb8, 7, 0, 0, 0, 0xc3, 0x33, 0xc0, 0xc3, 0x8d, 0x40, 0x00});
        f.name("after_");
        f.code({0xb8, 1, 0, 0, 0, 0xc3});
        return f;
    }

    // `select_` finds its case with `repne scas` in a list of values of `width` bytes, as -os builds have it: `before_`, the
    // list at 0x01, the table with one slot more than the list, `select_` and `after_`. Case n of the source is values[n],
    // and the list and its offsets start with the last one. Slot 0, or the last one of a list of dwords, is for no value.
    static LeadCodeFixture searching(unsigned width, const std::vector<std::uint32_t>& values)
    {
        const auto count = static_cast<std::uint32_t>(values.size());
        const auto table = 1 + count * width, entry = table + 4 * (count + 1);
        const auto cases = entry + 5 + 5 + (width == 2 ? 3 : 2) + (width == 4 ? 4 : 8), none = cases + 6 * count;
        LeadCodeFixture f;
        f.name("before_");
        f.code({0xc3});
        for (auto n = count; n-- > 0;)
            for (unsigned byte = 0; byte < width; ++byte) f.code({values[n] >> (8 * byte) & 0xff});
        if (width != 4) f.address_of(none);
        for (std::uint32_t n = 0; n < count; ++n) f.address_of(cases + 6 * (width == 4 ? count - 1 - n : n));
        if (width == 4) f.address_of(none);
        f.name("select_");
        f.code({0xb9, count + 1, 0, 0, 0, 0xbf}); f.address_of(1);
        if (width == 1) f.code({0xf2, 0xae});
        if (width == 2) f.code({0xf2, 0x66, 0xaf});
        if (width == 4) f.code({0xf2, 0xaf, 0x2e, 0xff, 0x67, 4 * (count - 1)});
        else { f.code({0x2e, 0xff, 0x24, 0x8d}); f.address_of(table); }
        for (std::uint32_t n = 0; n < count; ++n) f.code({0xb8, n + 1, 0, 0, 0, 0xc3});
        f.code({0x31, 0xc0, 0xc3});
        f.name("after_");
        f.code({0xb8, 1, 0, 0, 0, 0xc3});
        return f;
    }

    // The image with a base relocation directory that lists no address: every entry only fills the block.
    std::vector<std::byte> image_without_addresses() const
    {
        auto out = image();
        const auto entries = synthetic_at(0x2100) + 8;
        for (std::size_t n = 0; n < fields.size(); ++n) put16(out, entries + 2 * n, 0);
        return out;
    }
    // Without relocations the image has no base relocation directory.
    std::vector<std::byte> image(bool relocations = true) const
    {
        SyntheticPe shape;
        shape.imports = shape.declare_table = false;
        auto out = shape.build();
        std::ranges::copy(bytes, out.begin() + 0x200);
        std::fill(out.begin() + 0x200 + static_cast<std::ptrdiff_t>(bytes.size()), out.begin() + 0x400, std::byte{});
        if (!relocations) return out;
        std::ranges::copy(constant_bytes, out.begin() + synthetic_at(constants));
        const auto block = synthetic_at(0x2100);
        auto at = block + 8;
        for (const auto& [field, target] : fields) {
            put16(out, at, static_cast<std::uint16_t>(0x3000 | field));
            at += 2;
        }
        if (at % 4) at += 2;
        put32(out, block, text);
        put32(out, block + 4, static_cast<std::uint32_t>(at - block));
        put32(out, SyntheticPe::directories + 5 * 8, 0x2100);
        put32(out, SyntheticPe::directories + 5 * 8 + 4, static_cast<std::uint32_t>(at - block));
        return out;
    }
    // The same code as an OMF object. Its references give a segment and an offset, as Watcom's do.
    std::vector<std::byte> object() const
    {
        std::vector<std::byte> out;
        const auto record = [&](unsigned type, const std::vector<unsigned>& body) {
            const auto first = out.size();
            const auto length = static_cast<unsigned>(body.size() + 1);
            for (const auto value : {type, length & 255, length >> 8}) out.push_back(static_cast<std::byte>(value));
            for (const auto value : body) out.push_back(static_cast<std::byte>(value));
            unsigned sum = 0;
            for (auto n = first; n < out.size(); ++n) sum += std::to_integer<unsigned>(out[n]);
            out.push_back(static_cast<std::byte>(0u - sum));
        };
        const auto text_field = [](std::vector<unsigned>& body, std::string_view value) {
            body.push_back(static_cast<unsigned>(value.size()));
            for (const unsigned char c : value) body.push_back(c);
        };
        const auto segment = [&](unsigned length, unsigned name, unsigned class_name) {
            record(0x98, {0xa1, length & 255, length >> 8, name, class_name, 1}); // Dword aligned, use32.
        };
        std::vector<unsigned> names, publics{1, 1}, contents{1, 0, 0};
        text_field(names, "tables.c");
        record(0x80, names);
        names.clear();
        const bool has_unset = std::ranges::any_of(constant_fields, [](const auto& field) { return field.second >= unset; });
        for (const auto* value : {"", "_TEXT", "CODE", "_DATA", "DATA", "FLAT", "CONST"}) text_field(names, value);
        if (has_unset) for (const auto* value : {"_BSS", "BSS"}) text_field(names, value);
        record(0x96, names);
        segment(size(), 2, 3);
        segment(4, 4, 5);
        if (!constant_bytes.empty()) segment(static_cast<unsigned>(constant_bytes.size()), 7, 5);
        if (has_unset) segment(0x40, 8, 9);
        record(0x9a, {6});
        std::vector<unsigned> local_publics = publics;
        for (const auto& [function, offset] : functions) {
            auto& body = statics.contains(function) ? local_publics : publics;
            text_field(body, function);
            for (const auto value : {offset & 255, offset >> 8, 0u}) body.push_back(value);
        }
        record(0x90, publics);
        if (!statics.empty()) record(0xb6, local_publics);
        if (std::ranges::none_of(numbers, [](const auto& row) { return row.second == "_value"; }))
            record(0x90, {1, 2, 6, '_', 'v', 'a', 'l', 'u', 'e', 0, 0, 0});
        std::map<std::string, unsigned> externals;
        for (const auto& [field, number] : numbers) {
            if (!externals.emplace(number, static_cast<unsigned>(externals.size() + 1)).second) continue;
            std::vector<unsigned> external, absolute{0, 0, 0, 0};
            text_field(external, number);
            text_field(absolute, number);
            external.push_back(0);
            for (const auto shift : {0u, 8u, 16u, 24u}) absolute.push_back((base + fields.at(field)) >> shift & 255);
            absolute.push_back(0);
            record(0x8c, external);
            record(0x91, absolute);
        }
        for (const auto& [name, offset] : constant_names) {
            std::vector<unsigned> named{1, 3};
            text_field(named, name);
            for (const auto value : {offset & 255, offset >> 8, 0u}) named.push_back(value);
            record(0x90, named);
        }
        const auto segment_of = [](std::uint32_t target) { return target >= unset ? 4u : target >= data ? 2u : target >= constants ? 3u : 1u; };
        const auto add_contents = [&](std::vector<std::byte> image_free, const std::map<std::uint32_t, std::uint32_t>& links) {
            for (const auto& [field, target] : links)
                put32(image_free, field, numbers.contains(field) && &links == &fields ? 0 : target - (target >= unset ? unset : target >= data ? data : target >= constants ? constants : text));
            for (const auto value : image_free) contents.push_back(std::to_integer<unsigned>(value));
            record(0xa0, contents);
            for (const auto& [field, target] : links) {
                const bool number = numbers.contains(field) && &links == &fields;
                record(0x9d, {0xe4 | field >> 8, field & 255, number ? 0x16u : 0x14u, 1,
                              number ? externals.at(numbers.at(field)) : segment_of(target)}); // 32-bit, in group 1.
            }
        };
        add_contents(bytes, fields);
        contents = {3, 0, 0};
        if (!constant_bytes.empty()) add_contents(constant_bytes, constant_fields);
        record(0xa0, {2, 0, 0, 1, 2, 3, 4});
        record(0x8a, {0});
        return out;
    }
    // A mapping as a names list makes it: names and addresses, with no modules and no sizes.
    Project project(const std::vector<std::byte>& original, std::string compiler = "watcom10.6") const
    {
        auto project = create_project(parse_pe(original), "Tables", "original.exe");
        project.toolchain = std::move(compiler);
        for (const auto& [function, offset] : functions)
            project.symbols.push_back({function, function, {}, {}, Rva{text + offset}, SymbolBinding::External, SymbolKind::Function});
        derive_format_state(project);
        return project;
    }
    // The same with one module that owns all of the code.
    Project owned(const std::vector<std::byte>& original, std::string compiler = "watcom10.6") const
    {
        auto result = project(original, std::move(compiler));
        const auto section = std::ranges::find(result.sections, Rva{text}, &LogicalSection::start);
        result.modules.push_back({"m", "Module", "module.obj", "modules/m.toml"});
        result.contributions.push_back({"c", "m", section->id, Rva{text}, size(), SectionKind::Code, 4});
        for (auto& symbol : result.symbols) symbol.contribution_id = "c";
        return result;
    }
};
inline ProjectSymbol& symbol_of(Project& project, std::string_view id)
{
    return *std::ranges::find(project.symbols, id, &ProjectSymbol::id);
}
} // namespace diffzilla::testing
