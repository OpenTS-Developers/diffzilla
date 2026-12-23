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
#include <string>
#include <vector>

namespace diffzilla::testing
{
struct LeadCodeFixture {
    static constexpr std::uint32_t base = 0x400000, text = 0x1000, data = 0x3000;
    std::vector<std::byte> bytes;                    // From RVA 0x1000.
    std::map<std::uint32_t, std::uint32_t> fields;   // Offsets of address fields, and the RVAs they lead to.
    std::map<std::string, std::uint32_t> functions;  // Names and offsets.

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

    // Table 0x0C, three slots; `select_` at 0x18; its last case jumps into `before_`; `after_` at 0x3C.
    static LeadCodeFixture usual()
    {
        LeadCodeFixture f;
        f.name("before_");
        f.code({0xa1}); f.address(data); f.code({0x40, 0xc3, 0x8d, 0x40, 0x00, 0x8b, 0xc0});
        for (const auto slot : {0x25u, 0x2bu, 0x31u}) f.address_of(slot);
        f.name("select_");
        f.code({0x83, 0xf8, 0x02, 0x77, 0x19, 0x2e, 0xff, 0x24, 0x85}); f.address_of(0x0c);
        f.code({0xb8, 5, 0, 0, 0, 0xc3, 0xb8, 7, 0, 0, 0, 0xc3});
        f.code({0xe9, 0xcf, 0xff, 0xff, 0xff, 0x33, 0xc0, 0xc3, 0x8d, 0x40, 0x00});
        f.name("after_");
        f.code({0xb8, 1, 0, 0, 0, 0xc3});
        return f;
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
