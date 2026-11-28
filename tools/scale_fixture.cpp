// Generates a whole project at a chosen size, for proving that nothing refuses because a binary is large:
// the image, the mapping, one rebuilt object per module, the linked copy and its MAP. Nothing here is executed.
// Every function and data symbol is rebuilt byte for byte, so all rows of a comparison should match.

#include "diffzilla/project.hpp"
#include "synthetic_pe.hpp"

#include <charconv>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <string>
#include <vector>

namespace {
using namespace diffzilla;
namespace fs = std::filesystem;

struct Options {
    std::size_t modules = 5000, functions = 160, data = 40, fields = 4, symbol_bytes = 100, provenance = 48;
    fs::path out;
};

void write_file(const fs::path& path, std::string_view bytes)
{
    fs::create_directories(path.parent_path());
    std::ofstream file(path, std::ios::binary);
    file.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    if (!file.flush()) throw std::runtime_error("cannot write " + path.string());
}

void put16(std::string& out, std::uint16_t value) { out.append(reinterpret_cast<const char*>(&value), 2); }
void put32(std::string& out, std::uint32_t value) { out.append(reinterpret_cast<const char*>(&value), 4); }
void name8(std::string& out, std::string_view name)
{
    std::string fixed(name);
    fixed.resize(8, '\0');
    out += fixed;
}

struct CoffSymbol { std::string name; std::int16_t section = 0; std::uint32_t value = 0; bool function = false; };
struct CoffReloc { std::uint32_t offset = 0, symbol = 0; };

std::string coff(std::string_view code, const std::vector<CoffReloc>& code_relocs, std::string_view data,
                 const std::vector<CoffReloc>& data_relocs, const std::vector<CoffSymbol>& symbols)
{
    constexpr std::uint32_t headers = 20 + 2 * 40;
    const auto code_at = headers;
    const auto code_relocs_at = code_at + static_cast<std::uint32_t>(code.size());
    const auto data_at = code_relocs_at + static_cast<std::uint32_t>(code_relocs.size() * 10);
    const auto data_relocs_at = data_at + static_cast<std::uint32_t>(data.size());
    const auto symbols_at = data_relocs_at + static_cast<std::uint32_t>(data_relocs.size() * 10);
    std::string out;
    out.reserve(symbols_at + symbols.size() * 40);
    put16(out, 0x14c); put16(out, 2); put32(out, 0); put32(out, symbols_at);
    put32(out, static_cast<std::uint32_t>(symbols.size())); put16(out, 0); put16(out, 0);
    const auto section = [&](std::string_view name, std::string_view bytes, std::uint32_t at, std::uint32_t relocs_at,
                             std::size_t relocs, std::uint32_t flags) {
        name8(out, name); put32(out, 0); put32(out, 0); put32(out, static_cast<std::uint32_t>(bytes.size()));
        put32(out, at); put32(out, relocs_at); put32(out, 0); put16(out, static_cast<std::uint16_t>(relocs)); put16(out, 0);
        put32(out, flags);
    };
    section(".text", code, code_at, code_relocs_at, code_relocs.size(), 0x60300020);
    section(".data", data, data_at, data_relocs_at, data_relocs.size(), 0xc0300040);
    const auto relocs = [&](const std::vector<CoffReloc>& rows) {
        for (const auto& row : rows) { put32(out, row.offset); put32(out, row.symbol); put16(out, 6); }
    };
    out += code; relocs(code_relocs); out += data; relocs(data_relocs);
    std::string strings(4, '\0');
    for (const auto& symbol : symbols) {
        if (symbol.name.size() <= 8) name8(out, symbol.name);
        else { put32(out, 0); put32(out, static_cast<std::uint32_t>(strings.size())); strings += symbol.name; strings.push_back('\0'); }
        put32(out, symbol.value); put16(out, static_cast<std::uint16_t>(symbol.section));
        put16(out, symbol.function ? 0x20 : 0); out.push_back(2); out.push_back(0);
    }
    const auto size = static_cast<std::uint32_t>(strings.size());
    std::memcpy(strings.data(), &size, 4);
    out += strings;
    return out;
}

std::string hex(std::uint32_t value, int width)
{
    std::string text(static_cast<std::size_t>(width), '0');
    for (int at = width - 1; at >= 0 && value; --at, value >>= 4) text[static_cast<std::size_t>(at)] = "0123456789abcdef"[value & 15];
    return text;
}

int run(const Options& o)
{
    const std::uint32_t base = 0x400000, text_rva = 0x1000;
    const std::size_t code_bytes = o.functions * o.symbol_bytes, data_bytes = o.data * o.symbol_bytes;
    const auto text_size = static_cast<std::uint32_t>(o.modules * code_bytes);
    const auto data_rva = static_cast<std::uint32_t>((text_rva + text_size + 4095) & ~std::uint64_t{4095});
    const auto data_size = static_cast<std::uint32_t>(o.modules * data_bytes);
    const auto text_raw = (text_size + 511u) & ~511u, data_raw = (data_size + 511u) & ~511u;

    testing::SyntheticPe shape; shape.imports = false;
    auto pe = shape.build();
    constexpr std::size_t first_raw = 0x400;
    pe.resize(first_raw + text_raw + data_raw);
    testing::put16(pe, shape.pe + 6, 2);
    testing::put32(pe, shape.optional + 16, text_rva);
    testing::put32(pe, shape.optional + 56, (data_rva + data_size + 4095u) & ~4095u);
    const auto header = [&](std::size_t index, std::uint32_t virtual_size, std::uint32_t rva, std::uint32_t raw, std::uint32_t at,
                            std::uint32_t flags) {
        const auto row = shape.section_table + index * 40;
        testing::put32(pe, row + 8, virtual_size); testing::put32(pe, row + 12, rva);
        testing::put32(pe, row + 16, raw); testing::put32(pe, row + 20, at); testing::put32(pe, row + 36, flags);
    };
    header(0, text_size, text_rva, text_raw, first_raw, 0x60000020);
    header(1, data_size, data_rva, data_raw, first_raw + text_raw, 0xc0000040);
    std::fill(pe.begin() + first_raw, pe.end(), std::byte{0});
    const auto put_image = [&](std::uint32_t rva, std::string_view bytes) {
        const auto at = rva >= data_rva ? first_raw + text_raw + (rva - data_rva) : first_raw + (rva - text_rva);
        std::memcpy(pe.data() + at, bytes.data(), bytes.size());
    };

    Project p; p.id = "scale-project"; p.name = "Generated size proof";
    p.sections = {{"text", ".text", Rva{text_rva}, std::uint64_t{text_rva} + text_size},
                  {"data", ".data", Rva{data_rva}, std::uint64_t{data_rva} + data_size}};
    p.modules.reserve(o.modules); p.contributions.reserve(o.modules * 2);
    p.symbols.reserve(o.modules * (o.functions + o.data));
    p.references.reserve(o.modules * (o.functions + o.data) * o.fields);
    // Rows in real projects carry a source and record number, which is much of their length.
    const auto source = "generated-" + std::string(o.provenance, 's');
    const auto padding = source + ":1";
    p.extra_tables.push_back({"sources.csv", {"id", "label", "sha256", "records"}, {{source, "Generated", std::string(64, 'a'), "1"}}});
    std::string map_rows;
    std::string map = " Scale\n\n Timestamp is 00000000 (Thu Jan 01 00:00:00 1970)\n\n Preferred load address is 00400000\n\n"
                      " Start         Length     Name                   Class\n";
    map += " 0001:00000000 " + hex(text_size, 8) + "H .text                   CODE\n";
    map += " 0002:00000000 " + hex(data_size, 8) + "H .data                   DATA\n\n";
    map += "  Address         Publics by Value              Rva+Base       Lib:Object\n\n";
    const auto data_name = [](std::size_t module, std::size_t index) { return "_d" + std::to_string(module) + "_" + std::to_string(index); };
    const auto data_at = [&](std::size_t module, std::size_t index) { return data_rva + static_cast<std::uint32_t>(module * data_bytes + index * o.symbol_bytes); };
    std::string map_data;
    std::size_t fields = 0;
    for (std::size_t m = 0; m < o.modules; ++m) {
        const auto stem = "m" + std::to_string(m);
        const auto object = stem + ".obj";
        Module module; module.id = stem; module.name = stem; module.object_path = object; module.file = "modules/" + stem + ".toml";
        p.modules.push_back(std::move(module));
        const auto code_id = stem + "-code", data_id = stem + "-data";
        const auto code_at = text_rva + static_cast<std::uint32_t>(m * code_bytes);
        p.contributions.push_back({code_id, stem, "text", Rva{code_at}, code_bytes, SectionKind::Code, 4});
        p.contributions.push_back({data_id, stem, "data", Rva{data_at(m, 0)}, data_bytes, SectionKind::Data, 4});
        std::string code(code_bytes, '\x90'), data(data_bytes, '\xa5');
        std::vector<CoffSymbol> symbols; std::vector<CoffReloc> code_relocs, data_relocs;
        std::map<std::string, std::uint32_t> undefined;
        const auto next = (m + 1) % o.modules;
        const auto add_field = [&](bool in_code, std::size_t row_at, std::size_t index) {
            const bool outside = index % o.fields == 0 && o.modules > 1;
            const auto target_module = outside ? next : m;
            const auto target = (index + row_at) % o.data;
            const auto rva = (in_code ? code_at : data_at(m, 0)) + static_cast<std::uint32_t>(row_at);
            const auto target_rva = data_at(target_module, target);
            p.references.push_back({"r" + std::to_string(fields++), in_code ? code_id : data_id, Rva{rva}, RelocationKind::Dir32,
                                    data_name(target_module, target), 0, Rva{target_rva}, ReferenceState::Accepted, padding});
            (in_code ? code_relocs : data_relocs).push_back({static_cast<std::uint32_t>(row_at), 0});
            return data_name(target_module, target);
        };
        std::vector<std::pair<bool, std::string>> wanted;
        for (std::size_t f = 0; f < o.functions; ++f) {
            const auto at = f * o.symbol_bytes;
            const auto name = "_f" + std::to_string(m) + "_" + std::to_string(f);
            p.symbols.push_back({name, name, {}, code_id, Rva{code_at + static_cast<std::uint32_t>(at)},
                                 SymbolBinding::External, SymbolKind::Function, o.symbol_bytes, {}, {}, padding});
            symbols.push_back({name, 1, static_cast<std::uint32_t>(at), true});
            map_rows += " 0001:" + hex(code_at - text_rva + static_cast<std::uint32_t>(at), 8) + "       " + name + " "
                + hex(base + code_at + static_cast<std::uint32_t>(at), 8) + " f   " + object + "\n";
            for (std::size_t field = 0; field < o.fields; ++field) {
                const auto opcode = at + field * 5;
                code[opcode] = '\xb8';
                std::memset(code.data() + opcode + 1, 0, 4);
                wanted.emplace_back(true, add_field(true, opcode + 1, field));
            }
            code[at + o.symbol_bytes - 1] = '\xc3';
        }
        const auto data_start = data_at(m, 0);
        for (std::size_t d = 0; d < o.data; ++d) {
            const auto at = d * o.symbol_bytes;
            const auto name = data_name(m, d);
            p.symbols.push_back({name, name, {}, data_id, Rva{data_start + static_cast<std::uint32_t>(at)},
                                 SymbolBinding::External, SymbolKind::Data, o.symbol_bytes, {}, {}, padding});
            symbols.push_back({name, 2, static_cast<std::uint32_t>(at)});
            map_data += " 0002:" + hex(data_start - data_rva + static_cast<std::uint32_t>(at), 8) + "       " + name + " "
                + hex(base + data_start + static_cast<std::uint32_t>(at), 8) + "     " + object + "\n";
            for (std::size_t field = 0; field < o.fields; ++field) {
                const auto slot = at + field * 8;
                std::memset(data.data() + slot, 0, 4);
                wanted.emplace_back(false, add_field(false, slot, field));
            }
        }
        // Symbol table positions are only known once the object's own symbols are all listed.
        std::map<std::string, std::uint32_t> index;
        for (std::uint32_t at = 0; at < symbols.size(); ++at) index[symbols[at].name] = at;
        std::size_t next_code = 0, next_data = 0;
        for (const auto& [in_code, target] : wanted) {
            auto found = index.find(target);
            if (found == index.end()) {
                found = index.emplace(target, static_cast<std::uint32_t>(symbols.size())).first;
                symbols.push_back({target});
            }
            (in_code ? code_relocs[next_code++] : data_relocs[next_data++]).symbol = found->second;
        }
        // The image holds the linked addresses that the object leaves to its relocations.
        std::string code_image = code, data_image = data;
        const auto relocate = [&](std::string& bytes, const std::vector<CoffReloc>& relocs) {
            for (const auto& reloc : relocs) {
                const auto& name = symbols[reloc.symbol].name;
                const auto split = name.find('_', 2);
                const auto owner = std::stoull(name.substr(2, split - 2)), slot = std::stoull(name.substr(split + 1));
                const auto address = base + data_at(owner, slot);
                std::memcpy(bytes.data() + reloc.offset, &address, 4);
            }
        };
        relocate(code_image, code_relocs); relocate(data_image, data_relocs);
        put_image(code_at, code_image); put_image(data_start, data_image);
        write_file(o.out / "objects" / object, coff(code, code_relocs, data, data_relocs, symbols));
        if (m % 500 == 0) std::cerr << "module " << m << " of " << o.modules << '\n';
    }
    const auto image = parse_pe(pe);
    p.image = {"image", "scale.exe", image.sha256(), image.image_base(), image.image_size()};
    write_file(o.out / "scale.exe", std::string_view(reinterpret_cast<const char*>(pe.data()), pe.size()));
    write_file(o.out / "objects" / "linked.exe", std::string_view(reinterpret_cast<const char*>(pe.data()), pe.size()));
    write_file(o.out / "objects" / "linked.map", map + map_rows + map_data);
    std::cerr << "saving mapping\n";
    validate_structure(p);
    save_project_new(p, o.out / "project", true);
    std::cout << o.modules << " modules, " << p.symbols.size() << " symbols, " << p.references.size() << " relocation fields, "
              << pe.size() << " image bytes\n";
    return 0;
}

std::size_t number(std::string_view text)
{
    std::size_t value = 0;
    const auto done = std::from_chars(text.data(), text.data() + text.size(), value);
    if (done.ec != std::errc{} || done.ptr != text.data() + text.size()) throw std::runtime_error("not a number: " + std::string(text));
    return value;
}
} // namespace

int main(int argc, char** argv)
{
    try {
        Options options;
        for (int at = 1; at + 1 < argc; at += 2) {
            const std::string_view name = argv[at];
            if (name == "--out") options.out = argv[at + 1];
            else if (name == "--modules") options.modules = number(argv[at + 1]);
            else if (name == "--functions") options.functions = number(argv[at + 1]);
            else if (name == "--data") options.data = number(argv[at + 1]);
            else if (name == "--fields") options.fields = number(argv[at + 1]);
            else throw std::runtime_error("unknown option " + std::string(name));
        }
        if (options.out.empty()) throw std::runtime_error("Usage: scale_fixture --out NEW_DIR [--modules N] [--functions N] [--data N] [--fields N]");
        if (fs::exists(options.out)) throw std::runtime_error("the output folder already exists");
        return run(options);
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
