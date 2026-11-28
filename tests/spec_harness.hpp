// Shared helpers for the spec tests: build an original image plus mapping project and a rebuilt object from
// bytes, run the real diffzilla executable and read its JSON. Nothing here looks at how the program works.
#pragma once

#include "spec_images.hpp"
#include "test_case.hpp"

#include "diffzilla/image.hpp"
#include "diffzilla/project.hpp"
#include "diffzilla/seed.hpp"

#include "json.hpp"

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <optional>
#include <sstream>

namespace diffzilla::spec {

using nlohmann::json;
using diffzilla::test::need;
using diffzilla::test::require;

inline std::string cli_path()
{
    const auto& a = diffzilla::test::args();
    for (std::size_t i = 0; i + 1 < a.size(); ++i)
        if (a[i] == "--cli") return a[i + 1];
    throw std::runtime_error("the test was not given --cli PATH_TO_DIFFZILLA");
}

inline void write_file(const std::filesystem::path& path, const Bytes& bytes)
{
    std::filesystem::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(bytes.data()), std::streamsize(bytes.size()));
}

struct Run {
    int status = 0;
    std::string output;
};

// Runs the program with arguments; output (stdout and stderr) goes to a file and comes back as text.
inline Run run_cli(const diffzilla::test::TempDir& scratch, const std::vector<std::string>& arguments)
{
    static int counter = 0;
    const auto out = scratch.path() / ("cli-" + std::to_string(++counter) + ".txt");
    std::string command = "\"\"" + cli_path() + "\"";
    for (const auto& a : arguments) command += " \"" + a + "\"";
    command += " > \"" + out.string() + "\" 2>&1\"";
    Run run;
    run.status = std::system(command.c_str());
    std::ifstream in(out, std::ios::binary);
    std::ostringstream text;
    text << in.rdbuf();
    run.output = text.str();
    return run;
}

// An export --all that wrote every module. Exit 3 with only named gaps still exported them all: a fixture that maps
// part of its image leaves the rest out, and says so (C40). A blocked module (its unit line says "blocked   N errors")
// is a failure here; the summary's "(0 blocked, ...)" is not.
inline bool exported_every_module(const Run& run)
{
    if (run.status == 0) return true;
    return run.status == 3 && run.output.find("Not complete:") != std::string::npos && run.output.find("  blocked   ") == std::string::npos;
}

// ---------------------------------------------------------------------------------------------------------
// The original side: an image with .text at 0x401000, .rdata at 0x402000 and .data at 0x403000, and a mapping.

inline constexpr std::uint32_t text_rva = 0x1000, rdata_rva = 0x10000, data_rva = 0x20000;
inline constexpr std::uint32_t image_base = 0x400000;

enum class Where { Text, Rdata, Data, Bss };

struct LeftSymbol {
    std::string name;
    Where where = Where::Text;
    std::uint32_t offset = 0;                 // inside its section
    std::optional<std::uint64_t> size;
    bool function = false;
    std::string module = "a";
    bool is_static = false;
    std::string contribution;                 // an explicit piece id (Left::pieces); empty: one per module and section
};
struct LeftReference {
    Where where = Where::Text;
    std::uint32_t offset = 0;                 // of the field, inside its section
    std::string target;                       // a symbol name
    std::int64_t addend = 0;
    bool relative = false;                    // REL32, otherwise DIR32
    std::string bytes_target;                 // when set, the image bytes point here while the mapping names `target`
    std::string target_module;                // when set, the target is that module's symbol of the name (a local copy)
};

struct Left {
    Bytes text = Bytes(0x200, 0xCC), rdata = Bytes(0x200, 0), data = Bytes(0x200, 0);
    std::uint32_t bss_size = 0;               // virtual tail of .data past its raw bytes
    std::vector<LeftSymbol> symbols;
    std::vector<LeftReference> references;
    std::vector<std::string> modules{"a"};
    struct Mask { std::string symbol; std::uint64_t offset, size; DiffMaskSide side = DiffMaskSide::Both; bool file = false; };
    std::vector<Mask> masks;                  // symbol-relative masks stored in the project
    std::vector<PeSection> extra_sections;    // more image sections after .data (no project section is made for them)
    std::vector<std::pair<std::size_t, Bytes>> patches;   // file bytes overwritten after the image is laid out
    // Explicit contributions, for a module that holds more than one piece of a section (its .CRT$XCU slots
    // inside .data, say). A symbol joins one by naming its id.
    struct Piece { std::string id, module; Where where = Where::Data; std::uint32_t offset = 0, size = 0; };
    std::vector<Piece> pieces;
    // Where .rdata and .data start, for an original whose code outgrows the usual 60 KB.
    std::uint32_t rdata_start = rdata_rva, data_start = data_rva;

    Bytes& bytes(Where w) { return w == Where::Text ? text : w == Where::Rdata ? rdata : data; }   // Bss shares .data
    static std::uint32_t base(Where w)
    {
        return w == Where::Text ? text_rva : w == Where::Rdata ? rdata_rva : data_rva;   // Bss lies at the end of .data
    }
    std::uint32_t at(Where w) const { return w == Where::Text ? text_rva : w == Where::Rdata ? rdata_start : data_start; }
    void put(Where w, std::uint32_t offset, const Bytes& more)
    {
        auto& b = bytes(w);
        if (b.size() < offset + more.size()) b.resize(offset + more.size(), 0);
        for (std::size_t i = 0; i < more.size(); ++i) b[offset + i] = more[i];
    }
    LeftSymbol& fn(const std::string& name, std::uint32_t offset, const Bytes& code, std::string module = "a")
    {
        put(Where::Text, offset, code);
        symbols.push_back({name, Where::Text, offset, code.size(), true, std::move(module), false});
        return symbols.back();
    }
    LeftSymbol& datum(const std::string& name, Where w, std::uint32_t offset, const Bytes& content,
                      std::string module = "a")
    {
        put(w, offset, content);
        symbols.push_back({name, w, offset, content.size(), false, std::move(module), false});
        return symbols.back();
    }
    void ref(Where w, std::uint32_t offset, const std::string& target, std::int64_t addend = 0, bool relative = false,
             const std::string& bytes_target = "")
    {
        references.push_back({w, offset, target, addend, relative, bytes_target});
    }
    // A symbol in the zero-filled tail of .data, past its raw bytes.
    LeftSymbol& bss(const std::string& name, std::uint32_t offset, std::uint32_t size, std::string module = "a")
    {
        bss_size = std::max(bss_size, offset + size - std::uint32_t(data.size()));
        symbols.push_back({name, Where::Bss, offset, size, false, std::move(module), false});
        return symbols.back();
    }
    const LeftSymbol& find(const std::string& name) const
    {
        for (const auto& s : symbols) if (s.name == name) return s;
        throw std::runtime_error("no left symbol " + name);
    }
    const LeftSymbol& find(const std::string& name, const std::string& module) const
    {
        if (module.empty()) return find(name);
        for (const auto& s : symbols) if (s.name == name && s.module == module) return s;
        throw std::runtime_error("no left symbol " + name + " in " + module);
    }
    void ref_in(Where w, std::uint32_t offset, const std::string& target, const std::string& target_module,
                std::int64_t addend = 0, bool relative = false)
    {
        references.push_back({w, offset, target, addend, relative, "", target_module});
    }
    std::uint32_t rva_of(const LeftSymbol& s) const { return at(s.where) + s.offset; }

    // The image bytes: reference fields hold the value the linker would have written.
    Bytes image() const
    {
        Left copy = *this;
        for (const auto& r : references) {
            const auto& t = r.bytes_target.empty() ? find(r.target, r.target_module) : find(r.bytes_target);
            const auto target_va = image_base + rva_of(t) + std::int64_t(r.addend);
            const auto field_va = image_base + at(r.where) + r.offset;
            const auto value = r.relative ? target_va - (field_va + 4) : target_va;
            Bytes v;
            put32(v, std::uint32_t(value));
            copy.put(r.where, r.offset, v);
        }
        std::vector<PeSection> sections;
        sections.push_back({".text", text_rva, 0, copy.text, flag_code});
        sections.push_back({".rdata", rdata_start, 0, copy.rdata, flag_rdata});
        sections.push_back({".data", data_start, std::uint32_t(copy.data.size()) + bss_size, copy.data, flag_data});
        auto end = data_start + std::uint32_t(copy.data.size()) + bss_size;
        for (const auto& s : extra_sections) {
            sections.push_back(s);
            end = std::max<std::uint32_t>(end, s.rva + std::max<std::uint32_t>(s.virtual_size, std::uint32_t(s.data.size())));
        }
        auto out = write_pe(sections, text_rva, std::max<std::uint32_t>(0x30000, (end + 0xfff) & ~0xfffu));
        for (const auto& [at, bytes] : patches) {
            if (out.size() < at + bytes.size()) out.resize(at + bytes.size(), 0);
            for (std::size_t i = 0; i < bytes.size(); ++i) out[at + i] = bytes[i];
        }
        return out;
    }
};

// Writes the image and a saved project for it into dir; returns the project directory.
struct Original {
    std::filesystem::path image_path, project_dir;
};

inline Original write_original(const std::filesystem::path& dir, const Left& left,
                               std::optional<std::string> declared_size_policy = std::nullopt)
{
    (void)declared_size_policy;
    Original out;
    out.image_path = dir / "original.bin";
    out.project_dir = dir / "project";
    const auto image = left.image();
    write_file(out.image_path, image);
    const auto pe = diffzilla::parse_pe([&] {
        std::vector<std::byte> v(image.size());
        for (std::size_t i = 0; i < image.size(); ++i) v[i] = std::byte{image[i]};
        return v;
    }());

    Project p = diffzilla::create_project(pe, "spec", "original.exe");
    p.sections.clear();
    const std::pair<Where, const char*> secs[] = {{Where::Text, ".text"}, {Where::Rdata, ".rdata"}, {Where::Data, ".data"}};
    for (const auto& [w, n] : secs) {
        const auto size = std::uint64_t(const_cast<Left&>(left).bytes(w).size()) + (w == Where::Data ? left.bss_size : 0);
        p.sections.push_back({std::string("sec-") + n, n, Rva{left.at(w)}, left.at(w) + size});
    }
    for (const auto& m : left.modules) {
        Module mod;
        mod.id = "mod-" + m;
        mod.name = m;
        mod.object_path = m + ".obj";

        p.modules.push_back(mod);
    }
    // One contribution per module and section that holds a symbol of that module.
    std::map<std::pair<std::string, int>, std::pair<std::uint32_t, std::uint32_t>> extent;
    for (const auto& s : left.symbols) {
        if (!s.contribution.empty()) continue;
        const auto key = std::make_pair(s.module, int(s.where));
        const auto lo = s.offset, hi = s.offset + std::uint32_t(s.size.value_or(1));
        auto it = extent.find(key);
        if (it == extent.end()) extent[key] = {lo, hi};
        else { it->second.first = std::min(it->second.first, lo); it->second.second = std::max(it->second.second, hi); }
    }
    for (const auto& [key, ext] : extent) {
        const auto w = Where(key.second);
        Contribution c;
        c.id = "con-" + key.first + "-" + std::to_string(key.second);
        c.module_id = "mod-" + key.first;
        c.section_id = std::string("sec-") + (w == Where::Text ? ".text" : w == Where::Rdata ? ".rdata" : ".data");
        c.rva = Rva{left.at(w) + ext.first};
        c.size = ext.second - ext.first;
        c.kind = w == Where::Text ? SectionKind::Code : w == Where::Rdata ? SectionKind::ReadOnlyData
                 : w == Where::Bss ? SectionKind::Bss : SectionKind::Data;
        p.contributions.push_back(c);
    }
    for (const auto& piece : left.pieces) {
        Contribution c;
        c.id = piece.id;
        c.module_id = "mod-" + piece.module;
        c.section_id = std::string("sec-") + (piece.where == Where::Text ? ".text" : piece.where == Where::Rdata ? ".rdata" : ".data");
        c.rva = Rva{left.at(piece.where) + piece.offset};
        c.size = piece.size;
        c.kind = piece.where == Where::Text ? SectionKind::Code : piece.where == Where::Rdata ? SectionKind::ReadOnlyData
                 : piece.where == Where::Bss ? SectionKind::Bss : SectionKind::Data;
        p.contributions.push_back(c);
    }
    if (!left.pieces.empty())
        std::sort(p.contributions.begin(), p.contributions.end(),
                  [](const Contribution& a, const Contribution& b) { return a.rva.value < b.rva.value; });
    std::map<std::string, std::string> symbol_id;
    std::map<std::pair<std::string, std::string>, std::string> module_symbol_id;   // (name, module) -> id
    for (const auto& s : left.symbols) {
        ProjectSymbol ps;
        ps.id = "sym-" + s.name;
        if (symbol_id.count(s.name)) ps.id += "@" + s.module;   // the same static name in another module
        else symbol_id[s.name] = ps.id;
        module_symbol_id[{s.name, s.module}] = ps.id;
        ps.name = s.name;
        ps.display_name = s.name;
        ps.contribution_id = s.contribution.empty() ? "con-" + s.module + "-" + std::to_string(int(s.where)) : s.contribution;
        ps.rva = Rva{left.rva_of(s)};
        ps.binding = s.is_static ? SymbolBinding::Local : SymbolBinding::External;
        ps.kind = s.function ? SymbolKind::Function : SymbolKind::Data;
        ps.size = s.size;
        p.symbols.push_back(ps);
    }
    int n = 0;
    for (const auto& r : left.references) {
        const auto& t = r.bytes_target.empty() ? left.find(r.target, r.target_module) : left.find(r.bytes_target);
        ProjectReference pr;
        pr.id = "ref-" + std::to_string(++n);
        const auto source_rva = left.at(r.where) + r.offset;
        for (const auto& c : p.contributions)
            if (source_rva >= c.rva.value && source_rva < c.rva.value + c.size) pr.contribution_id = c.id;
        pr.source = Rva{source_rva};
        pr.kind = r.relative ? RelocationKind::Rel32 : RelocationKind::Dir32;
        pr.target_id = r.target_module.empty() ? symbol_id[r.target] : module_symbol_id[{r.target, r.target_module}];
        pr.addend = r.addend;
        pr.observed_target = Rva{std::uint32_t(left.rva_of(t) + r.addend)};
        pr.state = ReferenceState::Accepted;
        p.references.push_back(pr);
    }
    int mask_number = 0;
    for (const auto& m : left.masks) {
        DiffMask mask;
        mask.id = "mask-" + std::to_string(++mask_number);
        mask.image_sha256 = pe.sha256();
        if (!m.file) {
            mask.unit = "mod-" + left.find(m.symbol).module;
            mask.symbol = "sym-" + m.symbol;
        }
        mask.location = m.file ? DiffMaskLocation::File : DiffMaskLocation::Symbol;
        mask.offset = m.offset;
        mask.size = m.size;
        mask.side = m.side;
        mask.kind = DiffMaskKind::Unsolved;
        mask.note = "spec test mask";
        p.diff_configuration = with_diff_mask(p.diff_configuration, mask);
    }
    try { save_project_new(p, out.project_dir, true); } catch (const std::exception& e) { throw std::runtime_error(std::string("save_project_new: ") + e.what()); }
    return out;
}


}  // namespace diffzilla::spec
