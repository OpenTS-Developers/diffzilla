// A scene: an original (image plus mapping) and a rebuilt object that are compared by the real program,
// and the program's JSON read back. Nothing here looks at how the program works.
#pragma once

#include "spec_harness.hpp"

namespace diffzilla::spec {

inline json parse_json_output(const std::string& text)
{
    const auto open = text.find('{');
    const auto close = text.rfind('}');
    if (open == std::string::npos || close == std::string::npos || close < open)
        throw std::runtime_error("no JSON in the output: " + text.substr(0, 300));
    return json::parse(text.substr(open, close - open + 1));
}

// One symbol compared on its own: `diff PROJECT --image EXE --rebuilt-object OBJ --symbol NAME --format json`.
// In the program's words the original is "target" and the rebuilt side is "base".
inline std::string side(const json& row, const char* key)
{
    return row.contains(key) && row[key].is_string() ? row[key].get<std::string>() : std::string("-");
}

struct SymbolDiff {
    json j;
    std::string raw;
    int status = 0;
    bool parsed() const { return !j.is_null(); }
    double percent() const { return j.value("strict_percent", -1.0); }
    bool complete() const { return j.value("complete", false); }
    std::size_t rows() const { return j.contains("rows") ? j["rows"].size() : 0; }
    // Rows whose pair is not equal, as the program flags them (change 0 is equal).
    std::vector<json> flagged() const
    {
        std::vector<json> out;
        if (j.contains("rows"))
            for (const auto& r : j["rows"]) if (r.value("change", 0) != 0) out.push_back(r);
        return out;
    }
    std::size_t count_change(int change) const
    {
        std::size_t n = 0;
        if (j.contains("rows"))
            for (const auto& r : j["rows"]) if (r.value("change", 0) == change) ++n;
        return n;
    }
    std::size_t left_only() const { return count_change(4); }    // only in the original
    std::size_t right_only() const { return count_change(5); }   // only in the rebuilt side
    bool has_diagnostics() const { return j.contains("diagnostics") && !j["diagnostics"].empty(); }
    // Model word `matched`: 100, every row equal, nothing left unproved.
    bool matched() const
    {
        return parsed() && percent() == 100.0 && complete() && flagged().empty() && !has_diagnostics();
    }
    // Model word `differing`: the program found a real difference and finished the comparison.
    bool differing() const { return parsed() && complete() && (percent() < 100.0 || !flagged().empty()); }
    std::string describe() const
    {
        if (!parsed()) return "no JSON (exit " + std::to_string(status) + "): " + raw.substr(0, 300);
        std::string text = "percent " + std::to_string(percent()) + ", complete " + (complete() ? "yes" : "no") + ", " +
                           std::to_string(flagged().size()) + " flagged of " + std::to_string(rows()) + " rows";
        if (has_diagnostics()) text += ", diagnostics " + j["diagnostics"].dump().substr(0, 300);
        for (const auto& r : flagged())
            text += "; row " + side(r, "target") + " | " + side(r, "base");
        return text;
    }
    // All the reasons the program gave: diagnostics, annotations and the causes on flagged rows.
    std::string reasons() const
    {
        std::string text;
        if (j.contains("diagnostics")) text += j["diagnostics"].dump();
        if (j.contains("annotations")) text += j["annotations"].dump();
        for (const auto& r : flagged()) text += r["causes"].dump();
        return text;
    }
};

// Section numbers on the right are fixed: 1 .text, 2 .rdata, 3 .data, 4 .bss. Empty ones are left out of the file.
struct Scene {
    Left left;
    CoffObject right;
    std::vector<std::string> extra_arguments;
    std::string object_module = "a";          // the module whose rebuilt object `right` is
    std::vector<std::pair<std::string, CoffObject>> other_objects;   // more rebuilt objects, by module name

    Scene()
    {
        right.sections.resize(4);
        right.sections[0].name = ".text";
        right.sections[0].flags = flag_code | flag_align16;
        right.sections[1].name = ".rdata";
        right.sections[1].flags = flag_rdata | flag_align4;
        right.sections[2].name = ".data";
        right.sections[2].flags = flag_data | flag_align4;
        right.sections[3].name = ".bss";
        right.sections[3].flags = flag_bss | flag_align4;
    }
    CoffSection& section(Where w) { return right.sections[std::size_t(w)]; }
    // A function in the rebuilt .text at offset, with its relocations (offsets inside the function).
    void rfn(const std::string& name, std::uint32_t offset, const Bytes& code, std::vector<CoffReloc> relocs = {},
             bool is_static = false)
    {
        auto& t = right.sections[0];
        if (t.data.size() < offset + code.size()) t.data.resize(offset + code.size(), 0xCC);
        for (std::size_t i = 0; i < code.size(); ++i) t.data[offset + i] = code[i];
        for (auto& r : relocs) { r.offset += offset; t.relocs.push_back(r); }
        right.symbols.push_back({name, 1, offset, 0x20, std::uint8_t(is_static ? 3 : 2), "", 2});
    }
    void rdatum(const std::string& name, Where w, std::uint32_t offset, const Bytes& content,
                std::vector<CoffReloc> relocs = {}, bool is_static = false)
    {
        auto& s = section(w);
        if (s.data.size() < offset + content.size()) s.data.resize(offset + content.size(), 0);
        for (std::size_t i = 0; i < content.size(); ++i) s.data[offset + i] = content[i];
        for (auto& r : relocs) { r.offset += offset; s.relocs.push_back(r); }
        right.symbols.push_back({name, int(w) + 1, offset, 0, std::uint8_t(is_static ? 3 : 2), "", 2});
    }
    // A common symbol: external, no section, the value is the size.
    void common(const std::string& name, std::uint32_t size) { right.symbols.push_back({name, 0, size, 0, 2, "", 2}); }
    // An uninitialized object in the rebuilt .bss.
    void rbss(const std::string& name, std::uint32_t offset, std::uint32_t size)
    {
        auto& s = right.sections[3];
        s.bss_size = std::max(s.bss_size, offset + size);
        right.symbols.push_back({name, 4, offset, 0, 2, "", 2});
    }
    void undefined(const std::string& name) { right.symbols.push_back({name, 0, 0, 0, 2, "", 2}); }

    // Removes empty sections, renumbering the symbols that point into the later ones.
    static CoffObject prune(CoffObject o)
    {
        // A relocation to a name nobody defines, or a weak default nobody declares, needs an undefined symbol.
        {
            std::vector<std::string> missing;
            for (const auto& sym : o.symbols) {
                if (sym.storage != 105) continue;
                bool known = false;
                for (const auto& other : o.symbols) known = known || other.name == sym.weak_default;
                if (!known) missing.push_back(sym.weak_default);
            }
            for (const auto& name : missing) o.symbols.push_back({name, 0, 0, 0, 2, "", 2});
        }
        for (const auto& sec : o.sections)
            for (const auto& r : sec.relocs) {
                bool known = false;
                for (const auto& sym : o.symbols) known = known || sym.name == r.symbol;
                for (const auto& other : o.sections) known = known || other.name == r.symbol;
                if (!known) o.symbols.push_back({r.symbol, 0, 0, 0, 2, "", 2});
            }
        std::vector<int> map(o.sections.size() + 1, 0);
        std::vector<CoffSection> kept;
        for (std::size_t i = 0; i < o.sections.size(); ++i) {
            if (o.sections[i].data.empty() && !o.sections[i].bss_size) continue;
            kept.push_back(o.sections[i]);
            map[i + 1] = int(kept.size());
        }
        for (auto& s : o.symbols) if (s.section > 0) s.section = map[std::size_t(s.section)];
        o.sections = std::move(kept);
        return o;
    }

    // Writes both sides under a fresh directory and returns where.
    struct Written {
        Original original;
        std::filesystem::path object, directory;
    };
    Written write(const diffzilla::test::TempDir& root) const
    {
        static int serial = 0;
        const auto dir = root.path() / ("scene-" + std::to_string(++serial));
        std::filesystem::create_directories(dir);
        Written w;
        w.original = write_original(dir, left);
        w.object = dir / (object_module + ".obj");
        write_file(w.object, write_coff(prune(right)));
        for (const auto& [name, obj] : other_objects) write_file(dir / (name + ".obj"), write_coff(prune(obj)));
        w.directory = dir;
        return w;
    }

    SymbolDiff diff(const diffzilla::test::TempDir& root, const std::string& symbol,
                    const std::vector<std::string>& more = {}) const
    {
        const auto w = write(root);
        std::vector<std::string> args{"diff", w.original.project_dir.string(), "--image", w.original.image_path.string(),
                                      "--rebuilt-object", w.object.string(), "--symbol", symbol, "--module", object_module,
                                      "--format", "json"};
        for (const auto& m : more) args.push_back(m);
        for (const auto& m : extra_arguments) args.push_back(m);
        const auto run = run_cli(root, args);
        SymbolDiff d;
        d.raw = run.output;
        d.status = run.status;
        try { d.j = parse_json_output(run.output); } catch (const std::exception&) {}
        return d;
    }

    // The whole image against every object in a directory: `--rebuilt-root DIR`.
    json image_report_root(const diffzilla::test::TempDir& root, const std::vector<std::string>& more = {}) const
    {
        return image_report_root(root, write(root), more);
    }
    // The same for a scene written before, so a hand edit of its mapping reaches the report.
    json image_report_root(const diffzilla::test::TempDir& root, const Written& w,
                           const std::vector<std::string>& more = {}) const
    {
        const auto objects = w.directory / "objects";
        std::filesystem::create_directories(objects);
        std::filesystem::copy_file(w.object, objects / w.object.filename());
        for (const auto& [name, obj] : other_objects) std::filesystem::copy_file(w.directory / (name + ".obj"), objects / (name + ".obj"));
        std::vector<std::string> args{"diff", w.original.project_dir.string(), "--image", w.original.image_path.string(),
                                      "--mode", "image", "--rebuilt-root", objects.string(), "--format", "json"};
        for (const auto& m : more) args.push_back(m);
        const auto run = run_cli(root, args);
        return parse_json_output(run.output);
    }

    // The whole image against the rebuilt object: `diff PROJECT --image EXE --mode image --rebuilt-object OBJ`.
    json image_report(const diffzilla::test::TempDir& root, const std::vector<std::string>& more = {}) const
    {
        const auto w = write(root);
        std::vector<std::string> args{"diff", w.original.project_dir.string(), "--image", w.original.image_path.string(),
                                      "--mode", "image", "--rebuilt-object", w.object.string(), "--format", "json"};
        for (const auto& m : more) args.push_back(m);
        const auto run = run_cli(root, args);
        return parse_json_output(run.output);
    }
};

}  // namespace diffzilla::spec
