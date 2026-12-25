// Model D (docs/model/replicated.md) as tests, with the policy adopted. Each case is named for its rule.
// The original is the model's REP fixture: four modules each hold their own copy of RAD_45 and ONE_RAD, an
// initializer in the _$E form and a .CRT$XCU slot; the rebuilt program defines each constant once, in `shared`.
// Section offsets are the model's: .text at 0x401000, .rdata at 0x410000 (the model's 0x440000) and .data at
// 0x420000 (the model's 0x450000). The RAD_45 copies are in .bss, as the compiler puts a constant filled at startup
// (the model put them in .data as zeros), so unit_a's copy is at .data+0x1010 and its reference at 0x401202.
//
// Every case records the RAD_45 and ONE_RAD groups through `edit --changes`, names the four slot pieces
// .CRT$XCU with `grouped-section` records, and adopts both Single policies with home `shared` through
// `replicated --adopt` (ONE_RAD first, since RAD_45's initializers read it). The rules checked are the ones
// that hold once a policy is adopted (D11, D12, D15 to D17, D24). The real program is run and its JSON read;
// nothing looks at how it works. Some cases run the report or the quick pairing in the process, for what they store
// there.
#include "spec_scene.hpp"
#include "diffzilla/diff.hpp"
#include "diff_image_mode.hpp"
#include "diff_project.hpp"
#include "diff_rebuilt_input.hpp"
#include "project_finish_cache.hpp"
#include "project_read_access.hpp"
#include "revision_editor.hpp"

#include <algorithm>
#include <filesystem>
#include <map>
#include <memory>
#include <cctype>
#include <cstring>
#include <set>
#include <tuple>

namespace fs = std::filesystem;
using namespace diffzilla::spec;
using diffzilla::test::TempDir;

namespace {

const std::string rad = "?RAD_45@@3NB", one = "?ONE_RAD@@3NB", real45 = "__real@4046800000000000";
const std::string real90 = "__real@4056800000000000";
const std::string turn = "?Turn@@YAXN@Z";
const std::vector<std::string> units{"unit_a", "unit_b", "unit_c", "shared"};
const char* const init_names[] = {"_$E11", "_$E21", "_$E31", "_$E41"};
const Bytes init_code = hex("DD 05 00 00 00 00 DC 0D 00 00 00 00 DD 1D 00 00 00 00 C3");
const Bytes one_rad_bytes = hex("39 9D 52 A2 46 DF 91 3F");
const std::uint32_t slot_at[] = {0x104, 0x108, 0x110, 0x114};   // each group member's slot, by unit
const std::string acknowledgements = "address-identity,initialization,destruction,runtime-scope";

// Gives every symbol without one its own contribution of exactly its size, so a module's mapped bytes are the
// sum of its symbols and pieces.
void tighten(Left& left)
{
    int n = 0;
    for (auto& s : left.symbols) {
        if (!s.contribution.empty()) continue;
        s.contribution = "con-" + s.module + "-s" + std::to_string(++n);
        left.pieces.push_back({s.contribution, s.module, s.where, s.offset, std::uint32_t(s.size.value_or(1))});
    }
}

// REP, the original (model section "Fixture").
Left rep_left()
{
    Left left;
    left.modules = units;
    const std::uint32_t copy_at[] = {0x1010, 0x1210, 0x1410, 0x1610}, one_at[] = {0x110, 0x310, 0x510, 0x710},
                        init_at[] = {0x500, 0x1500, 0x2500, 0x3500};
    left.datum(real45, Where::Rdata, 0x20, hex("00 00 00 00 00 80 46 40"), "shared");
    for (std::size_t i = 0; i < 4; ++i) {
        const auto& m = units[i];
        left.datum(one, Where::Rdata, one_at[i], one_rad_bytes, m).is_static = true;
        left.fn(init_names[i], init_at[i], init_code, m).is_static = true;
        left.ref_in(Where::Text, init_at[i] + 0x02, one, m);
        left.ref(Where::Text, init_at[i] + 0x08, real45);
        left.ref_in(Where::Text, init_at[i] + 0x0E, rad, m);
    }
    left.fn(turn, 0x200, hex("DC 0D 00 00 00 00 D9 E0 C3"), "unit_a");
    left.ref_in(Where::Text, 0x202, rad, "unit_a");
    left.datum("_g_Table", Where::Data, 0xA40, hex("00 00 00 00"), "unit_b");
    left.fn("_$E22", 0x1520, hex("C7 05 00 00 00 00 2A 00 00 00 C3"), "unit_b").is_static = true;
    left.ref(Where::Text, 0x1522, "_g_Table");
    left.fn("?Spin@@YAXXZ", 0x2200, hex("D9 E8 D9 FA DD D8 C3"), "unit_c");
    // The slot list, 0x104 to 0x117: _$E11, _$E21, _$E22, _$E31, _$E41, each module's slots its own piece.
    left.pieces.push_back({"con-unit_a-xcu", "unit_a", Where::Data, 0x104, 4});
    left.pieces.push_back({"con-unit_b-xcu", "unit_b", Where::Data, 0x108, 8});
    left.pieces.push_back({"con-unit_c-xcu", "unit_c", Where::Data, 0x110, 4});
    left.pieces.push_back({"con-shared-xcu", "shared", Where::Data, 0x114, 4});
    left.ref(Where::Data, 0x104, "_$E11");
    left.ref(Where::Data, 0x108, "_$E21");
    left.ref(Where::Data, 0x10C, "_$E22");
    left.ref(Where::Data, 0x110, "_$E31");
    left.ref(Where::Data, 0x114, "_$E41");
    // RAD_45 is filled at startup, so the compiler puts each copy in .bss, here the virtual tail of .data.
    for (std::size_t i = 0; i < 4; ++i) left.bss(rad, copy_at[i], 8, units[i]).is_static = true;
    tighten(left);
    return left;
}

// A rebuilt object: .text, .rdata, .data, .bss and .CRT$XCU, numbered 1 to 5 before empty ones are pruned.
struct Obj {
    CoffObject o;
    Obj()
    {
        o.sections.resize(5);
        o.sections[0] = {".text", {}, flag_code | flag_align16};
        o.sections[1] = {".rdata", {}, flag_rdata | flag_align4};
        o.sections[2] = {".data", {}, flag_data | flag_align4};
        o.sections[3] = {".bss", {}, flag_bss | flag_align4};
        o.sections[4] = {".CRT$XCU", {}, flag_data | flag_align4};
    }
    void put(int section, const std::string& name, const Bytes& bytes, std::vector<CoffReloc> relocs, bool fn, bool is_static)
    {
        auto& sec = o.sections[std::size_t(section - 1)];
        const auto at = std::uint32_t(sec.data.size());
        append(sec.data, bytes);
        for (auto& r : relocs) { r.offset += at; sec.relocs.push_back(r); }
        if (!name.empty())
            o.symbols.push_back({name, section, at, std::uint16_t(fn ? 0x20 : 0), std::uint8_t(is_static ? 3 : 2), "", 2});
    }
    void fn(const std::string& name, const Bytes& code, std::vector<CoffReloc> relocs = {}, bool is_static = false)
    {
        put(1, name, code, std::move(relocs), true, is_static);
    }
    void rdata(const std::string& name, const Bytes& bytes) { put(2, name, bytes, {}, false, false); }
    void data(const std::string& name, const Bytes& bytes) { put(3, name, bytes, {}, false, false); }
    void bss(const std::string& name, std::uint32_t size, bool is_static = false)
    {
        auto& sec = o.sections[3];
        o.symbols.push_back({name, 4, sec.bss_size, 0, std::uint8_t(is_static ? 3 : 2), "", 2});
        sec.bss_size += size;
    }
    void slot(const std::string& initializer) { put(5, "", Bytes(4, 0), {{0, initializer, reloc_dir32}}, false, false); }
};

// REP, the rebuilt side: shared.obj defines RAD_45 (uninitialized), ONE_RAD and _$E1 with its slot; unit_a.obj
// refers to the external RAD_45; unit_b.obj keeps only its g_Table initializer and slot. `multiplier` is the
// constant _$E1 multiplies by; `g_table_slot` false drops unit_b's slot.
std::map<std::string, Obj> rep_objects(const std::string& multiplier = real45, bool g_table_slot = true)
{
    std::map<std::string, Obj> out;
    auto& sh = out["shared"];
    sh.fn("_$E1", init_code, {{2, one}, {8, multiplier}, {14, rad}}, true);
    sh.rdata(one, one_rad_bytes);
    sh.rdata(real45, hex("00 00 00 00 00 80 46 40"));
    if (multiplier == real90) sh.rdata(real90, hex("00 00 00 00 00 80 56 40"));
    sh.bss(rad, 8);
    sh.slot("_$E1");
    out["unit_a"].fn(turn, hex("DC 0D 00 00 00 00 D9 E0 C3"), {{2, rad}});
    auto& b = out["unit_b"];
    b.fn("_$E22", hex("C7 05 00 00 00 00 2A 00 00 00 C3"), {{2, "_g_Table"}}, true);
    b.data("_g_Table", hex("00 00 00 00"));
    if (g_table_slot) b.slot("_$E22");
    out["unit_c"].fn("?Spin@@YAXXZ", hex("D9 E8 D9 FA DD D8 C3"));
    return out;
}

struct Rep {
    Left left = rep_left();
    std::map<std::string, Obj> objects = rep_objects();
};
struct Written {
    Original original;
    fs::path objects;
};
Written write_rep(const fs::path& root, const Rep& rep)
{
    static int serial = 0;
    const auto at = root / ("rep-" + std::to_string(++serial));
    Written w;
    w.original = write_original(at, rep.left);
    w.objects = at / "objects";
    fs::create_directories(w.objects);
    for (const auto& [m, obj] : rep.objects) write_file(w.objects / (m + ".obj"), write_coff(Scene::prune(obj.o)));
    return w;
}

// Fields the reports may leave null.
std::string str(const json& j, const char* key)
{
    return j.contains(key) && j[key].is_string() ? j[key].get<std::string>() : std::string();
}
std::uint64_t num(const json& j, const char* key)
{
    return j.contains(key) && j[key].is_number_unsigned() ? j[key].get<std::uint64_t>() : ~std::uint64_t{0};
}
std::string head(const std::string& text, std::size_t n = 600) { return text.substr(0, n); }
std::string hex32(std::uint32_t v)
{
    char b[16];
    std::snprintf(b, sizeof b, "0x%X", v);
    return b;
}

json run_json(const TempDir& dir, const std::vector<std::string>& args, const std::string& what)
{
    const auto run = run_cli(dir, args);
    try { return parse_json_output(run.output); }
    catch (const std::exception&) {
        throw std::runtime_error(what + " gave no JSON (exit " + std::to_string(run.status) + "): " + head(run.output, 400));
    }
}
// The unit report: every module against its rebuilt object.
json unit_report(const TempDir& dir, const Written& w)
{
    return run_json(dir, {"diff", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--all",
                          "--rebuilt-root", w.objects.string(), "--format", "json"},
                    "the unit report");
}
// The image report: the whole image against every rebuilt object.
json image_report(const TempDir& dir, const Written& w)
{
    return run_json(dir, {"diff", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--mode", "image",
                          "--rebuilt-root", w.objects.string(), "--format", "json"},
                    "the image report");
}

// The project IDs the harness gives: a symbol's first name is sym-NAME, later ones sym-NAME@MODULE; references
// are ref-N in the order they were added.
std::string symbol_id(const Left& left, const std::string& name, const std::string& module)
{
    for (const auto& s : left.symbols)
        if (s.name == name) return s.module == module ? "sym-" + name : "sym-" + name + "@" + module;
    throw std::runtime_error("no symbol " + name);
}
std::string reference_id(const Left& left, Where where, std::uint32_t offset)
{
    for (std::size_t i = 0; i < left.references.size(); ++i)
        if (left.references[i].where == where && left.references[i].offset == offset) return "ref-" + std::to_string(i + 1);
    throw std::runtime_error("no reference at " + std::to_string(offset));
}

// ------------------------------------------------------------------------------------- recording and adopting

std::string short_name(const std::string& linkage) { return linkage == rad ? "rad" : "one"; }

// The edit request that records both groups, every copy, RAD_45's initializer and slot roles, and the four
// .CRT$XCU slot pieces.
//
// Two spellings differ from the brief the cases were written to, both forced by the documented request format
// (docs/reference/project-format.md, docs/reference/edit-requests.md):
// - an initializer role's empty parent is written by leaving `parent` out; `parent = ""` is refused with
//   "parent must be nonempty";
// - a grouped name's base must equal its contribution's logical section, so the slot list 0x104..0x117 is
//   first recorded as a logical `.CRT` section inside the physical .data (the linker merged .CRT into .data).
std::string record_request(const Left& left, const std::string& digest)
{
    std::string t = "schema_version = 1\ndescription = \"Record RAD_45 and ONE_RAD\"\nbase_digest = \"" + digest + "\"\n";
    int record = 0;
    const auto provenance = [&] { return "provenance = \"src-rep:" + std::to_string(++record) + "\"\n"; };
    const auto q = [](const std::string& s) { return "\"" + s + "\""; };
    t += "\n[[edit]]\nop = \"source\"\nid = \"src-rep\"\nadd = true\nlabel = \"REP groups\"\nsha256 = \"" + std::string(64, 'a') +
         "\"\nrecords = 100\n";
    t += "\n[[edit]]\nop = \"split-section\"\nid = \"sec-.data\"\nat = " + hex32(data_rva + 0x104) +
         "\ntail = \"sec-crt\"\nname = \".CRT\"\n";
    t += "\n[[edit]]\nop = \"split-section\"\nid = \"sec-crt\"\nat = " + hex32(data_rva + 0x118) +
         "\ntail = \"sec-data-tail\"\nname = \".data\"\n";
    for (const auto& linkage : {one, rad}) {
        const auto g = "group-" + short_name(linkage);
        t += "\n[[edit]]\nop = \"replicated-group\"\nadd = true\nid = " + q(g) + "\nhome_symbol = " +
             q(symbol_id(left, linkage, "shared")) + "\nhome = " + q("copy-" + short_name(linkage) + "-shared") +
             "\nlinkage = " + q(linkage) + "\npolicy = \"single\"\n" + provenance();
        for (const auto& m : units)
            t += "\n[[edit]]\nop = \"replicated-copy\"\nadd = true\nid = " + q("copy-" + short_name(linkage) + "-" + m) +
                 "\ngroup = " + q(g) + "\nsymbol = " + q(symbol_id(left, linkage, m)) + "\nunit_kind = \"module\"\nunit = " +
                 q("mod-" + m) + "\n" + provenance();
    }
    for (std::size_t i = 0; i < 4; ++i) {
        const auto& m = units[i];
        const auto init_role = "role-init-" + m;
        t += "\n[[edit]]\nop = \"replicated-role\"\nadd = true\nid = " + q(init_role) + "\ncopy = " + q("copy-rad-" + m) +
             "\nrole = \"initializer\"\nentity = " + q(symbol_id(left, init_names[i], m)) +
             "\nentity_kind = \"symbol\"\nunit_kind = \"module\"\nunit = " + q("mod-" + m) + "\n" + provenance();
        t += "\n[[edit]]\nop = \"replicated-role\"\nadd = true\nid = " + q("role-slot-" + m) + "\ncopy = " + q("copy-rad-" + m) +
             "\nrole = \"initializer-slot\"\nentity = " + q(reference_id(left, Where::Data, slot_at[i])) +
             "\nentity_kind = \"reference\"\nunit_kind = \"module\"\nunit = " + q("mod-" + m) + "\nparent = " + q(init_role) +
             "\n" + provenance();
    }
    for (const auto& m : units)
        t += "\n[[edit]]\nop = \"grouped-section\"\nadd = true\nid = " + q("xcu-" + m) + "\ncontribution = " +
             q("con-" + m + "-xcu") + "\nname = \".CRT$XCU\"\n" + provenance();
    return t;
}

std::string digest_of(const TempDir& dir, const Written& w)
{
    const auto run = run_cli(dir, {"inspect", w.original.project_dir.string()});
    const std::string key = "Mapping snapshot ";
    const auto at = run.output.find(key);
    if (at == std::string::npos) return "";
    auto end = run.output.find_first_of("\r\n", at);
    auto d = run.output.substr(at + key.size(), end == std::string::npos ? std::string::npos : end - at - key.size());
    while (!d.empty() && (d.back() == ' ' || d.back() == '\t')) d.pop_back();
    return d;
}

// Records both groups (no policy adopted yet). Fails the case with the tool's message if it refuses.
void record_groups(const TempDir& dir, const Written& w, const Left& left, const std::string& rule)
{
    const auto digest = digest_of(dir, w);
    need(!digest.empty(), rule + ": `inspect` printed no mapping snapshot digest");
    const auto request = w.original.project_dir.parent_path() / "record.toml";
    {
        std::ofstream out(request, std::ios::binary);
        out << record_request(left, digest);
    }
    const auto edit = run_cli(dir, {"edit", w.original.project_dir.string(), "--changes", request.string()});
    need(edit.status == 0, rule + ": recording RAD_45 and ONE_RAD with `edit --changes` was expected to succeed; it exited " +
                               std::to_string(edit.status) + ": " + head(edit.output));
}
// Adopts both Single policies, home shared: ONE_RAD, then RAD_45, whose initializers read it.
void adopt(const TempDir& dir, const Written& w, const std::string& rule)
{
    for (const auto& linkage : {one, rad}) {
        const auto run = run_cli(dir, {"replicated", w.original.project_dir.string(), "--image", w.original.image_path.string(),
                                       "--group", linkage, "--adopt", acknowledgements});
        need(run.status == 0, rule + ": adopting the Single policy of " + linkage + " (home shared) was expected to succeed; it exited " +
                                  std::to_string(run.status) + ": " + head(run.output));
    }
}
void withdraw(const TempDir& dir, const Written& w, const std::string& rule)
{
    for (const auto& linkage : {rad, one}) {
        const auto run = run_cli(dir, {"replicated", w.original.project_dir.string(), "--image", w.original.image_path.string(),
                                       "--group", linkage, "--withdraw"});
        need(run.status == 0, rule + ": withdrawing " + linkage + " was expected to succeed; it exited " + std::to_string(run.status) +
                                  ": " + head(run.output));
    }
}

// A written REP with both policies adopted.
struct Adopted {
    Rep rep;
    Written w;
};
Adopted adopted_rep(const TempDir& dir, Rep rep, const std::string& rule)
{
    Adopted a{std::move(rep), {}};
    a.w = write_rep(dir.path(), a.rep);
    record_groups(dir, a.w, a.rep.left, rule);
    adopt(dir, a.w, rule);
    return a;
}

// The mapping proper (modules, sections, contributions, symbols, references), file by file.
std::map<std::string, std::string> mapping_files(const Written& w)
{
    std::map<std::string, std::string> out;
    const auto& root = w.original.project_dir;
    for (const auto& e : fs::recursive_directory_iterator(root)) {
        if (!e.is_regular_file()) continue;
        const auto rel = fs::relative(e.path(), root).generic_string();
        const auto top = rel.substr(0, rel.find('/'));
        if (top != "modules" && top != "contribs" && top != "symbols" && top != "relocs" && rel != "sections.csv") continue;
        std::ifstream in(e.path(), std::ios::binary);
        std::ostringstream text;
        text << in.rdbuf();
        out[rel] = text.str();
    }
    return out;
}

// ------------------------------------------------------------------------------------- reading the reports

const json* unit_row(const json& report, const std::string& module, const std::string& name)
{
    if (report.contains("symbols"))
        for (const auto& r : report["symbols"])
            if (str(r, "unit_id") == "mod-" + module && str(r, "name") == name) return &r;
    return nullptr;
}
double percent_of(const json& r)
{
    return r.contains("strict_percent") && r["strict_percent"].is_number() ? r["strict_percent"].get<double>() : -1.0;
}
// The model lets the tool name `omitted` its own way, as long as it is its own label: any state word that says
// "omit" is taken as it.
bool omitted_word(const std::string& state) { return state.find("omit") != std::string::npos; }
// The model's row words, read from a unit report row. "extent-unconfirmed" at 100 reads as matched with a size
// note, as the earlier spec suites do (Model B B54).
std::string unit_word(const json* r)
{
    if (!r) return "absent";
    const auto state = str(*r, "state");
    const auto p = percent_of(*r);
    if (omitted_word(state)) return "omitted";
    if ((state == "exact" || state == "extent-unconfirmed" || state == "bytes-match") && p == 100.0) return "matched";
    if (state == "target-only") return "left-only";
    if (state == "base-only") return "right-only";
    if (state == "value-diff" || state == "reloc-diff" || state == "size-diff" || state == "exact" || state == "extent-unconfirmed" || state == "bytes-match")
        return "differing";
    return state;
}
const json* image_row(const json& report, const std::string& id)
{
    if (report.contains("symbols"))
        for (const auto& r : report["symbols"])
            if (str(r, "symbol_id") == id) return &r;
    return nullptr;
}
bool listed_not_built(const json& report, const std::string& id)
{
    if (report.contains("not_built"))
        for (const auto& m : report["not_built"])
            if (m.contains("symbols"))
                for (const auto& s : m["symbols"])
                    if (str(s, "id") == id) return true;
    return false;
}
std::string image_word(const json& report, const std::string& id)
{
    if (const auto* r = image_row(report, id)) {
        const auto state = str(*r, "state");
        const auto p = percent_of(*r);
        if (omitted_word(state)) return "omitted";
        // "consistent" is the image report's word for a row paired through the linked image and equal.
        if ((state == "matched" || state == "extent-unconfirmed" || state == "bytes-match" || state == "consistent") && p == 100.0) return "matched";
        if (state == "matched" || state == "extent-unconfirmed" || state == "bytes-match" || state == "consistent" || state == "differing") return "differing";
        return state;
    }
    if (listed_not_built(report, id)) return "left-only";
    return "absent";
}
// The overview state of the image byte at an RVA.
std::string overview_state(const json& report, std::uint32_t rva, const char* key = "overview")
{
    if (report.contains(key))
        for (const auto& e : report[key]) {
            const auto at = e.value("rva", 0u), size = e.value("size", 0u);
            if (at <= rva && rva < at + size) return str(e, "state");
        }
    return "none";
}
bool reads_matched(const std::string& state) { return state == "matched" || state == "matching" || state == "exact"; }

std::uint64_t mapped_bytes(const Left& left, const std::string& module)
{
    std::uint64_t n = 0;
    for (const auto& p : left.pieces) if (p.module == module) n += p.size;
    return n;
}
std::uint64_t mapped_total(const Left& left)
{
    std::uint64_t n = 0;
    for (const auto& p : left.pieces) n += p.size;
    return n;
}
// Unit report rows of a module that start inside [lo, hi).
std::vector<const json*> unit_rows_at(const json& report, const std::string& module, std::uint32_t lo, std::uint32_t hi)
{
    std::vector<const json*> out;
    if (report.contains("symbols"))
        for (const auto& r : report["symbols"]) {
            const auto at = num(r, "target_rva");
            if (str(r, "unit_id") == "mod-" + module && at >= lo && at < hi) out.push_back(&r);
        }
    return out;
}
std::uint64_t category(const json& summary, const char* kind, const char* field)
{
    return summary.contains(kind) && summary[kind].is_object() ? summary[kind].value(field, std::uint64_t{0}) : 0;
}
// Every numeric field of a summary (top level, code and data) whose key says "omit".
std::uint64_t omitted_bytes(const json& summary)
{
    std::uint64_t n = 0;
    const auto add = [&](const json& j) {
        if (!j.is_object()) return;
        for (const auto& [k, v] : j.items())
            if (k.find("omit") != std::string::npos && v.is_number_unsigned()) n += v.get<std::uint64_t>();
    };
    add(summary);
    if (summary.contains("code")) add(summary["code"]);
    if (summary.contains("data")) add(summary["data"]);
    return n;
}
std::uint64_t target_total(const json& summary)
{
    return category(summary, "code", "target_bytes") + category(summary, "data", "target_bytes") +
           summary.value("padding_bytes", std::uint64_t{0});
}
// Matched bytes, weighed by score. The fixture's rebuilt functions carry no size records, so their extents stay
// unconfirmed and no byte counts as fully matched; a row at 100 still weighs all its bytes (Model B, B54).
std::uint64_t matched_total(const json& summary)
{
    const auto weight = [&](const char* kind) {
        return summary.contains(kind) && summary[kind].is_object() ? summary[kind].value("strict_weight", 0.0) : 0.0;
    };
    return std::uint64_t(weight("code") + weight("data") + 0.5);
}

// The omitted members' symbols: each non-home module's RAD_45 copy, ONE_RAD copy and RAD_45 initializer.
struct Part {
    std::string module, name;
};
std::vector<Part> omitted_symbols()
{
    std::vector<Part> out;
    for (std::size_t i = 0; i < 3; ++i)
        for (const auto& name : {rad, one, std::string(init_names[i])}) out.push_back({units[i], name});
    return out;
}
std::uint32_t slot_rva(std::size_t unit) { return data_rva + slot_at[unit]; }
const std::uint32_t g_table_slot_rva = data_rva + 0x10C;
const json* unit_entry(const json& report, const std::string& module)
{
    if (report.contains("units"))
        for (const auto& u : report["units"]) if (str(u, "module_id") == "mod-" + module) return &u;
    return nullptr;
}

std::uint32_t rva_of(const Left& left, const std::string& name, const std::string& module)
{
    return left.rva_of(left.find(name, module));
}
std::string row_text(const json* r) { return r ? head(r->dump(), 600) : std::string("no row"); }

}  // namespace

// ---------------------------------------------------------------------------------------------- D1

// D1: a group whose members have initializers and slots is the normal case. Both groups record, adopt, and are
// listed afterwards with their policy in force.
TEST_CASE(rule_d1_rep_groups_with_initializers_and_slots_record_and_adopt)
{
    TempDir dir;
    const auto a = adopted_rep(dir, Rep{}, "D1");
    const auto list = run_cli(dir, {"replicated", a.w.original.project_dir.string()});
    need(list.status == 0, "D1: listing the groups after adoption exited " + std::to_string(list.status) + ": " + head(list.output));
    for (const auto& linkage : {rad, one}) {
        const auto at = list.output.find(linkage);
        need(at != std::string::npos, "D1: the group list does not name " + linkage + ": " + head(list.output));
        const auto line = list.output.substr(at, list.output.find('\n', at) - at);
        need(line.find("4 copies") != std::string::npos, "D1: " + linkage + " was expected with 4 copies; the list says: " + line);
        need(line.find("no policy") == std::string::npos && line.find("policy") != std::string::npos,
             "D1: " + linkage + " was expected listed with its adopted policy; the list says: " + line);
    }
}

// ---------------------------------------------------------------------------------------------- D14

// Every annotation and diagnostic of a unit report row, as one text.
std::string row_notes(const json* r)
{
    std::string out;
    if (r)
        for (const char* key : {"annotations", "diagnostics"})
            if (r->contains(key) && (*r)[key].is_array())
                for (const auto& t : (*r)[key]) out += (t.is_string() ? t.get<std::string>() : t.dump()) + "\n";
    return out;
}
// The unit report's row for a rebuilt definition no original pairs with.
const json* base_only_row(const json& report, const std::string& module, const std::string& name)
{
    if (report.contains("symbols"))
        for (const auto& r : report["symbols"])
            if (str(r, "unit_id") == "mod-" + module && str(r, "name") == name && str(r, "state") == "base-only") return &r;
    return nullptr;
}

// D14(b): unit_c's object still defines its own static RAD_45, its initializer and its slot. unit_c's rows compare
// against those rebuilt parts as ordinary rows, not omitted, with a warning that names the group and says unit_c's
// object keeps its own copy. The other units' members stay omitted.
TEST_CASE(rule_d14_a_rebuilt_object_that_keeps_its_own_copy_compares_it_as_an_ordinary_row_with_a_warning)
{
    TempDir dir;
    Rep rep;
    auto& c = rep.objects["unit_c"];
    c.fn("_$E31", init_code, {{2, one}, {8, real45}, {14, rad}}, true);
    c.bss(rad, 8, true);
    c.slot("_$E31");
    const auto a = adopted_rep(dir, rep, "D14");
    const auto unit = unit_report(dir, a.w);
    std::string wrong;
    for (const auto& name : {rad, std::string("_$E31")}) {
        const auto* r = unit_row(unit, "unit_c", name);
        if (unit_word(r) != "matched") wrong += "unit_c " + name + ": " + unit_word(r) + " " + row_text(r) + "; ";
        const auto notes = row_notes(r);
        if (notes.find("RAD_45") == std::string::npos || notes.find("unit_c") == std::string::npos ||
            notes.find("has its own copy") == std::string::npos)
            wrong += "unit_c " + name + ": no warning that unit_c's object keeps its own RAD_45 copy (" + notes + "); ";
    }
    for (const auto* r : unit_rows_at(unit, "unit_c", slot_rva(2), slot_rva(2) + 4))
        if (unit_word(r) != "matched") wrong += "unit_c's slot: " + unit_word(r) + "; ";
    for (std::size_t i = 0; i < 2; ++i)
        for (const auto& name : {rad, std::string(init_names[i])})
            if (unit_word(unit_row(unit, units[i], name)) != "omitted")
                wrong += units[i] + " " + name + ": " + unit_word(unit_row(unit, units[i], name)) + "; ";
    if (unit_word(unit_row(unit, "unit_c", one)) != "omitted")
        wrong += "unit_c's ONE_RAD (its object keeps no copy of it): " + unit_word(unit_row(unit, "unit_c", one)) + "; ";
    need(wrong.empty(), "D14(b): expected unit_c's kept copy, initializer and slot compared as ordinary rows with a warning, "
                        "the other members omitted; seen: " + wrong);
}

// D14(b) with D24: the image report reads unit_c's kept copy and initializer as the unit report does, not omitted.
TEST_CASE(rule_d14_the_image_report_also_compares_a_kept_copy_as_an_ordinary_row)
{
    TempDir dir;
    Rep rep;
    auto& c = rep.objects["unit_c"];
    c.fn("_$E31", init_code, {{2, one}, {8, real45}, {14, rad}}, true);
    c.bss(rad, 8, true);
    c.slot("_$E31");
    const auto a = adopted_rep(dir, rep, "D14");
    const auto image = image_report(dir, a.w);
    std::string wrong;
    for (const auto& name : {rad, std::string("_$E31")}) {
        const auto id = symbol_id(a.rep.left, name, "unit_c");
        const auto word = image_word(image, id);
        if (word != "matched") wrong += "unit_c " + name + ": " + word + " " + row_text(image_row(image, id)) + "; ";
    }
    need(wrong.empty(), "D14(b): image report: unit_c keeps its own copy, so its rows should compare, not read omitted; seen: " +
                            wrong);
}

// D14(b): the image report says it as the unit report does. If the unit's original copy has another name than the group,
// no symbol of the mapping has a row for the object's static, but the static has one of its own.
TEST_CASE(rule_d14_the_image_report_says_that_a_unit_keeps_its_own_copy)
{
    for (const bool renamed : {false, true}) {
        TempDir dir;
        Rep rep;
        rep.objects["unit_c"].bss(rad, 8, true);
        const auto a = adopted_rep(dir, rep, "D14");
        if (renamed) {
            const auto symbol = symbol_id(a.rep.left, rad, "unit_c") + "," + rad;
            for (const auto& file : fs::recursive_directory_iterator(a.w.original.project_dir / "symbols")) {
                std::ifstream in(file.path(), std::ios::binary);
                std::string text{std::istreambuf_iterator<char>(in), {}};
                in.close();
                if (const auto at = text.find(symbol); at != text.npos)
                    std::ofstream(file.path(), std::ios::binary) << text.replace(at + symbol.size() - rad.size(), rad.size(), "?OLD_45@@3NA");
            }
        }
        const auto image = image_report(dir, a.w);
        std::string notes;
        std::size_t rows = 0;
        for (const auto& row : image["symbols"])
            if (str(row, "input") == "unit_c.obj" && str(row, "name") == rad) { notes += str(row, "state") + ": " + row_notes(&row); ++rows; }
        need(rows == 1 && notes.find("is Single, but unit_c's object has its own copy") != std::string::npos,
             std::string("D14(b): image report: the row of unit_c's own RAD_45 doesn't say that it is compared as recorded: ") + notes);
        need(notes.find("has its own copy") == notes.rfind("has its own copy"), "D14(b): image report: the row says it twice: " + notes);
    }
}

// D14(a): the rebuilt defines RAD_45 in unit_b.obj, not shared.obj. The home copy is left-only in shared, unit_b's
// RAD_45 is right-only, and a warning says the policy home is shared and the rebuilt defines it in unit_b.
TEST_CASE(rule_d14_a_home_the_rebuilt_defines_in_another_module_is_left_only_and_the_other_right_only_with_a_warning)
{
    TempDir dir;
    Rep rep;
    auto& sh = rep.objects["shared"];
    std::erase_if(sh.o.symbols, [](const auto& s) { return s.name == rad; });
    sh.o.sections[3].bss_size = 0;
    rep.objects["unit_b"].bss(rad, 8);
    const auto a = adopted_rep(dir, rep, "D14");
    const auto unit = unit_report(dir, a.w);
    std::string wrong;
    if (unit_word(unit_row(unit, "shared", rad)) != "left-only")
        wrong += "shared's home RAD_45: " + unit_word(unit_row(unit, "shared", rad)) + "; ";
    const auto* extra = base_only_row(unit, "unit_b", rad);
    if (!extra) wrong += "unit_b's rebuilt RAD_45: no right-only row; ";
    const auto notes = row_notes(extra);
    if (notes.find("shared") == std::string::npos || notes.find("unit_b") == std::string::npos)
        wrong += "unit_b's rebuilt RAD_45: no warning naming home shared and unit_b (" + notes + "); ";
    if (unit_word(unit_row(unit, "unit_b", rad)) != "omitted")
        wrong += "unit_b's original RAD_45 copy: " + unit_word(unit_row(unit, "unit_b", rad)) + "; ";
    need(wrong.empty(), "D14(a): " + wrong);
}

// D14(c): shared.obj and unit_b.obj both define a global RAD_45. The home pairs only with shared's, and unit_b's
// is a right-only row with a warning that names the home.
TEST_CASE(rule_d14_two_rebuilt_global_definitions_pair_the_home_with_the_home_module_and_warn_on_the_other)
{
    TempDir dir;
    Rep rep;
    rep.objects["unit_b"].bss(rad, 8);
    const auto a = adopted_rep(dir, rep, "D14");
    const auto unit = unit_report(dir, a.w);
    std::string wrong;
    const auto home = unit_word(unit_row(unit, "shared", rad));
    if (home == "left-only" || home == "omitted" || home == "absent") wrong += "shared's home RAD_45: " + home + "; ";
    const auto* extra = base_only_row(unit, "unit_b", rad);
    if (!extra) wrong += "unit_b's rebuilt RAD_45: no right-only row; ";
    const auto notes = row_notes(extra);
    if (notes.find("shared") == std::string::npos || notes.find("RAD_45") == std::string::npos)
        wrong += "unit_b's rebuilt RAD_45: no warning naming the group and home shared (" + notes + "); ";
    need(wrong.empty(), "D14(c): " + wrong);
}

// ---------------------------------------------------------------------------------------------- D15

// D15: each omitted member's copy, ONE_RAD copy and initializer reads omitted in the unit report: not left-only,
// not missing.
TEST_CASE(rule_d15_omitted_copies_and_initializers_read_omitted_in_the_unit_report)
{
    TempDir dir;
    const auto a = adopted_rep(dir, Rep{}, "D15");
    const auto unit = unit_report(dir, a.w);
    std::string wrong;
    for (const auto& p : omitted_symbols()) {
        const auto word = unit_word(unit_row(unit, p.module, p.name));
        if (word != "omitted") wrong += p.module + " " + p.name + ": " + word + "; ";
    }
    need(wrong.empty(), "D15: unit report: expected omitted (Single policy, home shared), seen: " + wrong);
}

// D15: each omitted member's slot reads omitted in the unit report. unit_a's and unit_c's slot pieces hold only
// the omitted slot; unit_b's first slot (0x108, _$E21) is omitted, its second (_$E22) is not.
TEST_CASE(rule_d15_omitted_slots_read_omitted_in_the_unit_report)
{
    TempDir dir;
    const auto a = adopted_rep(dir, Rep{}, "D15");
    const auto unit = unit_report(dir, a.w);
    std::string wrong;
    for (std::size_t i = 0; i < 3; ++i) {
        const auto rows = unit_rows_at(unit, units[i], slot_rva(i), slot_rva(i) + 4);
        if (rows.empty()) { wrong += units[i] + "'s slot at " + hex32(slot_rva(i)) + ": no row; "; continue; }
        for (const auto* r : rows)
            if (unit_word(r) != "omitted") wrong += units[i] + "'s slot at " + hex32(slot_rva(i)) + ": " + unit_word(r) + "; ";
    }
    need(wrong.empty(), "D15: unit report: expected each omitted slot as an omitted row, seen: " + wrong);
}

// D15: in the image report, the omitted symbols read omitted, none is listed as not built, and the omitted slot
// bytes read omitted in the byte overview.
TEST_CASE(rule_d15_omitted_copies_initializers_and_slots_read_omitted_in_the_image_report)
{
    TempDir dir;
    const auto a = adopted_rep(dir, Rep{}, "D15");
    const auto image = image_report(dir, a.w);
    std::string wrong;
    for (const auto& p : omitted_symbols()) {
        const auto id = symbol_id(a.rep.left, p.name, p.module);
        const auto word = image_word(image, id);
        if (word != "omitted") wrong += p.module + " " + p.name + ": " + word + "; ";
        if (listed_not_built(image, id)) wrong += p.module + " " + p.name + ": listed not built; ";
        const auto state = overview_state(image, rva_of(a.rep.left, p.name, p.module));
        if (!omitted_word(state)) wrong += p.module + " " + p.name + " overview: " + state + "; ";
    }
    for (std::size_t i = 0; i < 3; ++i) {
        const auto state = overview_state(image, slot_rva(i));
        if (!omitted_word(state)) wrong += units[i] + "'s slot at " + hex32(slot_rva(i)) + " overview: " + state + "; ";
    }
    need(wrong.empty(), "D15: image report: expected omitted (not left-only, not built or missing), seen: " + wrong);
}

// D15: an omitted row carries a reason naming the group and the home.
TEST_CASE(rule_d15_an_omitted_row_names_its_group_and_its_home)
{
    TempDir dir;
    const auto a = adopted_rep(dir, Rep{}, "D15");
    const auto image = image_report(dir, a.w);
    const auto* irow = image_row(image, symbol_id(a.rep.left, rad, "unit_a"));
    const auto itext = irow ? irow->dump() : std::string();
    need(itext.find("RAD_45") != std::string::npos && itext.find("shared") != std::string::npos,
         "D15: image report: unit_a's omitted RAD_45 copy was expected with a reason naming RAD_45 and home shared; seen: " +
             row_text(irow));
    const auto unit = unit_report(dir, a.w);
    const auto* urow = unit_row(unit, "unit_a", rad);
    const auto utext = urow ? urow->dump() : std::string();
    need(utext.find("RAD_45") != std::string::npos && utext.find("shared") != std::string::npos,
         "D15: unit report: unit_a's omitted RAD_45 copy was expected with a reason naming RAD_45 and home shared; seen: " +
             row_text(urow));
}

// D15: nothing omitted counts as not built or incomplete. Every rebuilt object exists and every other row
// compares, so no module is listed not built and no row is left incomplete.
TEST_CASE(rule_d15_omitted_members_are_not_counted_not_built_or_incomplete)
{
    TempDir dir;
    const auto a = adopted_rep(dir, Rep{}, "D15");
    const auto image = image_report(dir, a.w);
    const auto& s = image["summary"];
    need(s.value("not_built", -1) == 0, "D15: image report: expected 0 not built; the summary counts " + s["not_built"].dump() +
                                            ", listing " + head(image.value("not_built", json::array()).dump(), 300));
    need(s.value("incomplete", -1) == 0, "D15: image report: expected 0 incomplete rows; the summary counts " + s["incomplete"].dump());
    const auto unit = unit_report(dir, a.w);
    const auto& states = unit["summary"]["states"];
    need(states.value("target-only", -1) == 0 && states.value("incomplete", -1) == 0,
         "D15: unit report: expected no left-only (target-only) or incomplete rows; the state counts are " + states.dump());
}

// D15: with the slots omitted, a report that stores its finish parts and one that reuses them read as a report with
// no store. The store lives in the process, so this case runs the report in the process, not through the program.
TEST_CASE(rule_d15_omitted_slots_read_the_same_from_a_stored_finish)
{
    namespace d = diffzilla::diff;
    TempDir dir;
    const auto a = adopted_rep(dir, Rep{}, "D15");
    diffzilla::detail::RevisionEditor editor(diffzilla::load_project_snapshot(a.w.original.project_dir));
    const auto image = diffzilla::load_pe(a.w.original.image_path);
    d::ImageModeOptions options;
    options.rebuilt_root = a.w.objects;
    const auto cold = d::image_mode_report(editor.draft(), image, options);
    need(json::parse(cold.json)["summary"].value("omitted", 0) > 0, "D15: the report omitted nothing");
    options.finish_cache = std::make_shared<d::ProjectFinishCache>();
    for (const bool reused : {false, true}) {
        const auto before = d::image_finish_cache_stats();
        const auto report = d::image_mode_report(editor.draft(), image, options);
        const auto after = d::image_finish_cache_stats();
        const auto what = std::string(reused ? "the report that reuses the store" : "the report that fills the store");
        need(reused ? after.numbered_reused - before.numbered_reused == 1 && after.numbered_computed == before.numbered_computed
                    : after.numbered_computed - before.numbered_computed == 1 && after.numbered_reused == before.numbered_reused,
             "D15: " + what + " did not " + (reused ? "reuse" : "compute") + " the numbered links once");
        need(report.json == cold.json, "D15: " + what + " differs from a report with no store: " +
                                           head(json::diff(json::parse(cold.json), json::parse(report.json)).dump(), 1200));
        need(report.text == cold.text, "D15: " + what + " text differs from a report with no store");
    }
}

// How image_symbol_pair pairs each placed symbol of the mapping with a definition of its module's object: the
// definition's index and rule, or "none".
std::map<std::string, std::string> quick_pairs(const diffzilla::ProjectReadView& model, const std::filesystem::path& objects)
{
    namespace d = diffzilla::diff;
    std::map<std::string, std::string> module_of, out;
    for (const auto& contribution : model.contributions()) module_of[contribution.id] = contribution.module_id;
    for (const auto& module : model.modules()) {
        const auto path = d::configured_object_path(model, module.id, objects);
        if (!path || !std::filesystem::exists(*path)) continue;
        const auto object = d::capture_rebuilt_input(*path).object;
        for (const auto& symbol : model.symbols()) {
            if (!symbol.rva || module_of[symbol.contribution_id] != module.id) continue;
            d::SymbolInput target;
            target.name = symbol.name;
            target.native_symbol = symbol.id;
            const auto pair = d::image_symbol_pair(model, object, target, *path);
            out[symbol.id] = pair ? std::to_string(pair->index) + " " + std::string(d::pairing_rule_label(pair->rule)) : "none";
        }
    }
    return out;
}
// The same pairs read with what an earlier mapping stored and with nothing stored. Returns the second.
std::map<std::string, std::string> quick_pairs_as_cold(const diffzilla::ProjectReadView& model, const std::filesystem::path& objects,
                                                       const std::string& after)
{
    const auto lookups = diffzilla::diff::image_pairing_name_index_reads();
    const auto warm = quick_pairs(model, objects);
    need(diffzilla::diff::image_pairing_name_index_reads() > lookups,
         "D15: after " + after + " the quick pairing did not find the names through the mapping's name index");
    diffzilla::diff::forget_symbol_pairing();
    const auto cold = quick_pairs(model, objects);
    need(warm == cold, "D15: after " + after + " the quick pairing differs from one with nothing stored");
    return cold;
}

// The quick comparison of one symbol reuses what it read from the mapping while those rows are unchanged. A rename
// is read at once, and renaming back pairs every symbol as before. Run with the whole-draft edit and the typed edit.
TEST_CASE(rule_d15_quick_pairing_follows_a_rename)
{
    for (const bool typed : {false, true}) {
        TempDir dir;
        const auto a = adopted_rep(dir, Rep{}, "D15");
        diffzilla::detail::RevisionEditor editor(diffzilla::load_project_snapshot(a.w.original.project_dir));
        const auto before = quick_pairs_as_cold(editor.draft(), a.w.objects, "opening");
        const auto paired = std::ranges::find_if(before, [](const auto& entry) { return entry.second != "none"; });
        need(paired != before.end(), "D15: no symbol of the mapping pairs with a definition of its object");
        const auto id = paired->first;
        std::string name;
        for (const auto& symbol : editor.draft().symbols()) if (symbol.id == id) name = symbol.name;
        const auto rename = [&](const std::string& to) {
            if (typed) {
                diffzilla::SymbolPatch patch;
                patch.name = to;
                const std::vector<diffzilla::Operation> operations{diffzilla::SymbolOperation{id, diffzilla::EditMode::Update, patch}};
                need(editor.apply(operations, "Rename").changed, "D15: the typed rename did not change the mapping");
            } else
                need(editor.apply("Rename", [&](diffzilla::Project& draft) {
                         for (auto& symbol : draft.symbols) if (symbol.id == id) symbol.name = to;
                     }),
                     "D15: the rename did not change the mapping");
        };
        const auto how = std::string(typed ? "a typed rename" : "a rename");
        rename(name + "_renamed");
        need(quick_pairs_as_cold(editor.draft(), a.w.objects, how).at(id) == "none",
             "D15: after " + how + " the quick pairing does not read the new name");
        rename(name);
        need(quick_pairs_as_cold(editor.draft(), a.w.objects, how + " back") == before,
             "D15: after " + how + " back the quick pairing differs from the first one");
    }
}

// What the quick pairing stores from one mapping is not used for a mapping whose symbol modules, object paths,
// settings or working folder differ: each pairs as with nothing stored.
TEST_CASE(rule_d15_quick_pairing_reads_changed_modules_paths_settings_and_folder)
{
    TempDir dir;
    const auto a = adopted_rep(dir, Rep{}, "D15");
    diffzilla::detail::RevisionEditor editor(diffzilla::load_project_snapshot(a.w.original.project_dir));
    (void)quick_pairs_as_cold(editor.draft(), a.w.objects, "opening");
    // A placed symbol leaves its module: which names a module owns changes.
    // A replicated definition must keep its module, so the first symbol the mapping lets go is used.
    bool moved = false;
    for (std::size_t n = 0; !moved && n < editor.draft().symbols().size(); ++n) {
        const auto& symbol = editor.draft().symbols()[n];
        if (!symbol.rva || symbol.contribution_id.empty()) continue;
        const auto id = symbol.id;
        try {
            moved = editor.apply("Move a symbol out of its module", [&](diffzilla::Project& draft) {
                for (auto& row : draft.symbols) if (row.id == id) row.contribution_id.clear();
            });
        } catch (const diffzilla::ValidationError&) {}
    }
    need(moved, "D15: no symbol could leave its module");
    (void)quick_pairs_as_cold(editor.draft(), a.w.objects, "a symbol left its module");
    need(editor.undo(), "D15: the move did not undo");
    (void)quick_pairs_as_cold(editor.draft(), a.w.objects, "the move was undone");
    // A module's object path, and a unit's when the mapping has one.
    need(editor.apply("Move an object", [](diffzilla::Project& draft) {
             draft.modules.front().object_path = "moved/" + draft.modules.front().object_path;
             if (!draft.comparison_units.empty())
                 draft.comparison_units.front().object_path = "moved/" + draft.comparison_units.front().object_path;
         }),
         "D15: the object path did not change");
    (void)quick_pairs_as_cold(editor.draft(), a.w.objects, "an object path changed");
    need(editor.undo(), "D15: the object path change did not undo");
    (void)quick_pairs_as_cold(editor.draft(), a.w.objects, "the object path change was undone");
    // The settings: a saved pair from one object's definition to a symbol of another module.
    {
        namespace d = diffzilla::diff;
        const auto& model = editor.draft();
        const auto& module = model.modules().front();
        const auto path = d::configured_object_path(model, module.id, a.w.objects);
        need(path && std::filesystem::exists(*path), "D15: the first module has no object");
        const auto object = d::capture_rebuilt_input(*path).object;
        std::string definition;
        for (const auto& symbol : object.symbols()) if (d::rebuilt_definition(object, symbol)) { definition = symbol.name; break; }
        std::string other;
        for (const auto& symbol : model.symbols())
            if (symbol.rva && symbol.name != definition) other = symbol.id;
        need(!definition.empty() && !other.empty(), "D15: no definition and symbol for a saved pair");
        need(editor.update_diff_configuration("Pair", diffzilla::with_diff_pair(model.diff_configuration(),
                 "object:" + d::object_identity(model, *path), other, definition)),
             "D15: the saved pair did not change the settings");
    }
    (void)quick_pairs_as_cold(editor.draft(), a.w.objects, "a saved pair");
    // The working folder: object paths read relative to it.
    const auto folder = std::filesystem::current_path();
    const auto restore = std::shared_ptr<void>(nullptr, [&](void*) { std::filesystem::current_path(folder); });
    std::filesystem::current_path(dir.path());
    (void)quick_pairs_as_cold(editor.draft(), a.w.objects, "the working folder changed");
}

// The quick pairing stores which names a module owns with the symbol rows it read. Releasing the project, as the
// session does when it opens another or closes, frees them.
TEST_CASE(rule_d15_quick_pairing_frees_a_released_mapping)
{
    TempDir dir;
    const auto a = adopted_rep(dir, Rep{}, "D15");
    std::weak_ptr<const void> rows;
    {
        diffzilla::detail::RevisionEditor editor(diffzilla::load_project_snapshot(a.w.original.project_dir));
        rows = diffzilla::detail::ProjectReadAccess::weak_rows(editor.draft().symbols()).owner;
        (void)quick_pairs(editor.draft(), a.w.objects);
    }
    need(!rows.expired(), "D15: the quick pairing stored nothing from the mapping");
    diffzilla::diff::forget_symbol_pairing();
    need(rows.expired(), "D15: the released mapping's symbol rows are still alive");
}

// The quick pairing of a retained mapping, which finds the object's names through the name index, pairs every symbol
// as the same mapping with no name index, which reads every row. The scene has names in several modules and a
// saved pair to a symbol the object does not define.
TEST_CASE(rule_d15_quick_pairing_by_name_index_matches_reading_every_row)
{
    namespace d = diffzilla::diff;
    TempDir dir;
    const auto a = adopted_rep(dir, Rep{}, "D15");
    diffzilla::detail::RevisionEditor editor(diffzilla::load_project_snapshot(a.w.original.project_dir));
    {
        const auto& model = editor.draft();
        for (const auto& module : model.modules()) {
            const auto path = d::configured_object_path(model, module.id, a.w.objects);
            if (!path || !std::filesystem::exists(*path)) continue;
            const auto object = d::capture_rebuilt_input(*path).object;
            std::string definition;
            for (const auto& symbol : object.symbols()) if (d::rebuilt_definition(object, symbol)) { definition = symbol.name; break; }
            std::string other;
            for (const auto& symbol : model.symbols()) if (symbol.rva && symbol.name != definition) other = symbol.id;
            if (definition.empty() || other.empty()) continue;
            need(editor.update_diff_configuration("Pair", diffzilla::with_diff_pair(model.diff_configuration(),
                     "object:" + d::object_identity(model, *path), other, definition)),
                 "D15: the saved pair did not change the settings");
            break;
        }
    }
    std::map<std::string, int> names;
    for (const auto& symbol : editor.draft().symbols()) ++names[symbol.name];
    need(std::ranges::any_of(names, [](const auto& entry) { return entry.second > 1; }), "D15: no name is in several modules");
    const auto lookups = d::image_pairing_name_index_reads();
    const auto indexed = quick_pairs(editor.draft(), a.w.objects);
    need(d::image_pairing_name_index_reads() > lookups, "D15: the retained mapping did not use the name index");
    // A checked copy of the same mapping whose types are lent, not retained: it has no name index.
    using Access = diffzilla::detail::ProjectReadAccess;
    const auto project = std::make_shared<const diffzilla::Project>(editor.draft().materialize());
    auto lent = Access::retain(Access::revision(project));
    Access::family<diffzilla::OpaqueType>(lent) = Access::family<diffzilla::OpaqueType>(Access::borrow(*project));
    need(!lent.fixed_name_index(), "D15: the copy with lent types still has a name index");
    const auto scans = d::image_pairing_name_index_reads();
    const auto scanned = quick_pairs(lent, a.w.objects);
    need(d::image_pairing_name_index_reads() == scans, "D15: the lent project used a name index");
    need(indexed == scanned, "D15: pairing through the name index differs from reading every row");
}
// D15: withdrawing both policies returns every row to the state it had with no policy: recorded, not adopted.
TEST_CASE(rule_d15_withdrawing_both_policies_restores_the_recorded_states)
{
    TempDir dir;
    const Rep rep;
    const auto plain = write_rep(dir.path(), rep);
    record_groups(dir, plain, rep.left, "D15");
    const auto before_unit = unit_report(dir, plain);
    const auto before_image = image_report(dir, plain);
    const auto a = adopted_rep(dir, Rep{}, "D15");
    withdraw(dir, a.w, "D15");
    const auto table = [](const json& report, const char* where) {
        std::vector<std::string> rows;
        for (const auto& r : report["symbols"])
            rows.push_back(str(r, where) + " " + str(r, "name") + " " + str(r, "state") + " " + std::to_string(percent_of(r)));
        std::sort(rows.begin(), rows.end());
        std::string s;
        for (const auto& x : rows) s += x + "; ";
        return s;
    };
    const auto after_unit = unit_report(dir, a.w);
    need(table(after_unit, "unit_id") == table(before_unit, "unit_id"),
         "D15: unit report after withdrawing was expected to equal the no-policy report; before: " + head(table(before_unit, "unit_id")) +
             " | after: " + head(table(after_unit, "unit_id")));
    const auto after_image = image_report(dir, a.w);
    need(table(after_image, "symbol_id") == table(before_image, "symbol_id"),
         "D15: image report after withdrawing was expected to equal the no-policy report; before: " +
             head(table(before_image, "symbol_id")) + " | after: " + head(table(after_image, "symbol_id")));
}

// ---------------------------------------------------------------------------------------------- D13

// D13: adopting writes the policy and its review, and nothing else: modules, sections, contributions, symbols
// and references are byte-for-byte what they were after recording.
TEST_CASE(rule_d13_adopting_leaves_modules_contributions_symbols_and_references_unchanged)
{
    TempDir dir;
    const Rep rep;
    const auto w = write_rep(dir.path(), rep);
    record_groups(dir, w, rep.left, "D13");
    const auto before = mapping_files(w);
    adopt(dir, w, "D13");
    const auto after = mapping_files(w);
    std::string changed;
    for (const auto& [path, text] : after) {
        const auto it = before.find(path);
        if (it == before.end()) changed += path + " (new); ";
        else if (it->second != text) changed += path + "; ";
    }
    for (const auto& [path, text] : before) if (!after.count(path)) changed += path + " (removed); ";
    need(changed.empty(), "D13: adopting was expected to change only policy records; these mapping files changed: " + changed);
}

// D13: withdrawing and saving returns the mapping digest to its value before adoption.
TEST_CASE(rule_d13_withdrawing_returns_the_mapping_digest_to_its_value_before_adoption)
{
    TempDir dir;
    const Rep rep;
    const auto w = write_rep(dir.path(), rep);
    record_groups(dir, w, rep.left, "D13");
    const auto before = digest_of(dir, w);
    adopt(dir, w, "D13");
    const auto during = digest_of(dir, w);
    need(during != before, "D13: adopting did not change the mapping digest, so the policy was not recorded");
    withdraw(dir, w, "D13");
    const auto after = digest_of(dir, w);
    need(after == before, "D13: after withdrawing, the digest was expected to return to " + before + "; it is " + after);
}

// ---------------------------------------------------------------------------------------------- D12

// D12: 0x401202 in unit_a's ?Turn points at unit_a's own RAD_45 copy +0. Under the policy it compares as a
// reference to the home copy, which the rebuilt field (DIR32 on RAD_45 +0) names, so ?Turn matches.
TEST_CASE(rule_d12_a_reference_to_unit_as_copy_compares_against_the_home_and_matches)
{
    TempDir dir;
    const auto a = adopted_rep(dir, Rep{}, "D12");
    const auto image = image_report(dir, a.w);
    const auto iword = image_word(image, symbol_id(a.rep.left, turn, "unit_a"));
    need(iword == "matched", "D12: image report: ?Turn was expected matched (0x401202 against the home RAD_45); it reads " + iword +
                                 ": " + row_text(image_row(image, symbol_id(a.rep.left, turn, "unit_a"))));
    const auto unit = unit_report(dir, a.w);
    const auto* row = unit_row(unit, "unit_a", turn);
    need(unit_word(row) == "matched",
         "D12: unit report: ?Turn was expected matched (0x401202 against the home RAD_45); it reads " + unit_word(row) + ": " + row_text(row));
}

// ---------------------------------------------------------------------------------------------- D11 / D14

// D11: the home's RAD_45 copy, ONE_RAD copy and _$E41 compare against shared.obj's RAD_45, ONE_RAD and _$E1
// like any definition, and all match here.
// The original's RAD_45 copies are in .bss, as the rebuilt home is (Q24), so nothing differs.
TEST_CASE(rule_d11_the_home_copies_and_initializer_compare_against_shared_obj_and_match)
{
    TempDir dir;
    const auto a = adopted_rep(dir, Rep{}, "D11");
    const auto image = image_report(dir, a.w);
    const auto unit = unit_report(dir, a.w);
    std::string wrong;
    for (const auto& name : {rad, one, std::string("_$E41")}) {
        const auto iw = image_word(image, symbol_id(a.rep.left, name, "shared"));
        if (iw != "matched") wrong += "image " + name + ": " + iw + " " + row_text(image_row(image, symbol_id(a.rep.left, name, "shared"))) + "; ";
        const auto* row = unit_row(unit, "shared", name);
        if (unit_word(row) != "matched") wrong += "unit " + name + ": " + unit_word(row) + " " + row_text(row) + "; ";
    }
    need(wrong.empty(), "D11: the home's RAD_45, ONE_RAD and _$E41 were expected matched in both reports; seen: " + wrong);
}

// D11/D14: let the rebuilt _$E1 multiply by 90.0. The home row _$E41 differs, once, on the home; the omitted
// members stay omitted and do not hide it; the module and image counts include it.
TEST_CASE(rule_d11_a_rebuilt_home_initializer_that_differs_is_reported_differing_not_absorbed)
{
    TempDir dir;
    Rep rep;
    rep.objects = rep_objects(real90);
    const auto a = adopted_rep(dir, std::move(rep), "D11");
    const auto image = image_report(dir, a.w);
    const auto e41 = symbol_id(a.rep.left, "_$E41", "shared");
    const auto iw = image_word(image, e41);
    need(iw == "differing", "D11: image report: _$E41 against a _$E1 multiplying by 90.0 was expected differing; it reads " + iw + ": " +
                                row_text(image_row(image, e41)));
    need(image["summary"].value("differing", 0) >= 1,
         "D11: image report: the summary was expected to count the home difference; differing = " + image["summary"]["differing"].dump());
    std::string not_omitted;
    for (const auto& p : omitted_symbols()) {
        const auto w = image_word(image, symbol_id(a.rep.left, p.name, p.module));
        if (w != "omitted") not_omitted += p.module + " " + p.name + ": " + w + "; ";
    }
    need(not_omitted.empty(), "D11: image report: with the home differing, the omitted members were expected to stay omitted; seen: " +
                                  not_omitted);
    const auto unit = unit_report(dir, a.w);
    const auto* row = unit_row(unit, "shared", "_$E41");
    need(unit_word(row) == "differing", "D11: unit report: _$E41 was expected differing (45.0 against 90.0 at +08); it reads " +
                                            unit_word(row) + ": " + row_text(row));
    const auto* shared = unit_entry(unit, "shared");
    need(shared && !(*shared)["summary"].value("fully_matched", true),
         "D11: unit report: module shared was expected not fully matched with its home initializer differing");
}

// ---------------------------------------------------------------------------------------------- D16

// D16: unit_a's mapped bytes are copy 8 + initializer 19 + slot 4 + ONE_RAD 8 + ?Turn 9 = 48, the same total as
// before adoption. 39 sit in the omitted category, none of them in matched; matched holds ?Turn's 9 (D12).
TEST_CASE(rule_d16_unit_a_keeps_its_total_with_39_omitted_bytes_and_none_of_them_matched)
{
    TempDir dir;
    const auto a = adopted_rep(dir, Rep{}, "D16");
    const auto unit = unit_report(dir, a.w);
    const auto* u = unit_entry(unit, "unit_a");
    need(u != nullptr, "D16: the unit report has no unit_a");
    const auto& s = (*u)["summary"];
    const auto total = target_total(s), omitted = omitted_bytes(s), matched = matched_total(s);
    const auto mapped = mapped_bytes(a.rep.left, "unit_a");
    need(total == mapped, "D16: unit_a's total was expected to stay " + std::to_string(mapped) + " mapped bytes; it is " +
                              std::to_string(total));
    need(omitted == 39, "D16: unit_a's omitted category was expected to hold 39 bytes (31 of RAD_45's member, 8 of ONE_RAD); it holds " +
                            std::to_string(omitted) + " (summary " + head(s.dump(), 400) + ")");
    need(matched == 9, "D16: unit_a's matched bytes were expected to be ?Turn's 9 and none of the 39 omitted; it counts " +
                           std::to_string(matched));
    need(matched + omitted <= total, "D16: unit_a's categories (matched " + std::to_string(matched) + ", omitted " +
                                         std::to_string(omitted) + ") exceed its total " + std::to_string(total));
}

// D16: at image level the omitted category holds 117 bytes (93 for RAD_45's three omitted members, 24 for
// ONE_RAD's three omitted copies), its own line; none of those bytes reads matched; the categories sum to the
// mapping's total, as before adoption.
TEST_CASE(rule_d16_the_image_categories_sum_to_the_mapped_total_with_117_omitted_bytes)
{
    TempDir dir;
    const auto a = adopted_rep(dir, Rep{}, "D16");
    const auto image = image_report(dir, a.w);
    const auto& bytes = image["summary"]["overview_bytes"];
    std::uint64_t sum = 0, omitted = 0;
    for (const auto& [state, n] : bytes.items()) {
        if (state == "unmapped") continue;
        sum += n.get<std::uint64_t>();
        if (omitted_word(state)) omitted += n.get<std::uint64_t>();
    }
    const auto total = mapped_total(a.rep.left);
    need(omitted == 117, "D16: image report: the omitted category was expected to hold 117 bytes; it holds " + std::to_string(omitted) +
                             " (overview_bytes " + bytes.dump() + ")");
    need(sum == total, "D16: image report: the categories were expected to sum to the mapped total " + std::to_string(total) +
                           "; they sum to " + std::to_string(sum) + " (overview_bytes " + bytes.dump() + ")");
    std::string matched;
    for (const auto& p : omitted_symbols()) {
        const auto at = rva_of(a.rep.left, p.name, p.module);
        if (reads_matched(overview_state(image, at))) matched += p.module + " " + p.name + " at " + hex32(at) + "; ";
    }
    for (std::size_t i = 0; i < 3; ++i)
        if (reads_matched(overview_state(image, slot_rva(i)))) matched += units[i] + "'s slot at " + hex32(slot_rva(i)) + "; ";
    need(matched.empty(), "D16: image report: omitted bytes were counted as matched: " + matched);
}

// ---------------------------------------------------------------------------------------------- D17

// D17: with the three omitted slots removed, the original list holds _$E22 (unit_b) and _$E41 (shared), the
// same as the rebuilt list. The remaining slots match, unit_b's slot piece (two original slots, one omitted)
// matches, and no count finding is raised on the slot list.
TEST_CASE(rule_d17_after_removing_omitted_slots_the_remaining_slots_match)
{
    TempDir dir;
    const auto a = adopted_rep(dir, Rep{}, "D17");
    const auto image = image_report(dir, a.w);
    const auto e22 = overview_state(image, g_table_slot_rva), e41 = overview_state(image, slot_rva(3));
    need(reads_matched(e22) && reads_matched(e41), "D17: image report: the remaining slots were expected matched; _$E22's slot at " +
                                                       hex32(g_table_slot_rva) + " reads " + e22 + ", _$E41's at " +
                                                       hex32(slot_rva(3)) + " reads " + e41);
    std::string findings;
    for (const auto& f : image.value("layout_findings", json::array())) {
        const auto at = num(f, "rva");
        if (at >= slot_rva(0) && at < slot_rva(3) + 4) findings += f.dump() + "; ";
    }
    need(findings.empty(), "D17: image report: no finding was expected on the slot list after omission; seen: " + findings);
    const auto unit = unit_report(dir, a.w);
    std::string wrong;
    for (const auto& [m, lo, hi] : {std::tuple{std::string("unit_b"), g_table_slot_rva, g_table_slot_rva + 4},
                                    std::tuple{std::string("shared"), slot_rva(3), slot_rva(3) + 4}})
        for (const auto* r : unit_rows_at(unit, m, lo, hi))
            if (unit_word(r) != "matched") wrong += m + " slot row: " + unit_word(r) + " " + row_text(r) + "; ";
    need(wrong.empty(), "D17: unit report: the remaining slots were expected matched; seen: " + wrong);
    // Every row of the two modules matches or is omitted. (Their summaries can't read fully matched: the
    // fixture's rebuilt functions carry no size records, so their extents stay unconfirmed.)
    for (const auto& m : {std::string("unit_b"), std::string("shared")}) {
        std::string rows;
        for (const auto* r : unit_rows_at(unit, m, 0, ~std::uint32_t{0}))
            if (unit_word(r) != "matched" && unit_word(r) != "omitted")
                rows += str(*r, "name") + ": " + unit_word(r) + "; ";
        need(unit_entry(unit, m) && rows.empty(),
             "D17: unit report: module " + m + " was expected to match apart from its omitted rows; seen: " + rows);
    }
}

// D17: drop unit_b's g_Table slot from the rebuilt. _$E22's slot is not omitted and has no rebuilt counterpart,
// so it is a real difference, not absorbed by the omitted ones.
TEST_CASE(rule_d17_a_remaining_slot_with_no_rebuilt_counterpart_is_a_difference)
{
    TempDir dir;
    Rep rep;
    rep.objects = rep_objects(real45, false);
    const auto a = adopted_rep(dir, std::move(rep), "D17");
    const auto image = image_report(dir, a.w);
    const auto e22 = overview_state(image, g_table_slot_rva);
    need(e22 == "differing", "D17: image report: _$E22's slot at " + hex32(g_table_slot_rva) +
                                 " with no rebuilt slot was expected differing; it reads " + e22);
    const auto e41 = overview_state(image, slot_rva(3));
    need(reads_matched(e41), "D17: image report: _$E41's slot was expected still matched; it reads " + e41);
    const auto unit = unit_report(dir, a.w);
    const auto* u = unit_entry(unit, "unit_b");
    need(u != nullptr, "D17: the unit report has no unit_b");
    need(!(*u)["summary"].value("fully_matched", true),
         "D17: unit report: unit_b was expected not fully matched with _$E22's slot missing from the rebuilt");
    bool flagged = false;
    for (const auto* r : unit_rows_at(unit, "unit_b", g_table_slot_rva, g_table_slot_rva + 4))
        flagged = flagged || (unit_word(r) != "matched" && unit_word(r) != "omitted");
    need(flagged || unit.dump().find("_$E22") != std::string::npos,
         "D17: unit report: nothing flags _$E22's missing slot (no differing row at " + hex32(g_table_slot_rva) + ")");
}

// ---------------------------------------------------------------------------------------------- D24

// D24: under the adopted policies, the unit report and the image report give every original row the same state.
TEST_CASE(rule_d24_the_unit_and_image_reports_give_each_original_row_the_same_state_under_the_policy)
{
    TempDir dir;
    const auto a = adopted_rep(dir, Rep{}, "D24");
    const auto image = image_report(dir, a.w);
    const auto unit = unit_report(dir, a.w);
    std::string disagreements;
    for (const auto& s : a.rep.left.symbols) {
        const auto uw = unit_word(unit_row(unit, s.module, s.name));
        const auto iw = image_word(image, symbol_id(a.rep.left, s.name, s.module));
        if (uw != iw) disagreements += s.module + " " + s.name + ": unit " + uw + ", image " + iw + "; ";
    }
    for (std::size_t i = 0; i < 4; ++i) {
        const auto ow = overview_state(image, slot_rva(i));
        for (const auto* r : unit_rows_at(unit, units[i], slot_rva(i), slot_rva(i) + 4)) {
            const auto uw = unit_word(r);
            const bool same = (uw == "omitted" && omitted_word(ow)) || (uw == "matched" && reads_matched(ow)) || uw == ow;
            if (!same) disagreements += units[i] + "'s slot: unit " + uw + ", image overview " + ow + "; ";
        }
    }
    need(disagreements.empty(), "D24: the surfaces disagree: " + disagreements);
}

// D25 under the policy (Q17): export still cuts objects from the mapping, so every module keeps its own copy,
// initializer and slot, and export is not refused; the policy changes only what is reported.
TEST_CASE(rule_d25_under_the_policy_export_keeps_each_copy_initializer_and_slot_in_its_real_module)
{
    TempDir dir;
    const auto a = adopted_rep(dir, Rep{}, "D25");
    const auto out = dir.path() / "export";
    const auto run = run_cli(dir, {"export", a.w.original.project_dir.string(), "--image", a.w.original.image_path.string(),
                                   "--out", out.string(), "--all"});
    need(exported_every_module(run), "D25: export --all under the policy failed: " + head(run.output));
    for (std::size_t i = 0; i < 4; ++i) {
        const auto& m = units[i];
        const auto path = out / "objects" / (m + ".obj");
        if (!fs::exists(path)) { need(false, "D25: export wrote no " + m + ".obj"); continue; }
        const auto obj = diffzilla::diff::load_coff(path);
        const auto& syms = obj.symbols();
        const auto defined = [&](const std::string& name) {
            for (const auto& s : syms) if (s.name == name && s.location == diffzilla::diff::Location::Defined) return true;
            return false;
        };
        for (const auto& name : {rad, one, std::string(init_names[i])})
            need(defined(name), "D25: under the policy, exported " + m + ".obj does not define its own " + name);
        bool slot = false;
        for (const auto& sec : obj.sections())
            if (sec.storage != diffzilla::diff::Storage::Code)
                for (const auto& r : sec.relocations)
                    if (r.target < syms.size() && syms[r.target].name == init_names[i] && r.raw_type == reloc_dir32) slot = true;
        need(slot, "D25: under the policy, exported " + m + ".obj holds no slot pointing at " + init_names[i]);
    }
}

// D11 in a package report (Q17, Q18): the package exported under the policy compares against the rebuilt objects
// as the unit report does. The home's _$E41 pairs with the rebuilt _$E1 through its .CRT$XCU slot and matches;
// unit_a's _$E11 is omitted, not left-only.
TEST_CASE(rule_d11_the_package_report_pairs_the_home_initializer_through_its_slot)
{
    TempDir dir;
    const auto a = adopted_rep(dir, Rep{}, "D11");
    const auto out = dir.path() / "export";
    const auto exported = run_cli(dir, {"export", a.w.original.project_dir.string(), "--image", a.w.original.image_path.string(),
                                        "--out", out.string(), "--all"});
    need(exported_every_module(exported), "D11: export --all under the policy failed: " + head(exported.output));
    const auto package = run_json(dir, {"diff", a.w.original.project_dir.string(), "--image", a.w.original.image_path.string(),
                                        "--target", "package:" + out.string(), "--all", "--rebuilt-root", a.w.objects.parent_path().string(),
                                        "--format", "json"},
                                  "the package report");
    const auto* home = unit_row(package, "shared", "_$E41");
    need(home != nullptr, "D11: the package report has no row for shared's _$E41: " + head(package.dump(), 1200));
    if (home)
        need(unit_word(home) == "matched" && str(*home, "base_name") == "_$E1",
             "D11: in the package report shared's _$E41 reads " + unit_word(home) + " against " + str(*home, "base_name") +
                 ", not matched against _$E1 through its slot");
    const auto* omitted = unit_row(package, "unit_a", "_$E11");
    need(omitted && unit_word(omitted) == "omitted",
         "D11: in the package report unit_a's _$E11 reads " + unit_word(omitted) + ", not omitted");
}

// ================================================================================== evidence, home and review
//
// D3 to D8 build a REP whose original breaks one evidence rule, propose the groups and adopt them: the model
// expects a refusal that names the member, the offset and both values, with the project unchanged. D10 and D20
// change a reviewed input after adoption. D21 to D23 check the preview and the history of adopt and withdraw.

namespace {

// What the recording edit proposes. The defaults are record_request's groups.
struct Proposal {
    bool one_group = true;                                              // propose the ONE_RAD group at all
    std::vector<std::string> rad_members = units, one_members = units;  // modules with a member
    std::map<std::string, std::string> rad_symbol;                      // module -> its RAD_45 member's symbol id, when not its own copy
    std::map<std::string, std::string> one_symbol;                      // module -> its ONE_RAD member's symbol id, when not its own copy
    std::vector<std::pair<std::string, std::string>> extra_rad;         // more RAD_45 members: module, symbol id
    std::string rad_home = "\"copy-rad-shared\"";                       // RAD_45's home, as a TOML value
    std::string rad_home_symbol;                                        // empty: shared's RAD_45 copy
    std::set<std::string> no_slot_role;                                 // modules whose slot role is left out
    std::map<std::string, std::string> init_unit;                       // module -> the unit its initializer role names
};

std::string own_symbol_id(const Left& left, const std::string& name) { return symbol_id(left, name, left.find(name).module); }

std::string proposal_request(const Left& left, const std::string& digest, const Proposal& p)
{
    std::string t = "schema_version = 1\ndescription = \"Propose RAD_45 and ONE_RAD\"\nbase_digest = \"" + digest + "\"\n";
    int record = 0;
    const auto provenance = [&] { return "provenance = \"src-rep:" + std::to_string(++record) + "\"\n"; };
    const auto q = [](const std::string& s) { return "\"" + s + "\""; };
    t += "\n[[edit]]\nop = \"source\"\nid = \"src-rep\"\nadd = true\nlabel = \"REP groups\"\nsha256 = \"" + std::string(64, 'a') +
         "\"\nrecords = 100\n";
    t += "\n[[edit]]\nop = \"split-section\"\nid = \"sec-.data\"\nat = " + hex32(data_rva + 0x104) +
         "\ntail = \"sec-crt\"\nname = \".CRT\"\n";
    t += "\n[[edit]]\nop = \"split-section\"\nid = \"sec-crt\"\nat = " + hex32(data_rva + 0x118) +
         "\ntail = \"sec-data-tail\"\nname = \".data\"\n";
    const auto copy = [&](const std::string& id, const std::string& group, const std::string& symbol, const std::string& m) {
        t += "\n[[edit]]\nop = \"replicated-copy\"\nadd = true\nid = " + q(id) + "\ngroup = " + q(group) + "\nsymbol = " + q(symbol) +
             "\nunit_kind = \"module\"\nunit = " + q("mod-" + m) + "\n" + provenance();
    };
    if (p.one_group) {
        t += "\n[[edit]]\nop = \"replicated-group\"\nadd = true\nid = \"group-one\"\nhome_symbol = " + q(symbol_id(left, one, "shared")) +
             "\nhome = \"copy-one-shared\"\nlinkage = " + q(one) + "\npolicy = \"single\"\n" + provenance();
        for (const auto& m : p.one_members) {
            const auto it = p.one_symbol.find(m);
            copy("copy-one-" + m, "group-one", it != p.one_symbol.end() ? it->second : symbol_id(left, one, m), m);
        }
    }
    t += "\n[[edit]]\nop = \"replicated-group\"\nadd = true\nid = \"group-rad\"\nhome_symbol = " +
         q(p.rad_home_symbol.empty() ? symbol_id(left, rad, "shared") : p.rad_home_symbol) + "\nhome = " + p.rad_home +
         "\nlinkage = " + q(rad) + "\npolicy = \"single\"\n" + provenance();
    for (const auto& m : p.rad_members) {
        const auto it = p.rad_symbol.find(m);
        copy("copy-rad-" + m, "group-rad", it != p.rad_symbol.end() ? it->second : symbol_id(left, rad, m), m);
    }
    for (const auto& [m, symbol] : p.extra_rad) copy("copy-rad-" + m + "-extra", "group-rad", symbol, m);
    for (std::size_t i = 0; i < 4; ++i) {
        const auto& m = units[i];
        if (std::find(p.rad_members.begin(), p.rad_members.end(), m) == p.rad_members.end()) continue;
        const auto it = p.init_unit.find(m);
        const auto unit = it != p.init_unit.end() ? it->second : m;
        const auto init_role = "role-init-" + m;
        t += "\n[[edit]]\nop = \"replicated-role\"\nadd = true\nid = " + q(init_role) + "\ncopy = " + q("copy-rad-" + m) +
             "\nrole = \"initializer\"\nentity = " + q(own_symbol_id(left, init_names[i])) +
             "\nentity_kind = \"symbol\"\nunit_kind = \"module\"\nunit = " + q("mod-" + unit) + "\n" + provenance();
        if (p.no_slot_role.count(m)) continue;
        t += "\n[[edit]]\nop = \"replicated-role\"\nadd = true\nid = " + q("role-slot-" + m) + "\ncopy = " + q("copy-rad-" + m) +
             "\nrole = \"initializer-slot\"\nentity = " + q(reference_id(left, Where::Data, slot_at[i])) +
             "\nentity_kind = \"reference\"\nunit_kind = \"module\"\nunit = " + q("mod-" + m) + "\nparent = " + q(init_role) +
             "\n" + provenance();
    }
    for (const auto& m : units)
        t += "\n[[edit]]\nop = \"grouped-section\"\nadd = true\nid = " + q("xcu-" + m) + "\ncontribution = " +
             q("con-" + m + "-xcu") + "\nname = \".CRT$XCU\"\n" + provenance();
    return t;
}

void write_text(const fs::path& path, const std::string& text)
{
    std::ofstream out(path, std::ios::binary);
    out << text;
}
Run edit_with(const TempDir& dir, const Written& w, const std::string& request)
{
    static int n = 0;
    const auto path = w.original.project_dir.parent_path() / ("request-" + std::to_string(++n) + ".toml");
    write_text(path, request);
    return run_cli(dir, {"edit", w.original.project_dir.string(), "--changes", path.string()});
}
Run try_adopt(const TempDir& dir, const Written& w, const std::string& group)
{
    return run_cli(dir, {"replicated", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--group", group,
                         "--adopt", acknowledgements});
}
Run try_withdraw(const TempDir& dir, const Written& w, const std::string& group)
{
    return run_cli(dir, {"replicated", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--group", group,
                         "--withdraw"});
}

// The first refused step of recording and adopting (ONE_RAD, then RAD_45), with the digest before and after it.
struct Outcome {
    bool refused = false;
    std::string step, text, before, after;
    int status = 0;
};
Outcome propose_and_adopt(const TempDir& dir, const Written& w, const Left& left, const Proposal& p)
{
    auto before = digest_of(dir, w);
    auto run = edit_with(dir, w, proposal_request(left, before, p));
    if (run.status != 0) return {true, "recording the groups", run.output, before, digest_of(dir, w), run.status};
    std::vector<std::string> groups;
    if (p.one_group) groups.push_back(one);
    groups.push_back(rad);
    for (const auto& g : groups) {
        before = digest_of(dir, w);
        run = try_adopt(dir, w, g);
        if (run.status != 0) return {true, "adopting " + g, run.output, before, digest_of(dir, w), run.status};
    }
    return {};
}

std::string lower(std::string s)
{
    for (auto& c : s) c = char(std::tolower(static_cast<unsigned char>(c)));
    return s;
}
// The spellings a reason may give the offset of a field inside an initializer: +0E, +0x0E, +0xE, offset 14...
std::vector<std::string> offset_words(unsigned off)
{
    char h2[8], h[8];
    std::snprintf(h2, sizeof h2, "%02x", off);
    std::snprintf(h, sizeof h, "%x", off);
    const auto dec = std::to_string(off);
    return {std::string("+") + h2, std::string("+0x") + h2, std::string("+0x") + h, std::string("offset 0x") + h,
            std::string("offset 0x") + h2, "offset " + dec, "+" + dec};
}
std::string either(const std::vector<std::string>& v)
{
    std::string s;
    for (const auto& x : v) s += (s.empty() ? "" : " or ") + std::string("\"") + x + "\"";
    return s;
}
// The model's refusal: some step was refused, the digest did not move at it, and its reason names, for each list
// in `words`, at least one of its spellings.
void need_refusal(const Outcome& o, const std::string& rule, const std::string& expected,
                  const std::vector<std::vector<std::string>>& words)
{
    need(o.refused, rule + ": expected " + expected + "; instead the groups were recorded and both policies adopted");
    need(o.before == o.after, rule + ": " + o.step + " was refused, but the mapping digest still moved from " + o.before + " to " + o.after);
    const auto text = lower(o.text);
    std::string missing;
    for (const auto& alternatives : words) {
        bool found = false;
        for (const auto& a : alternatives) found = found || text.find(lower(a)) != std::string::npos;
        if (!found) missing += (missing.empty() ? "" : "; ") + either(alternatives);
    }
    need(missing.empty(), rule + ": expected " + expected + ". " + o.step + " was refused (exit " + std::to_string(o.status) +
                              "), but its reason does not name " + missing + ". It says: " + head(o.text, 1200));
}

// The `replicated` list line of a group, by its linkage or id.
std::string group_line(const TempDir& dir, const Written& w, const std::string& group)
{
    const auto run = run_cli(dir, {"replicated", w.original.project_dir.string(), "--image", w.original.image_path.string()});
    const auto at = run.output.find(group + ":");
    if (at == std::string::npos) return "";
    const auto start = run.output.rfind('\n', at);
    const auto from = start == std::string::npos ? 0 : start + 1;
    return run.output.substr(from, run.output.find('\n', at) - from);
}
bool policy_in_force(const std::string& line)
{
    return !line.empty() && line.find("no policy") == std::string::npos && line.find("policy") != std::string::npos;
}

// Every unit report row as "unit name -> state percent".
std::map<std::string, std::string> verdicts(const json& report, const char* where = "unit_id")
{
    std::map<std::string, std::string> out;
    if (report.contains("symbols"))
        for (const auto& r : report["symbols"])
            out[str(r, where) + " " + str(r, "name")] = str(r, "state") + " " + std::to_string(percent_of(r));
    return out;
}
std::string differences(const std::map<std::string, std::string>& a, const std::map<std::string, std::string>& b)
{
    std::string out;
    for (const auto& [k, v] : a) {
        const auto it = b.find(k);
        if (it == b.end()) out += k + ": " + v + " -> gone; ";
        else if (it->second != v) out += k + ": " + v + " -> " + it->second + "; ";
    }
    for (const auto& [k, v] : b) if (!a.count(k)) out += k + ": new " + v + "; ";
    return out;
}

// The model's "unit_a's copy is still left-only, not omitted" and the like, for a list of rows.
std::string not_in_state(const json& unit, const std::vector<Part>& parts, const std::string& want)
{
    std::string out;
    for (const auto& p : parts) {
        const auto word = unit_word(unit_row(unit, p.module, p.name));
        if (word != want) out += p.module + " " + p.name + ": " + word + "; ";
    }
    return out;
}

// Gives symbols added after rep_left their own contribution, as tighten did for the others.
void tighten_more(Left& left)
{
    int n = 0;
    for (auto& s : left.symbols) {
        if (!s.contribution.empty()) continue;
        s.contribution = "con-" + s.module + "-x" + std::to_string(++n);
        left.pieces.push_back({s.contribution, s.module, s.where, s.offset, std::uint32_t(s.size.value_or(1))});
    }
}
LeftReference& reference_at(Left& left, Where where, std::uint32_t offset)
{
    for (auto& r : left.references)
        if (r.where == where && r.offset == offset) return r;
    throw std::runtime_error("no reference at " + hex32(offset));
}
LeftSymbol& symbol_named(Left& left, const std::string& name, const std::string& module)
{
    for (auto& s : left.symbols)
        if (s.name == name && s.module == module) return s;
    throw std::runtime_error("no symbol " + name + " in " + module);
}
Left::Piece& piece_of(Left& left, const LeftSymbol& s)
{
    for (auto& p : left.pieces)
        if (p.id == s.contribution) return p;
    throw std::runtime_error("no piece for " + s.name);
}
const std::uint32_t init_offset[] = {0x500, 0x1500, 0x2500, 0x3500};   // each initializer inside .text, by unit

// REP with unit_c's _$E31 multiplying by 90.0 (__real@4056800000000000, a shared constant at .rdata+0x28).
Left rep_left_e31_times_90()
{
    auto left = rep_left();
    left.datum(real90, Where::Rdata, 0x28, hex("00 00 00 00 00 80 56 40"), "shared");
    tighten_more(left);
    reference_at(left, Where::Text, init_offset[2] + 0x08).target = real90;
    return left;
}

std::string saved_change(const std::string& output)
{
    const std::string key = "Saved change ";
    const auto at = output.find(key);
    if (at == std::string::npos) return "";
    auto id = output.substr(at + key.size(), output.find_first_of("\r\n", at) - at - key.size());
    while (!id.empty() && id.back() == ' ') id.pop_back();
    return id;
}
std::size_t count_of(const std::string& text, const std::string& what)
{
    std::size_t n = 0;
    for (auto at = text.find(what); at != std::string::npos; at = text.find(what, at + 1)) ++n;
    return n;
}

// Every file of an export --all's objects, by name.
std::map<std::string, std::string> export_objects(const TempDir& dir, const Written& w, const std::string& name, const std::string& rule)
{
    const auto out = w.original.project_dir.parent_path() / name;
    const auto run = run_cli(dir, {"export", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--out",
                                   out.string(), "--all"});
    need(exported_every_module(run), rule + ": export --all failed: " + head(run.output));
    std::map<std::string, std::string> files;
    for (const auto& e : fs::recursive_directory_iterator(out / "objects")) {
        if (!e.is_regular_file()) continue;
        std::ifstream in(e.path(), std::ios::binary);
        std::ostringstream text;
        text << in.rdbuf();
        files[fs::relative(e.path(), out).generic_string()] = text.str();
    }
    return files;
}

// Every original row of the RAD_45 group outside the home: each non-home copy and initializer.
std::vector<Part> rad_members_outside_home()
{
    std::vector<Part> out;
    for (std::size_t i = 0; i < 3; ++i) {
        out.push_back({units[i], rad});
        out.push_back({units[i], init_names[i]});
    }
    return out;
}
// Rows a stale or refused policy must not show as omitted or matched.
std::string omitted_or_matched(const json& unit, const std::vector<Part>& parts)
{
    std::string out;
    for (const auto& p : parts) {
        const auto word = unit_word(unit_row(unit, p.module, p.name));
        if (word == "omitted" || word == "matched") out += p.module + " " + p.name + ": " + word + "; ";
    }
    return out;
}
json report_or_fail(const TempDir& dir, const Written& w, bool image, const std::string& rule, const std::string& what)
{
    const std::vector<std::string> args =
        image ? std::vector<std::string>{"diff", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--mode",
                                         "image", "--rebuilt-root", w.objects.string(), "--format", "json"}
              : std::vector<std::string>{"diff", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--all",
                                         "--rebuilt-root", w.objects.string(), "--format", "json"};
    const auto run = run_cli(dir, args);
    try { return parse_json_output(run.output); }
    catch (const std::exception&) {
        need(false, rule + ": " + what + ", the " + (image ? "image" : "unit") +
                        " report was expected to compare every row and mark the affected ones; it gave no report (exit " +
                        std::to_string(run.status) + "): " + head(run.output, 500));
    }
    return {};
}

}  // namespace

// ---------------------------------------------------------------------------------------------- D3

// D3: give _$E31 an extra `90` before the `ret`, 20 bytes long. unit_c's initializer no longer equals the home's,
// so the group is refused with "initializer length 20 against 19", naming unit_c.
TEST_CASE(rule_d3_an_initializer_of_another_length_refuses_the_group_naming_both_lengths)
{
    TempDir dir;
    Rep rep;
    auto& e31 = symbol_named(rep.left, "_$E31", "unit_c");
    e31.size = 20;
    piece_of(rep.left, e31).size = 20;
    rep.left.put(Where::Text, init_offset[2] + 0x12, hex("90 C3"));
    const auto w = write_rep(dir.path(), rep);
    const auto o = propose_and_adopt(dir, w, rep.left, Proposal{});
    need_refusal(o, "D3", "RAD_45 refused: unit_c's initializer length 20 against 19",
                 {{"unit_c", "_$E31"}, {"length 20", "20 bytes", "size 20", "0x14"}, {"19", "0x13"}});
}

// D3: make _$E31's destination its own copy plus 8 (`DD 1D 18 0C 45 00`). The destination is the only field
// allowed to differ, and only in which copy it names: the addend must equal the home's, so the group is refused
// with "destination +8 against +0" at +0E.
TEST_CASE(rule_d3_a_destination_at_another_addend_than_the_homes_refuses_the_group)
{
    TempDir dir;
    Rep rep;
    reference_at(rep.left, Where::Text, init_offset[2] + 0x0E).addend = 8;
    const auto w = write_rep(dir.path(), rep);
    const auto o = propose_and_adopt(dir, w, rep.left, Proposal{});
    auto at = offset_words(0x0E);
    need_refusal(o, "D3", "RAD_45 refused: unit_c's destination at +0E is its copy +8 against the home's +0",
                 {{"unit_c", "_$E31"}, at, {"+8", "+0x8", "+ 0x8", "addend 8", "addend 0x8"}});
}

// ---------------------------------------------------------------------------------------------- D4

// D4(a): _$E31 reads a numbered constant of its own module holding 45.0 (`00 00 00 00 00 80 46 40`) instead of the
// shared one. Numbered constants compare by contents, so unit_c is still a valid member: both policies adopt and
// unit_c's copy and initializer read omitted.
TEST_CASE(rule_d4_a_numbered_constant_with_equal_contents_at_another_address_is_the_same_operand)
{
    TempDir dir;
    Rep rep;
    rep.left.datum(real45, Where::Rdata, 0x518, hex("00 00 00 00 00 80 46 40"), "unit_c").is_static = true;
    tighten_more(rep.left);
    auto& field = reference_at(rep.left, Where::Text, init_offset[2] + 0x08);
    field.target_module = "unit_c";
    const auto w = write_rep(dir.path(), rep);
    const auto o = propose_and_adopt(dir, w, rep.left, Proposal{});
    need(!o.refused, "D4(a): _$E31 reads unit_c's own 45.0 constant, equal in contents to the home's, so the groups were expected "
                     "to adopt; " + o.step + " was refused (exit " + std::to_string(o.status) + "): " + head(o.text, 900));
    const auto unit = unit_report(dir, w);
    const auto wrong = not_in_state(unit, {{"unit_c", rad}, {"unit_c", "_$E31"}}, "omitted");
    need(wrong.empty(), "D4(a): unit_c is a valid member, so its copy and initializer were expected omitted; seen: " + wrong);
}

// D4(b): _$E31 reads __real@4056800000000000 (90.0) where the home reads 45.0. The value operand at +08 differs, so
// the group is refused, naming unit_c, +08 and both operands.
TEST_CASE(rule_d4_a_value_operand_with_other_contents_refuses_the_group_naming_both_operands)
{
    TempDir dir;
    Rep rep;
    rep.left = rep_left_e31_times_90();
    const auto w = write_rep(dir.path(), rep);
    const auto o = propose_and_adopt(dir, w, rep.left, Proposal{});
    need_refusal(o, "D4(b)", "RAD_45 refused: unit_c fails at +08, 45.0 against 90.0",
                 {{"unit_c", "_$E31"}, offset_words(0x08), {"90.0", real90, "4056800000000000"},
                  {"45.0", real45, "4046800000000000"}});
}

// D4(d): the ONE_RAD group is not proposed. Each member's initializer reads its own module's ONE_RAD copy at +02,
// a different copy in no group, so the RAD_45 group is refused, naming unit_b and +02.
TEST_CASE(rule_d4_reading_a_copy_that_is_in_no_group_refuses_the_group_at_that_offset)
{
    TempDir dir;
    const Rep rep;
    const auto w = write_rep(dir.path(), rep);
    Proposal p;
    p.one_group = false;
    const auto o = propose_and_adopt(dir, w, rep.left, p);
    need_refusal(o, "D4(d)", "RAD_45 refused: unit_b fails at +02, it reads a different ONE_RAD copy that is in no group",
                 {{"unit_b", "_$E21"}, offset_words(0x02), {"one_rad"}});
    const auto unit = unit_report(dir, w);
    const auto wrong = omitted_or_matched(unit, rad_members_outside_home());
    need(wrong.empty(), "D4(d): with RAD_45 refused, no member row may read omitted or matched; seen: " + wrong);
}

// ---------------------------------------------------------------------------------------------- D5

// D5: unit_b also has g_Scale at .rdata+0x318 with ONE_RAD's 8 bytes, read only by ?Clip. A proposal puts it in
// the ONE_RAD group as unit_b's member. Equal nonzero bytes are a suggestion, not evidence: no group initializer
// reads it, so the proposal is refused, naming it.
TEST_CASE(rule_d5_a_constant_with_equal_bytes_that_no_group_initializer_reads_is_refused)
{
    TempDir dir;
    Rep rep;
    const std::string scale = "?g_Scale@@3NB", clip = "?Clip@@YAXXZ";
    rep.left.datum(scale, Where::Rdata, 0x318, one_rad_bytes, "unit_b").is_static = true;
    rep.left.fn(clip, 0x1200, hex("DD 05 00 00 00 00 C3"), "unit_b");
    rep.left.ref_in(Where::Text, 0x1202, scale, "unit_b");
    tighten_more(rep.left);
    const auto w = write_rep(dir.path(), rep);
    Proposal p;
    p.one_symbol["unit_b"] = symbol_id(rep.left, scale, "unit_b");
    const auto o = propose_and_adopt(dir, w, rep.left, p);
    need(o.refused && o.step != "adopting " + rad,
         "D5: the ONE_RAD proposal with g_Scale as unit_b's member was expected refused (bytes equal, but no group initializer "
         "reads it); instead ONE_RAD was adopted with it" +
             (o.refused ? ", and only " + o.step + " was refused: " + head(o.text, 600) : std::string(", and RAD_45 too")));
    need_refusal(o, "D5", "the ONE_RAD proposal refused: g_Scale's bytes are equal, but no group initializer reads it",
                 {{"g_Scale", hex32(rdata_rva + 0x318), "0x410318"}});
}

// D5: change the first byte of unit_c's ONE_RAD copy to 3A. unit_c fails in ONE_RAD at +0 with both values, and so
// it fails in RAD_45 too (its initializer reads a copy that is not a valid member). Both groups are refused.
TEST_CASE(rule_d5_a_constant_copy_with_other_bytes_fails_in_its_group_and_in_the_group_that_reads_it)
{
    TempDir dir;
    Rep rep;
    rep.left.put(Where::Rdata, 0x510, hex("3A"));
    const auto w = write_rep(dir.path(), rep);
    const auto o = propose_and_adopt(dir, w, rep.left, Proposal{});
    need(o.refused && o.step == "adopting " + one,
         "D5: unit_c's ONE_RAD copy differs from the home's at +0 (3A against 39), so adopting ONE_RAD was expected refused; " +
             (o.refused ? o.step + " was refused instead: " + head(o.text, 600) : std::string("both policies adopted")));
    need_refusal(o, "D5", "ONE_RAD refused: unit_c's copy differs at +0, 3A against 39", {{"unit_c", hex32(rdata_rva + 0x510)}, {"3a"}});
    const auto before = digest_of(dir, w);
    const auto run = try_adopt(dir, w, rad);
    need(run.status != 0, "D5: with unit_c failing in ONE_RAD, adopting RAD_45 was expected refused too; it was adopted: " + head(run.output));
    need(lower(run.output).find("unit_c") != std::string::npos,
         "D5: the RAD_45 refusal was expected to name unit_c, whose ONE_RAD copy failed; it says: " + head(run.output, 900));
    need(digest_of(dir, w) == before, "D5: the refused RAD_45 adoption moved the mapping digest");
}

// ---------------------------------------------------------------------------------------------- D6

// D6: _$E31 multiplies by 90.0 and all four members are proposed. The RAD_45 group is refused as a whole: the
// project is unchanged, no member is quietly dropped, no row moves at the refusal, and unit_a's copy and _$E11
// still read left-only, not omitted. (ONE_RAD, whose members all hold, is adopted first, as the tool takes one
// group per step.)
TEST_CASE(rule_d6_a_group_with_one_failing_member_is_refused_whole_and_no_row_moves)
{
    TempDir dir;
    Rep rep;
    rep.left = rep_left_e31_times_90();
    const auto w = write_rep(dir.path(), rep);
    record_groups(dir, w, rep.left, "D6");
    const auto first = try_adopt(dir, w, one);
    need(first.status == 0, "D6: adopting ONE_RAD, whose four members all hold, was expected to succeed: " + head(first.output));
    const auto before = digest_of(dir, w);
    const auto r1 = verdicts(unit_report(dir, w));
    const auto run = try_adopt(dir, w, rad);
    const Outcome o{run.status != 0, "adopting " + rad, run.output, before, digest_of(dir, w), run.status};
    need_refusal(o, "D6", "RAD_45 refused, naming unit_c", {{"unit_c", "_$E31"}});
    const auto line = group_line(dir, w, rad);
    need(!policy_in_force(line), "D6: after the refusal RAD_45 was expected to have no policy; the list says: " + line);
    const auto unit = unit_report(dir, w);
    const auto moved = differences(r1, verdicts(unit));
    need(moved.empty(), "D6: the refused RAD_45 adoption was expected to move no row; these moved: " + moved);
    const auto wrong = not_in_state(unit, {{"unit_a", rad}, {"unit_a", "_$E11"}, {"unit_c", rad}, {"unit_c", "_$E31"}}, "left-only");
    need(wrong.empty(), "D6: with RAD_45 refused, these rows were expected still left-only, not omitted: " + wrong);
}

// D6: remove unit_c from both proposals and adopt again. It succeeds with 3 members each; unit_a's rows read omitted
// and unit_c's rows compare as recorded (left-only).
TEST_CASE(rule_d6_without_the_failing_member_the_groups_adopt_with_three_members_and_it_compares_as_recorded)
{
    TempDir dir;
    Rep rep;
    rep.left = rep_left_e31_times_90();
    const auto w = write_rep(dir.path(), rep);
    Proposal p;
    p.rad_members = p.one_members = {"unit_a", "unit_b", "shared"};
    const auto o = propose_and_adopt(dir, w, rep.left, p);
    need(!o.refused, "D6: without unit_c, both groups were expected to adopt; " + o.step + " was refused: " + head(o.text, 900));
    for (const auto& g : {rad, one}) {
        const auto line = group_line(dir, w, g);
        need(line.find("3 copies") != std::string::npos && policy_in_force(line),
             "D6: " + g + " was expected adopted with 3 members; the list says: " + line);
    }
    const auto unit = unit_report(dir, w);
    const auto omitted = not_in_state(unit, {{"unit_a", rad}, {"unit_a", "_$E11"}, {"unit_a", one}}, "omitted");
    need(omitted.empty(), "D6: unit_a's members were expected omitted under the 3-member policies; seen: " + omitted);
    const auto recorded = not_in_state(unit, {{"unit_c", rad}, {"unit_c", "_$E31"}, {"unit_c", one}}, "left-only");
    need(recorded.empty(), "D6: unit_c is in no group, so its rows were expected left-only as recorded; seen: " + recorded);
}

// ---------------------------------------------------------------------------------------------- D7

// D7(a): propose both unit_b 0x450A10 and a second unit_b copy at 0x450A30. A group holds one copy per module:
// refused, "two copies in unit_b".
TEST_CASE(rule_d7_two_copies_in_one_module_refuse_the_group)
{
    TempDir dir;
    Rep rep;
    const std::string twin = "?RAD_45_twin@@3NB";
    rep.left.datum(twin, Where::Data, 0xA30, Bytes(8, 0), "unit_b").is_static = true;
    tighten_more(rep.left);
    const auto w = write_rep(dir.path(), rep);
    Proposal p;
    p.extra_rad = {{"unit_b", symbol_id(rep.left, twin, "unit_b")}};
    const auto o = propose_and_adopt(dir, w, rep.left, p);
    need_refusal(o, "D7(a)", "RAD_45 refused: two copies in unit_b", {{"unit_b"}});
}

// D7(b): propose unit_b's 16-byte RECT_NONE copy as unit_b's RAD_45 member. A group has one size: refused,
// "16 bytes against 8".
TEST_CASE(rule_d7_a_copy_of_another_size_refuses_the_group)
{
    TempDir dir;
    Rep rep;
    const std::string rect = "?RECT_NONE@@3URect@@B";
    rep.left.datum(rect, Where::Data, 0xA20, Bytes(16, 0), "unit_b").is_static = true;
    tighten_more(rep.left);
    const auto w = write_rep(dir.path(), rep);
    Proposal p;
    p.rad_symbol["unit_b"] = symbol_id(rep.left, rect, "unit_b");
    const auto o = propose_and_adopt(dir, w, rep.left, p);
    need_refusal(o, "D7(b)", "RAD_45 refused: unit_b's copy is 16 bytes against 8", {{"unit_b", "RECT_NONE"}, {"16", "0x10"}});
}

// D7(c): record _$E21 in unit_c while its copy stays in unit_b. Each member's parts live in its own module:
// refused, "initializer in unit_c, copy in unit_b".
TEST_CASE(rule_d7_an_initializer_in_another_module_than_its_copy_refuses_the_group)
{
    TempDir dir;
    Rep rep;
    auto& e21 = symbol_named(rep.left, "_$E21", "unit_b");
    e21.module = "unit_c";
    piece_of(rep.left, e21).module = "unit_c";
    const auto w = write_rep(dir.path(), rep);
    Proposal p;
    p.init_unit["unit_b"] = "unit_c";
    const auto o = propose_and_adopt(dir, w, rep.left, p);
    need_refusal(o, "D7(c)", "RAD_45 refused: initializer _$E21 in unit_c, copy in unit_b", {{"unit_c"}, {"unit_b"}});
}

// D7(d): remove slot 0x450108. No slot reaches _$E21: refused, "no slot reaches _$E21".
TEST_CASE(rule_d7_an_initializer_no_slot_reaches_refuses_the_group)
{
    TempDir dir;
    Rep rep;
    std::erase_if(rep.left.references, [](const LeftReference& r) { return r.where == Where::Data && r.offset == 0x108; });
    const auto w = write_rep(dir.path(), rep);
    Proposal p;
    p.no_slot_role = {"unit_b"};
    const auto o = propose_and_adopt(dir, w, rep.left, p);
    need_refusal(o, "D7(d)", "RAD_45 refused: no slot reaches _$E21", {{"_$E21", "unit_b"}, {"slot"}});
}

// D7(e): with RAD_45 adopted, propose a second group that also holds unit_a's copy at 0x450810. A copy belongs to
// one group: the second proposal is refused, and RAD_45's verdicts stay as they were.
TEST_CASE(rule_d7_a_copy_already_in_another_group_refuses_the_second_group)
{
    TempDir dir;
    const auto a = adopted_rep(dir, Rep{}, "D7(e)");
    const auto& left = a.rep.left;
    const auto q = [](const std::string& s) { return "\"" + s + "\""; };
    const auto before = digest_of(dir, a.w);
    std::string t = "schema_version = 1\ndescription = \"Propose a second group\"\nbase_digest = \"" + before + "\"\n";
    t += "\n[[edit]]\nop = \"replicated-group\"\nadd = true\nid = \"group-twin\"\nhome_symbol = " + q(symbol_id(left, rad, "shared")) +
         "\nhome = \"copy-twin-shared\"\nlinkage = " + q(rad) + "\npolicy = \"single\"\nprovenance = \"src-rep:80\"\n";
    int n = 80;
    for (const auto& m : {std::string("unit_a"), std::string("shared")})
        t += "\n[[edit]]\nop = \"replicated-copy\"\nadd = true\nid = " + q("copy-twin-" + m) + "\ngroup = \"group-twin\"\nsymbol = " +
             q(symbol_id(left, rad, m)) + "\nunit_kind = \"module\"\nunit = " + q("mod-" + m) + "\nprovenance = \"src-rep:" +
             std::to_string(++n) + "\"\n";
    const auto record = edit_with(dir, a.w, t);
    Outcome o;
    if (record.status != 0) o = {true, "recording group-twin", record.output, before, digest_of(dir, a.w), record.status};
    else {
        const auto mid = digest_of(dir, a.w);
        const auto run = try_adopt(dir, a.w, "group-twin");
        if (run.status != 0) o = {true, "adopting group-twin", run.output, mid, digest_of(dir, a.w), run.status};
    }
    need(o.refused, "D7(e): a second group holding unit_a's RAD_45 copy, already in RAD_45, was expected refused; it was recorded and adopted");
    need(o.before == o.after, "D7(e): " + o.step + " was refused, but the mapping digest moved");
    const auto unit = unit_report(dir, a.w);
    const auto wrong = not_in_state(unit, {{"unit_a", rad}, {"unit_a", "_$E11"}}, "omitted");
    need(wrong.empty(), "D7(e): after the refused second group, RAD_45's omitted rows were expected unchanged; seen: " + wrong);
}

// ---------------------------------------------------------------------------------------------- D8

// D8: add `DD 1D <unit_b's copy>` (fstp, a write) to unit_b's ?Clip at 0x402210. A copy written outside its own
// initializer is not a constant: refused, naming the writing site.
TEST_CASE(rule_d8_a_copy_written_outside_its_initializer_refuses_the_group_naming_the_writing_site)
{
    TempDir dir;
    Rep rep;
    Bytes clip(16, 0x90);
    append(clip, hex("DD 1D 00 00 00 00 C3"));
    rep.left.fn("?Clip@@YAXXZ", 0x1200, clip, "unit_b");
    rep.left.ref_in(Where::Text, 0x1212, rad, "unit_b");
    tighten_more(rep.left);
    const auto w = write_rep(dir.path(), rep);
    const auto o = propose_and_adopt(dir, w, rep.left, Proposal{});
    need_refusal(o, "D8", "RAD_45 refused: unit_b's copy is written at 0x402210, outside _$E21",
                 {{"unit_b", "?Clip"}, {"0x2210", "0x402210", "0x2212", "0x402212"}});
}

// D8: the same instruction as `DD 05 <unit_b's copy>` (fld, a read) is an ordinary consumer: the groups adopt.
TEST_CASE(rule_d8_a_copy_only_read_outside_its_initializer_is_still_a_valid_member)
{
    TempDir dir;
    Rep rep;
    Bytes clip(16, 0x90);
    append(clip, hex("DD 05 00 00 00 00 C3"));
    rep.left.fn("?Clip@@YAXXZ", 0x1200, clip, "unit_b");
    rep.left.ref_in(Where::Text, 0x1212, rad, "unit_b");
    tighten_more(rep.left);
    const auto w = write_rep(dir.path(), rep);
    const auto o = propose_and_adopt(dir, w, rep.left, Proposal{});
    need(!o.refused, "D8: ?Clip only reads unit_b's copy, so both groups were expected to adopt; " + o.step + " was refused: " +
                         head(o.text, 900));
}

// ---------------------------------------------------------------------------------------------- D10

// D10: the home must be a member. A RAD_45 policy whose home is a copy outside the group (ONE_RAD's shared copy),
// or that names two homes, is refused, and no policy takes effect.
TEST_CASE(rule_d10_a_home_outside_the_group_or_two_homes_are_refused)
{
    for (int variant = 0; variant < 2; ++variant) {
        TempDir dir;
        const Rep rep;
        const auto w = write_rep(dir.path(), rep);
        Proposal p;
        const std::string what = variant == 0 ? "a home outside the group" : "two homes";
        if (variant == 0) {
            p.rad_home = "\"copy-one-shared\"";
            p.rad_home_symbol = symbol_id(rep.left, one, "shared");
        } else {
            p.rad_home = "[\"copy-rad-shared\", \"copy-rad-unit_b\"]";
        }
        const auto o = propose_and_adopt(dir, w, rep.left, p);
        need(o.refused && o.step != "adopting " + one,
             "D10: a RAD_45 policy with " + what + " was expected refused; " +
                 (o.refused ? o.step + " was refused instead: " + head(o.text, 500) : std::string("both policies adopted")));
        need(o.before == o.after, "D10: the refused policy with " + what + " moved the mapping digest");
        const auto unit = unit_report(dir, w);
        const auto wrong = omitted_or_matched(unit, rad_members_outside_home());
        need(wrong.empty(), "D10: with " + what + " refused, no RAD_45 member may read omitted or matched; seen: " + wrong);
    }
}

// D10: adopt with home shared, then change the home to unit_b. The home is part of what was reviewed, so the policy
// is stale until reviewed again, with the reason "home changed since review": the reports still compare, and no
// member reads omitted.
TEST_CASE(rule_d10_changing_the_home_after_review_makes_the_policy_stale)
{
    TempDir dir;
    const auto a = adopted_rep(dir, Rep{}, "D10");
    const auto q = [](const std::string& s) { return "\"" + s + "\""; };
    std::string t = "schema_version = 1\ndescription = \"Move the RAD_45 home\"\nbase_digest = \"" + digest_of(dir, a.w) + "\"\n";
    t += "\n[[edit]]\nop = \"replicated-group\"\nremove = true\nid = \"group-rad\"\n";
    t += "\n[[edit]]\nop = \"replicated-group\"\nadd = true\nid = \"group-rad\"\nhome_symbol = " + q(symbol_id(a.rep.left, rad, "unit_b")) +
         "\nhome = \"copy-rad-unit_b\"\nlinkage = " + q(rad) + "\npolicy = \"single\"\nprovenance = \"src-rep:90\"\n";
    const auto edit = edit_with(dir, a.w, t);
    need(edit.status == 0, "D10: changing RAD_45's home to unit_b was expected to be an ordinary edit; it exited " +
                               std::to_string(edit.status) + ": " + head(edit.output));
    const auto unit = report_or_fail(dir, a.w, false, "D10", "after the home change");
    const auto wrong = omitted_or_matched(unit, rad_members_outside_home());
    need(wrong.empty(), "D10: a stale policy yields no omitted or matched row; seen: " + wrong);
    const auto text = lower(unit_row(unit, "unit_a", rad) ? unit_row(unit, "unit_a", rad)->dump() : std::string());
    need(text.find("stale") != std::string::npos && text.find("home") != std::string::npos,
         "D10: unit_a's RAD_45 row was expected to say the policy is stale because the home changed; it reads: " +
             row_text(unit_row(unit, "unit_a", rad)));
    const auto line = group_line(dir, a.w, rad);
    need(line.find("stale") != std::string::npos,
         "D10: after the home change RAD_45 was expected listed as stale (home changed since review); the list says: " + line);
}

// ---------------------------------------------------------------------------------------------- D20

// D20(a): with both groups adopted, edit the mapping so _$E31's field at +08 names another constant (.rdata+0x28).
// RAD_45 is stale: it is not applied, unit_c's rows and every reference through it read not proved (never omitted
// or matched), with a reason naming the group. The reports still compare everything else; a second run (close and
// reopen, D20(d)) says the same.
TEST_CASE(rule_d20_an_initializer_edited_after_review_makes_the_policy_stale_and_its_rows_not_proved)
{
    TempDir dir;
    Rep rep;
    rep.left.datum(real90, Where::Rdata, 0x28, hex("00 00 00 00 00 80 56 40"), "shared");
    tighten_more(rep.left);
    const auto a = adopted_rep(dir, rep, "D20");
    const auto field = reference_id(a.rep.left, Where::Text, init_offset[2] + 0x08);
    const auto rebind = run_cli(dir, {"rebind", a.w.original.project_dir.string(), "--reloc", field, "--to",
                                      symbol_id(a.rep.left, real90, "shared")});
    need(rebind.status == 0, "D20: rebinding _$E31's +08 field was expected to succeed; it exited " + std::to_string(rebind.status) +
                                 ": " + head(rebind.output));
    for (int run = 0; run < 2; ++run) {
        const auto unit = report_or_fail(dir, a.w, false, "D20(a)", "with RAD_45 stale");
        auto parts = rad_members_outside_home();
        parts.push_back({"unit_a", turn});
        const auto wrong = omitted_or_matched(unit, parts);
        need(wrong.empty(), "D20(a): a stale policy never yields omitted or matched; seen: " + wrong);
        const auto* r = unit_row(unit, "unit_c", "_$E31");
        const auto text = lower(r ? r->dump() : std::string());
        need(text.find("stale") != std::string::npos && text.find("rad_45") != std::string::npos,
             "D20(a): _$E31's row was expected to say policy RAD_45 is stale; it reads: " + row_text(r));
    }
    const auto image = report_or_fail(dir, a.w, true, "D20(a)", "with RAD_45 stale");
    std::string wrong;
    for (const auto& p : rad_members_outside_home()) {
        const auto word = image_word(image, symbol_id(a.rep.left, p.name, p.module));
        if (word == "omitted" || word == "matched") wrong += p.module + " " + p.name + ": " + word + "; ";
    }
    need(wrong.empty(), "D20(a): image report: a stale policy never yields omitted or matched; seen: " + wrong);
    const auto line = group_line(dir, a.w, rad);
    need(line.find("stale") != std::string::npos,
         "D20(a): after _$E31 changed, RAD_45 was expected listed as stale; the list says: " + line);
}

// D20(b): withdraw ONE_RAD while RAD_45 stays adopted. RAD_45's evidence read group ONE_RAD, which changed, so
// RAD_45 is stale too: its omitted rows read not proved, with a reason naming ONE_RAD.
TEST_CASE(rule_d20_withdrawing_a_group_the_policy_reads_makes_the_policy_stale)
{
    TempDir dir;
    const auto a = adopted_rep(dir, Rep{}, "D20");
    const auto run = try_withdraw(dir, a.w, one);
    need(run.status == 0, "D20(b): withdrawing ONE_RAD was expected to succeed; it exited " + std::to_string(run.status) + ": " +
                              head(run.output));
    const auto unit = report_or_fail(dir, a.w, false, "D20(b)", "with ONE_RAD withdrawn");
    const auto wrong = omitted_or_matched(unit, rad_members_outside_home());
    need(wrong.empty(), "D20(b): RAD_45 is stale, so none of its members may read omitted or matched; seen: " + wrong);
    const auto* r = unit_row(unit, "unit_a", "_$E11");
    const auto text = lower(r ? r->dump() : std::string());
    need(text.find("stale") != std::string::npos && text.find("one_rad") != std::string::npos,
         "D20(b): _$E11's row was expected to say RAD_45 is stale because it reads group ONE_RAD, which changed; it reads: " +
             row_text(r));
    const auto line = group_line(dir, a.w, rad);
    need(line.find("stale") != std::string::npos,
         "D20(b): with ONE_RAD withdrawn, RAD_45 was expected listed as stale; the list says: " + line);
}

// D20(c): recompile shared.obj with a different _$E1 (multiplying by 90.0). A change only in the rebuilt objects is
// an ordinary comparison result, not staleness: RAD_45 is not stale and its members stay omitted.
TEST_CASE(rule_d20_a_change_only_in_the_rebuilt_objects_does_not_make_the_policy_stale)
{
    TempDir dir;
    Rep rep;
    rep.objects = rep_objects(real90);
    const auto a = adopted_rep(dir, std::move(rep), "D20");
    const auto line = group_line(dir, a.w, rad);
    need(policy_in_force(line) && line.find("stale") == std::string::npos,
         "D20(c): a rebuilt-only change was expected to leave RAD_45 adopted and not stale; the list says: " + line);
    const auto unit = report_or_fail(dir, a.w, false, "D20(c)", "with only the rebuilt _$E1 changed");
    const auto wrong = not_in_state(unit, rad_members_outside_home(), "omitted");
    need(wrong.empty(), "D20(c): RAD_45 is not stale, so its members were expected still omitted; seen: " + wrong);
    need(lower(unit.dump()).find("stale") == std::string::npos, "D20(c): the unit report calls something stale after a rebuilt-only change");
}

// ---------------------------------------------------------------------------------------------- D21

// D21: preview changes nothing. Previewing either group leaves the digest and every verdict of the unit report as
// they were.
TEST_CASE(rule_d21_previewing_a_group_changes_neither_the_mapping_nor_any_verdict)
{
    TempDir dir;
    const Rep rep;
    const auto w = write_rep(dir.path(), rep);
    record_groups(dir, w, rep.left, "D21");
    const auto d0 = digest_of(dir, w);
    const auto r0 = verdicts(unit_report(dir, w));
    for (const auto& g : {one, rad}) {
        const auto run = run_cli(dir, {"replicated", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--group", g,
                                       "--preview"});
        need(run.status == 0, "D21: previewing " + g + " was expected to succeed; it exited " + std::to_string(run.status) + ": " +
                                  head(run.output));
    }
    need(digest_of(dir, w) == d0, "D21: previewing the groups changed the mapping digest");
    const auto changed = differences(r0, verdicts(unit_report(dir, w)));
    need(changed.empty(), "D21: previewing the groups changed verdicts: " + changed);
}

// D21: the review shows the home, the member count and the number of slots omitted: "RAD_45: 4 members, home
// shared, 3 omitted, 3 slots omitted".
TEST_CASE(rule_d21_the_preview_names_the_home_module_the_member_count_and_the_slots_omitted)
{
    TempDir dir;
    const Rep rep;
    const auto w = write_rep(dir.path(), rep);
    record_groups(dir, w, rep.left, "D21");
    const auto adopt_one = try_adopt(dir, w, one);
    need(adopt_one.status == 0, "D21: adopting ONE_RAD was expected to succeed: " + head(adopt_one.output));
    const auto run = run_cli(dir, {"replicated", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--group", rad,
                                   "--preview"});
    const auto text = run.output;
    std::string missing;
    if (text.find("shared") == std::string::npos) missing += "the home module shared; ";
    if (text.find("4 members") == std::string::npos && text.find("4 copies") == std::string::npos) missing += "4 members; ";
    if (text.find("3 slots") == std::string::npos) missing += "3 slots omitted; ";
    need(missing.empty(), "D21: the RAD_45 preview was expected to show \"4 members, home shared, 3 omitted, 3 slots omitted\"; it "
                          "does not give " + missing + "it says: " + head(text, 900));
}

// D21: adoption gives exactly what the preview showed. Every unit report row whose verdict adoption moves (the
// omitted members' copies, initializers and slots, and ?Turn, from differing to matched) is listed in the preview,
// by its name and its module.
TEST_CASE(rule_d21_the_preview_lists_every_row_that_adoption_moves)
{
    TempDir dir;
    const Rep rep;
    const auto w = write_rep(dir.path(), rep);
    record_groups(dir, w, rep.left, "D21");
    std::string unlisted;
    for (const auto& g : {one, rad}) {
        const auto before = unit_report(dir, w);
        const auto preview = run_cli(dir, {"replicated", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--group",
                                           g, "--preview"});
        const auto adopted = try_adopt(dir, w, g);
        need(adopted.status == 0, "D21: adopting " + g + " was expected to succeed: " + head(adopted.output));
        const auto after = unit_report(dir, w);
        const auto a = verdicts(before), b = verdicts(after);
        for (const auto& [key, state] : a) {
            const auto it = b.find(key);
            if (it != b.end() && it->second == state) continue;
            const auto unit = key.substr(0, key.find(' ')), name = key.substr(key.find(' ') + 1);
            const auto module = unit.rfind("mod-", 0) == 0 ? unit.substr(4) : unit;
            const auto base = name.substr(0, name.find(' '));
            // The row must be named in the preview together with its module, on one line.
            bool listed = false;
            std::istringstream lines(preview.output);
            for (std::string l; std::getline(lines, l);)
                listed = listed || (l.find(base) != std::string::npos && l.find(module) != std::string::npos);
            if (!listed) unlisted += g + ": " + module + " " + name + " (" + state + " -> " + (it == b.end() ? "gone" : it->second) + "); ";
        }
    }
    need(unlisted.empty(), "D21: adoption moved rows the preview did not list: " + unlisted);
}

// ---------------------------------------------------------------------------------------------- D22

// D22, the command-line part: adopting with no review step (the acknowledgements left out) refuses with a non-zero
// exit, and the digest and every verdict are unchanged.
TEST_CASE(rule_d22_adopting_without_the_review_acknowledgements_refuses_and_changes_nothing)
{
    TempDir dir;
    const Rep rep;
    const auto w = write_rep(dir.path(), rep);
    record_groups(dir, w, rep.left, "D22");
    const auto d0 = digest_of(dir, w);
    const auto r0 = verdicts(unit_report(dir, w));
    for (const auto& acks : {std::string("address-identity"), std::string("")}) {
        const auto run = run_cli(dir, {"replicated", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--group",
                                       one, "--adopt", acks});
        need(run.status != 0, "D22: adopting ONE_RAD with acknowledgements \"" + acks + "\" was expected refused; it exited 0: " +
                                  head(run.output));
    }
    need(digest_of(dir, w) == d0, "D22: a refused adoption changed the mapping digest");
    const auto changed = differences(r0, verdicts(unit_report(dir, w)));
    need(changed.empty(), "D22: a refused adoption changed verdicts: " + changed);
    const auto line = group_line(dir, w, one);
    need(!policy_in_force(line), "D22: after the refused adoption ONE_RAD was expected to have no policy; the list says: " + line);
}

// ---------------------------------------------------------------------------------------------- D23

// D23: adopt is one history step. Note digest D0, the report R0 and an export E0; adopt both groups (one saved change
// each); undo both: the digest is D0, the unit and image reports equal R0, and the export is byte-equal to E0.
TEST_CASE(rule_d23_undoing_the_adoptions_restores_the_exact_digest_reports_and_export)
{
    TempDir dir;
    const Rep rep;
    const auto w = write_rep(dir.path(), rep);
    record_groups(dir, w, rep.left, "D23");
    const auto d0 = digest_of(dir, w);
    const auto u0 = verdicts(unit_report(dir, w)), i0 = verdicts(image_report(dir, w), "symbol_id");
    const auto e0 = export_objects(dir, w, "export-0", "D23");
    std::vector<std::string> changes;
    for (const auto& g : {one, rad}) {
        const auto run = try_adopt(dir, w, g);
        need(run.status == 0, "D23: adopting " + g + " was expected to succeed: " + head(run.output));
        need(count_of(run.output, "Saved change ") == 1, "D23: adopting " + g + " was expected to be exactly one saved change; it says: " +
                                                             head(run.output, 900));
        changes.push_back(saved_change(run.output));
    }
    need(digest_of(dir, w) != d0, "D23: adopting did not change the mapping digest");
    for (auto it = changes.rbegin(); it != changes.rend(); ++it) {
        const auto run = run_cli(dir, {"undo", w.original.project_dir.string(), "--change", *it});
        need(run.status == 0, "D23: undoing change " + *it + " was expected to succeed; it exited " + std::to_string(run.status) + ": " +
                                  head(run.output));
    }
    const auto d1 = digest_of(dir, w);
    need(d1 == d0, "D23: after undoing both adoptions the digest was expected to be " + d0 + "; it is " + d1);
    const auto unit = differences(u0, verdicts(unit_report(dir, w)));
    need(unit.empty(), "D23: after undo the unit report was expected to equal the one before adoption; changed: " + unit);
    const auto image = differences(i0, verdicts(image_report(dir, w), "symbol_id"));
    need(image.empty(), "D23: after undo the image report was expected to equal the one before adoption; changed: " + image);
    const auto e1 = export_objects(dir, w, "export-1", "D23");
    std::string changed;
    for (const auto& [path, bytes] : e0) {
        const auto it = e1.find(path);
        if (it == e1.end() || it->second != bytes) changed += path + "; ";
    }
    for (const auto& [path, bytes] : e1) if (!e0.count(path)) changed += path + " (new); ";
    need(changed.empty(), "D23: after undo the export was expected byte-equal to the one before adoption; these files differ: " + changed);
}

// D23: withdraw is one history step too. With both groups adopted, withdraw RAD_45 (one saved change) and undo it:
// the digest and every verdict are those of the adopted state.
TEST_CASE(rule_d23_undoing_a_withdrawal_restores_the_adopted_digest_and_verdicts)
{
    TempDir dir;
    const auto a = adopted_rep(dir, Rep{}, "D23");
    const auto d0 = digest_of(dir, a.w);
    const auto u0 = verdicts(unit_report(dir, a.w));
    const auto run = try_withdraw(dir, a.w, rad);
    need(run.status == 0, "D23: withdrawing RAD_45 was expected to succeed: " + head(run.output));
    need(count_of(run.output, "Saved change ") == 1, "D23: withdrawing was expected to be exactly one saved change; it says: " +
                                                         head(run.output, 900));
    need(digest_of(dir, a.w) != d0, "D23: withdrawing did not change the mapping digest");
    const auto undo = run_cli(dir, {"undo", a.w.original.project_dir.string(), "--change", saved_change(run.output)});
    need(undo.status == 0, "D23: undoing the withdrawal was expected to succeed: " + head(undo.output));
    const auto d1 = digest_of(dir, a.w);
    need(d1 == d0, "D23: after undoing the withdrawal the digest was expected to be " + d0 + "; it is " + d1);
    const auto changed = differences(u0, verdicts(unit_report(dir, a.w)));
    need(changed.empty(), "D23: after undoing the withdrawal the verdicts were expected to be the adopted ones; changed: " + changed);
}

int main(int argc, char** argv) { return diffzilla::test::run(argc, argv); }
