// Model D (docs/model/replicated.md) as tests. Each case is named for its rule.
// The original is the model's REP fixture: four modules each hold their own copy of RAD_45 and ONE_RAD, an
// initializer in the _$E form and a .CRT$XCU slot; the rebuilt program defines each constant once, in `shared`.
// Section offsets are the model's: .text at 0x401000, .rdata at 0x410000 (the model's 0x440000) and .data at
// 0x420000 (the model's 0x450000), so unit_a's copy is at .data+0x810 and its reference at 0x401202.
//
// Neither the command line nor the public headers offer a way to propose, preview, adopt or withdraw a group
// (diffzilla/replicated.hpp only reads records whose kinds and fields it does not name), so every case here is
// the state with no adopted policy, which the model also fixes (D18, and the "before" side of D15 to D17).
// The slots are each module's own contribution with an address field to its initializer, in a logical .CRT section
// inside .data and named .CRT$XCU by grouped-section records, as REP has them (name_slot_list).
// The real program is run and its JSON read; nothing looks at how it works.
#include "spec_scene.hpp"

#include "diffzilla/diff.hpp"

#include <cstring>

namespace fs = std::filesystem;
using namespace diffzilla::spec;
using diffzilla::test::TempDir;

namespace {

const std::string rad = "?RAD_45@@3NB", one = "?ONE_RAD@@3NB", real45 = "__real@4046800000000000";
const std::string turn = "?Turn@@YAXN@Z";
const std::vector<std::string> units{"unit_a", "unit_b", "unit_c", "shared"};
const char* const init_names[] = {"_$E11", "_$E21", "_$E31", "_$E41"};
const Bytes init_code = hex("DD 05 00 00 00 00 DC 0D 00 00 00 00 DD 1D 00 00 00 00 C3");
const Bytes one_rad_bytes = hex("39 9D 52 A2 46 DF 91 3F");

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
Left rep_left(const std::string& constant = rad)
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
        left.ref_in(Where::Text, init_at[i] + 0x0E, constant, m);
    }
    left.fn(turn, 0x200, hex("DC 0D 00 00 00 00 D9 E0 C3"), "unit_a");
    left.ref_in(Where::Text, 0x202, constant, "unit_a");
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
    // The constant is filled at startup, so the compiler puts each copy in .bss, here the virtual tail of .data.
    for (std::size_t i = 0; i < 4; ++i) left.bss(constant, copy_at[i], 8, units[i]).is_static = true;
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
    void bss(const std::string& name, std::uint32_t size)
    {
        auto& sec = o.sections[3];
        o.symbols.push_back({name, 4, sec.bss_size, 0, 2, "", 2});
        sec.bss_size += size;
    }
    void slot(const std::string& initializer) { put(5, "", Bytes(4, 0), {{0, initializer, reloc_dir32}}, false, false); }
    void rename(const std::string& from, const std::string& to)
    {
        for (auto& s : o.symbols) if (s.name == from) s.name = to;
        for (auto& sec : o.sections) for (auto& r : sec.relocs) if (r.symbol == from) r.symbol = to;
    }
};

// REP, the rebuilt side: shared.obj defines RAD_45 (uninitialized), ONE_RAD and _$E1 with its slot; unit_a.obj
// refers to the external RAD_45; unit_b.obj keeps only its g_Table initializer and slot.
std::map<std::string, Obj> rep_objects(const std::string& constant = rad)
{
    std::map<std::string, Obj> out;
    auto& sh = out["shared"];
    sh.fn("_$E1", init_code, {{2, one}, {8, real45}, {14, constant}}, true);
    sh.rdata(one, one_rad_bytes);
    sh.rdata(real45, hex("00 00 00 00 00 80 46 40"));
    sh.bss(constant, 8);
    sh.slot("_$E1");
    out["unit_a"].fn(turn, hex("DC 0D 00 00 00 00 D9 E0 C3"), {{2, constant}});
    auto& b = out["unit_b"];
    b.fn("_$E22", hex("C7 05 00 00 00 00 2A 00 00 00 C3"), {{2, "_g_Table"}}, true);
    b.data("_g_Table", hex("00 00 00 00"));
    b.slot("_$E22");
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
// The slot list as the model has it: the linker merged .CRT into .data, so the list is a logical .CRT section inside
// the physical .data, and each module's slot piece is named .CRT$XCU by a grouped-section record. Both are recorded
// with `edit --changes`, the documented request format (docs/reference/edit-requests.md).
void name_slot_list(const TempDir& dir, const Written& w, const Left& left)
{
    std::uint32_t from = ~0u, to = 0;
    std::vector<std::string> pieces;
    for (const auto& p : left.pieces)
        if (p.id.ends_with("-xcu")) {
            pieces.push_back(p.id);
            from = std::min(from, left.at(p.where) + p.offset);
            to = std::max(to, left.at(p.where) + p.offset + p.size);
        }
    if (pieces.empty()) return;
    const auto inspect = run_cli(dir, {"inspect", w.original.project_dir.string()});
    const std::string key = "Mapping snapshot ";
    const auto found = inspect.output.find(key);
    if (found == std::string::npos) throw std::runtime_error("`inspect` printed no mapping snapshot digest: " + inspect.output.substr(0, 400));
    auto digest = inspect.output.substr(found + key.size(), inspect.output.find_first_of("\r\n", found) - found - key.size());
    while (!digest.empty() && (digest.back() == ' ' || digest.back() == '\t')) digest.pop_back();
    const auto hex32 = [](std::uint32_t v) {
        char b[16];
        std::snprintf(b, sizeof b, "0x%X", v);
        return std::string(b);
    };
    std::string t = "schema_version = 1\ndescription = \"Name the slot list\"\nbase_digest = \"" + digest + "\"\n";
    t += "\n[[edit]]\nop = \"source\"\nid = \"src-slots\"\nadd = true\nlabel = \"REP slot list\"\nsha256 = \"" + std::string(64, 'a') +
         "\"\nrecords = " + std::to_string(pieces.size()) + "\n";
    t += "\n[[edit]]\nop = \"split-section\"\nid = \"sec-.data\"\nat = " + hex32(from) + "\ntail = \"sec-crt\"\nname = \".CRT\"\n";
    t += "\n[[edit]]\nop = \"split-section\"\nid = \"sec-crt\"\nat = " + hex32(to) + "\ntail = \"sec-data-tail\"\nname = \".data\"\n";
    int record = 0;
    for (const auto& id : pieces)
        t += "\n[[edit]]\nop = \"grouped-section\"\nadd = true\nid = \"xcu-" + id + "\"\ncontribution = \"" + id +
             "\"\nname = \".CRT$XCU\"\nprovenance = \"src-slots:" + std::to_string(++record) + "\"\n";
    const auto request = w.original.project_dir.parent_path() / "slots.toml";
    write_file(request, Bytes(t.begin(), t.end()));
    const auto edit = run_cli(dir, {"edit", w.original.project_dir.string(), "--changes", request.string()});
    if (edit.status != 0)
        throw std::runtime_error("naming the slot list .CRT$XCU with `edit --changes` exited " + std::to_string(edit.status) + ": " +
                                 edit.output.substr(0, 400));
}

Written write_rep(const TempDir& dir, const Rep& rep)
{
    static int serial = 0;
    const auto at = dir.path() / ("rep-" + std::to_string(++serial));
    Written w;
    w.original = write_original(at, rep.left);
    w.objects = at / "objects";
    fs::create_directories(w.objects);
    for (const auto& [m, obj] : rep.objects) write_file(w.objects / (m + ".obj"), write_coff(Scene::prune(obj.o)));
    name_slot_list(dir, w, rep.left);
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

json run_json(const TempDir& dir, const std::vector<std::string>& args, const std::string& what)
{
    const auto run = run_cli(dir, args);
    try { return parse_json_output(run.output); }
    catch (const std::exception&) {
        throw std::runtime_error(what + " gave no JSON (exit " + std::to_string(run.status) + "): " + run.output.substr(0, 400));
    }
}
// The unit report: every module against its rebuilt object.
json unit_report(const TempDir& dir, const Written& w, const std::vector<std::string>& more = {})
{
    std::vector<std::string> args{"diff", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--all",
                                  "--rebuilt-root", w.objects.string(), "--format", "json"};
    for (const auto& m : more) args.push_back(m);
    return run_json(dir, args, "the unit report");
}
// The image report: the whole image against every rebuilt object.
json image_report(const TempDir& dir, const Written& w, const std::vector<std::string>& more = {})
{
    std::vector<std::string> args{"diff", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--mode",
                                  "image", "--rebuilt-root", w.objects.string(), "--format", "json"};
    for (const auto& m : more) args.push_back(m);
    return run_json(dir, args, "the image report");
}

// The project ID the harness gives a module's symbol: the first of a name is sym-NAME, later ones sym-NAME@MODULE.
std::string symbol_id(const Left& left, const std::string& name, const std::string& module)
{
    for (const auto& s : left.symbols)
        if (s.name == name) return s.module == module ? "sym-" + name : "sym-" + name + "@" + module;
    throw std::runtime_error("no symbol " + name);
}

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
// The model's row words, read from a unit report row. Image and unit reports read "extent-unconfirmed" at 100 as
// matched with a size note, as the earlier spec suites do (Model B B54).
std::string unit_word(const json* r)
{
    if (!r) return "absent";
    const auto state = str(*r, "state");
    const auto p = percent_of(*r);
    if ((state == "exact" || state == "extent-unconfirmed" || state == "bytes-match") && p == 100.0) return "matched";
    if (state == "target-only") return "left-only";
    if (state == "base-only") return "right-only";
    if (state == "value-diff" || state == "reloc-diff" || state == "size-diff" || state == "exact" || state == "extent-unconfirmed" || state == "bytes-match")
        return "differing";
    return state;
}
std::string image_word(const json& report, const std::string& id)
{
    if (report.contains("symbols"))
        for (const auto& r : report["symbols"])
            if (str(r, "symbol_id") == id) {
                const auto state = str(r, "state");
                const auto p = percent_of(r);
                if ((state == "matched" || state == "extent-unconfirmed" || state == "bytes-match") && p == 100.0) return "matched";
                if (state == "matched" || state == "extent-unconfirmed" || state == "bytes-match" || state == "differing") return "differing";
                return state;
            }
    if (report.contains("not_built"))
        for (const auto& m : report["not_built"])
            for (const auto& s : m["symbols"])
                if (str(s, "id") == id) return "left-only";
    return "absent";
}
// The overview state of the image byte at an RVA.
std::string overview_state(const json& report, std::uint32_t rva, const char* key = "overview")
{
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
const json* unit_entry(const json& report, const std::string& module)
{
    for (const auto& u : report["units"]) if (str(u, "module_id") == "mod-" + module) return &u;
    return nullptr;
}
std::uint64_t category(const json& summary, const char* kind, const char* field)
{
    return summary.contains(kind) ? summary[kind].value(field, std::uint64_t{0}) : 0;
}

std::string hex32(std::uint32_t v)
{
    char b[16];
    std::snprintf(b, sizeof b, "0x%X", v);
    return b;
}

}  // namespace

// ---------------------------------------------------------------------------------------------- FALSE-MATCH

// D18: with no adopted policy, 0x401202 still points at unit_a's own copy. The rebuilt field names the one
// RAD_45, defined in shared. That is a different definition, so ?Turn differs.
TEST_CASE(rule_d18_without_a_policy_a_reference_to_a_modules_own_copy_differs_from_the_rebuilt_home)
{
    TempDir dir;
    const Rep rep;
    const auto w = write_rep(dir, rep);
    const auto unit = unit_report(dir, w);
    const auto* row = unit_row(unit, "unit_a", turn);
    need(row != nullptr, "D18: the unit report has no row for unit_a's ?Turn");
    need(unit_word(row) == "differing",
         "D18: unit report: ?Turn reads " + unit_word(row) + " (" + (row ? str(*row, "state") : "") +
             ") although 0x401202 points at unit_a's own RAD_45 copy and the rebuilt field names RAD_45 in shared");
    const auto image = image_report(dir, w);
    const auto word = image_word(image, symbol_id(rep.left, turn, "unit_a"));
    need(word == "differing", "D18: image report: ?Turn reads " + word +
                                  " although 0x401202 points at unit_a's own RAD_45 copy and the rebuilt field names RAD_45 in shared");
}

// D18 (and the "before" side of D15): each non-home copy and initializer compares as recorded, left-only.
TEST_CASE(rule_d18_without_a_policy_each_non_home_copy_and_initializer_reads_left_only)
{
    TempDir dir;
    const Rep rep;
    const auto unit = unit_report(dir, write_rep(dir, rep));
    for (std::size_t i = 0; i < 3; ++i) {
        const auto& m = units[i];
        for (const auto& name : {rad, one, std::string(init_names[i])}) {
            const auto word = unit_word(unit_row(unit, m, name));
            need(word == "left-only", "D18: " + m + "'s " + name + " reads " + word + ", not left-only, with no policy adopted");
        }
    }
    for (const auto& name : {rad, one, std::string("_$E41")}) {
        const auto word = unit_word(unit_row(unit, "shared", name));
        need(word != "absent" && word != "omitted", "D18: the home's " + name + " is missing from the unit report (" + word + ")");
    }
}

// D18: a suggestion may be shown, but it must say it is one: not reviewed, and moving no score, mapping or export.
TEST_CASE(rule_d18_a_suggested_group_is_labelled_unreviewed_and_moves_nothing)
{
    TempDir dir;
    const Rep rep;
    const auto unit = unit_report(dir, write_rep(dir, rep));
    for (const auto& r : unit["symbols"]) {
        if (!r.contains("replica_discovery") || !r["replica_discovery"].is_object()) continue;
        const auto& d = r["replica_discovery"];
        if (!d.contains("candidates") || d["candidates"].empty()) continue;
        const auto name = str(r, "name");
        need(!d.value("reviewed", true), "D18: the suggestion on " + name + " reads as reviewed");
        need(!d.value("changes_scores", true), "D18: the suggestion on " + name + " says it changes scores");
        need(!d.value("changes_mapping", true), "D18: the suggestion on " + name + " says it changes the mapping");
        need(!d.value("changes_export", true), "D18: the suggestion on " + name + " says it changes export");
    }
    // Every member of a suggestion still compares as recorded (the left-only rows above, the home as itself).
    for (std::size_t i = 0; i < 3; ++i) {
        const auto word = unit_word(unit_row(unit, units[i], rad));
        need(word == "left-only", "D18: with a suggestion shown, " + units[i] + "'s copy reads " + word);
    }
}

// D2: the copies are 8 zero bytes, equal in bytes, size and name to the home. That proves nothing: none of them
// may read as matched, on the unit report, the image rows or the image overview. The rebuilt home is in .bss
// like the copies, so the home itself can match.
TEST_CASE(rule_d2_zero_copies_equal_to_the_home_in_bytes_size_and_name_are_not_matched)
{
    TempDir dir;
    Rep rep;
    const auto w = write_rep(dir, rep);
    const auto unit = unit_report(dir, w);
    const auto image = image_report(dir, w);
    for (std::size_t i = 0; i < 3; ++i) {
        const auto& m = units[i];
        const auto uw = unit_word(unit_row(unit, m, rad));
        need(uw != "matched", "D2: unit report: " + m + "'s zero RAD_45 copy reads matched on equal bytes alone");
        const auto iw = image_word(image, symbol_id(rep.left, rad, m));
        need(iw != "matched", "D2: image report: " + m + "'s zero RAD_45 copy reads matched on equal bytes alone");
        const auto rva = rep.left.rva_of(rep.left.find(rad, m));
        for (const char* key : {"overview", "settled_overview"}) {
            const auto state = overview_state(image, rva, key);
            need(!reads_matched(state), std::string("D2: image ") + key + ": " + m + "'s zero copy at " + hex32(rva) + " reads " + state);
        }
    }
}

// D9: no built-in list of names. Renaming RAD_45 to K_0017 in the mapping and every object changes no verdict.
TEST_CASE(rule_d9_renaming_the_constant_everywhere_changes_no_verdict)
{
    TempDir dir;
    const std::string other = "?K_0017@@3NB";
    Rep a, b;
    b.left = rep_left(other);
    b.objects = rep_objects(other);
    const auto wa = write_rep(dir, a), wb = write_rep(dir, b);
    const auto table = [&](const json& report, bool image) {
        std::vector<std::string> rows;
        for (const auto& r : report["symbols"]) {
            auto name = str(r, "name");
            if (name == other) name = rad;
            const auto where = image ? str(r, "input") : str(r, "unit_id");
            rows.push_back(where + " " + name + " " + str(r, "state") + " " + std::to_string(percent_of(r)));
        }
        std::sort(rows.begin(), rows.end());
        return rows;
    };
    const auto join = [](const std::vector<std::string>& v) { std::string s; for (const auto& x : v) s += x + "; "; return s; };
    const auto ua = unit_report(dir, wa), ub = unit_report(dir, wb);
    need(table(ua, false) == table(ub, false), "D9: unit report rows differ after the rename: " + join(table(ua, false)) + " | " + join(table(ub, false)));
    need(ua["summary"].value("strict_percent", -1.0) == ub["summary"].value("strict_percent", -2.0),
         "D9: the unit report score changed with the rename");
    const auto ia = image_report(dir, wa), ib = image_report(dir, wb);
    need(table(ia, true) == table(ib, true), "D9: image report rows differ after the rename: " + join(table(ia, true)) + " | " + join(table(ib, true)));
    need(ia["summary"]["overview_bytes"] == ib["summary"]["overview_bytes"], "D9: the image byte overview changed with the rename");
}

// D19: a mask is reporting-only. A mask over unit_a's whole copy changes no raw state and cannot make the copy
// matched or omitted.
TEST_CASE(rule_d19_a_mask_over_a_non_home_copy_does_not_make_it_matched_or_omitted)
{
    TempDir dir;
    Rep rep;
    rep.left.masks.push_back({rad, 0, 8});   // the first RAD_45 is unit_a's copy
    const auto w = write_rep(dir, rep);
    Rep plain;
    const auto unmasked = unit_report(dir, write_rep(dir, plain));
    const auto unit = unit_report(dir, w);
    const auto* row = unit_row(unit, "unit_a", rad);
    need(row != nullptr, "D19: the masked copy is missing from the unit report");
    need(unit_word(row) == "left-only", "D19: the masked copy reads " + unit_word(row) + ", not left-only");
    need(unit["summary"]["states"] == unmasked["summary"]["states"], "D19: the mask changed raw state counts: " +
                                                                          unit["summary"]["states"].dump() + " against " + unmasked["summary"]["states"].dump());
    const auto matched = [](const json& s) { return category(s, "code", "fully_matched_bytes") + category(s, "data", "fully_matched_bytes"); };
    need(matched(unit["effective_summary"]) <= matched(unmasked["effective_summary"]),
         "D19: the mask added matched bytes to the reported (effective) totals");
    const auto image = image_report(dir, w);
    const auto iw = image_word(image, symbol_id(rep.left, rad, "unit_a"));
    need(iw != "matched" && iw != "absent", "D19: image report: the masked copy reads " + iw);
}

// D24: with no policy, the unit report and the image report give every original row the same state. (The linked
// report needs a linked rebuilt program, which these fixtures do not build.)
TEST_CASE(rule_d24_the_unit_and_image_reports_give_each_original_row_the_same_state)
{
    TempDir dir;
    const Rep rep;
    const auto w = write_rep(dir, rep);
    const auto unit = unit_report(dir, w);
    const auto image = image_report(dir, w);
    std::string disagreements;
    for (const auto& s : rep.left.symbols) {
        const auto uw = unit_word(unit_row(unit, s.module, s.name));
        const auto iw = image_word(image, symbol_id(rep.left, s.name, s.module));
        if (uw != iw) disagreements += s.module + " " + s.name + ": unit " + uw + ", image " + iw + "; ";
    }
    need(disagreements.empty(), "D24: the surfaces disagree: " + disagreements);
}

// D25: export cuts objects from the mapping, so each module keeps its own copy, initializer and slot, and a
// reference keeps the copy its field holds.
TEST_CASE(rule_d25_export_keeps_each_copy_initializer_and_slot_in_its_real_module)
{
    TempDir dir;
    const Rep rep;
    const auto w = write_rep(dir, rep);
    const auto out = dir.path() / "export";
    const auto run = run_cli(dir, {"export", w.original.project_dir.string(), "--image", w.original.image_path.string(), "--out",
                                   out.string(), "--all"});
    need(exported_every_module(run), "D25: export --all failed: " + run.output.substr(0, 400));
    for (std::size_t i = 0; i < 4; ++i) {
        const auto& m = units[i];
        const auto path = out / "objects" / (m + ".obj");
        if (!fs::exists(path)) { need(false, "D25: export wrote no " + m + ".obj"); continue; }
        const auto obj = diffzilla::diff::load_coff(path);
        const auto syms = obj.symbols();
        const auto defined = [&](const std::string& name) {
            for (const auto& s : syms) if (s.name == name && s.location == diffzilla::diff::Location::Defined) return true;
            return false;
        };
        for (const auto& name : {rad, one, std::string(init_names[i])})
            need(defined(name), "D25: exported " + m + ".obj does not define its own " + name);
        // The slot: a 32-bit address field to the module's own initializer.
        bool slot = false;
        for (const auto& sec : obj.sections())
            if (sec.storage != diffzilla::diff::Storage::Code)
                for (const auto& r : sec.relocations)
                    if (r.target < syms.size() && syms[r.target].name == init_names[i] && r.raw_type == reloc_dir32) slot = true;
        need(slot, std::string("D25: exported ") + m + ".obj holds no slot pointing at " + init_names[i]);
        // The initializer's destination names this module's own copy, which the object defines.
        for (const auto& sec : obj.sections())
            for (const auto& r : sec.relocations)
                if (r.target < syms.size() && syms[r.target].name == rad)
                    need(syms[r.target].location == diffzilla::diff::Location::Defined,
                         "D25: in exported " + m + ".obj a reference to RAD_45 names an outside definition, not the module's copy");
    }
    // unit_a's ?Turn keeps its reference to unit_a's own copy.
    const auto a = diffzilla::diff::load_coff(out / "objects" / "unit_a.obj");
    bool kept = false;
    for (const auto& sec : a.sections())
        if (sec.storage == diffzilla::diff::Storage::Code)
            for (const auto& r : sec.relocations)
                if (r.target < a.symbols().size() && a.symbols()[r.target].name == rad &&
                    a.symbols()[r.target].location == diffzilla::diff::Location::Defined)
                    kept = true;
    need(kept, "D25: exported unit_a.obj lost ?Turn's reference to unit_a's own RAD_45 copy");
}

// ---------------------------------------------------------------------------------------------- the others

// D16: before adoption, every mapped byte of unit_a is in its report once: its copy (8), initializer (19), slot (4),
// ONE_RAD (8) and ?Turn (9), 48 in all; the 39 bytes of copies, initializer and slot are not matched. At image
// level, the overview's mapped categories add up to the mapping's bytes (the second case).
TEST_CASE(rule_d16_without_a_policy_every_mapped_byte_of_a_module_is_in_its_report_once)
{
    TempDir dir;
    const Rep rep;
    const auto w = write_rep(dir, rep);
    const auto unit = unit_report(dir, w);
    const auto* a = unit_entry(unit, "unit_a");
    need(a != nullptr, "D16: the unit report has no unit_a");
    if (a) {
        const auto& s = (*a)["summary"];
        const auto total = category(s, "code", "target_bytes") + category(s, "data", "target_bytes") +
                           s.value("padding_bytes", std::uint64_t{0});
        const auto mapped = mapped_bytes(rep.left, "unit_a");
        need(total == mapped, "D16: unit_a's report holds " + std::to_string(total) + " original bytes; the mapping gives it " +
                                  std::to_string(mapped) + " (copy 8, initializer 19, slot 4, ONE_RAD 8, ?Turn 9)");
        const auto matched = category(s, "code", "fully_matched_bytes") + category(s, "data", "fully_matched_bytes");
        need(matched <= 9, "D16: unit_a counts " + std::to_string(matched) + " matched bytes; only ?Turn's 9 could be");
    }
}
TEST_CASE(rule_d16_without_a_policy_the_image_byte_categories_add_up_to_the_mapped_total)
{
    TempDir dir;
    const Rep rep;
    const auto image = image_report(dir, write_rep(dir, rep));
    std::uint64_t mapped_total = 0;
    for (const auto& p : rep.left.pieces) mapped_total += p.size;
    std::uint64_t categories = 0;
    for (const auto& [state, bytes] : image["summary"]["overview_bytes"].items())
        if (state != "unmapped") categories += bytes.get<std::uint64_t>();
    need(categories == mapped_total, "D16: the image categories hold " + std::to_string(categories) + " mapped bytes; the mapping has " +
                                         std::to_string(mapped_total));
}

// D17: no slot is omitted without a policy. unit_a's and unit_c's slots have no rebuilt counterpart and are real
// differences; unit_b holds two original slots against one rebuilt. None may read as matched, and the ones with no
// counterpart must be flagged.
TEST_CASE(rule_d17_without_a_policy_a_slot_with_no_rebuilt_counterpart_is_a_difference)
{
    TempDir dir;
    const Rep rep;
    const auto w = write_rep(dir, rep);
    const auto image = image_report(dir, w);
    const auto unit = unit_report(dir, w);
    for (const auto& p : rep.left.pieces) {
        if (p.id != "con-" + p.module + "-xcu" || p.module == "shared") continue;
        const auto rva = rep.left.at(p.where) + p.offset;
        const auto state = overview_state(image, rva);
        need(!reads_matched(state), "D17: " + p.module + "'s slots at " + hex32(rva) + " read " + state);
        // Flagged: shown as differing in the overview, or carried by a unit-report row that is not matched.
        bool row = false;
        for (const auto& r : unit["symbols"])
            if (str(r, "unit_id") == "mod-" + p.module && num(r, "target_rva") == rva && unit_word(&r) != "matched")
                row = true;
        need(state == "differing" || row, "D17: " + p.module + "'s slot contribution at " + hex32(rva) +
                                              " is not reported as a difference (overview " + state + ", no unit row)");
    }
}

// D26: size never refuses. REP-LARGE: 300 modules, 19 constants each, 5,700 copies with their initializers, and a
// slot list of 5,800. With no policy it is compared; nothing is refused and every copy is accounted for.
TEST_CASE(rule_d26_a_mapping_of_5700_copies_and_5800_slots_compares_without_refusal)
{
    TempDir dir;
    constexpr int modules = 300, constants = 19, extras = 100;
    Left left;
    left.rdata_start = 0x20000;
    left.data_start = 0x30000;
    const auto real_name = [](double v) {
        std::uint64_t bits;
        std::memcpy(&bits, &v, 8);
        char b[40];
        std::snprintf(b, sizeof b, "__real@%016llx", static_cast<unsigned long long>(bits));
        Bytes bytes(8);
        for (int i = 0; i < 8; ++i) bytes[std::size_t(i)] = std::uint8_t(bits >> (8 * i));
        return std::make_pair(std::string(b), bytes);
    };
    const auto module_name = [](int m) {
        char b[16];
        std::snprintf(b, sizeof b, "unit_%03d", m);
        return m == 0 ? std::string("shared") : std::string(b);
    };
    const auto constant_name = [](int k) {
        char b[24];
        std::snprintf(b, sizeof b, "?K_%02d@@3NB", k);
        return std::string(b);
    };
    std::vector<std::string> multipliers;
    const auto unit_value = real_name(0.017453292519943295);
    left.modules.clear();
    for (int m = 0; m < modules; ++m) left.modules.push_back(module_name(m));
    left.datum(unit_value.first, Where::Rdata, 0, unit_value.second, "shared");
    for (int k = 0; k < constants; ++k) {
        const auto r = real_name(5.0 * (k + 1));
        multipliers.push_back(r.first);
        left.datum(r.first, Where::Rdata, 8 + 8 * std::uint32_t(k), r.second, "shared");
    }
    std::uint32_t text = 0, slots = 0;
    const std::uint32_t copies_at = 0x6000;   // the slot list (5,800 x 4 bytes) lies below
    std::uint32_t copy = copies_at;
    std::uint64_t mapped_symbol_bytes = 8 * (constants + 1);
    std::size_t mapped_symbols = constants + 1;
    for (int m = 0; m < modules; ++m) {
        const auto mod = module_name(m);
        const auto slot_start = slots;
        for (int k = 0; k < constants; ++k) {
            const auto c = constant_name(k);
            left.datum(c, Where::Data, copy, Bytes(8, 0), mod).is_static = true;
            const auto init = "_$E" + std::to_string(m * 100 + k + 1);
            left.fn(init, text, init_code, mod).is_static = true;
            left.ref(Where::Text, text + 0x02, unit_value.first);
            left.ref(Where::Text, text + 0x08, multipliers[std::size_t(k)]);
            left.ref_in(Where::Text, text + 0x0E, c, mod);
            left.ref(Where::Data, slots, init);
            text += 0x14;
            copy += 8;
            slots += 4;
            mapped_symbol_bytes += 8 + 19;
            mapped_symbols += 2;
        }
        if (m < extras) {
            const auto g = "_g_Count" + std::to_string(m), init = "_$E" + std::to_string(m * 100 + 99);
            left.datum(g, Where::Data, copy, hex("00 00 00 00"), mod);
            left.fn(init, text, hex("C7 05 00 00 00 00 2A 00 00 00 C3"), mod).is_static = true;
            left.ref(Where::Text, text + 0x02, g);
            left.ref(Where::Data, slots, init);
            text += 0x10;
            copy += 4;
            slots += 4;
            mapped_symbol_bytes += 4 + 11;
            mapped_symbols += 2;
        }
        // Every module also has one function of its own, so every module has a rebuilt object.
        left.fn("?Step" + std::to_string(m) + "@@YAXXZ", text, hex("D9 E8 D9 FA DD D8 C3"), mod);
        text += 0x08;
        mapped_symbol_bytes += 7;
        mapped_symbols += 1;
        left.pieces.push_back({"con-" + mod + "-xcu", mod, Where::Data, slot_start, slots - slot_start});
    }
    need(slots == 4 * (modules * constants + extras), "D26: the fixture's slot list is not 5,800 long");
    need(text < left.rdata_start - 0x1000, "D26: the fixture's code outgrew .text");

    // The rebuilt program: shared defines each constant once, with one initializer and slot each.
    std::map<std::string, Obj> objects;
    auto& sh = objects["shared"];
    sh.rdata(unit_value.first, unit_value.second);
    for (int k = 0; k < constants; ++k) {
        sh.rdata(multipliers[std::size_t(k)], real_name(5.0 * (k + 1)).second);
        sh.bss(constant_name(k), 8);
        const auto init = "_$E" + std::to_string(k + 1);
        sh.fn(init, init_code, {{2, unit_value.first}, {8, multipliers[std::size_t(k)]}, {14, constant_name(k)}}, true);
        sh.slot(init);
    }
    for (int m = 0; m < modules; ++m) objects[module_name(m)].fn("?Step" + std::to_string(m) + "@@YAXXZ", hex("D9 E8 D9 FA DD D8 C3"));
    for (int m = 1; m < extras; ++m) {
        auto& o = objects[module_name(m)];
        const auto g = "_g_Count" + std::to_string(m), init = "_$E" + std::to_string(m * 100 + 99);
        o.fn(init, hex("C7 05 00 00 00 00 2A 00 00 00 C3"), {{2, g}}, true);
        o.data(g, hex("00 00 00 00"));
        o.slot(init);
    }
    {
        // shared's own extra initializer
        const auto g = std::string("_g_Count0"), init = std::string("_$E99");
        sh.fn(init, hex("C7 05 00 00 00 00 2A 00 00 00 C3"), {{2, g}}, true);
        sh.data(g, hex("00 00 00 00"));
        sh.slot(init);
    }
    Written w;
    w.original = write_original(dir.path() / "large", left);
    w.objects = dir.path() / "large" / "objects";
    fs::create_directories(w.objects);
    for (const auto& [m, obj] : objects) write_file(w.objects / (m + ".obj"), write_coff(Scene::prune(obj.o)));

    const auto unit = unit_report(dir, w);
    need(unit.contains("symbols"), "D26: the unit report of REP-LARGE has no rows");
    std::size_t original_rows = 0;
    for (const auto& r : unit["symbols"]) if (str(r, "state") != "base-only") ++original_rows;
    need(original_rows == mapped_symbols, "D26: the unit report has " + std::to_string(original_rows) + " rows for " +
                                              std::to_string(mapped_symbols) + " mapped symbols");
    std::size_t copies_seen = 0, copies_matched = 0;
    for (const auto& r : unit["symbols"]) {
        const auto name = str(r, "name");
        if (name.rfind("?K_", 0) != 0 || str(r, "unit_id") == "mod-shared") continue;
        ++copies_seen;
        const auto word = unit_word(&r);
        if (word == "matched" || word == "omitted") ++copies_matched;
    }
    need(copies_seen == std::size_t((modules - 1) * constants),
         "D26: the unit report accounts for " + std::to_string(copies_seen) + " of the 5,681 non-home copies");
    need(copies_matched == 0, "D26: " + std::to_string(copies_matched) + " non-home copies read matched or omitted with no policy");
    const auto& s = unit["summary"];
    const auto total = category(s, "code", "target_bytes") + category(s, "data", "target_bytes");
    need(total == mapped_symbol_bytes, "D26: the unit report holds " + std::to_string(total) + " original symbol bytes of " +
                                           std::to_string(mapped_symbol_bytes));
    const auto image = image_report(dir, w);
    need(image.contains("summary"), "D26: the image report of REP-LARGE has no summary");
    need(image.value("not_compared", json::array()).empty() && image.value("rejected_inputs", json::array()).empty(),
         "D26: the image report left inputs or rows uncompared: " + image.value("not_compared", json::array()).dump().substr(0, 300));
}

int main(int argc, char** argv) { return diffzilla::test::run(argc, argv); }
