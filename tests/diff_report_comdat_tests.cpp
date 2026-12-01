// Unit reports (diff --all, diff --unit) and rebuilt-only rows that are not findings: a COMDAT copy the mapping gives
// another module (docs/model/comparison.md, B48) and a definition diff/own.csv marks as not in the original. Drives
// the real diffzilla executable on spec-style scenes.
#include "spec_scene.hpp"

#include <fstream>

using namespace diffzilla::spec;
using diffzilla::test::TempDir;

namespace {

const char* get_name = "?get@Foo@@QBEHXZ";

// A rebuilt object whose first section is a COMDAT (selection ANY) holding ?get@Foo@@QBEHXZ.
CoffObject comdat_object(const char* code, const char* name = get_name)
{
    CoffObject o;
    CoffSection text;
    text.name = ".text";
    text.flags = flag_code | flag_align16;
    text.data = hex(code);
    text.comdat_selection = 2;
    o.sections.push_back(text);
    o.symbols.push_back({name, 1, 0, 0x20, 2, "", 2});
    return o;
}
// The same object with an ordinary function in a second section.
CoffObject with_function(CoffObject o, const char* name, const char* code)
{
    o.sections.push_back({".text", hex(code), flag_code | flag_align16});
    o.symbols.push_back({name, int(o.sections.size()), 0, 0x20, 2, "", 2});
    return o;
}

// The B48 scene: module a owns ?get at 0, module b owns ?other at 0x20. Both objects hold a copy of ?get.
Scene b48(const char* b_copy = "8B 01 C3")
{
    Scene s;
    s.left.modules = {"a", "b"};
    s.left.fn(get_name, 0, hex("8B 01 C3"), "a");
    s.left.fn("?other@@YAXXZ", 0x20, hex("33 C0 C3"), "b");
    s.right = comdat_object("8B 01 C3");
    s.other_objects.push_back({"b", with_function(comdat_object(b_copy), "?other@@YAXXZ", "33 C0 C3")});
    return s;
}

struct UnitRun {
    json report;
    std::string text;
};
// Writes the scene, a diff.toml that names its objects folder and diff/own.csv when given; then the unit report.
UnitRun unit_report(const TempDir& dir, const Scene& s, const std::string& own_csv = {},
                    const std::vector<std::string>& scope = {"--all"})
{
    const auto w = s.write(dir);
    const auto objects = w.directory / "objects";
    std::filesystem::create_directories(objects);
    std::filesystem::copy_file(w.object, objects / w.object.filename());
    for (const auto& [name, obj] : s.other_objects)
        std::filesystem::copy_file(w.directory / (name + ".obj"), objects / (name + ".obj"));
    {
        // An object's diff/own.csv key is its path inside the configured objects folder.
        std::ofstream toml(w.original.project_dir / "diff.toml", std::ios::binary);
        toml << "rebuilt_root = \"../objects\"\n";
    }
    if (!own_csv.empty()) {
        std::filesystem::create_directories(w.original.project_dir / "diff");
        std::ofstream own(w.original.project_dir / "diff" / "own.csv", std::ios::binary);
        own << own_csv;
    }
    std::vector<std::string> args{"diff", w.original.project_dir.string(), "--image", w.original.image_path.string()};
    args.insert(args.end(), scope.begin(), scope.end());
    args.insert(args.end(), {"--rebuilt-root", objects.string()});
    UnitRun out;
    auto json_args = args;
    json_args.insert(json_args.end(), {"--format", "json"});
    const auto run = run_cli(dir, json_args);
    try { out.report = parse_json_output(run.output); } catch (const std::exception&) {}
    need(!out.report.is_null() && out.report.contains("symbols"), "no unit report: " + run.output.substr(0, 400));
    auto text_args = args;
    text_args.insert(text_args.end(), {"--format", "text"});
    out.text = run_cli(dir, text_args).output;
    return out;
}
// The row of a name in a unit's module, or null.
const json* row(const json& report, const std::string& module, const std::string& name)
{
    for (const auto& r : report["symbols"])
        if (r.value("name", std::string()) == name && r.value("unit_id", std::string()) == "mod-" + module) return &r;
    return nullptr;
}
std::string state(const json& report, const std::string& module, const std::string& name)
{
    const auto* r = row(report, module, name);
    return r ? r->value("state", std::string("?")) : std::string("absent");
}
bool annotated(const json* r, const std::string& text)
{
    if (!r || !r->contains("annotations")) return false;
    for (const auto& a : (*r)["annotations"])
        if (a.is_string() && a.get<std::string>() == text) return true;
    return false;
}

}  // namespace

TEST_CASE(a_discarded_comdat_copy_is_listed_apart_and_leaves_the_denominator)
{
    TempDir dir;
    const auto run = unit_report(dir, b48());
    const auto& report = run.report;
    need(state(report, "a", get_name) == "exact", "a's copy should be compared and match: " + state(report, "a", get_name));
    const auto* copy = row(report, "b", get_name);
    need(copy && copy->value("state", std::string()) == "discarded-duplicate",
         "b's copy of the COMDAT should be a discarded duplicate, not " + state(report, "b", get_name));
    need(copy->value("discarded_duplicate", false) && copy->value("owner_module_id", std::string()) == "mod-a" &&
             copy->value("owner_module_name", std::string()) == "a",
         "the discarded copy should name its owning module: " + copy->dump().substr(0, 400));
    const auto& summary = report["summary"];
    need(summary["states"].value("base-only", -1) == 0 && summary["states"].value("discarded-duplicate", -1) == 1,
         "the copy should leave the base-only count for its own: " + summary["states"].dump());
    need(summary.value("discarded_duplicate_bytes", -1) == 3, "the discarded copy's 3 bytes: " + summary.dump().substr(0, 300));
    need(summary.value("denominator", -1) == 6, "only the original's 6 bytes are scored: " + summary.dump().substr(0, 300));
    need(summary.value("strict_percent", 0.0) == 100.0, "nothing differs once the copy is set aside: " + summary.dump().substr(0, 300));
    need(report["comdat_warnings"].is_array() && report["comdat_warnings"].empty(),
         "equal copies need no warning: " + report["comdat_warnings"].dump());
    need(run.text.find("1 discarded COMDAT copy, 3 bytes") != std::string::npos,
         "the text report should count the discarded copy: " + run.text);
}

TEST_CASE(copies_that_differ_are_a_warning_and_link_order_decides)
{
    TempDir dir;
    const auto report = unit_report(dir, b48("8B 41 04 C3")).report;
    need(state(report, "b", get_name) == "discarded-duplicate", "b's copy is still discarded: " + state(report, "b", get_name));
    const auto& warnings = report["comdat_warnings"];
    need(warnings.size() == 1 && warnings[0].value("kind", std::string()) == "copies-differ" &&
             warnings[0].value("name", std::string()) == get_name,
         "two different copies should give one warning: " + warnings.dump());
    const std::string text = "copies differ; link order decides";
    need(annotated(row(report, "a", get_name), text) && annotated(row(report, "b", get_name), text),
         "both copies should carry the warning");
    need(report["summary"].value("strict_percent", 0.0) == 100.0, "a warning changes no score");
}

TEST_CASE(a_copy_only_outside_the_owning_module_is_a_warning_and_the_owner_row_stays_counted)
{
    TempDir dir;
    auto s = b48();
    // a's object has no copy of ?get, only a function of its own.
    s.left.fn("?mine@@YAXXZ", 0x40, hex("33 C9 C3"), "a");
    s.right = CoffObject{};
    s.right.sections.push_back({".text", hex("33 C9 C3"), flag_code | flag_align16});
    s.right.symbols.push_back({"?mine@@YAXXZ", 1, 0, 0x20, 2, "", 2});
    const auto report = unit_report(dir, s).report;
    need(state(report, "a", get_name) == "target-only", "a's ?get has no rebuilt definition: " + state(report, "a", get_name));
    need(state(report, "b", get_name) == "discarded-duplicate", "b's copy is decided by the mapping's owner alone");
    const std::string text = "copy from b.obj; mapping says a";
    need(annotated(row(report, "a", get_name), text) && annotated(row(report, "b", get_name), text),
         "the owner row and the copy should say where the copy is: " + report["comdat_warnings"].dump());
    const auto& warnings = report["comdat_warnings"];
    need(warnings.size() == 1 && warnings[0].value("kind", std::string()) == "copy-from-another-object",
         "one warning for the copy outside its module: " + warnings.dump());
    need(report["summary"].value("strict_percent", 100.0) < 100.0, "the missing owner definition still costs the score");
}

// B48 asks for the owner to be compared with the only copy. A unit report compares a module with its own object, so
// this stays a known gap (tests/known_gaps.tsv).
TEST_CASE(a_copy_only_outside_the_owning_module_is_compared_with_the_owner)
{
    TempDir dir;
    auto s = b48();
    s.left.fn("?mine@@YAXXZ", 0x40, hex("33 C9 C3"), "a");
    s.right = CoffObject{};
    s.right.sections.push_back({".text", hex("33 C9 C3"), flag_code | flag_align16});
    s.right.symbols.push_back({"?mine@@YAXXZ", 1, 0, 0x20, 2, "", 2});
    const auto report = unit_report(dir, s).report;
    need(state(report, "a", get_name) == "exact", "the owner row should be compared with b.obj's copy");
}

TEST_CASE(numbered_unrecorded_and_ordinary_duplicates_stay_rebuilt_only)
{
    TempDir dir;
    Scene s;
    s.left.modules = {"a", "b"};
    s.left.fn(get_name, 0, hex("8B 01 C3"), "a");
    s.left.fn("_$E5", 0x10, hex("C3"), "a");
    s.left.fn("?plain@@YAXXZ", 0x18, hex("C3"), "a");
    s.left.fn("?other@@YAXXZ", 0x20, hex("33 C0 C3"), "b");
    s.right = comdat_object("8B 01 C3");
    s.right = with_function(s.right, "_$E5", "C3");
    s.right = with_function(s.right, "?plain@@YAXXZ", "C3");
    auto b = with_function(comdat_object("C3", "_$E5"), "?other@@YAXXZ", "33 C0 C3");
    // A COMDAT the mapping records nowhere, and an ordinary (not COMDAT) second definition of a's ?plain.
    b.sections.push_back({".text", hex("C3"), flag_code | flag_align16});
    b.sections.back().comdat_selection = 2;
    b.symbols.push_back({"?unknown@@YAXXZ", int(b.sections.size()), 0, 0x20, 2, "", 2});
    b = with_function(b, "?plain@@YAXXZ", "C3");
    s.other_objects.push_back({"b", b});
    const auto report = unit_report(dir, s).report;
    need(state(report, "b", "_$E5") == "base-only", "a numbered name is never a discarded copy: " + state(report, "b", "_$E5"));
    need(state(report, "b", "?unknown@@YAXXZ") == "base-only",
         "a name the mapping does not record stays rebuilt-only: " + state(report, "b", "?unknown@@YAXXZ"));
    need(state(report, "b", "?plain@@YAXXZ") == "base-only",
         "a second definition outside a COMDAT stays rebuilt-only: " + state(report, "b", "?plain@@YAXXZ"));
    need(report["summary"]["states"].value("discarded-duplicate", -1) == 0, "nothing here is a discarded copy");
}

TEST_CASE(one_unit_decides_its_copy_by_the_mapping_alone_and_lists_no_warnings)
{
    TempDir dir;
    const auto report = unit_report(dir, b48("8B 41 04 C3"), {}, {"--unit", "mod-b"}).report;
    need(state(report, "b", get_name) == "discarded-duplicate",
         "a single unit's verdict needs no other unit: " + state(report, "b", get_name));
    need(!report.contains("comdat_warnings") && !report.contains("unused_own"),
         "a single-unit report cannot see the other copies or every mark");
}

TEST_CASE(a_not_in_original_mark_sets_a_row_aside_and_an_unused_mark_is_listed)
{
    TempDir dir;
    Scene s;
    s.left.modules = {"a"};
    s.left.fn("?f@@YAXXZ", 0, hex("33 C0 C3"), "a");
    s.rfn("?f@@YAXXZ", 0, hex("33 C0 C3"));
    s.rfn("?editor@@YAXXZ", 0x10, hex("90 90 90 C3"));
    s.rfn("?spare@@YAXXZ", 0x20, hex("C3"));
    const auto run = unit_report(dir, s,
                                 "id,object,symbol,note\n"
                                 "own-1,object:a.obj,?editor@@YAXXZ,Editor code\n"
                                 "own-2,object:a.obj,?gone@@YAXXZ,Renamed since\n");
    const auto& report = run.report;
    const auto* marked = row(report, "a", "?editor@@YAXXZ");
    need(marked && marked->value("state", std::string()) == "not-in-original" && marked->value("own", false) &&
             marked->value("own_mark_id", std::string()) == "own-1",
         "the marked row should be listed as not in the original: " + state(report, "a", "?editor@@YAXXZ"));
    need(state(report, "a", "?spare@@YAXXZ") == "base-only", "an unmarked extra stays rebuilt-only");
    const auto& summary = report["summary"];
    need(summary["states"].value("not-in-original", -1) == 1 && summary["states"].value("base-only", -1) == 1,
         "the mark moves one row out of the base-only count: " + summary["states"].dump());
    const auto bytes = marked->value("base_bytes", 0);
    need(bytes >= 4 && summary.value("not_in_original_bytes", -1) == bytes,
         "the summary counts the marked row's bytes: " + std::to_string(summary.value("not_in_original_bytes", -1)));
    need(report["unused_own"].size() == 1 && report["unused_own"][0].value("id", std::string()) == "own-2",
         "the mark nothing used should be listed: " + report["unused_own"].dump());
    bool required = false;
    for (const auto& item : report["action_required"]) required = required || item.value("id", std::string()) == "own-2";
    need(required, "an unused mark is action required: " + report["action_required"].dump());
    need(run.text.find("1 row marked not in the original (diff/own.csv), " + std::to_string(bytes) + " bytes") != std::string::npos &&
             run.text.find("Unused not-in-original mark own-2: object:a.obj: ?gone@@YAXXZ") != std::string::npos,
         "the text report should count the mark and list the unused one: " + run.text);
}

int main(int argc, char** argv) { return diffzilla::test::run(argc, argv); }