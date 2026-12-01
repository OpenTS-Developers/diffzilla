// A unit report (diff --all) whose input gives a scope marked exact that fails a condition of the exact state:
// the scope is counted as not exact and listed under action_required, every other unit keeps its score, the report
// is written and diff exits 1. The input is a unit cache entry changed by hand, which the real executable replays.
#include "spec_scene.hpp"

#include <fstream>

using namespace diffzilla::spec;
using diffzilla::test::TempDir;
namespace fs = std::filesystem;

namespace {

const char* f_name = "?f@@YAXXZ";
const char* g_name = "?g@@YAXXZ";

// Module a has ?f at 0 and module b has ?g at 0x20; each object defines its function with the same bytes.
Scene two_units()
{
    Scene s;
    s.left.modules = {"a", "b"};
    s.left.fn(f_name, 0, hex("8B 01 C3"), "a");
    s.left.fn(g_name, 0x20, hex("33 C0 C3"), "b");
    s.rfn(f_name, 0, hex("8B 01 C3"));
    Scene b;
    b.rfn(g_name, 0, hex("33 C0 C3"));
    s.other_objects.push_back({"b", b.right});
    return s;
}
const json* row(const json& report, const std::string& unit, const std::string& name)
{
    for (const auto& r : report["symbols"])
        if (r.value("name", std::string()) == name && r.value("unit_id", std::string()) == unit) return &r;
    return nullptr;
}
const json* unit_row(const json& report, const std::string& unit)
{
    for (const auto& r : report["units"])
        if (r.value("id", std::string()) == unit) return &r;
    return nullptr;
}
std::string read_text(const fs::path& file)
{
    std::ifstream in(file, std::ios::binary);
    std::ostringstream text;
    text << in.rdbuf();
    return text.str();
}

}  // namespace

TEST_CASE(an_unproven_exact_scope_is_counted_as_not_exact_and_the_report_is_written)
{
    TempDir dir;
    const auto w = two_units().write(dir);
    const auto objects = w.directory / "objects", cache = w.directory / "cache";
    fs::create_directories(objects);
    fs::copy_file(w.object, objects / "a.obj");
    fs::copy_file(w.directory / "b.obj", objects / "b.obj");
    const std::vector<std::string> base{"diff",    w.original.project_dir.string(), "--image", w.original.image_path.string(),
                                        "--all",   "--rebuilt-root", objects.string(), "--cache", cache.string()};
    auto json_args = base;
    json_args.insert(json_args.end(), {"--format", "json"});
    const auto first = run_cli(dir, json_args);
    const auto clean = parse_json_output(first.output);
    need(row(clean, "mod-a", f_name) && (*row(clean, "mod-a", f_name))["state"] == "exact" &&
             row(clean, "mod-b", g_name) && (*row(clean, "mod-b", g_name))["state"] == "exact",
         "both functions should match before the cache is changed: " + first.output.substr(0, 400));

    // ?f's cached scope keeps its exact mark but gains a base-only range, so it no longer meets the exact state.
    std::size_t changed = 0;
    for (const auto& file : fs::directory_iterator(cache / "units")) {
        auto value = json::parse(read_text(file.path()));
        for (auto& entry : value["entries"]) {
            auto& sample = entry["sample"];
            if (sample["unit"] != "mod-a" || sample["state"] != 0 || entry["value"].value("name", std::string()) != f_name)
                continue;
            sample["base_bytes"] = sample["base_bytes"].get<std::uint64_t>() + 2;
            sample["base_only_space"] = "tail:test";
            sample["base_only_ranges"] = json::array({json::array({0x10, 2})});
            ++changed;
        }
        std::ofstream(file.path(), std::ios::binary) << value.dump();
    }
    need(changed == 1, "the unit cache should have one exact scope for ?f, found " + std::to_string(changed));
    for (const auto& file : fs::directory_iterator(cache))
        if (file.is_regular_file()) fs::remove(file.path());

    auto report_args = json_args;
    const auto report_file = w.directory / "report.json";
    report_args.insert(report_args.end(), {"--report", report_file.string()});
    const auto run = run_cli(dir, report_args);
    need(run.status == 1, "diff should exit 1 when a scope fails the exact check, not " + std::to_string(run.status) +
                              ": " + run.output.substr(0, 400));
    need(run.output.find("Unproven exact native report scope") == std::string::npos,
         "the report should not be refused: " + run.output.substr(0, 400));
    need(fs::exists(report_file), "the report file should be written");
    const auto report = json::parse(read_text(report_file));

    const auto* f = row(report, "mod-a", f_name);
    need(f && (*f)["state"] == "size-diff", "?f should count as size-diff: " + (f ? f->dump().substr(0, 400) : "no row"));
    const std::string text = "Unproven exact scope " + (*f)["id"].get<std::string>() + " in unit mod-a (" + f_name +
                             "): target_bytes 3 and base_bytes 5 differ; base-only ranges present: 1, first 0x10+0x2 in "
                             "tail:test. Counted as size-diff, not exact.";
    need((*f)["unproven_exact"]["text"] == text, "the row should say which check failed: " + (*f)["unproven_exact"].dump());
    need((*f)["unproven_exact"]["conditions"].size() == 2, "the row should list both failed conditions");
    bool annotated = false;
    for (const auto& a : (*f)["annotations"]) annotated = annotated || a == text;
    need(annotated, "the row's annotations should carry the same text: " + (*f)["annotations"].dump());

    bool listed = false;
    for (const auto& action : report["action_required"])
        listed = listed || (action.value("kind", std::string()) == "unproven-exact" && action["unit_id"] == "mod-a" &&
                            action["state"] == "size-diff" && action["text"] == text);
    need(listed, "action_required should list the scope with the same text: " + report["action_required"].dump());

    const auto& summary = report["summary"];
    need(summary["fully_matched_logical_symbols"] == 1 && summary["fully_matched"] == false &&
             summary["states"]["exact"] == 1 && summary["states"]["size-diff"] == 1,
         "the changed scope should not count as exact: " + summary.dump().substr(0, 600));
    need(report["threshold_ready"] == false, "a failed exact check should close the gate");
    const auto* b = unit_row(report, "mod-b");
    need(b && (*b)["summary"]["fully_matched"] == true && (*b)["summary"]["strict_percent"] == 100.0 &&
             (*row(report, "mod-b", g_name))["state"] == "exact",
         "the other unit should keep its score: " + (b ? (*b)["summary"].dump().substr(0, 400) : "no unit row"));

    // The whole report from the cache exits the same way, and the text report gives the line.
    auto text_args = base;
    text_args.insert(text_args.end(), {"--format", "text"});
    const auto cached = run_cli(dir, text_args);
    need(cached.status == 1, "a cached report should exit 1 too, not " + std::to_string(cached.status));
    need(cached.output.find(text) != std::string::npos, "the text report should give the line: " + cached.output.substr(0, 600));
}

int main(int argc, char** argv) { return diffzilla::test::run(argc, argv); }
