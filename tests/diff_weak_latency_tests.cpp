#include "../src/diff_project.hpp"
#include "../src/revision_editor.hpp"
#include "diff_latency_fixture.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/operations.hpp"
#include "json.hpp"
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <iostream>
#include <tuple>
#include <vector>
#if defined(_MSC_VER) && defined(_DEBUG)
#include <crtdbg.h>
#endif

namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
using Clock = std::chrono::steady_clock;
#ifdef NDEBUG
constexpr bool release_gate = true;
#else
constexpr bool release_gate = false;
#endif
void need(bool value, std::string_view message)
{
    if (!value)
        throw std::runtime_error(std::string(message));
}
double elapsed(Clock::time_point start)
{
    return std::chrono::duration<double, std::milli>(Clock::now() - start).count();
}
double p95(std::vector<double> values)
{
    std::ranges::sort(values);
    return values.at(static_cast<std::size_t>(std::ceil(values.size() * 0.95)) - 1);
}
d::Object object(const PeImage& image, bool weak, std::string name = "_s0")
{
    std::vector<Symbol> symbols{
        {"entry", "Entry", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 6},
        {"value", std::move(name), SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{Rva{0x3000}}, {}}};
    if (weak)
        symbols.push_back(
            {"weak", "_WeakProbe", SymbolBinding::External, SymbolKind::Data, WeakUndefinedSymbol{"value", 2}, {}});
    return d::parse_coff(
        emit_coff(
            ExportPlan(
                {{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{image.read(Rva{0x1000}, 6)}}},
                std::move(symbols), {{"field", "code", 1, RelocationKind::Dir32, weak ? "weak" : "value", 0}}))
            .bytes);
}
ProjectSnapshot configured(const ProjectSnapshot& base, const fs::path& path, bool weak, bool active, unsigned unused)
{
    if (!weak)
        return base;
    auto p = base.project();
    p.schema_version = 3;
    p.required_features["weak-externals"] = 1;
    if (active) {
        auto sources = std::ranges::find(p.extra_tables, std::string("sources.csv"), &CsvDocument::path);
        if (sources == p.extra_tables.end()) {
            p.extra_tables.push_back({"sources.csv", metadata_schema(MetadataKind::Source).header, {}});
            sources = std::prev(p.extra_tables.end());
        }
        sources->rows.push_back({"timing-source", "Synthetic timing-only weak workload", sha256("weak-latency-v1"),
                                 std::to_string(unused + 2)});
        CsvDocument evidence{"evidence/weak-timing.csv", metadata_schema(MetadataKind::Evidence).header, {}};
        for (unsigned n = 0; n <= unused; ++n) {
            const auto name = n ? "_UnusedWeak" + std::to_string(n) : "_WeakProbe";
            evidence.rows.push_back({"d" + std::to_string(n), "weak-external-v1", "s0", "timing-source",
                                     std::to_string(n + 1),
                                     Json{{"version", 1},
                                          {"unit_kind", "module"},
                                          {"unit", "unit"},
                                          {"name", name},
                                          {"fallback_kind", "symbol"},
                                          {"search", 2}}
                                         .dump()});
        }
        evidence.rows.push_back(
            {"projection", "weak-reference-v1", "entry-field", "timing-source", std::to_string(unused + 2),
             Json{{"version", 1}, {"declaration", "d0"}, {"context", "canonical"}, {"source", ""}, {"addend", 0}}
                 .dump()});
        p.extra_tables.push_back(std::move(evidence));
    }
    save_project_new(p, path);
    return load_project_snapshot(path);
}
Json measure(const ProjectSnapshot& snapshot, const PeImage& image, bool active, std::string subject)
{
    detail::RevisionEditor editor(snapshot);
    const auto starting = Clock::now();
    Listing listing(editor.draft(), &image);
    const auto listing_ms = elapsed(starting);
    const auto compiled = object(image, active);
    const auto found = d::find_definition(compiled, "Entry");
    need(found.has_value(), "Missing independently built definition");
    const auto capturing = Clock::now();
    const auto cold = d::project_symbol_input(editor.draft(), image, listing, "entry", {}, nullptr, true);
    const auto cold_capture_ms = elapsed(capturing);
    need(cold.references.size() == 1 && cold.bytes.size() == 6, "Capture lost its selected field/extent");
    std::vector<double> edits, captures, compares, total, replays;
    std::uint64_t capture_materializations = 0;
    for (unsigned n = 0; n < 8; ++n) {
        const bool changed = n % 2 == 0;
        const std::string selected_name = changed ? "_measured_" + subject : "_" + subject;
        SymbolPatch patch;
        patch.name = selected_name;
        const auto begin = Clock::now();
        need(editor
                 .apply(std::vector<Operation>{SymbolOperation{subject, EditMode::Update, patch}},
                        "Weak workload rename")
                 .changed,
             "Rename did not change the current generation");
        edits.push_back(elapsed(begin));
        const auto view = editor.draft();
        const auto bridges_before = view.work_stats().legacy_materializations;
        const auto read = Clock::now();
        listing.reset(view, &image);
        const auto target = d::project_symbol_input(view, image, listing, "entry", {}, nullptr, true);
        captures.push_back(elapsed(read));
        const auto computing = Clock::now();
        auto base = d::read_rebuilt_symbol(compiled, *found);
        d::resolve_reference_addresses(base, view);
        const auto result = d::compare(target, base);
        compares.push_back(elapsed(computing));
        total.push_back(elapsed(begin));
        const bool affected = subject == "s0" && changed;
        const auto expected = affected ? selected_name : "_s0";
        need(target.references.size() == 1 && target.references[0].native_id == "entry-field" &&
                 target.bytes == cold.bytes,
             "Name edit changed original bytes or canonical field identity");
        if (active)
            need(target.references[0].weak_target && target.references[0].weak_target->fallback_name == expected,
                 "Weak expression retained a stale fallback name");
        else
            need(target.references[0].target_name == expected, "Ordinary expression retained a stale name");
        need(result.complete && result.extent_confirmed && ((result.strict_percent < 100) == affected),
             "Retained comparison was stale/incomplete");
        // An independent COFF control uses the expected name; no Project materialization is needed as an oracle.
        const auto control = object(image, active, expected);
        const auto control_index = d::find_definition(control, "Entry");
        need(control_index.has_value(), "Control definition missing");
        const auto correct = d::compare(target, d::read_rebuilt_symbol(control, *control_index));
        need(correct.complete && correct.strict_percent == 100, "Retained expression disagrees with independent COFF");
        capture_materializations += view.work_stats().legacy_materializations - bridges_before;
        const auto replaying = Clock::now();
        need(editor.undo(), "Weak workload undo failed");
        const auto undo_view = editor.draft();
        const auto undo_bridges = undo_view.work_stats().legacy_materializations;
        listing.reset(undo_view, &image);
        const auto undone = d::project_symbol_input(undo_view, image, listing, "entry", {}, nullptr, true);
        capture_materializations += undo_view.work_stats().legacy_materializations - undo_bridges;
        const std::string previous = affected ? "_s0" : (subject == "s0" ? "_measured_s0" : "_s0");
        if (active)
            need(undone.references.at(0).weak_target && undone.references.at(0).weak_target->fallback_name == previous,
                 "Undo retained a stale weak name");
        else
            need(undone.references.at(0).target_name == previous, "Undo retained a stale ordinary name");
        need(editor.redo(), "Weak workload redo failed");
        const auto redo_view = editor.draft();
        const auto redo_bridges = redo_view.work_stats().legacy_materializations;
        listing.reset(redo_view, &image);
        const auto redone = d::project_symbol_input(redo_view, image, listing, "entry", {}, nullptr, true);
        capture_materializations += redo_view.work_stats().legacy_materializations - redo_bridges;
        need(redone.bytes == target.bytes && redone.references.size() == target.references.size() &&
                 redone.references.at(0).target_name == target.references.at(0).target_name,
             "Redo changed the retained expression");
        if (active)
            need(redone.references.at(0).weak_target && redone.references.at(0).weak_target->fallback_name == expected,
                 "Redo retained a stale weak name");
        replays.push_back(elapsed(replaying));
    }
    const auto work = editor.work();
    const auto met = work.materializations == 0 && work.fallback_applies == 0 && work.fallback_replays == 0 &&
                     work.native_replays == 16 && capture_materializations == 0 &&
                     (!release_gate || (p95(total) < 100 && p95(replays) < 200));
    return {{"subject", subject},
            {"listing_ms", listing_ms},
            {"cold_capture_ms", cold_capture_ms},
            {"edit_ms", edits},
            {"capture_ms", captures},
            {"compare_ms", compares},
            {"total_ms", total},
            {"total_p95_ms", p95(total)},
            {"undo_redo_capture_ms", replays},
            {"undo_redo_capture_p95_ms", p95(replays)},
            {"undo_redo_capture_limit_ms", 200},
            {"timing_gate_active", release_gate},
            {"native_replays", work.native_replays},
            {"fallback_replays", work.fallback_replays},
            {"target_limit_ms", 100},
            {"editor_materializations", work.materializations},
            {"capture_materializations", capture_materializations},
            {"native_applies", work.native_applies},
            {"fallback_applies", work.fallback_applies},
            {"target_met", met}};
}
} // namespace
int main(int argc, char** argv)
{
#if defined(_MSC_VER) && defined(_DEBUG)
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
    try {
        const bool diagnostic = argc == 2 && std::string_view(argv[1]) == "--measure";
        need(argc == 1 || diagnostic,
             "Use --measure for a diagnostic receipt without declaring the performance target met");
        const auto root = fs::temp_directory_path() /
                          ("diffzilla-weak-latency-" + std::to_string(Clock::now().time_since_epoch().count()));
        need(fs::create_directory(root), "Temporary workload root must be new");
        struct Cleanup {
            fs::path path;
            ~Cleanup()
            {
                std::error_code error;
                fs::remove_all(path, error);
            }
        } cleanup{root};
        fs::create_directory(root / "base");
        const auto fixture = testing::make_diff_latency_fixture(root / "base");
        const auto base = load_project_snapshot(fixture.project);
        const auto image = load_pe(fixture.image);
        Json cases = Json::array();
        bool met = true;
        for (const auto& [label, weak, active, unused] : std::vector<std::tuple<std::string, bool, bool, unsigned>>{
                 {"plain", false, false, 0},
                 {"weak-feature-only", true, false, 0},
                 {"one-weak-projection", true, true, 0},
                 {"many-unused-declarations", true, true, 1536}}) {
            const auto snapshot = configured(base, root / label, weak, active, unused);
            for (const auto* id : {"s0", "s9999"}) {
                auto result = measure(snapshot, image, active, id);
                result["case"] = label;
                result["unused_declarations"] = unused;
                met &= result["target_met"].get<bool>();
                cases.push_back(std::move(result));
            }
        }
        Json report{{"schema_version", 1},
                    {"measurement_only", diagnostic},
                    {"correctness_passed", true},
                    {"target_met", met},
                    {"symbols", base.project().symbols.size()},
                    {"references", base.project().references.size()},
                    {"cases", std::move(cases)},
                    {"generated_fixture_execution", false}};
        std::cout << report.dump(2) << '\n';
        return diagnostic || met ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
