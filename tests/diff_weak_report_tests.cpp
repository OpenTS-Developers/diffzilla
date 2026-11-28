#include "../src/diff_report_package.hpp"
#include "../src/diff_report_weak.hpp"
#include "diff_fixture.hpp"
#include "diffzilla/export.hpp"
#include "diffzilla/metadata.hpp"
#include <chrono>
#include <iostream>
#include <stop_token>
#include "test_case.hpp"

namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
using ::diffzilla::test::need;
template <class F> void refuses(F action)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        action();
    } catch (const ValidationError&) {
        return;
    }
    throw std::runtime_error("Expected weak report refusal");
}
void write(const fs::path& path, const std::vector<std::byte>& bytes)
{
    std::ofstream out(path, std::ios::binary);
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    out.close();
}
void add_weak(Project& p)
{
    p.schema_version = 3;
    p.required_features["weak-externals"] = 1;
    p.symbols.push_back({"external", "_External", {}, {}, Rva{0x2000}, SymbolBinding::External, SymbolKind::Data});
    const auto source = std::ranges::find(p.extra_tables, std::string("sources.csv"), &CsvDocument::path);
    if (source == p.extra_tables.end())
        p.extra_tables.push_back({"sources.csv",
                                  metadata_schema(MetadataKind::Source).header,
                                  {{"weak-source", "Synthetic review", std::string(64, 'a'), "64"}}});
    else
        source->rows.push_back({"weak-source", "Synthetic review", std::string(64, 'a'), "64"});
    p.extra_tables.push_back(
        {"evidence/weak.csv",
         metadata_schema(MetadataKind::Evidence).header,
         {{"decl", "weak-external-v1", "external", "weak-source", "1",
           R"({"version":1,"unit_kind":"module","unit":"unit","name":"_Weak","fallback_kind":"symbol","search":2})"}}});
}
void registry()
{
    using d::report_detail::WeakRegistry;
    d::WeakDeclaration record;
    record.id = "decl";
    record.name = "Weak";
    record.contract.fallback_name = "Fallback";
    const std::vector<d::WeakDeclaration> one{record};
    WeakRegistry equal({});
    const auto exact = equal.observe(one, one, 1, {});
    need(exact["all_contracts_match"] && equal.gate_ready() && equal.all_match(),
         "Equal resolver declarations did not match");
    need(exact["target"][0]["name_bytes_hex"] == "5765616b" && !exact["target"][0]["raw_symbol_index"].is_number(),
         "Raw identity or missing slot was invented");
    auto altered = one;
    altered.front().contract.search = 3;
    WeakRegistry changed({});
    const auto result = changed.observe(one, altered, 1, {});
    need(!changed.gate_ready() && result["rows"][0]["state"] == "different" && changed.summary()["different"] == 1,
         "Changed unused search mode passed");
    WeakRegistry missing({});
    const auto unknown = missing.observe(one, {}, 1, {"missing object"});
    need(!missing.gate_ready() && unknown["target_count"] == 1 && unknown["base_count"].is_null() &&
             missing.summary()["counts_are_partial"],
         "Unavailable object became an empty declaration set");
    WeakRegistry excluded({});
    excluded.observe(std::vector<d::WeakDeclaration>{}, {}, 0, {});
    need(excluded.gate_ready() && !excluded.all_match(),
         "An empty excluded unit invented equality or added a required dependency");
    WeakRegistry stale({});
    stale.observe({}, one, 1, {"stale original proof"});
    need(!stale.gate_ready() && stale.summary()["target_count"] == 1,
         "Failed original capture discarded expected declarations");
    auto duplicate = one;
    duplicate.front().id = "other";
    duplicate.front().raw_symbol_index = 3;
    auto two = one;
    two.insert(two.end(), duplicate.begin(), duplicate.end());
    WeakRegistry ambiguous({});
    need(ambiguous.observe(two, one, 2, {})["rows"][0]["state"] == "ambiguous" && !ambiguous.gate_ready(),
         "Duplicate primaries were paired arbitrarily");
    auto invalid_utf8 = one;
    invalid_utf8.front().name = std::string(1, static_cast<char>(0xff));
    WeakRegistry raw({});
    const auto raw_row = raw.observe(invalid_utf8, invalid_utf8, 1, {});
    const auto serialized = raw_row.dump(-1, ' ', false, Json::error_handler_t::replace);
    need(Json::parse(serialized)["target"][0]["name_bytes_hex"] == "ff",
         "Invalid UTF-8 presentation lost exact identity");
    WeakRegistry bounded({});
    auto huge = one;
    huge.front().name.resize(3 * 1024 * 1024, 'a');
    refuses([&] { bounded.observe(huge, one, 1, {}); });
    WeakRegistry diagnostic_budget({});
    refuses([&] { diagnostic_budget.observe({}, {}, {}, {std::string(3 * 1024 * 1024, 'd')}); });
    WeakRegistry expected_budget({});
    refuses([&] { expected_budget.observe({}, {}, 32769, {}); });
    WeakRegistry unsupported({});
    auto unproven = one;
    unproven.front().diagnostics.push_back("Unproven fallback bytes");
    need(unsupported.observe(unproven, unproven, 1, {})["rows"][0]["state"] == "incomplete" &&
             !unsupported.gate_ready(),
         "Unproven matching metadata became complete");
    WeakRegistry count({});
    std::vector<d::WeakDeclaration> too_many(32769);
    refuses([&] { count.observe(too_many, {}, too_many.size(), {}); });
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl control;
    control.stop_token = stop.get_token();
    bool cancelled = false;
    try {
        equal.observe(one, one, 1, {}, &control);
    } catch (const TaskCancelled&) {
        cancelled = true;
    }
    need(cancelled, "Cancelled weak report continued");
}
void reports(const fs::path& directory)
{
    testing::DiffFixture fixture(directory);
    const auto image = load_pe(fixture.image_path);
    auto p = fixture.project;
    add_weak(p);
    const auto project = directory / "weak-project";
    save_project_new(p, project);
    const auto view = load_project_read_view(project);
    const auto input = directory / "weak.obj";
    write(input, emit_coff(prepare_unit_export(p, "unit", image).plan).bytes);
    d::ProjectReportOptions options;
    options.unit = "unit";
    options.rebuilt_object = input;
    const auto before = view.work_stats().legacy_materializations;
    const auto matching = d::project_report(view, image, options);
    const auto match = Json::parse(matching.json);
    need(matching.threshold_ready && match["schema_version"] == 5 && match["comparison_complete"] &&
             match["weak_declarations"]["matched"] == 1 && match["summary"]["logical_symbols"] == 1 &&
             match["summary"]["denominator"] == 6 && match["summary"]["strict_percent"] == 100,
         "Unused matching declaration was lost or counted as content");
    const auto& record = match["units"][0]["weak_declarations"]["target"][0];
    need(record["id"] == "decl" && record["raw_symbol_index"].is_null(), "Native declaration ID became a COFF index");
    // Same six code bytes, missing unused dependency.
    options.rebuilt_object = fixture.object_path;
    const auto missing = d::project_report(view, image, options);
    const auto missing_json = Json::parse(missing.json);
    need(!missing.threshold_ready && !missing_json["comparison_complete"] && missing.totals.strict_percent == 100 &&
             missing_json["summary"]["fully_matched"] && missing_json["weak_declarations"]["target_only"] == 1 &&
             missing.text.find("Resolver contracts block") != std::string::npos,
         "Byte-perfect output hid a missing unused declaration");
    // Same primary/fallback names and bytes, different resolver search.
    auto altered = p;
    auto& payload = altered.extra_tables.back().rows.front().back();
    const auto at = payload.find("\"search\":2");
    need(at != std::string::npos, "Missing fixture search");
    payload[at + 9] = '3';
    const auto wrong = directory / "wrong.obj";
    write(wrong, emit_coff(prepare_unit_export(altered, "unit", image).plan).bytes);
    options.rebuilt_object = wrong;
    const auto differing = d::project_report(view, image, options);
    const auto diff = Json::parse(differing.json);
    need(!differing.threshold_ready && differing.totals.strict_percent == 100 &&
             diff["weak_declarations"]["different"] == 1,
         "Unused search change passed the gate");
    std::vector<Symbol> sectionless_symbols{
        {"fallback", "_External", SymbolBinding::External, SymbolKind::Data, UndefinedSymbol{}, {}},
        {"weak", "_Weak", SymbolBinding::External, SymbolKind::Data, WeakUndefinedSymbol{"fallback", 2}, {}}};
    const auto sectionless = directory / "sectionless.obj";
    write(sectionless, emit_coff(ExportPlan({}, std::move(sectionless_symbols), {})).bytes);
    options.rebuilt_object = sectionless;
    const auto no_sections = Json::parse(d::project_report(view, image, options).json);
    need(no_sections["weak_declarations"]["matched"] == 1 && !no_sections["threshold_ready"],
         "Sectionless COFF lost resolver metadata or invented byte coverage");
    options.rebuilt_object = directory / "absent.obj";
    const auto unavailable = Json::parse(d::project_report(view, image, options).json);
    need(unavailable["weak_declarations"]["unavailable_units"] == 1 &&
             unavailable["weak_declarations"]["target_count"] == 1 &&
             unavailable["units"][0]["weak_declarations"]["base_count"].is_null(),
         "Unavailable declarations were reported as missing empty metadata");
    // Extra unused weak records also count, with no fake definition.
    d::ProjectReportOptions extra_options;
    extra_options.unit = "unit";
    extra_options.rebuilt_object = input;
    const auto plain = load_project_read_view(fixture.root);
    const auto extra = d::project_report(plain, image, extra_options);
    const auto extra_json = Json::parse(extra.json);
    need(!extra.threshold_ready && extra_json["weak_declarations"]["base_only"] == 1 &&
             extra_json["summary"]["logical_symbols"] == 1,
         "Extra weak record disappeared or became a logical definition");
    // Package metadata has its own canonical/raw identities, but the same rules.
    const auto packet = directory / "packet";
    export_project(load_project_snapshot(project), image, packet);
    const auto package = d::load_package(packet);
    options.rebuilt_object = input;
    const auto captured = d::package_report(package, options);
    const auto captured_json = Json::parse(captured.json);
    need(captured.threshold_ready && captured_json["weak_declarations"]["matched"] == 1 &&
             captured_json["units"][0]["weak_declarations"]["target"][0]["id"] == "decl" &&
             captured_json["units"][0]["weak_declarations"]["target"][0]["raw_symbol_index"].is_number(),
         "Package report lost unused weak metadata or canonical/raw IDs");
    options.rebuilt_object = fixture.object_path;
    const auto absent = d::package_report(package, options);
    need(!absent.threshold_ready && absent.totals.strict_percent == 100 &&
             Json::parse(absent.json)["weak_declarations"]["target_only"] == 1,
         "Package bytes hid an unused resolver dependency");
    // Byte exclusions cannot hide resolver findings, even when they repair
    // the effective byte score of the same comparison.
    auto masked_bytes = read_binary(fixture.object_path);
    const auto masked_object = d::parse_coff(masked_bytes);
    masked_bytes[masked_object.sections()[0].raw_offset + 1] = std::byte{2};
    const auto masked_input = directory / "masked.obj";
    write(masked_input, masked_bytes);
    DiffMask mask;
    mask.id = "field-mask";
    mask.image_sha256 = image.sha256();
    mask.unit = "unit";
    mask.symbol = "entry";
    mask.offset = 1;
    mask.size = 1;
    mask.note = "Synthetic reviewed byte";
    const auto config = with_diff_mask({}, mask);
    options.rebuilt_object = masked_input;
    const auto masked_package = d::package_report(package, options, &image, nullptr, &config);
    need(masked_package.effective_totals && masked_package.effective_totals->strict_percent == 100 &&
             !masked_package.threshold_ready &&
             Json::parse(masked_package.json)["weak_declarations"]["target_only"] == 1,
         "A package byte mask hid resolver findings");
    auto masked_project = p;
    masked_project.diff_configuration = config;
    const auto masked_root = directory / "masked-project";
    save_project_new(masked_project, masked_root);
    const auto masked_native = d::project_report(load_project_read_view(masked_root), image, options);
    need(masked_native.effective_totals && masked_native.effective_totals->strict_percent == 100 &&
             !masked_native.threshold_ready && Json::parse(masked_native.json)["weak_declarations"]["target_only"] == 1,
         "A native byte mask hid resolver findings");
    need(before == view.work_stats().legacy_materializations, "Weak reports materialized the project");
}
} // namespace
static int run_all_as_before(int argc, char** argv)
{
    const bool keep = argc == 3 && std::string_view(argv[1]) == "--emit-fixture";
    if (argc != 1 && !keep)
        return 2;
    const auto root =
        keep
            ? fs::absolute(argv[2])
            : fs::temp_directory_path() /
                  ("diffzilla-weak-report-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    if (fs::exists(root))
        return 2;
    struct Cleanup {
        fs::path path;
        ~Cleanup()
        {
            std::error_code error;
            if (!path.empty())
                fs::remove_all(path, error);
        }
    } cleanup{keep ? fs::path{} : root};
    try {
        fs::create_directories(root);
        registry();
        reports(root);
        std::cout << "diff_weak_report: passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}

int main(int argc, char** argv)
{
    // Arguments the runner does not know (a kept evidence directory) run every call as before.
    if (!::diffzilla::test::runner_arguments(argc, argv))
        return run_all_as_before(argc, argv);
    return ::diffzilla::test::run(argc, argv, {
        {"registry", registry},
        {"reports", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); reports(root); }},
    });
}
