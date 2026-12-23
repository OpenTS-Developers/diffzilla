#include "../src/diff_unit_types.hpp"
#include "../src/diff_report_project.hpp"
#include "../src/diff_report_package.hpp"
#include "diff_pdb_fixture.hpp"
#include "json.hpp"
#include "test_case.hpp"
#include <chrono>
#include <iostream>
namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
void need(bool value, const char* message) { diffzilla::test::need(value, message); }
template <class F> void refuses(F run)
{
    try {
        run();
    } catch (const ValidationError&) {
        return;
    }
    throw std::runtime_error("Invalid unit type selection was admitted");
}
const Json& unit(const Json& report, std::string_view id)
{
    for (const auto& row : report.at("units"))
        if (row.at("id").get_ref<const std::string&>() == id)
            return row;
    throw std::runtime_error("Missing report unit");
}
void selections_and_cache(const fs::path& directory)
{
    fs::create_directories(directory);
    testing::PdbDiffFixture fixture(directory);
    d::UnitTypeServers::Files files{{"first", fixture.pdb_path}, {"second", fixture.pdb_path}};
    NativeTaskControl mutation;
    mutation.progress = [&](const auto&) { files.clear(); };
    const auto selections = d::capture_unit_type_servers(files, &mutation);
    need(files.empty() && selections.files().size() == 2 && selections.digest().size() == 64,
         "Selections borrowed caller state");
    const auto parsed =
        d::parse_unit_type_servers("unit,pdb\r\nfirst,selected.pdb\r\nsecond,selected.pdb\r\n", directory);
    need(parsed.digest() == selections.digest(), "CSV paths or CRLF changed selected evidence");
    const auto raw = d::load_coff(fixture.comdat_path);
    const auto hash = raw.sha256();
    d::UnitTypeServerInputs inputs(selections);
    d::UnitTypeServerCapture capture;
    const auto first = inputs.apply(raw, "first", 0, capture);
    const auto retained = inputs.retained_bytes();
    need(first.debug_types().source == d::DebugTypeSource::ResolvedTypeServer && first.comparison_identity() != hash &&
             capture.pdb_sha256.size() == 64,
         "Selected server did not enrich the object");
    const auto pdb_bytes = read_binary(fixture.pdb_path);
    need(fs::remove(fixture.pdb_path), "Cannot remove synthetic PDB");
    const auto second = inputs.apply(raw, "second", first.retained_bytes(), capture);
    need(second.comparison_identity() == first.comparison_identity() && inputs.retained_bytes() == retained,
         "A second unit reread or duplicated its shared PDB capture");
    d::UnitTypeServerInputs fresh(selections);
    refuses([&] { (void)fresh.apply(raw, "first", 0, capture); });
    testing::PdbDiffFixture::write(fixture.pdb_path, pdb_bytes);
    const auto unselected = inputs.apply(raw, "absent", 0, capture);
    need(unselected.comparison_identity() == hash && capture.pdb_sha256.empty() && raw.comparison_identity() == hash &&
             raw.debug_types().source == d::DebugTypeSource::TypeServer,
         "Selection mutated the raw or unrelated unit");
    auto bad = d::capture_unit_type_servers({{"first", fixture.wrong_path}});
    d::UnitTypeServerInputs mismatch(bad);
    refuses([&] { (void)mismatch.apply(raw, "first", 0, capture); });
    need(!capture.pdb_sha256.empty() && raw.comparison_identity() == hash,
         "Refused evidence lost its captured hash or changed the object");
    refuses([&] { (void)inputs.apply(raw, "absent", d::retained_inputs_limit, capture); });
    refuses([&] { (void)d::capture_unit_type_servers({{"", fixture.pdb_path}}); });
    refuses([&] { (void)d::capture_unit_type_servers({{"unit", fs::path{}}}); });
    for (const auto csv :
         {"unit,path\nunit,x\n", "unit,pdb\nunit,\n", "unit,pdb\nunit,x\nunit,y\n", "unit,pdb\nunit,x,extra\n"})
        refuses([&] { (void)d::parse_unit_type_servers(csv, directory); });
    refuses([&] { (void)d::parse_unit_type_servers(std::string(512 * 1024 + 1, 'x'), directory); });
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl cancelled{stop.get_token()};
    bool stopped = false;
    try {
        (void)d::capture_unit_type_servers(selections.files(), &cancelled);
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    need(stopped, "Unit selection ignored cancellation");
}
// Opt-in discovery: the recorded name beside the object, accepted only when
// its signature and age match; explicit selections still decide alone.
void discovery(const fs::path& directory)
{
    fs::create_directories(directory);
    testing::PdbDiffFixture fixture(directory);
    const auto raw = d::load_coff(fixture.comdat_path);
    const auto hash = raw.comparison_identity();
    const auto beside = directory / "embedded.pdb";
    const auto candidates = d::type_server_candidates(raw, fixture.comdat_path);
    need(!candidates.empty() && candidates.back() == beside, "Discovery did not look beside the object");
    need(d::type_server_candidates(raw, {}).size() + 1 == candidates.size(), "An unlocated object found a sibling");
    d::UnitTypeServerCapture capture;
    d::UnitTypeServerInputs off(d::UnitTypeServers{});
    testing::PdbDiffFixture::write(beside, read_binary(fixture.pdb_path));
    need(off.apply(raw, "unit", 0, capture, nullptr, fixture.comdat_path).comparison_identity() == hash &&
             capture.pdb_sha256.empty() && !capture.discovery.pdb,
         "Discovery ran without being requested");
    fs::remove(beside);
    d::UnitTypeServerInputs missing(d::UnitTypeServers{}, true);
    need(missing.apply(raw, "unit", 0, capture, nullptr, fixture.comdat_path).comparison_identity() == hash &&
             !capture.discovery.pdb && capture.discovery_problem.find("not found") != std::string::npos,
         "A missing discovered PDB was not reported");
    testing::PdbDiffFixture::write(beside, read_binary(fixture.wrong_path));
    d::UnitTypeServerInputs wrong(d::UnitTypeServers{}, true);
    need(wrong.apply(raw, "unit", 0, capture, nullptr, fixture.comdat_path).comparison_identity() == hash &&
             !capture.discovery.pdb && capture.pdb_sha256.empty() &&
             capture.discovery_problem.find("embedded.pdb") != std::string::npos,
         "A mismatched discovered PDB was used or not reported");
    testing::PdbDiffFixture::write(beside, read_binary(fixture.pdb_path));
    d::UnitTypeServerInputs found(d::UnitTypeServers{}, true);
    const auto typed = found.apply(raw, "unit", 0, capture, nullptr, fixture.comdat_path);
    const auto beside_utf8 = beside.generic_u8string();
    need(typed.debug_types().source == d::DebugTypeSource::ResolvedTypeServer && typed.comparison_identity() != hash &&
             capture.discovery.pdb && capture.discovery.pdb->path ==
                 std::string_view(reinterpret_cast<const char*>(beside_utf8.data()), beside_utf8.size()) &&
             capture.discovery_problem.empty() && capture.pdb_sha256.size() == 64,
         "A matching discovered PDB was not used");
    d::UnitTypeServerInputs selected(d::capture_unit_type_servers({{"unit", fixture.wrong_path}}), true);
    refuses([&] { (void)selected.apply(raw, "unit", 0, capture, nullptr, fixture.comdat_path); });
    need(!capture.discovery.pdb, "Discovery overrode an explicit selection");
}
// A PDB refused for its signature keeps the discovery current only while its stamp is the same.
void refused_discovery_stamps(const fs::path& directory)
{
    fs::create_directories(directory);
    testing::PdbDiffFixture fixture(directory);
    const auto raw = d::load_coff(fixture.comdat_path);
    const auto beside = directory / "embedded.pdb";
    testing::PdbDiffFixture::write(beside, read_binary(fixture.wrong_path));
    d::UnitTypeServerInputs inputs(d::UnitTypeServers{}, true);
    d::UnitTypeServerCapture capture;
    (void)inputs.apply(raw, "unit", 0, capture, nullptr, fixture.comdat_path);
    const auto discovery = capture.discovery;
    need(!discovery.pdb && discovery.refused.size() == 1 && discovery.refused.front().candidate == discovery.unaccepted.back() &&
             discovery.refused.front().stamp.valid &&
             capture.discovery_problem.find("signature mismatch") != std::string::npos,
         "A PDB refused for its signature has no stamp");
    need(discovery.current(), "An unchanged refused PDB made the discovery stale");
    auto later = discovery;
    later.unaccepted.push_back(discovery.unaccepted.back() + ".later");
    need(later.current(), "A missing candidate made the discovery stale");
    testing::PdbDiffFixture::write(directory / "embedded.pdb.later", read_binary(fixture.wrong_path));
    need(!later.current(), "A new candidate beside a refused PDB was not noticed");
    auto unstamped = discovery;
    unstamped.refused.clear();
    need(!unstamped.current(), "A refused PDB without a stamp was trusted");
    const auto written = fs::last_write_time(beside);
    fs::last_write_time(beside, written + std::chrono::seconds(2));
    need(!discovery.current(), "A touched refused PDB was trusted");
    testing::PdbDiffFixture::write(beside, read_binary(fixture.newer_path));
    // Both PDBs have one size, and two quick writes can get the same time.
    fs::last_write_time(beside, written + std::chrono::seconds(4));
    need(!discovery.current(), "A rewritten refused PDB was trusted");
    fs::remove(beside);
    need(!discovery.current(), "A removed refused PDB was trusted");
}
void aggregate(const fs::path& directory)
{
    fs::create_directories(directory);
    testing::PdbDiffFixture fixture(directory);
    const auto image = load_pe(fixture.image_path);
    auto project = load_project_snapshot(fixture.root).project();
    project.modules[0].object_path = "unit.obj";
    project.symbols[0].size = 12;
    project.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
    project.contributions.push_back(
        {"other-data", "other", project.contributions[0].section_id, Rva{0x30a0}, 12, SectionKind::Data, 4});
    project.symbols.push_back(
        {"other-record", "_other", {}, "other-data", Rva{0x30a0}, SymbolBinding::External, SymbolKind::Data, 12});
    const auto root = directory / "aggregate-project";
    save_project_new(project, root);
    const auto model = load_project_read_view(root);
    const auto digest = model.digest(), mapping = model.mapping_digest();
    const auto rebuilt = directory / "rebuilt";
    fs::create_directory(rebuilt);
    const auto bytes = read_binary(fixture.comdat_path);
    testing::PdbDiffFixture::write(rebuilt / "unit.obj", bytes);
    auto other = bytes;
    std::uint32_t table = 0;
    for (unsigned n = 0; n < 4; ++n)
        table |= std::to_integer<std::uint32_t>(other.at(8 + n)) << (8 * n);
    for (unsigned n = 0; n < 8; ++n)
        other.at(table + n) = std::byte{};
    constexpr std::string_view name = "_other";
    for (std::size_t n = 0; n < name.size(); ++n)
        other.at(table + n) = std::byte(name[n]);
    testing::PdbDiffFixture::write(rebuilt / "other.obj", other);
    d::ProjectReportOptions options;
    options.rebuilt_root = rebuilt;
    const auto raw = d::project_report(model, image, options);
    const auto raw_json = Json::parse(raw.json);
    options.type_servers = d::capture_unit_type_servers({{"unit", fixture.pdb_path}, {"other", fixture.pdb_path}});
    const auto typed = d::project_report(model, image, options);
    const auto document = Json::parse(typed.json);
    need(typed.totals.symbols == 2 && typed.totals.matched_symbols == 2 && typed.totals.denominator == 64 &&
             typed.totals.data.target_bytes == 24 && typed.totals.data.base_only_bytes == 40 &&
             typed.totals.strict_percent == 37.5 && !typed.threshold_ready &&
             document.at("build_identity_version") == 2 && document.at("build_sha256") != raw_json.at("build_sha256"),
         "Per-unit layouts hid allocation tails or omitted evidence from build identity");
    for (const auto id : {"unit", "other"}) {
        const auto& row = unit(document, id);
        need(row.at("type_server_selected") == true &&
                 row.at("base_type_evidence").at("source") == "resolved-type-server" &&
                 row.at("object_sha256") != row.at("comparison_input_identity") &&
                 !row.at("selected_pdb_sha256").is_null(),
             "Unit report lost raw and enriched identities");
    }
    auto invalid = options;
    invalid.type_servers = d::capture_unit_type_servers({{"unknown", directory / "missing.pdb"}});
    refuses([&] { (void)d::project_report(model, image, invalid); });
    auto rejected = options;
    rejected.type_servers = d::capture_unit_type_servers({{"unit", fixture.pdb_path}, {"other", fixture.wrong_path}});
    const auto incomplete = d::project_report(model, image, rejected);
    const auto refused = Json::parse(incomplete.json);
    need(!incomplete.totals.analysis_complete && !incomplete.threshold_ready && incomplete.totals.denominator == 64 &&
             incomplete.totals.data.target_bytes == 24 && incomplete.totals.matched_symbols == 1 &&
             !unit(refused, "other").at("object_sha256").is_null() &&
             unit(refused, "other").at("comparison_input_identity").is_null() &&
             !unit(refused, "other").at("selected_pdb_sha256").is_null(),
         "Refused PDB lost raw coverage or silently fell back to a complete comparison");
    const auto packet = directory / "aggregate-package";
    export_project(load_project_snapshot(root), image, packet);
    const auto package = d::load_package(packet);
    const auto package_rebuilt = directory / "package-rebuilt";
    for (const auto& selected : package.units()) {
        const auto dest = package_rebuilt / fs::path(selected.object_path);
        fs::create_directories(dest.parent_path());
        testing::PdbDiffFixture::write(dest, selected.id == "unit" ? bytes : other);
    }
    auto package_options = options;
    package_options.rebuilt_root = package_rebuilt;
    const auto captured = d::package_report(package, package_options, &image);
    const auto captured_json = Json::parse(captured.json);
    need(captured.totals.matched_symbols == 2 && captured.totals.denominator == 64 &&
             captured_json.at("build_sha256") == document.at("build_sha256"),
         "Package unit evidence disagrees with saved input identity");
    auto bad_package = package_options;
    bad_package.type_servers = rejected.type_servers;
    const auto partial = d::package_report(package, bad_package, &image);
    need(!partial.totals.analysis_complete && partial.totals.denominator == 64 && partial.totals.matched_symbols == 1,
         "Package type refusal discarded raw allocation geometry");
    project.diff_configuration = parse_diff_configuration(
        {{"diff.toml", "schema_version=1\nrebuilt_root='../rebuilt'\n[units.unit]\ntype_pdb_path='../"
                       "selected.pdb'\n[units.other]\ntype_pdb_path='../selected.pdb'\n"}});
    const auto configured_root = directory / "configured-project";
    save_project_new(project, configured_root);
    const auto configured = load_project_read_view(configured_root);
    d::ProjectReportOptions defaults;
    const auto default_report = d::project_report(configured, image, defaults);
    need(default_report.totals.matched_symbols == 2 && configured.mapping_digest() == mapping &&
             configured.digest() != digest,
         "Configured PDB defaults were not applied or contaminated mapping provenance");
    defaults.type_servers = d::UnitTypeServers{};
    need(d::project_report(configured, image, defaults).totals.matched_symbols == 0,
         "Explicit empty selection failed to suppress stored defaults");
    d::ProjectReportOptions discover;
    discover.rebuilt_root = rebuilt;
    discover.discover_type_servers = true;
    auto plain = discover;
    plain.discover_type_servers = false;
    need(d::project_report_cache_key(model, image, plain, "tool") &&
             !d::project_report_cache_key(model, image, discover, "tool"),
         "A discovering report had a cache key");
    const auto absent = Json::parse(d::project_report(model, image, discover).json);
    need(unit(absent, "unit").at("discovered_pdb").is_null() &&
             unit(absent, "unit").at("base_type_evidence").at("source") == "type-server",
         "Discovery used a PDB that does not exist");
    testing::PdbDiffFixture::write(rebuilt / "embedded.pdb", read_binary(fixture.pdb_path));
    const auto discovered = d::project_report(model, image, discover);
    const auto discovered_json = Json::parse(discovered.json);
    need(discovered.totals.matched_symbols == 2 && discovered.totals.strict_percent == typed.totals.strict_percent &&
             !raw_json.at("units").at(0).contains("discovered_pdb"),
         "Discovered PDBs did not type both units");
    for (const auto id : {"unit", "other"})
        need(unit(discovered_json, id).at("discovered_pdb").get<std::string>().ends_with("embedded.pdb") &&
                 unit(discovered_json, id).at("type_server_selected") == false &&
                 unit(discovered_json, id).at("selected_pdb_sha256") == unit(document, id).at("selected_pdb_sha256"),
             "Discovered unit rows lost their PDB evidence");
    need(model.digest() == digest && model.mapping_digest() == mapping &&
             model.work_stats().legacy_materializations == 0 && read_binary(fixture.comdat_path) == bytes,
         "Unit type reports changed canonical inputs or flattened the project");
}
} // namespace
int main(int argc, char** argv)
{
    using diffzilla::test::TempDir;
    return diffzilla::test::run(argc, argv, {
        // What inputs retain together grows with the project: a large game's objects alone pass 512 MiB of it.
        {"inputs_limit_grows_with_the_project",
         [] {
             need(d::UnitTypeServerInputs(d::UnitTypeServers{}, true).available(std::size_t{8} << 30) > 0,
                  "A run's inputs were refused for reaching a fixed total");
         }},
        {"selections_and_cache", [] { TempDir root("diffzilla-unit-types"); selections_and_cache(root.path() / "cache"); }},
        {"discovery", [] { TempDir root("diffzilla-unit-types"); discovery(root.path() / "discovery"); }},
        {"refused_discovery_stamps", [] { TempDir root("diffzilla-unit-types"); refused_discovery_stamps(root.path() / "refused"); }},
        {"aggregate", [] { TempDir root("diffzilla-unit-types"); aggregate(root.path() / "reports"); }},
    });
}
