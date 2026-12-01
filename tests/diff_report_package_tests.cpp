#include "../src/diff_report_package.hpp"
#include "../src/diff_report_project.hpp"
#include "../src/diff_project.hpp"
#include "diff_data_view_fixture.hpp"
#include "diff_emission_fixture.hpp"
#include "diff_fixture.hpp"
#include "diff_pdb_fixture.hpp"
#include "diffzilla/edit.hpp"
#include "json.hpp"
#include <chrono>
#include <iostream>
#include "test_case.hpp"
namespace {
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
using ::diffzilla::test::require;
template <class F> void refuses(F action) {
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        action();
    } catch (const ValidationError &) {
        return;
    }
    throw std::runtime_error("Invalid package report was accepted");
}
std::string read_binary_text(const fs::path &file) {
    const auto bytes = read_binary(file);
    return {reinterpret_cast<const char *>(bytes.data()), bytes.size()};
}
void write(const fs::path &file, const auto &bytes) {
    std::ofstream out(file, std::ios::binary);
    out.exceptions(std::ios::badbit | std::ios::failbit);
    out.write(reinterpret_cast<const char *>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    out.close();
}
void linked_input_paths(const fs::path& root)
{
    const auto directory = root / "linked-inputs";
    require(fs::create_directory(directory), "Cannot create linked report fixture");
    testing::DiffFixture fixture(directory);
    const auto image = load_pe(fixture.image_path);
    const auto snapshot = load_project_snapshot(fixture.root);
    const auto packet = directory / "packet";
    export_project(snapshot, image, packet);
    const auto package = d::load_package(packet);
    fs::create_directories(directory / "actual/deep");
    const auto alias = directory / "input-link";
    std::error_code error;
    fs::create_directory_symlink(directory / "actual/deep", alias, error);
    struct RemoveLink {
        fs::path path;
        ~RemoveLink() { std::error_code ignored; fs::remove(path, ignored); }
    } remove_link{alias};
    if (error) {
        std::cout << "SKIP: linked report input unavailable: " << error.message() << '\n';
        return;
    }
    const auto object = read_binary(fixture.object_path);
    fs::create_directories(directory / "actual/objects");
    fs::create_directories(directory / "objects");
    write(directory / "actual/unit.obj", object);
    write(directory / "actual/objects/unit.obj", object);
    auto decoy = object;
    const auto parsed = d::parse_coff(decoy);
    decoy[parsed.sections()[0].raw_offset + 1] = std::byte{2};
    write(directory / "unit.obj", decoy);
    write(directory / "objects/unit.obj", decoy);
    d::ProjectReportOptions options;
    options.rebuilt_root = alias / "..";
    const auto project_report = d::project_report(load_project_read_view(fixture.root), image, options);
    const auto package_report = d::package_report(package, options, &image);
    require(project_report.threshold_ready && project_report.totals.strict_percent == 100 &&
                package_report.threshold_ready && package_report.totals.strict_percent == 100,
            "Project/package report read a lexical decoy through rebuilt_root");
    options.rebuilt_root.reset();
    options.rebuilt_object = alias / "../unit.obj";
    options.unit = "unit";
    require(d::project_report(load_project_read_view(fixture.root), image, options).totals.strict_percent == 100 &&
                d::package_report(package, options, &image).totals.strict_percent == 100,
            "Explicit report object path lost directory-link traversal");
    ProjectEditor editor(snapshot);
    editor.apply("Configure linked rebuilt root", [](Project& project) {
        project.diff_configuration = parse_diff_configuration(
            {{"diff.toml", "schema_version=1\nrebuilt_root='../input-link/..'\n"}});
    });
    const auto model = ProjectReadView::retain(editor.retain_revision());
    const auto configured = d::configured_object_path(model, "unit");
    require(configured && configured->parent_path().filename() == "..",
            "GUI-safe path selection normalized away pending link traversal");
    const auto configured_report = d::project_report(model, image);
    require(configured_report.threshold_ready && configured_report.totals.strict_percent == 100,
            "Configured comparison root disagrees with explicit report/build paths");
    require(model.work_stats().legacy_materializations == 0,
            "Configured path selection flattened the retained project");
    std::cout << "PASS: project/package/configured directory-link parent traversal\n";
}
// One project and one object read the same whichever way the report is reached.
void one_verdict_for_saved_projects_and_packages(const fs::path& root)
{
    const auto directory = root / "verdict";
    require(fs::create_directory(directory), "Cannot create verdict fixture");
    testing::DiffFixture fixture(directory);
    const auto image = load_pe(fixture.image_path);
    const auto complete = [](const auto& report) {
        const auto json = Json::parse(report.json);
        const auto units = json.at("units");
        const auto unit = std::ranges::find_if(units, [](const auto& row) { return row.at("id") == "unit"; });
        return std::pair{unit->at("comparison_complete").template get<bool>(), json.at("comparison_complete").template get<bool>()};
    };
    d::ProjectReportOptions options;
    options.unit = "unit";
    options.rebuilt_object = fixture.object_path;
    // A warning about the mapping says nothing about these bytes: both forms still read as matched.
    auto warned = fixture.project;
    warned.contributions.front().alignment.reset();
    const auto warned_root = directory / "warned", warned_packet = directory / "warned-packet";
    save_project_new(warned, warned_root);
    export_project(load_project_snapshot(warned_root), image, warned_packet);
    const auto warned_package = d::load_package(warned_packet);
    require(!warned_package.diagnostics().empty(), "Fixture lost its package warning");
    const auto warned_project_report = d::project_report(load_project_read_view(warned_root), image, options);
    const auto warned_package_report = d::package_report(warned_package, options, &image);
    require(complete(warned_project_report) == std::pair{true, true}, "A mapping warning failed a saved project's matched bytes");
    require(complete(warned_package_report) == std::pair{true, true}, "A mapping warning failed a package's matched bytes");
    // A refused comparison input fails both.
    const auto packet = directory / "packet";
    export_project(load_project_snapshot(fixture.root), image, packet);
    const auto package = d::load_package(packet);
    auto refused = options;
    refused.type_servers = d::capture_unit_type_servers({{"unit", directory / "missing.pdb"}});
    require(!complete(d::project_report(load_project_read_view(fixture.root), image, refused)).first, "A refused PDB read as matched in a saved project");
    require(!complete(d::package_report(package, refused, &image)).first, "A refused PDB read as matched in a package");
    std::cout << "PASS: one verdict for saved projects and packages\n";
}
// An object that couldn't be read might define anything, so nothing is known about the unit it was listed for.
void an_unread_object_blocks_the_gate(const fs::path& root)
{
    const auto directory = root / "unread";
    require(fs::create_directory(directory), "Cannot create unread-object fixture");
    testing::DiffFixture fixture(directory);
    const auto image = load_pe(fixture.image_path);
    const auto make = [&](std::string_view name, ModuleOrigin origin) {
        auto project = fixture.project;
        project.modules.push_back({"empty", "Empty", "empty.obj", "modules/empty.toml", origin});
        const auto folder = directory / name;
        save_project_new(project, folder);
        return folder;
    };
    const auto objects = directory / "objects";
    fs::create_directory(objects);
    fs::copy_file(fixture.object_path, objects / "unit.obj");
    d::ProjectReportOptions options;
    options.rebuilt_root = objects;
    const auto passes = [&](const fs::path& project) {
        const auto report = d::project_report(load_project_read_view(project), image, options);
        const auto json = Json::parse(report.json);
        require(report.threshold_ready == json.at("threshold_ready").get<bool>(), "Report disagrees with itself about the gate");
        // The gate on its own: the document's completeness has its own reasons to say no.
        return report.threshold_ready;
    };
    const auto plain = make("plain", ModuleOrigin::Object);
    require(!passes(plain), "An empty unit with no object at all passed the gate");
    write(objects / "empty.obj", emit_coff(ExportPlan({}, {}, {})).bytes);
    require(passes(plain), "An empty unit with a readable empty object failed the gate");
    const std::string junk = "not an object";
    write(objects / "empty.obj", junk);
    require(!passes(plain), "An empty unit with a corrupt object passed the gate");
    // The linker's own contributions never come from an object.
    fs::remove(objects / "empty.obj");
    require(passes(make("linker", ModuleOrigin::Linker)), "A linker module was asked for an object");
    // A package says outright that the empty unit has nothing to read, so only the real object counts.
    const auto packet = directory / "packet";
    export_project(load_project_snapshot(plain), image, packet);
    const auto package = d::load_package(packet);
    const auto rebuilt = directory / "package-objects";
    fs::create_directories(rebuilt);
    const auto& exported = *std::ranges::find_if(package.units(), [](const auto& unit) { return unit.id == "unit"; });
    const auto unit_file = rebuilt / exported.object_path;
    fs::create_directories(unit_file.parent_path());
    fs::copy_file(fixture.object_path, unit_file);
    d::ProjectReportOptions package_options;
    package_options.rebuilt_root = rebuilt;
    require(d::package_report(package, package_options, &image).threshold_ready, "A package's empty unit was asked for an object");
    write(unit_file, junk);
    require(!d::package_report(package, package_options, &image).threshold_ready, "A package unit with a corrupt object passed the gate");
    std::cout << "PASS: an unread object blocks the gate\n";
}
// A cache only saves time: a damaged entry costs the time back and changes nothing.
void a_damaged_unit_cache_entry_is_a_miss(const fs::path& root)
{
    const auto directory = root / "damaged-cache";
    require(fs::create_directory(directory), "Cannot create cache fixture");
    testing::DiffFixture fixture(directory);
    const auto image = load_pe(fixture.image_path);
    const auto model = load_project_read_view(fixture.root);
    const auto objects = directory / "objects", cache = directory / "cache";
    fs::create_directory(objects);
    fs::copy_file(fixture.object_path, objects / "unit.obj");
    d::ProjectReportOptions options;
    options.rebuilt_root = objects;
    options.unit_cache = cache;
    options.unit_cache_tool = "test";
    const auto first = d::project_report(model, image, options);
    const auto again = d::project_report(model, image, options);
    require(again.reused_units == 1, "The unit cache wasn't used");
    for (const auto* field : {"entries", "weak", "masks", "input_bytes", "ready", "padding", "row"}) {
        for (const auto& entry : fs::directory_iterator(cache)) {
            auto value = Json::parse(read_binary_text(entry.path()));
            value.erase(field);
            write(entry.path(), value.dump());
        }
        const auto repaired = d::project_report(model, image, options);
        require(repaired.reused_units == 0, "A damaged cache entry was replayed");
        require(repaired.threshold_ready == first.threshold_ready && repaired.totals.strict_percent == first.totals.strict_percent
                    && repaired.totals.symbols == first.totals.symbols, "A damaged cache entry changed the report");
    }
    std::cout << "PASS: a damaged unit cache entry is a miss\n";
}
void typed_allocations(const fs::path& root)
{
    const auto directory = root / "typed";
    require(fs::create_directory(directory), "Cannot create typed report fixture");
    testing::PdbDiffFixture fixture(directory);
    const auto image = load_pe(fixture.image_path);
    const auto package = d::load_package(fixture.package_path);
    const auto before = read_binary(fixture.local_comdat_path);
    d::ProjectReportOptions options;
    options.unit = "unit";
    options.rebuilt_object = fixture.local_comdat_path;
    const auto report = d::package_report(package, options, &image);
    const auto json = Json::parse(report.json);
    require(json["capabilities"]["data_record_scopes"] == true && json["settings"]["data_record_scope_version"] == 2 &&
                json["project"]["toolchain"].is_null() && json["symbols"].size() == 2,
            "Package report omitted independent rebuilt type scopes");
    const auto& context = json["symbols"][0];
    const auto& logical = json["symbols"][1];
    require(logical["target_bytes"] == 12 && logical["base_bytes"] == 12 && logical["strict_percent"] == 100 &&
                logical["data_record_scope"]["base"]["state"] == "codeview-object" &&
                logical["data_record_scope"]["base"]["profile"].is_null() &&
                logical["data_record_scope"]["allocation_comparison"]["strict_percent"] == 37.5 &&
                context["count_symbol"] == false && context["unclassified"] == true && context["target_bytes"] == 0 &&
                context["base_bytes"] == 20 &&
                context["base_only_coordinates"]["ranges"] == Json::array({{{"offset", 12}, {"size", 20}}}) &&
                report.totals.data.target_bytes == 12 && report.totals.data.base_only_bytes == 20 &&
                report.totals.denominator == 32 && report.totals.symbols == 1 && report.totals.strict_percent == 37.5 &&
                !report.threshold_ready,
            "Logical package score hid trailing allocation coverage");
    options.row_limit = 100;
    const auto rendered = Json::parse(d::package_report(package, options, &image).json);
    require(rendered["summary"] == json["summary"] && !rendered["symbols"][0]["rows"].empty(),
            "Rendered package context changed aggregate coverage");
    DiffMask mask;
    mask.id = "tail";
    mask.image_sha256 = image.sha256();
    mask.unit = "unit";
    mask.symbol = "record";
    mask.offset = 12;
    mask.size = 20;
    mask.side = DiffMaskSide::Base;
    mask.note = "Reviewed rebuilt allocation context";
    const auto masks = with_diff_mask({}, mask);
    const auto masked = d::package_report(package, options, &image, nullptr, &masks);
    const auto masked_json = Json::parse(masked.json);
    require(masked.effective_totals && masked.effective_totals->denominator == 12 &&
                masked.effective_totals->strict_percent == 100 && !masked.threshold_ready &&
                masked_json["symbols"][0]["masked_measures"]["base_masked_bytes"] == 20 &&
                masked_json["symbols"][1]["data_record_scope"]["record_comparison"]["strict_percent"] == 100,
            "Package mask was lost or shifted from allocation context into the logical object");
    require(report.text.find("\n37.50% strict, selected unit; ") != std::string::npos &&
                masked.text.find("\nEffective: 100.00% strict, selected unit; ") != std::string::npos &&
                report.text.find("project units") == std::string::npos,
            "Package text report did not say which units its figures count");
    // An unresolved type server keeps its allocation; nonzero COFF values are
    // physical offsets, never image addresses or projection-relative offsets.
    auto shifted = read_binary(fixture.comdat_path);
    std::uint32_t table = 0;
    for (unsigned n = 0; n < 4; ++n)
        table |= std::to_integer<std::uint32_t>(shifted.at(8 + n)) << (8 * n);
    shifted.at(table + 8) = std::byte{4};
    const auto shifted_path = directory / "shifted.obj";
    write(shifted_path, shifted);
    options.rebuilt_object = shifted_path;
    const auto offset_report = Json::parse(d::package_report(package, options, &image).json);
    require(offset_report["symbols"].size() == 1 && offset_report["symbols"][0]["base_bytes"] == 28 &&
                offset_report["symbols"][0]["base_only_coordinates"]["ranges"] ==
                    Json::array({{{"offset", 16}, {"size", 16}}}),
            "Package rebuilt-only coverage lost its actual COFF symbol offset");
    mask.size = 16;
    const auto offset_masks = with_diff_mask({}, mask);
    const auto offset_masked = d::package_report(package, options, &image, nullptr, &offset_masks);
    require(offset_masked.effective_totals && offset_masked.effective_totals->denominator == 12 &&
                offset_masked.effective_totals->strict_percent == 100,
            "Nonzero COFF mask offset lost projection rebasing");
    require(read_binary(fixture.local_comdat_path) == before, "Package report changed its rebuilt object");
}
void tests(const fs::path &root) {
    const auto simple = root / "simple";
    require(fs::create_directory(simple), "Cannot create simple report fixture");
    testing::DiffFixture fixture(simple);
    const auto image = load_pe(fixture.image_path);
    const auto packet = simple / "packet";
    export_project(load_project_snapshot(fixture.root), image, packet);
    const auto package = d::load_package(packet);
    d::ProjectReportOptions options;
    options.rebuilt_root = packet;
    for (const bool enabled : {false, true}) {
        auto unsupported=options;unsupported.masks=enabled;
        refuses([&] { (void)d::package_report(package,unsupported); });
    }
    auto report = d::package_report(package, options);
    auto json = Json::parse(report.json);
    require(json["settings"]["weak_reference_rules"]["version"] == d::weak_reference_rule_version
        && json["settings"]["weak_reference_rules"]["resolver_contracts"] == true
        && json["settings"]["weak_reference_rules"]["link_resolution"] == false
        && json["settings"]["weak_reference_rules"]["native_projections"] == false,
        "Report omitted the effective weak-reference policy");
    require(report.threshold_ready && report.totals.fully_matched && report.totals.code.target_bytes == 6 &&
                report.totals.code.matched_bytes == 6 && report.totals.symbols == 1 &&
                report.totals.strict_percent == 100,
            "Exact package report lost source coverage");
    require(json["source"] == "package" && json["project"]["project_digest"].is_null() &&
                json["project"]["toolchain"].is_null() &&
                json["package"]["export_id"] == package.identity().export_id && json["image"]["size"].is_null() &&
                json["image"]["identity_verified"] == false && json["symbols"][0]["file_offset"].is_null() &&
                !json["symbols"][0]["target_bytes_verified"].get<bool>(),
            "Package report invented unavailable project/image evidence");
    const auto &entry = package.select("unit", "entry");
    const auto info = package.symbol_info(entry);
    require(info.owner == "entry" && !info.section.empty() && info.source_module == "unit" && info.required &&
                !info.view_only,
            "Package declaration metadata is incomplete");
    auto fake = entry;
    refuses([&] { (void)package.symbol_info(fake); });
    const auto verified = d::package_report(package, options, &image);
    const auto verified_json = Json::parse(verified.json);
    require(verified_json["summary"] == json["summary"] && verified_json["image"]["identity_verified"] == true &&
                verified_json["symbols"][0]["file_offset"] == 512 &&
                verified_json["symbols"][0]["target_bytes_verified"] == true,
            "Optional image verification changed measures or omitted backing");
    auto limited = options;
    limited.instruction_limit = 1;
    const auto partial = d::package_report(package, limited);
    require(!partial.threshold_ready && partial.totals.code.target_bytes == 6 && !partial.totals.analysis_complete &&
                partial.totals.strict_percent == 0,
            "Work-limited package credited only its processed prefix");
    auto rows = options;
    rows.row_limit = 1;
    const auto with_rows = Json::parse(d::package_report(package, rows).json);
    require(with_rows["summary"] == json["summary"] && with_rows["symbols"][0]["rows"].size() == 1,
            "Package row retention changed statistics");
    auto explicit_object = options;
    explicit_object.rebuilt_root.reset();
    explicit_object.rebuilt_object = fixture.object_path;
    explicit_object.unit = "unit";
    report = d::package_report(package, explicit_object);
    require(report.threshold_ready && report.totals.strict_percent == 100,
            "Exact name pairing failed for another captured object");
    auto bytes = read_binary(fixture.object_path);
    const auto parsed = d::parse_coff(bytes);
    bytes[parsed.sections()[0].raw_offset + 1] = std::byte{2};
    write(fixture.object_path, bytes);
    report = d::package_report(package, explicit_object);
    require(report.threshold_ready && *report.totals.strict_percent < 100 && report.totals.code.matched_bytes == 0,
            "Changed rebuilt code counted as exact");
    explicit_object.rebuilt_object = simple / "missing.obj";
    report = d::package_report(package, explicit_object);
    require(!report.threshold_ready && report.totals.code.target_bytes == 6 && !report.totals.analysis_complete,
            "Missing object erased package target coverage");
    auto invalid = options;
    invalid.unit = "unknown";
    refuses([&] { (void)d::package_report(package, invalid); });
    refuses([&] { (void)d::package_report(package); });
    invalid = options;
    invalid.rebuilt_object = fixture.object_path;
    refuses([&] { (void)d::package_report(package, invalid); });
    const auto data_root = root / "views";
    require(fs::create_directory(data_root), "Cannot create data fixtures");
    for (const bool bss : {false, true}) {
        const auto view_image = testing::diff_data_view_image(bss);
        const auto project = testing::diff_data_view_project(view_image, bss);
        const auto project_root = data_root / (bss ? "bss-project" : "project");
        const auto view_packet = data_root / (bss ? "bss-packet" : "packet");
        save_project_new(project, project_root);
        export_project(load_project_snapshot(project_root), view_image, view_packet);
        const auto views = d::load_package(view_packet);
        d::ProjectReportOptions view_options;
        view_options.rebuilt_root = view_packet;
        const auto data = d::package_report(views, view_options, &view_image);
        require(data.totals.data.target_bytes == 20 && data.totals.dispositions[3] == 5,
                "Package data views inflated physical coverage");
        if (bss) {
            const auto document = Json::parse(data.json);
            for (const auto &record : document.at("symbols"))
                if (record.value("symbol_id", std::string{}) == "owner")
                    require(record["target_geometry_verified"] == true && record["target_bytes_verified"].is_null(),
                            "BSS geometry was presented as initialized-byte equality");
        }
        const auto &view = views.select("owner-module", "view");
        const auto metadata = views.symbol_info(view);
        require(metadata.view_only && metadata.owner == "owner", "Declared data view lost its stored owner");
    }
    auto code_data = fixture.project;
    code_data.symbols.front().kind = SymbolKind::Data;
    const auto code_root = simple / "data-project", code_packet = simple / "data-packet";
    save_project_new(code_data, code_root);
    export_project(load_project_snapshot(code_root), image, code_packet);
    const auto data_package = d::load_package(code_packet);
    d::ProjectReportOptions data_options;
    data_options.rebuilt_root = code_packet;
    const auto data = d::package_report(data_package, data_options, &image);
    require(data.totals.code.target_bytes == 0 && data.totals.data.target_bytes == 6 &&
                data.totals.data.matched_bytes == 6 && data.threshold_ready,
            "Package-declared executable-storage data was decoded as code");
    const auto emissions = root / "emissions";
    require(fs::create_directory(emissions), "Cannot create emission fixtures");
    testing::DiffEmissionFixture emitted(emissions);
    const auto emission_image = load_pe(emitted.physical.image_path);
    auto optional = load_project_snapshot(emitted.root).project();
    for (auto &emission : optional.fold_emissions)
        if (emission.unit_id == "unit-b")
            emission.required = false;
    const auto proof = preview_fold_verification(optional, emission_image, "group");
    require(proof.valid, "Optional fixture failed source verification");
    verify_fold(optional, emission_image, "group", proof.dependency_digest);
    const auto optional_root = emissions / "optional-project", optional_packet = emissions / "optional-packet";
    save_project_new(optional, optional_root);
    export_project(load_project_snapshot(optional_root), emission_image, optional_packet);
    const auto optional_package = d::load_package(optional_packet);
    d::ProjectReportOptions optional_options;
    optional_options.rebuilt_root = optional_packet;
    const auto optional_report = d::package_report(optional_package, optional_options, &emission_image);
    require(optional_report.threshold_ready && optional_report.totals.code.target_bytes == 6 &&
                optional_report.totals.dispositions[4] == 2 && optional_report.totals.symbols == 1,
            "Optional-only package unit prevented required coverage from passing");
    const auto required_root = emissions / "required-only";
    require(fs::create_directories(required_root / "objects"), "Cannot create required-only objects");
    fs::copy_file(optional_packet / "objects/unit.obj", required_root / "objects/unit.obj");
    auto required_only = optional_options;
    required_only.rebuilt_root = required_root;
    const auto excluded_missing = d::package_report(optional_package, required_only, &emission_image);
    require(excluded_missing.threshold_ready && excluded_missing.totals.dispositions[4] == 2,
            "Missing optional-only object blocked required package scopes");
    required_only.rebuilt_root = required_root / "objects";
    const auto required_model = load_project_read_view(optional_root);
    require(d::project_report(required_model, emission_image, required_only).threshold_ready,
            "Missing optional-only object blocked required saved scopes");
    optional_options.rebuilt_root = optional_packet / "objects";
    const auto optional_model = load_project_read_view(optional_root);
    const auto saved = d::project_report(optional_model, emission_image, optional_options);
    require(saved.threshold_ready && saved.totals.code.target_bytes == 6 && saved.totals.dispositions[4] == 2,
            "Optional-only saved unit prevented required coverage from passing");
    auto callback_package = d::load_package(packet);
    NativeTaskControl control;
    control.progress = [&](const NativeTaskProgress &) { callback_package = optional_package; };
    const auto retained = d::package_report(callback_package, options, nullptr, &control);
    const auto retained_json = Json::parse(retained.json);
    require(retained_json["package"]["export_id"] == package.identity().export_id &&
                callback_package.identity().export_id != package.identity().export_id,
            "Progress callback changed the retained package report");
    const auto routed = root / "routed";
    require(fs::create_directory(routed), "Cannot create routing fixtures");
    testing::DiffRoutingFixture routing(routed);
    const auto routed_package = d::load_package(routing.package);
    d::ProjectReportOptions routed_options;
    routed_options.rebuilt_root = routing.package;
    const auto route = d::package_report(routed_package, routed_options);
    require(route.totals.code.target_bytes == 30 && route.totals.code.matched_bytes == 30 &&
                route.totals.data.target_bytes == 8 && route.totals.symbols == 10,
            "Package folded copies inflated coverage");
    auto blocked = fixture.project;
    ProjectReference unknown{"unknown", "code", Rva{0x1001}, RelocationKind::Dir32, {}, 0, Rva{0x2000}};
    unknown.state = diffzilla::ReferenceState::Unresolved;
    blocked.references.push_back(unknown);
    const auto blocked_root = simple / "blocked-project", blocked_packet = simple / "blocked-packet";
    save_project_new(blocked, blocked_root);
    const auto blocked_export = export_project(load_project_snapshot(blocked_root), image, blocked_packet);
    require(blocked_export.blocked == 1, "Blocked fixture unexpectedly exported");
    const auto blocked_package = d::load_package(blocked_packet);
    d::ProjectReportOptions blocked_options;
    blocked_options.rebuilt_root = blocked_packet;
    const auto unavailable = d::package_report(blocked_package, blocked_options);
    require(!unavailable.threshold_ready && !unavailable.totals.analysis_complete && unavailable.totals.symbols == 0,
            "Blocked package unit was counted as complete empty input");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"tests", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); tests(root); }},
        {"linked_input_paths", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); linked_input_paths(root); }},
        {"typed_allocations", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); typed_allocations(root); }},
        {"one_verdict_for_saved_projects_and_packages", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); one_verdict_for_saved_projects_and_packages(root); }},
        {"an_unread_object_blocks_the_gate", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); an_unread_object_blocks_the_gate(root); }},
        {"a_damaged_unit_cache_entry_is_a_miss", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); a_damaged_unit_cache_entry_is_a_miss(root); }},
    });
}
