#include "../src/diff_image_mode.hpp"
#include "../src/diff_image_comparison_observer.hpp"
#include "../src/diff_image_comparison_pool.hpp"
#include "../src/diff_image_store.hpp"
#include "diff_pdb_fixture.hpp"
#include "diff_fixture.hpp"
#include "diff_record_fixture.hpp"
#include "diff_data_view_fixture.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/project_read.hpp"
#include "json.hpp"
#include <chrono>
#include <iostream>
#include "test_case.hpp"
namespace
{
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
void need(bool value, const char* message, const Json* details = nullptr)
{
    ::diffzilla::test::need(true, "Local check helper reached");
    if (!value) {
        if (details)
            std::cerr << details->dump(2) << '\n';
        throw std::runtime_error(message);
    }
}
const Json& row(const Json& report, std::string_view name)
{
    for (const auto& item : report.at("symbols"))
        if (item.at("name").get_ref<const std::string&>() == name)
            return item;
    throw std::runtime_error("Missing image comparison row");
}
std::string state_at(const Json& report, std::uint32_t rva, const char* overview = "overview")
{
    for (const auto& part : report.at(overview))
        if (part.at("rva").get<std::uint32_t>() <= rva &&
            std::uint64_t(part.at("rva").get<std::uint32_t>()) + part.at("size").get<std::uint32_t>() > rva)
            return part.at("state").get<std::string>();
    throw std::runtime_error("Missing overview coordinate");
}
void manual_pairing(const fs::path& directory)
{
    fs::create_directories(directory);
    testing::DiffFixture fixture(directory);
    const auto image = load_pe(fixture.image_path);
    auto project = fixture.project;
    auto reviewed = project.symbols.front();
    reviewed.id = "reviewed";
    reviewed.name = "ReviewedEntry";
    project.symbols.push_back(reviewed);
    project.diff_configuration = with_diff_pair({}, "unit", "reviewed", "Entry");
    d::ImageModeOptions options;
    options.rebuilt_object = fixture.object_path;
    options.input_unit = "unit";
    const auto measure = [&](const Project& value, const char* name, const d::ImageModeOptions& settings) {
        const auto root = directory / name;
        save_project_new(value, root);
        const auto model = load_project_read_view(root);
        const auto result = Json::parse(d::image_mode_report(model, image, settings).json);
        need(model.work_stats().legacy_materializations == 0, "Pairing flattened the retained mapping");
        return result;
    };
    const auto selected = measure(project, "selected", options);
    need(row(selected, "Entry").value("referenced_in_objects", true) == false, "Unreferenced definition was not reported");
    need(row(selected, "Entry").at("name_sha256") == sha256("Entry"), "Image row lost exact linkage-name bytes");
    need(row(selected, "Entry").at("symbol_id") == "reviewed" && row(selected, "Entry").at("pairing_rule") == "saved",
         "Image exact-name pairing overrode a reviewed unit-scoped pair", &selected);
    need(selected.at("settings").at("pairing_policy_version") == d::image_pairing_policy_version,
         "Image pairing policy was omitted from comparison identity");
    for (const auto& group : selected.at("not_built"))
        for (const auto& symbol : group.at("symbols"))
            need(symbol.at("id") != "reviewed", "Manual-paired target was also reported as not built");
    auto stale = project;
    stale.diff_configuration = with_diff_pair({}, "unit", "deleted-target", "Entry");
    const auto missing = measure(stale, "stale", options);
    need(row(missing, "Entry").at("symbol_id").is_null() && row(missing, "Entry").at("pairing_rule") == "saved" &&
             !row(missing, "Entry").at("diagnostics").empty(),
         "Stale image pair silently rebound to a same-named target", &missing);
    project.symbols.erase(project.symbols.begin());
    options.input_unit.reset();
    const auto unbound = measure(project, "unbound", options);
    need(row(unbound, "Entry").at("state") == "unpaired" && row(unbound, "Entry").at("symbol_id").is_null() &&
             unbound.at("inputs").at(0).at("unit_id").is_null(),
         "Unbound image input borrowed a different unit's manual pair", &unbound);
    const auto objects = directory / "objects";
    fs::create_directories(objects);
    fs::copy_file(fixture.object_path, objects / "unit.obj");
    auto ambiguous = project;
    ambiguous.schema_version = 2;
    ambiguous.comparison_units = {{"first", "unit", "First", "first.obj", {}, {}, {}},
                                  {"second", "unit", "Second", "second.obj", {}, {}, {}}};
    // Mapping output names remain distinct; diff paths may alias a physical input.
    ambiguous.diff_configuration = with_diff_pair(
        parse_diff_configuration(
            {{"diff.toml",
              "schema_version=1\n[units.first]\nobject_path='unit.obj'\n[units.second]\nobject_path='unit.obj'\n"}}),
        "first", "reviewed", "Entry");
    options.rebuilt_object.reset();
    options.rebuilt_root = objects;
    const auto unknown = measure(ambiguous, "ambiguous", options);
    need(unknown.at("inputs").at(0).at("unit_context_ambiguous") == true &&
             row(unknown, "Entry").at("state") == "unpaired" && row(unknown, "Entry").at("symbol_id").is_null(),
         "Ambiguous image input borrowed a candidate unit's manual pair", &unknown);
    Section code{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{image.read(Rva{0x1000}, 6)}};
    const auto local = emit_coff(ExportPlan(
        {code}, {{"entry", "Entry", SymbolBinding::Local, SymbolKind::Function, DefinedSymbol{"code", 0}, 6}}, {}));
    const auto local_path = directory / "local.obj";
    testing::PdbDiffFixture::write(local_path, local.bytes);
    auto foreign = project;
    foreign.modules.push_back({"foreign", "Foreign", "foreign.obj", "modules/foreign.toml"});
    auto owner = foreign.contributions.front();
    owner.id = "foreign-code";
    owner.module_id = "foreign";
    owner.rva = Rva{0x1020};
    foreign.contributions.push_back(owner);
    foreign.symbols.front().contribution_id = owner.id;
    foreign.symbols.front().rva = owner.rva;
    options.rebuilt_root.reset();
    options.rebuilt_object = local_path;
    options.input_unit = "unit";
    const auto moved = measure(foreign, "foreign", options);
    need(row(moved, "Entry").at("symbol_id") == "reviewed" && row(moved, "Entry").at("pairing_rule") == "saved" &&
             row(moved, "Entry").at("ownership").at("finding") == "defined-elsewhere",
         "Image static-owner heuristic erased an explicit reviewed pair", &moved);
    // A paired raw spelling cannot remove a different stable ID from Locate.
    auto original_bytes = read_binary(fixture.image_path);
    const auto body = image.read(Rva{0x1000}, 6);
    std::copy(body.begin(), body.end(), original_bytes.begin() + 0x220);
    const auto duplicate_image = parse_pe(original_bytes);
    auto same_names = fixture.project;
    same_names.image.sha256 = duplicate_image.sha256();
    same_names.symbols.front().name = "Shared";
    same_names.modules.push_back({"other", "Other", "other.obj", "modules/other.toml"});
    auto other_owner = same_names.contributions.front();
    other_owner.id = "other-code";
    other_owner.module_id = "other";
    other_owner.rva = Rva{0x1020};
    same_names.contributions.push_back(other_owner);
    auto other_symbol = same_names.symbols.front();
    other_symbol.id = "other-shared";
    other_symbol.contribution_id = other_owner.id;
    other_symbol.rva = other_owner.rva;
    same_names.symbols.push_back(other_symbol);
    auto code_bytes = body;
    code_bytes.insert(code_bytes.end(), body.begin(), body.end());
    Section two_code{"two", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{code_bytes}};
    const auto two = emit_coff(
        ExportPlan({two_code},
                   {{"shared", "Shared", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"two", 0}, 6},
                    {"needle", "Needle", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"two", 6}, 6}},
                   {}));
    const auto two_path = directory / "two.obj";
    testing::PdbDiffFixture::write(two_path, two.bytes);
    const auto same_root = directory / "same-names";
    save_project_new(same_names, same_root);
    options.rebuilt_object = two_path;
    options.locate = true;
    const auto located =
        Json::parse(d::image_mode_report(load_project_read_view(same_root), duplicate_image, options).json);
    need(row(located, "Shared").at("symbol_id") == "entry", "Own-module exact pairing lost its stable ID", &located);
    bool kept_duplicate = false;
    for (const auto& candidate : row(located, "Needle").at("locate"))
        kept_duplicate |= candidate.value("symbol_id", "") == "other-shared";
    need(kept_duplicate, "Pairing one raw name removed another same-named stable ID from Locate", &located);
    for (auto& symbol : same_names.symbols)
        symbol.binding = SymbolBinding::Local;
    const auto static_root = directory / "static-names";
    save_project_new(same_names, static_root);
    const auto supplied_local = emit_coff(
        ExportPlan({two_code},
                   {{"shared", "Shared", SymbolBinding::Local, SymbolKind::Function, DefinedSymbol{"two", 0}, 6}}, {}));
    const auto different_local = emit_coff(ExportPlan(
        {two_code},
        {{"different", "Different", SymbolBinding::Local, SymbolKind::Function, DefinedSymbol{"two", 0}, 6}}, {}));
    testing::PdbDiffFixture::write(objects / "unit.obj", supplied_local.bytes);
    testing::PdbDiffFixture::write(objects / "other.obj", different_local.bytes);
    options.input_unit.reset();
    options.rebuilt_object.reset();
    options.rebuilt_root = objects;
    options.locate = false;
    const auto not_built =
        Json::parse(d::image_mode_report(load_project_read_view(static_root), duplicate_image, options).json);
    bool missing_other = false;
    for (const auto& group : not_built.at("not_built"))
        for (const auto& symbol : group.at("symbols"))
            missing_other |= symbol.at("id") == "other-shared";
    need(missing_other, "A same-named static in another input hid a missing local definition", &not_built);
    same_names.symbols.back().binding = SymbolBinding::External;
    const auto external_root = directory / "external-name";
    save_project_new(same_names, external_root);
    const auto external_missing =
        Json::parse(d::image_mode_report(load_project_read_view(external_root), duplicate_image, options).json);
    bool missing_external = false;
    for (const auto& group : external_missing.at("not_built"))
        for (const auto& symbol : group.at("symbols"))
            missing_external |= symbol.at("id") == "other-shared";
    need(missing_external, "A private static supplied an absent externally visible definition", &external_missing);
}
void views_are_not_missing(const fs::path& directory)
{
    fs::create_directories(directory);
    const auto image = testing::diff_data_view_image();
    save_project_new(testing::diff_data_view_project(image), directory / "project");
    const auto object = emit_coff(ExportPlan(
        {{"data", ".rdata", Rva{0x2100}, 1, SectionKind::ReadOnlyData, InitializedData{image.read(Rva{0x2100}, 16)}}},
        {{"owner", "_owner", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"data", 0}}}, {}));
    testing::PdbDiffFixture::write(directory / "owner.obj", object.bytes);
    d::ImageModeOptions options;
    options.rebuilt_object = directory / "owner.obj";
    options.input_unit = "owner-module";
    options.locate = false;
    const auto report = Json::parse(d::image_mode_report(load_project_read_view(directory / "project"), image, options).json);
    std::set<std::string> missing;
    for (const auto& group : report.at("not_built"))
        for (const auto& symbol : group.at("symbols"))
            missing.insert(symbol.at("id").get<std::string>());
    // Part of the owner, which the object does define. A symbol outside it really is missing.
    for (const auto* view : {"view", "unknown", "same", "partial", "head"})
        need(!missing.contains(view), "A reviewed data view was listed as missing from the objects", &report);
    need(missing.contains("ordinary"), "A symbol outside the reviewed layout stopped being reported", &report);
}
void typed(const fs::path& directory)
{
    fs::create_directories(directory);
    testing::PdbDiffFixture fixture(directory);
    const auto image = load_pe(fixture.image_path);
    const auto model = load_project_read_view(fixture.root);
    const auto before = read_binary(fixture.local_comdat_path);
    d::ImageModeOptions options;
    options.rebuilt_object = fixture.local_comdat_path;
    const auto measured = d::image_mode_report(model, image, options);
    const auto report = Json::parse(measured.json);
    need(report.at("settings").at("preferences_source") == "project" &&
             report.at("pairing") == "native-project-pairing" &&
             report.at("capabilities").at("normalized_pairing") == true,
         "Image report advertised stale pairing or preferences capabilities");
    options.preferences = model.diff_configuration().preferences();
    options.preferences->padding = "objdiff";
    options.preferences->name = false;
    const auto overridden = Json::parse(d::image_mode_report(model, image, options).json);
    need(overridden.at("settings").at("preferences_source") == "override" &&
             overridden.at("settings").at("padding") == "objdiff" &&
             overridden.at("settings").at("criteria").at("name") == false &&
             model.diff_configuration().preferences().name &&
             overridden.at("settings_sha256") != report.at("settings_sha256"),
         "Image preferences override mutated the mapping or lost its effective settings");
    options.preferences->padding = "invalid";
    bool refused_preferences = false;
    try {
        (void)d::image_mode_report(model, image, options);
    } catch (const ValidationError&) {
        refused_preferences = true;
    }
    need(refused_preferences, "Image preferences override accepted an invalid policy");
    options.preferences.reset();
    const auto& data = row(report, "_record");
    need(report.at("schema_version") == d::image_mode_report_version && report.at("data_record_scope_version") == 2 &&
             report.at("capabilities").at("data_record_scopes") == true && data.at("target_bytes") == 12 &&
             data.at("base_bytes") == 12 && data.at("strict_percent") == 100 &&
             data.at("state") == "matched" && data.at("extent_confirmed").get<bool>() &&
             data.at("extent_settled_by") == "sizes-and-bytes" &&
             data.at("allocation_target_bytes") == 12 && data.at("allocation_base_bytes") == 32 &&
             data.at("allocation_strict_percent") == 37.5 && data.at("allocation_state") == "differing" &&
             data.at("data_record_scope").at("base").at("unclassified_trailing_bytes") == 20 &&
             report.at("summary").at("matched") == 1 && report.at("summary").at("extent_unconfirmed") == 0 &&
             state_at(report, 0x3080) == "matched",
         "Image mode hid allocation bytes, or did not confirm an original end that the record's size and bytes agree with");
    const auto& summary = report.at("summary");
    need(summary.at("below_full").is_number_unsigned() && summary.at("no_pair_comdats").is_number_unsigned() &&
             summary.at("data").at("target_bytes").get<std::uint64_t>() >= 12 &&
             summary.at("data").at("strict_percent").is_number(),
         "Image summary lacks the headline counts the window shows", &summary);
    // The settled overview says what the row says.
    need(state_at(report, 0x3080, "settled_overview") == "matched" &&
             state_at(report, 0x3080, "settled_effective_overview") == "matching",
         "Settled overview disagrees with a matched row", &report);
    for (const char* name : {"overview", "effective_overview"}) {
        std::uint64_t raw = 0, settled = 0;
        for (const auto& part : report.at(name)) raw += part.at("size").get<std::uint64_t>();
        for (const auto& part : report.at(std::string("settled_") + name)) {
            settled += part.at("size").get<std::uint64_t>();
            const auto& state = part.at("state").get_ref<const std::string&>();
            need(!part.contains("fill") ||
                     ((state == "mapped" || state == "unmapped") && part.at("size").get<std::uint64_t>() <= 16),
                 "Settled overview marked something other than a short uncompared stretch as fill");
        }
        need(raw == settled, "Settled overview covers different bytes than the overview");
    }
    need(measured.text.find("unclassified tails 0 / 20 B") != std::string::npos,
         "Image text omitted allocation context");
    auto project = load_project_snapshot(fixture.root).project();
    project.symbols[0].size = 12;
    const auto known_root = directory / "known";
    save_project_new(project, known_root);
    const auto known = load_project_read_view(known_root);
    const auto exact = Json::parse(d::image_mode_report(known, image, options).json);
    need(row(exact, "_record").at("state") == "matched" && state_at(exact, 0x3080) == "matched" &&
             row(exact, "_record").at("allocation_strict_percent") == 37.5,
         "Independent original extent could not match while retaining rebuilt context");
    auto readonly = before;
    readonly.at(20 + 36 + 3) &= std::byte{0x7f}; // COFF data section: clear IMAGE_SCN_MEM_WRITE.
    const auto readonly_path = directory / "readonly.obj";
    testing::PdbDiffFixture::write(readonly_path, readonly);
    options.rebuilt_object = readonly_path;
    const auto placed = Json::parse(d::image_mode_report(known, image, options).json);
    need(row(placed, "_record").at("strict_percent") == 100 && row(placed, "_record").at("state") == "placement-only" &&
             placed.at("summary").at("placement_only") == 1 && state_at(placed, 0x3080) == "differing",
         "Equal bytes with different storage received matched image coverage");
    options.rebuilt_object = fixture.local_comdat_path;
    project.symbols[0].size.reset();
    project.contributions[0].size = 32;
    const auto wide_root = directory / "wide";
    save_project_new(project, wide_root);
    const auto wide_model = load_project_read_view(wide_root);
    const auto wide = Json::parse(d::image_mode_report(wide_model, image, options).json);
    need(row(wide, "_record").at("target_bytes") == 32 && row(wide, "_record").at("base_bytes") == 12 &&
             row(wide, "_record").at("state") == "differing" &&
             row(wide, "_record").at("data_record_scope").at("target").at("allocation_bytes") == 32 &&
             state_at(wide, 0x309f) == "differing",
         "Rebuilt declaration shortened uncertain original bytes");
    auto mutable_model = model;
    auto mutable_image = image;
    auto changed_bytes = read_binary(fixture.image_path);
    changed_bytes.at(image.file_offset(Rva{0x3080}, 1).value()) ^= std::byte{1};
    const auto changed_image = parse_pe(changed_bytes);
    NativeTaskControl mutation;
    mutation.progress = [&](const auto&) {
        mutable_model = wide_model;
        mutable_image = changed_image;
    };
    const auto retained = Json::parse(d::image_mode_report(mutable_model, mutable_image, options, &mutation).json);
    need(row(retained, "_record").at("target_bytes") == 12 &&
             retained.at("project").at("mapping_digest") == model.mapping_digest() &&
             retained.at("image").at("sha256") == image.sha256(),
         "Progress callback replaced the captured image-mode revision");
    need(read_binary(fixture.local_comdat_path) == before && model.work_stats().legacy_materializations == 0,
         "Image scope comparison changed input or flattened mapping");
}
void unit_type_servers(const fs::path& directory)
{
    fs::create_directories(directory);
    testing::PdbDiffFixture fixture(directory);
    const auto inputs = directory / "inputs";
    fs::create_directories(inputs / "objects");
    fs::create_directories(inputs / "types");
    fs::copy_file(fixture.comdat_path, inputs / "objects/unit.obj");
    fs::copy_file(fixture.pdb_path, inputs / "types/shared.pdb");
    auto project = load_project_snapshot(fixture.root).project();
    project.diff_configuration = parse_diff_configuration(
        {{"diff.toml", "schema_version=1\nrebuilt_root='../inputs'\n[units.unit]\nobject_path='objects/"
                       "unit.obj'\ntype_pdb_path='types/shared.pdb'\n"}});
    const auto configured = directory / "configured";
    save_project_new(project, configured);
    const auto model = load_project_read_view(configured);
    const auto image = load_pe(fixture.image_path);
    const auto raw = d::load_coff(fixture.comdat_path);
    d::ImageModeOptions options;
    options.rebuilt_root = inputs;
    const auto enriched = Json::parse(d::image_mode_report(model, image, options).json);
    const auto& selected = enriched.at("inputs").at(0);
    need(selected.at("unit_id") == "unit" && selected.at("type_server_selected") == true &&
             selected.at("sha256") == raw.sha256() &&
             selected.at("comparison_input_identity") != selected.at("sha256") &&
             selected.at("base_type_evidence").at("source") == "resolved-type-server" &&
             enriched.at("unapplied_type_units").empty() && row(enriched, "_record").at("base_bytes") == 12 &&
             row(enriched, "_record").at("strict_percent") == 100 &&
             row(enriched, "_record").at("allocation_base_bytes") == 32 &&
             row(enriched, "_record").at("allocation_strict_percent") == 37.5,
         "Image root did not bind the configured unit/PDB without losing allocation bytes", &enriched);
    options.type_servers = d::UnitTypeServers{};
    const auto cleared = Json::parse(d::image_mode_report(model, image, options).json);
    need(cleared.at("inputs").at(0).at("type_server_selected") == false &&
             cleared.at("inputs").at(0).at("comparison_input_identity") == raw.sha256() &&
             row(cleared, "_record").at("base_bytes") == 32 && row(cleared, "_record").at("strict_percent") == 37.5 &&
             cleared.at("build_sha256") != enriched.at("build_sha256"),
         "Explicit empty image selection did not clear defaults");
    options.type_servers = d::capture_unit_type_servers({{"unit", fixture.wrong_path}});
    const auto bad = Json::parse(d::image_mode_report(model, image, options).json);
    need(bad.at("inputs").at(0).at("sha256") == raw.sha256() &&
             bad.at("inputs").at(0).at("comparison_input_identity").is_null() &&
             bad.at("inputs").at(0).at("selected_pdb_sha256").is_string() &&
             row(bad, "_record").at("state") == "incomplete" && row(bad, "_record").at("strict_percent").is_null() &&
             row(bad, "_record").at("allocation_target_bytes") == 12 &&
             row(bad, "_record").at("allocation_base_bytes") == 32 && state_at(bad, 0x3080) != "matched",
         "Wrong image PDB gained match credit or discarded raw geometry", &bad);
    options.type_servers = d::capture_unit_type_servers({{"Unit", directory / "absent.pdb"}});
    bool refused = false;
    try {
        (void)d::image_mode_report(model, image, options);
    } catch (const ValidationError& e) {
        refused = std::string_view(e.what()).find("Supply comparison-unit IDs for the image PDB selections") != std::string_view::npos;
    }
    need(refused, "Image selection accepted a unit display name");
    options.type_servers.reset();
    auto ambiguous_project = project;
    ambiguous_project.modules.push_back({"other-unit", "Other", "other.obj", "modules/other.toml"});
    auto config = ambiguous_project.diff_configuration.files();
    config["diff.toml"] += "[units.other-unit]\nobject_path='objects/unit.obj'\n";
    ambiguous_project.diff_configuration = parse_diff_configuration(config);
    const auto ambiguous_root = directory / "ambiguous";
    save_project_new(ambiguous_project, ambiguous_root);
    const auto ambiguous =
        Json::parse(d::image_mode_report(load_project_read_view(ambiguous_root), image, options).json);
    need(ambiguous.at("inputs").at(0).at("unit_id").is_null() &&
             ambiguous.at("inputs").at(0).at("type_server_selected") == true &&
             ambiguous.at("inputs").at(0).at("selected_pdb_sha256").is_null() &&
             row(ambiguous, "_record").at("state") == "incomplete",
         "Ambiguous configured paths inherited a random unit PDB");
    fs::rename(inputs / "objects/unit.obj", inputs / "unrelated.obj");
    const auto unbound = Json::parse(d::image_mode_report(model, image, options).json);
    need(unbound.at("inputs").at(0).at("unit_id").is_null() &&
             unbound.at("inputs").at(0).at("type_server_selected") == false &&
             unbound.at("unapplied_type_units") == Json::array({"unit"}) &&
             row(unbound, "_record").at("base_bytes") == 32,
         "Image pairing inferred a unit/PDB for an unrelated path");
    options.rebuilt_object = inputs / "unrelated.obj";
    options.rebuilt_root.reset();
    options.type_servers = d::UnitTypeServers{};
    refused = false;
    try {
        (void)d::image_mode_report(model, image, options);
    } catch (const ValidationError&) {
        refused = true;
    }
    need(refused, "Arbitrary image input silently accepted a unit PDB map");
    options.input_unit = "unit";
    options.type_servers.reset();
    const auto explicit_default = Json::parse(d::image_mode_report(model, image, options).json);
    need(explicit_default.at("inputs").at(0).at("unit_context") == "explicit-unit" &&
             explicit_default.at("inputs").at(0).at("unit_id") == "unit" &&
             row(explicit_default, "_record").at("base_bytes") == 12,
         "Explicit single-input context did not read the selected unit default");
    options.type_servers = d::capture_unit_type_servers({{"unit", fixture.wrong_path}});
    const auto explicit_bad = Json::parse(d::image_mode_report(model, image, options).json);
    need(row(explicit_bad, "_record").at("state") == "incomplete", "Single-input PDB refusal gained match credit");
    const auto other_wrong = directory / "other-wrong.pdb";
    testing::PdbDiffFixture::write(other_wrong, testing::PdbDiffFixture::pdb(8));
    options.type_servers = d::capture_unit_type_servers({{"unit", other_wrong}});
    const auto refused_other = Json::parse(d::image_mode_report(model, image, options).json);
    need(refused_other.at("build_sha256") != explicit_bad.at("build_sha256") &&
             refused_other.at("inputs").at(0).at("sha256") == explicit_bad.at("inputs").at(0).at("sha256"),
         "Image identity omitted captured but refused PDB bytes");
    options.input_unit = "Unit";
    refused = false;
    try {
        (void)d::image_mode_report(model, image, options);
    } catch (const ValidationError&) {
        refused = true;
    }
    need(refused, "Explicit input context accepted a display name instead of an ID");
    need(model.work_stats().legacy_materializations == 0 &&
             read_binary(fixture.comdat_path) == std::vector<std::byte>(raw.raw_bytes().begin(), raw.raw_bytes().end()),
         "Image evidence changed input or materialized the mapping");
}
std::vector<std::byte> image_archive(std::span<const std::byte> object, bool duplicate = false,
                                     std::string_view stored = "unit.obj/")
{
    std::vector<std::byte> bytes;
    for (char c : std::string_view("!<arch>\n"))
        bytes.push_back(std::byte(c));
    testing::archive_append(bytes, stored, object);
    if (duplicate)
        testing::archive_append(bytes, "unit.obj/", object);
    return bytes;
}
std::atomic<unsigned> selected_member_work{0}, closed_member_work{0};
std::string_view observed_member;
void observe_archive_comparison(std::string_view path, std::string_view member) noexcept
{
    if (path != "members.lib")
        return;
    if (member == observed_member)
        ++selected_member_work;
    else
        ++closed_member_work;
}
void focused_archive_member(const fs::path& directory)
{
    fs::create_directories(directory);
    testing::DiffFixture fixture(directory);
    const auto original = load_pe(fixture.image_path);
    auto image_bytes = read_binary(fixture.image_path);
    auto other_body = original.read(Rva{0x1000}, 6);
    const Rva other_rva{0x1020};
    const auto other_offset = original.file_offset(other_rva, other_body.size()).value();
    std::copy(other_body.begin(), other_body.end(), image_bytes.begin() + other_offset);
    const auto image = parse_pe(image_bytes);
    fixture.project.image.sha256 = image.sha256();
    // An unnamed library member can contribute an externally visible, ownerless definition.
    fixture.project.symbols.front().contribution_id.clear();
    fixture.project.symbols.push_back({"other", "Other", {}, {}, other_rva, SymbolBinding::External,
                                       SymbolKind::Function, other_body.size()});
    const auto root = directory / "ownerless";
    save_project_new(fixture.project, root);
    const auto model = load_project_read_view(root);

    other_body[1] = std::byte{2};
    const auto second = emit_coff(ExportPlan(
        {{"code", ".text", other_rva, 1, SectionKind::Code, InitializedData{other_body}}},
        {{"other", "Other", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, other_body.size()}}, {}));
    auto bytes = image_archive(read_binary(fixture.object_path));
    testing::archive_append(bytes, "unit.obj/", second.bytes);
    const auto inputs = directory / "inputs";
    fs::create_directory(inputs);
    const auto archive_path = inputs / "members.lib";
    testing::PdbDiffFixture::write(archive_path, bytes);
    const auto archive = d::load_archive(archive_path);
    const auto& selected = archive.members()[1].identity;

    d::ImageModeOptions options;
    options.rebuilt_root = inputs;
    const auto full = d::image_mode_report(model, image, options);
    const auto full_document = Json::parse(full.json);
    need(full.comparisons_computed == 2, "Fixture did not compare both members", &full_document);
    options.focus_object.emplace(std::string{"members.lib"}, selected);
    std::vector<std::string> compared;
    options.input_ready = [&](const d::ImageInputUpdate& update) {
        need(update.comparisons_computed == 1, "Focused member did not perform one native comparison");
        compared.push_back(update.stamp.member);
    };
    selected_member_work = 0;
    closed_member_work = 0;
    observed_member = selected;
    d::set_image_comparison_observer(observe_archive_comparison);
    const struct StopObserving {
        ~StopObserving() { d::set_image_comparison_observer(nullptr); }
    } stop_observing{};
    options.comparison_work = std::make_shared<d::ImageComparisonWorkPool>(std::make_shared<d::ImageComparisonCache>());
    const auto scoped = d::image_mode_report(model, image, options);
    options.comparison_work.reset();
    const auto document = Json::parse(scoped.json);
    need(scoped.comparisons_computed == 1 && compared == std::vector<std::string>{selected} &&
             selected_member_work.load() == 1 && closed_member_work.load() == 0,
         "A same-named closed member was processed during the focused comparison", &document);
    need(document.at("inputs").size() == 2 && document.at("symbols").size() == 1 &&
             row(document, "Other").at("member_identity") == selected &&
             row(document, "Other").at("strict_percent").get<double>() < 100.0,
         "Focused comparison used the wrong member or discarded the input inventory", &document);
}
void focused_peer_inventory(const fs::path& directory)
{
    fs::create_directories(directory);
    testing::DiffFixture fixture(directory);
    fixture.project.symbols.front().contribution_id.clear();
    const auto root = directory / "unowned";
    save_project_new(fixture.project, root);
    const auto model = load_project_read_view(root);
    const auto image = load_pe(fixture.image_path);
    const auto inputs = directory / "objects";
    fs::create_directory(inputs);
    const auto a = inputs / "a.obj";
    const auto b = inputs / "b.obj";
    fs::copy_file(fixture.object_path, a);
    const auto write_peer = [&](const char* name, bool refers_to_entry) {
        Section section{"peer", ".text", Rva{0x1000}, 1, SectionKind::Code,
                        InitializedData{image.read(Rva{0x1000}, 6)}};
        std::vector<Symbol> symbols{{"peer", name, SymbolBinding::External, SymbolKind::Function,
                                     DefinedSymbol{"peer", 0}, 6}};
        std::vector<Relocation> references;
        if (refers_to_entry) {
            symbols.push_back({"entry", "Entry", SymbolBinding::External, SymbolKind::Function,
                               UndefinedSymbol{Rva{0x1000}}, {}});
            references.push_back({"field", "peer", 1, RelocationKind::Dir32, "entry", 0});
        }
        testing::PdbDiffFixture::write(b, emit_coff(ExportPlan({section}, symbols, references)).bytes);
        fs::last_write_time(b, fs::last_write_time(b) + std::chrono::seconds(2));
    };
    write_peer("Other", false);
    d::ImageModeOptions options;
    options.rebuilt_root = inputs;
    options.focus_object = std::pair<std::string, std::string>{"a.obj", ""};
    const auto initial = d::image_mode_report(model, image, options);
    options.previous_focus_inventory = initial.inputs.object_inventory_proof("a.obj");
    need(!options.previous_focus_inventory.empty() && initial.inputs.object_comparison_current("a.obj", "", a),
         "Focused run did not capture input evidence");
    options.retained = initial.inputs;
    write_peer("Unrelated", false);
    const auto unchanged = d::image_mode_report(model, image, options);
    need(unchanged.focus_inventory_unchanged && unchanged.comparisons_computed == 0 &&
             unchanged.normalizations_computed == 0 && unchanged.inventory != initial.inventory,
         "Changing an unrelated peer recomputed the focused input or failed to advance the inventory");
    options.retained = unchanged.inputs;
    write_peer("Entry", false);
    const auto competing = d::image_mode_report(model, image, options);
    const auto competing_document = Json::parse(competing.json);
    need(!competing.focus_inventory_unchanged && row(competing_document, "Entry").at("state") == "several-objects" &&
             competing_document.at("symbols").size() == 1,
         "A competing peer did not invalidate the focused row", &competing_document);
    options.retained = unchanged.inputs;
    write_peer("Referrer", true);
    const auto referred = d::image_mode_report(model, image, options);
    const auto referred_document = Json::parse(referred.json);
    need(!referred.focus_inventory_unchanged && row(referred_document, "Entry").at("referenced_in_objects") == true,
         "A new external reference did not invalidate the focused input", &referred_document);
}
void library_and_member_contexts(const fs::path& directory)
{
    fs::create_directories(directory);
    testing::PdbDiffFixture fixture(directory);
    const auto image = load_pe(fixture.image_path);
    const auto payload = read_binary(fixture.comdat_path);
    const auto inputs = directory / "inputs";
    fs::create_directories(inputs / "types");
    fs::copy_file(fixture.pdb_path, inputs / "types/shared.pdb");
    const auto archive = inputs / "VENDOR.LIB";
    testing::PdbDiffFixture::write(archive, image_archive(payload));
    auto project = load_project_snapshot(fixture.root).project();
    project.schema_version = 3;
    project.required_features["library-modules"] = 1;
    project.extra_tables = {{"sources.csv",
                             {"id", "label", "sha256", "records"},
                             {{"source", "Synthetic library context", image.sha256(), "1"}}},
                            {"evidence/idrange-00000000-100000000.csv",
                             {"id", "kind", "entity", "source", "record", "detail"},
                             {{"library", "library-module-v1", "unit", "source", "1",
                               R"({"version":1,"archive":"VENDOR.LIB","member":"name:unit.obj"})"}}}};
    project.diff_configuration = parse_diff_configuration(
        {{"diff.toml",
          "schema_version=1\nrebuilt_root='../inputs'\n[units.unit]\ntype_pdb_path='types/shared.pdb'\n"}});
    const auto root = directory / "library-project";
    save_project_new(project, root);
    const auto model = load_project_read_view(root);
    const auto pdb_bytes = read_binary(fixture.pdb_path);
    d::ImageModeOptions options;
    options.rebuilt_root = inputs;
    const auto bound = Json::parse(d::image_mode_report(model, image, options).json);
    need(bound.at("inputs").size() == 1 && bound.at("inputs").at(0).at("unit_context") == "library-module" &&
             bound.at("inputs").at(0).at("unit_id") == "unit" && bound.at("unapplied_type_units").empty() &&
             row(bound, "_record").at("strict_percent") == 100 &&
             row(bound, "_record").at("allocation_base_bytes") == 32,
         "Library metadata did not establish member type context", &bound);
    // The record's member matches as Archive::select does: a stored path in another case still binds.
    const auto plain = d::image_mode_report(model, image, options);
    const auto plain_input = Json::parse(plain.json).at("inputs").at(0);
    testing::PdbDiffFixture::write(archive, image_archive(payload, false, "O\\V\\Unit.obj/"));
    const auto stored = Json::parse(d::image_mode_report(model, image, options).json);
    need(stored.at("inputs").size() == 1 && stored.at("inputs").at(0).at("unit_context") == "library-module" &&
             stored.at("inputs").at(0).at("unit_id") == "unit" && row(stored, "_record").at("strict_percent") == 100,
         "A record's member did not bind to the member stored with a path", &stored);
    {
        // A focused member is followed to its new stored name while the record still selects it.
        auto focused = options;
        focused.previous_inputs = plain.inputs;
        focused.focus_object = std::pair<std::string, std::string>{plain_input.at("path").get<std::string>(),
                                                                   plain_input.at("member_identity").get<std::string>()};
        const auto followed = Json::parse(d::image_mode_report(model, image, focused).json);
        need(followed.at("comparison_scope").at("member_identity") == stored.at("inputs").at(0).at("member_identity") &&
                 row(followed, "_record").at("strict_percent") == 100,
             "A focused member was lost when its stored name changed", &followed);
    }
    {
        // An empty record member is the file name of the unit's object path, also when a focused
        // member moves from old\server.obj to new\server.obj.
        auto empty_project = project;
        empty_project.extra_tables.back().rows.front()[5] = R"({"version":1,"archive":"VENDOR.LIB","member":""})";
        const auto empty_root = directory / "empty-member-project";
        save_project_new(empty_project, empty_root);
        const auto empty_model = load_project_read_view(empty_root);
        testing::PdbDiffFixture::write(archive, image_archive(payload, false, "old\\server.obj/"));
        const auto before = d::image_mode_report(empty_model, image, options);
        const auto before_input = Json::parse(before.json).at("inputs").at(0);
        need(before_input.at("unit_id") == "unit", "An empty record member did not bind old\\server.obj", &before_input);
        testing::PdbDiffFixture::write(archive, image_archive(payload, false, "new\\server.obj/"));
        const auto moved = Json::parse(d::image_mode_report(empty_model, image, options).json);
        auto focused = options;
        focused.previous_inputs = before.inputs;
        focused.focus_object = std::pair<std::string, std::string>{before_input.at("path").get<std::string>(),
                                                                   before_input.at("member_identity").get<std::string>()};
        const auto followed = Json::parse(d::image_mode_report(empty_model, image, focused).json);
        need(followed.at("comparison_scope").at("member_identity") == moved.at("inputs").at(0).at("member_identity") &&
                 row(followed, "_record").at("strict_percent") == 100,
             "A focused member with an empty record member was lost when its directory changed", &followed);
    }
    {
        // The record names an unsupported member exactly. Rebinding the retained inputs must not move the
        // record to the object with the same file name in another directory.
        std::vector<std::byte> bytes;
        for (char c : std::string_view("!<arch>\n"))
            bytes.push_back(std::byte(c));
        const auto garbage = std::string_view("garbage!");
        testing::archive_append(bytes, "unit.obj/", std::as_bytes(std::span(garbage.data(), garbage.size())));
        testing::archive_append(bytes, "o\\unit.obj/", payload);
        testing::PdbDiffFixture::write(archive, bytes);
        const auto fresh = d::image_mode_report(model, image, options);
        const auto fresh_document = Json::parse(fresh.json);
        // The other object is then a library member nothing selects, so it is not compared.
        need(fresh_document.at("inputs").empty(), "A record bound a member other than the one it names exactly",
             &fresh_document);
        auto rebound_options = options;
        rebound_options.previous_inputs = fresh.inputs;
        rebound_options.rebind_retained = true;
        const auto rebound = Json::parse(d::image_mode_report(model, image, rebound_options).json);
        need(rebound.at("inputs").empty(), "Rebinding retained inputs moved a record to another member", &rebound);
    }
    testing::PdbDiffFixture::write(archive, image_archive(payload, true));
    const auto duplicate = Json::parse(d::image_mode_report(model, image, options).json);
    need(duplicate.at("inputs").size() == 2, "Duplicate members were collapsed");
    for (const auto& input : duplicate.at("inputs"))
        need(input.at("unit_id").is_null() && input.at("unit_context_ambiguous") == true &&
                 input.at("selected_pdb_sha256").is_null(),
             "A duplicate member inherited a random PDB");
    for (const auto& symbol : duplicate.at("symbols"))
        need(symbol.at("state") == "incomplete", "Ambiguous selected evidence compared as complete");
    options.rebuilt_root.reset();
    options.rebuilt_object = archive;
    options.input_unit = "unit";
    bool refused = false;
    try {
        (void)d::image_mode_report(model, image, options);
    } catch (const ValidationError&) {
        refused = true;
    }
    need(refused, "One input unit was assigned to every member of an archive");
    options.archive_member = "name:unit.obj";
    refused = false;
    try {
        (void)d::image_mode_report(model, image, options);
    } catch (const ValidationError&) {
        refused = true;
    }
    need(refused, "An ambiguous explicit member name was accepted");
    const auto captured = d::load_archive(archive);
    options.archive_member = "id:" + captured.members().front().identity;
    const auto selected = Json::parse(d::image_mode_report(model, image, options).json);
    need(selected.at("inputs").size() == 1 && selected.at("inputs").at(0).at("unit_context") == "explicit-unit" &&
             selected.at("inputs").at(0).at("member_identity") == captured.members().front().identity &&
             row(selected, "_record").at("strict_percent") == 100,
         "Explicit member identity did not isolate type evidence");
    need(selected.at("build_identity_version") == 3 &&
             selected.at("inputs").at(0).at("archive_sha256") == captured.sha256() &&
             selected.at("inputs").at(0).at("member_header_offset") == captured.members().front().header_offset &&
             selected.at("inputs").at(0).at("member_data_offset") == captured.members().front().data_offset,
         "Image report lost exact container/member coordinates");
    auto exact_project = project;
    exact_project.extra_tables.back().rows.front()[5] =
        std::string(R"({"version":1,"archive":"VENDOR.LIB","member":")") + *options.archive_member + R"("})";
    const auto exact_root = directory / "exact-project";
    save_project_new(exact_project, exact_root);
    options.input_unit.reset();
    options.archive_member.reset();
    options.rebuilt_object.reset();
    options.rebuilt_root = inputs;
    const auto exact = Json::parse(d::image_mode_report(load_project_read_view(exact_root), image, options).json);
    unsigned contexts = 0;
    for (const auto& input : exact.at("inputs"))
        contexts += input.at("unit_id").is_string();
    need(contexts == 1, "Recorded member identity selected more than its captured member");
    // The same plain library filename in two directories cannot select a container.
    testing::PdbDiffFixture::write(archive, image_archive(payload));
    fs::create_directories(inputs / "other");
    fs::copy_file(archive, inputs / "other/vendor.lib");
    const auto containers = Json::parse(d::image_mode_report(model, image, options).json);
    need(containers.at("inputs").size() == 2, "Duplicate container control did not scan both files");
    for (const auto& input : containers.at("inputs"))
        need(input.at("unit_id").is_null() && input.at("unit_context_ambiguous") == true &&
                 input.at("selected_pdb_sha256").is_null(),
             "A duplicate library filename inherited a random PDB");
    // A single explicitly selected member is also usable without project context.
    options.rebuilt_root.reset();
    options.rebuilt_object = archive;
    options.archive_member = "name:unit.obj";
    const auto raw = Json::parse(d::image_mode_report(model, image, options).json);
    need(raw.at("inputs").size() == 1 && raw.at("inputs").at(0).at("unit_id").is_null() &&
             raw.at("inputs").at(0).at("type_server_selected") == false && row(raw, "_record").at("base_bytes") == 32,
         "An arbitrary member silently inherited project defaults");
    options.input_unit = "unit";
    options.type_servers = d::capture_unit_type_servers({{"unit", fixture.wrong_path}});
    const auto bad = Json::parse(d::image_mode_report(model, image, options).json);
    need(row(bad, "_record").at("state") == "incomplete" && row(bad, "_record").at("allocation_base_bytes") == 32,
         "A refused member PDB lost raw allocation geometry");
    need(read_binary(fixture.pdb_path) == pdb_bytes && read_binary(fixture.comdat_path) == payload &&
             model.work_stats().legacy_materializations == 0,
         "Member type comparison changed input or flattened the mapping");
}
void partial_unit_coverage(const fs::path& directory)
{
    fs::create_directories(directory);
    testing::PdbDiffFixture fixture(directory);
    auto project = load_project_snapshot(fixture.root).project();
    project.schema_version = 2;
    project.comparison_units = {{"a", "unit", "A", "a.obj", {}, {}, {}}, {"b", "unit", "B", "b.obj", {}, {}, {}}};
    project.contributions[0].size = 20;
    project.symbols[0].size = 12;
    project.symbols.push_back(
        {"missing", "_Missing", {}, "data", Rva{0x3090}, SymbolBinding::External, SymbolKind::Data, 4});
    const auto root = directory / "multi-unit";
    save_project_new(project, root);
    const auto model = load_project_read_view(root);
    const auto image = load_pe(fixture.image_path);
    d::ImageModeOptions options;
    options.rebuilt_object = fixture.comdat_path;
    options.input_unit = "a";
    const auto partial = Json::parse(d::image_mode_report(model, image, options).json);
    need(partial.at("summary").at("not_built") == 0 &&
             partial.at("summary").at("partial_unit_modules") == Json::array({"unit"}),
         "One supplied translation unit claimed its whole module was built");
    const auto inputs = directory / "inputs";
    fs::create_directory(inputs);
    fs::copy_file(fixture.comdat_path, inputs / "a.obj");
    fs::copy_file(fixture.comdat_path, inputs / "b.obj");
    options.rebuilt_object.reset();
    options.input_unit.reset();
    options.rebuilt_root = inputs;
    const auto complete = Json::parse(d::image_mode_report(model, image, options).json);
    need(complete.at("summary").at("not_built") == 1 && complete.at("summary").at("partial_unit_modules").empty(),
         "Complete unit coverage stopped reporting a genuinely unbuilt mapped definition");
}
void refused_types_preserve_function_extent(const fs::path& directory)
{
    fs::create_directories(directory);
    testing::DiffFixture fixture(directory);
    auto bytes = read_binary(fixture.image_path);
    const auto raw = load_pe(fixture.image_path);
    for (unsigned n = 6; n < 16; ++n)
        bytes.at(raw.file_offset(Rva{0x1000 + n}, 1).value()) = std::byte{};
    const auto image = parse_pe(bytes);
    auto project = fixture.project;
    project.image = create_project(image, "Type refusal extent", "function.exe").image;
    project.symbols[0].size.reset();
    project.contributions[0].size = 16;
    const auto mapping = directory / "mapping";
    save_project_new(project, mapping);
    const auto model = load_project_read_view(mapping);
    const auto inputs = directory / "inputs";
    fs::create_directory(inputs);
    fs::copy_file(fixture.object_path, inputs / "unit.obj");
    const auto pdb = directory / "explicit.pdb";
    testing::PdbDiffFixture::write(pdb, testing::PdbDiffFixture::pdb());
    d::ImageModeOptions options;
    options.rebuilt_root = inputs;
    const auto control = Json::parse(d::image_mode_report(model, image, options).json);
    need(row(control, "Entry").at("extent") == "provisional" && row(control, "Entry").at("target_bytes") == 6,
         "Function refusal control did not exercise provisional trimming");
    options.type_servers = d::capture_unit_type_servers({{"unit", pdb}});
    const auto refused = Json::parse(d::image_mode_report(model, image, options).json);
    need(row(refused, "Entry").at("state") == "incomplete" && row(refused, "Entry").at("target_bytes") == 16 &&
             row(refused, "Entry").at("allocation_target_bytes") == 16 &&
             refused.at("summary").at("provisional_extents") == 0,
         "Refused evidence let a provisional function view clip original coverage", &refused);
}
void original_record(const fs::path& directory)
{
    testing::DiffRecordFixture fixture(directory);
    const auto image = load_pe(fixture.image_path);
    const auto model = load_project_read_view(fixture.root);
    d::ImageModeOptions options;
    options.rebuilt_object = fixture.object_path;
    const auto report = Json::parse(d::image_mode_report(model, image, options).json);
    const auto& record = row(report, "??_R3Base@@8");
    need(record.at("target_bytes") == 16 && record.at("base_bytes") == 16 && record.at("state") == "matched" &&
             record.at("allocation_target_bytes") == 32 && record.at("allocation_strict_percent") == 50 &&
             record.at("data_record_scope").at("target").at("unclassified_trailing_bytes") == 16 &&
             state_at(report, 0x2100) == "matched" && state_at(report, 0x2110) == "differing" &&
             state_at(report, 0x211f) == "differing",
         "Image overview credited unclassified RTTI allocation bytes as matched");
}
// A guessed end settled by what comes next in the original, and the report's accounting of it.
void layout_settles_a_size(const fs::path& directory)
{
    fs::create_directories(directory);
    testing::SyntheticPe shape;
    shape.imports = false;
    shape.declare_table = false;
    auto bytes = shape.build();
    const auto begin = parse_pe(bytes).file_offset(Rva{0x3080}, 32).value();
    for (std::size_t n = 0; n < 32; ++n)
        bytes.at(begin + n) = std::byte{};
    bytes.at(begin) = std::byte{0x41};
    bytes.at(begin + 16) = std::byte{0x42};
    const auto image = parse_pe(bytes);
    auto project = create_project(image, "Synthetic layout", "original.exe");
    const auto section = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x3000; });
    need(section != project.sections.end(), "Missing synthetic data section");
    project.modules = {{"unit", "Unit", "char.obj", "modules/unit.toml"}};
    project.contributions = {{"data", "unit", section->id, Rva{0x3080}, 32, SectionKind::Data, 1}};
    project.symbols = {{"char", "_char", {}, "data", Rva{0x3080}, SymbolBinding::External, SymbolKind::Data, {}},
                       {"next", "_next", {}, "data", Rva{0x3090}, SymbolBinding::External, SymbolKind::Data, {}}};
    const auto root = directory / "mapping";
    save_project_new(project, root);
    const auto model = load_project_read_view(root);
    using namespace testing::codeview;
    Bytes body;
    body.resize(8);
    body[0] = std::byte{0x41};
    RawSection types{".debug$T", {}, 0x42100040, {}};
    types.data.u(2, 4);
    RawSection symbols{".debug$S", {}, 0x42100040, {}};
    symbols.data.u(2, 4);
    Bytes declaration;
    declaration.u(0x70, 4);
    declaration.u(0, 4);
    declaration.u(0, 2);
    declaration.pascal("char");
    const auto at = record(symbols.data, 0x1008, declaration);
    symbols.relocations = {{static_cast<std::uint32_t>(at + 8), 0, 0x0b},
                           {static_cast<std::uint32_t>(at + 12), 0, 0x0a}};
    // The compiler states a one-byte char in a section aligned to 16.
    const auto typed = unique_data_comdat(coff({{".data", body, 0xc0500040, {}}, symbols, types}, {{"_char", 0, 1, 2}, {"_tail", 4, 1, 2}}));
    const auto path = directory / "typed.obj";
    testing::PdbDiffFixture::write(path, typed);
    d::ImageModeOptions options;
    options.rebuilt_object = path;
    const auto report = Json::parse(d::image_mode_report(model, image, options).json);
    const auto& data = row(report, "_char");
    need(data.at("strict_percent") == 100 && data.at("state") == "matched" && data.at("effective_state") == "matched" &&
             data.at("extent_confirmed") == true && data.at("extent_settled_by_layout") == true &&
             data.value("extent_settled_by", "") == "layout" && data.at("fill_bytes") == 15,
         "A stated size followed by zero fill up to an aligned neighbour should settle", &data);
    need(report.at("summary").at("matched") == 1 && report.at("summary").at("extent_unconfirmed") == 0 &&
             report.at("summary").at("sizes_settled_by_layout") == 1 && report.at("summary").at("layout_findings") == 0 &&
             report.at("layout_findings").empty() && state_at(report, 0x3080) == "matched",
         "Settling a size has to reach the totals and the coverage", &report.at("summary"));
    // A byte in the gap isn't fill, so the row stays unconfirmed, with the same score.
    auto dirty = bytes;
    dirty.at(begin + 4) = std::byte{0x55};
    const auto other = parse_pe(dirty);
    auto changed = create_project(other, "Synthetic layout", "original.exe");
    changed.modules = project.modules;
    changed.contributions = project.contributions;
    changed.contributions[0].section_id = std::ranges::find_if(changed.sections, [](const auto& s) { return s.start.value == 0x3000; })->id;
    changed.symbols = project.symbols;
    const auto dirty_root = directory / "dirty";
    save_project_new(changed, dirty_root);
    const auto unsettled = Json::parse(d::image_mode_report(load_project_read_view(dirty_root), other, options).json);
    need(row(unsettled, "_char").value("extent_settled_by_layout", false) == false &&
             row(unsettled, "_char").at("state") != "matched" && !row(unsettled, "_char").contains("fill_bytes"),
         "Real bytes after a size prove nothing", &row(unsettled, "_char"));
}
void zero_tail(const fs::path& directory)
{
    fs::create_directories(directory);
    testing::SyntheticPe shape;
    shape.imports = false;
    shape.declare_table = false;
    auto bytes = shape.build();
    const auto begin = parse_pe(bytes).file_offset(Rva{0x3080}, 32).value();
    for (std::size_t n = 0; n < 32; ++n)
        bytes.at(begin + n) = std::byte{};
    bytes.at(begin) = std::byte{0x41};
    const auto image = parse_pe(bytes);
    auto project = create_project(image, "Synthetic char extent", "original.exe");
    const auto section = std::ranges::find_if(project.sections, [](const auto& s) { return s.start.value == 0x3000; });
    need(section != project.sections.end(), "Missing synthetic data section");
    project.modules = {{"unit", "Unit", "char.obj", "modules/unit.toml"}};
    project.contributions = {{"data", "unit", section->id, Rva{0x3080}, 32, SectionKind::Data, 1}};
    project.symbols = {{"char", "_char", {}, "data", Rva{0x3080}, SymbolBinding::External, SymbolKind::Data, {}}};
    const auto root = directory / "mapping";
    save_project_new(project, root);
    const auto model = load_project_read_view(root);
    using namespace testing::codeview;
    Bytes body;
    body.resize(8);
    body[0] = std::byte{0x41};
    RawSection types{".debug$T", {}, 0x42100040, {}};
    types.data.u(2, 4);
    RawSection symbols{".debug$S", {}, 0x42100040, {}};
    symbols.data.u(2, 4);
    Bytes declaration;
    declaration.u(0x70, 4);
    declaration.u(0, 4);
    declaration.u(0, 2);
    declaration.pascal("char");
    const auto at = record(symbols.data, 0x1008, declaration);
    symbols.relocations = {{static_cast<std::uint32_t>(at + 8), 0, 0x0b},
                           {static_cast<std::uint32_t>(at + 12), 0, 0x0a}};
    const auto typed = unique_data_comdat(
        coff({{".data", body, 0xc0300040, {}}, symbols, types}, {{"_char", 0, 1, 2}, {"_tail", 4, 1, 2}}));
    const auto typed_path = directory / "typed.obj";
    testing::PdbDiffFixture::write(typed_path, typed);
    d::ImageModeOptions options;
    options.rebuilt_object = typed_path;
    const auto report = Json::parse(d::image_mode_report(model, image, options).json);
    const auto& data = row(report, "_char");
    need(data.at("target_bytes") == 32 && data.at("base_bytes") == 1 && data.at("strict_percent") == 100 &&
             data.at("raw_strict_percent") == 3.125 && data.at("state") == "extent-unconfirmed" &&
             data.at("padding_applied") == true &&
             data.at("padding_analysis").at("target").at("probable_zero_tail").at("size") == 31 &&
             data.at("allocation_strict_percent") == 25 && data.at("extent") == "inferred" &&
             report.at("summary").at("provisional_extents") == 0 && state_at(report, 0x309f) == "differing",
         "Zero tail or rebuilt char type erased original allocation bytes", &data);
    project.diff_configuration =
        parse_diff_configuration({{"diff.toml", "schema_version=1\npadding='objdiff'\n[criteria]\nname=false\n"}});
    const auto strict_root = directory / "strict";
    save_project_new(project, strict_root);
    const auto strict = Json::parse(d::image_mode_report(load_project_read_view(strict_root), image, options).json);
    need(row(strict, "_char").at("target_bytes") == 32 && row(strict, "_char").at("strict_percent") == 3.125 &&
             row(strict, "_char").at("state") == "differing" && strict.at("settings").at("padding") == "objdiff" &&
             strict.at("settings").at("criteria").at("name") == false &&
             strict.at("settings_sha256") != report.at("settings_sha256"),
         "Image criteria/padding policy was not retained independently from original geometry");
    Bytes one;
    one.push_back(std::byte{0x41});
    const auto plain = coff({{".data", one, 0xc0100040, {}}}, {{"_char", 0, 1, 2}});
    const auto plain_path = directory / "plain.obj";
    testing::PdbDiffFixture::write(plain_path, plain);
    options.rebuilt_object = plain_path;
    const auto raw = Json::parse(d::image_mode_report(model, image, options).json);
    need(row(raw, "_char").at("target_bytes") == 32 && row(raw, "_char").at("base_bytes") == 1 &&
             row(raw, "_char").at("extent") == "inferred" && raw.at("summary").at("provisional_extents") == 0,
         "Untyped rebuilt size still shortened original data through fill heuristics");
}

void no_pair_reference_facts(const fs::path& directory)
{
    fs::create_directories(directory);
    testing::DiffFixture fixture(directory);
    const auto image = load_pe(fixture.image_path);
    const auto model = load_project_read_view(fixture.root);
    const auto objects = directory / "objects";
    fs::create_directories(objects);
    const auto ret = std::vector<std::byte>{std::byte{0xc3}};
    Section spare{"spare", ".text$a", Rva{0x1000}, 1, SectionKind::Code, InitializedData{ret}};
    spare.comdat = true;
    Section quiet = spare; quiet.id = "quiet"; quiet.name = ".text$b"; quiet.original_rva = Rva{0x1010};
    testing::PdbDiffFixture::write(objects / "copies.obj", emit_coff(ExportPlan({spare, quiet}, {
        {"spare", "Spare", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"spare", 0}, 1},
        {"quiet", "Quiet", SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"quiet", 0}, 1}}, {})).bytes);
    Section use{"use", ".data", Rva{0x2000}, 4, SectionKind::Data, InitializedData{std::vector<std::byte>(4)}};
    testing::PdbDiffFixture::write(objects / "uses.obj", emit_coff(ExportPlan({use}, {
        {"use", "Uses", SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"use", 0}, {}},
        {"spare", "Spare", SymbolBinding::External, SymbolKind::Function, UndefinedSymbol{Rva{0x1000}}, {}}},
        {{"field", "use", 0, RelocationKind::Dir32, "spare", 0}})).bytes);
    d::ImageModeOptions options; options.rebuilt_root = objects; options.dependency_proofs = true;
    d::ImageResultStore store(fixture.root, d::image_store_context(model, image, options, "reference-facts"));
    options.input_ready = [&](auto update) { store.put(update); };
    const auto compared = d::image_mode_report(model, image, options);
    const auto report = Json::parse(compared.json);
    need(row(report, "Spare").at("referenced_in_objects") == true &&
         row(report, "Quiet").at("referenced_in_objects") == false &&
         report.at("summary").at("no_pair_comdats") == 2 &&
         report.at("summary").at("no_pair_unreferenced") == 2,
         "No pair COMDAT counts or cross-object references are wrong", &report);
    need(row(report, "Quiet").at("diagnostics").get<std::vector<std::string>>() ==
         std::vector<std::string>{"No pair. Nothing in your objects refers to it."}, "No pair note claims absence from the original");
    store.finish(compared);
    const auto loaded = store.load();
    need(loaded && loaded->report.json == compared.json, "Stored reference facts changed");
}

} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"no_pair_reference_facts", [] { ::diffzilla::test::TempDir root; no_pair_reference_facts(root.path() / "references"); }},
        {"manual_pairing", [] { ::diffzilla::test::TempDir root; manual_pairing(root.path() / "manual-pairing"); }},
        {"views_are_not_missing", [] { ::diffzilla::test::TempDir root; views_are_not_missing(root.path() / "views"); }},
        {"typed", [] { ::diffzilla::test::TempDir root; typed(root.path() / "typed"); }},
        {"unit_type_servers", [] { ::diffzilla::test::TempDir root; unit_type_servers(root.path() / "unit-types"); }},
        {"focused_archive_member", [] { ::diffzilla::test::TempDir root; focused_archive_member(root.path() / "focused-archive"); }},
        {"focused_peer_inventory", [] { ::diffzilla::test::TempDir root; focused_peer_inventory(root.path() / "focused-peers"); }},
        {"library_and_member_contexts", [] { ::diffzilla::test::TempDir root; library_and_member_contexts(root.path() / "archive-contexts"); }},
        {"partial_unit_coverage", [] { ::diffzilla::test::TempDir root; partial_unit_coverage(root.path() / "partial-units"); }},
        {"refused_types_preserve_function_extent", [] { ::diffzilla::test::TempDir root; refused_types_preserve_function_extent(root.path() / "function-refusal"); }},
        {"original_record", [] { ::diffzilla::test::TempDir root; original_record(root.path() / "records"); }},
        {"layout_settles_a_size", [] { ::diffzilla::test::TempDir root; layout_settles_a_size(root.path() / "layout"); }},
        {"zero_tail", [] { ::diffzilla::test::TempDir root; zero_tail(root.path() / "zero"); }},
    });
}
