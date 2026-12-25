#include "diff_archive_fixture.hpp"
#include "diff_image_figures.hpp"
#include "diff_image_mode.hpp"
#include "diff_image_store.hpp"
#include "diff_pe_imports_fixture.hpp"
#include "diff_project.hpp"
#include "json.hpp"
#include "output_reads.hpp"
#include "revision_editor.hpp"
#include "spec_images.hpp"
#include "diffzilla/seed.hpp"
#include "test_case.hpp"
#include "workspace_figures_fixture.hpp"
#include <iostream>
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
using diffzilla::test::need;
namespace
{
std::size_t figure_reads = 0;
using Fixture = workspace_figures_testing::Fixture;
void named_library(Fixture &f, std::string module, std::string member, std::string archive = "engine.lib")
{
    auto p = f.original.project;
    p.schema_version = 3;
    p.required_features["library-modules"] = 1;
    p.extra_tables = {
        {"sources.csv", {"id", "label", "sha256", "records"}, {{"source", "Synthetic library", f.image.sha256(), "1"}}},
        {"evidence/idrange-00000000-100000000.csv",
         {"id", "kind", "entity", "source", "record", "detail"},
         {{"lib", "library-module-v1", module, "source", "1",
           Json{{"version", 1}, {"archive", archive}, {"member", "name:" + member}}.dump()}}}};
    f.root = f.temp.path() / "library-mapping";
    save_project_new(p, f.root);
    f.model = load_project_read_view(f.root);
}
TEST_CASE(three_object_glossary_figures)
{
    Fixture f;
    auto options = f.options();
    d::ImageResultStore store(f.root, d::image_store_context(f.model, f.image, options, "figures"));
    options.input_ready = [&](const auto &update) { store.put(update); };
    const auto result = d::image_mode_report(f.model, f.image, options);
    const auto report = Json::parse(result.json);
    const auto &summary = report.at("summary");
    std::cout << summary.dump(2) << '\n';
    const auto &measured = summary.at("measured");
    need(measured.at("code_bytes") == 36 && measured.at("exact_code_bytes") == 24 &&
             measured.at("match_percent") == 75.0 &&
             std::abs(measured.at("exact_code_percent").get<double>() - 66.66666666666667) < 1e-9 &&
             measured.at("functions") == 6 && measured.at("confirmed") == 4,
         "Glossary code figures differ from the hand count");
    // Paired data, and the two data symbols no object defines with none of their bytes equal.
    need(summary.at("measured_data") ==
             Json{{"bytes", 16}, {"equal_bytes", 6.0}, {"percent", 37.5}, {"symbols", 4}, {"exact", 1}},
         "Data figures differ from the hand count");
    need(summary.at("objects").at("total") == 3 && summary.at("objects").at("no_module") == 1 &&
             summary.at("objects").at("ambiguous") == 0,
         "Object counts differ from the hand count");
    need(summary.at("no_pair") == Json{{"functions", 0},
                                       {"data", 1},
                                       {"marked_not_in_original", 1},
                                       {"count", 1},
                                       {"ordinary_count", 1},
                                       {"rows", Json::array({9})}},
         "No pair figures counted a marked helper");
    const auto &missing = summary.at("not_in_any_object");
    need(missing.at("functions") == 1 && missing.at("data") == 2 && missing.at("bytes") == 14 &&
             missing.at("ranges") == Json::array({{{"rva", 0x1050}, {"size", 6}}, {{"rva", 0x3020}, {"size", 8}}}),
         "Not in any object ranges or counts differ from the hand count");
    need(summary.at("libraries").at("measured").at("functions") == 1 &&
             summary.at("libraries").at("measured").at("code_bytes") == 6 &&
             summary.at("made_by_the_linker").at("measured").at("functions") == 1,
         "Library or linker code entered program progress");
    const auto &inputs = report.at("inputs");
    need(inputs[0].at("figures").at("measured").at("code_bytes") == 18 &&
             inputs[0].at("figures").at("measured").at("confirmed") == 3 &&
             inputs[1].at("figures").at("measured").at("code_bytes") == 12 &&
             inputs[1].at("figures").at("measured").at("confirmed") == 0 &&
             inputs[2].at("figures").at("measured").at("code_bytes") == 6 &&
             inputs[2].at("figures").at("measured").at("confirmed") == 1,
         "Per-object figures differ from the hand count");
    store.finish(result);
    const auto loaded = store.load();
    need(loaded && loaded->entries.size() == 3, "Figures were not kept per object");
    for (std::size_t n = 0; n < 3; ++n)
        need(loaded->entries[n].figures == inputs[n].at("figures"),
             "The store computed a different set of object figures");
}
TEST_CASE(workspace_lists_are_core_owned)
{
    Fixture f;
    const auto report = Json::parse(d::image_mode_report(f.model, f.image, f.options()).json);
    need(report.contains("workspace"), "Core workspace rosters are absent");
    const auto &lists = report.at("workspace");
    need(lists.at("objects").at("count") == 3, "Three object rows");
    need(lists.at("no_pair").at("count") == 1, "Only ExtraData is No pair; Helper is marked Not in the original");
    need(lists.at("no_pair").at("rows").size() == 1, "One native No pair row");
    need(report.at("symbols").at(lists.at("no_pair").at("rows").at(0).get<std::size_t>()).at("name") == "ExtraData",
         "The native list names ExtraData");
    need(report.at("inputs").at(2).at("figures").at("workspace").at("not_in_original").at("count") == 1,
         "Helper has its own native heading");
}
TEST_CASE(all_symbols_uses_native_projection_without_duplicate_rows)
{
    Fixture f;
    const auto report = Json::parse(d::image_mode_report(f.model, f.image, f.options()).json);
    const auto &roster = report.at("workspace").at("all_symbols");
    need(roster.contains("segments"), "All symbols duplicates full comparison rows in the serialized report");
    need(roster.at("count") == 10 && roster.at("segments") == Json::array({{{"rows", "/symbols"}}}),
         "The native projection lost rows or changed their source");
}
TEST_CASE(owned_missing_rows_belong_to_the_object_roster)
{
    Fixture f;
    auto project = f.original.project;
    auto &missing = *std::ranges::find(project.symbols, std::string("E"), &ProjectSymbol::id);
    missing.contribution_id = "E-bytes";
    project.contributions.push_back(
        {"E-bytes", "first", project.sections.front().id, *missing.rva, 6, SectionKind::Code, 1});
    const auto root = f.temp.path() / "owned-roster";
    save_project_new(project, root);
    f.model = load_project_read_view(root);
    const auto result = d::image_mode_report(f.model, f.image, f.options());
    const auto report = Json::parse(result.json);
    const auto &object = report.at("inputs")[0];
    need(object.at("figures").at("measured").at("functions") == 4, "Four original functions belong to this object");
    const auto &group = object.at("figures").at("workspace").at("code");
    need(group.at("count") == 4 && group.at("rows").size() == 4,
         "The missing original function is absent from its Object heading");
    const auto rows = Json::parse(d::image_workspace_rows_json(f.model, result));
    const auto &row = rows.at(group.at("rows")[3].get<std::size_t>());
    need(row.at("name") == "E" && row.at("state") == "not-built" && row.at("input") == "first.obj" &&
             row.at("original_rva") == 0x1050,
         "The missing row has no native Object context");
}
TEST_CASE(state_filters_are_native_and_own_marks_are_separate)
{
    Fixture f;
    const auto result = d::image_mode_report(f.model, f.image, f.options());
    const auto report = Json::parse(result.json);
    const auto &workspace = report.at("workspace");
    need(workspace.contains("state_counts"), "The GUI must not classify and count its own state filters");
    need(workspace.at("state_counts").at("unpaired") == 1 && workspace.at("state_counts").at("not-in-original") == 1,
         "An own mark entered the No pair filter");
    need(workspace.at("row_metadata")[8][0] == 8 &&
             workspace.at("row_metadata")[8][1].at("display_state") == "not-in-original",
         "The own mark has no native display state");
    need(Json::parse(d::image_workspace_rows_json(f.model, result))[8].at("display_state") == "not-in-original",
         "The native projection lost the own-mark display state");
}
TEST_CASE(fixed_module_notes_are_native)
{
    Fixture f;
    const auto report = Json::parse(d::image_mode_report(f.model, f.image, f.options()).json);
    need(report.at("workspace").contains("fixed_modules"), "Fixed module notes are computed only in the GUI");
    need(report.at("workspace").at("fixed_modules") == Json::array({{{"module_id", "library"},
                                                                     {"name", "Library"},
                                                                     {"path", "library.obj"},
                                                                     {"origin", "library"},
                                                                     {"state", "not-built"}},
                                                                    {{"module_id", "linker"},
                                                                     {"name", "Linker"},
                                                                     {"path", "linker.obj"},
                                                                     {"origin", "linker"},
                                                                     {"state", "not-built"}}}),
         "The two fixed origins need native not-built notes");
}
TEST_CASE(selected_text_explains_uncounted_figures)
{
    Fixture f;
    auto options = f.options();
    options.rebuilt_root.reset();
    options.rebuilt_object = f.objects / "first.obj";
    const auto result = d::image_mode_report(f.model, f.image, options);
    need(result.text.find("Not in any object: not counted") != std::string::npos,
         "The selected-input text presents an uncounted figure without its scope");
}
TEST_CASE(absent_object_decisions_are_reported)
{
    Fixture f;
    auto project = f.original.project;
    project.diff_configuration = with_diff_pair(project.diff_configuration, "object:first.obj", "A", "A");
    const auto root = f.temp.path() / "orphan-decisions";
    save_project_new(project, root);
    f.model = load_project_read_view(root);
    fs::rename(f.objects / "first.obj", f.objects / "moved.obj");
    const auto report = Json::parse(d::image_mode_report(f.model, f.image, f.options()).json);
    need(report.contains("unused_object_decisions"), "The old-path pair was hidden");
    need(report.at("unused_object_decisions") ==
             Json::array({{{"object", "object:first.obj"}, {"name", "A"}, {"kind", "pair"}, {"target", "A"}}}),
         "The old-path pair has no exact report row");
}
TEST_CASE(partial_runs_keep_unexamined_decision_verdicts)
{
    Fixture f;
    auto project = f.original.project;
    auto config = with_diff_pair(project.diff_configuration, "first", "A", "MissingA");
    config = with_diff_pair(config, "second", "D", "MissingD");
    config = with_diff_pair(config, "object:gone.obj", "A", "A");
    DiffMask mask;
    mask.id = "missing-d-mask";
    mask.image_sha256 = f.image.sha256();
    mask.unit = "second";
    mask.symbol = "D";
    mask.size = 1;
    mask.side = DiffMaskSide::Base;
    mask.note = "Synthetic saved mask";
    project.diff_configuration = with_diff_mask(config, mask);
    const auto root = f.temp.path() / "decision-history";
    save_project_new(project, root);
    f.model = load_project_read_view(root);
    const auto rows = [](const auto& report) { return Json::parse(report.json).at("unused_object_decisions"); };
    auto partial = f.options();
    partial.rebuilt_root.reset();
    partial.rebuilt_object = f.objects / "first.obj";
    partial.input_unit = "first";
    const auto first = d::image_mode_report(f.model, f.image, partial);
    need(rows(first).size() == 1 && rows(first).at(0).at("object") == "first", "Initial partial report guessed at other scopes");
    auto full = f.options();
    full.previous_report = std::make_shared<const std::string>(first.json);
    const auto complete = d::image_mode_report(f.model, f.image, full);
    need(rows(complete).size() == 4, "Complete report missed a saved decision");
    partial.previous_report = std::make_shared<const std::string>(complete.json);
    const auto repeated = d::image_mode_report(f.model, f.image, partial);
    const auto retained = rows(repeated);
    need(retained.size() == 4, "Partial report lost a complete verdict");
    for (const auto& row : retained)
        need(row.value("from_last_complete_run", false) == (row.at("object") != "first"),
             "Report confused fresh and retained verdicts");
    partial.previous_report = std::make_shared<const std::string>(repeated.json);
    partial.masks = false;
    const auto disabled = rows(d::image_mode_report(f.model, f.image, partial));
    need(disabled.size() == 4 && std::ranges::any_of(disabled, [](const auto& row) {
        return row.at("kind") == "mask" && row.at("reason") == "not applied (masks are off)";
    }), "Ignoring masks lost the disabled decision or an earlier verdict");
}
TEST_CASE(newer_partial_decision_verdict_replaces_the_full_verdict)
{
    Fixture f;
    auto project = f.original.project;
    project.diff_configuration = with_diff_pair(project.diff_configuration, "first", "A", "RenamedA");
    const auto root = f.temp.path() / "latest-decisions";
    save_project_new(project, root);
    f.model = load_project_read_view(root);
    const auto rows = [](const auto& report) { return Json::parse(report.json).at("unused_object_decisions"); };
    const auto full = d::image_mode_report(f.model, f.image, f.options());
    need(rows(full).size() == 1, "The complete run did not find the unused pair");

    f.write("first.obj", {{"RenamedA", 0x1000, false, false}}, "B", 0x3000, false);
    auto partial = f.options();
    partial.rebuilt_root.reset();
    partial.rebuilt_object = f.objects / "first.obj";
    partial.input_unit = "first";
    partial.previous_report = std::make_shared<const std::string>(full.json);
    const auto first = d::image_mode_report(f.model, f.image, partial);
    need(rows(first).empty(), "The repaired pair did not apply on object A");
    const auto symbols = Json::parse(first.json).at("symbols");
    need(std::ranges::any_of(symbols, [](const auto& row) { return row.contains("saved_pair"); }),
         "Object A did not actually use the saved pair");

    partial.rebuilt_object = f.objects / "second.obj";
    partial.input_unit = "second";
    partial.previous_report = std::make_shared<const std::string>(first.json);
    need(rows(d::image_mode_report(f.model, f.image, partial)).empty(), "The previous unused verdict came back");
}
TEST_CASE(archive_members_need_normal_pairing_or_a_named_module)
{
    Fixture f;
    f.write("unused.obj", {{"NeverUsed", 0x1000, false, false}}, "NeverUsedData", 0x3000, false);
    f.write("library.obj", {{"LibraryFn", 0x1060, false, false}}, "LibraryData", 0x3000, false);
    std::vector<std::byte> archive;
    for (char c : std::string_view("!<arch>\n"))
        archive.push_back(std::byte(c));
    for (const auto *member : {"first.obj", "library.obj", "unused.obj"})
        testing::archive_append(archive, std::string(member) + "/", read_binary(f.objects / member));
    testing::PdbDiffFixture::write(f.objects / "engine.lib", archive);
    for (const auto *member : {"first.obj", "library.obj", "unused.obj"})
        fs::remove(f.objects / member);
    named_library(f, "first", "first.obj");
    auto options = f.options();
    const auto first = d::image_mode_report(f.model, f.image, options);
    const auto report = Json::parse(first.json);
    need(report.at("schema_version") == 44, "Image schema 44 matches the own static of a unit that defines the external fold member");
    need(report.at("summary").contains("unused_library_members"), "Unused members must be reported");
    need(report.at("summary").at("unused_library_members") == 1, "Exactly one unused member");
    std::size_t members = 0;
    bool owned = false, library = false;
    for (const auto &row : report.at("inputs"))
        if (row.at("path") == "engine.lib")
            ++members;
    for (const auto &row : report.at("symbols"))
    {
        need(row.at("name") != "NeverUsed" && row.at("name") != "NeverUsedData", "Unused definitions have no rows");
        owned |= row.at("name") == "A";
        library |= row.at("name") == "LibraryFn";
    }
    need(members == 2 && owned && library, "Owned build-library and library-origin members both remain");
    options.previous_inputs = first.inputs;
    options.changed_only = true;
    const auto warm = Json::parse(d::image_mode_report(f.model, f.image, options).json);
    need(warm.at("summary").at("unused_library_members") == 1 && warm.at("symbols") == report.at("symbols"),
         "Cold and retained membership use the same proof");
}
TEST_CASE(ambiguous_members_in_different_archives_are_kept_and_reported)
{
    Fixture f;
    const auto object = read_binary(f.objects / "first.obj");
    for (const auto *name : {"one.lib", "nested/one.lib"})
    {
        std::vector<std::byte> archive;
        for (char c : std::string_view("!<arch>\n"))
            archive.push_back(std::byte(c));
        testing::archive_append(archive, "first.obj/", object);
        fs::create_directories((f.objects / name).parent_path());
        testing::PdbDiffFixture::write(f.objects / name, archive);
    }
    fs::remove(f.objects / "first.obj");
    named_library(f, "first", "first.obj", "one.lib");
    const auto report = Json::parse(d::image_mode_report(f.model, f.image, f.options()).json);
    need(report.at("summary").at("ambiguous_library_members") == 2,
         "Two archive members claim the same owned module; neither may disappear or bind silently");
    need(report.at("summary").at("unused_library_members") == 0 && report.at("inputs").size() == 4,
         "Ambiguous members must retain both sets of rows");
}

void archive_fixture(Fixture &f, std::string member, std::string symbol,
                     SymbolBinding binding = SymbolBinding::External)
{
    auto bytes =
        emit_coff(ExportPlan({{"code", ".text", Rva{0x1000}, 1, SectionKind::Code,
                               InitializedData{f.image.read(Rva{0x1000}, 6)}}},
                             {{symbol, symbol, binding, SymbolKind::Function, DefinedSymbol{"code", 0}, 6}}, {}))
            .bytes;
    std::vector<std::byte> archive;
    for (char c : std::string_view("!<arch>\n"))
        archive.push_back(std::byte(c));
    testing::archive_append(archive, member + "/", bytes);
    testing::PdbDiffFixture::write(f.objects / "engine.lib", archive);
}
// A member with a common symbol: an external with no section whose value is its size, as a C tentative definition.
void common_archive_fixture(Fixture &f, std::string member, std::string symbol)
{
    spec::CoffObject object;
    object.sections.push_back({".data", {1, 2, 3, 4}, spec::flag_data | spec::flag_align4});
    object.symbols.push_back({symbol, 0, 4});
    const auto bytes = spec::write_coff(object);
    std::vector<std::byte> archive;
    for (char c : std::string_view("!<arch>\n"))
        archive.push_back(std::byte(c));
    testing::archive_append(archive, member + "/", std::as_bytes(std::span(bytes)));
    testing::PdbDiffFixture::write(f.objects / "engine.lib", archive);
}
TEST_CASE(library_member_with_a_common_symbol_is_compared)
{
    Fixture f;
    common_archive_fixture(f, "crt.obj", "NeverUsedCommon");
    const auto r = Json::parse(d::image_mode_report(f.model, f.image, f.options()).json);
    need(r.at("summary").at("unused_library_members") == 1 && r.at("inputs").size() == 3,
         "A member whose only definition is an unpaired common symbol must be counted as unused");
}
TEST_CASE(library_common_symbol_is_linkage_evidence)
{
    Fixture f;
    common_archive_fixture(f, "crt.obj", "MissingData");
    const auto r = Json::parse(d::image_mode_report(f.model, f.image, f.options()).json);
    need(r.at("summary").at("unused_library_members") == 0 && r.at("inputs").size() == 4,
         "A common symbol that pairs with an unowned original symbol links its member");
}
TEST_CASE(library_static_is_not_linkage_evidence)
{
    Fixture f;
    auto project = f.original.project;
    auto &original = *std::ranges::find_if(project.symbols, [](const auto &symbol) { return symbol.id == "A"; });
    original.name = "_cleanup";
    original.binding = SymbolBinding::Local;
    f.root = f.temp.path() / "static-mapping";
    save_project_new(project, f.root);
    f.model = load_project_read_view(f.root);
    archive_fixture(f, "crt.obj", "_cleanup", SymbolBinding::Local);
    const auto r = Json::parse(d::image_mode_report(f.model, f.image, f.options()).json);
    need(r.at("summary").at("unused_library_members") == 1 && r.at("inputs").size() == 3,
         "Another module's static must not link a library member");
}
TEST_CASE(library_owned_external_is_not_linkage_evidence)
{
    Fixture f;
    archive_fixture(f, "crt.obj", "A");
    const auto r = Json::parse(d::image_mode_report(f.model, f.image, f.options()).json);
    need(r.at("summary").at("unused_library_members") == 1 && r.at("inputs").size() == 3,
         "An external owned by a non-library module must not link a member");
}
TEST_CASE(library_shared_constant_is_not_linkage_evidence)
{
    Fixture f;
    auto p = f.original.project;
    p.symbols.push_back(
        {"constant", "__real@3ff0000000000000", {}, {}, Rva{0x3000}, SymbolBinding::External, SymbolKind::Data, 4});
    const auto root = f.temp.path() / "constant";
    save_project_new(p, root);
    f.model = load_project_read_view(root);
    Section constant{
        "constant", ".rdata", Rva{0x3000}, 4, SectionKind::ReadOnlyData, InitializedData{f.image.read(Rva{0x3000}, 4)}};
    constant.comdat = true;
    const auto bytes = emit_coff(ExportPlan({constant},
                                            {{"constant",
                                              "__real@3ff0000000000000",
                                              SymbolBinding::External,
                                              SymbolKind::Data,
                                              DefinedSymbol{"constant", 0},
                                              {}}},
                                            {}))
                           .bytes;
    std::vector<std::byte> archive;
    for (char c : std::string_view("!<arch>\n"))
        archive.push_back(std::byte(c));
    testing::archive_append(archive, "crt.obj/", bytes);
    testing::PdbDiffFixture::write(f.objects / "engine.lib", archive);
    const auto r = Json::parse(d::image_mode_report(f.model, f.image, f.options()).json);
    need(r.at("summary").at("unused_library_members") == 1 && r.at("inputs").size() == 3,
         "A shared compiler constant must not link a member");
}
TEST_CASE(duplicate_comdat_inline_and_runtime_names_are_not_linkage_evidence)
{
    Fixture f;
    auto project=f.original.project;
    for(const auto* name : {"SharedInline", "??_7Shared@@6B@", "??_R0?AVShared@@@8"})
        project.symbols.push_back({name,name,{},{},Rva{0x1050},SymbolBinding::External,SymbolKind::Function,6});
    f.root=f.temp.path()/"duplicate-inline";save_project_new(project,f.root);f.model=load_project_read_view(f.root);
    std::vector<std::byte> archive;for(char c:std::string_view("!<arch>\n"))archive.push_back(std::byte(c));
    for(unsigned member=0;member<18;++member) {
        const std::string name=member<16?"SharedInline":member==16?"??_7Shared@@6B@":"??_R0?AVShared@@@8";
        Section code{"code",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{f.image.read(Rva{0x1000},6)}};
        code.comdat=member<16;
        Section parent{"parent",".rdata",Rva{0x3000},4,SectionKind::ReadOnlyData,InitializedData{f.image.read(Rva{0x3000},4)}};
        parent.comdat=true;
        auto bytes=emit_coff(ExportPlan({code,parent},{{name,name,SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},6},{"anchor","SharedAnchor",SymbolBinding::External,SymbolKind::Data,DefinedSymbol{"parent",0},{}}},{})).bytes;
        const auto u32=[&](std::size_t n){return std::to_integer<unsigned>(bytes[n])|(std::to_integer<unsigned>(bytes[n+1])<<8)|(std::to_integer<unsigned>(bytes[n+2])<<16)|(std::to_integer<unsigned>(bytes[n+3])<<24);};
        if(member<16) {
            const auto table=u32(8),count=u32(12);
            for(unsigned n=0;n<count;) {const auto pos=table+n*18;const auto aux=std::to_integer<unsigned>(bytes[pos+17]);
                if(aux && bytes[pos+16]==std::byte{3} && bytes[pos+12]==std::byte{1}) {
                    const unsigned selection=2+member%5;
                    bytes[pos+18+14]=std::byte{static_cast<unsigned char>(selection)};
                    if(selection==5)bytes[pos+18+12]=std::byte{2};
                }
                n+=1+aux;
            }
        }
        testing::archive_append(archive,"inline"+std::to_string(member)+".obj/",bytes);
    }
    testing::PdbDiffFixture::write(f.objects/"engine.lib",archive);
    const auto r=Json::parse(d::image_mode_report(f.model,f.image,f.options()).json);
    need(r.at("summary").at("unused_library_members")==18 && r.at("inputs").size()==3,
         "Expected 18 unused inline/RTTI/vtable members and exactly 3 loose inputs");
}
TEST_CASE(no_duplicates_comdat_is_linkage_evidence)
{
    Fixture f;
    Section code{"code",".text",Rva{0x1000},1,SectionKind::Code,InitializedData{f.image.read(Rva{0x1000},6)}};code.comdat=true;
    auto bytes=emit_coff(ExportPlan({code},{{"E","E",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},6}},{})).bytes;
    const auto u32=[&](std::size_t n){return std::to_integer<unsigned>(bytes[n])|(std::to_integer<unsigned>(bytes[n+1])<<8)|(std::to_integer<unsigned>(bytes[n+2])<<16)|(std::to_integer<unsigned>(bytes[n+3])<<24);};
    const auto table=u32(8),count=u32(12);
    for(unsigned n=0;n<count;) {const auto pos=table+n*18;const auto aux=std::to_integer<unsigned>(bytes[pos+17]);if(aux && bytes[pos+16]==std::byte{3})bytes[pos+18+14]=std::byte{1};n+=1+aux;}
    std::vector<std::byte> archive;for(char c:std::string_view("!<arch>\n"))archive.push_back(std::byte(c));testing::archive_append(archive,"unique.obj/",bytes);
    testing::PdbDiffFixture::write(f.objects/"engine.lib",archive);
    const auto r=Json::parse(d::image_mode_report(f.model,f.image,f.options()).json);
    need(r.at("summary").at("unused_library_members")==0 && r.at("inputs").size()==4,"No-duplicates COMDAT must keep exactly one linked member and 3 loose inputs");
}
TEST_CASE(one_comdat_definition_is_compared_alone)
{
    // Opening a COMDAT function compared its whole object: most functions of a C++ object are COMDATs.
    Fixture f;
    Section code{"code",".text",Rva{0x1050},1,SectionKind::Code,InitializedData{f.image.read(Rva{0x1050},6)}};code.comdat=true;
    const auto object=f.objects/"inline.obj";
    testing::PdbDiffFixture::write(object,emit_coff(ExportPlan({code},{{"E","E",SymbolBinding::External,SymbolKind::Function,DefinedSymbol{"code",0},6}},{})).bytes);
    auto one=f.options();one.rebuilt_root.reset();one.rebuilt_object=object;one.detail_bytes=1024*1024;
    const auto whole=d::image_mode_report(f.model,f.image,one);
    const auto rows=Json::parse(whole.json).at("symbols");
    const auto row=std::ranges::find_if(rows,[](const auto& r){return r.at("name")=="E"&&r.at("kind")=="code";});
    need(row!=rows.end()&&row->value("comdat",false)&&row->value("extent_confirmed",false)&&row->at("strict_percent").is_number()&&
         row->at("symbol_id").is_string(),"The fixture has no paired COMDAT function");
    one.detail_definition=row->at("base_symbol_index").get<std::size_t>();
    const auto selected=d::image_mode_report(f.model,f.image,one);
    need(!selected.json.empty()&&!Json::parse(selected.json).contains("summary")&&selected.details.size()==1,
         "Selecting one COMDAT definition did not return its detail alone");
    const auto alone=Json::parse(selected.json).at("symbols").at(0);
    for(const auto* field:{"base_symbol_index","name_sha256","symbol_id","strict_percent","state","comdat"})
        need(alone.at(field)==row->at(field),"The single COMDAT detail differs from the whole-object row");
    const auto cold=whole.details.find(static_cast<std::size_t>(row-rows.begin()));
    const auto direct=selected.details.find(0);
    need(cold&&direct&&direct->render().target.bytes==cold->render().target.bytes&&
         d::strict_score(direct->render().result)==d::strict_score(cold->render().result),
         "The single COMDAT detail differs from the whole-object detail");
}
TEST_CASE(one_object_does_not_report_stale_path_keys)
{
    Fixture f;detail::RevisionEditor editor(load_project_snapshot(f.root));
    editor.update_diff_configuration("Stale path override",parse_diff_configuration({{"diff.toml","[objects.\"absent/missing\"]\ncomplete=true\n"}}));
    auto options=f.options();options.rebuilt_root.reset();options.rebuilt_object=f.objects/"first.obj";
    const auto single=Json::parse(d::image_mode_report(editor.draft(),f.image,options).json);
    need(single.value("settings_problems",Json::array())==Json::array(),"A single-object run must report exactly zero unmatched path keys");
    options.rebuilt_object.reset();options.rebuilt_root=f.objects;
    const auto all=Json::parse(d::image_mode_report(editor.draft(),f.image,options).json);
    need(all.at("settings_problems").size()==1 && all.at("settings_problems")[0].at("line")==1,"A project-wide run must report the stale key at line 1");
}
TEST_CASE(one_object_does_not_report_other_object_settings_as_unused)
{
    Fixture f;
    detail::RevisionEditor editor(load_project_snapshot(f.root));
    editor.update_diff_configuration("Object overrides",parse_diff_configuration({{"diff.toml","[objects.first]\ncomplete=true\n[objects.second]\ncomplete=true\n"}}));
    auto options=f.options();options.rebuilt_root.reset();options.rebuilt_object=f.objects/"first.obj";
    const auto single=Json::parse(d::image_mode_report(editor.draft(),f.image,options).json);
    need(single.value("settings_problems",Json::array())==Json::array(),"A single object must have exactly zero unused object-setting problems");
    fs::remove(f.objects/"second.obj");options.rebuilt_object.reset();options.rebuilt_root=f.objects;
    const auto all=Json::parse(d::image_mode_report(editor.draft(),f.image,options).json);
    need(all.at("settings_problems").size()==1 && all.at("settings_problems")[0].at("line")==3,
         "A project-wide run must report the missing second object's override at line 3");
}
TEST_CASE(library_unowned_external_keeps_library_origin)
{
    Fixture f;
    archive_fixture(f, "crt.obj", "E");
    const auto r = Json::parse(d::image_mode_report(f.model, f.image, f.options()).json);
    need(r.at("summary").at("unused_library_members") == 0 && r.at("inputs").size() == 4,
         "An unowned external proves linkage");
    const auto &i =
        *std::ranges::find_if(r.at("inputs"), [](const auto &input) { return input.at("path") == "engine.lib"; });
    need(i.at("path") == "engine.lib" && i.at("origin") == "library", "Linkage must preserve Library origin");
    const auto &summary = r.at("summary");
    need(summary.at("measured").at("functions") == 5 && summary.at("measured").at("code_bytes") == 30 &&
             summary.at("measured").at("match_percent") == 90.0,
         "The unowned CRT-like original must stay outside headline figures");
    need(summary.at("libraries").at("measured").at("functions") == 2 &&
             summary.at("libraries").at("measured").at("code_bytes") == 12,
         "The CRT-like original and declared library original share Library figures");
}
TEST_CASE(library_loose_object_and_named_member_are_ambiguous)
{
    Fixture f;
    fs::rename(f.objects / "first.obj", f.objects / "render.obj");
    f.original.project.modules[0].object_path = "render.obj";
    archive_fixture(f, "render.obj", "A");
    named_library(f, "first", "render.obj");
    const auto r = Json::parse(d::image_mode_report(f.model, f.image, f.options()).json);
    need(r.at("summary").at("ambiguous_library_members") == 1,
         "Loose render.obj and engine.lib(render.obj) must be ambiguous");
    for (const auto &i : r.at("inputs"))
        if (i.at("path") == "render.obj" || i.at("path") == "engine.lib")
            need(i.at("unit_context_ambiguous") == true && i.at("unit_id").is_null(),
                 "Neither competing path may bind silently");
}
TEST_CASE(library_ordinary_unit_does_not_bind_by_basename)
{
    Fixture f;
    archive_fixture(f, "first.obj", "E");
    const auto r = Json::parse(d::image_mode_report(f.model, f.image, f.options()).json);
    for (const auto &i : r.at("inputs"))
        if (i.at("path") == "engine.lib")
            need(i.at("unit_id").is_null() && i.at("module_id").is_null() && i.at("origin") == "library",
                 "Ordinary units do not select an unnamed library");
}
TEST_CASE(library_named_member_survives_mapping_rename)
{
    Fixture f;
    fs::remove(f.objects / "first.obj");
    archive_fixture(f, "first.obj", "A");
    named_library(f, "first", "first.obj");
    auto options = f.options();
    const auto first = d::image_mode_report(f.model, f.image, options);
    auto p = load_project_snapshot(f.root).project();
    p.symbols[0].name = "RenamedA";
    const auto root = f.temp.path() / "renamed";
    save_project_new(p, root);
    f.model = load_project_read_view(root);
    options.previous_inputs = first.inputs;
    options.changed_only = true;
    const auto r = Json::parse(d::image_mode_report(f.model, f.image, options).json);
    need(r.at("summary").at("unused_library_members") == 0 && r.at("summary").at("ambiguous_library_members") == 0 &&
             r.at("inputs").size() == 3,
         "The explicit library binding survives a mapper rename without false ambiguity");
}
TEST_CASE(refresh_uncompared_output_is_not_unreadable)
{
    Fixture f;
    auto options = f.options();
    const auto first = d::image_mode_report(f.model, f.image, options);
    f.write("new.obj", {{"New", 0x1000, false, false}}, "NewData", 0x3000, false);
    options.previous_inputs = first.inputs;
    options.refresh_input = "first.obj";
    const auto result = d::image_mode_report(f.model, f.image, options);
    const auto r = Json::parse(result.json);
    need(result.unreadable == false && r.at("rejected_inputs").empty(),
         "A readable output not yet compared is not rejected");
    need(r.at("not_compared_inputs") == Json::array({"new.obj"}), "The new output has a separate not-compared list");
    need(result.text.find("unreadable") == std::string::npos, "The text must not call an uncompared output unreadable");
}

TEST_CASE(library_verdict_work_is_reused_at_300_and_3000_members)
{
    for (const unsigned count : {300u, 3000u})
    {
        Fixture f;
        for (const auto *file : {"first.obj", "second.obj", "third.obj"})
            fs::remove(f.objects / file);
        archive_fixture(f, "unused.obj", "NeverLinked");
        std::vector<std::byte> archive;
        for (char c : std::string_view("!<arch>\n"))
            archive.push_back(std::byte(c));
        const auto bytes = emit_coff(ExportPlan({{"code", ".text", Rva{0x1000}, 1, SectionKind::Code,
                                                  InitializedData{f.image.read(Rva{0x1000}, 6)}}},
                                                {{"unused", "NeverLinked", SymbolBinding::External,
                                                  SymbolKind::Function, DefinedSymbol{"code", 0}, 6}},
                                                {}))
                               .bytes;
        for (unsigned n = 0; n < count; ++n)
            testing::archive_append(archive, "m" + std::to_string(n) + ".obj/", bytes);
        testing::PdbDiffFixture::write(f.objects / "engine.lib", archive);
        auto options = f.options();
        d::ImageResultStore store(f.root, d::image_store_context(f.model, f.image, options, "linkage-work"));
        options.input_ready = [&](const auto &update) { store.put(update); };
        const auto first = d::image_mode_report(f.model, f.image, options);
        store.finish(first, true);
        need(Json::parse(first.json).at("summary").at("unused_library_members") == count,
             "Every unused member must be accounted for");
        options.previous_inputs = store.load_inputs(f.model);
        options.changed_only = true;
        const auto before = d::image_pairing_selections();
        const auto second = d::image_mode_report(f.model, f.image, options);
        const auto work = d::image_pairing_selections() - before;
        std::cout << "members=" << count << " retained pairing selections=" << work << '\n';
        need(work == 0, "A retained library verdict must do zero pairing selections");
        need(Json::parse(second.json).at("summary").at("unused_library_members") == count,
             "The store must retain every unused verdict");
    }
}

TEST_CASE(library_unnamed_member_rename_is_accounted_for)
{
    Fixture f;
    archive_fixture(f, "crt.obj", "E");
    auto options = f.options();
    const auto first = d::image_mode_report(f.model, f.image, options);
    need(Json::parse(first.json).at("summary").at("unused_library_members") == 0,
         "The original unowned external initially links the member");
    auto p = f.original.project;
    std::ranges::find(p.symbols, std::string("E"), &ProjectSymbol::id)->name = "RenamedE";
    const auto root = f.temp.path() / "unnamed-renamed";
    save_project_new(p, root);
    f.model = load_project_read_view(root);
    options.previous_inputs = first.inputs;
    options.changed_only = true;
    const auto result = d::image_mode_report(f.model, f.image, options);
    need(Json::parse(result.json).at("summary").at("unused_library_members") == 1,
         "Without a named binding, the renamed member remains accounted for as unused");
    need(result.text.find("1 object in a library the original does not use") != std::string::npos,
         "An unused member needs the singular explanation");
}
TEST_CASE(library_named_member_candidate_duplicates_are_not_binding_ambiguity)
{
    Fixture f;
    fs::remove(f.objects / "first.obj");
    archive_fixture(f, "first.obj", "A");
    f.original.project.symbols[0].binding = SymbolBinding::Local;
    f.original.project.contributions.push_back(
        {"duplicate-A", "first", f.original.project.sections.front().id, Rva{0x1090}, 6, SectionKind::Code, 1});
    f.original.project.symbols.push_back(
        {"another-A", "A", {}, "duplicate-A", Rva{0x1090}, SymbolBinding::Local, SymbolKind::Function, 6});
    named_library(f, "first", "first.obj");
    const auto r = Json::parse(d::image_mode_report(f.model, f.image, f.options()).json);
    need(r.at("summary").at("ambiguous_library_members") == 0 && r.at("inputs").size() == 3,
         "Incidental candidate ambiguity cannot make an explicit member binding ambiguous");
}
std::size_t library_reads = 0;
void observe_library_read(detail::OutputRead, const fs::path &path)
{
    if (path.filename() == "engine.lib")
        ++library_reads;
}
TEST_CASE(one_object_refresh_reads_no_library)
{
    Fixture f;
    archive_fixture(f, "crt.obj", "E");
    library_reads = 0;
    detail::set_output_read_observer(observe_library_read);
    struct Reset
    {
        ~Reset()
        {
            detail::set_output_read_observer(nullptr);
        }
    } reset;
    auto options = f.options();
    const auto first = d::image_mode_report(f.model, f.image, options);
    need(library_reads == 1, "The cold project reads the synthetic library exactly once");
    library_reads = 0;
    options.previous_inputs = first.inputs;
    options.refresh_input = "first.obj";
    const auto second = d::image_mode_report(f.model, f.image, options);
    need(library_reads == 0, "Comparing one object again reads no library");
    need(Json::parse(second.json).at("summary").at("unused_library_members") == 0,
         "The linked retained member stays accounted for");
}
TEST_CASE(reviewed_pair_invalidates_unused_library_verdict)
{
    Fixture f;
    archive_fixture(f, "crt.obj", "CrtAlias");
    auto options = f.options();
    const auto first = d::image_mode_report(f.model, f.image, options);
    need(Json::parse(first.json).at("summary").at("unused_library_members") == 1,
         "An unmatched external is not linkage evidence without a reviewed pair");
    const auto archive = d::parse_archive(read_binary(f.objects / "engine.lib"));
    const auto member = archive.members().front().identity;
    need(first.inputs.contains("engine.lib", member), "The unused member still has retained input evidence");
    detail::RevisionEditor editor(load_project_snapshot(f.root));
    editor.update_diff_configuration(
        "Review library pair",
        with_diff_pair(editor.draft().diff_configuration(), d::object_key("engine.lib", member), "E", "CrtAlias"));
    options.previous_inputs = first.inputs;
    options.changed_only = true;
    const auto second = Json::parse(d::image_mode_report(editor.draft(), f.image, options).json);
    need(second.at("summary").at("unused_library_members") == 0 && second.at("inputs").size() == 4,
         "A reviewed-pair mapping edit must invalidate the cached unused verdict");
}
TEST_CASE(comdat_owner_score_precedes_a_better_copy)
{
    Fixture f;
    f.write("first.obj", {{"A", 0x1000, false, false}, {"B", 0x1010, false, false}, {"S", 0x1040, true, true}}, "Q",
            0x3000, false);
    f.write("second.obj", {{"C", 0x1020, false, true}, {"S", 0x1040, true, false}}, "R", 0x3010, true);
    const auto report = Json::parse(d::image_mode_report(f.model, f.image, f.options()).json);
    const auto &measured = report.at("summary").at("measured");
    need(measured.at("code_bytes") == 36 && measured.at("exact_code_bytes") == 18 && measured.at("confirmed") == 3 &&
             std::abs(measured.at("match_percent").get<double>() - 66.66666666666667) < 1e-9,
         "COMDAT progress used the best copy instead of the owner's copy");
}
TEST_CASE(previous_entry_changes_and_closest_to_done)
{
    Fixture f;
    auto options = f.options();
    d::ImageResultStore store(f.root, d::image_store_context(f.model, f.image, options, "changes"));
    options.input_ready = [&](const auto &update) { store.put(update); };
    const auto before = d::image_mode_report(f.model, f.image, options);
    store.finish(before);
    figure_reads = 0;
    detail::set_output_read_observer([](auto, const auto &) { ++figure_reads; });
    const auto previous = store.previous_report();
    detail::set_output_read_observer(nullptr);
    need(previous && *previous == before.json && figure_reads == 0,
         "Previous scores opened compiler output or changed");
    f.write("second.obj", {{"C", 0x1020, false, false}, {"S", 0x1040, true, true}}, "R", 0x3010, true);
    options.previous_report = previous;
    const auto after = d::image_mode_report(f.model, f.image, options);
    const auto report = Json::parse(after.json);
    const auto &figures = report.at("inputs")[1].at("figures");
    need(figures.at("changes_since_last_build") ==
             Json::array({{{"symbol", "C"}, {"name", "C"}, {"was", 50.0}, {"now", 100.0}}}),
         "Build changes did not join original symbol IDs");
    need(!figures.at("closest_to_done").empty(), "Closest to done lost the differing data and COMDAT copy");
    for (const auto &item : figures.at("closest_to_done"))
        need(item.contains("difference_summary") && item.at("difference_summary").is_string(),
             "Closest to done lost the engine's difference summary");
    store.finish(after);
    const auto stored = store.load();
    need(stored && !stored->entries[1].previous_differing.is_null() && stored->entries[1].figures == figures,
         "History or object figures were computed differently by the store");
    // The same refresh from the compact history file gives the same report as from the whole previous report.
    const auto compact = store.previous_report(nullptr, true);
    need(compact && Json::parse(*compact).value("history_format", 0) == 2 && compact->size() < after.json.size(),
         "The store did not write the compact history");
    f.write("second.obj", {{"C", 0x1020, false, false}, {"S", 0x1040, true, true}}, "R", 0x3010, false);
    options.previous_report = compact;
    const auto from_history = d::image_mode_report(f.model, f.image, options);
    options.previous_report = std::make_shared<const std::string>(after.json);
    const auto from_report = d::image_mode_report(f.model, f.image, options);
    need(from_history.json == from_report.json && from_history.text == from_report.text,
         "The compact history changed the report");
    need(!Json::parse(from_history.json).at("inputs")[1].at("figures").at("changes_since_last_build").empty(),
         "The second refresh had no score changes to compare");
}
TEST_CASE(compact_history_reads_back_and_refuses_an_unknown_form)
{
    const Json full{{"schema", "diffzilla.image-report"},
                    {"inputs", Json::array({{{"path", "a.obj"}, {"sha256", "1"}},
                                            {{"path", "b.lib"}, {"member_identity", "m"}, {"sha256", "2"}}})},
                    {"symbols", Json::array({{{"input", "a.obj"}, {"symbol_id", "s1"}, {"name", "One"}, {"name_sha256", "h1"}, {"strict_percent", 50}},
                                             {{"input", "b.lib"}, {"member_identity", "m"}, {"name", "Two"}, {"name_sha256", "h2"}},
                                             {{"input", "b.lib"}, {"member_identity", "m"}, {"symbol_id", "s3"}, {"name", "Three"},
                                              {"locate", Json::array({1})}},
                                             {{"input", "c.obj"}, {"symbol_id", "s4"}, {"name", "Four"}}})}};
    auto compact = full;
    d::compact_image_report_history(compact);
    const auto& rows = compact.at("symbols");
    need(compact.at("history_format") == 2 && rows[0].at("history_input") == 0 && !rows[0].contains("input") &&
             !rows[0].contains("name") && !rows[0].contains("name_sha256") && rows[1].at("history_input") == 1 &&
             rows[1].at("name") == "Two" && rows[2].at("name") == "Three" && rows[3].at("input") == "c.obj" &&
             !rows[3].contains("history_input"),
         "The compact form left out the wrong fields");
    const auto read = d::read_image_report_history(compact.dump());
    auto expected = full;
    for (const auto index : {0, 3}) {
        expected["symbols"][index].erase("name");
        expected["symbols"][index].erase("name_sha256");
    }
    need(read && *read == expected, "The compact history did not read back");
    need(d::read_image_report_history(full.dump()) == full, "The full form was not read as it is");
    auto unknown = compact;
    unknown["history_format"] = 3;
    need(!d::read_image_report_history(unknown.dump()), "A history form this program does not know was read");
    auto broken = compact;
    broken["symbols"][0]["history_input"] = 9;
    need(!d::read_image_report_history(broken.dump()), "A row pointing past the inputs was read");
}
TEST_CASE(figures_use_linear_work)
{
    const auto measure = [](std::size_t count)
    {
        diffzilla::test::TempDir temp;
        auto data = create_module_testing::scale_input(temp.path() / "objects", count, false);
        const auto image = parse_pe(data.bytes);
        save_project_new(data.project, temp.path() / "project");
        const auto model = load_project_read_view(temp.path() / "project");
        const auto named = detail::shared_named_index(model, image);
        Json rows = Json::array(),
             inputs = Json::array({{{"path", "all.obj"},
                                    {"member_identity", nullptr},
                                    {"module_id", nullptr},
                                    {"sha256", std::string(64, 'a')}}}),
             summary = Json::object();
        for (const auto &symbol : model.symbols())
            rows.push_back({{"input", "all.obj"},
                            {"member_identity", nullptr},
                            {"symbol_id", symbol.id},
                            {"name", symbol.name},
                            {"kind", "data"},
                            {"state", "matched"},
                            {"strict_percent", 100.0},
                            {"target_bytes", 4u}});
        d::add_image_figures(model, image, *named, rows, inputs, summary, [](const auto &) { return false; }, nullptr);
        need(summary.at("measured_data").at("symbols") == count, "Scale aggregation lost symbols");
        return d::image_figures_work();
    };
    const auto small = measure(1000), large = measure(2000);
    std::cout << Json{{"symbols", {1000, 2000}}, {"figure_work", {small, large}}}.dump() << '\n';
    need(small > 0 && large > small && large <= 2 * small + 8, "Figure aggregation is not linear");
}
TEST_CASE(unchanged_score_history_does_not_index_definitions)
{
    Fixture f;
    const auto named = detail::shared_named_index(f.model, f.image);
    Json rows = Json::array(), inputs = Json::array({{{"path", "unit.obj"}, {"sha256", "object"},
                                                    {"stamp", {{"size", 1}}}}});
    for (std::size_t n = 0; n < 128; ++n)
        rows.push_back({{"input", "unit.obj"}, {"name", std::to_string(n)}, {"kind", "data"},
                        {"state", "unpaired"}, {"strict_percent", nullptr}});
    auto first_rows = rows, first_inputs = inputs;
    Json first_summary = Json::object(), summary = Json::object();
    const auto excluded = [](const auto&) { return false; };
    d::add_image_figures(f.model, f.image, *named, first_rows, first_inputs, first_summary, excluded, nullptr);
    const auto cold_work = d::image_figures_work();
    const Json previous{{"schema", "diffzilla.image-report"}, {"schema_version", d::image_mode_report_version},
                        {"project", {{"id", f.model.id()}}}, {"image", {{"sha256", f.image.sha256()}}},
                        {"symbols", first_rows}, {"inputs", first_inputs}};
    d::add_image_figures(f.model, f.image, *named, rows, inputs, summary, excluded, &previous);
    need(rows == first_rows && inputs == first_inputs && summary == first_summary,
         "Unchanged score history changed the reported figures");
    need(d::image_figures_work() <= cold_work + inputs.size(),
         "Unchanged score history indexed definitions despite having no score changes to carry");
}
TEST_CASE(report_history_skips_nested_presentation)
{
    const Json prior{
        {"schema", "diffzilla.image-report"}, {"schema_version", 7},
        {"project", {{"id", "p"}, {"mapping_digest", "mapping"}, {"extra", Json::array({1, 2, 3})}}},
        {"image", {{"sha256", "image"}, {"base", 0}}},
        {"settings", {{"configuration_sha256", "settings"}, {"types", Json::array()}}},
        {"summary", {{"not_in_any_object", {{"complete", false}, {"ranges", Json::array({1})}}}, {"count", 1}}},
        {"symbols", Json::array({{{"name", "f"}, {"strict_percent", 99.5}, {"locate", Json::array({{{"rva", 5}}})},
                                  {"evidence", {{"name", "unused"}, {"input", "unused"}}}}})},
        {"inputs", Json::array({{{"path", "f.obj"}, {"figures", {{"counts", {{"code", 1}}},
                     {"changes_since_last_build", Json::array({{{"symbol", "f"}, {"was", nullptr}, {"now", 99.5}}})}}}}})},
        {"unused_decision_history", Json::array({{{"object", "f.obj"}, {"evidence", "proof"}}})},
        {"workspace", {{"rows", Json::array({1, 2, 3})}}}};
    auto expected = prior;
    expected.erase("workspace");
    expected["project"].erase("extra");
    expected["image"].erase("base");
    expected["settings"].erase("types");
    expected["summary"].erase("count");
    expected["summary"]["not_in_any_object"].erase("ranges");
    expected["symbols"][0].erase("evidence");
    expected["inputs"][0]["figures"].erase("counts");
    const auto narrowed = d::read_image_report_history(prior.dump());
    need(narrowed && *narrowed == expected, "History lost score or decision evidence");
    need(!d::read_image_report_history(prior.dump() + "{"), "History accepted an invalid report");
}
TEST_CASE(import_libraries_and_resources_are_made_by_the_linker)
{
    Fixture f;
    auto project = f.original.project;
    project.modules[2].origin = ModuleOrigin::ImportLibrary;
    project.modules[3].origin = ModuleOrigin::Resources;
    const auto root = f.temp.path() / "fixed-origins";
    save_project_new(project, root);
    f.model = load_project_read_view(root);
    const auto report = Json::parse(d::image_mode_report(f.model, f.image, f.options()).json);
    const auto &summary = report.at("summary");
    need(summary.at("libraries").at("measured").at("functions") == 0, "An import library was included in Libraries");
    need(summary.at("made_by_the_linker").at("measured").at("functions") == 2,
         "Import library and resources were not split into Made by the linker");
    need(summary.at("measured").at("functions") == 6, "Fixed-origin code leaked into the headline");
}
TEST_CASE(ownerless_pe_import_slots_and_image_base_are_linker_data)
{
    diffzilla::test::TempDir temp;
    const auto image = parse_pe(testing::pe_imports_fixture());
    auto project = create_project(image, "PE-owned data", "original.exe");
    const auto record = [&](const char *name, std::uint32_t rva, std::optional<std::uint64_t> size) {
        project.symbols.push_back({name, name, {}, {}, Rva{rva}, SymbolBinding::External, SymbolKind::Data, size});
    };
    record("ImageBaseAnchor", 0, {});
    record("HeaderBytes", 0, 4);
    record("NamedImportSlot", testing::SyntheticPe::kernel_slots_rva, 4);
    record("ImportSlotWithoutSize", testing::SyntheticPe::socket_slots_rva, {});
    record("DelayImportSlot", 0x3040, 4);
    record("ImportTableView", testing::SyntheticPe::kernel_slots_rva, 8);
    record("ImportTerminator", testing::SyntheticPe::kernel_slots_rva + 8, 4);
    record("__imp__OrdinaryData", 0x30a0, 4);

    save_project_new(project, temp.path() / "project");
    const auto model = load_project_read_view(temp.path() / "project");
    const auto named = detail::shared_named_index(model, image);
    Json rows = Json::array(), inputs = Json::array(), summary = Json::object();
    d::add_image_figures(model, image, *named, rows, inputs, summary, [](const auto &) { return false; }, nullptr);

    const auto &missing = summary.at("not_in_any_object");
    std::vector<std::string> names;
    for (const auto &row : missing.at("symbols"))
        names.push_back(row.at("name"));
    need(names == std::vector<std::string>{"HeaderBytes", "ImportTableView", "ImportTerminator", "__imp__OrdinaryData"},
         "PE-owned labels must leave the missing list without hiding ordinary data or named ranges");
}
TEST_CASE(not_in_any_object_rows_are_complete)
{
    Fixture f;
    auto project = f.original.project;
    for (unsigned n = 0; n < 40; ++n)
    {
        const auto name = "MissingExtra" + std::to_string(n);
        project.symbols.push_back(
            {name, name, {}, {}, Rva{0x3080 + n * 8}, SymbolBinding::External, SymbolKind::Data, 4});
    }
    const auto root = f.temp.path() / "many-missing";
    save_project_new(project, root);
    f.model = load_project_read_view(root);
    const auto report = Json::parse(d::image_mode_report(f.model, f.image, f.options()).json);
    const auto &missing = report.at("summary").at("not_in_any_object");
    need(missing.contains("symbols"), "Not in any object has no named rows");
    const auto &rows = missing.at("symbols");
    need(rows.size() == 43 && rows[0].at("name") == "E" && rows[1].at("name") == "MissingData" &&
             rows[2].at("name") == "AdjacentData" && rows.back().at("name") == "MissingExtra39",
         "Not in any object rows differ from the original's order, are capped, or include fixed origins");
    need(missing.at("ranges").size() == 32 && missing.at("ranges_complete") == false,
         "Missing rows did not exercise the sampled range boundary");
}
TEST_CASE(per_object_missing_ranges_are_merged)
{
    Fixture f;
    auto project = f.original.project;
    const auto section =
        std::ranges::find_if(project.sections, [](const auto &value) { return value.start.value == 0x3000; })->id;
    for (const auto *id : {"MissingData", "AdjacentData"})
    {
        auto &symbol = *std::ranges::find(project.symbols, std::string(id), &ProjectSymbol::id);
        symbol.contribution_id = std::string(id) + "-bytes";
        project.contributions.push_back(
            {symbol.contribution_id, "first", section, *symbol.rva, 4, SectionKind::Data, 1});
    }
    const auto root = f.temp.path() / "owned-missing";
    save_project_new(project, root);
    f.model = load_project_read_view(root);
    const auto report = Json::parse(d::image_mode_report(f.model, f.image, f.options()).json);
    const auto &missing = report.at("inputs")[0].at("figures").at("not_in_any_object");
    need(missing.at("functions") == 0 && missing.at("data") == 2 && missing.at("bytes") == 8 &&
             missing.at("ranges") == Json::array({{{"rva", 0x3020}, {"size", 8}}}),
         "Object missing ranges did not merge adjacent data");
}
TEST_CASE(second_names_at_a_start_are_not_missing_code)
{
    // A vector deleting destructor the linker resolved to the scalar one: a name with no size or contribution at
    // the start of a defined function, or of a missing function with a size, is not more code to do.
    Fixture f;
    auto project = f.original.project;
    for (auto [name, rva] : {std::pair{"SecondNameOfA", 0x1000u}, {"SecondNameOfE", 0x1050u}})
        project.symbols.push_back({name, name, {}, {}, Rva{rva}, SymbolBinding::External, SymbolKind::Function, {}});
    const auto root = f.temp.path() / "second-names";
    save_project_new(project, root);
    f.model = load_project_read_view(root);
    const auto report = Json::parse(d::image_mode_report(f.model, f.image, f.options()).json);
    const auto &summary = report.at("summary");
    const auto &missing = summary.at("not_in_any_object");
    std::vector<std::string> names;
    for (const auto &row : missing.at("symbols"))
        names.push_back(row.at("name"));
    need(std::ranges::find(names, "SecondNameOfA") == names.end() &&
             std::ranges::find(names, "SecondNameOfE") == names.end() && std::ranges::find(names, "E") != names.end(),
         "A second name at a start was listed as a missing function, or hid the missing function it names");
    need(missing.at("functions") == 1 && summary.at("measured").at("functions") == 6 &&
             summary.at("measured").at("code_bytes") == 36,
         "A second name at a start was counted as code");
}
} // namespace
int main(int argc, char **argv)
{
    return diffzilla::test::run(argc, argv);
}
