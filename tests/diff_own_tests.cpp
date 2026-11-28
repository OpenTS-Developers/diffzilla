#include "diff_fixture.hpp"
#include "diff_image_mode.hpp"
#include "diff_name_proposals.hpp"
#include "diff_pdb_fixture.hpp"
#include "diff_project.hpp"
#include "diffzilla/edit.hpp"
#include "json.hpp"
#include "test_case.hpp"
using namespace diffzilla;
namespace d = diffzilla::diff;
namespace fs = std::filesystem;
using Json = nlohmann::json;
using diffzilla::test::need;
namespace
{
struct Fixture
{
    diffzilla::test::TempDir temp;
    testing::DiffFixture original{temp.path()};
    PeImage image = load_pe(original.image_path);
    fs::path objects = temp.path() / "objects", file = objects / "unit.obj";
    std::unique_ptr<ProjectEditor> editor;
    Fixture()
    {
        fs::create_directories(objects);
        auto p = original.project;
        p.diff_configuration =
            parse_diff_configuration({{"diff.toml", "schema_version=1\nrebuilt_root='../objects'\n"}});
        save_project_new(p, temp.path() / "mapping");
        editor = std::make_unique<ProjectEditor>(load_project_snapshot(temp.path() / "mapping"));
        write();
    }
    void write(std::string function = "OwnFn", std::string data = "OwnData")
    {
        Section code{"code", ".text", Rva{0x1000}, 1, SectionKind::Code, InitializedData{image.read(Rva{0x1000}, 6)}};
        Section bytes{"data", ".data", Rva{0x3000}, 4, SectionKind::Data, InitializedData{std::vector<std::byte>(4)}};
        testing::PdbDiffFixture::write(
            file,
            emit_coff(ExportPlan(
                          {code, bytes},
                          {{"fn", function, SymbolBinding::External, SymbolKind::Function, DefinedSymbol{"code", 0}, 6},
                           {"data", data, SymbolBinding::External, SymbolKind::Data, DefinedSymbol{"data", 0}, {}}},
                          {}))
                .bytes);
    }
    ProjectReadView view()
    {
        return ProjectReadView::retain(editor->retain_revision());
    }
    Json compare()
    {
        d::ImageModeOptions options;
        options.rebuilt_root = objects;
        return Json::parse(d::image_mode_report(view(), image, options).json);
    }
    void mark(std::string name)
    {
        editor->apply("Not in the original", [&](Project &p) {
            auto files = p.diff_configuration.files();
            files["diff/own.csv"] = "id,object,symbol,note\nmark,object:unit.obj," + name + ",User mark\n";
            p.diff_configuration = parse_diff_configuration(files, p.diff_configuration.local_text());
        });
    }
};
const Json &row(const Json &report, std::string_view name)
{
    for (const auto &r : report.at("symbols"))
        if (r.at("name").get_ref<const std::string &>() == name)
            return r;
    throw std::runtime_error("Missing own row");
}
void unused(const Json &report, std::string name)
{
    need(report.at("unused_own").size() == 1 && report.at("unused_own")[0].at("object") == "object:unit.obj" &&
             report.at("unused_own")[0].at("symbol") == name,
         "Unused mark lost its object or exact name");
    for (const auto &r : report.at("symbols"))
        need(!r.value("own", false), "An old mark was silently applied to another symbol");
}
TEST_CASE(moved_object_path_setting_is_unused_without_rebinding)
{
    Fixture f;fs::create_directories(f.objects/"old");fs::create_directories(f.objects/"other");fs::create_directories(f.objects/"moved");
    fs::rename(f.file,f.objects/"old/unit.obj");f.file=f.objects/"old/unit.obj";fs::copy_file(f.file,f.objects/"other/unit.obj");
    f.editor->apply("Set object paths",[&](Project& p){p.modules.front().object_path="old/unit.obj";p.modules.push_back({"other","Other","other/unit.obj",{}});
        auto files=p.diff_configuration.files();files["diff.toml"]+="\n[objects.\"old/unit\"]\ncomplete=true\n";p.diff_configuration=parse_diff_configuration(files);});
    const auto bytes=f.editor->draft().diff_configuration.files();const auto before=f.compare();
    bool was_complete=false;for(const auto& input:before.at("inputs"))if(input.at("unit_id")=="unit")was_complete=input.at("unit_complete").get<bool>();
    need(was_complete,"Path setting did not apply before the move");
    fs::rename(f.file,f.objects/"moved/unit.obj");const auto moved=f.compare();
    need(moved.contains("settings_problems") && moved.at("settings_problems")[0].at("line")==4
        && moved.at("settings_problems")[0].at("message").get<std::string>().find("moved/unit.obj")!=std::string::npos,
        "Moved file setting lost its line or nearest path");
    for(const auto& input:moved.at("inputs"))need(input.at("unit_id")!="unit" && !input.at("unit_complete").get<bool>(),"Moved setting was applied to a different object");
    need(f.editor->draft().diff_configuration.files()==bytes && f.editor->draft().modules.front().object_path=="old/unit.obj","Disk move rewrote settings or mapping");
}
TEST_CASE(mark_recount_undo)
{
    Fixture f;
    const auto before = f.compare();
    need(before.at("summary").at("unpaired") == 2, "Own fixture must start with two No pair rows");
    f.mark("OwnFn");
    const auto marked = f.compare();
    need(row(marked, "OwnFn").at("own") == true && marked.at("summary").at("unpaired") == 1 &&
             marked.at("summary").at("marked_not_in_original") == 1,
         "Mark did not leave the No pair count");
    need(f.editor->undo() && f.compare() == before, "Undo did not restore mark counts and rows");
    need(f.editor->redo() && f.compare() == marked, "Redo did not restore the mark");
    need(!fs::exists(f.editor->base().project().root / "diff/own.csv"), "Mark saved settings without Save");
}
TEST_CASE(function_rename_reports_unused)
{
    Fixture f;
    f.mark("OwnFn");
    f.write("RenamedFn");
    unused(f.compare(), "OwnFn");
}
TEST_CASE(data_rename_reports_unused)
{
    Fixture f;
    f.mark("OwnData");
    f.write("OwnFn", "RenamedData");
    unused(f.compare(), "OwnData");
}
TEST_CASE(object_rename_reports_unused)
{
    Fixture f;
    f.mark("OwnFn");
    fs::rename(f.file, f.objects / "renamed.obj");
    unused(f.compare(), "OwnFn");
}
TEST_CASE(object_move_reports_unused)
{
    Fixture f;
    f.mark("OwnData");
    fs::create_directories(f.objects / "nested");
    fs::rename(f.file, f.objects / "nested/unit.obj");
    unused(f.compare(), "OwnData");
}
TEST_CASE(mapping_rename_keeps_mark)
{
    Fixture f;
    f.editor->apply("Set original name", [](Project &p) { p.symbols.front().name = "OwnFn"; });
    f.mark("OwnFn");
    f.editor->apply("Rename", [](Project &p) { p.symbols.front().name = "MappingRename"; });
    const auto report = f.compare();
    need(row(report, "OwnFn").at("own") == true && report.at("unused_own").empty(),
         "Mapping rename rekeyed a rebuilt name mark");
}
TEST_CASE(apply_names_keeps_mark)
{
    Fixture f;
    f.editor->apply("Set original name", [](Project &p) { p.symbols.front().name = "OwnFn"; });
    f.mark("OwnFn");
    d::NameProposal proposal;
    proposal.rva = 0x1000;
    proposal.proposed = "AppliedName";
    proposal.current = "entry";
    proposal.current_name = "OwnFn";
    proposal.kind = SymbolKind::Function;
    proposal.action = d::NameProposal::Action::Rename;
    const auto plan = d::plan_name_proposals(f.view(), f.image, {proposal});
    const std::array<std::size_t, 1> selected{0};
    need(d::apply_names(*f.editor, f.image, plan, selected), "Apply names fixture made no change");
    const auto report = f.compare();
    need(row(report, "OwnFn").at("own") == true && report.at("unused_own").empty(),
         "Apply names changed a rebuilt mark");
}
TEST_CASE(objects_folder_move_keeps_relative_mark)
{
    Fixture f;
    f.mark("OwnFn");
    const auto moved = f.temp.path() / "moved";
    fs::rename(f.objects, moved);
    f.objects = moved;
    f.editor->apply("Change objects folder", [](Project &p) {
        p.diff_configuration = with_diff_build_paths(p.diff_configuration, DiffBuildPaths{{}, "../moved"});
    });
    const auto report = f.compare();
    need(row(report, "OwnFn").at("own") == true && report.at("unused_own").empty(),
         "Moving the objects folder changed a relative mark");
}
TEST_CASE(module_rename_keeps_mark)
{
    Fixture f;
    f.mark("OwnData");
    f.editor->apply("Rename module", [](Project &p) { p.modules.front().name = "Renamed module"; });
    const auto report = f.compare();
    need(row(report, "OwnData").at("own") == true && report.at("unused_own").empty(),
         "Module name changed an object/name mark");
}
TEST_CASE(reviewed_object_path_rekey_is_one_undo_step)
{
    Fixture f;
    f.mark("OwnFn");
    fs::rename(f.file, f.objects / "renamed.obj");
    f.editor->apply("Change object path", [](Project &p) {
        p.modules.front().object_path = "renamed.obj";
        p.diff_configuration = rekey_object_decisions(p.diff_configuration, "object:unit.obj", "object:renamed.obj");
    });
    const auto report = f.compare();
    need(row(report, "OwnFn").at("own") == true && report.at("unused_own").empty(),
         "Reviewed object path change lost the mark");
    need(f.editor->undo(), "Object path change was not undoable");
    unused(f.compare(), "OwnFn");
}
TEST_CASE(duplicate_rebuilt_names_leave_the_mark_unused)
{
    Fixture f;
    f.mark("OwnFn");
    using namespace diffzilla::testing::codeview;
    Bytes body;
    for (int n = 0; n < 2; ++n)
        for (auto byte : f.image.read(Rva{0x1000}, 6))
            body.push_back(byte);
    testing::PdbDiffFixture::write(
        f.file, coff({{".text", body, 0x60500020, {}}}, {{"OwnFn", 0, 1, 3, 0x20}, {"OwnFn", 6, 1, 3, 0x20}}));
    unused(f.compare(), "OwnFn");
}
TEST_CASE(own_csv_round_trip_helpers_and_rekey)
{
    const auto original =
        parse_diff_configuration({{"diff/own.csv", "id,object,symbol,note\nx,object:unit.obj,\"Name,quoted\",\n"}},
                                 "schema_version=1\nsource_root='C:/source'\n");
    need(original.own().size() == 1 && original.own()[0].symbol == "Name,quoted" && original.own()[0].note.empty(),
         "Own CSV lost quoted names or empty notes");
    auto edited = with_diff_own(original, "object:unit.obj", "Data", "A note");
    edited = with_diff_pair(edited, "object:unit.obj", "entry", "Other");
    auto moved = rekey_object_decisions(edited, "object:unit.obj", "object:nested/unit.obj");
    need(moved.local_text() == original.local_text() && moved.own().size() == 2 &&
             moved.pairs()[0].unit == "object:nested/unit.obj" && moved.own()[0].object == "object:nested/unit.obj" &&
             moved.own()[0].symbol == "Name,quoted",
         "Rekey changed a name or lost local settings");
    auto removed = without_diff_own(moved, "object:nested/unit.obj", "Data");
    need(removed.own().size() == 1 && parse_diff_configuration(removed.files(), removed.local_text()) == removed,
         "Own settings did not round trip");
    bool refused = false;
    try
    {
        (void)rekey_object_decisions(with_diff_own(edited, "object:other.obj", "Data"), "object:other.obj",
                                     "object:unit.obj");
    }
    catch (const ValidationError &)
    {
        refused = true;
    }
    need(refused, "Rekey silently merged two exact-name marks");
}

} // namespace
int main(int argc, char **argv)
{
    return diffzilla::test::run(argc, argv);
}
