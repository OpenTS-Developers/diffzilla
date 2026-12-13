#include "diff_fixture.hpp"
#include "old_build_tables.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/service.hpp"
#include <chrono>
#include <iostream>
#include <fstream>

namespace
{
using namespace diffzilla;
namespace fs = std::filesystem;
void require(bool condition, const char* message)
{
    if (!condition)
        throw std::runtime_error(message);
}
CommitResult save(MappingService& service, ProjectHandle project, const DraftInfo& draft, std::string id)
{
    return service.commit(project, {draft.handle, draft.generation, std::move(id), "Save fixture"});
}
CommitResult native_configuration(const fs::path& root, const DiffConfiguration& config)
{
    ProjectEditor editor(load_project_snapshot(root));
    editor.apply("Shared proposal edit", [&](Project& p) { p.diff_configuration = config; });
    const auto committed = commit_project_changes(editor.base(), editor.prepare_save("Save shared proposal"));
    // Keep the native receipt without introducing a second test helper type.
    CommitResult result;
    result.receipt_id = committed.change_id;
    return result;
}
void preservation(const fs::path& root)
{
    testing::DiffFixture fixture(root);
    const auto command = testing::with_old_build_table(parse_diff_configuration({}, "schema_version=1\nrebuilt_root='../local'\n"), "all", {"tools/build", {"/build", "Debug build", ""}, "."});
    const auto command_receipt = native_configuration(fixture.root, command).receipt_id;
    auto preferences = command.preferences();
    preferences.storage = false;
    const auto changed_preferences = with_diff_preferences(command, preferences);
    const auto preference_receipt = native_configuration(fixture.root, changed_preferences).receipt_id;
    MappingService service({{root}, {root}, {root}});
    const auto opened = service.open_project(fixture.root, fixture.image_path);
    require(service.get_saved_snapshot(opened.snapshot.handle).project().diff_configuration == changed_preferences,
            "Service dropped shared build data on load");
    const auto reverse = service.begin_reversal(opened.handle, preference_receipt, "Reverse preferences");
    require(save(service, opened.handle, reverse, "reverse-preferences").status == OperationStatus::Committed,
            "Unrelated settings reversal refused");
    const auto before = service.get_saved_snapshot(service.pin(opened.handle).handle);
    bool refused = false;
    try {
        (void)service.begin_reversal(opened.handle, command_receipt, "Reverse commands");
    } catch (const ServiceError& e) {
        refused = e.code() == ServiceErrorCode::InvalidRequest;
    }
    require(refused && load_project_snapshot(fixture.root).project().digest == before.project().digest,
            "Service changed commands through receipt reversal");
    auto draft = service.begin_draft(service.pin(opened.handle).handle);
    SymbolPatch patch;
    patch.name = "Renamed";
    const std::vector<Operation> operations{SymbolOperation{"entry", EditMode::Update, patch}};
    draft = service.apply(draft.handle, draft.generation, operations, "Rename").draft;
    draft = service.undo(draft.handle, draft.generation);
    draft = service.redo(draft.handle, draft.generation);
    require(save(service, opened.handle, draft, "rename-preserving-command").status == OperationStatus::Committed,
            "Mapping edit with existing commands refused");
    const auto after = load_project_snapshot(fixture.root);
    require(after.project().diff_configuration == command && after.project().symbols.front().name == "Renamed",
            "Mapping history or commit lost existing proposals");
}
void forbidden_reversal(const fs::path& root, int kind)
{
    testing::DiffFixture fixture(root);
    auto before = testing::with_old_build_table({}, "unit", {"compiler", {"/c", "{source}"}, "."});
    auto after = before;
    if (kind == 0)
        after = with_diff_build_setup(before, {}, DiffSettingsFile::Shared);
    if (kind == 1)
        after = testing::with_old_build_table({}, "unit", {"other", {"/c", "{source}"}, "."});
    if (kind == 2)
        after = testing::with_old_build_table({}, "unit", {"compiler", {"/c", "{object}"}, "."});
    if (kind == 3) {
        auto files = before.files();
        files["diff.toml"] = "schema_version=1\nsource_root='../"
                             "new-source'\n[build.unit]\nprogram='compiler'\narguments=['/c','{source}']\n";
        after = parse_diff_configuration(files);
    }
    if (kind == 4) {
        const auto local = "schema_version=1\n[build.unit]\nprogram='local-compiler'\narguments=[]\n";
        before = with_local_text(before, local);
        after = with_local_text(testing::with_old_build_table({}, "unit", {"other", {}, "."}), local);
    }
    if (kind == 12 || kind == 13)
    {
        // Build one object, and a This object only command.
        before = parse_diff_configuration({{"diff.toml", "schema_version=1\n[build]\nobject_command='make {object_rel}'\n"
                                                         "[units.unit]\nbuild_command='make one'\n"}});
        DiffBuildSetup setup;
        setup.object_command = kind == 12 ? "make other {object_rel}" : "make {object_rel}";
        if (kind == 13)
            setup.unit_commands["unit"] = "make two";
        after = with_diff_build_setup(before, setup, DiffSettingsFile::Shared);
    }
    else if (kind >= 5)
    {
        before =
            parse_diff_configuration({{"diff.toml", "[build]\ncommand='echo before'\nrun_in='before'\n"}});
        if (kind >= 10)
            before = parse_diff_configuration({{"diff.toml", "[build]\ncommand='echo before'\nrun_in='before'\nunknown=true\n"}});
        const bool command = kind >= 10 ? kind == 10 : kind % 2 == 1;
        after = with_diff_setting(before, {"build", command ? "command" : "run_in"},
                                  std::string(command ? "echo after" : "after"), DiffSettingsFile::Shared);
        if (kind >= 7 && kind < 10)
        {
            const std::string local = "[build]\ncommand='echo local'\nrun_in='local'\n";
            before = with_local_text(before, local);
            after = with_local_text(after, local);
        }
    }
    (void)native_configuration(fixture.root, before);
    const auto receipt = native_configuration(fixture.root, after).receipt_id;
    const auto digest = load_project_snapshot(fixture.root).project().digest;
    MappingService service({{root}, {root}, {root}});
    const auto opened = service.open_project(fixture.root);
    bool refused = false;
    try {
        (void)service.begin_reversal(opened.handle, receipt, "Reverse changed commands");
    } catch (const ServiceError& e) {
        refused = e.code() == ServiceErrorCode::InvalidRequest;
    }
    require(refused && load_project_snapshot(fixture.root).project().digest == digest,
            "Service changed shared command definition or source-root resolution");
}
void local_change_is_kept_during_reversal(const fs::path& root)
{
    testing::DiffFixture fixture(root);
    const auto local = parse_diff_configuration({}, "schema_version=1\n[build.all]\nprogram='local-tool'\narguments=[]\n");
    (void)native_configuration(fixture.root, local);
    auto prefs = local.preferences(); prefs.storage = false;
    const auto receipt = native_configuration(fixture.root, with_diff_preferences(local, prefs)).receipt_id;
    MappingService service({{root}, {root}, {root}});
    const auto opened = service.open_project(fixture.root);
    const auto reversal = service.begin_reversal(opened.handle, receipt, "Reverse preferences");
    const std::string outside = "schema_version=1\n[build.all]\nprogram='outside-tool'\narguments=[]\n";
    { std::ofstream out(fixture.root / ".local/diff.toml", std::ios::binary); out << outside; }
    const auto saved = save(service, opened.handle, reversal, "local-change");
    require(saved.snapshot && service.get_saved_snapshot(saved.snapshot->handle).project().diff_configuration.local_text() == outside,
        "Service adopted the reversal's old local layer");
    const auto after = load_project(fixture.root).diff_configuration;
    require(after.local_text() == outside && after.preferences().storage && after.build_commands().at("all").program == "outside-tool",
        "Service reversal lost destination This machine settings");
}

} // namespace
int main(int argc, char **argv)
{
    const auto root =
        fs::temp_directory_path() / ("diffzilla-service-build-settings-" +
                                     std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    struct Cleanup {
        fs::path p;
        ~Cleanup()
        {
            std::error_code ec;
            fs::remove_all(p, ec);
        }
    } cleanup{root};
    try {
        fs::create_directory(root);
        if (argc == 1)
        {
            fs::create_directory(root / "preserve");
            preservation(root / "preserve");
            fs::create_directory(root / "local-refusal");
            local_change_is_kept_during_reversal(root / "local-refusal");
        }
        const int first = argc > 1 ? std::stoi(argv[1]) : 0, last = argc > 1 ? first + 1 : 9;
        for (int i = first; i < last; ++i)
        {
            auto test = root / std::to_string(i);
            fs::create_directory(test);
            forbidden_reversal(test, i);
        }
        std::cout << "service build settings passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
