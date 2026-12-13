#include "diff_fixture.hpp"
#include "old_build_tables.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/export.hpp"
#include "../src/revision_editor.hpp"

#include <chrono>
#include <iostream>

namespace {
using namespace diffzilla;
void require(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}
void tests(const std::filesystem::path& directory)
{
    testing::DiffFixture fixture(directory);
    const auto before = load_project_snapshot(fixture.root);
    const auto image = load_pe(fixture.image_path);
    require(before.project().digest == before.project().mapping_digest, "Legacy identities changed");
    auto config = parse_diff_configuration({
        {"diff.toml", "schema_version=1\nrebuilt_root='../objects'\n[units.unit]\nobject_path='unit.obj'\ncomplete=true\n[units.unused-type-context]\ntype_pdb_path='../types/program.pdb'\n"},
        {"diff/pairs.csv", "id,unit,target,base_symbol\npair,unit,entry,Entry\n"}});
    DiffMask mask; mask.id="reviewed-mask"; mask.image_sha256=image.sha256(); mask.unit="unit";
    mask.symbol="entry"; mask.offset=1; mask.size=1; mask.note="Synthetic expected difference";
    config=with_diff_mask(config,mask);
    config=testing::with_old_build_table(config,"all",{"tools/build",{"Release build",""},"."});
    DiffMaskRules rules;
    rules.enabled[static_cast<std::size_t>(DiffMaskRule::DebugData)] = true;
    rules.confirmed_large[static_cast<std::size_t>(DiffMaskRule::DebugData)] = true;
    config = with_diff_mask_rules(config, rules);
    config = with_diff_linked_paths(config, {"bin/game.exe", "bin/game.map", "link/inputs.json", "link/resources.json"});
    const auto package_before = export_module(before, image, "unit", directory / "before-package");
    ProjectEditor editor(before);
    require(editor.apply("Diff settings", [config](Project& p) { p.diff_configuration = config; }), "Settings edit was lost");
    auto changes = editor.prepare_save("Save diff settings");
    require(changes.files().size() == config.files().size() && changes.entities().empty(), "Settings changed canonical mapping records");
    auto committed = commit_project_changes(before, changes);
    editor.mark_saved(committed.snapshot);
    const auto& after = committed.snapshot.project();
    require(after.diff_configuration == config && after.mapping_digest == before.project().mapping_digest,
        "Loaded settings changed mapping identity");
    require(after.digest != before.project().digest, "Settings were excluded from transaction identity");
    require(load_project_read_view(fixture.root).diff_configuration() == config, "Owned read view dropped configuration");
    const auto package_after = export_module(committed.snapshot, image, "unit", directory / "after-package");
    require(package_before.export_id == package_after.export_id, "Settings-only save changed exported package identity");

    // A read lays a pending save of the new families over the files and writes nothing; the next save finishes it.
    const auto state = fixture.root / ".local" / "diffzilla";
    std::filesystem::remove(fixture.root / "diff.toml");
    std::filesystem::remove(fixture.root / "diff" / "pairs.csv");
    std::filesystem::remove(fixture.root / "diff" / "masks.csv");
    std::filesystem::copy(state / "history" / committed.change_id, state / "pending", std::filesystem::copy_options::recursive);
    std::stop_source stop;
    NativeTaskControl recovery_control{stop.get_token()};
    bool recovery_observed = false, cancelled = false;
    recovery_control.progress = [&](const NativeTaskProgress& progress) {
        if (progress.phase == "metadata-read") {
            recovery_observed = std::filesystem::exists(state / "pending"); stop.request_stop();
        }
    };
    try { (void)refresh_project_snapshot(before, nullptr, &recovery_control); }
    catch (const TaskCancelled&) { cancelled = true; }
    require(cancelled && recovery_observed && load_project_snapshot(fixture.root).project().digest == after.digest,
        "A cancelled read wrote the pending settings save or did not read it");

    ProjectEditor stale(before);
    stale.apply("Stale settings", [](Project& p) { p.diff_configuration = parse_diff_configuration({{"diff.toml", "schema_version=1\n"}}); });
    bool refused = false;
    try { (void)commit_project_changes(before, stale.prepare_save("Stale save")); } catch (const ValidationError&) { refused = true; }
    require(refused && load_project_snapshot(fixture.root).project().digest == after.digest, "Stale settings save overwrote current project");

    require(editor.undo() && editor.draft().diff_configuration.empty(), "Undo after Save failed");
    auto undone = commit_project_changes(editor.base(), editor.prepare_save("Save undo")); editor.mark_saved(undone.snapshot);
    require(undone.snapshot.project().digest == before.project().digest, "Undo and Save did not restore exact legacy files");
    require(editor.redo(), "Redo settings failed");
    auto redone = commit_project_changes(editor.base(), editor.prepare_save("Save redo")); editor.mark_saved(redone.snapshot);
    require(redone.snapshot.project().digest == after.digest, "Redo did not restore settings bytes");
    auto reverse = reverse_project_changes(read_project_changes(redone.snapshot, redone.change_id));
    auto reversed = commit_project_changes(redone.snapshot, reverse);
    require(reversed.snapshot.project().diff_configuration.empty() && reversed.snapshot.project().digest == before.project().digest,
        "Receipt reversal lost settings identity");

    // A deliberately stale but structurally valid fold marker. Diff-only edits
    // preserve it; ordinary/mixed callback edits retain legacy invalidation.
    auto proof = fixture.project; proof.schema_version = 2;
    proof.extra_tables = {
        {"sources.csv", {"id", "label", "sha256", "records"}, {{"source", "Synthetic proof", image.sha256(), "1"}}},
        {"evidence/idrange-00000000-100000000.csv", {"id", "kind", "entity", "source", "record", "detail"},
            {{"proof-evidence", "manual-correspondence", "fold", "source", "1", "Deliberately stale marker fixture"}}}};
    proof.fold_groups = {{"fold", "entry", "code", Rva{0x1000}, 6, "proof-evidence", {}, std::string(64, 'a')}};
    const auto proof_root = directory / "proof-project";
    save_project_new(proof, proof_root);
    const auto proof_snapshot = load_project_snapshot(proof_root);
    ProjectEditor legacy(proof_snapshot);
    legacy.apply("Diff only", [config](Project& p) { p.diff_configuration = config; });
    require(legacy.draft().fold_groups.front().verification_digest == std::string(64, 'a'), "Settings invalidated mapping proof markers");
    legacy.apply("Mixed change", [](Project& p) {
        p.name = "Mapping header changed";
        p.diff_configuration = parse_diff_configuration({{"diff.toml", "schema_version=1\n"}});
    });
    require(legacy.draft().fold_groups.front().verification_digest.empty(), "Mixed mapping edit bypassed proof invalidation");

    detail::RevisionEditor native(proof_snapshot);
    bool bad_description = false;
    try { (void)native.update_diff_configuration("Invalid\nlabel", config); }
    catch (const ValidationError&) { bad_description = true; }
    require(bad_description && !native.is_dirty() && !native.can_undo(), "Invalid history label changed settings");
    require(native.update_diff_configuration("Native diff settings", config), "Native settings edit lost");
    require(native.draft().diff_configuration() == config && native.draft().fold_groups().front().verification_digest == std::string(64, 'a'),
        "Header-only update lost configuration/proof marker");
    require(native.undo() && native.draft().diff_configuration().empty() && native.redo(), "Native settings replay failed");
    require(native.work().materializations == 0 && native.work().native_applies == 1 && native.work().native_replays == 2,
        "Settings edit/replay flattened mapping tables");
    auto native_changes = native.prepare_save("Native settings save");
    const auto native_saved = commit_project_changes(native.base(), native_changes); native.mark_saved(native_saved.snapshot);
    require(native.draft().diff_configuration() == config && native.draft().mapping_digest() == proof_snapshot.project().mapping_digest,
        "Save adoption dropped configuration or mapping identity");

    auto profiled = fixture.project; profiled.schema_version = 3; profiled.required_features["toolchain"] = 1;
    profiled.toolchain = "msvc6"; profiled.diff_configuration = config;
    const auto profile_root = directory / "profile-project";
    save_project_new(profiled, profile_root);
    const auto profile_snapshot = load_project_snapshot(profile_root);
    (void)export_module(profile_snapshot, image, "unit", directory / "profile-package");
    detail::RevisionEditor profile_editor(profile_snapshot);
    SymbolPatch patch; patch.name = "Renamed";
    const std::vector<Operation> operations{SymbolOperation{"entry", EditMode::Update, patch}};
    require(profile_editor.apply(operations, "Rename").changed && profile_editor.work().native_applies == 1
        && profile_editor.work().materializations == 0, "Toolchain knowledge disabled native editing");
    require(profile_editor.draft().toolchain() == "msvc6" && profile_editor.draft().diff_configuration() == config,
        "Native row update dropped project header settings");
}
}
int main(int argc, char** argv)
{
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--work-dir") {
            if (!std::filesystem::create_directory(argv[2])) throw std::runtime_error("Evidence directory must be new");
            tests(argv[2]); std::cout << "diff_configuration_workflow_tests: passed\n"; return 0;
        }
        const auto directory = std::filesystem::temp_directory_path() / ("diffzilla-diff-configuration-" +
            std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        if (!std::filesystem::create_directory(directory)) throw std::runtime_error("Cannot create configuration fixture root");
        struct Cleanup { std::filesystem::path path; ~Cleanup() { std::error_code ignored; std::filesystem::remove_all(path, ignored); } } cleanup{directory};
        tests(directory); std::cout << "diff_configuration_workflow_tests: passed\n"; return 0;
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
