#include "diff_fixture.hpp"
#include "diff_emission_fixture.hpp"
#include "post_link_mapping_fixture.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/operations.hpp"
#include "../src/project_read_access.hpp"
#include "../src/revision_editor.hpp"
#include <chrono>
#include <iostream>
#include "test_case.hpp"
using namespace diffzilla;
namespace
{
using ::diffzilla::test::need;
template <class F> void refuses(F action)
{
    ::diffzilla::test::need(true, "Refusal helper reached");
    try {
        action();
    } catch (const ValidationError&) {
        return;
    }
    throw std::runtime_error("Invalid sparse post-link edit was accepted");
}
void routine(const std::filesystem::path& root, bool profile)
{
    need(std::filesystem::create_directory(root), "Cannot create sparse fixture root");
    testing::DiffFixture fixture(root, true);
    auto project = fixture.project;
    testing::add_post_link_fixture(project);
    if (profile) {
        project.toolchain = "msvc6";
        project.required_features["toolchain"] = 1;
    }
    project.symbols.push_back({"next", "_Next", {}, {}, Rva{0x2010}, SymbolBinding::External, SymbolKind::Data});
    const auto project_root = root / "patch-project";
    save_project_new(project, project_root);
    const auto snapshot = load_project_snapshot(project_root);
    detail::RevisionEditor editor(snapshot);
    const auto metadata = editor.draft().extra_tables();
    const auto unchanged_metadata = [&] {
        need(detail::ProjectReadAccess::same_retained_rows(metadata, editor.draft().extra_tables()),
             "Routine edit copied immutable preimage metadata");
        need(editor.work().materializations == 0, "Routine post-link edit materialized the full project");
    };
    SymbolPatch name;
    name.name = "Renamed";
    const std::vector<Operation> rename{SymbolOperation{"entry", EditMode::Update, name}};
    need(editor.apply(rename, "Rename with byte evidence").changed, "Native rename failed");
    unchanged_metadata();
    need(editor.draft().symbols().find_id("entry")->name == "Renamed", "Rename changed the wrong row");
    auto reference = editor.draft().references().front();
    reference.target_id = "next";
    need(editor.replace_references("Change canonical target", {reference}), "Native reference update failed");
    unchanged_metadata();
    need(editor.draft().references().front().observed_target == Rva{0x2000} &&
             editor.draft().references().front().target_id == "next",
         "Sparse edit changed raw observations");
    need(editor.undo() && editor.draft().references().front().target_id == "external", "Reference undo failed");
    unchanged_metadata();
    need(editor.undo() && editor.draft().symbols().find_id("entry")->name == "Entry", "Name undo failed");
    unchanged_metadata();
    need(editor.redo() && editor.redo(), "Sparse post-link redo failed");
    unchanged_metadata();
    need(editor.work().native_applies == 2 && editor.work().native_replays == 4,
         "History did not use sparse row operations");
    const auto labels = editor.undo_labels();
    auto collision = ProjectSymbol{};
    collision.id = "stamp";
    collision.name = "_Collision";
    collision.rva = Rva{0x2100};
    collision.binding = SymbolBinding::External;
    collision.kind = SymbolKind::Data;
    refuses([&] { (void)editor.create_symbol("Collide with patch ID", collision); });
    need(editor.undo_labels() == labels && editor.draft().symbols().find_id("stamp") == nullptr,
         "A patch-ID collision changed draft or history");
    auto invalid = reference;
    invalid.target_id = "missing-target";
    refuses([&] { (void)editor.replace_references("Missing target", {invalid}); });
    need(editor.undo_labels() == labels && editor.draft().references().front().target_id == "next",
         "Invalid replacement changed the retained draft");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl cancelled{stop.get_token()};
    bool stopped = false;
    try {
        (void)editor.apply(rename, "Cancelled edit", {}, nullptr, &cancelled);
    } catch (const TaskCancelled&) {
        stopped = true;
    }
    need(stopped && editor.undo_labels() == labels, "Pre-cancelled edit changed history");
    const auto changes = editor.prepare_save("Save sparse post-link edits");
    for (const auto& file : changes.files())
        need(!file.path.starts_with("evidence/") && file.path != "project.toml" && file.path != "sources.csv",
             "Routine save rewrote byte evidence or its feature declaration");
    const auto saved = commit_project_changes(editor.base(), changes);
    editor.mark_saved(saved.snapshot);
    need(!editor.is_dirty(), "Sparse save adoption failed");
    const auto model = post_link_mapping(editor.draft());
    const auto patch = std::ranges::find(model.patches(), std::string("stamp"), &PostLinkPatch::id);
    need(patch != model.patches().end() && patch->preimage == testing::patch_preimage(),
         "Sparse history changed preimage bytes");
}
void proof_fallback(const std::filesystem::path& root)
{
    need(std::filesystem::create_directory(root), "Cannot create proof fixture root");
    testing::DiffEmissionFixture fixture(root);
    const auto image = load_pe(fixture.physical.image_path);
    auto project = load_project(fixture.root);
    testing::add_post_link_fixture(project);
    project.extra_tables.back().path = "evidence/post-link.csv";
    const auto preview = preview_fold_verification(project, image, "group");
    need(preview.valid, "Synthetic raw fold proof failed");
    verify_fold(project, image, "group", preview.dependency_digest);
    const auto path = root / "patch-project";
    save_project_new(project, path);
    const auto snapshot = load_project_snapshot(path);
    detail::RevisionEditor editor(snapshot);
    SymbolPatch name;
    name.name = "ChangedPhysical";
    const std::vector<Operation> operations{SymbolOperation{"entry", EditMode::Update, name}};
    need(editor.apply(operations, "Rename actual folded source").changed, "Proof-aware fallback edit failed");
    need(editor.work().fallback_applies == 1 && editor.work().native_applies == 0,
         "Post-link flag bypassed actual fold validation");
    ProjectEditor expected(snapshot);
    expected.apply("Rename actual folded source", [](Project& p) { p.symbols[0].name = "ChangedPhysical"; });
    need(editor.draft().fold_groups().front().verification_digest ==
             expected.draft().fold_groups.front().verification_digest,
         "Sparse admission changed legacy proof invalidation");
    need(editor.undo(), "Proof-aware undo failed");
    const auto symbols = editor.draft().symbols();
    const auto original = std::ranges::find(symbols, StableId{"entry"}, &ProjectSymbol::id);
    need(original != symbols.end() && original->name == "Entry", "Proof-aware undo restored the wrong symbol");
}
} // namespace
int main(int argc, char** argv)
{
    return ::diffzilla::test::run(argc, argv, {
        {"routine", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); routine(root / "plain", false); }},
        {"routine_2", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); routine(root / "profile", true); }},
        {"proof_fallback", [] { ::diffzilla::test::TempDir root_dir; const std::filesystem::path root = root_dir.path(); proof_fallback(root / "proof"); }},
    });
}
