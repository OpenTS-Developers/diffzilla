#include "project_read_fixture.hpp"
#include "diff_fixture.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/edit.hpp"
#include "../src/revision_editor.hpp"

#include <chrono>
#include <iostream>

namespace {
using namespace diffzilla;
void require(bool ok, const char* message)
{
    if (!ok) throw std::runtime_error(message);
}
void preview_tests(const std::filesystem::path& directory)
{
    require(std::filesystem::create_directory(directory), "Cannot create fold preview fixture");
    testing::DiffFixture fixture(directory);
    const auto image = load_pe(fixture.image_path);
    auto project = fixture.project; project.schema_version = 2;
    project.extra_tables = {{"sources.csv", {"id", "label", "sha256", "records"},
        {{"declarations", "Synthetic declarations", sha256("Synthetic declarations"), "1"}}},
        {"evidence/idrange-00000000-100000000.csv", {"id", "kind", "entity", "source", "record", "detail"},
            {{"proof", "fold-correspondence", "entry", "declarations", "1", "Reviewed six-byte body and logical declaration"}}}};
    project.fold_groups = {{"group", "entry", "code", Rva{0x1000}, 6, "proof", "declarations:1", {}}};
    project.fold_members = {{"member", "group", "decl:Entry", "LogicalEntry", {}, SymbolBinding::External, 6,
        NameEvidence::Documented, DeclarationStatus::Reviewed, "proof", "declarations:1"}};
    const auto root = directory / "folded";
    save_project_new(project, root);
    const auto snapshot = load_project_snapshot(root);
    const auto model = load_project_read_view(root);
    const auto flat = preview_fold_verification(snapshot.project(), image, "group");
    const auto retained = preview_fold_verification(model, image, "group");
    require(flat.valid && retained.valid && flat.dependency_digest == retained.dependency_digest
        && flat.diagnostics.empty() && retained.diagnostics.empty(), "Retained proof changed the accepted copy grammar");
    require(model.work_stats().legacy_materializations == 0, "Retained fold proof flattened the model");
    ProjectEditor editor(snapshot);
    editor.apply("Interior dependency", [](Project& p) {
        p.symbols.push_back({"interior", "Interior", {}, "code", Rva{0x1001}, SymbolBinding::Local, SymbolKind::Data, 1});
    });
    const auto invalid_flat = preview_fold_verification(editor.draft(), image, "group");
    const auto invalid_view = ProjectReadView::retain(editor.retain_revision());
    const auto invalid_retained = preview_fold_verification(invalid_view, image, "group");
    require(!invalid_flat.valid && !invalid_retained.valid && std::ranges::equal(invalid_flat.diagnostics,
        invalid_retained.diagnostics, [](const auto& a, const auto& b) { return testing::payload(a) == testing::payload(b); }),
        "Retained proof accepted or reclassified an unsupported interior dependency");
}
std::string tests(const std::filesystem::path& root)
{
    save_project_new(testing::folded_fixture(), root);
    const auto snapshot = load_project_snapshot(root);
    const auto expected = fold_dependency_digest(snapshot.project(), "group");
    auto model = load_project_read_view(root);
    require(fold_dependency_digest(model, "group") == expected, "Native retained fold framing differs from the existing flat contract");
    const auto contiguous = ProjectReadView::retain(ProjectRevision(snapshot));
    require(fold_dependency_digest(contiguous, "group") == expected, "Contiguous retained fold framing differs");
    require(model.work_stats().legacy_materializations == 0, "Fold dependency hashing flattened mapping tables");
    require(resolve_module(model, "module-a").id == resolve_module(snapshot.project(), "module-a").id,
        "Retained module ID resolution differs");
    const auto selected_unit = resolve_comparison_unit(model, "unit");
    require(selected_unit.id == resolve_comparison_unit(snapshot.project(), "unit").id
        && comparison_unit_owns_layout(model, selected_unit), "Retained unit identity/layout differs");
    require(resolve_comparison_unit(model, "module-b").id == "module-b", "Implicit physical unit lost module identity");
    bool ambiguous_module = false;
    try { (void)resolve_module(model, "Same"); } catch (const ValidationError&) { ambiguous_module = true; }
    require(ambiguous_module, "Retained module resolution selected an ambiguous name");

    detail::RevisionEditor native(snapshot);
    native.update_diff_configuration("Diff-only header", parse_diff_configuration({{"diff.toml", "schema_version=1\n"}}));
    require(fold_dependency_digest(native.draft(), "group") == expected && native.work().materializations == 0,
        "Header-only settings changed fold proof dependencies or materialized a Project");
    ProjectEditor editor(snapshot);
    editor.apply("Rename declaration", [](Project& p) { p.fold_members.front().name = "_RenamedDeclaration"; });
    const auto changed = ProjectReadView::retain(editor.retain_revision());
    require(fold_dependency_digest(changed, "group") != expected
        && fold_dependency_digest(changed, "group") == fold_dependency_digest(editor.draft(), "group"),
        "Retained declaration edit lost fold dependency invalidation");
    editor.apply("Second translation unit", [](Project& p) {
        p.comparison_units.push_back({"secondary", "module-a", "Secondary", "secondary.obj", "src/secondary.cpp", {}, "source-record:1"});
    });
    const auto multiple = ProjectReadView::retain(editor.retain_revision());
    const auto canonical_unit = resolve_comparison_unit(multiple, "unit");
    const auto secondary_unit = resolve_comparison_unit(multiple, "secondary");
    require(comparison_unit_owns_layout(multiple, canonical_unit) && !comparison_unit_owns_layout(multiple, secondary_unit)
        && comparison_unit_owns_layout(editor.draft(), canonical_unit) && !comparison_unit_owns_layout(editor.draft(), secondary_unit),
        "Retained unit routing assigned canonical layout to several translation units");
    bool ambiguous_unit = false;
    try { (void)resolve_comparison_unit(multiple, "module-a"); } catch (const ValidationError&) { ambiguous_unit = true; }
    require(ambiguous_unit, "Multi-TU module silently selected its first unit");
    require(multiple.work_stats().legacy_materializations == 0, "Unit resolution flattened a retained revision");
    bool refused = false;
    try { (void)fold_dependency_digest(ProjectReadView{}, "group"); }
    catch (const ValidationError&) { refused = true; }
    require(refused, "Unvalidated read view acquired fold dependency capability");
    std::stop_source stop; stop.request_stop(); NativeTaskControl control{stop.get_token()};
    bool cancelled = false;
    try { (void)fold_dependency_digest(model, "group", &control); }
    catch (const TaskCancelled&) { cancelled = true; }
    require(cancelled, "Fold dependency capture ignored pre-cancellation");
    preview_tests(root.parent_path() / "proof-preview");
    return expected;
}
}
int main(int argc, char** argv)
{
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--emit-fixture") {
            std::cout << tests(argv[2]) << '\n'; return 0;
        }
        const auto directory = std::filesystem::temp_directory_path() / ("diffzilla-fold-read-" +
            std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        if (!std::filesystem::create_directory(directory)) throw std::runtime_error("Cannot create fold-read fixture directory");
        struct Cleanup { std::filesystem::path path; ~Cleanup() { std::error_code ignored; std::filesystem::remove_all(path, ignored); } } cleanup{directory};
        (void)tests(directory / "project");
        std::cout << "fold_read_tests: passed\n"; return 0;
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
