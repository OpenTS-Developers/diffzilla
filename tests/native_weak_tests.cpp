#include "../src/diff_project.hpp"
#include "../src/diff_project_weak.hpp"
#include "../src/revision_editor.hpp"
#include "../src/weak_decision_index.hpp"
#include "diff_fixture.hpp"
#include "diffzilla/changes.hpp"
#include "diffzilla/edit.hpp"
#include "diffzilla/export.hpp"
#include "diffzilla/diff_package.hpp"
#include "diffzilla/listing.hpp"
#include "diffzilla/metadata.hpp"
#include "diffzilla/operations.hpp"
#include "diffzilla/weak.hpp"
#include <chrono>
#include <filesystem>
#include <iostream>
using namespace diffzilla;
namespace fs = std::filesystem;
namespace
{
void need(bool value, const char* message)
{
    if (!value)
        throw std::runtime_error(message);
}
template <class F> void refuses(F fn, std::string_view message = {})
{
    try {
        fn();
    } catch (const ValidationError& e) {
        need(message.empty() || std::string_view(e.what()).find(message) != std::string_view::npos,
             "Unexpected refusal reason");
        return;
    }
    throw std::runtime_error("Expected native weak mapping refusal");
}
std::string declaration(std::string_view name = "_WeakData", std::string_view unit = "unit",
                        std::string_view unit_kind = "module", std::string_view fallback_kind = "symbol")
{
    return "{\"version\":1,\"unit_kind\":\"" + std::string(unit_kind) + "\",\"unit\":\"" + std::string(unit) +
           "\",\"name\":\"" + std::string(name) + "\",\"fallback_kind\":\"" + std::string(fallback_kind) +
           "\",\"search\":2}";
}
std::string projection(std::int32_t addend = 0, std::string_view context = "canonical", std::string_view source = "")
{
    return "{\"version\":1,\"declaration\":\"weak-declaration\",\"context\":\"" + std::string(context) +
           "\",\"source\":\"" + std::string(source) + "\",\"addend\":" + std::to_string(addend) + "}";
}
Project configured(Project p)
{
    p.schema_version = 3;
    p.required_features["weak-externals"] = 1;
    p.extra_tables = {{"sources.csv",
                       metadata_schema(MetadataKind::Source).header,
                       {{"weak-source", "Synthetic weak declarations", std::string(64, 'a'), "100"}}},
                      {"evidence/weak.csv",
                       metadata_schema(MetadataKind::Evidence).header,
                       {{"weak-declaration", "weak-external-v1", "external", "weak-source", "1", declaration()},
                        {"weak-projection", "weak-reference-v1", "field", "weak-source", "2", projection()}}}};
    return p;
}
auto& rows(Project& p) { return p.extra_tables[1].rows; }
void structural(const Project& good)
{
    validate_structure(good);
    const auto captured = weak_externals(good);
    need(captured.declarations.size() == 1 && captured.projections.size() == 1, "Weak records missing");
    const auto& d = captured.declarations.front();
    need(d.unit_kind == WeakUnitKind::Module && d.unit_id == "unit" && d.module_id == "unit" &&
             d.fallback_id == "external" && d.fallback_name == "_External" && d.fallback_rva.value == 0x2000 &&
             d.kind == SymbolKind::Data && d.search == 2,
         "Weak declaration changed identity or original facts");
    need(captured.projections.front().addend == 0 && captured.projections.front().reference_id == "field",
         "Projection changed canonical intent");
    auto changed = good;
    changed.required_features.clear();
    refuses([&] { validate_structure(changed); }, "require weak-externals = 1");
    changed = good;
    changed.required_features["weak-externals"] = 3;
    refuses([&] { validate_structure(changed); }, "unsupported weak-externals");
    changed = good;
    changed.schema_version = 2;
    refuses([&] { validate_structure(changed); });
    changed = good;
    rows(changed)[0][2] = "missing";
    refuses([&] { validate_structure(changed); });
    changed = good;
    rows(changed)[1][5] = projection(1);
    refuses([&] { validate_structure(changed); }, "changes original destination");
    changed = good;
    changed.references.front().state = ReferenceState::Rejected;
    refuses([&] { validate_structure(changed); }, "accepted mapped");
    changed = good;
    changed.symbols.back().binding = SymbolBinding::Local;
    refuses([&] { validate_structure(changed); }, "external binding");
    changed = good;
    rows(changed)[0][5] = declaration("_WeakData", "missing");
    refuses([&] { validate_structure(changed); }, "missing mapping dependency");
    changed = good;
    rows(changed)[0][5] = declaration("_External");
    refuses([&] { validate_structure(changed); }, "collides");
    changed = good;
    auto duplicate = rows(changed).front();
    duplicate[0] = "other-declaration";
    rows(changed).push_back(duplicate);
    refuses([&] { validate_structure(changed); }, "duplicate weak name");
    changed = good;
    duplicate = rows(changed).back();
    duplicate[0] = "other-projection";
    rows(changed).push_back(duplicate);
    refuses([&] { validate_structure(changed); }, "duplicate projection");
    for (const auto detail : {"{\"version\":true,\"unit_kind\":\"module\",\"unit\":\"unit\",\"name\":\"E\",\"fallback_"
                              "kind\":\"symbol\",\"search\":2}",
                              "{\"version\":1,\"unit_kind\":\"module\",\"unit\":\"unit\",\"name\":\"E\",\"fallback_"
                              "kind\":\"symbol\",\"search\":2.0}",
                              "{\"version\":1,\"unit_kind\":\"module\",\"unit\":\"unit\",\"name\":\"E\",\"fallback_"
                              "kind\":\"symbol\",\"search\":2,\"search\":1}",
                              "{\"version\":1,\"unit_kind\":\"module\",\"unit\":\"unit\",\"name\":\"E\",\"fallback_"
                              "kind\":\"symbol\",\"search\":4}",
                              "{\"version\":1,\"unit_kind\":\"module\",\"unit\":\"unit\",\"name\":\"E\",\"fallback_"
                              "kind\":\"symbol\",\"search\":2,\"program\":\"run\"}",
                              "{\"version\":1,\"unit_kind\":\"module\",\"unit\":\"unit\",\"name\":{\"nested\":1},"
                              "\"fallback_kind\":\"symbol\",\"search\":2}"}) {
        changed = good;
        rows(changed)[0][5] = detail;
        refuses([&] { validate_structure(changed); });
    }
    changed = good;
    rows(changed)[0][1] = "weak-external-v2";
    refuses([&] { validate_structure(changed); }, "unsupported weak record");
    WeakModelLimits limits;
    limits.declarations = 0;
    refuses([&] { weak_externals(good, limits); });
    limits = {};
    limits.projections = 0;
    refuses([&] { weak_externals(good, limits); });
    limits = {};
    limits.retained_bytes = 0;
    refuses([&] { weak_externals(good, limits); });
    limits = {};
    limits.visited_records = 0;
    refuses([&] { weak_externals(good, limits); });
    // More declarations than the old fixed limit of 4096 load, since the limit grows with the mapping's rows;
    // a caller's lower limit still refuses.
    auto many = good;
    for (int i = 0; i < 5000; ++i)
        rows(many).push_back({"weak-many-" + std::to_string(i), "weak-external-v1", "external", "weak-source", "1",
                              declaration("_Weak" + std::to_string(i))});
    validate_structure(many);
    need(weak_externals(many).declarations.size() == 5001, "Many weak declarations were not all read");
    need(detail::WeakDecisionIndex(weak_externals(many)).model().declarations.size() == 5001,
         "Many weak declarations were not all indexed");
    limits = {};
    limits.declarations = 5000;
    refuses([&] { weak_externals(many, limits); }, "declaration limit");
    std::stop_source stop;
    stop.request_stop();
    NativeTaskControl cancelled{stop.get_token()};
    try {
        weak_externals(good, {}, &cancelled);
        throw std::runtime_error("Pre-cancelled weak capture succeeded");
    } catch (const TaskCancelled&) {
    }
    refuses([&] { weak_externals(ProjectReadView{}); }, "validated mapping");
    std::stop_source final_stop;
    NativeTaskControl final_cancel{final_stop.get_token()};
    final_cancel.progress = [&](const NativeTaskProgress&) { final_stop.request_stop(); };
    try {
        weak_externals(good, {}, &final_cancel);
        throw std::runtime_error("Final-callback cancellation returned a weak model");
    } catch (const TaskCancelled&) {
    }
    changed = good;
    NativeTaskControl observer;
    observer.progress = [&](const NativeTaskProgress&) {
        changed.extra_tables.clear();
        changed.symbols.clear();
    };
    const auto sealed = weak_externals(changed, {}, &observer);
    need(changed.symbols.empty() && sealed.declarations.front().fallback_name == "_External" &&
             sealed.projections.front().reference_id == "field",
         "Callback mutated borrowed weak result");
}
void folded(Project p)
{
    p.comparison_units = {{"tu", "unit", "Unit", "unit.obj", "unit.cpp", {}, {}}};
    rows(p)[0][5] = declaration("_WeakData", "tu", "unit");
    validate_structure(p);
    auto other_unit = p;
    other_unit.comparison_units.push_back({"other-tu", "unit", "Other TU", "other.obj", "other.cpp", {}, {}});
    auto other_declaration = rows(other_unit).front();
    other_declaration[0] = "other-declaration";
    other_declaration[5] = declaration("_WeakData", "other-tu", "unit");
    rows(other_unit).push_back(other_declaration);
    validate_structure(other_unit);
    need(weak_externals(other_unit).declarations.size() == 2, "Weak names were globally coalesced across units");
    auto changed = p;
    rows(changed)[0][5] = declaration();
    refuses([&] { validate_structure(changed); }, "This module lists comparison objects");
    p.fold_groups = {{"group", "entry", "code", Rva{0x1000}, 6, "fold-proof", "weak-source:3", {}}};
    p.fold_members = {{"member",
                       "group",
                       "decl:Entry",
                       "LogicalEntry",
                       {},
                       SymbolBinding::External,
                       6,
                       NameEvidence::Documented,
                       DeclarationStatus::Reviewed,
                       "fold-proof",
                       "weak-source:3"}};
    p.fold_emissions = {{"emission", "member", "tu", {}, true, true, "weak-source:3"}};
    rows(p).push_back(
        {"fold-proof", "fold-correspondence", "entry", "weak-source", "3", "Synthetic six-byte declaration"});
    rows(p)[0][2] = "member";
    rows(p)[0][5] = declaration("_WeakEntry", "tu", "unit", "member");
    rows(p)[1][5] = projection(0x1000, "member", "member");
    validate_structure(p);
    need(weak_externals(p).declarations.front().fallback_rva.value == 0x1000, "Member fallback lost original base");
    rows(p)[1][5] = projection(0x1000, "emission", "emission");
    validate_structure(p);
    p.fold_emissions.front().enabled = false;
    validate_structure(p); // Knowledge survives disabling an occurrence.
    changed = p;
    rows(changed)[1][5] = projection(0x1000, "emission", "missing");
    refuses([&] { validate_structure(changed); });
    changed = p;
    rows(changed)[0][2] = "entry";
    rows(changed)[0][5] = declaration("_WeakEntry", "tu", "unit");
    refuses([&] { validate_structure(changed); }, "needs a member ID");
    changed = p;
    changed.fold_groups.front().start = Rva{0x1002};
    refuses([&] { validate_structure(changed); });
}
void dependency_edits(const ProjectSnapshot& snapshot)
{
    SymbolPatch local, collision, moved;
    local.binding = SymbolBinding::Local;
    collision.name = "_WeakData";
    moved.rva = Rva{0x2004};
    for (const auto& patch : {local, collision, moved}) {
        const std::vector<Operation> edits{SymbolOperation{"external", EditMode::Update, patch}};
        ProjectEditor legacy(snapshot);
        refuses([&] { apply_operations(legacy, edits, "Refuse invalid weak dependency"); });
        need(!legacy.is_dirty() && !legacy.can_undo(), "Refused weak dependency changed legacy history");
        detail::RevisionEditor native(snapshot);
        refuses([&] { native.apply(edits, "Refuse invalid weak dependency"); });
        need(!native.is_dirty() && !native.can_undo(), "Refused weak dependency changed native history");
    }
    detail::RevisionEditor references(snapshot);
    auto changed = snapshot.project().references.front();
    changed.state = ReferenceState::Rejected;
    refuses([&] { references.replace_references("Refuse projected reference rejection", {changed}); });
    need(!references.is_dirty(), "Rejected projected field changed native draft");
    changed = snapshot.project().references.front();
    changed.addend = 1;
    refuses([&] { references.replace_references("Refuse projected arithmetic change", {changed}); });
    need(!references.is_dirty(), "Changed projected arithmetic was published");

    SymbolPatch label;
    label.display_name = "Descriptive fallback label";
    const std::vector<Operation> edits{SymbolOperation{"external", EditMode::Update, label}};
    ProjectEditor legacy(snapshot);
    need(apply_operations(legacy, edits, "Label fallback").changed && legacy.undo() && legacy.redo(),
         "Valid weak dependency edit/replay failed");
    detail::RevisionEditor native(snapshot);
    need(native.apply(edits, "Label fallback").changed && native.undo() && native.redo(),
         "Valid native weak dependency edit/replay failed");
    need(native.work().native_applies == 1 && native.work().native_replays == 2
             && native.work().fallback_applies == 0 && native.work().fallback_replays == 0
             && native.work().materializations == 0,
         "Weak display-name edit/replay left the retained name-only path");
    const auto native_changes = prepare_project_changes(snapshot, native.draft().materialize(), "Compare label");
    const auto legacy_changes = prepare_project_changes(snapshot, legacy.draft(), "Compare label");
    need(native_changes.files().size() == legacy_changes.files().size(), "Weak label save delta differs");
    for (std::size_t n=0;n<native_changes.files().size();++n) {
        const auto& a=native_changes.files()[n];const auto& b=legacy_changes.files()[n];
        need(a.path==b.path && a.before==b.before && a.after==b.after,"Weak label save bytes differ");
    }
}
void workflow(const fs::path& root)
{
    testing::DiffFixture fixture(root, true);
    const auto image = load_pe(fixture.image_path);
    structural(configured(fixture.project));
    folded(configured(fixture.project));
    const auto before = load_project_snapshot(fixture.root);
    ProjectEditor editor(before);
    std::vector<Operation> operations{
        MetadataOperation{
            MetadataKind::Source,
            "weak-source",
            EditMode::Add,
            {{"label", "Synthetic weak declarations"}, {"sha256", std::string(64, 'a')}, {"records", "100"}}},
        MetadataOperation{MetadataKind::Evidence,
                          "weak-declaration",
                          EditMode::Add,
                          {{"kind", "weak-external-v1"},
                           {"entity", "external"},
                           {"source", "weak-source"},
                           {"record", "1"},
                           {"detail", declaration()}}},
        MetadataOperation{MetadataKind::Evidence,
                          "weak-projection",
                          EditMode::Add,
                          {{"kind", "weak-reference-v1"},
                           {"entity", "field"},
                           {"source", "weak-source"},
                           {"record", "2"},
                           {"detail", projection()}}}};
    const auto canonical = editor.draft().references.front();
    auto invalid = operations;
    auto bad_projection = std::get<MetadataOperation>(invalid.back().data());
    bad_projection.fields["detail"] = projection(1);
    invalid.back() = Operation(std::move(bad_projection));
    refuses([&] { apply_operations(editor, invalid, "Refuse contradictory projection"); });
    need(!editor.is_dirty() && !editor.can_undo() && editor.draft().required_features.empty() &&
             editor.draft().schema_version == before.project().schema_version &&
             std::ranges::equal(editor.draft().extra_tables, before.project().extra_tables,
                                [](const auto& a, const auto& b) {
                                    return a.path == b.path && a.header == b.header && a.rows == b.rows;
                                }),
         "Failed weak installation published header, evidence or history");
    need(apply_operations(editor, operations, "Declare weak projection").changed, "Native weak edit failed");
    need(editor.draft().schema_version == 3 && editor.draft().required_features.at("weak-externals") == 1,
         "Weak metadata did not upgrade the required native feature");
    need(editor.draft().references.front().target_id == canonical.target_id &&
             editor.draft().references.front().addend == canonical.addend,
         "Weak metadata rewrote canonical intent");
    need(editor.undo() && editor.draft().required_features.empty(), "Weak upgrade undo failed");
    need(editor.redo() && weak_externals(editor.draft()).projections.size() == 1, "Weak upgrade redo failed");
    const auto changes = editor.prepare_save("Save weak declarations");
    auto committed = commit_project_changes(before, changes);
    editor.mark_saved(committed.snapshot);
    dependency_edits(committed.snapshot);
    need(committed.snapshot.project().digest != before.project().digest &&
             committed.snapshot.project().mapping_digest != before.project().mapping_digest,
         "Weak mappings were excluded from native mapping identity");
    const auto retained = load_project_read_view(fixture.root);
    need(weak_externals(retained).declarations.front().name == "_WeakData", "Read view lost weak metadata");
    need(retained.work_stats().legacy_materializations == 0, "Weak capture materialized the retained project");
    ProjectEditor stale(before);
    apply_operations(stale, operations, "Stale weak edit");
    refuses([&] { commit_project_changes(before, stale.prepare_save("Stale save")); });
    need(load_project_snapshot(fixture.root).project().digest == committed.snapshot.project().digest,
         "Stale save changed disk");
    const auto exported=export_module(committed.snapshot,image,"unit",root/"weak-export");
    need(exported.exported==1 && !exported.blocked,"Weak package was not exported");
    const auto package=diff::load_package(root/"weak-export");
    const auto packaged=package.input(package.select("unit","entry",true));
    need(package.identity().weak_externals && packaged.references.size()==1
        && packaged.references.front().weak_target && !packaged.references.front().target_address,
        "Weak package lost its conditional contract or invented an address");
    Listing listing(retained, &image);
    const auto input = diff::project_symbol_input(retained, image, listing, "entry");
    const auto live_result=diff::compare(input,packaged);
    need(live_result.complete && live_result.strict_percent==100 && input.references.front().weak_target
        && !input.references.front().target_address,"Live weak expression differs from its captured package");
    // A run that keeps its weak reads checks the weak model once, however many symbols it captures, and each
    // capture equals one made without them.
    diff::ProjectWeakReads weak_reads;
    for (int pass = 0; pass < 3; ++pass) {
        const auto kept = diff::project_symbol_input(retained, image, listing, "entry", {}, nullptr, false, {}, {},
                                                     nullptr, nullptr, nullptr, nullptr, nullptr, &weak_reads);
        need(diff::compare(kept, packaged).strict_percent == 100 && kept.references.front().weak_target ==
                 input.references.front().weak_target, "Kept weak reads changed a capture");
    }
    need(weak_reads.captures == 1, "Weak model was checked again for each symbol");
    auto config = parse_diff_configuration({{"diff.toml", "schema_version=1\npadding='report'\n"}});
    editor.apply("Change view", [&](Project& p) { p.diff_configuration = config; });
    auto settings = commit_project_changes(committed.snapshot, editor.prepare_save("Save view"));
    need(settings.snapshot.project().mapping_digest == committed.snapshot.project().mapping_digest,
         "View settings changed weak mapping identity");
    need(export_module(settings.snapshot,image,"unit",root/"weak-export-after-settings").export_id==exported.export_id,
         "View settings changed weak package identity");
    // Preserve an explicitly named fixture for old-reader compatibility checks.
    save_project_new(settings.snapshot.project(), root / "stored-weak-project");
}
} // namespace
int main(int argc, char** argv)
{
    try {
        if (argc == 3 && std::string_view(argv[1]) == "--work-dir") {
            const fs::path root = fs::absolute(argv[2]);
            need(fs::create_directory(root), "Evidence directory must be new");
            workflow(root);
            return 0;
        }
        const auto parent = fs::temp_directory_path();
        const auto root =
            parent / ("diffzilla-weak-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        need(fs::create_directory(root), "Fixture directory must be new");
        struct Clean {
            fs::path root, parent;
            ~Clean()
            {
                std::error_code ec;
                if (root.is_absolute() && root.parent_path() == parent &&
                    root.filename().string().starts_with("diffzilla-weak-"))
                    fs::remove_all(root, ec);
            }
        } clean{root, parent};
        workflow(root);
        std::cout << "Native weak storage tests passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
